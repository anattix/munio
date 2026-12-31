use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use munio_contracts::ports::{
    AnchorAckRecord, AnchorAckState, AssertedAnchorCheckpoint, FloorCheckpoint, FreshnessAnchor,
    PendingAdvance,
};
use munio_crypto::registry::{AssuranceLabel, CryptoProfile, SignatureDomain, SignatureSuite};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::{CoSignatureEnvelope, TrustedComponentKey};
use munio_kernel::trust::{
    AdvanceOutcome, AnchorRead, AnchoredCheckpoint, AssertedReplayChain, FloorVector,
    RestoreAnchorRead, RestoreDecision, restore_admission,
};

use super::coordinator::{
    AnchorFirstCoordinator, CoordinatorError, LocalFloorIntentStore, PendingIntentRecoveryOutcome,
    RejectionResolution, RestoreAdmissionInput, pin_or_verify_anchor_id_slot,
    validate_candidate_against_head,
};
use super::nonce::{
    AnchorChallengeIssuer, DEFAULT_MAX_TRACKED_NONCES, MAX_TRACKED_NONCES_CEILING, NonceProvider,
    NonceTracker, OsRngNonceProvider,
};
use super::verify::{
    AnchorCryptoPolicy, AnchorVerifier, CheckpointTrustBinding, CheckpointTrustPolicy,
    EpochTrustedKeys, KeySetEpochPolicy,
};
use super::*;
use crate::authority::test_util::{DeterministicAnchorCrypto, TempDir};
use crate::authority::{AnchorAuthorityConfig, AnchorTailAuthenticator, FileAnchorAuthority};
use crate::model::{
    AnchorHeadPayload, AnchorId, AnchorNonce, AnchoredFloorRecord, GENESIS_PREV_DIGEST,
    IssuedAnchorChallenge, SignedAnchorAck, SignedCheckpointEntry, SignedFreshHead,
    SignedRolloverMarker,
};

fn test_anchor_id() -> Result<AnchorId, TrustAnchorError> {
    AnchorId::from_bytes([0xa1; 32])
}

fn acknowledge_checkpoint<T: AnchorTransport, N: NonceProvider>(
    client: &mut VerifiedFreshnessAnchorClient<'_, T, N>,
    cp: FloorCheckpoint,
) -> Result<AnchorAckState, TrustAnchorError> {
    let pending = PendingAdvance {
        tenant_id: cp.tenant_id,
        trust_root_id: client.trust_root_id,
        role_id: client.role_id,
        sequence: cp.epoch,
        checkpoint_digest: cp.state_digest,
    };
    client.acknowledge_pending(&pending)
}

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
    signing_epoch_floors: BTreeMap<SigningEpochFloorScope, u64>,
    pinned_anchors: BTreeMap<AnchorPinScope, AnchorId>,
    signing_epoch_ratchet_writes: usize,
    fail_on_clear_pending: bool,
    fail_on_signing_epoch_read: bool,
    fail_on_signing_epoch_write: bool,
    fail_on_pin_read: bool,
    fail_on_pin_write: bool,
}

impl LocalFloorIntentStore for InMemoryIntentStore {
    type Error = &'static str;

    fn current_floor(&self, tenant_id: &TenantId) -> Result<Option<FloorCheckpoint>, Self::Error> {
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

    fn min_signing_key_set_epoch(
        &self,
        scope: &SigningEpochFloorScope,
    ) -> Result<Option<u64>, Self::Error> {
        if self.fail_on_signing_epoch_read {
            return Err("signing epoch floor read failed");
        }
        Ok(self.signing_epoch_floors.get(scope).copied())
    }

    fn ratchet_min_signing_key_set_epoch(
        &mut self,
        scope: &SigningEpochFloorScope,
        signing_key_set_epoch: u64,
    ) -> Result<(), Self::Error> {
        if self.fail_on_signing_epoch_write {
            return Err("signing epoch floor write failed");
        }
        if let Some(&prev) = self.signing_epoch_floors.get(scope)
            && signing_key_set_epoch < prev
        {
            return Err("signing epoch floor regression");
        }
        self.signing_epoch_ratchet_writes += 1;
        self.signing_epoch_floors
            .insert(scope.clone(), signing_key_set_epoch);
        Ok(())
    }

    fn load_pinned_anchor_id(
        &self,
        scope: &AnchorPinScope,
    ) -> Result<Option<AnchorId>, Self::Error> {
        if self.fail_on_pin_read {
            return Err("anchor pin read failed");
        }
        Ok(self.pinned_anchors.get(scope).copied())
    }

    fn pin_or_verify_anchor_id(
        &mut self,
        scope: &AnchorPinScope,
        anchor_id: AnchorId,
    ) -> Result<(), Self::Error> {
        if self.fail_on_pin_write {
            return Err("anchor pin write failed");
        }
        if let Some(&existing) = self.pinned_anchors.get(scope) {
            if existing != anchor_id {
                return Err("anchor pin mismatch");
            }
            return Ok(());
        }
        self.pinned_anchors.insert(*scope, anchor_id);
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
        .with_key_set_epoch(1)
}

fn test_hybrid_policy(gov: &[TrustedComponentKey]) -> AnchorCryptoPolicy<'_> {
    with_test_checkpoint_policies(
        AnchorCryptoPolicy::default_hybrid_genesis().with_governance_keys(gov),
    )
}

#[cfg(unix)]
#[test]
fn verified_freshness_anchor_client_and_coordinator_end_to_end() -> Result<(), TrustAnchorError> {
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
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    let verifier = AnchorVerifier::new(policy, &pk_e1, &DeterministicAnchorCrypto);
    let mut client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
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
    acknowledge_checkpoint(&mut client, cp1.clone())?;
    assert_eq!(
        client
            .latest_anchor(&t)?
            .map(AssertedAnchorCheckpoint::into_checkpoint),
        Some(cp1)
    );

    let cp2 = FloorCheckpoint {
        tenant_id: t.clone(),
        epoch: 2,
        state_digest: Sha512Digest::from_bytes([0x22; 64]),
    };
    acknowledge_checkpoint(&mut client, cp2.clone())?;
    assert_eq!(
        client
            .latest_anchor(&t)?
            .map(AssertedAnchorCheckpoint::into_checkpoint),
        Some(cp2)
    );

    // Direct coordinator advance on a fresh authority.
    let (sk2, pk2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "coord");
    let mut auth2 = FileAnchorAuthority::open(
        dir.path().join("anchor2"),
        AnchorAuthorityConfig::new(suite, sk2)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk2.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let mut store = InMemoryIntentStore::default();
    let pk2_e1 = [EpochTrustedKeys::new(1, pk2.clone())];
    let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
        &mut auth2,
        AnchorVerifier::new(policy, &pk2_e1, &DeterministicAnchorCrypto),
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

fn sign_empty_head_for_key(
    suite: SignatureSuite,
    sk: &[munio_custody::sign::SigningComponentKey],
    anchor_id: AnchorId,
    tenant_id: &TenantId,
    nonce: AnchorNonce,
) -> Result<SignedFreshHead, AnchorTransportError> {
    let payload = AnchorHeadPayload::Empty {
        anchor_id,
        tenant_id: tenant_id.clone(),
        nonce,
        signing_key_set_epoch: 1,
    };
    let subject = crate::codec::encode_fresh_head_subject(&payload)
        .map_err(AnchorTransportError::Protocol)?;
    let envelope = munio_custody::sign::sign_cosignature_envelope(
        SignatureDomain::FreshnessAnchor,
        suite,
        &subject,
        sk,
        &DeterministicAnchorCrypto,
    )
    .map_err(|_| AnchorTransportError::Protocol(TrustAnchorError::SigningFailed))?;
    Ok(SignedFreshHead { payload, envelope })
}

fn sign_anchored_head_for_entry(
    suite: SignatureSuite,
    sk: &[munio_custody::sign::SigningComponentKey],
    anchor_id: AnchorId,
    entry: &SignedCheckpointEntry,
    nonce: AnchorNonce,
    signing_key_set_epoch: u64,
) -> Result<SignedFreshHead, AnchorTransportError> {
    let payload = AnchorHeadPayload::Anchored {
        anchor_id,
        tenant_id: entry.record.tenant_id.clone(),
        trust_root_id: entry.record.trust_root_id,
        role_id: entry.record.role_id,
        latest_sequence: entry.record.sequence,
        latest_state_digest: entry.record.state_digest,
        latest_checkpoint_digest: entry.checkpoint_digest,
        latest_floors: entry.record.floors,
        latest_key_set_epoch: entry.record.key_set_epoch,
        signing_key_set_epoch,
        nonce,
        earliest_retained_sequence: 1,
        earliest_retained_checkpoint_digest: entry.checkpoint_digest,
        retired_head_digest: GENESIS_PREV_DIGEST,
    };
    let subject = crate::codec::encode_fresh_head_subject(&payload)
        .map_err(AnchorTransportError::Protocol)?;
    let envelope = munio_custody::sign::sign_cosignature_envelope(
        SignatureDomain::FreshnessAnchor,
        suite,
        &subject,
        sk,
        &DeterministicAnchorCrypto,
    )
    .map_err(|_| AnchorTransportError::Protocol(TrustAnchorError::SigningFailed))?;
    Ok(SignedFreshHead { payload, envelope })
}

type ScriptedHeadOutcomeFn =
    Box<dyn Fn(&TenantId, AnchorNonce) -> Result<SignedFreshHead, AnchorTransportError>>;

struct ScriptedTransport {
    head_outcome: ScriptedHeadOutcomeFn,
    append_outcome: Box<dyn Fn() -> Result<SignedAnchorAck, AnchorTransportError>>,
    replay_outcome: Box<dyn Fn() -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError>>,
}

impl ScriptedTransport {
    fn new(
        head_outcome: impl Fn() -> Result<SignedFreshHead, AnchorTransportError> + 'static,
        append_outcome: impl Fn() -> Result<SignedAnchorAck, AnchorTransportError> + 'static,
    ) -> Self {
        Self {
            head_outcome: Box::new(move |_, _| head_outcome()),
            append_outcome: Box::new(append_outcome),
            replay_outcome: Box::new(|| Ok(Vec::new())),
        }
    }

    fn with_head_fn(
        head_outcome: impl Fn(&TenantId, AnchorNonce) -> Result<SignedFreshHead, AnchorTransportError>
        + 'static,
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
        replay_outcome: impl Fn() -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> + 'static,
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
        tenant_id: &TenantId,
        nonce: AnchorNonce,
    ) -> Result<SignedFreshHead, AnchorTransportError> {
        (self.head_outcome)(tenant_id, nonce)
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

    fn read_rollover_marker(
        &self,
        _tenant_id: &TenantId,
    ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
        Ok(None)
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
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    let verifier = AnchorVerifier::new(policy, &pk_e1, &DeterministicAnchorCrypto);

    let t1 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789cd")
        .map_err(|_| TrustAnchorError::InvalidInput("t1"))?;
    let t2 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ce")
        .map_err(|_| TrustAnchorError::InvalidInput("t2"))?;
    let n1 = AnchorNonce::from_bytes([0x11; 32])?;
    let n2 = AnchorNonce::from_bytes([0x22; 32])?;

    // Empty head -> AnchorRead::Missing & RestoreDecision::FailClosed.
    let empty_head = auth.read_fresh_head(&t1, n1)?;
    assert_eq!(
        verifier.to_anchor_read(
            Ok(empty_head.clone()),
            issued(&t1, n1),
            &AnchorPinScope {
                trust_root_id: 1,
                role_id: 1
            },
            &InMemorySigningEpochFloorStore::new()
        ),
        AnchorRead::Missing
    );
    assert_eq!(
        verifier.to_anchor_read(
            Err(AnchorTransportError::Unavailable(String::from("off"))),
            issued(&t1, n1),
            &AnchorPinScope {
                trust_root_id: 1,
                role_id: 1
            },
            &InMemorySigningEpochFloorStore::new()
        ),
        AnchorRead::Missing
    );
    assert_eq!(
        verifier.to_anchor_read(
            Err(AnchorTransportError::TimeoutUncertain(String::from("t/o"))),
            issued(&t1, n1),
            &AnchorPinScope {
                trust_root_id: 1,
                role_id: 1
            },
            &InMemorySigningEpochFloorStore::new()
        ),
        AnchorRead::Missing
    );
    assert_eq!(
        verifier.to_anchor_read(
            Err(AnchorTransportError::Protocol(
                TrustAnchorError::CorruptLog("bad")
            )),
            issued(&t1, n1),
            &AnchorPinScope {
                trust_root_id: 1,
                role_id: 1
            },
            &InMemorySigningEpochFloorStore::new()
        ),
        AnchorRead::Unverifiable
    );

    // Tampered head signature, payload mismatch, tenant mismatch, stale nonce.
    let mut bad_sig_head = empty_head.clone();
    bad_sig_head.envelope.components[0].signature[0] ^= 0xff;
    assert!(matches!(
        verifier.verify_fresh_head(
            &bad_sig_head,
            issued(&t1, n1),
            &AnchorPinScope {
                trust_root_id: 1,
                role_id: 1
            },
            &InMemorySigningEpochFloorStore::new()
        ),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert_eq!(
        verifier.to_anchor_read(
            Ok(bad_sig_head.clone()),
            issued(&t1, n1),
            &AnchorPinScope {
                trust_root_id: 1,
                role_id: 1
            },
            &InMemorySigningEpochFloorStore::new()
        ),
        AnchorRead::Unverifiable
    );

    let mut payload_mismatch_head = empty_head.clone();
    payload_mismatch_head.payload = AnchorHeadPayload::Empty {
        anchor_id: empty_head.payload.anchor_id(),
        tenant_id: t1.clone(),
        nonce: n2,
        signing_key_set_epoch: 1,
    };
    assert!(matches!(
        verifier.verify_fresh_head(
            &payload_mismatch_head,
            issued(&t1, n1),
            &AnchorPinScope {
                trust_root_id: 1,
                role_id: 1
            },
            &InMemorySigningEpochFloorStore::new()
        ),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert_eq!(
        verifier.verify_fresh_head(
            &empty_head,
            issued(&t2, n1),
            &AnchorPinScope {
                trust_root_id: 1,
                role_id: 1
            },
            &InMemorySigningEpochFloorStore::new()
        ),
        Err(TrustAnchorError::TenantMismatch)
    );
    assert_eq!(
        verifier.verify_fresh_head(
            &empty_head,
            issued(&t1, n2),
            &AnchorPinScope {
                trust_root_id: 1,
                role_id: 1
            },
            &InMemorySigningEpochFloorStore::new()
        ),
        Err(TrustAnchorError::StaleNonce)
    );
    assert_eq!(
        verifier.to_anchor_read(
            Ok(empty_head.clone()),
            issued(&t1, n2),
            &AnchorPinScope {
                trust_root_id: 1,
                role_id: 1
            },
            &InMemorySigningEpochFloorStore::new()
        ),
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
    assert!(
        verifier
            .verify_ack(&ack1, &InMemorySigningEpochFloorStore::new())
            .is_ok()
    );

    // Ack coordinate mismatch.
    let mut bad_ack = ack1.clone();
    bad_ack.coordinate.sequence = 99;
    assert_eq!(
        verifier.verify_ack(&bad_ack, &InMemorySigningEpochFloorStore::new()),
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
    // Non-genesis prev_checkpoint_digest when origin == 1 rejected at codec boundary, and
    // raw-subject verification also fails closed before chain acceptance.
    let mut fake_seq1 = entries[1].clone();
    fake_seq1.record.sequence = 1;
    assert_eq!(
        crate::codec::encode_checkpoint_subject(fake_seq1.anchor_id, &fake_seq1.record),
        Err(TrustAnchorError::InvalidInput(
            "checkpoint genesis linkage mismatch"
        ))
    );
    assert_eq!(
        fake_seq1.record.checkpoint_digest(),
        Err(TrustAnchorError::InvalidInput(
            "checkpoint genesis linkage mismatch"
        ))
    );
    let fake_subj = format!(
        "munio-anchor-checkpoint-v1|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        fake_seq1.anchor_id.to_hex(),
        fake_seq1.record.tenant_id,
        fake_seq1.record.trust_root_id,
        fake_seq1.record.role_id,
        fake_seq1.record.sequence,
        fake_seq1.record.floors.trust_floor,
        fake_seq1.record.floors.revocation_epoch,
        fake_seq1.record.floors.profile_epoch,
        fake_seq1.record.floors.recovery_generation,
        fake_seq1.record.key_set_epoch,
        fake_seq1.record.state_digest.to_hex(),
        fake_seq1.record.prev_checkpoint_digest.to_hex(),
    )
    .into_bytes();
    let (sk_tmp, pk_tmp) = DeterministicAnchorCrypto::keypair_for_suite(suite, "fake1");
    let fake_env = munio_custody::sign::sign_cosignature_envelope(
        SignatureDomain::FreshnessAnchor,
        suite,
        &fake_subj,
        &sk_tmp,
        &DeterministicAnchorCrypto,
    )
    .map_err(|_| TrustAnchorError::SigningFailed)?;
    let fake_dig = fake_seq1.checkpoint_digest;
    fake_seq1.envelope = fake_env;
    let pk_tmp_e1 = [EpochTrustedKeys::new(1, pk_tmp.clone())];
    let tmp_verifier = AnchorVerifier::new(policy, &pk_tmp_e1, &DeterministicAnchorCrypto);
    assert_eq!(
        tmp_verifier.verify_replay_chain(&t1, &[fake_seq1], 1, 1, &fake_dig),
        Err(TrustAnchorError::ChainBroken { sequence: 1 })
    );

    // Broken mid-chain prev_checkpoint_digest.
    let mut broken_pair = entries.clone();
    let mut rec2_bad = broken_pair[1].record.clone();
    rec2_bad.prev_checkpoint_digest = Sha512Digest::from_bytes([0x99; 64]);
    let rec2_subj = crate::codec::encode_checkpoint_subject(broken_pair[1].anchor_id, &rec2_bad)?;
    let (sk_b, pk_b) = DeterministicAnchorCrypto::keypair_for_suite(suite, "broken");
    let rec1_subj =
        crate::codec::encode_checkpoint_subject(broken_pair[0].anchor_id, &broken_pair[0].record)?;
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
    let pk_b_e1 = [EpochTrustedKeys::new(1, pk_b.clone())];
    let b_verifier = AnchorVerifier::new(policy, &pk_b_e1, &DeterministicAnchorCrypto);
    assert_eq!(
        b_verifier.verify_replay_chain(&t1, &broken_pair, 1, 2, &broken_pair[1].checkpoint_digest),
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
            anchor_pin_scope: AnchorPinScope {
                trust_root_id: 1,
                role_id: 1,
            },
            signing_epoch_floor_store: &InMemorySigningEpochFloorStore::new(),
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
        anchor_pin_scope: AnchorPinScope {
            trust_root_id: 1,
            role_id: 1,
        },
        signing_epoch_floor_store: &InMemorySigningEpochFloorStore::new(),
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
    let edge_anchor_id = auth.anchor_id();
    let unavail_head_calls = AtomicUsize::new(0);
    let mut t_unavail = ScriptedTransport::with_head_fn(
        move |tenant, nonce| {
            if unavail_head_calls.fetch_add(1, Ordering::Relaxed) == 0 {
                Err(AnchorTransportError::Unavailable(String::from("down")))
            } else {
                let (sk_u, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "c-edge");
                sign_empty_head_for_key(suite, &sk_u, edge_anchor_id, tenant, nonce)
            }
        },
        || Err(AnchorTransportError::TimeoutUncertain(String::from("t/o"))),
    );
    let mut coord_unavail = AnchorFirstCoordinator::new_with_test_nonce_provider(
        &mut t_unavail,
        verifier,
        SeqNonce(AtomicU64::new(0)),
    );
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
    let conflict_subj =
        crate::codec::encode_checkpoint_subject(conflict_entry.anchor_id, &conflict_entry.record)?;
    conflict_entry.envelope = munio_custody::sign::sign_cosignature_envelope(
        SignatureDomain::FreshnessAnchor,
        suite,
        &conflict_subj,
        &sk_c,
        &DeterministicAnchorCrypto,
    )
    .map_err(|_| TrustAnchorError::SigningFailed)?;
    assert_eq!(pk_c, pk);
    let conflict_entry_head = conflict_entry.clone();
    let conflict_entry_clone = conflict_entry;

    let proto_head_calls = AtomicUsize::new(0);
    let mut t_proto = ScriptedTransport::with_head_fn(
        move |tenant, nonce| {
            let call = proto_head_calls.fetch_add(1, Ordering::Relaxed);
            if call == 0 {
                Err(AnchorTransportError::Protocol(
                    TrustAnchorError::LockContention,
                ))
            } else if call == 1 {
                let (sk_p, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "c-edge");
                sign_empty_head_for_key(suite, &sk_p, edge_anchor_id, tenant, nonce)
            } else {
                let (sk_p, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "c-edge");
                sign_anchored_head_for_entry(
                    suite,
                    &sk_p,
                    edge_anchor_id,
                    &conflict_entry_head,
                    nonce,
                    1,
                )
            }
        },
        || {
            Err(AnchorTransportError::Protocol(TrustAnchorError::Conflict {
                sequence: 1,
            }))
        },
    )
    .with_replay(move || Ok(vec![conflict_entry_clone.clone()]));
    let mut coord_proto = AnchorFirstCoordinator::new_with_test_nonce_provider(
        &mut t_proto,
        verifier,
        SeqNonce(AtomicU64::new(0)),
    );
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
    let mut client_err = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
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
        acknowledge_checkpoint(&mut client_err, r1.to_floor_checkpoint()),
        Err(TrustAnchorError::Io(_))
    ));

    let head_ok_clone = empty_head;
    let bad_ack_for_client = ack1;
    let t_client_mismatch = ScriptedTransport::new(
        move || Ok(head_ok_clone.clone()),
        move || Ok(bad_ack_for_client.clone()),
    );
    let client_mismatch = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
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
    let mut client_conflict = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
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
        acknowledge_checkpoint(&mut client_conflict, cp_t2),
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
    let mut client_proto = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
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
        acknowledge_checkpoint(&mut client_proto, r1.to_floor_checkpoint()),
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

    // Reduced hybrid suite `mns2` fails closed without a verified exception on BOTH the
    // authority's own pre-emission self-check and the client verifier.
    let mns2 = SignatureSuite::Mns2Ed25519MlDsa65;
    let gov_mns2 = distinct_gov_keys(mns2, "pol-mns2-gov");
    let (sk_mns2, pk_mns2) = DeterministicAnchorCrypto::keypair_for_suite(mns2, "pol-mns2");
    let (sk_mns2_raw, _) = DeterministicAnchorCrypto::keypair_for_suite(mns2, "pol-mns2");
    let auth_mns2 = FileAnchorAuthority::open(
        dir.path().join("mns2"),
        AnchorAuthorityConfig::new(mns2, sk_mns2)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov_mns2.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::genesis(
                CryptoProfile::HybridDefenseInDepth,
                vec![EpochTrustedKeys::new(1, pk_mns2.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    assert_eq!(
        auth_mns2.read_fresh_head(&t, n),
        Err(TrustAnchorError::SigningFailed)
    );
    let raw_payload = AnchorHeadPayload::Empty {
        anchor_id: auth_mns2.anchor_id(),
        tenant_id: t.clone(),
        nonce: n,
        signing_key_set_epoch: 1,
    };
    let raw_subject = crate::codec::encode_fresh_head_subject(&raw_payload)?;
    let raw_envelope = munio_custody::sign::sign_cosignature_envelope(
        SignatureDomain::FreshnessAnchor,
        mns2,
        &raw_subject,
        &sk_mns2_raw,
        &DeterministicAnchorCrypto,
    )
    .map_err(|_| TrustAnchorError::SigningFailed)?;
    let head_mns2 = SignedFreshHead {
        payload: raw_payload,
        envelope: raw_envelope,
    };
    let mns2_policy = with_test_checkpoint_policies(
        AnchorCryptoPolicy::genesis(CryptoProfile::HybridDefenseInDepth, mns2)
            .with_governance_keys(&gov_mns2),
    );
    let pk_mns2_e1 = [EpochTrustedKeys::new(1, pk_mns2.clone())];
    let mns2_verifier = AnchorVerifier::new(mns2_policy, &pk_mns2_e1, &DeterministicAnchorCrypto);
    assert!(matches!(
        mns2_verifier.verify_fresh_head(
            &head_mns2,
            issued(&t, n),
            &AnchorPinScope {
                trust_root_id: 1,
                role_id: 1
            },
            &InMemorySigningEpochFloorStore::new()
        ),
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
                vec![EpochTrustedKeys::new(1, pk_mns3.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let head_mns3 = auth_mns3.read_fresh_head(&t, n)?;

    // Empty governance_keys MUST fail closed by default, and succeed only with explicit opt-in.
    let empty_gov_default =
        with_test_checkpoint_policies(AnchorCryptoPolicy::default_hybrid_genesis());
    assert!(!empty_gov_default.allows_empty_governance_keys());
    let pk_mns3_e1 = [EpochTrustedKeys::new(1, pk_mns3.clone())];
    assert!(matches!(
        AnchorVerifier::new(empty_gov_default, &pk_mns3_e1, &DeterministicAnchorCrypto)
            .verify_fresh_head(
                &head_mns3,
                issued(&t, n),
                &AnchorPinScope {
                    trust_root_id: 1,
                    role_id: 1
                },
                &InMemorySigningEpochFloorStore::new()
            ),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    let empty_gov_opt_in = with_test_checkpoint_policies(
        AnchorCryptoPolicy::default_hybrid_genesis().with_bootstrap_empty_governance_keys(),
    );
    assert!(empty_gov_opt_in.allows_empty_governance_keys());
    assert!(
        AnchorVerifier::new(empty_gov_opt_in, &pk_mns3_e1, &DeterministicAnchorCrypto)
            .verify_fresh_head(
                &head_mns3,
                issued(&t, n),
                &AnchorPinScope {
                    trust_root_id: 1,
                    role_id: 1
                },
                &InMemorySigningEpochFloorStore::new()
            )
            .is_ok()
    );

    let mut ok_label_policy = test_hybrid_policy(&gov_mns3);
    ok_label_policy.observed_assurance_label = Some(AssuranceLabel::FullDiversity);
    assert!(
        AnchorVerifier::new(ok_label_policy, &pk_mns3_e1, &DeterministicAnchorCrypto)
            .verify_fresh_head(
                &head_mns3,
                issued(&t, n),
                &AnchorPinScope {
                    trust_root_id: 1,
                    role_id: 1
                },
                &InMemorySigningEpochFloorStore::new()
            )
            .is_ok()
    );

    let mut wrong_label_policy = test_hybrid_policy(&gov_mns3);
    wrong_label_policy.observed_assurance_label = Some(AssuranceLabel::ReducedDiversity);
    assert!(matches!(
        AnchorVerifier::new(wrong_label_policy, &pk_mns3_e1, &DeterministicAnchorCrypto)
            .verify_fresh_head(
                &head_mns3,
                issued(&t, n),
                &AnchorPinScope {
                    trust_root_id: 1,
                    role_id: 1
                },
                &InMemorySigningEpochFloorStore::new()
            ),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    let cross_profile_policy = with_test_checkpoint_policies(
        AnchorCryptoPolicy::genesis(CryptoProfile::Cnsa2_0, mns3).with_governance_keys(&gov_mns3),
    );
    assert!(matches!(
        AnchorVerifier::new(
            cross_profile_policy,
            &pk_mns3_e1,
            &DeterministicAnchorCrypto
        )
        .verify_fresh_head(
            &head_mns3,
            issued(&t, n),
            &AnchorPinScope {
                trust_root_id: 1,
                role_id: 1
            },
            &InMemorySigningEpochFloorStore::new()
        ),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    let mut non_genesis_policy = test_hybrid_policy(&gov_mns3);
    non_genesis_policy.profile_epoch = 1;
    assert!(matches!(
        AnchorVerifier::new(non_genesis_policy, &pk_mns3_e1, &DeterministicAnchorCrypto)
            .verify_fresh_head(
                &head_mns3,
                issued(&t, n),
                &AnchorPinScope {
                    trust_root_id: 1,
                    role_id: 1
                },
                &InMemorySigningEpochFloorStore::new()
            ),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    // CNSA 2.0 profile fails closed at genesis unless a verified `VerifiedProfileSelection`
    // witness authorizes the non-default profile (both on the authority's pre-emission check
    // and on the client verifier).
    let cnsa = SignatureSuite::Cnsa2MlDsa87Slh256s;
    let gov_cnsa = distinct_gov_keys(cnsa, "pol-cnsa-gov");
    let (sk_cnsa, pk_cnsa) = DeterministicAnchorCrypto::keypair_for_suite(cnsa, "pol-cnsa");
    let (sk_cnsa_raw, _) = DeterministicAnchorCrypto::keypair_for_suite(cnsa, "pol-cnsa");
    let auth_cnsa = FileAnchorAuthority::open(
        dir.path().join("cnsa"),
        AnchorAuthorityConfig::new(cnsa, sk_cnsa)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov_cnsa.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::genesis(
                CryptoProfile::Cnsa2_0,
                vec![EpochTrustedKeys::new(1, pk_cnsa.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    assert_eq!(
        auth_cnsa.read_fresh_head(&t, n),
        Err(TrustAnchorError::SigningFailed)
    );
    let raw_cnsa_payload = AnchorHeadPayload::Empty {
        anchor_id: auth_cnsa.anchor_id(),
        tenant_id: t.clone(),
        nonce: n,
        signing_key_set_epoch: 1,
    };
    let raw_cnsa_subject = crate::codec::encode_fresh_head_subject(&raw_cnsa_payload)?;
    let raw_cnsa_envelope = munio_custody::sign::sign_cosignature_envelope(
        SignatureDomain::FreshnessAnchor,
        cnsa,
        &raw_cnsa_subject,
        &sk_cnsa_raw,
        &DeterministicAnchorCrypto,
    )
    .map_err(|_| TrustAnchorError::SigningFailed)?;
    let head_cnsa = SignedFreshHead {
        payload: raw_cnsa_payload,
        envelope: raw_cnsa_envelope,
    };
    let mut cnsa_policy = with_test_checkpoint_policies(
        AnchorCryptoPolicy::genesis(CryptoProfile::Cnsa2_0, cnsa).with_governance_keys(&gov_cnsa),
    );
    cnsa_policy.observed_assurance_label = Some(AssuranceLabel::CnsaHashHedged);
    let pk_cnsa_e1 = [EpochTrustedKeys::new(1, pk_cnsa.clone())];
    assert!(matches!(
        AnchorVerifier::new(cnsa_policy, &pk_cnsa_e1, &DeterministicAnchorCrypto)
            .verify_fresh_head(
                &head_cnsa,
                issued(&t, n),
                &AnchorPinScope {
                    trust_root_id: 1,
                    role_id: 1
                },
                &InMemorySigningEpochFloorStore::new()
            ),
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
                vec![EpochTrustedKeys::new(1, pk_anchor.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let head = auth.read_fresh_head(&t, n)?;

    // Distinct governance keys pass separation check.
    let distinct_policy = test_hybrid_policy(&pk_gov_distinct);
    let pk_anchor_e1 = [EpochTrustedKeys::new(1, pk_anchor.clone())];
    let distinct_verifier =
        AnchorVerifier::new(distinct_policy, &pk_anchor_e1, &DeterministicAnchorCrypto);
    assert!(
        distinct_verifier
            .verify_fresh_head(
                &head,
                issued(&t, n),
                &AnchorPinScope {
                    trust_root_id: 1,
                    role_id: 1
                },
                &InMemorySigningEpochFloorStore::new()
            )
            .is_ok()
    );

    // Overlap by key_id is refused.
    let mut id_overlap_gov = pk_gov_distinct.clone();
    id_overlap_gov[0].key_id = pk_anchor[0].key_id.clone();
    let id_overlap_policy = test_hybrid_policy(&id_overlap_gov);
    let id_overlap_verifier =
        AnchorVerifier::new(id_overlap_policy, &pk_anchor_e1, &DeterministicAnchorCrypto);
    assert!(matches!(
        id_overlap_verifier.verify_fresh_head(
            &head,
            issued(&t, n),
            &AnchorPinScope {
                trust_root_id: 1,
                role_id: 1
            },
            &InMemorySigningEpochFloorStore::new()
        ),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    // Overlap by public_key bytes (even with distinct key_id) is refused.
    let mut pk_overlap_gov = pk_gov_distinct.clone();
    pk_overlap_gov[0].public_key = pk_anchor[0].public_key.clone();
    let pk_overlap_policy = test_hybrid_policy(&pk_overlap_gov);
    let pk_overlap_verifier =
        AnchorVerifier::new(pk_overlap_policy, &pk_anchor_e1, &DeterministicAnchorCrypto);
    assert!(matches!(
        pk_overlap_verifier.verify_fresh_head(
            &head,
            issued(&t, n),
            &AnchorPinScope {
                trust_root_id: 1,
                role_id: 1
            },
            &InMemorySigningEpochFloorStore::new()
        ),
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
        distinct_verifier.verify_fresh_head(
            &wrong_domain_head,
            issued(&t, n),
            &AnchorPinScope {
                trust_root_id: 1,
                role_id: 1
            },
            &InMemorySigningEpochFloorStore::new()
        ),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    // Rollover marker verification checks signature, payload match, and tenant match.
    let payload = crate::model::RolloverMarkerPayload {
        anchor_id: test_anchor_id()?,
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
        signing_key_set_epoch: 1,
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
            .verify_rollover_marker(&marker, &t, &InMemorySigningEpochFloorStore::new())
            .is_ok()
    );
    assert_eq!(
        distinct_verifier.verify_rollover_marker(
            &marker,
            &t_other,
            &InMemorySigningEpochFloorStore::new()
        ),
        Err(TrustAnchorError::TenantMismatch)
    );
    let mut bad_payload_marker = marker;
    bad_payload_marker.payload.first_retained_sequence = 99;
    assert!(matches!(
        distinct_verifier.verify_rollover_marker(
            &bad_payload_marker,
            &t,
            &InMemorySigningEpochFloorStore::new()
        ),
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
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    let verifier = AnchorVerifier::new(policy, &pk_e1, &DeterministicAnchorCrypto);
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
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut auth,
            verifier,
            SeqNonce(AtomicU64::new(0)),
        );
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
        let mut coord_off = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut t_offline,
            verifier,
            SeqNonce(AtomicU64::new(0)),
        );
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
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut auth,
            verifier,
            SeqNonce(AtomicU64::new(0)),
        );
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
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut auth,
            verifier,
            SeqNonce(AtomicU64::new(0)),
        );
        assert_eq!(
            coord
                .retry_pending_advance(&mut store, &t)
                .map_err(|e| TrustAnchorError::Io(e.to_string()))?,
            Some(AdvanceOutcome::Committed)
        );
    }
    assert!(store.pending.is_empty());

    // Direct CAS mismatch on InMemoryIntentStore is rejected.
    let dummy_ack = AnchorAckRecord::asserted_verified(
        t.clone(),
        1,
        1,
        3,
        Sha512Digest::from_bytes([0x33; 64]),
    );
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
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    let verifier = AnchorVerifier::new(policy, &pk_e1, &DeterministicAnchorCrypto);
    let mut client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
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
    acknowledge_checkpoint(&mut client, cp1.clone())?;
    // Duplicate acknowledge of head checkpoint succeeds idempotently.
    acknowledge_checkpoint(&mut client, cp1.clone())?;
    acknowledge_checkpoint(&mut client, cp2.clone())?;
    // Duplicate acknowledge of head checkpoint at epoch 2 succeeds idempotently.
    acknowledge_checkpoint(&mut client, cp2.clone())?;
    // Re-acknowledging an already-committed earlier checkpoint below the current anchor head MUST
    // preserve uncertainty (`AnchorAckState::uncertain`) rather than returning a verified commit
    // (which would let a rolled-back local store commit stale state) or a `ConfirmedRefusal`
    // (which would cause callers to withdraw an already-committed pending intent).
    assert_eq!(
        acknowledge_checkpoint(&mut client, cp1),
        Ok(AnchorAckState::uncertain())
    );
    assert_eq!(
        client
            .latest_anchor(&t)?
            .map(AssertedAnchorCheckpoint::into_checkpoint),
        Some(cp2.clone())
    );

    // Conflicting state digest below head fails closed with SequenceRegression.
    let cp1_conflict = FloorCheckpoint {
        tenant_id: t.clone(),
        epoch: 1,
        state_digest: Sha512Digest::from_bytes([0x99; 64]),
    };
    assert_eq!(
        acknowledge_checkpoint(&mut client, cp1_conflict),
        Err(TrustAnchorError::SequenceRegression {
            current: 2,
            candidate: 1,
        })
    );

    // Conflicting state digest at the current anchored head epoch fails closed with Conflict.
    let cp2_conflict = FloorCheckpoint {
        tenant_id: t.clone(),
        epoch: 2,
        state_digest: Sha512Digest::from_bytes([0x99; 64]),
    };
    assert_eq!(
        acknowledge_checkpoint(&mut client, cp2_conflict),
        Err(TrustAnchorError::Conflict { sequence: 2 })
    );

    // Retry at the current head epoch with ONLY trust_root_id differing or ONLY role_id
    // differing must fail closed with CoordinateMismatch as soon as the foreign head is observed.
    let cp2_same = FloorCheckpoint {
        tenant_id: t.clone(),
        epoch: 2,
        state_digest: Sha512Digest::from_bytes([0x22; 64]),
    };
    let (sk_tr, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "idem");
    let auth_tr = FileAnchorAuthority::open(
        dir.path().join("anchor"),
        AnchorAuthorityConfig::new(suite, sk_tr)
            .with_high_water_store(Arc::clone(&hwm) as _)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let mut client_diff_tr = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
        auth_tr,
        verifier,
        SeqNonce(AtomicU64::new(10)),
        2,
        1,
        1,
    )?;
    assert_eq!(
        acknowledge_checkpoint(&mut client_diff_tr, cp2_same.clone()),
        Err(TrustAnchorError::CoordinateMismatch)
    );

    let (sk_role, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "idem");
    let auth_role = FileAnchorAuthority::open(
        dir.path().join("anchor"),
        AnchorAuthorityConfig::new(suite, sk_role)
            .with_high_water_store(Arc::clone(&hwm) as _)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let mut client_diff_role = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
        auth_role,
        verifier,
        SeqNonce(AtomicU64::new(20)),
        1,
        2,
        1,
    )?;
    assert_eq!(
        acknowledge_checkpoint(&mut client_diff_role, cp2_same.clone()),
        Err(TrustAnchorError::CoordinateMismatch)
    );

    // Defense-in-depth: even if a Byzantine transport signs a head claiming the client's
    // `(trust_root_id, role_id)` while replaying a signed entry whose committed record carries a
    // different `trust_root_id` or `role_id`, idempotent retry MUST still fail closed with
    // Conflict.
    struct LyingHeadReplayTransport {
        anchor_id: AnchorId,
        suite: SignatureSuite,
        sk: Vec<munio_custody::sign::SigningComponentKey>,
        claimed_trust_root_id: u64,
        claimed_role_id: u64,
        entry: SignedCheckpointEntry,
    }
    impl AnchorTransport for LyingHeadReplayTransport {
        fn read_fresh_head(
            &self,
            tenant_id: &TenantId,
            nonce: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            let payload = AnchorHeadPayload::Anchored {
                anchor_id: self.anchor_id,
                tenant_id: tenant_id.clone(),
                trust_root_id: self.claimed_trust_root_id,
                role_id: self.claimed_role_id,
                latest_sequence: self.entry.record.sequence,
                earliest_retained_sequence: self.entry.record.sequence,
                earliest_retained_checkpoint_digest: self.entry.checkpoint_digest,
                retired_head_digest: self.entry.record.prev_checkpoint_digest,
                latest_floors: self.entry.record.floors,
                latest_key_set_epoch: self.entry.record.key_set_epoch,
                signing_key_set_epoch: 1,
                latest_state_digest: self.entry.record.state_digest,
                latest_checkpoint_digest: self.entry.checkpoint_digest,
                nonce,
            };
            let subject = crate::codec::encode_fresh_head_subject(&payload)
                .map_err(AnchorTransportError::Protocol)?;
            let envelope = munio_custody::sign::sign_cosignature_envelope(
                SignatureDomain::FreshnessAnchor,
                self.suite,
                &subject,
                &self.sk,
                &DeterministicAnchorCrypto,
            )
            .map_err(|_| AnchorTransportError::Protocol(TrustAnchorError::SigningFailed))?;
            Ok(SignedFreshHead { payload, envelope })
        }

        fn append_checkpoint(
            &mut self,
            _record: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            Err(AnchorTransportError::Unavailable(String::from(
                "unexpected append",
            )))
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
            Ok(vec![self.entry.clone()])
        }

        fn replay_range(
            &self,
            _tenant_id: &TenantId,
            _from_sequence: u64,
            _max_entries: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(vec![self.entry.clone()])
        }

        fn read_rollover_marker(
            &self,
            _tenant_id: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            Ok(None)
        }
    }
    let committed_entry = client
        .transport
        .replay_range(&t, 2, 1)?
        .pop()
        .ok_or(TrustAnchorError::CorruptLog("missing committed entry"))?;
    let (sk_lie_tr, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "idem");
    let mut client_lie_tr = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
        LyingHeadReplayTransport {
            anchor_id: committed_entry.anchor_id,
            suite,
            sk: sk_lie_tr,
            claimed_trust_root_id: 2,
            claimed_role_id: 1,
            entry: committed_entry.clone(),
        },
        verifier,
        SeqNonce(AtomicU64::new(30)),
        2,
        1,
        1,
    )?;
    assert_eq!(
        acknowledge_checkpoint(&mut client_lie_tr, cp2_same.clone()),
        Err(TrustAnchorError::Conflict { sequence: 2 })
    );
    let (sk_lie_role, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "idem");
    let mut client_lie_role = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
        LyingHeadReplayTransport {
            anchor_id: committed_entry.anchor_id,
            suite,
            sk: sk_lie_role,
            claimed_trust_root_id: 1,
            claimed_role_id: 2,
            entry: committed_entry,
        },
        verifier,
        SeqNonce(AtomicU64::new(40)),
        1,
        2,
        1,
    )?;
    assert_eq!(
        acknowledge_checkpoint(&mut client_lie_role, cp2_same),
        Err(TrustAnchorError::Conflict { sequence: 2 })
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
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    let verifier = AnchorVerifier::new(policy, &pk_e1, &DeterministicAnchorCrypto);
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
        anchor_pin_scope: AnchorPinScope {
            trust_root_id: 1,
            role_id: 1,
        },
        signing_epoch_floor_store: &InMemorySigningEpochFloorStore::new(),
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
        anchor_pin_scope: AnchorPinScope {
            trust_root_id: 1,
            role_id: 1,
        },
        signing_epoch_floor_store: &InMemorySigningEpochFloorStore::new(),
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
            anchor_pin_scope: AnchorPinScope {
                trust_root_id: 1,
                role_id: 1
            },
            signing_epoch_floor_store: &InMemorySigningEpochFloorStore::new(),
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
            anchor_pin_scope: AnchorPinScope {
                trust_root_id: 1,
                role_id: 1
            },
            signing_epoch_floor_store: &InMemorySigningEpochFloorStore::new(),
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
            anchor_pin_scope: AnchorPinScope {
                trust_root_id: 1,
                role_id: 1
            },
            signing_epoch_floor_store: &InMemorySigningEpochFloorStore::new(),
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
            issued(&t1, n1),
            &AnchorPinScope {
                trust_root_id: 1,
                role_id: 1
            },
            &InMemorySigningEpochFloorStore::new()
        ),
        AnchorRead::Missing
    );
    assert_eq!(
        verifier.to_restore_anchor_read(RestoreAdmissionInput {
            anchor_pin_scope: AnchorPinScope {
                trust_root_id: 1,
                role_id: 1
            },
            signing_epoch_floor_store: &InMemorySigningEpochFloorStore::new(),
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
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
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
    let mut client_contended = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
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
        acknowledge_checkpoint(&mut client_contended, r1.to_floor_checkpoint()),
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
fn replay_prepass_nonce_replay_ahead_of_anchor_and_conflict_cleanup() -> Result<(), TrustAnchorError>
{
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
                vec![EpochTrustedKeys::new(1, pk.clone())],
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
    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    let counting_verifier = AnchorVerifier::new(policy, &pk_e1, &counting);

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
    let verifier = AnchorVerifier::new(policy, &pk_e1, &DeterministicAnchorCrypto);
    for replay in [
        RestoreReplayEvidence::NotProvided,
        RestoreReplayEvidence::Entries(&[]),
        RestoreReplayEvidence::Entries(entries.as_slice()),
    ] {
        let dec = verifier.evaluate_restore_admission(RestoreAdmissionInput {
            anchor_pin_scope: AnchorPinScope {
                trust_root_id: 1,
                role_id: 1,
            },
            signing_epoch_floor_store: &InMemorySigningEpochFloorStore::new(),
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
    let hard_anchor_id = auth.anchor_id();
    let mut t_bad_ack = ScriptedTransport::with_head_fn(
        move |tenant, nonce| {
            let (sk_h, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hard");
            sign_empty_head_for_key(suite, &sk_h, hard_anchor_id, tenant, nonce)
        },
        move || Ok(bad_ack_clone.clone()),
    );
    let mut coord_bad_ack = AnchorFirstCoordinator::new_with_test_nonce_provider(
        &mut t_bad_ack,
        verifier,
        SeqNonce(AtomicU64::new(0)),
    );
    assert!(matches!(
        coord_bad_ack.retry_pending_advance(&mut store, &t1),
        Err(CoordinatorError::Anchor(
            TrustAnchorError::VerificationFailed(_)
        ))
    ));
    assert!(store.floors.is_empty());

    let mut t_corrupt = ScriptedTransport::with_head_fn(
        move |tenant, nonce| {
            let (sk_h, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hard");
            sign_empty_head_for_key(suite, &sk_h, hard_anchor_id, tenant, nonce)
        },
        || {
            Err(AnchorTransportError::Protocol(
                TrustAnchorError::CorruptLog("broken"),
            ))
        },
    );
    let mut coord_corrupt = AnchorFirstCoordinator::new_with_test_nonce_provider(
        &mut t_corrupt,
        verifier,
        SeqNonce(AtomicU64::new(0)),
    );
    assert!(matches!(
        coord_corrupt.retry_pending_advance(&mut store, &t1),
        Err(CoordinatorError::Anchor(TrustAnchorError::CorruptLog(_)))
    ));

    // Conflict error with signed differing entry propagates clear_pending_intent failure cleanly.
    let mut conflict_e1 = entries[0].clone();
    conflict_e1.record.state_digest = Sha512Digest::from_bytes([0xfa; 64]);
    conflict_e1.checkpoint_digest = conflict_e1.record.checkpoint_digest()?;
    let (sk_hard, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hard");
    let conflict_subj =
        crate::codec::encode_checkpoint_subject(conflict_e1.anchor_id, &conflict_e1.record)?;
    conflict_e1.envelope = munio_custody::sign::sign_cosignature_envelope(
        SignatureDomain::FreshnessAnchor,
        suite,
        &conflict_subj,
        &sk_hard,
        &DeterministicAnchorCrypto,
    )
    .map_err(|_| TrustAnchorError::SigningFailed)?;
    let conflict_e1_head = conflict_e1.clone();
    let conflict_e1_clone = conflict_e1;
    let conflict_head_calls = AtomicUsize::new(0);
    let mut t_conflict = ScriptedTransport::with_head_fn(
        move |tenant, nonce| {
            let (sk_h, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hard");
            if conflict_head_calls
                .fetch_add(1, Ordering::Relaxed)
                .is_multiple_of(2)
            {
                sign_empty_head_for_key(suite, &sk_h, hard_anchor_id, tenant, nonce)
            } else {
                sign_anchored_head_for_entry(
                    suite,
                    &sk_h,
                    hard_anchor_id,
                    &conflict_e1_head,
                    nonce,
                    1,
                )
            }
        },
        || {
            Err(AnchorTransportError::Protocol(TrustAnchorError::Conflict {
                sequence: 1,
            }))
        },
    )
    .with_replay(move || Ok(vec![conflict_e1_clone.clone()]));
    store.fail_on_clear_pending = true;
    let mut coord_conflict = AnchorFirstCoordinator::new_with_test_nonce_provider(
        &mut t_conflict,
        verifier,
        SeqNonce(AtomicU64::new(0)),
    );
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
    let mut coord_replay = AnchorFirstCoordinator::new_with_test_nonce_provider(
        &mut t_count,
        verifier,
        FixedNonce([0xab; 32]),
    );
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
    let mut client_replay = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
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
        acknowledge_checkpoint(&mut client_replay, r1.to_floor_checkpoint()),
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
        anchor_pin_scope: AnchorPinScope {
            trust_root_id: 1,
            role_id: 1,
        },
        signing_epoch_floor_store: &InMemorySigningEpochFloorStore::new(),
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
        anchor_pin_scope: AnchorPinScope {
            trust_root_id: 1,
            role_id: 1,
        },
        signing_epoch_floor_store: &InMemorySigningEpochFloorStore::new(),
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
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    let verifier = AnchorVerifier::new(policy, &pk_e1, &DeterministicAnchorCrypto);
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
    let pinned_verifier = AnchorVerifier::new(
        policy.with_expected_anchor_id(auth.anchor_id()),
        &pk_e1,
        &DeterministicAnchorCrypto,
    );
    let reconstructed_client = VerifiedFreshnessAnchorClient::new(
        replay_transport,
        pinned_verifier,
        OsRngNonceProvider,
        Arc::new(InMemorySigningEpochFloorStore::new()),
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
        AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut t_zero,
            verifier,
            SeqNonce(AtomicU64::new(0))
        )
        .with_max_tracked_nonces(0),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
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
    let mut coord_cap = AnchorFirstCoordinator::new_with_test_nonce_provider(
        &mut t_cap,
        verifier,
        SeqNonce(AtomicU64::new(0)),
    )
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
    let cli_cap = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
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
    let cli_dup_at_cap = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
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
        let mut coord_guard = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut t_guard,
            verifier,
            SeqNonce(AtomicU64::new(0)),
        );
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
    let ch_anchor_id = auth.anchor_id();
    let mut t_spoof_empty = ScriptedTransport::with_head_fn(
        move |tenant, nonce| {
            let (sk_ch, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ch");
            sign_empty_head_for_key(suite, &sk_ch, ch_anchor_id, tenant, nonce)
        },
        || {
            Err(AnchorTransportError::Protocol(TrustAnchorError::Conflict {
                sequence: 1,
            }))
        },
    );
    assert!(matches!(
        AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut t_spoof_empty,
            verifier,
            SeqNonce(AtomicU64::new(0))
        )
        .retry_pending_advance(&mut spoof_store, &t1),
        Err(CoordinatorError::Anchor(
            TrustAnchorError::VerificationFailed(_)
        ))
    ));
    assert!(spoof_store.pending.contains_key(&t1));

    // 4b. Replay returning OUR OWN matching record on Conflict -> contradicted, pending preserved.
    let same_e1 = real_e1.clone();
    let mut t_spoof_same = ScriptedTransport::with_head_fn(
        move |tenant, nonce| {
            let (sk_ch, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ch");
            sign_empty_head_for_key(suite, &sk_ch, ch_anchor_id, tenant, nonce)
        },
        || {
            Err(AnchorTransportError::Protocol(TrustAnchorError::Conflict {
                sequence: 1,
            }))
        },
    )
    .with_replay(move || Ok(vec![same_e1.clone()]));
    assert!(matches!(
        AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut t_spoof_same,
            verifier,
            SeqNonce(AtomicU64::new(0))
        )
        .retry_pending_advance(&mut spoof_store, &t1),
        Err(CoordinatorError::Anchor(
            TrustAnchorError::VerificationFailed(_)
        ))
    ));
    assert!(spoof_store.pending.contains_key(&t1));

    // 4c. Replay returning tampered signature on Conflict -> error, pending preserved.
    let mut bad_sig_e1 = real_e1.clone();
    bad_sig_e1.envelope.components[0].signature[0] ^= 0xff;
    let mut t_spoof_sig = ScriptedTransport::with_head_fn(
        move |tenant, nonce| {
            let (sk_ch, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ch");
            sign_empty_head_for_key(suite, &sk_ch, ch_anchor_id, tenant, nonce)
        },
        || {
            Err(AnchorTransportError::Protocol(TrustAnchorError::Conflict {
                sequence: 1,
            }))
        },
    )
    .with_replay(move || Ok(vec![bad_sig_e1.clone()]));
    assert!(matches!(
        AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut t_spoof_sig,
            verifier,
            SeqNonce(AtomicU64::new(0))
        )
        .retry_pending_advance(&mut spoof_store, &t1),
        Err(CoordinatorError::Anchor(
            TrustAnchorError::VerificationFailed(_)
        ))
    ));
    assert!(spoof_store.pending.contains_key(&t1));

    // 4d. Replay returning wrong sequence on Conflict -> error, pending preserved.
    let mut wrong_seq_e1 = real_e1;
    wrong_seq_e1.record.sequence = 2;
    let mut t_spoof_seq = ScriptedTransport::with_head_fn(
        move |tenant, nonce| {
            let (sk_ch, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ch");
            sign_empty_head_for_key(suite, &sk_ch, ch_anchor_id, tenant, nonce)
        },
        || {
            Err(AnchorTransportError::Protocol(TrustAnchorError::Conflict {
                sequence: 1,
            }))
        },
    )
    .with_replay(move || Ok(vec![wrong_seq_e1.clone()]));
    assert!(matches!(
        AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut t_spoof_seq,
            verifier,
            SeqNonce(AtomicU64::new(0))
        )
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
                vec![EpochTrustedKeys::new(1, pk_fl.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let pk_fl_e1 = [EpochTrustedKeys::new(1, pk_fl.clone())];
    let fl_verifier = AnchorVerifier::new(
        policy.with_expected_anchor_id(auth_fl.anchor_id()),
        &pk_fl_e1,
        &DeterministicAnchorCrypto,
    );
    let mut fl_client = VerifiedFreshnessAnchorClient::new(
        auth_fl,
        fl_verifier,
        OsRngNonceProvider,
        Arc::new(InMemorySigningEpochFloorStore::new()),
        1,
        1,
        1,
    )?
    .with_genesis_floors(FloorVector {
        trust_floor: 5,
        revocation_epoch: 3,
        profile_epoch: 2,
        recovery_generation: 1,
    });
    acknowledge_checkpoint(
        &mut fl_client,
        FloorCheckpoint {
            tenant_id: t1.clone(),
            epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x31; 64]),
        },
    )?;
    // Successor acknowledge carries genesis revocation/profile/recovery floors forward.
    acknowledge_checkpoint(
        &mut fl_client,
        FloorCheckpoint {
            tenant_id: t1.clone(),
            epoch: 2,
            state_digest: Sha512Digest::from_bytes([0x32; 64]),
        },
    )?;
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
    assert_eq!(explicit_ack.sequence(), 3);
    assert_eq!(
        explicit_ack.checkpoint_digest(),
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

    // Uncompacted head (`earliest_retained_sequence = 1`): any compaction claim fails closed.
    for bad_earliest in [0, 1, 3, 4] {
        assert_eq!(
            verifier.to_restore_anchor_read(RestoreAdmissionInput {
                anchor_pin_scope: AnchorPinScope {
                    trust_root_id: 1,
                    role_id: 1
                },
                signing_epoch_floor_store: &InMemorySigningEpochFloorStore::new(),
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
        let mut local_live = InMemoryIntentStore::default();
        let mut coord_live =
            AnchorFirstCoordinator::new(&mut auth, pinned_verifier, OsRngNonceProvider)?;
        assert_eq!(
            coord_live.evaluate_restore_admission_live(&mut local_live, &t1, &t1, 1, &d1, 1),
            Ok(RestoreDecision::ReplayRequired)
        );
        assert_eq!(
            coord_live.evaluate_restore_admission_live(&mut local_live, &t1, &t1, 3, &d3, 3),
            Ok(RestoreDecision::Admit)
        );
        assert_eq!(
            coord_live.evaluate_restore_admission_live(&mut local_live, &t1, &t1, 5, &d3, 3),
            Ok(RestoreDecision::AheadOfAnchor)
        );
        assert_eq!(
            coord_live.evaluate_restore_admission_live(&mut local_live, &t1, &t1, 0, &d1, 0),
            Ok(RestoreDecision::Refused)
        );
    }
    // Compact log to retain only sequence 3 -> signed head carries earliest_retained = 3.
    assert_eq!(auth.compact_tenant_log(&t1, 1)?, 2);
    let head3_compacted = auth.read_fresh_head(&t1, n_live)?;
    assert_eq!(
        verifier.to_restore_anchor_read(RestoreAdmissionInput {
            anchor_pin_scope: AnchorPinScope {
                trust_root_id: 1,
                role_id: 1
            },
            signing_epoch_floor_store: &InMemorySigningEpochFloorStore::new(),
            challenge: issued(&t1, n_live),
            backup_tenant: &t1,
            backup_epoch: 1,
            backup_digest: &d1,
            local_epoch: 1,
            head_result: Ok(head3_compacted.clone()),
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
    for bad_earliest in [0, 1, 2, 4] {
        assert_eq!(
            verifier.to_restore_anchor_read(RestoreAdmissionInput {
                anchor_pin_scope: AnchorPinScope {
                    trust_root_id: 1,
                    role_id: 1
                },
                signing_epoch_floor_store: &InMemorySigningEpochFloorStore::new(),
                challenge: issued(&t1, n_live),
                backup_tenant: &t1,
                backup_epoch: 1,
                backup_digest: &d1,
                local_epoch: 1,
                head_result: Ok(head3_compacted.clone()),
                replay_evidence: RestoreReplayEvidence::Compacted {
                    earliest_retained: bad_earliest,
                },
            }),
            RestoreAnchorRead::Unverifiable
        );
    }
    let live_client = VerifiedFreshnessAnchorClient::new(
        auth,
        pinned_verifier,
        OsRngNonceProvider,
        Arc::new(InMemorySigningEpochFloorStore::new()),
        1,
        1,
        1,
    )?;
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
fn evaluate_restore_admission_live_and_acknowledge_edge_branches() -> Result<(), TrustAnchorError> {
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

        fn read_rollover_marker(
            &self,
            _tenant_id: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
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
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    let verifier = AnchorVerifier::new(policy, &pk_e1, &DeterministicAnchorCrypto);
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
        let mut local = InMemoryIntentStore::default();
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut tr,
            verifier,
            SingleNonce(fixed_nonce),
        );
        assert_eq!(
            coord.evaluate_restore_admission_live(&mut local, &t1, &t1, 1, &d1, 1),
            Ok(RestoreDecision::Refused)
        );
    }

    // 2. Empty head, stale nonce head, and tampered head all refuse restore admission.
    for bad_head in [head_empty, head_stale, head_tampered] {
        let mut tr = ScriptedLiveTransport {
            head: Ok(bad_head),
            replay: Ok(valid_entries.clone()),
            ack: Ok(ack1.clone()),
        };
        let mut local = InMemoryIntentStore::default();
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut tr,
            verifier,
            SingleNonce(fixed_nonce),
        );
        assert_eq!(
            coord.evaluate_restore_admission_live(&mut local, &t1, &t1, 1, &d1, 1),
            Ok(RestoreDecision::Refused)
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
        let mut local = InMemoryIntentStore::default();
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut tr,
            verifier,
            SingleNonce(fixed_nonce),
        );
        assert_eq!(
            coord.evaluate_restore_admission_live(&mut local, &t1, &t1, 1, &d1, 1),
            Ok(RestoreDecision::Refused)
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
        AnchorChallengeIssuer::new_with_test_nonce_provider(SingleNonce(fixed_nonce))
            .issue(t1.clone())
    };
    assert_eq!(
        verifier.build_restore_anchor_read_from_transport(
            &exact_head_tr,
            issue_fixed()?,
            2,
            &mut |_| Ok(()),
        ),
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
        verifier.build_restore_anchor_read_from_transport(
            &exact_head_tr,
            issue_fixed()?,
            0,
            &mut |_| Ok(()),
        ),
        RestoreAnchorRead::AssertedFreshVerified {
            tenant_id: t1.clone(),
            anchor_epoch: 2,
            anchor_digest: d2,
            replay_chain: AssertedReplayChain::Incomplete,
        }
    );
    assert_eq!(
        verifier.build_restore_anchor_read_from_transport(
            &exact_head_tr,
            issue_fixed()?,
            3,
            &mut |_| Ok(()),
        ),
        RestoreAnchorRead::AssertedFreshVerified {
            tenant_id: t1.clone(),
            anchor_epoch: 2,
            anchor_digest: d2,
            replay_chain: AssertedReplayChain::Incomplete,
        }
    );
    // Valid compaction (backup_epoch=1 < earliest_retained=2 == signed head earliest_retained <= latest_sequence=2) -> Incomplete.
    let _ = auth.compact_tenant_log(&t1, 1)?;
    let head_compacted = auth.read_fresh_head(&t1, fixed_nonce)?;
    let valid_compacted_tr = ScriptedLiveTransport {
        head: Ok(head_compacted),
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
            &mut |_| Ok(()),
        ),
        RestoreAnchorRead::AssertedFreshVerified {
            tenant_id: t1.clone(),
            anchor_epoch: 2,
            anchor_digest: d2,
            replay_chain: AssertedReplayChain::Incomplete,
        }
    );
    // Contradictory or forged compaction bounds against uncompacted head (earliest_retained=1) -> Unverifiable.
    for bad_earliest in [0u64, 1, 2, 3] {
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
                &mut |_| Ok(()),
            ),
            RestoreAnchorRead::Unverifiable,
            "expected Unverifiable for earliest_retained={bad_earliest}"
        );
    }

    // 3c. verify_signed_conflict independently rejects mismatched sequence (same tenant) AND
    //     mismatched tenant (same sequence) while linking to the verified fresh head.
    let r_t2_seq1 = AnchoredFloorRecord {
        tenant_id: t2.clone(),
        ..r1.clone()
    };
    let _ = auth.append_checkpoint(r_t2_seq1)?;
    let t2_entry_seq1 = auth.replay_from(&t2, 1)?[0].clone();
    for (mismatched_chain, expected_err) in [
        (
            vec![valid_entries[1].clone(), valid_entries[1].clone()],
            TrustAnchorError::ChainBroken { sequence: 2 },
        ),
        (
            vec![t2_entry_seq1, valid_entries[1].clone()],
            TrustAnchorError::TenantMismatch,
        ),
    ] {
        let mut tr = ScriptedLiveTransport {
            head: Ok(head_ok.clone()),
            replay: Ok(mismatched_chain),
            ack: Ok(ack1.clone()),
        };
        let mut local = InMemoryIntentStore::default();
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut tr,
            verifier,
            SingleNonce(fixed_nonce),
        );
        assert_eq!(
            coord.verify_signed_conflict(&mut local, &r1, Some(auth.anchor_id())),
            Err(CoordinatorError::Anchor(expected_err))
        );
    }

    // 4. VerifiedFreshnessAnchorClient::acknowledge_record returns CoordinateMismatch when the
    //    anchor signs an ack for a different coordinate (seq 2 returned for seq 1 request).
    let pinned_verifier = AnchorVerifier {
        policy: verifier.policy.with_expected_anchor_id(auth.anchor_id()),
        ..verifier
    };
    let mut mismatch_client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
        ScriptedLiveTransport {
            head: Ok(head_ok.clone()),
            replay: Ok(valid_entries.clone()),
            ack: Ok(ack2.clone()),
        },
        pinned_verifier,
        SingleNonce(fixed_nonce),
        1,
        1,
        1,
    )?;
    assert_eq!(
        mismatch_client.acknowledge_record(r1.clone()),
        Err(TrustAnchorError::CoordinateMismatch)
    );

    // 5. Historical FreshnessAnchor::acknowledge (< head) for an already-committed candidate
    //    preserves uncertainty (`AnchorAckState::uncertain`), while a non-committed candidate
    //    disproven by authenticated history fails closed with SequenceRegression, and duplicate
    //    acknowledge at head (== head) fails closed with CorruptLog when replay returns empty
    //    entries or a mismatched sequence.
    let mut stale_client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
        ScriptedLiveTransport {
            head: Ok(head_ok.clone()),
            replay: Ok(valid_entries.clone()),
            ack: Ok(ack1.clone()),
        },
        verifier,
        SingleNonce(fixed_nonce),
        1,
        1,
        1,
    )?;
    assert_eq!(
        acknowledge_checkpoint(
            &mut stale_client,
            FloorCheckpoint {
                tenant_id: t1.clone(),
                epoch: 1,
                state_digest: r1.state_digest,
            }
        ),
        Ok(AnchorAckState::uncertain())
    );
    for (bad_replay, expected_err) in [
        (
            vec![],
            TrustAnchorError::CorruptLog("replay omitted attested current head checkpoint"),
        ),
        (
            vec![valid_entries[0].clone()],
            TrustAnchorError::CorruptLog(
                "replay head entry disagrees with attested current head checkpoint",
            ),
        ),
    ] {
        let mut dup_client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
            ScriptedLiveTransport {
                head: Ok(head_ok.clone()),
                replay: Ok(bad_replay),
                ack: Ok(ack2.clone()),
            },
            verifier,
            SingleNonce(fixed_nonce),
            1,
            1,
            1,
        )?;
        assert_eq!(
            acknowledge_checkpoint(
                &mut dup_client,
                FloorCheckpoint {
                    tenant_id: t1.clone(),
                    epoch: 2,
                    state_digest: r2.state_digest,
                }
            ),
            Err(expected_err)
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
    let hwm_store = Arc::new(crate::authority::InMemoryHighWaterStore::new());
    let mut auth = FileAnchorAuthority::open(
        dir.path().join("anchor"),
        AnchorAuthorityConfig::new(suite, sk)
            .with_high_water_store(
                Arc::clone(&hwm_store) as Arc<dyn crate::authority::TenantHighWaterStore>
            )
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    let verifier = AnchorVerifier::new(policy, &pk_e1, &DeterministicAnchorCrypto);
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
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut auth,
            verifier,
            SeqNonce(AtomicU64::new(0)),
        );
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
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut auth,
            verifier,
            SeqNonce(AtomicU64::new(10)),
        );
        assert_eq!(
            coord.advance_floor(&mut store, r1.clone()),
            Ok(AdvanceOutcome::Committed)
        );
    }

    // 2. Pre-intent prev_checkpoint_digest mismatch on anchored head fails closed WITHOUT
    //    persisting a pending intent.
    let r2_bad_prev = make_rec(2, 0x22, Sha512Digest::from_bytes([0xdd; 64]));
    {
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut auth,
            verifier,
            SeqNonce(AtomicU64::new(20)),
        );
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
        fn read_rollover_marker(
            &self,
            _tenant_id: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            Err(AnchorTransportError::Unavailable(String::from("down")))
        }
    }
    let mut down = UnavailableTransport;
    {
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut down,
            verifier,
            SeqNonce(AtomicU64::new(30)),
        );
        assert_eq!(
            coord.advance_floor(&mut store, r2_bad_prev),
            Ok(AdvanceOutcome::Pending)
        );
    }
    assert!(store.pending.contains_key(&t1));
    {
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut auth,
            verifier,
            SeqNonce(AtomicU64::new(40)),
        );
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
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut auth,
            verifier,
            SeqNonce(AtomicU64::new(50)),
        );
        assert_eq!(
            coord.advance_floor(&mut store, r2.clone()),
            Ok(AdvanceOutcome::Committed)
        );
    }

    // Scripted wrapper that injects specific append errors while delegating head/replay to
    // `auth` (with optional first-head override to simulate concurrent anchor advance races
    // between pre-append head verification and post-rejection resolution).
    struct RejectingAppendTransport<'a, S: SignatureSigner> {
        auth: &'a FileAnchorAuthority<S>,
        first_head_auth: Option<&'a FileAnchorAuthority<S>>,
        append_err: TrustAnchorError,
        fail_head_on_call: Option<usize>,
        head_calls: AtomicUsize,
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
            let call = self.head_calls.fetch_add(1, Ordering::Relaxed);
            if self.fail_head_on_call == Some(call) {
                return Err(AnchorTransportError::Unavailable(String::from("head down")));
            }
            let source = if call == 0 {
                self.first_head_auth.unwrap_or(self.auth)
            } else {
                self.auth
            };
            source
                .read_fresh_head(tenant_id, nonce)
                .map_err(map_authority_error)
        }
        fn read_rollover_marker(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            self.auth
                .read_rollover_marker(tenant_id)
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

    // Snapshot the same anchor identity at seq=2 (same anchor_id and signing key) to simulate
    // a concurrent peer advancing the anchor from seq=2 to seq=3 between pre-append head check
    // and rejection resolution.
    let src_anchor_dir = dir.path().join("anchor");
    let dst_anchor_dir = dir.path().join("anchor-at-2");
    let dst_root = crate::fs_guard::TrustedDirHandle::open_or_create_dir(&dst_anchor_dir)?;
    let kind_bytes = std::fs::read(src_anchor_dir.join(crate::fs_guard::TRUST_ANCHOR_KIND_FILE))
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
    dst_root.atomic_write_child(crate::fs_guard::TRUST_ANCHOR_KIND_FILE, &kind_bytes)?;
    dst_root.atomic_write_child(".munio-anchor.lock", b"")?;
    let anchor_id_bytes = std::fs::read(src_anchor_dir.join(".munio-anchor-id"))
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
    dst_root.atomic_write_child(".munio-anchor-id", &anchor_id_bytes)?;
    let hwm_id_bytes = std::fs::read(src_anchor_dir.join(".munio-anchor-hwm-id"))
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
    dst_root.atomic_write_child(".munio-anchor-hwm-id", &hwm_id_bytes)?;
    let dst_tenants = dst_root.open_or_create_subdir("tenants")?;
    let tenant_log_name = format!("{}.anchor.log", t1.as_str());
    let log_bytes = std::fs::read(src_anchor_dir.join("tenants").join(&tenant_log_name))
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
    dst_tenants.atomic_write_child(&tenant_log_name, &log_bytes)?;
    drop(dst_tenants);
    drop(dst_root);
    let hwm_at_2 = Arc::new(
        crate::authority::InMemoryHighWaterStore::with_store_id_and_owner(
            crate::authority::TenantHighWaterStore::store_id(hwm_store.as_ref()),
            auth.anchor_id(),
        ),
    );
    if let Some(hw) = crate::authority::TenantHighWaterStore::load(hwm_store.as_ref(), &t1)? {
        crate::authority::TenantHighWaterStore::record(hwm_at_2.as_ref(), &t1, hw)?;
    }
    let (sk_pre, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "rej");
    let auth_at_2 = FileAnchorAuthority::open(
        dst_anchor_dir,
        AnchorAuthorityConfig::new(suite, sk_pre)
            .with_high_water_store(hwm_at_2)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    assert_eq!(auth_at_2.anchor_id(), auth.anchor_id());

    // 4. SequenceJump (head=2 < pending seq=3) does NOT prove non-commit (anchor head could be
    //    stale/lagging behind a concurrent writer) -> pending intent MUST remain retained!
    let r3 = make_rec(3, 0x33, d2);
    let p3 = r3.to_pending_advance()?;
    store.pending.insert(t1.clone(), (r3.clone(), p3.clone()));
    {
        let mut tr = RejectingAppendTransport {
            auth: &auth,
            first_head_auth: None,
            append_err: TrustAnchorError::SequenceJump {
                expected: 2,
                candidate: 3,
            },
            fail_head_on_call: None,
            head_calls: AtomicUsize::new(0),
        };
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut tr,
            verifier,
            SeqNonce(AtomicU64::new(60)),
        );
        assert_eq!(
            coord.retry_pending_advance(&mut store, &t1),
            Err(CoordinatorError::Anchor(TrustAnchorError::SequenceJump {
                expected: 2,
                candidate: 3
            }))
        );
    }
    assert!(store.pending.contains_key(&t1));
    store.pending.remove(&t1);

    // 5. Stale pending intent below the current anchor head (seq=2 < head=3):
    //    (a) Steady-state retry reads a fresh head first and rejects with SequenceRegression
    //        without reporting Committed or mutating the local floor (even when the pending
    //        record had originally committed at seq=2!).
    let _ack3 = auth.append_checkpoint(r3.clone())?;
    let mut stale_committed_store = InMemoryIntentStore::default();
    stale_committed_store
        .floors
        .insert(t1.clone(), r1.to_floor_checkpoint());
    let p2 = r2.to_pending_advance()?;
    stale_committed_store
        .pending
        .insert(t1.clone(), (r2.clone(), p2.clone()));
    {
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut auth,
            verifier,
            SeqNonce(AtomicU64::new(65)),
        );
        assert_eq!(
            coord.retry_pending_advance(&mut stale_committed_store, &t1),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::SequenceRegression {
                    current: 3,
                    candidate: 2
                }
            ))
        );
    }
    assert!(stale_committed_store.pending.contains_key(&t1));
    assert_eq!(
        stale_committed_store.floors.get(&t1),
        Some(&r1.to_floor_checkpoint())
    );

    //    (b) Concurrent advance race (pre-append head saw seq=2, anchor advanced to seq=3
    //        before append): a diverging pending record at seq=2 is proven non-committed via
    //        authenticated replay -> AnchorRejectedCleared and intent cleared.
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
            first_head_auth: Some(&auth_at_2),
            append_err: TrustAnchorError::SequenceRegression {
                current: 3,
                candidate: 2,
            },
            fail_head_on_call: None,
            head_calls: AtomicUsize::new(0),
        };
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut tr,
            verifier,
            SeqNonce(AtomicU64::new(70)),
        );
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

    // 6. Concurrent advance race when the exact pending record had committed at seq=2 but the
    //    anchor already moved on to seq=3: rejection resolution MUST NOT return Committed
    //    behind the head -> returns SequenceRegression and retains intent for superseded
    //    recovery.
    let mut converge_store = InMemoryIntentStore::default();
    converge_store
        .floors
        .insert(t1.clone(), r1.to_floor_checkpoint());
    converge_store.pending.insert(t1.clone(), (r2.clone(), p2));
    {
        let mut tr = RejectingAppendTransport {
            auth: &auth,
            first_head_auth: Some(&auth_at_2),
            append_err: TrustAnchorError::SequenceRegression {
                current: 3,
                candidate: 2,
            },
            fail_head_on_call: None,
            head_calls: AtomicUsize::new(0),
        };
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut tr,
            verifier,
            SeqNonce(AtomicU64::new(80)),
        );
        assert_eq!(
            coord.retry_pending_advance(&mut converge_store, &t1),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::SequenceRegression {
                    current: 3,
                    candidate: 2
                }
            ))
        );
    }
    assert!(converge_store.pending.contains_key(&t1));
    assert_eq!(
        converge_store.floors.get(&t1),
        Some(&r1.to_floor_checkpoint())
    );

    // 7. Unavailable head evidence:
    //    (a) Initial fresh-head read unavailable -> Pending, intent retained.
    let mut unavail_store = InMemoryIntentStore::default();
    unavail_store
        .floors
        .insert(t1.clone(), r2.to_floor_checkpoint());
    unavail_store
        .pending
        .insert(t1.clone(), (r3.clone(), p3.clone()));
    {
        let mut tr = RejectingAppendTransport {
            auth: &auth,
            first_head_auth: None,
            append_err: TrustAnchorError::ChainBroken { sequence: 3 },
            fail_head_on_call: Some(0),
            head_calls: AtomicUsize::new(0),
        };
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut tr,
            verifier,
            SeqNonce(AtomicU64::new(85)),
        );
        assert_eq!(
            coord.retry_pending_advance(&mut unavail_store, &t1),
            Ok(Some(AdvanceOutcome::Pending))
        );
    }
    assert!(unavail_store.pending.contains_key(&t1));

    //    (b) Pre-append fresh-head read succeeds, rejection-resolution head read unavailable
    //        -> error propagated, pending intent RETAINED.
    {
        let mut tr = RejectingAppendTransport {
            auth: &auth,
            first_head_auth: None,
            append_err: TrustAnchorError::ChainBroken { sequence: 3 },
            fail_head_on_call: Some(1),
            head_calls: AtomicUsize::new(0),
        };
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut tr,
            verifier,
            SeqNonce(AtomicU64::new(90)),
        );
        assert_eq!(
            coord.retry_pending_advance(&mut unavail_store, &t1),
            Err(CoordinatorError::Anchor(TrustAnchorError::ChainBroken {
                sequence: 3
            }))
        );
    }
    assert!(unavail_store.pending.contains_key(&t1));

    // 8. HistoryCompacted during concurrent advance when history IS compacted past pending
    //    seq=1 -> pending intent MUST be retained (cannot establish non-commitment).
    let (sk_at1, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "rej");
    let mut auth_at_1 = FileAnchorAuthority::open(
        dir.path().join("anchor-at-1"),
        AnchorAuthorityConfig::new(suite, sk_at1)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let _ = auth_at_1.append_checkpoint(r1.clone())?;
    let _marker = auth.compact_tenant_log(&t1, 1)?;
    let mut compacted_store = InMemoryIntentStore::default();
    let p1 = r1.to_pending_advance()?;
    compacted_store.pending.insert(t1.clone(), (r1, p1));
    {
        let mut tr = RejectingAppendTransport {
            auth: &auth,
            first_head_auth: Some(&auth_at_1),
            append_err: TrustAnchorError::HistoryCompacted {
                earliest_retained: 3,
                requested: 1,
            },
            fail_head_on_call: None,
            head_calls: AtomicUsize::new(0),
        };
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut tr,
            verifier,
            SeqNonce(AtomicU64::new(100)),
        );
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
    // 9. HistoryCompacted rejection over an Empty fresh head does NOT prove non-commit
    //    (the transport could have returned a forged rejection against a stale/empty view)
    //    -> pending intent MUST remain retained!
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
            first_head_auth: None,
            append_err: TrustAnchorError::HistoryCompacted {
                earliest_retained: 2,
                requested: 1,
            },
            fail_head_on_call: None,
            head_calls: AtomicUsize::new(0),
        };
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut tr,
            verifier,
            SeqNonce(AtomicU64::new(110)),
        );
        assert_eq!(
            coord.retry_pending_advance(&mut empty_head_store, &t2),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::HistoryCompacted {
                    earliest_retained: 2,
                    requested: 1
                }
            ))
        );
    }
    assert!(empty_head_store.pending.contains_key(&t2));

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
                vec![EpochTrustedKeys::new(1, pk.clone())],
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
    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    let base_verifier = AnchorVerifier::new(policy, &pk_e1, &counting);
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
        bounded_verifier.verify_fresh_head(
            &oversized_head,
            issued(&t1, nonce),
            &AnchorPinScope {
                trust_root_id: 1,
                role_id: 1
            },
            &InMemorySigningEpochFloorStore::new()
        ),
        Err(TrustAnchorError::CapacityExceeded(
            "canonical subject exceeds maximum byte size"
        ))
    );
    assert_eq!(counting.calls.load(Ordering::Relaxed), 0);

    // 2. verify_replay_chain rejects span > max_replay_entries BEFORE signature verification.
    assert_eq!(
        bounded_verifier.verify_replay_chain(&t1, &entries, 1, 3, &last_digest),
        Err(TrustAnchorError::ReplaySpanExceedsLimit {
            required_span: 3,
            max_replay_entries: 2,
        })
    );
    assert_eq!(counting.calls.load(Ordering::Relaxed), 0);

    // 3. to_restore_anchor_read maps span > max_replay_entries to Incomplete (only head verified).
    let read_offline = bounded_verifier.to_restore_anchor_read(RestoreAdmissionInput {
        anchor_pin_scope: AnchorPinScope {
            trust_root_id: 1,
            role_id: 1,
        },
        signing_epoch_floor_store: &InMemorySigningEpochFloorStore::new(),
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
        fn read_rollover_marker(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            self.auth
                .read_rollover_marker(tenant_id)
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
        &mut |_| Ok(()),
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
            &mut |_| Ok(()),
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
        &mut |_| Ok(()),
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
        bounded_verifier.verify_fresh_head(
            &exact_max_head,
            issued(&t1, nonce),
            &AnchorPinScope {
                trust_root_id: 1,
                role_id: 1
            },
            &InMemorySigningEpochFloorStore::new()
        ),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    // 6. Asymmetric verify_replay_chain bounds: either expected_len > max OR entries.len() > max
    //    must fail with ReplaySpanExceedsLimit (not ChainBroken).
    assert_eq!(
        bounded_verifier.verify_replay_chain(&t1, &entries, 3, 3, &last_digest),
        Err(TrustAnchorError::ReplaySpanExceedsLimit {
            required_span: 3,
            max_replay_entries: 2,
        })
    );
    assert_eq!(
        bounded_verifier.verify_replay_chain(&t1, &entries[..1], 1, 3, &last_digest),
        Err(TrustAnchorError::ReplaySpanExceedsLimit {
            required_span: 3,
            max_replay_entries: 2,
        })
    );

    // 7. backup_epoch == 0 with RestoreReplayEvidence::Entries maps uniformly with the live
    //    transport path to AssertedFreshVerified { replay_chain: Incomplete }, and
    //    restore_admission fails closed as Refused.
    let zero_backup_read = bounded_verifier.to_restore_anchor_read(RestoreAdmissionInput {
        anchor_pin_scope: AnchorPinScope {
            trust_root_id: 1,
            role_id: 1,
        },
        signing_epoch_floor_store: &InMemorySigningEpochFloorStore::new(),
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
fn coordinator_idempotent_at_head_and_rejection_resolution_edges() -> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-client-coord-edges")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "ce-gov");
    let policy = test_hybrid_policy(&gov);
    let (_, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ce");
    let make_auth =
        |sub: &str| -> Result<FileAnchorAuthority<DeterministicAnchorCrypto>, TrustAnchorError> {
            let (sk_local, pk_local) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ce");
            FileAnchorAuthority::open(
                dir.path().join(sub),
                AnchorAuthorityConfig::new(suite, sk_local)
                    .with_ephemeral_in_memory_high_water_store()
                    .with_excluded_governance_keys(gov.clone())
                    .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                        vec![EpochTrustedKeys::new(1, pk_local)],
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
    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    let verifier = AnchorVerifier::new(policy, &pk_e1, &DeterministicAnchorCrypto);

    let store_at_r1 = || {
        let mut s = InMemoryIntentStore::default();
        s.floors.insert(t1.clone(), r1.to_floor_checkpoint());
        s
    };

    // 1. advance_floor idempotently catches up when record.sequence == latest_sequence
    //    (prev_checkpoint_digest == d1 != latest_checkpoint_digest).
    let mut catchup_store = store_at_r1();
    {
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut auth,
            verifier,
            SeqNonce(AtomicU64::new(1)),
        );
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
        fn read_rollover_marker(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            self.auth
                .read_rollover_marker(tenant_id)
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
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut tr,
            verifier,
            SeqNonce(AtomicU64::new(10)),
        );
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
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut tr,
            verifier,
            SeqNonce(AtomicU64::new(20)),
        );
        assert_eq!(
            coord.retry_pending_advance(&mut diverged_at_head, &t1),
            Err(CoordinatorError::AnchorRejectedCleared(
                TrustAnchorError::ChainBroken { sequence: 2 }
            ))
        );
    }
    assert!(!diverged_at_head.pending.contains_key(&t1));

    // 4. Replay entry with wrong tenant_id at latest_sequence (seq=2 == 2)
    //    -> Unresolved (pending retained; must not fall through to ProvenNotCommitted).
    let mut bad_tenant_replay = store_at_r1();
    bad_tenant_replay
        .pending
        .insert(t1.clone(), (r2.clone(), p2.clone()));
    {
        let mut tr = CustomRejectTransport {
            auth: &auth,
            append_err: TrustAnchorError::ChainBroken { sequence: 2 },
            replay: ReplayOverride::Return(vec![wrong_tenant_r1_entries[0].clone()]),
        };
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut tr,
            verifier,
            SeqNonce(AtomicU64::new(30)),
        );
        assert_eq!(
            coord.retry_pending_advance(&mut bad_tenant_replay, &t1),
            Err(CoordinatorError::Anchor(TrustAnchorError::ChainBroken {
                sequence: 2
            }))
        );
    }
    assert!(bad_tenant_replay.pending.contains_key(&t1));

    // 5. Replay entry with same tenant_id but wrong sequence (seq=1 when pending is seq=2)
    //    -> Unresolved (pending retained; must not fall through to ProvenNotCommitted).
    let mut bad_seq_replay = store_at_r1();
    bad_seq_replay
        .pending
        .insert(t1.clone(), (r2.clone(), p2.clone()));
    {
        let mut tr = CustomRejectTransport {
            auth: &auth,
            append_err: TrustAnchorError::ChainBroken { sequence: 2 },
            replay: ReplayOverride::Return(vec![entries_t1[0].clone()]),
        };
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut tr,
            verifier,
            SeqNonce(AtomicU64::new(40)),
        );
        assert_eq!(
            coord.retry_pending_advance(&mut bad_seq_replay, &t1),
            Err(CoordinatorError::Anchor(TrustAnchorError::ChainBroken {
                sequence: 2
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
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut tr,
            verifier,
            SeqNonce(AtomicU64::new(50)),
        );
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
                vec![EpochTrustedKeys::new(1, pk.clone())],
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
    let policy = test_hybrid_policy(&gov).with_expected_anchor_id(auth.anchor_id());
    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    let verifier = AnchorVerifier::new(policy, &pk_e1, &DeterministicAnchorCrypto);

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
        fn read_rollover_marker(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            self.auth
                .read_rollover_marker(tenant_id)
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
            Arc::new(InMemorySigningEpochFloorStore::new()),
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
        Arc::new(InMemorySigningEpochFloorStore::new()),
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
                assert_eq!(cp.checkpoint().epoch, 1);
                successes += 1;
            }
            Ok(None) => return Err(TrustAnchorError::InvalidInput("expected checkpoint")),
            Err(TrustAnchorError::Io(_)) => transient_errs += 1,
            Err(other) => return Err(other),
        }
    }
    assert_eq!(successes, 6);
    assert_eq!(transient_errs, 6);

    // 2. Non-CSPRNG test constructors ALWAYS enforce strict lifetime quota, whereas all
    //    vetted CSPRNG constructors (`new` / `with_os_rng`) default to bounded sliding-window
    //    deduplication so long-lived clients never stall on `NonceQuotaExhausted`, while still
    //    supporting explicit rotation via `rotate_csprng_nonce_tracker`.
    let strict_non_csprng = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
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
        Arc::new(InMemorySigningEpochFloorStore::new()),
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
    // CSPRNG `new(...)` defaults to bounded sliding-window deduplication and continues
    // operating past the configured window size without hitting NonceQuotaExhausted.
    assert!(csprng_new_client.latest_anchor(&t1)?.is_some());
    assert_eq!(
        csprng_new_client
            .nonce_tracker
            .lock()
            .map_err(|_| TrustAnchorError::Io(String::from("lock poisoned")))?
            .used
            .len(),
        2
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
    assert!(matches!(
        csprng_new_client.latest_anchor(&t1),
        Err(TrustAnchorError::Io(_))
    ));
    assert!(csprng_new_client.latest_anchor(&t1)?.is_some());

    // 2b. Ergonomic `with_os_rng` client enables sliding-window deduplication by default.
    let os_rng_client = VerifiedFreshnessAnchorClient::with_os_rng(
        FlakyHeadTransport {
            auth: &auth,
            calls: AtomicU64::new(0),
        },
        verifier,
        Arc::new(InMemorySigningEpochFloorStore::new()),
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
        AnchorFirstCoordinator::new(&mut auth, verifier, OsRngNonceProvider)?
            .with_csprng_sliding_window(0)
            .is_err()
    );
    let mut local = InMemoryIntentStore::default();
    let mut os_rng_coord =
        AnchorFirstCoordinator::with_os_rng(&mut auth, verifier)?.with_max_tracked_nonces(2)?;
    for _ in 0..6 {
        assert_eq!(
            os_rng_coord.evaluate_restore_admission_live(&mut local, &t1, &t1, 1, &d1, 1),
            Ok(RestoreDecision::Admit)
        );
    }
    let mut sliding_coord = AnchorFirstCoordinator::new(&mut auth, verifier, OsRngNonceProvider)?
        .with_csprng_sliding_window(2)?;
    for _ in 0..6 {
        assert_eq!(
            sliding_coord.evaluate_restore_admission_live(&mut local, &t1, &t1, 1, &d1, 1),
            Ok(RestoreDecision::Admit)
        );
    }
    let mut strict_coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
        &mut auth,
        verifier,
        SeqNonce(AtomicU64::new(0)),
    )
    .with_max_tracked_nonces(1)?;
    assert_eq!(
        strict_coord.evaluate_restore_admission_live(&mut local, &t1, &t1, 1, &d1, 1),
        Ok(RestoreDecision::Admit)
    );
    assert_eq!(
        strict_coord.evaluate_restore_admission_live(&mut local, &t1, &t1, 1, &d1, 1),
        Err(CoordinatorError::Anchor(
            TrustAnchorError::NonceQuotaExhausted
        ))
    );
    let mut rotating_coord = AnchorFirstCoordinator::new(&mut auth, verifier, OsRngNonceProvider)?
        .with_max_tracked_nonces(1)?;
    assert_eq!(
        rotating_coord.evaluate_restore_admission_live(&mut local, &t1, &t1, 1, &d1, 1),
        Ok(RestoreDecision::Admit)
    );
    // CSPRNG `new(...)` defaults to bounded sliding-window deduplication, so a second call
    // evicts the oldest nonce instead of returning NonceQuotaExhausted.
    assert_eq!(
        rotating_coord.evaluate_restore_admission_live(&mut local, &t1, &t1, 1, &d1, 1),
        Ok(RestoreDecision::Admit)
    );
    assert_eq!(rotating_coord.nonce_tracker.used.len(), 1);
    rotating_coord.rotate_csprng_nonce_tracker();
    assert!(rotating_coord.nonce_tracker.used.is_empty());
    assert_eq!(
        rotating_coord.evaluate_restore_admission_live(&mut local, &t1, &t1, 1, &d1, 1),
        Ok(RestoreDecision::Admit)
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
                vec![EpochTrustedKeys::new(1, pk.clone())],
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
    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    let verifier = AnchorVerifier::new(policy, &pk_e1, &DeterministicAnchorCrypto);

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
        fn read_rollover_marker(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            self.auth
                .read_rollover_marker(tenant_id)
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
                MockReplay::Compacted(earliest_retained) => Err(AnchorTransportError::Protocol(
                    TrustAnchorError::HistoryCompacted {
                        requested: 1,
                        earliest_retained: *earliest_retained,
                    },
                )),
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

    // Table-driven parity across (head_earliest_retained, backup_epoch, earliest_retained: Option<u64>, latest_sequence=3).
    // `earliest_retained == None` exercises valid Entries replay; `Some(er)` exercises Compacted
    // against both uncompacted (`head_er=1`) and genuinely compacted (`head_er=2`, `head_er=3`) heads.
    let cases: &[(u64, u64, Option<u64>, bool)] = &[
        // Uncompacted head (`head_er == 1`):
        // backup_epoch == 0: both offline Entries(&[]) and live yield Incomplete.
        (1, 0, None, false),
        // backup_epoch == 1..=3 with valid entries: both yield AssertedComplete.
        (1, 1, None, false),
        (1, 2, None, false),
        (1, 3, None, false),
        // backup_epoch > latest_sequence (4 > 3): both yield Incomplete.
        (1, 4, None, false),
        // Forged/invalid compaction boundaries on uncompacted head (`head_er == 1`):
        (1, 1, Some(0), true),
        (1, 1, Some(4), true),
        (1, 1, Some(1), true),
        (1, 1, Some(2), true),
        (1, 2, Some(2), true),
        (1, 3, Some(3), true),
        // Genuinely compacted through seq 1 (`head_er == 2`):
        (2, 1, Some(2), false),
        (2, 1, Some(3), true),
        (2, 2, Some(2), true),
        // Genuinely compacted through seq 2 (`head_er == 3`):
        (3, 1, Some(3), false),
        (3, 2, Some(3), false),
        (3, 1, Some(2), true),
        (3, 3, Some(3), true),
    ];

    let mut current_head_er = 1u64;
    for (idx, &(head_er, backup_epoch, earliest_retained, expect_unverifiable)) in
        cases.iter().enumerate()
    {
        if head_er > current_head_er {
            let retain = usize::try_from(4 - head_er)
                .map_err(|_| TrustAnchorError::InvalidInput("retain"))?;
            let _ = auth.compact_tenant_log(&t1, retain)?;
            current_head_er = head_er;
        }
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
            anchor_pin_scope: AnchorPinScope {
                trust_root_id: 1,
                role_id: 1,
            },
            signing_epoch_floor_store: &InMemorySigningEpochFloorStore::new(),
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
            &mut |_| Ok(()),
        );

        assert_eq!(
            offline, live,
            "offline/live mismatch for head_er={head_er}, backup_epoch={backup_epoch}, earliest_retained={earliest_retained:?}"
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
    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    let verifier = AnchorVerifier::new(policy, &pk_e1, &DeterministicAnchorCrypto);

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
    let anchor_id = test_anchor_id()?;
    let conflict_subject = crate::codec::encode_ack_subject(
        anchor_id,
        &conflict_coord,
        record.key_set_epoch,
        record.key_set_epoch,
        &conflict_digest,
    )?;
    let conflict_env = munio_custody::sign::sign_cosignature_envelope(
        SignatureDomain::FreshnessAnchor,
        suite,
        &conflict_subject,
        &sk,
        &DeterministicAnchorCrypto,
    )
    .map_err(|_| TrustAnchorError::SigningFailed)?;
    let conflict_ack = SignedAnchorAck {
        anchor_id,
        coordinate: conflict_coord,
        key_set_epoch: record.key_set_epoch,
        signing_key_set_epoch: record.key_set_epoch,
        checkpoint_digest: conflict_digest,
        envelope: conflict_env,
    };

    let mut store = InMemoryIntentStore::default();
    let conflict_head_calls = AtomicUsize::new(0);
    let mut t_conflict = ScriptedTransport::with_head_fn(
        move |tenant, nonce| {
            if conflict_head_calls.fetch_add(1, Ordering::Relaxed) == 0 {
                Err(AnchorTransportError::Unavailable(String::from("down")))
            } else {
                let (sk_c, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ack-outcome");
                sign_empty_head_for_key(suite, &sk_c, anchor_id, tenant, nonce)
            }
        },
        move || Ok(conflict_ack.clone()),
    );
    let mut coord_conflict = AnchorFirstCoordinator::new_with_test_nonce_provider(
        &mut t_conflict,
        verifier,
        SeqNonce(AtomicU64::new(0)),
    );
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
    let mismatch_subject = crate::codec::encode_ack_subject(
        anchor_id,
        &mismatch_coord,
        record.key_set_epoch,
        record.key_set_epoch,
        &mismatch_digest,
    )?;
    let mismatch_env = munio_custody::sign::sign_cosignature_envelope(
        SignatureDomain::FreshnessAnchor,
        suite,
        &mismatch_subject,
        &sk,
        &DeterministicAnchorCrypto,
    )
    .map_err(|_| TrustAnchorError::SigningFailed)?;
    let mismatch_ack = SignedAnchorAck {
        anchor_id,
        coordinate: mismatch_coord,
        key_set_epoch: record.key_set_epoch,
        signing_key_set_epoch: record.key_set_epoch,
        checkpoint_digest: mismatch_digest,
        envelope: mismatch_env,
    };

    let mut mismatch_store = InMemoryIntentStore::default();
    let mismatch_head_calls = AtomicUsize::new(0);
    let mut t_mismatch = ScriptedTransport::with_head_fn(
        move |tenant, nonce| {
            if mismatch_head_calls.fetch_add(1, Ordering::Relaxed) == 0 {
                Err(AnchorTransportError::Unavailable(String::from("down")))
            } else {
                let (sk_m, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ack-outcome");
                sign_empty_head_for_key(suite, &sk_m, anchor_id, tenant, nonce)
            }
        },
        move || Ok(mismatch_ack.clone()),
    );
    let mut coord_mismatch = AnchorFirstCoordinator::new_with_test_nonce_provider(
        &mut t_mismatch,
        verifier,
        SeqNonce(AtomicU64::new(0)),
    );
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
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    let verifier = AnchorVerifier::new(policy, &pk_e1, &DeterministicAnchorCrypto);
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
    let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
        &mut auth,
        verifier,
        SeqNonce(AtomicU64::new(0)),
    );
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
    let mut coord2 = AnchorFirstCoordinator::new_with_test_nonce_provider(
        &mut auth,
        verifier,
        SeqNonce(AtomicU64::new(10)),
    );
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
    let gov = distinct_gov_keys(suite, "osrng-win-gov");
    let (_sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "osrng-win");
    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    let verifier = AnchorVerifier::new(
        test_hybrid_policy(&gov).with_expected_anchor_id(AnchorId::from_bytes([0x55; 32])?),
        &pk_e1,
        &DeterministicAnchorCrypto,
    );
    let mut transport = ScriptedTransport::new(
        || Err(AnchorTransportError::Unavailable(String::from("down"))),
        || Err(AnchorTransportError::Unavailable(String::from("down"))),
    );
    let mut coord = AnchorFirstCoordinator::with_os_rng(&mut transport, verifier)?;
    for _ in 0..=DEFAULT_MAX_TRACKED_NONCES + 32 {
        let _nonce = coord.next_unique_nonce()?;
    }

    let transport2 = ScriptedTransport::new(
        || Err(AnchorTransportError::Unavailable(String::from("down"))),
        || Err(AnchorTransportError::Unavailable(String::from("down"))),
    );
    let client = VerifiedFreshnessAnchorClient::with_os_rng(
        transport2,
        verifier,
        Arc::new(InMemorySigningEpochFloorStore::new()),
        1,
        1,
        1,
    )?;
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
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    let verifier = AnchorVerifier::new(policy, &pk_e1, &DeterministicAnchorCrypto);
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

    let client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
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
fn challenge_issuer_monotonic_replay_and_pre_intent_floor_checks() -> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-anchor-rc3-af8")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "rc3-gov");
    let policy = test_hybrid_policy(&gov)
        .with_key_set_epoch_range(2, 3)
        .with_min_signing_key_set_epoch(3);
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "rc3");
    let (sk_for_sign, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "rc3");
    let epoch_keys = vec![
        EpochTrustedKeys::new(2, pk.clone()),
        EpochTrustedKeys::new(3, pk.clone()),
    ];
    let mut auth = FileAnchorAuthority::open(
        dir.path().join("anchor"),
        AnchorAuthorityConfig::new(suite, sk)
            .with_signing_key_set_epoch(3)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(
                AnchorTailAuthenticator::hybrid_genesis(
                    epoch_keys.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )
                .with_key_set_epoch_policy(KeySetEpochPolicy::Range {
                    min_epoch: 2,
                    max_epoch: 3,
                }),
            ),
        DeterministicAnchorCrypto,
    )?;
    let verifier = AnchorVerifier::new(policy, &epoch_keys, &DeterministicAnchorCrypto);
    let t1 = sample_tenant()?;

    // 1. AnchorChallengeIssuer enforces strict lifetime quota, replay rejection, and CSPRNG
    //    sliding-window / rotation semantics.
    assert!(
        AnchorChallengeIssuer::new_with_test_nonce_provider(SeqNonce(AtomicU64::new(0)))
            .with_max_tracked_nonces(0)
            .is_err()
    );
    let mut strict_issuer =
        AnchorChallengeIssuer::new_with_test_nonce_provider(SeqNonce(AtomicU64::new(0)))
            .with_max_tracked_nonces(1)?;
    let c1 = strict_issuer.issue(t1.clone())?;
    assert_eq!(c1.tenant_id(), &t1);
    assert_eq!(
        strict_issuer.issue(t1.clone()),
        Err(TrustAnchorError::NonceQuotaExhausted)
    );
    let head1 = auth.read_fresh_head(c1.tenant_id(), c1.nonce())?;
    // Stateless signature-only helper works without consuming a challenge.
    let sig_only = verifier.verify_fresh_head_signature_only(&head1, c1.tenant_id(), c1.nonce())?;
    assert_eq!(sig_only.tenant_id(), &t1);
    // Consuming `c1` verifies and prevents reuse at compile time.
    let verified_head = verifier.verify_fresh_head(
        &head1,
        c1,
        &AnchorPinScope {
            trust_root_id: 1,
            role_id: 1,
        },
        &InMemorySigningEpochFloorStore::new(),
    )?;
    assert_eq!(verified_head, sig_only);

    let mut dup_issuer =
        AnchorChallengeIssuer::new_with_test_nonce_provider(FixedNonce([0x44; 32]));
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
        assert!(
            verifier
                .verify_fresh_head(
                    &h,
                    ch,
                    &AnchorPinScope {
                        trust_root_id: 1,
                        role_id: 1
                    },
                    &InMemorySigningEpochFloorStore::new()
                )
                .is_ok()
        );
    }
    os_issuer.rotate_csprng_nonce_tracker();
    let ch_rot = os_issuer.issue(t1.clone())?;
    let h_rot = auth.read_fresh_head(ch_rot.tenant_id(), ch_rot.nonce())?;
    assert!(
        verifier
            .verify_fresh_head(
                &h_rot,
                ch_rot,
                &AnchorPinScope {
                    trust_root_id: 1,
                    role_id: 1
                },
                &InMemorySigningEpochFloorStore::new()
            )
            .is_ok()
    );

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
    let anchor_id = auth.anchor_id();
    let sign_entry = |rec: AnchoredFloorRecord| -> Result<SignedCheckpointEntry, TrustAnchorError> {
        let subj = crate::codec::encode_checkpoint_subject(anchor_id, &rec)?;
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
            anchor_id,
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
    let coord_verifier = AnchorVerifier {
        policy: verifier.policy.with_expected_anchor_id(auth.anchor_id()),
        ..verifier
    };
    let mut coord = AnchorFirstCoordinator::with_os_rng(&mut auth, coord_verifier)?;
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
fn csprng_issuer_defaults_to_sliding_window_and_supports_rotation() -> Result<(), TrustAnchorError>
{
    let t1 = TenantId::parse("01950000-0000-7000-8000-0000000000f1")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant"))?;
    let mut issuer = AnchorChallengeIssuer::new(OsRngNonceProvider).with_max_tracked_nonces(1)?;
    let _first = issuer.issue(t1.clone())?;
    // CSPRNG constructors default to bounded sliding-window deduplication rather than
    // stalling on NonceQuotaExhausted.
    let _second = issuer.issue(t1.clone())?;
    assert_eq!(issuer.nonce_tracker.used.len(), 1);
    issuer.rotate_csprng_nonce_tracker();
    assert!(issuer.nonce_tracker.used.is_empty());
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
    let anchor_id = test_anchor_id()?;
    let cp_digest = rec.checkpoint_digest()?;
    let cp_subject = crate::codec::encode_checkpoint_subject(anchor_id, &rec)?;
    let cp_env = munio_custody::sign::sign_cosignature_envelope(
        SignatureDomain::FreshnessAnchor,
        suite,
        &cp_subject,
        &sk,
        &DeterministicAnchorCrypto,
    )
    .map_err(|_| TrustAnchorError::SigningFailed)?;
    let entry = SignedCheckpointEntry {
        anchor_id,
        record: rec.clone(),
        checkpoint_digest: cp_digest,
        envelope: cp_env,
    };

    let nonce = AnchorNonce::from_bytes([0x5a; 32])?;
    let head_payload = AnchorHeadPayload::Anchored {
        anchor_id,
        tenant_id: t1.clone(),
        nonce,
        trust_root_id: 7,
        role_id: 3,
        latest_sequence: 1,
        latest_floors: rec.floors,
        latest_key_set_epoch: 5,
        signing_key_set_epoch: 5,
        latest_state_digest: rec.state_digest,
        latest_checkpoint_digest: cp_digest,
        earliest_retained_sequence: 1,
        earliest_retained_checkpoint_digest: cp_digest,
        retired_head_digest: GENESIS_PREV_DIGEST,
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
        anchor_id,
        tenant_id: t1.clone(),
        first_retained_sequence: 2,
        retired_head_trust_root_id: 7,
        retired_head_role_id: 3,
        retired_head_floors: rec.floors,
        retired_head_key_set_epoch: 5,
        signing_key_set_epoch: 5,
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
    let epoch5_keys = [EpochTrustedKeys::new(5, pk.clone())];
    let unset_trust_policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_key_set_epoch(5);
    let unset_trust_verifier =
        AnchorVerifier::new(unset_trust_policy, &epoch5_keys, &DeterministicAnchorCrypto);
    assert!(matches!(
        unset_trust_verifier.verify_checkpoint_entry(&entry),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    let unset_epoch_policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_checkpoint_trust_binding(7, 3);
    let unset_epoch_verifier =
        AnchorVerifier::new(unset_epoch_policy, &epoch5_keys, &DeterministicAnchorCrypto);
    assert!(matches!(
        unset_epoch_verifier.verify_checkpoint_entry(&entry),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    // 2. Matching pinned trust & epoch range succeeds across entry, fresh head, and rollover
    //    when per-epoch keys are explicitly bound (and missing epoch fails closed).
    let matching_policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_checkpoint_trust_binding(7, 3)
        .with_key_set_epoch_range(4, 6);
    let epoch4_only = [EpochTrustedKeys::new(4, pk.clone())];
    let missing_epoch5_verifier =
        AnchorVerifier::new(matching_policy, &epoch4_only, &DeterministicAnchorCrypto);
    assert!(matches!(
        missing_epoch5_verifier.verify_checkpoint_entry(&entry),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    let epoch_keys_4_6 = vec![
        EpochTrustedKeys::new(4, pk.clone()),
        EpochTrustedKeys::new(5, pk.clone()),
        EpochTrustedKeys::new(6, pk.clone()),
    ];
    let matching_verifier =
        AnchorVerifier::new(matching_policy, &epoch_keys_4_6, &DeterministicAnchorCrypto);
    matching_verifier.verify_checkpoint_entry(&entry)?;
    let _ = matching_verifier.verify_fresh_head(
        &signed_head,
        IssuedAnchorChallenge::new_issued(t1.clone(), nonce),
        &AnchorPinScope {
            trust_root_id: 7,
            role_id: 3,
        },
        &InMemorySigningEpochFloorStore::new(),
    )?;
    matching_verifier.verify_rollover_marker(
        &signed_rollover,
        &t1,
        &InMemorySigningEpochFloorStore::new(),
    )?;

    // 3. Mismatched trust_root_id or role_id fails closed across entry, fresh head, rollover.
    let wrong_trust_policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_checkpoint_trust_binding(8, 3)
        .with_key_set_epoch(5);
    let wrong_trust_verifier =
        AnchorVerifier::new(wrong_trust_policy, &epoch5_keys, &DeterministicAnchorCrypto);
    assert_eq!(
        wrong_trust_verifier.verify_checkpoint_entry(&entry),
        Err(TrustAnchorError::CoordinateMismatch)
    );
    assert_eq!(
        wrong_trust_verifier.verify_fresh_head(
            &signed_head,
            IssuedAnchorChallenge::new_issued(t1.clone(), nonce),
            &AnchorPinScope {
                trust_root_id: 8,
                role_id: 3
            },
            &InMemorySigningEpochFloorStore::new()
        ),
        Err(TrustAnchorError::CoordinateMismatch)
    );
    assert_eq!(
        wrong_trust_verifier.verify_rollover_marker(
            &signed_rollover,
            &t1,
            &InMemorySigningEpochFloorStore::new()
        ),
        Err(TrustAnchorError::CoordinateMismatch)
    );

    // 4. Out-of-range key_set_epoch fails closed across entry, fresh head, and rollover.
    let wrong_epoch_policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_checkpoint_trust_binding(7, 3)
        .with_key_set_epoch_range(6, 10);
    let epoch_keys_6_10: Vec<EpochTrustedKeys> = (6..=10)
        .map(|epoch| EpochTrustedKeys::new(epoch, pk.clone()))
        .collect();
    let wrong_epoch_verifier = AnchorVerifier::new(
        wrong_epoch_policy,
        &epoch_keys_6_10,
        &DeterministicAnchorCrypto,
    );
    assert!(matches!(
        wrong_epoch_verifier.verify_checkpoint_entry(&entry),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert!(matches!(
        wrong_epoch_verifier.verify_fresh_head(
            &signed_head,
            IssuedAnchorChallenge::new_issued(t1.clone(), nonce),
            &AnchorPinScope {
                trust_root_id: 7,
                role_id: 3
            },
            &InMemorySigningEpochFloorStore::new()
        ),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert!(matches!(
        wrong_epoch_verifier.verify_rollover_marker(
            &signed_rollover,
            &t1,
            &InMemorySigningEpochFloorStore::new()
        ),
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
    let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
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
    let anchor_id = test_anchor_id()?;
    let sign_entry = |rec: AnchoredFloorRecord| -> Result<SignedCheckpointEntry, TrustAnchorError> {
        let subj = crate::codec::encode_checkpoint_subject(anchor_id, &rec)?;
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
            anchor_id,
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

    let epoch_keys_2_5: Vec<EpochTrustedKeys> = (2..=5)
        .map(|epoch| EpochTrustedKeys::new(epoch, pk.clone()))
        .collect();
    let verifier = AnchorVerifier::new(
        consistent_policy,
        &epoch_keys_2_5,
        &DeterministicAnchorCrypto,
    );
    let root_drift_digest = e2_root_drift.checkpoint_digest;
    assert_eq!(
        verifier.verify_replay_chain(&t1, &[e1.clone(), e2_root_drift], 1, 2, &root_drift_digest,),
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
        anchor_id,
        tenant_id: t1.clone(),
        nonce: fixed_nonce,
        trust_root_id: 7,
        role_id: 3,
        latest_sequence: 1,
        latest_floors: rec1.floors,
        latest_key_set_epoch: 2,
        signing_key_set_epoch: 2,
        latest_state_digest: rec1.state_digest,
        latest_checkpoint_digest: d1,
        earliest_retained_sequence: 1,
        earliest_retained_checkpoint_digest: d1,
        retired_head_digest: GENESIS_PREV_DIGEST,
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
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut transport,
            AnchorVerifier::new(
                consistent_policy,
                &epoch_keys_2_5,
                &DeterministicAnchorCrypto,
            ),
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
        let mut client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
            transport,
            AnchorVerifier::new(
                consistent_policy,
                &epoch_keys_2_5,
                &DeterministicAnchorCrypto,
            ),
            FixedNonce([0x99; 32]),
            bad_root,
            bad_role,
            2,
        )?;
        assert_eq!(
            acknowledge_checkpoint(&mut client, next_cp.clone()),
            Err(TrustAnchorError::CoordinateMismatch)
        );
    }

    // Key-set epoch regression (`client.key_set_epoch = 2` vs `head.latest_key_set_epoch = 3`).
    let anchored_head_epoch3 = sign_head(AnchorHeadPayload::Anchored {
        anchor_id,
        tenant_id: t1.clone(),
        nonce: fixed_nonce,
        trust_root_id: 7,
        role_id: 3,
        latest_sequence: 1,
        latest_floors: rec1.floors,
        latest_key_set_epoch: 3,
        signing_key_set_epoch: 3,
        latest_state_digest: rec1.state_digest,
        latest_checkpoint_digest: d1,
        earliest_retained_sequence: 1,
        earliest_retained_checkpoint_digest: d1,
        retired_head_digest: GENESIS_PREV_DIGEST,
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
    let mut regress_client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
        regress_transport,
        AnchorVerifier::new(
            consistent_policy,
            &epoch_keys_2_5,
            &DeterministicAnchorCrypto,
        ),
        FixedNonce([0x99; 32]),
        7,
        3,
        2,
    )?;
    assert_eq!(
        acknowledge_checkpoint(&mut regress_client, next_cp.clone()),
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
    let ack_subject = crate::codec::encode_ack_subject(
        anchor_id,
        &ack_coord,
        rec2_advance.key_set_epoch,
        rec2_advance.key_set_epoch,
        &ack_digest,
    )?;
    let ack_env = munio_custody::sign::sign_cosignature_envelope(
        SignatureDomain::FreshnessAnchor,
        suite,
        &ack_subject,
        &sk,
        &DeterministicAnchorCrypto,
    )
    .map_err(|_| TrustAnchorError::SigningFailed)?;
    let ack_advance = SignedAnchorAck {
        anchor_id,
        coordinate: ack_coord,
        key_set_epoch: rec2_advance.key_set_epoch,
        signing_key_set_epoch: rec2_advance.key_set_epoch,
        checkpoint_digest: ack_digest,
        envelope: ack_env,
    };
    let head_clone = anchored_head_1;
    let advance_transport = ScriptedTransport::new(
        move || Ok(head_clone.clone()),
        move || Ok(ack_advance.clone()),
    );
    let mut advance_client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
        advance_transport,
        AnchorVerifier::new(
            consistent_policy,
            &epoch_keys_2_5,
            &DeterministicAnchorCrypto,
        ),
        FixedNonce([0x99; 32]),
        7,
        3,
        4,
    )?;
    acknowledge_checkpoint(&mut advance_client, next_cp)?;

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

        fn read_rollover_marker(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            if self.force_unavailable {
                return Err(AnchorTransportError::Unavailable(String::from("down")));
            }
            self.inner.read_rollover_marker(tenant_id)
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
    let epoch_keys_10_20: Vec<EpochTrustedKeys> = (10..=20)
        .map(|epoch| EpochTrustedKeys::new(epoch, pk.clone()))
        .collect();
    let auth = FileAnchorAuthority::open(
        dir.path().join("anchor"),
        AnchorAuthorityConfig::new(suite, sk)
            .with_signing_key_set_epoch(15)
            .with_high_water_store(hwm)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(
                AnchorTailAuthenticator::hybrid_genesis(
                    epoch_keys_10_20.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )
                .with_key_set_epoch_policy(KeySetEpochPolicy::Range {
                    min_epoch: 10,
                    max_epoch: 20,
                }),
            ),
        DeterministicAnchorCrypto,
    )?;
    let strict_policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_expected_anchor_id(auth.anchor_id())
        .with_checkpoint_trust_binding(7, 3)
        .with_key_set_epoch_range(10, 20)
        .with_min_signing_key_set_epoch(10);
    let strict_verifier =
        AnchorVerifier::new(strict_policy, &epoch_keys_10_20, &DeterministicAnchorCrypto);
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
            prev_checkpoint_digest: if seq == 1 {
                GENESIS_PREV_DIGEST
            } else {
                Sha512Digest::from_bytes([0x99; 64])
            },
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
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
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
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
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
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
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
            VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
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
                Arc::new(InMemorySigningEpochFloorStore::new()),
                tr,
                role,
                epoch,
            ),
            Err(TrustAnchorError::CoordinateMismatch)
        ));
    }
    for (tr, role, epoch) in [(7, 3, 9), (7, 3, 21)] {
        assert!(matches!(
            VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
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
                Arc::new(InMemorySigningEpochFloorStore::new()),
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
        Arc::new(InMemorySigningEpochFloorStore::new()),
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
        AnchorFirstCoordinator::new(&mut dummy_t, strict_verifier, OsRngNonceProvider)?
            .with_max_tracked_nonces(MAX_TRACKED_NONCES_CEILING + 1),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        AnchorFirstCoordinator::new(&mut dummy_t, strict_verifier, OsRngNonceProvider)?
            .with_csprng_sliding_window(MAX_TRACKED_NONCES_CEILING + 1),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    let _coord_at_ceiling =
        AnchorFirstCoordinator::new(&mut dummy_t, strict_verifier, OsRngNonceProvider)?
            .with_max_tracked_nonces(MAX_TRACKED_NONCES_CEILING)?;
    let _coord_window_at_ceiling =
        AnchorFirstCoordinator::new(&mut dummy_t, strict_verifier, OsRngNonceProvider)?
            .with_csprng_sliding_window(MAX_TRACKED_NONCES_CEILING)?;

    assert!(matches!(
        VerifiedFreshnessAnchorClient::with_os_rng(
            never_transport(),
            strict_verifier,
            Arc::new(InMemorySigningEpochFloorStore::new()),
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
            Arc::new(InMemorySigningEpochFloorStore::new()),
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
        Arc::new(InMemorySigningEpochFloorStore::new()),
        7,
        3,
        15,
    )?
    .with_max_tracked_nonces(MAX_TRACKED_NONCES_CEILING)?;
    let _client_window_at_ceiling = VerifiedFreshnessAnchorClient::with_os_rng(
        never_transport(),
        strict_verifier,
        Arc::new(InMemorySigningEpochFloorStore::new()),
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
    let pinned_strict_policy =
        strict_policy.with_expected_anchor_id(AnchorId::from_bytes([0x55; 32])?);
    let pinned_strict_verifier = AnchorVerifier {
        policy: pinned_strict_policy,
        ..strict_verifier
    };
    let mut timeout_client = VerifiedFreshnessAnchorClient::with_os_rng(
        timeout_transport,
        pinned_strict_verifier,
        Arc::new(InMemorySigningEpochFloorStore::new()),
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
        pinned_strict_verifier,
        Arc::new(InMemorySigningEpochFloorStore::new()),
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

#[test]
fn recover_superseded_pending_intent_enforces_verified_local_floor_and_compaction_preconditions()
-> Result<(), TrustAnchorError> {
    #[derive(Default)]
    struct SimpleLocalStore {
        floors: std::collections::BTreeMap<TenantId, FloorCheckpoint>,
        pending: std::collections::BTreeMap<TenantId, (AnchoredFloorRecord, PendingAdvance)>,
        signing_epoch_floors: std::collections::BTreeMap<SigningEpochFloorScope, u64>,
        pinned_anchors: std::collections::BTreeMap<AnchorPinScope, AnchorId>,
    }
    impl LocalFloorIntentStore for SimpleLocalStore {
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
            _expected_prior: Option<&FloorCheckpoint>,
            checkpoint: FloorCheckpoint,
            _verified_ack: &AnchorAckRecord,
        ) -> Result<(), Self::Error> {
            self.floors.insert(checkpoint.tenant_id.clone(), checkpoint);
            Ok(())
        }
        fn clear_pending_intent(&mut self, tenant_id: &TenantId) -> Result<(), Self::Error> {
            self.pending.remove(tenant_id);
            Ok(())
        }
        fn min_signing_key_set_epoch(
            &self,
            scope: &SigningEpochFloorScope,
        ) -> Result<Option<u64>, Self::Error> {
            Ok(self.signing_epoch_floors.get(scope).copied())
        }
        fn ratchet_min_signing_key_set_epoch(
            &mut self,
            scope: &SigningEpochFloorScope,
            signing_key_set_epoch: u64,
        ) -> Result<(), Self::Error> {
            if let Some(&prev) = self.signing_epoch_floors.get(scope)
                && signing_key_set_epoch < prev
            {
                return Err("signing epoch floor regression");
            }
            self.signing_epoch_floors
                .insert(scope.clone(), signing_key_set_epoch);
            Ok(())
        }
        fn load_pinned_anchor_id(
            &self,
            scope: &AnchorPinScope,
        ) -> Result<Option<AnchorId>, Self::Error> {
            Ok(self.pinned_anchors.get(scope).copied())
        }
        fn pin_or_verify_anchor_id(
            &mut self,
            scope: &AnchorPinScope,
            anchor_id: AnchorId,
        ) -> Result<(), Self::Error> {
            if let Some(&existing) = self.pinned_anchors.get(scope) {
                if existing != anchor_id {
                    return Err("anchor pin mismatch");
                }
                return Ok(());
            }
            self.pinned_anchors.insert(*scope, anchor_id);
            Ok(())
        }
    }

    struct MockRecoveryTransport {
        head_seq: Option<u64>,
        head_latest_digest: Option<Sha512Digest>,
        head_earliest_seq: u64,
        head_earliest_digest: Option<Sha512Digest>,
        head_retired_digest: Sha512Digest,
        rollover_marker: Option<SignedRolloverMarker>,
        compacted_err: Option<(u64, u64)>,
        retained_entry: Option<SignedCheckpointEntry>,
        retained_entries: Option<Vec<SignedCheckpointEntry>>,
        tamper_head: bool,
        head_unavailable: bool,
        sk: Vec<munio_custody::sign::SigningComponentKey>,
        suite: SignatureSuite,
    }
    impl MockRecoveryTransport {
        fn sign_linked_chain(
            &self,
            first: AnchoredFloorRecord,
            latest_seq: u64,
        ) -> Result<(Vec<SignedCheckpointEntry>, Sha512Digest), TrustAnchorError> {
            let mut entries = Vec::new();
            let first_entry = self.sign_entry(first.clone())?;
            let mut prev_digest = first_entry.checkpoint_digest;
            let mut seq = first.sequence;
            entries.push(first_entry);
            while seq < latest_seq {
                seq += 1;
                let rec = AnchoredFloorRecord {
                    tenant_id: first.tenant_id.clone(),
                    trust_root_id: first.trust_root_id,
                    role_id: first.role_id,
                    sequence: seq,
                    floors: FloorVector {
                        trust_floor: seq,
                        revocation_epoch: seq,
                        profile_epoch: 1,
                        recovery_generation: 0,
                    },
                    key_set_epoch: first.key_set_epoch,
                    state_digest: Sha512Digest::from_bytes([seq as u8; 64]),
                    prev_checkpoint_digest: prev_digest,
                };
                let entry = self.sign_entry(rec)?;
                prev_digest = entry.checkpoint_digest;
                entries.push(entry);
            }
            Ok((entries, prev_digest))
        }

        fn sign_entry(
            &self,
            rec: AnchoredFloorRecord,
        ) -> Result<SignedCheckpointEntry, TrustAnchorError> {
            let anchor_id = test_anchor_id()?;
            let cp_digest = rec.checkpoint_digest()?;
            let payload = crate::codec::encode_checkpoint_subject(anchor_id, &rec)?;
            let envelope = munio_custody::sign::sign_cosignature_envelope(
                SignatureDomain::FreshnessAnchor,
                self.suite,
                &payload,
                &self.sk,
                &DeterministicAnchorCrypto,
            )
            .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
            Ok(SignedCheckpointEntry {
                anchor_id,
                record: rec,
                checkpoint_digest: cp_digest,
                envelope,
            })
        }

        fn sign_rollover(
            &self,
            payload: crate::RolloverMarkerPayload,
        ) -> Result<SignedRolloverMarker, TrustAnchorError> {
            let subject = crate::codec::encode_rollover_subject(&payload)?;
            let envelope = munio_custody::sign::sign_cosignature_envelope(
                SignatureDomain::FreshnessAnchor,
                self.suite,
                &subject,
                &self.sk,
                &DeterministicAnchorCrypto,
            )
            .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
            Ok(SignedRolloverMarker { payload, envelope })
        }
    }
    impl AnchorTransport for MockRecoveryTransport {
        fn append_checkpoint(
            &mut self,
            _record: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            Err(AnchorTransportError::Unavailable(String::from("unused")))
        }
        fn read_fresh_head(
            &self,
            tenant_id: &TenantId,
            nonce: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            if self.head_unavailable {
                return Err(AnchorTransportError::Unavailable(String::from(
                    "anchor offline",
                )));
            }
            let anchor_id = test_anchor_id().map_err(AnchorTransportError::Protocol)?;
            let payload = match self.head_seq {
                None => AnchorHeadPayload::Empty {
                    anchor_id,
                    tenant_id: tenant_id.clone(),
                    nonce,
                    signing_key_set_epoch: 1,
                },
                Some(seq) => {
                    let latest_cp = self.head_latest_digest.unwrap_or_else(|| {
                        if self.head_earliest_seq == seq {
                            self.head_earliest_digest
                                .unwrap_or_else(|| Sha512Digest::from_bytes([seq as u8; 64]))
                        } else {
                            Sha512Digest::from_bytes([seq as u8; 64])
                        }
                    });
                    let earliest_cp = self.head_earliest_digest.unwrap_or(latest_cp);
                    AnchorHeadPayload::Anchored {
                        anchor_id,
                        tenant_id: tenant_id.clone(),
                        trust_root_id: 1,
                        role_id: 1,
                        latest_sequence: seq,
                        latest_state_digest: Sha512Digest::from_bytes([seq as u8; 64]),
                        latest_checkpoint_digest: latest_cp,
                        latest_floors: FloorVector {
                            trust_floor: seq,
                            revocation_epoch: seq,
                            profile_epoch: 1,
                            recovery_generation: 0,
                        },
                        latest_key_set_epoch: 1,
                        signing_key_set_epoch: 1,
                        nonce,
                        earliest_retained_sequence: self.head_earliest_seq,
                        earliest_retained_checkpoint_digest: earliest_cp,
                        retired_head_digest: self.head_retired_digest,
                    }
                }
            };
            let bytes = crate::codec::encode_fresh_head_subject(&payload)
                .map_err(AnchorTransportError::Protocol)?;
            let mut envelope = munio_custody::sign::sign_cosignature_envelope(
                SignatureDomain::FreshnessAnchor,
                self.suite,
                &bytes,
                &self.sk,
                &DeterministicAnchorCrypto,
            )
            .map_err(|e| AnchorTransportError::Unavailable(e.to_string()))?;
            if self.tamper_head
                && let Some(comp) = envelope.components.first_mut()
                && let Some(b) = comp.signature.first_mut()
            {
                *b ^= 0xff;
            }
            Ok(SignedFreshHead { payload, envelope })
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
            _from_sequence: u64,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(Vec::new())
        }
        fn replay_range(
            &self,
            _tenant_id: &TenantId,
            from_sequence: u64,
            _max_entries: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            if let Some((earliest_retained, requested)) = self.compacted_err
                && (from_sequence < earliest_retained || from_sequence == 2)
            {
                return Err(AnchorTransportError::Protocol(
                    TrustAnchorError::HistoryCompacted {
                        earliest_retained,
                        requested,
                    },
                ));
            }
            if let Some(entries) = &self.retained_entries {
                return Ok(entries.clone());
            }
            Ok(self.retained_entry.clone().into_iter().collect())
        }
        fn read_rollover_marker(
            &self,
            _tenant_id: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            Ok(self.rollover_marker.clone())
        }
    }

    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = vec![TrustedComponentKey {
        algorithm: String::from("ed25519"),
        key_id: String::from("rec-gov-0"),
        public_key: vec![0x77u8; 32],
    }];
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "rec");
    let t = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-012345678901")
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
    let t_other = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ee")
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
    let policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_expected_anchor_id(test_anchor_id()?)
        .with_checkpoint_trust_policy(CheckpointTrustPolicy::Pinned(CheckpointTrustBinding {
            trust_root_id: 1,
            role_id: 1,
        }))
        .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1));
    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    let verifier = AnchorVerifier::new(policy, &pk_e1, &DeterministicAnchorCrypto);
    let rec_seq = |tenant: &TenantId, seq: u64| AnchoredFloorRecord {
        tenant_id: tenant.clone(),
        trust_root_id: 1,
        role_id: 1,
        sequence: seq,
        floors: FloorVector {
            trust_floor: seq,
            revocation_epoch: seq,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        key_set_epoch: 1,
        state_digest: Sha512Digest::from_bytes([seq as u8; 64]),
        prev_checkpoint_digest: if seq == 1 {
            GENESIS_PREV_DIGEST
        } else {
            Sha512Digest::from_bytes([0x99; 64])
        },
    };

    let mut transport = MockRecoveryTransport {
        head_seq: None,
        head_latest_digest: None,
        head_earliest_seq: 1,
        head_earliest_digest: None,
        head_retired_digest: GENESIS_PREV_DIGEST,
        rollover_marker: None,
        compacted_err: None,
        retained_entry: None,
        retained_entries: None,
        tamper_head: false,
        head_unavailable: false,
        sk,
        suite,
    };
    let mut local = SimpleLocalStore::default();

    // 1. No pending intent -> NoPendingIntent.
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut transport, verifier)?;
        assert_eq!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Ok(PendingIntentRecoveryOutcome::NoPendingIntent)
        );
    }

    // 2. Corrupted pending coordinate / tenant mismatch fails closed without clearing.
    let r2 = rec_seq(&t, 2);
    let mut bad_pending = r2.to_pending_advance()?;
    bad_pending.sequence = 99;
    local.pending.insert(t.clone(), (r2.clone(), bad_pending));
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut transport, verifier)?;
        assert_eq!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::CoordinateMismatch
            ))
        );
    }
    assert!(local.pending.contains_key(&t));
    let p2 = r2.to_pending_advance()?;
    local
        .pending
        .insert(t.clone(), (rec_seq(&t_other, 2), p2.clone()));
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut transport, verifier)?;
        assert_eq!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::CoordinateMismatch
            ))
        );
    }

    // Install valid pending intent at seq 2.
    local.pending.insert(t.clone(), (r2.clone(), p2.clone()));

    // 3. Anchor empty, unavailable, tampered head, or head <= 2 -> refuse & keep pending.
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut transport, verifier)?;
        assert!(matches!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(_)
            ))
        ));
    }
    assert!(local.pending.contains_key(&t));

    transport.head_unavailable = true;
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut transport, verifier)?;
        assert!(matches!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Err(CoordinatorError::Anchor(TrustAnchorError::Io(_)))
        ));
    }
    transport.head_unavailable = false;

    transport.head_seq = Some(2);
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut transport, verifier)?;
        assert!(matches!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(_)
            ))
        ));
    }
    assert!(local.pending.contains_key(&t));

    transport.head_seq = Some(5);
    transport.tamper_head = true;
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut transport, verifier)?;
        assert!(matches!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(_)
            ))
        ));
    }
    transport.tamper_head = false;
    assert!(local.pending.contains_key(&t));

    // 4. Head is at 5, local floor is NOT strictly past 2, and anchor still retains seq 2..=5:
    //    (a) Empty replay, coordinate mismatch (anchor_id, tenant_id, sequence), or tampered
    //        signature MUST fail closed and retain the pending intent.
    let (matching_chain, matching_head_digest) = transport.sign_linked_chain(r2.clone(), 5)?;
    transport.head_latest_digest = Some(matching_head_digest);
    transport.retained_entries = Some(Vec::new());
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut transport, verifier)?;
        assert_eq!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Err(CoordinatorError::Anchor(TrustAnchorError::InvalidInput(
                "invalid replay chain bounds",
            )))
        );
    }
    assert!(local.pending.contains_key(&t));

    let mut wrong_anchor_chain = matching_chain.clone();
    wrong_anchor_chain[0].anchor_id = AnchorId::from_bytes([0xff; 32])?;
    transport.retained_entries = Some(wrong_anchor_chain);
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut transport, verifier)?;
        assert_eq!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::CoordinateMismatch
            ))
        );
    }
    assert!(local.pending.contains_key(&t));

    let mut wrong_tenant_chain = matching_chain.clone();
    wrong_tenant_chain[0] = transport.sign_entry(rec_seq(&t_other, 2))?;
    transport.retained_entries = Some(wrong_tenant_chain);
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut transport, verifier)?;
        assert_eq!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Err(CoordinatorError::Anchor(TrustAnchorError::TenantMismatch))
        );
    }
    assert!(local.pending.contains_key(&t));

    let mut wrong_seq_chain = matching_chain.clone();
    wrong_seq_chain[0] = transport.sign_entry(rec_seq(&t, 3))?;
    transport.retained_entries = Some(wrong_seq_chain);
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut transport, verifier)?;
        assert_eq!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Err(CoordinatorError::Anchor(TrustAnchorError::ChainBroken {
                sequence: 3
            }))
        );
    }
    assert!(local.pending.contains_key(&t));

    let mut tampered_chain = matching_chain.clone();
    if let Some(comp) = tampered_chain[0].envelope.components.first_mut()
        && let Some(b) = comp.signature.first_mut()
    {
        *b ^= 0xff;
    }
    transport.retained_entries = Some(tampered_chain);
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut transport, verifier)?;
        assert!(matches!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(_)
            ))
        ));
    }
    assert!(local.pending.contains_key(&t));

    //    (b) Matching signed checkpoint chain at seq 2..=5 -> ClearedAnchoredAhead (even when
    //        local floor is absent or equal to 2, resolving the retry_pending_advance deadlock).
    transport.retained_entries = Some(matching_chain.clone());
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut transport, verifier)?;
        assert_eq!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Ok(PendingIntentRecoveryOutcome::ClearedAnchoredAhead {
                anchored_sequence: 2,
                anchor_latest_sequence: 5,
            })
        );
    }
    assert!(!local.pending.contains_key(&t));

    //    (c) Conflicting signed checkpoint chain at seq 2..=5 -> ClearedConflicting.
    local.pending.insert(t.clone(), (r2.clone(), p2.clone()));
    local
        .floors
        .insert(t.clone(), rec_seq(&t, 2).to_floor_checkpoint());
    let mut conflicting_r2 = r2.clone();
    conflicting_r2.state_digest = Sha512Digest::from_bytes([0xee; 64]);
    let (conflicting_chain, conflicting_head_digest) =
        transport.sign_linked_chain(conflicting_r2, 5)?;
    transport.head_latest_digest = Some(conflicting_head_digest);
    transport.retained_entries = Some(conflicting_chain);
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut transport, verifier)?;
        assert_eq!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Ok(PendingIntentRecoveryOutcome::ClearedConflicting {
                superseded_sequence: 2,
                anchor_latest_sequence: 5,
            })
        );
    }
    assert!(!local.pending.contains_key(&t));

    // Restore pending intent for Case A / Case B checks below.
    local.pending.insert(t.clone(), (r2.clone(), p2.clone()));
    transport.head_latest_digest = None;
    transport.retained_entries = None;
    transport.retained_entry = Some(transport.sign_entry(r2.clone())?);

    // 5. Case A (local floor superseded):
    //    (a) Local floor at 6 > anchor head 5 -> refuse (uncorroborated local floor).
    local
        .floors
        .insert(t.clone(), rec_seq(&t, 6).to_floor_checkpoint());
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut transport, verifier)?;
        assert!(matches!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(_)
            ))
        ));
    }
    assert!(local.pending.contains_key(&t));

    //    (b) Local floor at 5 == anchor head 5 (> pending seq 2) -> ClearedSuperseded!
    local
        .floors
        .insert(t.clone(), rec_seq(&t, 5).to_floor_checkpoint());
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut transport, verifier)?;
        assert_eq!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Ok(PendingIntentRecoveryOutcome::ClearedSuperseded {
                superseded_sequence: 2,
                local_floor_epoch: 5,
                anchor_latest_sequence: 5,
            })
        );
    }
    assert!(!local.pending.contains_key(&t));

    // 6. Case B (anchor compacted past pending seq 2, local floor still at 1):
    local
        .floors
        .insert(t.clone(), rec_seq(&t, 1).to_floor_checkpoint());
    local.pending.insert(t.clone(), (r2.clone(), p2.clone()));

    let retired_3_digest = Sha512Digest::from_bytes([0x33; 64]);
    let mut r4_rec = rec_seq(&t, 4);
    r4_rec.prev_checkpoint_digest = retired_3_digest;
    let r4_entry = transport.sign_entry(r4_rec.clone())?;
    let rollover_4 = transport.sign_rollover(crate::RolloverMarkerPayload {
        anchor_id: test_anchor_id()?,
        tenant_id: t.clone(),
        first_retained_sequence: 4,
        retired_head_digest: retired_3_digest,
        retired_head_floors: FloorVector {
            trust_floor: 3,
            revocation_epoch: 3,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        retired_head_trust_root_id: 1,
        retired_head_role_id: 1,
        retired_head_key_set_epoch: 1,
        signing_key_set_epoch: 1,
    })?;

    //    (a) Forged HistoryCompacted when signed fresh head still reports earliest_retained == 1
    //        (uncompacted) MUST fail closed even when a valid entry at seq 4 is returned!
    transport.head_earliest_seq = 1;
    transport.head_earliest_digest = None;
    transport.head_retired_digest = GENESIS_PREV_DIGEST;
    transport.rollover_marker = Some(rollover_4.clone());
    transport.compacted_err = Some((4, 2));
    transport.retained_entry = Some(r4_entry.clone());
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut transport, verifier)?;
        assert_eq!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(
                    "cannot abandon pending intent: inconsistent compaction bounds",
                )
            ))
        );
    }
    assert!(local.pending.contains_key(&t));

    // Now configure signed fresh head for compaction at seq 4.
    transport.head_earliest_seq = 4;
    transport.head_earliest_digest = Some(r4_entry.checkpoint_digest);
    transport.head_retired_digest = retired_3_digest;

    //    (b) Spoofed HistoryCompacted with wrong requested / earliest <= pending / earliest > head -> refuse.
    for bad_bounds in [(4, 99), (2, 2), (6, 2), (3, 2)] {
        transport.compacted_err = Some(bad_bounds);
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut transport, verifier)?;
        assert_eq!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(
                    "cannot abandon pending intent: inconsistent compaction bounds",
                )
            ))
        );
        assert!(local.pending.contains_key(&t));
    }

    //    (b2) Isolate `earliest_retained <= record.sequence` when `requested == record.sequence`
    //         AND the signed fresh head agrees `earliest_retained_sequence == record.sequence`
    //         (seq 2 is still retained at the boundary, not compacted away).
    transport.head_earliest_seq = 2;
    transport.head_earliest_digest = Some(r2.checkpoint_digest()?);
    transport.compacted_err = Some((2, 2));
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut transport, verifier)?;
        assert_eq!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(
                    "cannot abandon pending intent: inconsistent compaction bounds",
                )
            ))
        );
        assert!(local.pending.contains_key(&t));
    }
    transport.head_earliest_seq = 4;
    transport.head_earliest_digest = Some(r4_entry.checkpoint_digest);

    //    (c) Missing, tampered, or head-disagreeing rollover marker -> refuse.
    transport.compacted_err = Some((4, 2));
    transport.rollover_marker = None;
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut transport, verifier)?;
        assert!(matches!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(_)
            ))
        ));
    }
    let mut tampered_rollover = rollover_4.clone();
    if let Some(comp) = tampered_rollover.envelope.components.first_mut()
        && let Some(b) = comp.signature.first_mut()
    {
        *b ^= 0xff;
    }
    transport.rollover_marker = Some(tampered_rollover);
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut transport, verifier)?;
        assert!(matches!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(_)
            ))
        ));
    }
    // Rollover marker with mismatched retired_head_digest vs fresh head -> refuse.
    let wrong_retired_rollover = transport.sign_rollover(crate::RolloverMarkerPayload {
        retired_head_digest: Sha512Digest::from_bytes([0x99; 64]),
        ..rollover_4.payload.clone()
    })?;
    transport.rollover_marker = Some(wrong_retired_rollover);
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut transport, verifier)?;
        assert!(matches!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(_)
            ))
        ));
    }
    transport.rollover_marker = Some(rollover_4.clone());

    //    (d) Valid compaction bounds + rollover marker, but missing/wrong/unlinked/tampered
    //        retained entry -> refuse.
    transport.retained_entry = None;
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut transport, verifier)?;
        assert!(matches!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(_)
            ))
        ));
    }
    transport.retained_entry = Some(transport.sign_entry(rec_seq(&t_other, 4))?);
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut transport, verifier)?;
        assert!(matches!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(_)
            ))
        ));
    }
    transport.retained_entry = Some(transport.sign_entry(rec_seq(&t, 3))?);
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut transport, verifier)?;
        assert!(matches!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(_)
            ))
        ));
    }
    // Entry at seq 4 whose prev_checkpoint_digest does NOT link to rollover retired_head_digest -> refuse.
    transport.retained_entry = Some(transport.sign_entry(rec_seq(&t, 4))?);
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut transport, verifier)?;
        assert!(matches!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(_)
            ))
        ));
    }
    // Entry at seq 4 with tampered signature -> refuse.
    let mut tampered_retained = r4_entry.clone();
    if let Some(comp) = tampered_retained.envelope.components.first_mut()
        && let Some(b) = comp.signature.first_mut()
    {
        *b ^= 0xff;
    }
    transport.retained_entry = Some(tampered_retained);
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut transport, verifier)?;
        assert!(matches!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(_)
            ))
        ));
    }
    assert!(local.pending.contains_key(&t));

    //    (e) Authentic signed fresh head + rollover marker + linked entry at earliest_retained = 4 -> ClearedCompacted!
    transport.retained_entry = Some(r4_entry);
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut transport, verifier)?;
        assert_eq!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Ok(PendingIntentRecoveryOutcome::ClearedCompacted {
                superseded_sequence: 2,
                earliest_retained: 4,
                anchor_latest_sequence: 5,
            })
        );
    }
    assert!(!local.pending.contains_key(&t));

    //    (f) Exact upper boundary: earliest_retained == anchor latest_sequence (5 == 5).
    let retired_4_digest = Sha512Digest::from_bytes([0x44; 64]);
    let mut r5_rec = rec_seq(&t, 5);
    r5_rec.prev_checkpoint_digest = retired_4_digest;
    let r5_entry = transport.sign_entry(r5_rec)?;
    let rollover_5 = transport.sign_rollover(crate::RolloverMarkerPayload {
        anchor_id: test_anchor_id()?,
        tenant_id: t.clone(),
        first_retained_sequence: 5,
        retired_head_digest: retired_4_digest,
        retired_head_floors: FloorVector {
            trust_floor: 4,
            revocation_epoch: 4,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        retired_head_trust_root_id: 1,
        retired_head_role_id: 1,
        retired_head_key_set_epoch: 1,
        signing_key_set_epoch: 1,
    })?;
    local.pending.insert(t.clone(), (r2, p2));
    transport.head_earliest_seq = 5;
    transport.head_earliest_digest = Some(r5_entry.checkpoint_digest);
    transport.head_retired_digest = retired_4_digest;
    transport.rollover_marker = Some(rollover_5);
    transport.compacted_err = Some((5, 2));
    transport.retained_entry = Some(r5_entry);
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut transport, verifier)?;
        assert_eq!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Ok(PendingIntentRecoveryOutcome::ClearedCompacted {
                superseded_sequence: 2,
                earliest_retained: 5,
                anchor_latest_sequence: 5,
            })
        );
    }
    assert!(!local.pending.contains_key(&t));
    Ok(())
}

#[cfg(unix)]
#[test]
fn strict_plus_one_sequence_contiguity_enforced_in_advance_floor_and_acknowledge()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new("munio-client-strict-seq")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "strict-seq");
    let gov = distinct_gov_keys(suite, "strict-seq-gov");
    let policy = test_hybrid_policy(&gov);
    let mut auth = FileAnchorAuthority::open(
        dir.path().join("anchor"),
        AnchorAuthorityConfig::new(suite, sk)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    let verifier = AnchorVerifier::new(
        policy.with_expected_anchor_id(auth.anchor_id()),
        &pk_e1,
        &DeterministicAnchorCrypto,
    );
    let t = TenantId::parse("01960a1b-2000-7000-8000-000000000802")?;
    let mut local = InMemoryIntentStore::default();
    let make_rec = |tenant: &TenantId, seq: u64, prev: Sha512Digest| AnchoredFloorRecord {
        tenant_id: tenant.clone(),
        trust_root_id: 1,
        role_id: 1,
        sequence: seq,
        floors: FloorVector {
            trust_floor: seq,
            revocation_epoch: seq,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        key_set_epoch: 1,
        state_digest: Sha512Digest::from_bytes([seq as u8; 64]),
        prev_checkpoint_digest: prev,
    };

    // 1. Empty anchor head rejects seq != 1 via advance_floor (even when local floor is ahead
    //    so kernel local admission passes) AND leaves zero pending intent.
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut auth, verifier)?;
        let mut rec_gap = make_rec(&t, 2, GENESIS_PREV_DIGEST);
        local.floors.insert(
            t.clone(),
            FloorCheckpoint {
                tenant_id: t.clone(),
                epoch: 1,
                state_digest: Sha512Digest::from_bytes([1u8; 64]),
            },
        );
        let err = coord.advance_floor(&mut local, rec_gap.clone());
        assert_eq!(
            err,
            Err(CoordinatorError::Anchor(TrustAnchorError::SequenceJump {
                expected: 1,
                candidate: 2,
            }))
        );
        assert!(
            local.pending_intent(&t)?.is_none(),
            "sequence gap must be rejected before persisting pending intent"
        );

        // Reset local floor to empty; exact seq == 1 succeeds.
        local.floors.remove(&t);
        rec_gap.sequence = 1;
        let digest1 = rec_gap.checkpoint_digest()?;
        assert_eq!(
            coord.advance_floor(&mut local, rec_gap)?,
            AdvanceOutcome::Committed
        );

        // Anchored head at seq 1 with local floor ahead at 2 rejects seq == 3 (gap > latest + 1)
        // before writing pending intent.
        local.floors.insert(
            t.clone(),
            FloorCheckpoint {
                tenant_id: t.clone(),
                epoch: 2,
                state_digest: Sha512Digest::from_bytes([2u8; 64]),
            },
        );
        let rec_jump = make_rec(&t, 3, digest1);
        assert_eq!(
            coord.advance_floor(&mut local, rec_jump),
            Err(CoordinatorError::Anchor(TrustAnchorError::SequenceJump {
                expected: 2,
                candidate: 3,
            }))
        );
        assert!(local.pending_intent(&t)?.is_none());
    }

    // 2. VerifiedFreshnessAnchorClient::acknowledge enforces the exact same +1 rule while
    //    preserving idempotent replay for seq <= latest_sequence.
    let mut client = VerifiedFreshnessAnchorClient::with_os_rng(
        auth,
        verifier,
        Arc::new(InMemorySigningEpochFloorStore::new()),
        1,
        1,
        1,
    )?;
    let t_empty = TenantId::parse("01960a1b-2000-7000-8000-000000000803")?;
    assert_eq!(
        acknowledge_checkpoint(
            &mut client,
            FloorCheckpoint {
                tenant_id: t_empty.clone(),
                epoch: 2,
                state_digest: Sha512Digest::from_bytes([0x11; 64]),
            }
        ),
        Err(TrustAnchorError::SequenceJump {
            expected: 1,
            candidate: 2,
        })
    );
    let cp1 = FloorCheckpoint {
        tenant_id: t_empty.clone(),
        epoch: 1,
        state_digest: Sha512Digest::from_bytes([0x11; 64]),
    };
    acknowledge_checkpoint(&mut client, cp1.clone())?;
    // Anchored head at seq 1 rejects seq == 3.
    assert_eq!(
        acknowledge_checkpoint(
            &mut client,
            FloorCheckpoint {
                tenant_id: t_empty.clone(),
                epoch: 3,
                state_digest: Sha512Digest::from_bytes([0x22; 64]),
            }
        ),
        Err(TrustAnchorError::SequenceJump {
            expected: 2,
            candidate: 3,
        })
    );
    // Idempotent retry at seq == 1 still succeeds.
    acknowledge_checkpoint(&mut client, cp1.clone())?;
    assert_eq!(
        client
            .latest_anchor(&t_empty)?
            .map(AssertedAnchorCheckpoint::into_checkpoint),
        Some(cp1)
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn e2e_compacted_pending_intent_recovery_with_file_authority()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new("munio-client-e2e-compact")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "e2e-compact");
    let gov = distinct_gov_keys(suite, "e2e-compact-gov");
    let policy = test_hybrid_policy(&gov);
    let mut auth = FileAnchorAuthority::open(
        dir.path().join("anchor"),
        AnchorAuthorityConfig::new(suite, sk)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    let verifier = AnchorVerifier::new(
        policy.with_expected_anchor_id(auth.anchor_id()),
        &pk_e1,
        &DeterministicAnchorCrypto,
    );
    let t = TenantId::parse("01960a1b-2000-7000-8000-000000000804")?;
    let make_rec = |seq: u64, prev: Sha512Digest| AnchoredFloorRecord {
        tenant_id: t.clone(),
        trust_root_id: 1,
        role_id: 1,
        sequence: seq,
        floors: FloorVector {
            trust_floor: seq,
            revocation_epoch: seq,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        key_set_epoch: 1,
        state_digest: Sha512Digest::from_bytes([seq as u8; 64]),
        prev_checkpoint_digest: prev,
    };

    let r1 = make_rec(1, GENESIS_PREV_DIGEST);
    let a1 = auth.append_checkpoint(r1)?;
    let r2 = make_rec(2, a1.checkpoint_digest);
    let a2 = auth.append_checkpoint(r2.clone())?;
    let r3 = make_rec(3, a2.checkpoint_digest);
    let a3 = auth.append_checkpoint(r3)?;
    let r4 = make_rec(4, a3.checkpoint_digest);
    let _a4 = auth.append_checkpoint(r4)?;

    // Compact away sequences 1..=2 so earliest_retained == 3.
    let retired = auth.compact_tenant_log(&t, 2)?;
    assert_eq!(retired, 2);

    // Local node holds a stale superseded pending intent at seq 2 with a different digest.
    let mut stale_r2 = r2;
    stale_r2.state_digest = Sha512Digest::from_bytes([0xEE; 64]);
    let mut local = InMemoryIntentStore::default();
    let pending = stale_r2.to_pending_advance()?;
    local.pending.insert(t.clone(), (stale_r2, pending));

    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut auth, verifier)?;
        assert_eq!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Ok(PendingIntentRecoveryOutcome::ClearedCompacted {
                superseded_sequence: 2,
                earliest_retained: 3,
                anchor_latest_sequence: 4,
            })
        );
    }
    assert!(local.pending_intent(&t)?.is_none());

    // Also exercise boundary compaction with earliest_retained == 2 (seq 1 retired, seq 2..=3 retained).
    let t2 = TenantId::parse("01960a1b-2000-7000-8000-000000000805")?;
    let make_rec_t2 = |seq: u64, prev: Sha512Digest| AnchoredFloorRecord {
        tenant_id: t2.clone(),
        trust_root_id: 1,
        role_id: 1,
        sequence: seq,
        floors: FloorVector {
            trust_floor: seq,
            revocation_epoch: seq,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        key_set_epoch: 1,
        state_digest: Sha512Digest::from_bytes([(seq + 20) as u8; 64]),
        prev_checkpoint_digest: prev,
    };
    let b1 = make_rec_t2(1, GENESIS_PREV_DIGEST);
    let ba1 = auth.append_checkpoint(b1.clone())?;
    let b2 = make_rec_t2(2, ba1.checkpoint_digest);
    let ba2 = auth.append_checkpoint(b2)?;
    let b3 = make_rec_t2(3, ba2.checkpoint_digest);
    let _ba3 = auth.append_checkpoint(b3)?;
    assert_eq!(auth.compact_tenant_log(&t2, 2)?, 1);

    let mut stale_b1 = b1;
    stale_b1.state_digest = Sha512Digest::from_bytes([0xEF; 64]);
    let pending_b1 = stale_b1.to_pending_advance()?;
    local.pending.insert(t2.clone(), (stale_b1, pending_b1));
    let mut coord = AnchorFirstCoordinator::with_os_rng(&mut auth, verifier)?;
    assert_eq!(
        coord.recover_superseded_pending_intent(&mut local, &t2),
        Ok(PendingIntentRecoveryOutcome::ClearedCompacted {
            superseded_sequence: 1,
            earliest_retained: 2,
            anchor_latest_sequence: 3,
        })
    );
    assert!(local.pending_intent(&t2)?.is_none());
    Ok(())
}

#[cfg(unix)]
#[test]
fn restore_anchor_read_and_compacted_recovery_enforce_every_compaction_guard()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new("munio-client-compact-guards")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (sk_auth, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "compact-guards");
    let (sk, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "compact-guards");
    let gov = distinct_gov_keys(suite, "compact-guards-gov");
    let policy = test_hybrid_policy(&gov);
    let mut auth = FileAnchorAuthority::open(
        dir.path().join("anchor"),
        AnchorAuthorityConfig::new(suite, sk_auth)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let t = TenantId::parse("01960a1b-2000-7000-8000-000000000806")?;
    let t_other = TenantId::parse("01960a1b-2000-7000-8000-000000000807")?;
    let make_rec = |tenant: &TenantId, seq: u64, prev: Sha512Digest| AnchoredFloorRecord {
        tenant_id: tenant.clone(),
        trust_root_id: 1,
        role_id: 1,
        sequence: seq,
        floors: FloorVector {
            trust_floor: seq,
            revocation_epoch: seq,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        key_set_epoch: 1,
        state_digest: Sha512Digest::from_bytes([(seq + 40) as u8; 64]),
        prev_checkpoint_digest: prev,
    };
    let a1 = auth.append_checkpoint(make_rec(&t, 1, GENESIS_PREV_DIGEST))?;
    let r2 = make_rec(&t, 2, a1.checkpoint_digest);
    let a2 = auth.append_checkpoint(r2.clone())?;
    let r3 = make_rec(&t, 3, a2.checkpoint_digest);
    let a3 = auth.append_checkpoint(r3.clone())?;
    let a4 = auth.append_checkpoint(make_rec(&t, 4, a3.checkpoint_digest))?;
    assert_eq!(auth.compact_tenant_log(&t, 2)?, 2);

    let real_marker = auth
        .read_rollover_marker(&t)?
        .ok_or("expected rollover marker")?;
    let real_first = auth.replay_range(&t, 3, 1)?[0].clone();

    let anchor_id = auth.anchor_id();
    let sign_entry =
        |record: AnchoredFloorRecord| -> Result<SignedCheckpointEntry, TrustAnchorError> {
            let digest = record.checkpoint_digest()?;
            let subject = crate::codec::encode_checkpoint_subject(anchor_id, &record)?;
            let envelope = munio_custody::sign::sign_cosignature_envelope(
                SignatureDomain::FreshnessAnchor,
                suite,
                &subject,
                &sk,
                &DeterministicAnchorCrypto,
            )
            .map_err(|_| TrustAnchorError::SigningFailed)?;
            Ok(SignedCheckpointEntry {
                anchor_id,
                record,
                checkpoint_digest: digest,
                envelope,
            })
        };
    let sign_marker =
        |payload: crate::RolloverMarkerPayload| -> Result<SignedRolloverMarker, TrustAnchorError> {
            let subject = crate::codec::encode_rollover_subject(&payload)?;
            let envelope = munio_custody::sign::sign_cosignature_envelope(
                SignatureDomain::FreshnessAnchor,
                suite,
                &subject,
                &sk,
                &DeterministicAnchorCrypto,
            )
            .map_err(|_| TrustAnchorError::SigningFailed)?;
            Ok(SignedRolloverMarker { payload, envelope })
        };
    let sign_head = |payload: AnchorHeadPayload| -> Result<SignedFreshHead, TrustAnchorError> {
        let subject = crate::codec::encode_fresh_head_subject(&payload)?;
        let envelope = munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            suite,
            &subject,
            &sk,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)?;
        Ok(SignedFreshHead { payload, envelope })
    };

    struct OverrideTransport<'a, T> {
        inner: &'a mut T,
        compact_earliest_override: Option<u64>,
        head_earliest_digest_override: Option<Sha512Digest>,
        marker_override: Option<SignedRolloverMarker>,
        first_retained_override: Option<SignedCheckpointEntry>,
        sign_head_fn: &'a dyn Fn(AnchorHeadPayload) -> Result<SignedFreshHead, TrustAnchorError>,
    }

    impl<T: AnchorTransport> AnchorTransport for OverrideTransport<'_, T> {
        fn append_checkpoint(
            &mut self,
            record: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            self.inner.append_checkpoint(record)
        }
        fn read_fresh_head(
            &self,
            tenant_id: &TenantId,
            nonce: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            let head = self.inner.read_fresh_head(tenant_id, nonce)?;
            if let Some(override_digest) = self.head_earliest_digest_override
                && let AnchorHeadPayload::Anchored {
                    anchor_id,
                    tenant_id,
                    nonce,
                    trust_root_id,
                    role_id,
                    latest_sequence,
                    latest_checkpoint_digest,
                    latest_floors,
                    latest_key_set_epoch,
                    signing_key_set_epoch,
                    latest_state_digest,
                    earliest_retained_sequence,
                    retired_head_digest,
                    ..
                } = head.payload
            {
                let payload = AnchorHeadPayload::Anchored {
                    anchor_id,
                    tenant_id,
                    nonce,
                    trust_root_id,
                    role_id,
                    latest_sequence,
                    latest_checkpoint_digest,
                    latest_floors,
                    latest_key_set_epoch,
                    signing_key_set_epoch,
                    latest_state_digest,
                    earliest_retained_sequence,
                    earliest_retained_checkpoint_digest: override_digest,
                    retired_head_digest,
                };
                return (self.sign_head_fn)(payload).map_err(AnchorTransportError::Protocol);
            }
            Ok(head)
        }
        fn lookup_by_digest(
            &self,
            tenant_id: &TenantId,
            checkpoint_digest: &Sha512Digest,
        ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
            self.inner.lookup_by_digest(tenant_id, checkpoint_digest)
        }
        fn replay_from(
            &self,
            tenant_id: &TenantId,
            from_sequence_inclusive: u64,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            self.inner.replay_from(tenant_id, from_sequence_inclusive)
        }
        fn replay_range(
            &self,
            tenant_id: &TenantId,
            from_sequence_inclusive: u64,
            max_entries: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            if from_sequence_inclusive == 3
                && let Some(ref entry) = self.first_retained_override
            {
                return Ok(vec![entry.clone()]);
            }
            match self
                .inner
                .replay_range(tenant_id, from_sequence_inclusive, max_entries)
            {
                Err(AnchorTransportError::Protocol(TrustAnchorError::HistoryCompacted {
                    earliest_retained,
                    requested,
                })) => Err(AnchorTransportError::Protocol(
                    TrustAnchorError::HistoryCompacted {
                        earliest_retained: self
                            .compact_earliest_override
                            .unwrap_or(earliest_retained),
                        requested,
                    },
                )),
                other => other,
            }
        }
        fn read_rollover_marker(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            if let Some(ref marker) = self.marker_override {
                return Ok(Some(marker.clone()));
            }
            self.inner.read_rollover_marker(tenant_id)
        }
    }

    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    // 1. Restore anchor read accepts exact earliest_retained == earliest_retained_sequence
    //    and fails closed (Unverifiable) when replay reports earliest_retained < head's boundary.
    let verifier = AnchorVerifier::new(policy, &pk_e1, &DeterministicAnchorCrypto);
    let rng = OsRngNonceProvider;
    let challenge_exact = IssuedAnchorChallenge::new_issued(t.clone(), rng.next_nonce()?);
    let read_exact =
        verifier
            .build_restore_anchor_read_from_transport(&auth, challenge_exact, 1, &mut |_| Ok(()));
    assert!(matches!(
        read_exact,
        munio_kernel::trust::RestoreAnchorRead::AssertedFreshVerified { .. }
    ));
    {
        let forged = OverrideTransport {
            inner: &mut auth,
            compact_earliest_override: Some(2),
            head_earliest_digest_override: None,
            marker_override: None,
            first_retained_override: None,
            sign_head_fn: &sign_head,
        };
        let challenge_forged = IssuedAnchorChallenge::new_issued(t.clone(), rng.next_nonce()?);
        let read_forged = verifier.build_restore_anchor_read_from_transport(
            &forged,
            challenge_forged,
            1,
            &mut |_| Ok(()),
        );
        assert_eq!(
            read_forged,
            munio_kernel::trust::RestoreAnchorRead::Unverifiable
        );
    }

    // 2. Single-field mismatch tests for rollover marker vs fresh head retention boundary.
    let mut stale_r2 = r2;
    stale_r2.state_digest = Sha512Digest::from_bytes([0xDD; 64]);
    let make_local = || -> Result<InMemoryIntentStore, Box<dyn std::error::Error>> {
        let mut local = InMemoryIntentStore::default();
        let pending = stale_r2.to_pending_advance()?;
        local.pending.insert(t.clone(), (stale_r2.clone(), pending));
        Ok(local)
    };

    let mut bad_marker_seq = real_marker.payload.clone();
    bad_marker_seq.first_retained_sequence = 2;
    let mut bad_marker_digest = real_marker.payload.clone();
    bad_marker_digest.retired_head_digest = Sha512Digest::from_bytes([0xAB; 64]);
    let auth_anchor_id = auth.anchor_id();
    for bad_marker in [
        sign_marker(bad_marker_seq)?,
        sign_marker(bad_marker_digest)?,
    ] {
        let mut local = make_local()?;
        let mut transport = OverrideTransport {
            inner: &mut auth,
            compact_earliest_override: None,
            head_earliest_digest_override: None,
            marker_override: Some(bad_marker),
            first_retained_override: None,
            sign_head_fn: &sign_head,
        };
        let mut coord = AnchorFirstCoordinator::with_os_rng(
            &mut transport,
            AnchorVerifier::new(
                policy.with_expected_anchor_id(auth_anchor_id),
                &pk_e1,
                &DeterministicAnchorCrypto,
            ),
        )?;
        assert_eq!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(
                    "cannot abandon pending intent: signed rollover marker disagrees with fresh head retention boundary"
                )
            ))
        );
    }

    // 3. Single-field mismatch tests for first_retained checkpoint coordinates (each clause isolated).
    let mut bad_tenant = r3.clone();
    bad_tenant.tenant_id = t_other;
    let mut bad_seq = r3.clone();
    bad_seq.sequence = 4;
    let mut bad_trust_root = r3.clone();
    bad_trust_root.trust_root_id = 99;
    let mut bad_role = r3.clone();
    bad_role.role_id = 99;
    let mut bad_prev = r3.clone();
    bad_prev.prev_checkpoint_digest = Sha512Digest::from_bytes([0xCD; 64]);
    let mut bad_digest_only = r3.clone();
    bad_digest_only.state_digest = Sha512Digest::from_bytes([0xFE; 64]);
    let mut bad_non_monotonic = r3;
    bad_non_monotonic.floors.trust_floor = 0;
    let bad_non_monotonic_entry = sign_entry(bad_non_monotonic)?;
    let bad_non_monotonic_digest = bad_non_monotonic_entry.checkpoint_digest;

    let make_matched_case = |record: AnchoredFloorRecord| -> Result<
        (SignedCheckpointEntry, Option<Sha512Digest>),
        TrustAnchorError,
    > {
        let entry = sign_entry(record)?;
        let digest = entry.checkpoint_digest;
        Ok((entry, Some(digest)))
    };

    let cases: Vec<(SignedCheckpointEntry, Option<Sha512Digest>)> = vec![
        make_matched_case(bad_tenant)?,
        make_matched_case(bad_seq)?,
        make_matched_case(bad_trust_root)?,
        make_matched_case(bad_role)?,
        make_matched_case(bad_prev)?,
        (sign_entry(bad_digest_only)?, None),
        // Match head's earliest_retained_checkpoint_digest so ONLY !is_monotonic_successor fails.
        (bad_non_monotonic_entry, Some(bad_non_monotonic_digest)),
    ];
    let _ = (real_first, a4);
    for (bad_entry, head_digest_override) in cases {
        let mut local = make_local()?;
        let mut transport = OverrideTransport {
            inner: &mut auth,
            compact_earliest_override: None,
            head_earliest_digest_override: head_digest_override,
            marker_override: None,
            first_retained_override: Some(bad_entry),
            sign_head_fn: &sign_head,
        };
        let mut coord = AnchorFirstCoordinator::with_os_rng(
            &mut transport,
            AnchorVerifier::new(
                policy.with_expected_anchor_id(auth_anchor_id),
                &pk_e1,
                &DeterministicAnchorCrypto,
            ),
        )?;
        assert_eq!(
            coord.recover_superseded_pending_intent(&mut local, &t),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(
                    "cannot abandon pending intent: earliest_retained checkpoint coordinate mismatch"
                )
            ))
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn expected_anchor_id_pins_ack_fresh_head_and_rollover_marker_against_cloned_anchor()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-anchor-id-pin")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "pin-gov");
    let (sk_a, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "pin-same-key");
    let (sk_b, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "pin-same-key");
    let mut auth_a = FileAnchorAuthority::open(
        dir.path().join("anchor-a"),
        AnchorAuthorityConfig::new(suite, sk_a)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let mut auth_b = FileAnchorAuthority::open(
        dir.path().join("anchor-b"),
        AnchorAuthorityConfig::new(suite, sk_b)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    assert_ne!(auth_a.anchor_id(), auth_b.anchor_id());

    let pinned_policy = test_hybrid_policy(&gov).with_expected_anchor_id(auth_a.anchor_id());
    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    let pinned_verifier = AnchorVerifier::new(pinned_policy, &pk_e1, &DeterministicAnchorCrypto);
    let unpinned_verifier =
        AnchorVerifier::new(test_hybrid_policy(&gov), &pk_e1, &DeterministicAnchorCrypto);
    let t = sample_tenant()?;
    let n1 = AnchorNonce::from_bytes([0x11; 32])?;
    let n2 = AnchorNonce::from_bytes([0x22; 32])?;

    // Empty fresh head: auth_a passes, cloned auth_b with identical keys is rejected.
    let empty_a = auth_a.read_fresh_head(&t, n1)?;
    let empty_b = auth_b.read_fresh_head(&t, n1)?;
    assert_eq!(
        pinned_verifier
            .verify_fresh_head(
                &empty_a,
                IssuedAnchorChallenge::new_issued(t.clone(), n1),
                &AnchorPinScope {
                    trust_root_id: 1,
                    role_id: 1
                },
                &InMemorySigningEpochFloorStore::new()
            )?
            .anchor_id(),
        auth_a.anchor_id()
    );
    assert!(matches!(
        pinned_verifier.verify_fresh_head(
            &empty_b,
            IssuedAnchorChallenge::new_issued(t.clone(), n1),
            &AnchorPinScope {
                trust_root_id: 1,
                role_id: 1
            },
            &InMemorySigningEpochFloorStore::new()
        ),
        Err(TrustAnchorError::CoordinateMismatch)
    ));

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
        sequence: 2,
        floors: FloorVector {
            trust_floor: 2,
            revocation_epoch: 2,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        state_digest: Sha512Digest::from_bytes([0x22; 64]),
        prev_checkpoint_digest: d1,
        ..r1.clone()
    };

    // Signed ack: auth_a passes, auth_b rejected by pinned policy, tampered ack.anchor_id
    // rejected even by unpinned verifier because anchor_id is bound into the signed subject.
    let ack_a = auth_a.append_checkpoint(r1.clone())?;
    let ack_b = auth_b.append_checkpoint(r1)?;
    let _ = pinned_verifier.verify_ack(&ack_a, &InMemorySigningEpochFloorStore::new())?;
    assert!(matches!(
        pinned_verifier.verify_ack(&ack_b, &InMemorySigningEpochFloorStore::new()),
        Err(TrustAnchorError::CoordinateMismatch)
    ));
    let mut tampered_ack = ack_a;
    tampered_ack.anchor_id = auth_b.anchor_id();
    assert!(matches!(
        unpinned_verifier.verify_ack(&tampered_ack, &InMemorySigningEpochFloorStore::new()),
        Err(TrustAnchorError::CoordinateMismatch)
    ));

    // Anchored fresh head & rollover marker: auth_a passes, auth_b rejected by pinned policy.
    let _ = auth_a.append_checkpoint(r2.clone())?;
    let _ = auth_b.append_checkpoint(r2)?;
    let head_a = auth_a.read_fresh_head(&t, n2)?;
    let head_b = auth_b.read_fresh_head(&t, n2)?;
    let _ = pinned_verifier.verify_fresh_head(
        &head_a,
        IssuedAnchorChallenge::new_issued(t.clone(), n2),
        &AnchorPinScope {
            trust_root_id: 1,
            role_id: 1,
        },
        &InMemorySigningEpochFloorStore::new(),
    )?;
    assert!(matches!(
        pinned_verifier.verify_fresh_head(
            &head_b,
            IssuedAnchorChallenge::new_issued(t.clone(), n2),
            &AnchorPinScope {
                trust_root_id: 1,
                role_id: 1
            },
            &InMemorySigningEpochFloorStore::new()
        ),
        Err(TrustAnchorError::CoordinateMismatch)
    ));
    let _ = auth_a.compact_tenant_log(&t, 1)?;
    let _ = auth_b.compact_tenant_log(&t, 1)?;
    let Some(marker_a) = auth_a.read_rollover_marker(&t)? else {
        return Err(TrustAnchorError::InvalidInput("missing marker_a"));
    };
    let Some(marker_b) = auth_b.read_rollover_marker(&t)? else {
        return Err(TrustAnchorError::InvalidInput("missing marker_b"));
    };
    pinned_verifier.verify_rollover_marker(
        &marker_a,
        &t,
        &InMemorySigningEpochFloorStore::new(),
    )?;
    assert!(matches!(
        pinned_verifier.verify_rollover_marker(
            &marker_b,
            &t,
            &InMemorySigningEpochFloorStore::new()
        ),
        Err(TrustAnchorError::CoordinateMismatch)
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn restore_anchor_read_requires_exact_earliest_retained_match_live_and_offline()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-anchor-compact-eq")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "ceq-gov");
    let policy = test_hybrid_policy(&gov);
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ceq");
    let mut auth = FileAnchorAuthority::open(
        dir.path().join("anchor"),
        AnchorAuthorityConfig::new(suite, sk)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    let verifier = AnchorVerifier::new(policy, &pk_e1, &DeterministicAnchorCrypto);
    let t = sample_tenant()?;

    let mut prev = GENESIS_PREV_DIGEST;
    let mut cp1 = None;
    for seq in 1u64..=4 {
        let rec = AnchoredFloorRecord {
            tenant_id: t.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: seq,
            floors: FloorVector {
                trust_floor: seq,
                revocation_epoch: seq,
                profile_epoch: 1,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([seq as u8; 64]),
            prev_checkpoint_digest: prev,
        };
        if seq == 1 {
            cp1 = Some(rec.to_floor_checkpoint());
        }
        prev = rec.checkpoint_digest()?;
        let _ = auth.append_checkpoint(rec)?;
    }
    let Some(local_cp) = cp1 else {
        return Err(TrustAnchorError::InvalidInput("missing cp1"));
    };
    // Compact through seq=2 so signed head reports earliest_retained_sequence = 3.
    let _ = auth.compact_tenant_log(&t, 2)?;
    let n1 = AnchorNonce::from_bytes([0x31; 32])?;
    let head = auth.read_fresh_head(&t, n1)?;

    // Offline: exact earliest_retained == 3 maps to AssertedFreshVerified/Incomplete, while
    // mismatched values (< 3 or > 3) fail closed as Unverifiable.
    assert!(matches!(
        verifier.to_restore_anchor_read(RestoreAdmissionInput {
            anchor_pin_scope: AnchorPinScope {
                trust_root_id: 1,
                role_id: 1
            },
            signing_epoch_floor_store: &InMemorySigningEpochFloorStore::new(),
            challenge: IssuedAnchorChallenge::new_issued(t.clone(), n1),
            backup_tenant: &t,
            backup_epoch: 1,
            backup_digest: &local_cp.state_digest,
            local_epoch: 1,
            head_result: Ok(head.clone()),
            replay_evidence: RestoreReplayEvidence::Compacted {
                earliest_retained: 3,
            },
        }),
        RestoreAnchorRead::AssertedFreshVerified {
            replay_chain: AssertedReplayChain::Incomplete,
            ..
        }
    ));
    for forged_earliest in [2u64, 4u64] {
        assert_eq!(
            verifier.to_restore_anchor_read(RestoreAdmissionInput {
                anchor_pin_scope: AnchorPinScope {
                    trust_root_id: 1,
                    role_id: 1
                },
                signing_epoch_floor_store: &InMemorySigningEpochFloorStore::new(),
                challenge: IssuedAnchorChallenge::new_issued(t.clone(), n1),
                backup_tenant: &t,
                backup_epoch: 1,
                backup_digest: &local_cp.state_digest,
                local_epoch: 1,
                head_result: Ok(head.clone()),
                replay_evidence: RestoreReplayEvidence::Compacted {
                    earliest_retained: forged_earliest,
                },
            }),
            RestoreAnchorRead::Unverifiable
        );
    }

    // Live: spoofed HistoryCompacted with earliest_retained != signed head (both < and >)
    // fails closed as Unverifiable.
    struct SpoofedCompactTransport<'a, S: SignatureSigner> {
        inner: &'a FileAnchorAuthority<S>,
        forged_earliest: u64,
    }
    impl<S: SignatureSigner> AnchorTransport for SpoofedCompactTransport<'_, S> {
        fn append_checkpoint(
            &mut self,
            _: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            Err(AnchorTransportError::Unavailable(String::from("unused")))
        }
        fn read_fresh_head(
            &self,
            tenant_id: &TenantId,
            nonce: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            self.inner
                .read_fresh_head(tenant_id, nonce)
                .map_err(map_authority_error)
        }
        fn lookup_by_digest(
            &self,
            _: &TenantId,
            _: &Sha512Digest,
        ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(None)
        }
        fn replay_from(
            &self,
            _: &TenantId,
            from_seq: u64,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            Err(AnchorTransportError::Protocol(
                TrustAnchorError::HistoryCompacted {
                    earliest_retained: self.forged_earliest,
                    requested: from_seq,
                },
            ))
        }
        fn replay_range(
            &self,
            _: &TenantId,
            from_seq: u64,
            _: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            Err(AnchorTransportError::Protocol(
                TrustAnchorError::HistoryCompacted {
                    earliest_retained: self.forged_earliest,
                    requested: from_seq,
                },
            ))
        }
        fn read_rollover_marker(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            self.inner
                .read_rollover_marker(tenant_id)
                .map_err(map_authority_error)
        }
    }
    for forged_earliest in [2u64, 4u64] {
        let spoofed = SpoofedCompactTransport {
            inner: &auth,
            forged_earliest,
        };
        let n_live = AnchorNonce::from_bytes([0x40 + forged_earliest as u8; 32])?;
        assert_eq!(
            verifier.build_restore_anchor_read_from_transport(
                &spoofed,
                IssuedAnchorChallenge::new_issued(t.clone(), n_live),
                1,
                &mut |_| Ok(()),
            ),
            RestoreAnchorRead::Unverifiable
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn head_digest_mismatch_on_idempotent_ack_and_pending_retry_fails_closed_with_conflict()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-anchor-head-digest-conflict")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "hdc-gov");
    let policy = test_hybrid_policy(&gov);
    let (sk_a, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hdc-same-key");
    let (sk_b, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hdc-same-key");
    let mut auth_a = FileAnchorAuthority::open(
        dir.path().join("anchor-a"),
        AnchorAuthorityConfig::new(suite, sk_a)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let mut auth_b = FileAnchorAuthority::open(
        dir.path().join("anchor-b"),
        AnchorAuthorityConfig::new(suite, sk_b)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    let verifier = AnchorVerifier::new(policy, &pk_e1, &DeterministicAnchorCrypto);
    let t = sample_tenant()?;

    // Same tenant, sequence=1, state_digest, trust_root_id, role_id, but DIFFERENT floors so
    // checkpoint_digest differs between auth_a (replayed) and auth_b (signed head).
    let rec_a = AnchoredFloorRecord {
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
    let rec_b = AnchoredFloorRecord {
        floors: FloorVector {
            trust_floor: 9,
            revocation_epoch: 1,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        ..rec_a.clone()
    };
    let _ = auth_a.append_checkpoint(rec_a.clone())?;
    let _ = auth_b.append_checkpoint(rec_b)?;

    struct SplitHeadReplayTransport<'a, S: SignatureSigner> {
        head_auth: &'a FileAnchorAuthority<S>,
        replay_auth: &'a FileAnchorAuthority<S>,
    }
    impl<S: SignatureSigner> AnchorTransport for SplitHeadReplayTransport<'_, S> {
        fn append_checkpoint(
            &mut self,
            _: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            Err(AnchorTransportError::Unavailable(String::from(
                "must-not-append",
            )))
        }
        fn read_fresh_head(
            &self,
            tenant_id: &TenantId,
            nonce: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            self.head_auth
                .read_fresh_head(tenant_id, nonce)
                .map_err(map_authority_error)
        }
        fn lookup_by_digest(
            &self,
            tenant_id: &TenantId,
            digest: &Sha512Digest,
        ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
            self.replay_auth
                .lookup_by_digest(tenant_id, digest)
                .map_err(map_authority_error)
        }
        fn replay_from(
            &self,
            tenant_id: &TenantId,
            from_seq: u64,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            self.replay_auth
                .replay_from(tenant_id, from_seq)
                .map_err(map_authority_error)
        }
        fn replay_range(
            &self,
            tenant_id: &TenantId,
            from_seq: u64,
            max_entries: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            self.replay_auth
                .replay_range(tenant_id, from_seq, max_entries)
                .map_err(map_authority_error)
        }
        fn read_rollover_marker(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            self.head_auth
                .read_rollover_marker(tenant_id)
                .map_err(map_authority_error)
        }
    }

    // 1. VerifiedFreshnessAnchorClient::acknowledge rejects replay/head digest mismatch
    //    as an unauthenticated/inconsistent log observation (`CorruptLog` / `Uncertain`) so
    //    callers preserve pending intents rather than silently withdrawing them.
    let mut client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
        SplitHeadReplayTransport {
            head_auth: &auth_b,
            replay_auth: &auth_a,
        },
        verifier,
        SeqNonce(AtomicU64::new(0)),
        1,
        1,
        1,
    )?;
    assert_eq!(
        acknowledge_checkpoint(&mut client, rec_a.to_floor_checkpoint()),
        Err(TrustAnchorError::CorruptLog(
            "replay head entry disagrees with attested current head checkpoint"
        ))
    );

    // 2. AnchorFirstCoordinator::retry_pending_advance rejects local-floor/head digest
    //    mismatch with Conflict even when local floor matches pending candidate_cp and
    //    replay_auth holds rec_a.
    let mut store = InMemoryIntentStore::default();
    store.floors.insert(t.clone(), rec_a.to_floor_checkpoint());
    let p_a = rec_a.to_pending_advance()?;
    store.pending.insert(t.clone(), (rec_a, p_a));
    let mut split_tr = SplitHeadReplayTransport {
        head_auth: &auth_b,
        replay_auth: &auth_a,
    };
    let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
        &mut split_tr,
        verifier,
        SeqNonce(AtomicU64::new(10)),
    );
    assert_eq!(
        coord.retry_pending_advance(&mut store, &t),
        Err(CoordinatorError::Anchor(TrustAnchorError::Conflict {
            sequence: 1
        }))
    );
    Ok(())
}

#[test]
fn checkpoint_anchor_id_binding_blocks_cross_anchor_replay_and_splicing()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new("munio-checkpoint-anchor-id-binding")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "cp-anchor-bind-gov");
    let (sk_a, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cp-anchor-bind-key");
    let (sk_b, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cp-anchor-bind-key");
    let mut auth_a = FileAnchorAuthority::open(
        dir.path().join("anchor-a"),
        AnchorAuthorityConfig::new(suite, sk_a)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let mut auth_b = FileAnchorAuthority::open(
        dir.path().join("anchor-b"),
        AnchorAuthorityConfig::new(suite, sk_b)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    assert_ne!(auth_a.anchor_id(), auth_b.anchor_id());

    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    let pinned_verifier = AnchorVerifier::new(
        test_hybrid_policy(&gov).with_expected_anchor_id(auth_a.anchor_id()),
        &pk_e1,
        &DeterministicAnchorCrypto,
    );
    let unpinned_verifier =
        AnchorVerifier::new(test_hybrid_policy(&gov), &pk_e1, &DeterministicAnchorCrypto);
    let t = TenantId::parse("01960a1b-3000-7000-8000-000000000901")?;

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
        state_digest: Sha512Digest::from_bytes([0x31; 64]),
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
    };
    let d1 = r1.checkpoint_digest()?;
    let r2 = AnchoredFloorRecord {
        sequence: 2,
        floors: FloorVector {
            trust_floor: 2,
            revocation_epoch: 2,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        state_digest: Sha512Digest::from_bytes([0x32; 64]),
        prev_checkpoint_digest: d1,
        ..r1.clone()
    };
    let d2 = r2.checkpoint_digest()?;
    let r3 = AnchoredFloorRecord {
        sequence: 3,
        floors: FloorVector {
            trust_floor: 3,
            revocation_epoch: 3,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        state_digest: Sha512Digest::from_bytes([0x33; 64]),
        prev_checkpoint_digest: d2,
        ..r1.clone()
    };
    let r2_conflict = AnchoredFloorRecord {
        state_digest: Sha512Digest::from_bytes([0xee; 64]),
        ..r2.clone()
    };

    let _ = auth_a.append_checkpoint(r1.clone())?;
    let _ = auth_a.append_checkpoint(r2.clone())?;
    let _ = auth_a.append_checkpoint(r3.clone())?;

    let _ = auth_b.append_checkpoint(r1.clone())?;
    let _ = auth_b.append_checkpoint(r2_conflict.clone())?;

    let entries_a = auth_a.replay_from(&t, 1)?;
    let entries_b = auth_b.replay_from(&t, 1)?;
    assert_eq!(entries_a.len(), 3);
    assert_eq!(entries_b.len(), 2);

    // 1. Direct verify_checkpoint_entry enforces subject parity AND expected_anchor_id pinning.
    pinned_verifier.verify_checkpoint_entry(&entries_a[0])?;
    assert_eq!(
        pinned_verifier.verify_checkpoint_entry(&entries_b[0]),
        Err(TrustAnchorError::CoordinateMismatch)
    );
    let mut tampered_entry = entries_a[0].clone();
    tampered_entry.anchor_id = auth_b.anchor_id();
    assert_eq!(
        unpinned_verifier.verify_checkpoint_entry(&tampered_entry),
        Err(TrustAnchorError::CoordinateMismatch)
    );

    // 2. verify_replay_chain rejects both a cloned-anchor chain (pinned) and a cross-anchor
    //    spliced chain `[e1_from_a, e2_from_b]` even under an unpinned verifier.
    assert_eq!(
        pinned_verifier.verify_replay_chain(&t, &entries_b, 1, 2, &entries_b[1].checkpoint_digest,),
        Err(TrustAnchorError::CoordinateMismatch)
    );
    assert_eq!(
        unpinned_verifier.verify_replay_chain(
            &t,
            &[entries_a[0].clone(), entries_b[1].clone()],
            1,
            2,
            &entries_b[1].checkpoint_digest,
        ),
        Err(TrustAnchorError::CoordinateMismatch)
    );

    // 3. to_restore_anchor_read fails closed when head comes from auth_a and replay comes from
    //    auth_b (even with identical record digests and unpinned verifier).
    let n_restore = AnchorNonce::from_bytes([0x61; 32])?;
    let head_a_for_restore = auth_a.read_fresh_head(&t, n_restore)?;
    let mut auth_b_same = FileAnchorAuthority::open(
        dir.path().join("anchor-b-same"),
        AnchorAuthorityConfig::new(
            suite,
            DeterministicAnchorCrypto::keypair_for_suite(suite, "cp-anchor-bind-key").0,
        )
        .with_ephemeral_in_memory_high_water_store()
        .with_excluded_governance_keys(gov.clone())
        .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
            vec![EpochTrustedKeys::new(1, pk.clone())],
            Arc::new(DeterministicAnchorCrypto),
        )),
        DeterministicAnchorCrypto,
    )?;
    let _ = auth_b_same.append_checkpoint(r1.clone())?;
    let _ = auth_b_same.append_checkpoint(r2.clone())?;
    let _ = auth_b_same.append_checkpoint(r3.clone())?;
    let entries_b_same = auth_b_same.replay_from(&t, 1)?;
    assert_eq!(
        unpinned_verifier.to_restore_anchor_read(RestoreAdmissionInput {
            anchor_pin_scope: AnchorPinScope {
                trust_root_id: 1,
                role_id: 1
            },
            signing_epoch_floor_store: &InMemorySigningEpochFloorStore::new(),
            challenge: IssuedAnchorChallenge::new_issued(t.clone(), n_restore),
            backup_tenant: &t,
            backup_epoch: 1,
            backup_digest: &d1,
            local_epoch: 0,
            head_result: Ok(head_a_for_restore),
            replay_evidence: RestoreReplayEvidence::Entries(&entries_b_same),
        }),
        RestoreAnchorRead::Unverifiable
    );

    // 4. AnchorFirstCoordinator::advance_floor rejects a replayed Conflict checkpoint signed by
    //    a different AnchorId (tested under BOTH pinned and unpinned verifiers) and preserves
    //    the pending intent without clearing it.
    let r1_conflict = AnchoredFloorRecord {
        state_digest: Sha512Digest::from_bytes([0xed; 64]),
        ..r1.clone()
    };
    let mut auth_b_conflict = FileAnchorAuthority::open(
        dir.path().join("anchor-b-conflict"),
        AnchorAuthorityConfig::new(
            suite,
            DeterministicAnchorCrypto::keypair_for_suite(suite, "cp-anchor-bind-key").0,
        )
        .with_ephemeral_in_memory_high_water_store()
        .with_excluded_governance_keys(gov.clone())
        .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
            vec![EpochTrustedKeys::new(1, pk.clone())],
            Arc::new(DeterministicAnchorCrypto),
        )),
        DeterministicAnchorCrypto,
    )?;
    let _ = auth_b_conflict.append_checkpoint(r1_conflict)?;
    let conflict_entry_from_b = auth_b_conflict.replay_from(&t, 1)?[0].clone();
    let auth_a_id = auth_a.anchor_id();
    for (label, active_verifier) in [("pinned", pinned_verifier), ("unpinned", unpinned_verifier)] {
        let mut store = InMemoryIntentStore::default();
        let conflict_head_entry = conflict_entry_from_b.clone();
        let conflict_clone = conflict_entry_from_b.clone();
        let head_calls = AtomicUsize::new(0);
        let mut tr = ScriptedTransport::with_head_fn(
            move |tenant, nonce| {
                let (sk_h, _) =
                    DeterministicAnchorCrypto::keypair_for_suite(suite, "cp-anchor-bind-key");
                if head_calls.fetch_add(1, Ordering::Relaxed) == 0 {
                    sign_empty_head_for_key(suite, &sk_h, auth_a_id, tenant, nonce)
                } else {
                    sign_anchored_head_for_entry(
                        suite,
                        &sk_h,
                        auth_a_id,
                        &conflict_head_entry,
                        nonce,
                        1,
                    )
                }
            },
            || {
                Err(AnchorTransportError::Protocol(TrustAnchorError::Conflict {
                    sequence: 1,
                }))
            },
        )
        .with_replay(move || Ok(vec![conflict_clone.clone()]));
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut tr,
            active_verifier,
            SeqNonce(AtomicU64::new(100)),
        );
        assert_eq!(
            coord.advance_floor(&mut store, r1.clone()),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::CoordinateMismatch
            )),
            "{label}: cross-anchor Conflict replay must fail closed with CoordinateMismatch"
        );
        assert!(
            store.pending.contains_key(&t),
            "{label}: pending intent must remain intact after cross-anchor Conflict rejection"
        );
    }

    // 5. retry_pending_advance rejects lookup_by_digest entry from a different AnchorId even
    //    when local floor matches candidate_cp and the record bytes match.
    struct CrossAnchorLookupTransport<'a> {
        head_auth: &'a FileAnchorAuthority<DeterministicAnchorCrypto>,
        lookup_entry: SignedCheckpointEntry,
    }
    impl AnchorTransport for CrossAnchorLookupTransport<'_> {
        fn append_checkpoint(
            &mut self,
            _: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            Err(AnchorTransportError::Unavailable(String::from("unused")))
        }
        fn read_fresh_head(
            &self,
            tenant_id: &TenantId,
            nonce: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            self.head_auth
                .read_fresh_head(tenant_id, nonce)
                .map_err(AnchorTransportError::Protocol)
        }
        fn lookup_by_digest(
            &self,
            _: &TenantId,
            _: &Sha512Digest,
        ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(Some(self.lookup_entry.clone()))
        }
        fn replay_from(
            &self,
            _: &TenantId,
            _: u64,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(vec![self.lookup_entry.clone()])
        }
        fn replay_range(
            &self,
            _: &TenantId,
            _: u64,
            _: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(vec![self.lookup_entry.clone()])
        }
        fn read_rollover_marker(
            &self,
            _: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            Ok(None)
        }
    }
    let mut lookup_store = InMemoryIntentStore::default();
    lookup_store
        .floors
        .insert(t.clone(), r3.to_floor_checkpoint());
    let p3 = r3.to_pending_advance()?;
    lookup_store.pending.insert(t.clone(), (r3.clone(), p3));
    let mut cross_lookup_tr = CrossAnchorLookupTransport {
        head_auth: &auth_a,
        lookup_entry: entries_b_same[2].clone(),
    };
    let mut coord_lookup = AnchorFirstCoordinator::new_with_test_nonce_provider(
        &mut cross_lookup_tr,
        unpinned_verifier,
        SeqNonce(AtomicU64::new(200)),
    );
    assert_eq!(
        coord_lookup.retry_pending_advance(&mut lookup_store, &t),
        Err(CoordinatorError::Anchor(
            TrustAnchorError::CoordinateMismatch
        ))
    );

    // 6. VerifiedFreshnessAnchorClient::acknowledge idempotent retry rejects head/replay
    //    AnchorId mismatch even when record and digest match.
    let mut cross_ack_client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
        CrossAnchorLookupTransport {
            head_auth: &auth_a,
            lookup_entry: entries_b_same[2].clone(),
        },
        unpinned_verifier,
        SeqNonce(AtomicU64::new(300)),
        1,
        1,
        1,
    )?;
    assert_eq!(
        acknowledge_checkpoint(&mut cross_ack_client, r3.to_floor_checkpoint()),
        Err(TrustAnchorError::CoordinateMismatch)
    );

    // 7. resolve_protocol_rejection treats cross-anchor replay as Unresolved (returns Unknown
    //    and preserves pending intent rather than committing or clearing).
    struct CrossAnchorRejectTransport<'a> {
        head_auth: &'a FileAnchorAuthority<DeterministicAnchorCrypto>,
        replay_entry: SignedCheckpointEntry,
    }
    impl AnchorTransport for CrossAnchorRejectTransport<'_> {
        fn append_checkpoint(
            &mut self,
            _: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            Err(AnchorTransportError::Protocol(
                TrustAnchorError::ChainBroken { sequence: 3 },
            ))
        }
        fn read_fresh_head(
            &self,
            tenant_id: &TenantId,
            nonce: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            self.head_auth
                .read_fresh_head(tenant_id, nonce)
                .map_err(AnchorTransportError::Protocol)
        }
        fn lookup_by_digest(
            &self,
            _: &TenantId,
            _: &Sha512Digest,
        ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(None)
        }
        fn replay_from(
            &self,
            _: &TenantId,
            _: u64,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(vec![self.replay_entry.clone()])
        }
        fn replay_range(
            &self,
            _: &TenantId,
            _: u64,
            _: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(vec![self.replay_entry.clone()])
        }
        fn read_rollover_marker(
            &self,
            _: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            Ok(None)
        }
    }
    let mut rej_store = InMemoryIntentStore::default();
    rej_store.floors.insert(t.clone(), r2.to_floor_checkpoint());
    let p3_rej = r3.to_pending_advance()?;
    rej_store.pending.insert(t.clone(), (r3.clone(), p3_rej));
    let mut cross_rej_tr = CrossAnchorRejectTransport {
        head_auth: &auth_a,
        replay_entry: entries_b_same[2].clone(),
    };
    let mut coord_rej = AnchorFirstCoordinator::new_with_test_nonce_provider(
        &mut cross_rej_tr,
        unpinned_verifier,
        SeqNonce(AtomicU64::new(400)),
    );
    assert_eq!(
        coord_rej.retry_pending_advance(&mut rej_store, &t),
        Err(CoordinatorError::Anchor(TrustAnchorError::ChainBroken {
            sequence: 3
        }))
    );
    assert!(rej_store.pending.contains_key(&t));

    // 8. abandon_compacted_pending_intent rejects cross-anchor rollover marker AND cross-anchor
    //    first_retained checkpoint even under an unpinned verifier.
    assert_eq!(auth_a.compact_tenant_log(&t, 1)?, 2);
    assert_eq!(auth_b_same.compact_tenant_log(&t, 1)?, 2);
    let marker_a = auth_a.read_rollover_marker(&t)?.ok_or("missing marker_a")?;
    let marker_b = auth_b_same
        .read_rollover_marker(&t)?
        .ok_or("missing marker_b")?;
    let first_retained_a = auth_a.replay_range(&t, 3, 1)?[0].clone();
    let first_retained_b = auth_b_same.replay_range(&t, 3, 1)?[0].clone();

    struct CrossAnchorCompactTransport<'a> {
        head_auth: &'a FileAnchorAuthority<DeterministicAnchorCrypto>,
        marker: SignedRolloverMarker,
        first_retained: SignedCheckpointEntry,
    }
    impl AnchorTransport for CrossAnchorCompactTransport<'_> {
        fn append_checkpoint(
            &mut self,
            _: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            Err(AnchorTransportError::Unavailable(String::from("unused")))
        }
        fn read_fresh_head(
            &self,
            tenant_id: &TenantId,
            nonce: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            self.head_auth
                .read_fresh_head(tenant_id, nonce)
                .map_err(AnchorTransportError::Protocol)
        }
        fn lookup_by_digest(
            &self,
            _: &TenantId,
            _: &Sha512Digest,
        ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(None)
        }
        fn replay_from(
            &self,
            _: &TenantId,
            _: u64,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(vec![self.first_retained.clone()])
        }
        fn replay_range(
            &self,
            _: &TenantId,
            from_seq: u64,
            _: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            if from_seq < 3 {
                return Err(AnchorTransportError::Protocol(
                    TrustAnchorError::HistoryCompacted {
                        earliest_retained: 3,
                        requested: from_seq,
                    },
                ));
            }
            Ok(vec![self.first_retained.clone()])
        }
        fn read_rollover_marker(
            &self,
            _: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            Ok(Some(self.marker.clone()))
        }
    }

    for (case_label, marker, first_retained) in [
        ("marker from auth_b", marker_b, first_retained_a),
        ("first_retained from auth_b", marker_a, first_retained_b),
    ] {
        let mut compact_store = InMemoryIntentStore::default();
        let p1 = r1.to_pending_advance()?;
        compact_store.pending.insert(t.clone(), (r1.clone(), p1));
        let mut compact_tr = CrossAnchorCompactTransport {
            head_auth: &auth_a,
            marker,
            first_retained,
        };
        let mut coord_compact = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut compact_tr,
            unpinned_verifier,
            SeqNonce(AtomicU64::new(500)),
        );
        assert!(
            matches!(
                coord_compact.recover_superseded_pending_intent(&mut compact_store, &t),
                Err(CoordinatorError::Anchor(
                    TrustAnchorError::VerificationFailed(_)
                ))
            ),
            "{case_label}: cross-anchor compaction artifact must be rejected"
        );
        assert!(compact_store.pending.contains_key(&t));
    }

    Ok(())
}

#[test]
fn shared_key_cross_anchor_acks_and_unpinned_acknowledge_record_fail_closed()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-cross-anchor-ack-rejected")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (sk_a, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "shared-ack-key");
    let (sk_b, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "shared-ack-key");
    let (_, gov) = DeterministicAnchorCrypto::keypair_for_suite(suite, "shared-ack-gov");
    let auth_a = FileAnchorAuthority::open(
        dir.path().join("anchor-a"),
        AnchorAuthorityConfig::new(suite, sk_a)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let mut auth_b = FileAnchorAuthority::open(
        dir.path().join("anchor-b"),
        AnchorAuthorityConfig::new(suite, sk_b)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    assert_ne!(auth_a.anchor_id(), auth_b.anchor_id());

    let t = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ca")
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
    let r1 = AnchoredFloorRecord {
        tenant_id: t.clone(),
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
    let ack_from_b = auth_b.append_checkpoint(r1.clone())?;

    struct SplitHeadAckTransport<'a> {
        head_auth: &'a FileAnchorAuthority<DeterministicAnchorCrypto>,
        ack_from_b: SignedAnchorAck,
    }
    impl AnchorTransport for SplitHeadAckTransport<'_> {
        fn append_checkpoint(
            &mut self,
            _: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            Ok(self.ack_from_b.clone())
        }
        fn read_fresh_head(
            &self,
            tenant_id: &TenantId,
            nonce: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            self.head_auth
                .read_fresh_head(tenant_id, nonce)
                .map_err(AnchorTransportError::Protocol)
        }
        fn lookup_by_digest(
            &self,
            tenant_id: &TenantId,
            checkpoint_digest: &Sha512Digest,
        ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
            self.head_auth
                .lookup_by_digest(tenant_id, checkpoint_digest)
                .map_err(AnchorTransportError::Protocol)
        }
        fn replay_from(
            &self,
            tenant_id: &TenantId,
            from_sequence: u64,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            self.head_auth
                .replay_from(tenant_id, from_sequence)
                .map_err(AnchorTransportError::Protocol)
        }
        fn replay_range(
            &self,
            tenant_id: &TenantId,
            from_sequence: u64,
            max_entries: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            self.head_auth
                .replay_range(tenant_id, from_sequence, max_entries)
                .map_err(AnchorTransportError::Protocol)
        }
        fn read_rollover_marker(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            self.head_auth
                .read_rollover_marker(tenant_id)
                .map_err(AnchorTransportError::Protocol)
        }
    }

    // Unpinned policy (expected_anchor_id == None): both anchors share signing keys.
    let unpinned_policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_checkpoint_trust_policy(CheckpointTrustPolicy::ConsistentChainOnly)
        .with_key_set_epoch(1);
    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    let unpinned_verifier =
        AnchorVerifier::new(unpinned_policy, &pk_e1, &DeterministicAnchorCrypto);

    // 1. AnchorFirstCoordinator::advance_floor rejects an ack signed by anchor B after reading
    //    anchor A's fresh head, and NEVER commits the local floor.
    let mut local = InMemoryIntentStore::default();
    let mut split_tr = SplitHeadAckTransport {
        head_auth: &auth_a,
        ack_from_b: ack_from_b.clone(),
    };
    let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
        &mut split_tr,
        unpinned_verifier,
        SeqNonce(AtomicU64::new(10)),
    );
    assert_eq!(
        coord.advance_floor(&mut local, r1.clone()),
        Err(CoordinatorError::Anchor(
            TrustAnchorError::CoordinateMismatch
        ))
    );
    assert!(
        !local.floors.contains_key(&t),
        "cross-anchor ack must never commit local floor"
    );

    // 2. VerifiedFreshnessAnchorClient::acknowledge rejects an ack signed by anchor B after
    //    reading anchor A's fresh head.
    let mut client_split = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
        SplitHeadAckTransport {
            head_auth: &auth_a,
            ack_from_b: ack_from_b.clone(),
        },
        unpinned_verifier,
        SeqNonce(AtomicU64::new(20)),
        1,
        1,
        1,
    )?;
    assert_eq!(
        acknowledge_checkpoint(&mut client_split, r1.to_floor_checkpoint()),
        Err(TrustAnchorError::CoordinateMismatch)
    );

    // 3. Direct VerifiedFreshnessAnchorClient::acknowledge_record without any pinned anchor
    //    identity fails closed BEFORE contacting the transport.
    let mut client_unpinned = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
        SplitHeadAckTransport {
            head_auth: &auth_a,
            ack_from_b,
        },
        unpinned_verifier,
        SeqNonce(AtomicU64::new(30)),
        1,
        1,
        1,
    )?;
    assert!(matches!(
        client_unpinned.acknowledge_record(r1.clone()),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    // 4. After latest_anchor pins anchor A, acknowledge_record rejects anchor B's ack with
    //    CoordinateMismatch.
    assert_eq!(client_unpinned.latest_anchor(&t)?, None);
    assert_eq!(
        client_unpinned.acknowledge_record(r1),
        Err(TrustAnchorError::CoordinateMismatch)
    );

    Ok(())
}

#[test]
fn retry_pending_advance_validates_successor_against_head_and_reconciles_committed_crash()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-retry-successor-and-reconcile")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "retry-succ-key");
    let (_, gov) = DeterministicAnchorCrypto::keypair_for_suite(suite, "retry-succ-gov");
    let epoch2_pk = [EpochTrustedKeys::new(2, pk.clone())];
    let mut auth = FileAnchorAuthority::open(
        dir.path().join("anchor"),
        AnchorAuthorityConfig::new(suite, sk)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(
                AnchorTailAuthenticator::hybrid_genesis(
                    epoch2_pk.to_vec(),
                    Arc::new(DeterministicAnchorCrypto),
                )
                .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(2)),
            ),
        DeterministicAnchorCrypto,
    )?;
    let verifier = AnchorVerifier::new(
        AnchorCryptoPolicy::default_hybrid_genesis()
            .with_governance_keys(&gov)
            .with_checkpoint_trust_policy(CheckpointTrustPolicy::ConsistentChainOnly)
            .with_key_set_epoch(2)
            .with_expected_anchor_id(auth.anchor_id()),
        &epoch2_pk,
        &DeterministicAnchorCrypto,
    );

    let t = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789cb")
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
    let r1 = AnchoredFloorRecord {
        tenant_id: t.clone(),
        trust_root_id: 1,
        role_id: 1,
        sequence: 1,
        floors: FloorVector {
            trust_floor: 1,
            revocation_epoch: 5,
            profile_epoch: 1,
            recovery_generation: 1,
        },
        key_set_epoch: 2,
        state_digest: Sha512Digest::from_bytes([0x51; 64]),
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
    };
    let d1 = r1.checkpoint_digest()?;
    let _ack1 = auth.append_checkpoint(r1.clone())?;

    struct RefAuthTransport<'a>(
        &'a mut FileAnchorAuthority<DeterministicAnchorCrypto>,
        AtomicUsize,
    );
    impl AnchorTransport for RefAuthTransport<'_> {
        fn append_checkpoint(
            &mut self,
            record: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            self.1.fetch_add(1, Ordering::Relaxed);
            self.0
                .append_checkpoint(record)
                .map_err(AnchorTransportError::Protocol)
        }
        fn read_fresh_head(
            &self,
            tenant_id: &TenantId,
            nonce: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            self.0
                .read_fresh_head(tenant_id, nonce)
                .map_err(AnchorTransportError::Protocol)
        }
        fn lookup_by_digest(
            &self,
            tenant_id: &TenantId,
            checkpoint_digest: &Sha512Digest,
        ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
            self.0
                .lookup_by_digest(tenant_id, checkpoint_digest)
                .map_err(AnchorTransportError::Protocol)
        }
        fn replay_from(
            &self,
            tenant_id: &TenantId,
            from_sequence: u64,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            self.0
                .replay_from(tenant_id, from_sequence)
                .map_err(AnchorTransportError::Protocol)
        }
        fn replay_range(
            &self,
            tenant_id: &TenantId,
            from_sequence: u64,
            max_entries: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            self.0
                .replay_range(tenant_id, from_sequence, max_entries)
                .map_err(AnchorTransportError::Protocol)
        }
        fn read_rollover_marker(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            self.0
                .read_rollover_marker(tenant_id)
                .map_err(AnchorTransportError::Protocol)
        }
    }

    // 1. retry_pending_advance enforces Anchored-head successor checks (sequence jump, broken
    //    prev digest, coordinate mismatch, floor regression) BEFORE issuing append_checkpoint.
    //    (a) SequenceJump on Anchored head (or Empty head) MUST retain the pending intent
    //        rather than clearing it, because an anchor head trailing the pending sequence
    //        does not prove non-commit.
    {
        let mut local_floor_seq2 = r1.to_floor_checkpoint();
        local_floor_seq2.epoch = 2;
        let jump_record = AnchoredFloorRecord {
            sequence: 3,
            prev_checkpoint_digest: d1,
            ..r1.clone()
        };
        let mut local = InMemoryIntentStore::default();
        local.floors.insert(t.clone(), local_floor_seq2);
        let pending = jump_record.to_pending_advance()?;
        local.pending.insert(t.clone(), (jump_record, pending));
        let mut tr = RefAuthTransport(&mut auth, AtomicUsize::new(0));
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut tr,
            verifier,
            SeqNonce(AtomicU64::new(90)),
        );
        assert_eq!(
            coord.retry_pending_advance(&mut local, &t),
            Err(CoordinatorError::Anchor(TrustAnchorError::SequenceJump {
                expected: 2,
                candidate: 3,
            }))
        );
        assert!(
            local.pending.contains_key(&t),
            "SequenceJump against trailing anchor head must retain pending intent"
        );
        assert_eq!(
            tr.1.load(Ordering::Relaxed),
            0,
            "invalid pending successor must be rejected before append_checkpoint"
        );
    }
    {
        let empty_tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ee")
            .map_err(|_| TrustAnchorError::InvalidInput("empty_tenant"))?;
        let empty_r1 = AnchoredFloorRecord {
            tenant_id: empty_tenant.clone(),
            ..r1.clone()
        };
        let empty_jump_record = AnchoredFloorRecord {
            tenant_id: empty_tenant.clone(),
            sequence: 2,
            prev_checkpoint_digest: d1,
            ..r1.clone()
        };
        let mut local = InMemoryIntentStore::default();
        local
            .floors
            .insert(empty_tenant.clone(), empty_r1.to_floor_checkpoint());
        let pending = empty_jump_record.to_pending_advance()?;
        local
            .pending
            .insert(empty_tenant.clone(), (empty_jump_record, pending));
        let mut tr = RefAuthTransport(&mut auth, AtomicUsize::new(0));
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut tr,
            verifier,
            SeqNonce(AtomicU64::new(95)),
        );
        assert_eq!(
            coord.retry_pending_advance(&mut local, &empty_tenant),
            Err(CoordinatorError::Anchor(TrustAnchorError::SequenceJump {
                expected: 1,
                candidate: 2,
            }))
        );
        assert!(
            local.pending.contains_key(&empty_tenant),
            "SequenceJump against empty anchor head must retain pending intent"
        );
        assert_eq!(tr.1.load(Ordering::Relaxed), 0);
    }

    //    (b) Structurally uncommittable successors at expected sequence (broken prev digest,
    //        coordinate mismatch, floor regression) are proven absent on top of the immutable
    //        head and cleared.
    let bad_cases: Vec<(FloorCheckpoint, AnchoredFloorRecord, TrustAnchorError)> = vec![
        (
            r1.to_floor_checkpoint(),
            AnchoredFloorRecord {
                sequence: 2,
                prev_checkpoint_digest: Sha512Digest::from_bytes([0xee; 64]),
                ..r1.clone()
            },
            TrustAnchorError::ChainBroken { sequence: 2 },
        ),
        (
            r1.to_floor_checkpoint(),
            AnchoredFloorRecord {
                sequence: 2,
                role_id: 9,
                prev_checkpoint_digest: d1,
                ..r1.clone()
            },
            TrustAnchorError::CoordinateMismatch,
        ),
        (
            r1.to_floor_checkpoint(),
            AnchoredFloorRecord {
                sequence: 2,
                prev_checkpoint_digest: d1,
                floors: FloorVector {
                    trust_floor: 2,
                    revocation_epoch: 4,
                    profile_epoch: 1,
                    recovery_generation: 1,
                },
                ..r1.clone()
            },
            TrustAnchorError::SequenceRegression {
                current: 1,
                candidate: 2,
            },
        ),
    ];

    for (local_floor, bad_record, expected_err) in bad_cases {
        let mut local = InMemoryIntentStore::default();
        local.floors.insert(t.clone(), local_floor);
        let pending = bad_record.to_pending_advance()?;
        local.pending.insert(t.clone(), (bad_record, pending));
        let mut tr = RefAuthTransport(&mut auth, AtomicUsize::new(0));
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut tr,
            verifier,
            SeqNonce(AtomicU64::new(100)),
        );
        assert_eq!(
            coord.retry_pending_advance(&mut local, &t),
            Err(CoordinatorError::AnchorRejectedCleared(expected_err))
        );
        assert!(
            !local.pending.contains_key(&t),
            "uncommittable pending intent proven absent by fresh head must be cleared"
        );
        assert_eq!(
            tr.1.load(Ordering::Relaxed),
            0,
            "invalid pending successor must be rejected before append_checkpoint"
        );
    }

    // 2. Crash between local commit of r1 and clear_pending_intent, followed by another writer
    //    advancing the anchor to seq 2: retry_pending_advance reconciles r1 by verified digest
    //    BEFORE the SequenceRegression check and clears the stale pending intent.
    let r2 = AnchoredFloorRecord {
        tenant_id: t.clone(),
        trust_root_id: 1,
        role_id: 1,
        sequence: 2,
        floors: FloorVector {
            trust_floor: 2,
            revocation_epoch: 5,
            profile_epoch: 1,
            recovery_generation: 1,
        },
        key_set_epoch: 2,
        state_digest: Sha512Digest::from_bytes([0x52; 64]),
        prev_checkpoint_digest: d1,
    };
    let _ack2 = auth.append_checkpoint(r2)?;

    let mut crash_local = InMemoryIntentStore::default();
    crash_local
        .floors
        .insert(t.clone(), r1.to_floor_checkpoint());
    crash_local
        .pending
        .insert(t.clone(), (r1.clone(), r1.to_pending_advance()?));
    let mut tr = RefAuthTransport(&mut auth, AtomicUsize::new(0));
    let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
        &mut tr,
        verifier,
        SeqNonce(AtomicU64::new(200)),
    );
    assert_eq!(
        coord.retry_pending_advance(&mut crash_local, &t),
        Ok(Some(AdvanceOutcome::Committed))
    );
    assert!(
        !crash_local.pending.contains_key(&t),
        "committed pending intent must be cleared after verified by-digest reconciliation"
    );
    assert_eq!(tr.1.load(Ordering::Relaxed), 0);

    Ok(())
}

#[test]
fn validate_candidate_against_head_handles_equal_sequence_modes_and_provenance()
-> Result<(), Box<dyn std::error::Error>> {
    let tenant_id = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789dc")?;
    let d1 = Sha512Digest::from_bytes([0x11; 64]);
    let base_floors = FloorVector {
        trust_floor: 2,
        revocation_epoch: 5,
        profile_epoch: 1,
        recovery_generation: 1,
    };
    let head = AnchorHeadPayload::Anchored {
        anchor_id: AnchorId::from_bytes([0xaa; 32])?,
        tenant_id: tenant_id.clone(),
        trust_root_id: 1,
        role_id: 1,
        latest_sequence: 3,
        latest_checkpoint_digest: d1,
        latest_state_digest: Sha512Digest::from_bytes([0x22; 64]),
        latest_floors: base_floors,
        latest_key_set_epoch: 2,
        signing_key_set_epoch: 2,
        earliest_retained_sequence: 1,
        earliest_retained_checkpoint_digest: d1,
        retired_head_digest: GENESIS_PREV_DIGEST,
        nonce: AnchorNonce::from_bytes([0x01; 32])?,
    };

    let same_seq_regressed_floors = AnchoredFloorRecord {
        tenant_id,
        trust_root_id: 1,
        role_id: 1,
        sequence: 3,
        floors: FloorVector {
            trust_floor: 1,
            ..base_floors
        },
        key_set_epoch: 2,
        state_digest: Sha512Digest::from_bytes([0x22; 64]),
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
    };
    assert_eq!(
        validate_candidate_against_head(&same_seq_regressed_floors, &head, true),
        Ok(())
    );
    assert_eq!(
        validate_candidate_against_head(&same_seq_regressed_floors, &head, false),
        Err((
            TrustAnchorError::SequenceRegression {
                current: 3,
                candidate: 3,
            },
            false,
        ))
    );

    let same_seq_monotonic = AnchoredFloorRecord {
        floors: FloorVector {
            trust_floor: 3,
            ..base_floors
        },
        ..same_seq_regressed_floors.clone()
    };
    assert_eq!(
        validate_candidate_against_head(&same_seq_monotonic, &head, false),
        Ok(())
    );

    let older_seq = AnchoredFloorRecord {
        sequence: 2,
        ..same_seq_regressed_floors
    };
    assert_eq!(
        validate_candidate_against_head(&older_seq, &head, true),
        Err((
            TrustAnchorError::SequenceRegression {
                current: 3,
                candidate: 2,
            },
            false,
        ))
    );

    let wrong_trust_root = AnchoredFloorRecord {
        sequence: 4,
        trust_root_id: 99,
        prev_checkpoint_digest: d1,
        ..same_seq_monotonic
    };
    assert_eq!(
        validate_candidate_against_head(&wrong_trust_root, &head, true),
        Err((TrustAnchorError::CoordinateMismatch, true))
    );

    Ok(())
}

#[test]
fn resolve_protocol_rejection_rejects_either_expected_or_pinned_anchor_mismatch()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new("munio-resolve-proto-rej")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (sk_a, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "resolve-rej-key");
    let (sk_b, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "resolve-rej-key");
    let (_, gov) = DeterministicAnchorCrypto::keypair_for_suite(suite, "resolve-rej-gov");
    let auth_a = FileAnchorAuthority::open(
        dir.path().join("anchor-a"),
        AnchorAuthorityConfig::new(suite, sk_a)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let auth_b = FileAnchorAuthority::open(
        dir.path().join("anchor-b"),
        AnchorAuthorityConfig::new(suite, sk_b)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let anchor_id_a = auth_a.anchor_id();
    assert_ne!(anchor_id_a, auth_b.anchor_id());
    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    let unpinned_verifier = AnchorVerifier::new(
        AnchorCryptoPolicy::default_hybrid_genesis()
            .with_governance_keys(&gov)
            .with_checkpoint_trust_policy(CheckpointTrustPolicy::ConsistentChainOnly)
            .with_key_set_epoch(1),
        &pk_e1,
        &DeterministicAnchorCrypto,
    );
    let tenant_id = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789dd")?;

    let record = AnchoredFloorRecord {
        tenant_id,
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
        state_digest: Sha512Digest::from_bytes([0x33; 64]),
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
    };

    struct HeadOnlyTransport<'a>(&'a FileAnchorAuthority<DeterministicAnchorCrypto>);
    impl AnchorTransport for HeadOnlyTransport<'_> {
        fn append_checkpoint(
            &mut self,
            _: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            Err(AnchorTransportError::Unavailable("unused".to_string()))
        }
        fn read_fresh_head(
            &self,
            tenant_id: &TenantId,
            nonce: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            self.0
                .read_fresh_head(tenant_id, nonce)
                .map_err(AnchorTransportError::Protocol)
        }
        fn lookup_by_digest(
            &self,
            _: &TenantId,
            _: &Sha512Digest,
        ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(None)
        }
        fn replay_from(
            &self,
            _: &TenantId,
            _: u64,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(Vec::new())
        }
        fn replay_range(
            &self,
            _: &TenantId,
            _: u64,
            _: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(Vec::new())
        }
        fn read_rollover_marker(
            &self,
            _: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            Ok(None)
        }
    }

    // Case A: coordinator is unpinned (`pin_or_verify_anchor_id` would succeed) but
    // `expected_anchor_id` disagrees with `verified_head.anchor_id()`.
    let mut tr_b_unpinned = HeadOnlyTransport(&auth_b);
    let mut coord_unpinned = AnchorFirstCoordinator::new_with_test_nonce_provider(
        &mut tr_b_unpinned,
        unpinned_verifier,
        SeqNonce(AtomicU64::new(10)),
    );
    let mut local_a = InMemoryIntentStore::default();
    let res_expected_mismatch =
        coord_unpinned.resolve_protocol_rejection(&mut local_a, &record, Some(anchor_id_a))?;
    assert!(matches!(
        res_expected_mismatch,
        RejectionResolution::Unresolved
    ));
    assert_eq!(coord_unpinned.pinned_anchor_id, None);

    // Case B: `expected_anchor_id` is None, but coordinator is already pinned to `anchor_id_a`
    // while `verified_head` comes from `anchor_id_b`.
    let mut tr_b_pinned = HeadOnlyTransport(&auth_b);
    let mut coord_pinned = AnchorFirstCoordinator::new_with_test_nonce_provider(
        &mut tr_b_pinned,
        unpinned_verifier,
        SeqNonce(AtomicU64::new(20)),
    );
    let mut local_b = InMemoryIntentStore::default();
    coord_pinned.persist_and_pin_anchor_id(&mut local_b, anchor_id_a)?;
    let res_pinned_mismatch =
        coord_pinned.resolve_protocol_rejection(&mut local_b, &record, None)?;
    assert!(matches!(
        res_pinned_mismatch,
        RejectionResolution::Unresolved
    ));
    assert_eq!(coord_pinned.pinned_anchor_id, Some(anchor_id_a));

    Ok(())
}

#[test]
fn resolve_protocol_rejection_returns_unresolved_on_each_replayed_coordinate_mismatch()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new("munio-client-reject-coord-mismatch")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "rcm-gov");
    let policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_checkpoint_trust_policy(CheckpointTrustPolicy::ConsistentChainOnly)
        .with_key_set_epoch(1);
    let (sk_a, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "rcm-shared");
    let (sk_b, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "rcm-shared");

    let mut auth_a = FileAnchorAuthority::open(
        dir.path().join("anchor-a"),
        AnchorAuthorityConfig::new(suite, sk_a)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let mut auth_b = FileAnchorAuthority::open(
        dir.path().join("anchor-b"),
        AnchorAuthorityConfig::new(suite, sk_b)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    assert_ne!(auth_a.anchor_id(), auth_b.anchor_id());

    let tenant_a = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789e1")?;
    let tenant_b = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789e2")?;
    let a_seq1 = AnchoredFloorRecord {
        tenant_id: tenant_a.clone(),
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
    let a_seq1_digest = a_seq1.checkpoint_digest()?;
    let a_seq2 = AnchoredFloorRecord {
        tenant_id: tenant_a.clone(),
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
        prev_checkpoint_digest: a_seq1_digest,
    };
    let b_seq1 = AnchoredFloorRecord {
        tenant_id: tenant_b.clone(),
        state_digest: Sha512Digest::from_bytes([0x33; 64]),
        ..a_seq1.clone()
    };
    auth_a.append_checkpoint(a_seq1.clone())?;
    auth_a.append_checkpoint(a_seq2)?;
    auth_a.append_checkpoint(b_seq1)?;
    auth_b.append_checkpoint(a_seq1.clone())?;

    let entry_a_seq1 = auth_a.replay_range(&tenant_a, 1, 1)?.remove(0);
    let entry_a_seq2 = auth_a.replay_range(&tenant_a, 2, 1)?.remove(0);
    let entry_b_seq1 = auth_a.replay_range(&tenant_b, 1, 1)?.remove(0);
    let entry_other_anchor_seq1 = auth_b.replay_range(&tenant_a, 1, 1)?.remove(0);

    let candidate_conflict = AnchoredFloorRecord {
        state_digest: Sha512Digest::from_bytes([0xee; 64]),
        ..a_seq1
    };

    struct SpoofReplayTransport<'a> {
        head_source: &'a FileAnchorAuthority<DeterministicAnchorCrypto>,
        replayed: Vec<SignedCheckpointEntry>,
    }
    impl AnchorTransport for SpoofReplayTransport<'_> {
        fn append_checkpoint(
            &mut self,
            _: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            Err(AnchorTransportError::Unavailable("unused".to_string()))
        }
        fn read_fresh_head(
            &self,
            tenant_id: &TenantId,
            nonce: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            self.head_source
                .read_fresh_head(tenant_id, nonce)
                .map_err(AnchorTransportError::Protocol)
        }
        fn lookup_by_digest(
            &self,
            _: &TenantId,
            _: &Sha512Digest,
        ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(None)
        }
        fn replay_from(
            &self,
            _: &TenantId,
            _: u64,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(self.replayed.clone())
        }
        fn replay_range(
            &self,
            _: &TenantId,
            _: u64,
            _: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(self.replayed.clone())
        }
        fn read_rollover_marker(
            &self,
            _: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            Ok(None)
        }
    }

    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    let verifier = AnchorVerifier::new(policy, &pk_e1, &DeterministicAnchorCrypto);

    // Each coordinate mismatch in isolation MUST return Unresolved (never ProvenNotCommitted).
    for (label, spoofed) in [
        ("wrong anchor_id only", entry_other_anchor_seq1),
        ("wrong tenant_id only", entry_b_seq1),
        ("wrong sequence only", entry_a_seq2.clone()),
    ] {
        let mut tr = SpoofReplayTransport {
            head_source: &auth_a,
            replayed: vec![spoofed, entry_a_seq2.clone()],
        };
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut tr,
            verifier,
            SeqNonce(AtomicU64::new(500)),
        );
        let mut local_c = InMemoryIntentStore::default();
        assert!(
            matches!(
                coord.resolve_protocol_rejection(
                    &mut local_c,
                    &candidate_conflict,
                    Some(auth_a.anchor_id())
                )?,
                RejectionResolution::Unresolved
            ),
            "expected Unresolved for {label}"
        );
    }

    // Control: exact matching coordinates linked to the verified head returns ProvenNotCommitted.
    let mut tr_ok = SpoofReplayTransport {
        head_source: &auth_a,
        replayed: vec![entry_a_seq1, entry_a_seq2],
    };
    let mut coord_ok = AnchorFirstCoordinator::new_with_test_nonce_provider(
        &mut tr_ok,
        verifier,
        SeqNonce(AtomicU64::new(600)),
    );
    let mut local_ok = InMemoryIntentStore::default();
    assert!(matches!(
        coord_ok.resolve_protocol_rejection(
            &mut local_ok,
            &candidate_conflict,
            Some(auth_a.anchor_id())
        )?,
        RejectionResolution::ProvenNotCommitted
    ));

    Ok(())
}

#[test]
fn restore_admission_live_enforces_anchor_pinning_and_uniform_replay_anchor_id()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-client-restore-pin")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "rpin-gov");
    let policy = test_hybrid_policy(&gov);
    let (sk_a, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "rpin-shared");
    let (sk_b, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "rpin-shared");

    let mut auth_a = FileAnchorAuthority::open(
        dir.path().join("anchor-a"),
        AnchorAuthorityConfig::new(suite, sk_a)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let mut auth_b = FileAnchorAuthority::open(
        dir.path().join("anchor-b"),
        AnchorAuthorityConfig::new(suite, sk_b)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let anchor_id_a = auth_a.anchor_id();
    let anchor_id_b = auth_b.anchor_id();
    assert_ne!(anchor_id_a, anchor_id_b);

    let tenant_empty_on_a = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789e1")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant_empty_on_a"))?;
    let tenant_anchored = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789e2")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant_anchored"))?;

    let rec_b_only = AnchoredFloorRecord {
        tenant_id: tenant_empty_on_a.clone(),
        trust_root_id: 1,
        role_id: 1,
        sequence: 1,
        state_digest: Sha512Digest::from_bytes([0x11; 64]),
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        floors: FloorVector {
            trust_floor: 1,
            revocation_epoch: 1,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        key_set_epoch: 1,
    };
    let d_b_only = rec_b_only.checkpoint_digest()?;
    let _ = auth_b.append_checkpoint(rec_b_only)?;

    let rec_1 = AnchoredFloorRecord {
        tenant_id: tenant_anchored.clone(),
        trust_root_id: 1,
        role_id: 1,
        sequence: 1,
        state_digest: Sha512Digest::from_bytes([0x21; 64]),
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        floors: FloorVector {
            trust_floor: 1,
            revocation_epoch: 1,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        key_set_epoch: 1,
    };
    let d1 = rec_1.checkpoint_digest()?;
    let rec_2 = AnchoredFloorRecord {
        sequence: 2,
        state_digest: Sha512Digest::from_bytes([0x22; 64]),
        prev_checkpoint_digest: d1,
        floors: FloorVector {
            trust_floor: 2,
            revocation_epoch: 2,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        ..rec_1.clone()
    };
    let d2 = rec_2.checkpoint_digest()?;
    let _ = auth_a.append_checkpoint(rec_1.clone())?;
    let _ = auth_a.append_checkpoint(rec_2.clone())?;
    let _ = auth_b.append_checkpoint(rec_1)?;
    let _ = auth_b.append_checkpoint(rec_2)?;

    struct SwitchableTransport<'a> {
        use_b: std::sync::atomic::AtomicBool,
        a: &'a FileAnchorAuthority<DeterministicAnchorCrypto>,
        b: &'a FileAnchorAuthority<DeterministicAnchorCrypto>,
    }
    impl SwitchableTransport<'_> {
        fn current(&self) -> &FileAnchorAuthority<DeterministicAnchorCrypto> {
            if self.use_b.load(Ordering::Relaxed) {
                self.b
            } else {
                self.a
            }
        }
    }
    impl AnchorTransport for SwitchableTransport<'_> {
        fn append_checkpoint(
            &mut self,
            _: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            Err(AnchorTransportError::Unavailable(String::from("unused")))
        }
        fn read_fresh_head(
            &self,
            tenant_id: &TenantId,
            nonce: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            self.current()
                .read_fresh_head(tenant_id, nonce)
                .map_err(AnchorTransportError::Protocol)
        }
        fn lookup_by_digest(
            &self,
            tenant_id: &TenantId,
            checkpoint_digest: &Sha512Digest,
        ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
            self.current()
                .lookup_by_digest(tenant_id, checkpoint_digest)
                .map_err(AnchorTransportError::Protocol)
        }
        fn replay_from(
            &self,
            tenant_id: &TenantId,
            from_sequence: u64,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            self.current()
                .replay_from(tenant_id, from_sequence)
                .map_err(AnchorTransportError::Protocol)
        }
        fn replay_range(
            &self,
            tenant_id: &TenantId,
            from_sequence: u64,
            max_entries: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            self.current()
                .replay_range(tenant_id, from_sequence, max_entries)
                .map_err(AnchorTransportError::Protocol)
        }
        fn read_rollover_marker(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            self.current()
                .read_rollover_marker(tenant_id)
                .map_err(AnchorTransportError::Protocol)
        }
    }

    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    let verifier = AnchorVerifier::new(policy, &pk_e1, &DeterministicAnchorCrypto);

    // 1. Direct guard check on `build_restore_anchor_read_from_transport` for BOTH Empty and
    //    Anchored heads: mismatched anchor_id MUST return RestoreAnchorRead::Unverifiable.
    let mut pinned_to_a = Some(anchor_id_a);
    let read_empty_b = verifier.build_restore_anchor_read_from_transport(
        &auth_b,
        IssuedAnchorChallenge::new_issued(
            TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ef")
                .map_err(|_| TrustAnchorError::InvalidInput("t_empty_b"))?,
            AnchorNonce::from_bytes([0x10; 32])?,
        ),
        1,
        &mut |head| pin_or_verify_anchor_id_slot(&mut pinned_to_a, head.anchor_id()),
    );
    assert_eq!(read_empty_b, RestoreAnchorRead::Unverifiable);

    let read_anchored_b = verifier.build_restore_anchor_read_from_transport(
        &auth_b,
        IssuedAnchorChallenge::new_issued(
            tenant_anchored.clone(),
            AnchorNonce::from_bytes([0x11; 32])?,
        ),
        1,
        &mut |head| pin_or_verify_anchor_id_slot(&mut pinned_to_a, head.anchor_id()),
    );
    assert_eq!(read_anchored_b, RestoreAnchorRead::Unverifiable);

    // 2. AnchorFirstCoordinator: Empty head from anchor A pins anchor_id_a; subsequent live
    //    restore admission against shared-key anchor B (which HAS a valid anchored head) MUST
    //    fail closed as Refused.
    let mut tr_coord = SwitchableTransport {
        use_b: std::sync::atomic::AtomicBool::new(false),
        a: &auth_a,
        b: &auth_b,
    };
    let mut local_coord = InMemoryIntentStore::default();
    let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
        &mut tr_coord,
        verifier,
        SeqNonce(AtomicU64::new(100)),
    );
    assert_eq!(
        coord.evaluate_restore_admission_live(
            &mut local_coord,
            &tenant_empty_on_a,
            &tenant_empty_on_a,
            1,
            &d_b_only,
            0,
        ),
        Ok(RestoreDecision::Refused)
    );
    assert_eq!(coord.pinned_anchor_id, Some(anchor_id_a));
    // Anchor A itself admits restore for tenant_anchored:
    assert_eq!(
        coord.evaluate_restore_admission_live(
            &mut local_coord,
            &tenant_anchored,
            &tenant_anchored,
            2,
            &d2,
            0,
        ),
        Ok(RestoreDecision::Admit)
    );
    // Switching transport to shared-key anchor B MUST be refused:
    coord.transport.use_b.store(true, Ordering::Relaxed);
    assert_eq!(
        coord.evaluate_restore_admission_live(
            &mut local_coord,
            &tenant_anchored,
            &tenant_anchored,
            2,
            &d2,
            0,
        ),
        Ok(RestoreDecision::Refused)
    );
    assert_eq!(
        coord.evaluate_restore_admission_live(
            &mut local_coord,
            &tenant_empty_on_a,
            &tenant_empty_on_a,
            1,
            &d_b_only,
            0,
        ),
        Ok(RestoreDecision::Refused)
    );

    // 3. VerifiedFreshnessAnchorClient: same cross-anchor refusal on both Empty-pin and
    //    Anchored-pin paths.
    let client_tr = SwitchableTransport {
        use_b: std::sync::atomic::AtomicBool::new(false),
        a: &auth_a,
        b: &auth_b,
    };
    let client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
        client_tr,
        verifier,
        SeqNonce(AtomicU64::new(200)),
        1,
        1,
        1,
    )?;
    // Pin via Empty head from anchor A:
    assert_eq!(
        client.evaluate_restore_admission_live(
            &tenant_empty_on_a,
            &tenant_empty_on_a,
            1,
            &d_b_only,
            0,
        )?,
        RestoreDecision::Refused
    );
    // Anchor A admits valid restore:
    assert_eq!(
        client.evaluate_restore_admission_live(&tenant_anchored, &tenant_anchored, 2, &d2, 0,)?,
        RestoreDecision::Admit
    );
    // Switching to shared-key anchor B MUST be refused:
    client.transport.use_b.store(true, Ordering::Relaxed);
    assert_eq!(
        client.evaluate_restore_admission_live(&tenant_anchored, &tenant_anchored, 2, &d2, 0,)?,
        RestoreDecision::Refused
    );

    // 4. Mixed-anchor replay evidence where entry[0] matches anchor A but entry[1] comes from
    //    shared-key anchor B MUST fail closed as Unverifiable / Refused.
    let replay_a = auth_a.replay_range(&tenant_anchored, 1, 2)?;
    let replay_b = auth_b.replay_range(&tenant_anchored, 1, 2)?;
    assert_eq!(replay_a.len(), 2);
    assert_eq!(replay_b.len(), 2);
    let mixed_entries = vec![replay_a[0].clone(), replay_b[1].clone()];
    let head_nonce = AnchorNonce::from_bytes([0x77; 32])?;
    let head_a = auth_a.read_fresh_head(&tenant_anchored, head_nonce)?;
    let read_mixed = verifier.to_restore_anchor_read(RestoreAdmissionInput {
        anchor_pin_scope: AnchorPinScope {
            trust_root_id: 1,
            role_id: 1,
        },
        signing_epoch_floor_store: &InMemorySigningEpochFloorStore::new(),
        challenge: IssuedAnchorChallenge::new_issued(tenant_anchored.clone(), head_nonce),
        backup_tenant: &tenant_anchored,
        backup_epoch: 1,
        backup_digest: &d1,
        local_epoch: 0,
        head_result: Ok(head_a),
        replay_evidence: RestoreReplayEvidence::Entries(&mixed_entries),
    });
    assert_eq!(read_mixed, RestoreAnchorRead::Unverifiable);

    Ok(())
}

#[test]
fn protocol_rejection_over_empty_or_behind_head_remains_unresolved() -> Result<(), TrustAnchorError>
{
    let dir = TempDir::new("munio-client-unresolved-rej")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "urej-gov");
    let policy = test_hybrid_policy(&gov);
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "urej");

    let mut auth = FileAnchorAuthority::open(
        dir.path().join("anchor"),
        AnchorAuthorityConfig::new(suite, sk)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    let verifier = AnchorVerifier::new(policy, &pk_e1, &DeterministicAnchorCrypto);
    let t_empty = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789f1")
        .map_err(|_| TrustAnchorError::InvalidInput("t_empty"))?;
    let t_anchored = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789f2")
        .map_err(|_| TrustAnchorError::InvalidInput("t_anchored"))?;

    let r_empty = AnchoredFloorRecord {
        tenant_id: t_empty,
        trust_root_id: 1,
        role_id: 1,
        sequence: 1,
        state_digest: Sha512Digest::from_bytes([0x31; 64]),
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        floors: FloorVector {
            trust_floor: 1,
            revocation_epoch: 1,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        key_set_epoch: 1,
    };
    let r1 = AnchoredFloorRecord {
        tenant_id: t_anchored,
        trust_root_id: 1,
        role_id: 1,
        sequence: 1,
        state_digest: Sha512Digest::from_bytes([0x41; 64]),
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        floors: FloorVector {
            trust_floor: 1,
            revocation_epoch: 1,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        key_set_epoch: 1,
    };
    let d1 = r1.checkpoint_digest()?;
    let _ = auth.append_checkpoint(r1.clone())?;

    let r2_ahead = AnchoredFloorRecord {
        sequence: 2,
        state_digest: Sha512Digest::from_bytes([0x42; 64]),
        prev_checkpoint_digest: d1,
        floors: FloorVector {
            trust_floor: 2,
            revocation_epoch: 2,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        ..r1.clone()
    };
    let r1_conflict = AnchoredFloorRecord {
        state_digest: Sha512Digest::from_bytes([0x99; 64]),
        ..r1
    };

    let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
        &mut auth,
        verifier,
        SeqNonce(AtomicU64::new(300)),
    );
    let mut local_res = InMemoryIntentStore::default();
    // Empty head -> Unresolved (never ProvenNotCommitted)
    assert!(matches!(
        coord
            .resolve_protocol_rejection(&mut local_res, &r_empty, None)
            .map_err(|e| TrustAnchorError::Io(e.to_string()))?,
        RejectionResolution::Unresolved
    ));
    // Anchored head (seq=1) behind pending record (seq=2) -> Unresolved
    assert!(matches!(
        coord
            .resolve_protocol_rejection(&mut local_res, &r2_ahead, None)
            .map_err(|e| TrustAnchorError::Io(e.to_string()))?,
        RejectionResolution::Unresolved
    ));
    // Anchored head (seq=1) with verified conflicting digest -> ProvenNotCommitted
    assert!(matches!(
        coord
            .resolve_protocol_rejection(&mut local_res, &r1_conflict, None)
            .map_err(|e| TrustAnchorError::Io(e.to_string()))?,
        RejectionResolution::ProvenNotCommitted
    ));

    Ok(())
}

#[test]
#[cfg(unix)]
fn production_constructors_require_expected_anchor_id_unless_explicit_discovery_opted_in()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-anchor-prod-pinning-required")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "prod-pin-gov");
    let (sk_a, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "prod-pin");
    let (sk_b, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "prod-pin");
    let make_cfg = |sk| {
        AnchorAuthorityConfig::new(suite, sk)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            ))
    };
    let mut auth = FileAnchorAuthority::open(
        dir.path().join("anchor-a"),
        make_cfg(sk_a),
        DeterministicAnchorCrypto,
    )?;
    let mut auth_b = FileAnchorAuthority::open(
        dir.path().join("anchor-b"),
        make_cfg(sk_b),
        DeterministicAnchorCrypto,
    )?;
    assert_ne!(auth.anchor_id(), auth_b.anchor_id());

    struct SwitchingHeadTransport<'a> {
        first: &'a FileAnchorAuthority<DeterministicAnchorCrypto>,
        second: &'a FileAnchorAuthority<DeterministicAnchorCrypto>,
        calls: AtomicU64,
    }
    impl AnchorTransport for SwitchingHeadTransport<'_> {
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
            let n = self.calls.fetch_add(1, Ordering::Relaxed);
            let target = if n == 0 { self.first } else { self.second };
            target
                .read_fresh_head(tenant_id, nonce)
                .map_err(AnchorTransportError::Protocol)
        }
        fn lookup_by_digest(
            &self,
            _: &TenantId,
            _: &Sha512Digest,
        ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(None)
        }
        fn replay_from(
            &self,
            _: &TenantId,
            _: u64,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(Vec::new())
        }
        fn replay_range(
            &self,
            tenant_id: &TenantId,
            from_sequence: u64,
            max_entries: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            let target = if self.calls.load(Ordering::Relaxed) <= 1 {
                self.first
            } else {
                self.second
            };
            target
                .replay_range(tenant_id, from_sequence, max_entries)
                .map_err(AnchorTransportError::Protocol)
        }
        fn read_rollover_marker(
            &self,
            _: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            Ok(None)
        }
    }

    let unpinned_policy = test_hybrid_policy(&gov);
    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    let unpinned_verifier =
        AnchorVerifier::new(unpinned_policy, &pk_e1, &DeterministicAnchorCrypto);
    let pinned_policy = test_hybrid_policy(&gov).with_expected_anchor_id(auth.anchor_id());
    let pinned_verifier = AnchorVerifier::new(pinned_policy, &pk_e1, &DeterministicAnchorCrypto);

    // 1. Production constructors fail closed when expected_anchor_id is None.
    assert_eq!(
        AnchorFirstCoordinator::with_os_rng(&mut auth, unpinned_verifier).err(),
        Some(TrustAnchorError::InvalidInput(
            "anchor coordinator requires expected_anchor_id pinning; use with_os_rng_allow_first_use_discovery for explicit bootstrap",
        ))
    );
    assert_eq!(
        AnchorFirstCoordinator::new(&mut auth, unpinned_verifier, OsRngNonceProvider).err(),
        Some(TrustAnchorError::InvalidInput(
            "anchor coordinator requires expected_anchor_id pinning; use new_allow_first_use_discovery for explicit bootstrap",
        ))
    );
    assert_eq!(
        VerifiedFreshnessAnchorClient::with_os_rng(
            SwitchingHeadTransport {
                first: &auth,
                second: &auth,
                calls: AtomicU64::new(0),
            },
            unpinned_verifier,
            Arc::new(InMemorySigningEpochFloorStore::new()),
            1,
            1,
            1,
        )
        .err(),
        Some(TrustAnchorError::InvalidInput(
            "anchor client requires expected_anchor_id pinning; use with_os_rng_allow_first_use_discovery for explicit bootstrap",
        ))
    );
    assert_eq!(
        VerifiedFreshnessAnchorClient::new(
            SwitchingHeadTransport {
                first: &auth,
                second: &auth,
                calls: AtomicU64::new(0),
            },
            unpinned_verifier,
            OsRngNonceProvider,
            Arc::new(InMemorySigningEpochFloorStore::new()),
            1,
            1,
            1,
        )
        .err(),
        Some(TrustAnchorError::InvalidInput(
            "anchor client requires expected_anchor_id pinning; use new_allow_first_use_discovery for explicit bootstrap",
        ))
    );

    // 2. Pinned production constructors succeed and work cleanly.
    let t1 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789d1")
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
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
    #[cfg(feature = "bootstrap-first-use-discovery")]
    let r1_digest = r1.checkpoint_digest()?;
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut auth, pinned_verifier)?;
        let mut store = InMemoryIntentStore::default();
        assert_eq!(
            coord
                .advance_floor(&mut store, r1.clone())
                .map_err(|e| match e {
                    CoordinatorError::Anchor(a) => a,
                    other => TrustAnchorError::Io(other.to_string()),
                })?,
            AdvanceOutcome::Committed
        );
    }
    let _ = auth_b.append_checkpoint(r1)?;
    {
        let client = VerifiedFreshnessAnchorClient::with_os_rng(
            SwitchingHeadTransport {
                first: &auth,
                second: &auth,
                calls: AtomicU64::new(0),
            },
            pinned_verifier,
            Arc::new(InMemorySigningEpochFloorStore::new()),
            1,
            1,
            1,
        )?;
        assert_eq!(
            client.latest_anchor(&t1)?.map(|c| c.checkpoint().epoch),
            Some(1)
        );
    }
    {
        let client = VerifiedFreshnessAnchorClient::new(
            SwitchingHeadTransport {
                first: &auth,
                second: &auth,
                calls: AtomicU64::new(0),
            },
            pinned_verifier,
            OsRngNonceProvider,
            Arc::new(InMemorySigningEpochFloorStore::new()),
            1,
            1,
            1,
        )?;
        assert_eq!(
            client.latest_anchor(&t1)?.map(|c| c.checkpoint().epoch),
            Some(1)
        );
    }

    // 3. Explicit bootstrap discovery constructors require the opt-in
    //    `bootstrap-first-use-discovery` feature, pin on first observation, and reject
    //    subsequent responses from a different anchor directory.
    #[cfg(feature = "bootstrap-first-use-discovery")]
    {
        let client_disc = VerifiedFreshnessAnchorClient::with_os_rng_allow_first_use_discovery(
            SwitchingHeadTransport {
                first: &auth,
                second: &auth_b,
                calls: AtomicU64::new(0),
            },
            unpinned_verifier,
            Arc::new(InMemorySigningEpochFloorStore::new()),
            1,
            1,
            1,
        )?;
        assert_eq!(
            client_disc
                .latest_anchor(&t1)?
                .map(|c| c.checkpoint().epoch),
            Some(1)
        );
        assert_eq!(
            client_disc.latest_anchor(&t1),
            Err(TrustAnchorError::CoordinateMismatch)
        );

        // Simulated restart: reconstructing a production client pinned to the discovered
        // identity rejects a different previously untrusted anchor directory.
        let restarted_client = VerifiedFreshnessAnchorClient::with_os_rng(
            SwitchingHeadTransport {
                first: &auth_b,
                second: &auth_b,
                calls: AtomicU64::new(0),
            },
            pinned_verifier,
            Arc::new(InMemorySigningEpochFloorStore::new()),
            1,
            1,
            1,
        )?;
        assert_eq!(
            restarted_client.latest_anchor(&t1),
            Err(TrustAnchorError::CoordinateMismatch)
        );

        let client_disc_new = VerifiedFreshnessAnchorClient::new_allow_first_use_discovery(
            SwitchingHeadTransport {
                first: &auth,
                second: &auth_b,
                calls: AtomicU64::new(0),
            },
            unpinned_verifier,
            OsRngNonceProvider,
            Arc::new(InMemorySigningEpochFloorStore::new()),
            1,
            1,
            1,
        )?;
        assert_eq!(
            client_disc_new
                .latest_anchor(&t1)?
                .map(|c| c.checkpoint().epoch),
            Some(1)
        );
        assert_eq!(
            client_disc_new.latest_anchor(&t1),
            Err(TrustAnchorError::CoordinateMismatch)
        );

        let mut sw_coord_tr = SwitchingHeadTransport {
            first: &auth,
            second: &auth_b,
            calls: AtomicU64::new(0),
        };
        let mut local_disc = InMemoryIntentStore::default();
        let mut coord_disc = AnchorFirstCoordinator::with_os_rng_allow_first_use_discovery(
            &mut sw_coord_tr,
            unpinned_verifier,
        );
        assert_eq!(
            coord_disc
                .evaluate_restore_admission_live(&mut local_disc, &t1, &t1, 1, &r1_digest, 0,),
            Ok(RestoreDecision::Admit)
        );
        assert_eq!(
            coord_disc
                .evaluate_restore_admission_live(&mut local_disc, &t1, &t1, 1, &r1_digest, 0,),
            Ok(RestoreDecision::Refused)
        );

        let mut sw_coord_tr2 = SwitchingHeadTransport {
            first: &auth,
            second: &auth_b,
            calls: AtomicU64::new(0),
        };
        let mut local_disc2 = InMemoryIntentStore::default();
        let mut coord_disc_new = AnchorFirstCoordinator::new_allow_first_use_discovery(
            &mut sw_coord_tr2,
            unpinned_verifier,
            OsRngNonceProvider,
        );
        assert_eq!(
            coord_disc_new.evaluate_restore_admission_live(
                &mut local_disc2,
                &t1,
                &t1,
                1,
                &r1_digest,
                0,
            ),
            Ok(RestoreDecision::Admit)
        );
        assert_eq!(
            coord_disc_new.evaluate_restore_admission_live(
                &mut local_disc2,
                &t1,
                &t1,
                1,
                &r1_digest,
                0,
            ),
            Ok(RestoreDecision::Refused)
        );
    }

    Ok(())
}

#[test]
fn epoch_bound_verification_rejects_cross_epoch_key_forgery_and_ambiguous_multi_epoch_binding()
-> Result<(), TrustAnchorError> {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "epoch-bind-gov");
    let (sk1, pk1) = DeterministicAnchorCrypto::keypair_for_suite(suite, "epoch-bind-e1");
    let (sk2, pk2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "epoch-bind-e2");
    let anchor_id = test_anchor_id()?;
    let t1 = sample_tenant()?;
    let nonce = AnchorNonce::from_bytes([0x5c; 32])?;

    let make_rec = |seq: u64, key_set_epoch: u64, prev: Sha512Digest| AnchoredFloorRecord {
        tenant_id: t1.clone(),
        trust_root_id: 7,
        role_id: 3,
        sequence: seq,
        floors: FloorVector {
            trust_floor: seq,
            revocation_epoch: 1,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        key_set_epoch,
        state_digest: Sha512Digest::from_bytes([u8::try_from(seq).unwrap_or(1); 64]),
        prev_checkpoint_digest: prev,
    };
    let sign_with = |sk: &[munio_custody::sign::SigningComponentKey],
                     subject: &[u8]|
     -> Result<CoSignatureEnvelope, TrustAnchorError> {
        munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            suite,
            subject,
            sk,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)
    };

    let rec1 = make_rec(1, 1, GENESIS_PREV_DIGEST);
    let d1 = rec1.checkpoint_digest()?;
    let rec2 = make_rec(2, 2, d1);
    let d2 = rec2.checkpoint_digest()?;

    let entry1_by_sk1 = SignedCheckpointEntry {
        anchor_id,
        record: rec1.clone(),
        checkpoint_digest: d1,
        envelope: sign_with(
            &sk1,
            &crate::codec::encode_checkpoint_subject(anchor_id, &rec1)?,
        )?,
    };
    let entry1_by_sk2 = SignedCheckpointEntry {
        anchor_id,
        record: rec1.clone(),
        checkpoint_digest: d1,
        envelope: sign_with(
            &sk2,
            &crate::codec::encode_checkpoint_subject(anchor_id, &rec1)?,
        )?,
    };
    let entry2_by_sk2 = SignedCheckpointEntry {
        anchor_id,
        record: rec2.clone(),
        checkpoint_digest: d2,
        envelope: sign_with(
            &sk2,
            &crate::codec::encode_checkpoint_subject(anchor_id, &rec2)?,
        )?,
    };
    let entry2_by_sk1 = SignedCheckpointEntry {
        anchor_id,
        record: rec2.clone(),
        checkpoint_digest: d2,
        envelope: sign_with(
            &sk1,
            &crate::codec::encode_checkpoint_subject(anchor_id, &rec2)?,
        )?,
    };

    let ack1_by_sk1 = SignedAnchorAck {
        anchor_id,
        coordinate: rec1.coordinate(),
        key_set_epoch: 1,
        signing_key_set_epoch: 1,
        checkpoint_digest: d1,
        envelope: sign_with(
            &sk1,
            &crate::codec::encode_ack_subject(anchor_id, &rec1.coordinate(), 1, 1, &d1)?,
        )?,
    };
    let ack2_by_sk2 = SignedAnchorAck {
        anchor_id,
        coordinate: rec2.coordinate(),
        key_set_epoch: 2,
        signing_key_set_epoch: 2,
        checkpoint_digest: d2,
        envelope: sign_with(
            &sk2,
            &crate::codec::encode_ack_subject(anchor_id, &rec2.coordinate(), 2, 2, &d2)?,
        )?,
    };
    let ack2_by_sk1 = SignedAnchorAck {
        anchor_id,
        coordinate: rec2.coordinate(),
        key_set_epoch: 2,
        signing_key_set_epoch: 2,
        checkpoint_digest: d2,
        envelope: sign_with(
            &sk1,
            &crate::codec::encode_ack_subject(anchor_id, &rec2.coordinate(), 2, 2, &d2)?,
        )?,
    };
    let mut ack2_tampered_outer = ack2_by_sk2.clone();
    ack2_tampered_outer.key_set_epoch = 1;

    let head2_payload = AnchorHeadPayload::Anchored {
        anchor_id,
        tenant_id: t1.clone(),
        nonce,
        trust_root_id: 7,
        role_id: 3,
        latest_sequence: 2,
        latest_floors: rec2.floors,
        latest_key_set_epoch: 2,
        signing_key_set_epoch: 2,
        latest_state_digest: rec2.state_digest,
        latest_checkpoint_digest: d2,
        earliest_retained_sequence: 1,
        earliest_retained_checkpoint_digest: d1,
        retired_head_digest: GENESIS_PREV_DIGEST,
    };
    let head2_by_sk2 = SignedFreshHead {
        payload: head2_payload.clone(),
        envelope: sign_with(
            &sk2,
            &crate::codec::encode_fresh_head_subject(&head2_payload)?,
        )?,
    };
    let head2_by_sk1 = SignedFreshHead {
        payload: head2_payload.clone(),
        envelope: sign_with(
            &sk1,
            &crate::codec::encode_fresh_head_subject(&head2_payload)?,
        )?,
    };

    let empty_head_payload = AnchorHeadPayload::Empty {
        anchor_id,
        tenant_id: t1.clone(),
        nonce,
        signing_key_set_epoch: 2,
    };
    let empty_head_by_sk2 = SignedFreshHead {
        payload: empty_head_payload.clone(),
        envelope: sign_with(
            &sk2,
            &crate::codec::encode_fresh_head_subject(&empty_head_payload)?,
        )?,
    };
    let empty_head_by_sk1 = SignedFreshHead {
        payload: empty_head_payload.clone(),
        envelope: sign_with(
            &sk1,
            &crate::codec::encode_fresh_head_subject(&empty_head_payload)?,
        )?,
    };

    let rollover2 = crate::RolloverMarkerPayload {
        anchor_id,
        tenant_id: t1.clone(),
        first_retained_sequence: 3,
        retired_head_trust_root_id: 7,
        retired_head_role_id: 3,
        retired_head_floors: rec2.floors,
        retired_head_key_set_epoch: 2,
        signing_key_set_epoch: 2,
        retired_head_digest: d2,
    };
    let rollover2_by_sk2 = SignedRolloverMarker {
        payload: rollover2.clone(),
        envelope: sign_with(&sk2, &crate::codec::encode_rollover_subject(&rollover2)?)?,
    };
    let rollover2_by_sk1 = SignedRolloverMarker {
        payload: rollover2.clone(),
        envelope: sign_with(&sk1, &crate::codec::encode_rollover_subject(&rollover2)?)?,
    };

    let range_policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_expected_anchor_id(anchor_id)
        .with_checkpoint_trust_binding(7, 3)
        .with_key_set_epoch_range(1, 2)
        .with_min_signing_key_set_epoch(1);

    // 1. Empty per-epoch key bindings MUST fail closed across every entry point.
    let empty_bindings: [EpochTrustedKeys; 0] = [];
    let empty_all_verifier =
        AnchorVerifier::new(range_policy, &empty_bindings, &DeterministicAnchorCrypto);
    assert!(matches!(
        empty_all_verifier.verify_checkpoint_entry(&entry1_by_sk1),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert!(matches!(
        empty_all_verifier.verify_ack(&ack1_by_sk1, &InMemorySigningEpochFloorStore::new()),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert!(matches!(
        empty_all_verifier.verify_fresh_head_signature_only(&head2_by_sk2, &t1, nonce),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert!(matches!(
        empty_all_verifier.verify_fresh_head_signature_only(&empty_head_by_sk2, &t1, nonce),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert!(matches!(
        empty_all_verifier.verify_rollover_marker(
            &rollover2_by_sk2,
            &t1,
            &InMemorySigningEpochFloorStore::new()
        ),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert!(matches!(
        empty_all_verifier.validate_candidate_policy(
            rec1.trust_root_id,
            rec1.role_id,
            rec1.key_set_epoch,
        ),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    // 2. Per-epoch verifier accepts valid same-epoch signatures and rejects cross-epoch
    //    forgery in BOTH directions (retired epoch-1 key forging epoch-2, and epoch-2 key
    //    signing epoch-1), plus tampered outer ack key_set_epoch.
    let epoch_keys = vec![
        EpochTrustedKeys::new(1, pk1.clone()),
        EpochTrustedKeys::new(2, pk2.clone()),
    ];
    let epoch_verifier = AnchorVerifier::new(range_policy, &epoch_keys, &DeterministicAnchorCrypto);
    epoch_verifier.verify_checkpoint_entry(&entry1_by_sk1)?;
    epoch_verifier.verify_checkpoint_entry(&entry2_by_sk2)?;
    epoch_verifier.verify_ack(&ack1_by_sk1, &InMemorySigningEpochFloorStore::new())?;
    epoch_verifier.verify_ack(&ack2_by_sk2, &InMemorySigningEpochFloorStore::new())?;
    epoch_verifier.verify_fresh_head_signature_only(&head2_by_sk2, &t1, nonce)?;
    epoch_verifier.verify_fresh_head_signature_only(&empty_head_by_sk2, &t1, nonce)?;
    epoch_verifier.verify_rollover_marker(
        &rollover2_by_sk2,
        &t1,
        &InMemorySigningEpochFloorStore::new(),
    )?;
    epoch_verifier.validate_candidate_policy(
        rec1.trust_root_id,
        rec1.role_id,
        rec1.key_set_epoch,
    )?;
    epoch_verifier.validate_candidate_policy(
        rec2.trust_root_id,
        rec2.role_id,
        rec2.key_set_epoch,
    )?;
    epoch_verifier.verify_replay_chain(
        &t1,
        &[entry1_by_sk1.clone(), entry2_by_sk2.clone()],
        1,
        2,
        &d2,
    )?;

    // Cross-epoch forgeries MUST fail closed.
    assert!(matches!(
        epoch_verifier.verify_checkpoint_entry(&entry2_by_sk1),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert!(matches!(
        epoch_verifier.verify_checkpoint_entry(&entry1_by_sk2),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert!(matches!(
        epoch_verifier.verify_ack(&ack2_by_sk1, &InMemorySigningEpochFloorStore::new()),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert_eq!(
        epoch_verifier.verify_ack(&ack2_tampered_outer, &InMemorySigningEpochFloorStore::new()),
        Err(TrustAnchorError::CoordinateMismatch)
    );
    assert!(matches!(
        epoch_verifier.verify_fresh_head_signature_only(&head2_by_sk1, &t1, nonce),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert!(matches!(
        epoch_verifier.verify_fresh_head_signature_only(&empty_head_by_sk1, &t1, nonce),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert!(matches!(
        epoch_verifier.verify_rollover_marker(
            &rollover2_by_sk1,
            &t1,
            &InMemorySigningEpochFloorStore::new()
        ),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    // 3. Malformed EpochTrustedKeys configurations fail closed.
    let empty_slice: [EpochTrustedKeys; 0] = [];
    let empty_verifier =
        AnchorVerifier::new(range_policy, &empty_slice, &DeterministicAnchorCrypto);
    assert!(matches!(
        empty_verifier.verify_checkpoint_entry(&entry1_by_sk1),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    let empty_entry_keys = vec![EpochTrustedKeys::new(1, Vec::new())];
    let empty_entry_verifier =
        AnchorVerifier::new(range_policy, &empty_entry_keys, &DeterministicAnchorCrypto);
    assert!(matches!(
        empty_entry_verifier.verify_checkpoint_entry(&entry1_by_sk1),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    let dup_epoch_keys = vec![
        EpochTrustedKeys::new(1, pk1.clone()),
        EpochTrustedKeys::new(1, pk2.clone()),
    ];
    let dup_verifier =
        AnchorVerifier::new(range_policy, &dup_epoch_keys, &DeterministicAnchorCrypto);
    assert!(matches!(
        dup_verifier.verify_checkpoint_entry(&entry1_by_sk1),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    let out_of_range_keys = vec![
        EpochTrustedKeys::new(1, pk1.clone()),
        EpochTrustedKeys::new(3, pk2.clone()),
    ];
    let out_of_range_verifier =
        AnchorVerifier::new(range_policy, &out_of_range_keys, &DeterministicAnchorCrypto);
    assert!(matches!(
        out_of_range_verifier.verify_checkpoint_entry(&entry1_by_sk1),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    let gov_overlap_keys = vec![
        EpochTrustedKeys::new(1, pk1.clone()),
        EpochTrustedKeys::new(2, gov.clone()),
    ];
    let gov_overlap_verifier =
        AnchorVerifier::new(range_policy, &gov_overlap_keys, &DeterministicAnchorCrypto);
    assert!(matches!(
        gov_overlap_verifier.verify_checkpoint_entry(&entry1_by_sk1),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    // 4. Degenerate single-epoch Range { min_epoch == max_epoch } works with a single
    //    EpochTrustedKeys entry, and canonical_subject byte cap enforces strict `> MAX_CANONICAL_SUBJECT_BYTES`.
    let single_range_policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_checkpoint_trust_policy(CheckpointTrustPolicy::ConsistentChainOnly)
        .with_key_set_epoch_range(1, 1);
    let single_epoch1_keys = [EpochTrustedKeys::new(1, pk1.clone())];
    let single_range_verifier = AnchorVerifier::new(
        single_range_policy,
        &single_epoch1_keys,
        &DeterministicAnchorCrypto,
    );
    single_range_verifier.verify_checkpoint_entry(&entry1_by_sk1)?;

    let exact_cap = vec![b'x'; crate::codec::MAX_CANONICAL_SUBJECT_BYTES];
    let over_cap = vec![b'x'; crate::codec::MAX_CANONICAL_SUBJECT_BYTES + 1];

    let mut ack_exact = ack1_by_sk1.clone();
    ack_exact.envelope.canonical_subject = exact_cap.clone();
    let ack_exact_res = epoch_verifier
        .verify_ack_with_anchor_id(&ack_exact, &InMemorySigningEpochFloorStore::new());
    assert!(ack_exact_res.is_err());
    assert!(!matches!(
        ack_exact_res,
        Err(TrustAnchorError::CapacityExceeded(_))
    ));
    let mut ack_over = ack1_by_sk1;
    ack_over.envelope.canonical_subject = over_cap.clone();
    assert!(matches!(
        epoch_verifier.verify_ack_with_anchor_id(&ack_over, &InMemorySigningEpochFloorStore::new()),
        Err(TrustAnchorError::CapacityExceeded(_))
    ));

    let mut entry_exact = entry1_by_sk1.clone();
    entry_exact.envelope.canonical_subject = exact_cap.clone();
    let entry_exact_res = epoch_verifier.verify_checkpoint_entry(&entry_exact);
    assert!(entry_exact_res.is_err());
    assert!(!matches!(
        entry_exact_res,
        Err(TrustAnchorError::CapacityExceeded(_))
    ));
    let mut entry_over = entry1_by_sk1;
    entry_over.envelope.canonical_subject = over_cap.clone();
    assert!(matches!(
        epoch_verifier.verify_checkpoint_entry(&entry_over),
        Err(TrustAnchorError::CapacityExceeded(_))
    ));

    let mut rollover_exact = rollover2_by_sk2.clone();
    rollover_exact.envelope.canonical_subject = exact_cap;
    let rollover_exact_res = epoch_verifier.verify_rollover_marker(
        &rollover_exact,
        &t1,
        &InMemorySigningEpochFloorStore::new(),
    );
    assert!(rollover_exact_res.is_err());
    assert!(!matches!(
        rollover_exact_res,
        Err(TrustAnchorError::CapacityExceeded(_))
    ));
    let mut rollover_over = rollover2_by_sk2;
    rollover_over.envelope.canonical_subject = over_cap;
    assert!(matches!(
        epoch_verifier.verify_rollover_marker(
            &rollover_over,
            &t1,
            &InMemorySigningEpochFloorStore::new()
        ),
        Err(TrustAnchorError::CapacityExceeded(_))
    ));

    let missing_epoch2_keys = vec![EpochTrustedKeys::new(1, pk1)];
    let missing_epoch2_verifier = AnchorVerifier::new(
        range_policy,
        &missing_epoch2_keys,
        &DeterministicAnchorCrypto,
    );
    assert!(matches!(
        missing_epoch2_verifier.verify_checkpoint_entry(&entry2_by_sk2),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert!(matches!(
        missing_epoch2_verifier.validate_candidate_policy(
            rec2.trust_root_id,
            rec2.role_id,
            rec2.key_set_epoch,
        ),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    Ok(())
}

#[cfg(unix)]
#[test]
fn key_rotation_coordinator_and_signing_epoch_monotonicity_policy_checks()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-client-rotation-signing-epoch")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (sk1, pk1) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cli-rot-ep1");
    let (sk1_auth, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cli-rot-ep1");
    let (sk2, pk2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cli-rot-ep2");
    let (sk2_auth, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cli-rot-ep2");
    let (_, gov) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cli-rot-gov");
    let t1 = sample_tenant()?;
    let t_retry = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789fd")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant"))?;

    let anchor_root = dir.path().join("anchor-root");
    let hwm = Arc::new(crate::FileTenantHighWaterStore::create(
        dir.path().join("hwm-root"),
    )?);
    let epoch_keys = vec![
        EpochTrustedKeys::new(1, pk1.clone()),
        EpochTrustedKeys::new(2, pk2.clone()),
    ];

    // 1. Seed seq 1 under epoch 1 on both `t1` and `t_retry`, then rotate authority to epoch 2.
    let mut auth1 = FileAnchorAuthority::open(
        &anchor_root,
        AnchorAuthorityConfig::new(suite, sk1_auth)
            .with_high_water_store(Arc::clone(&hwm) as Arc<dyn crate::TenantHighWaterStore>)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk1.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let anchor_id = auth1.anchor_id();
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
        key_set_epoch: 1,
        state_digest: Sha512Digest::from_bytes([0x11; 64]),
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
    };
    let ack1 = auth1.append_checkpoint(rec1.clone())?;
    let retry_rec1 = AnchoredFloorRecord {
        tenant_id: t_retry.clone(),
        ..rec1.clone()
    };
    let _retry_ack1 = auth1.append_checkpoint(retry_rec1.clone())?;
    drop(auth1);

    let mut auth2 = FileAnchorAuthority::open(
        &anchor_root,
        AnchorAuthorityConfig::new(suite, sk2_auth)
            .with_high_water_store(Arc::clone(&hwm) as Arc<dyn crate::TenantHighWaterStore>)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(
                AnchorTailAuthenticator::hybrid_genesis(
                    epoch_keys.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )
                .with_key_set_epoch_policy(KeySetEpochPolicy::Range {
                    min_epoch: 1,
                    max_epoch: 2,
                }),
            ),
        DeterministicAnchorCrypto,
    )?;

    let range_policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_expected_anchor_id(anchor_id)
        .with_checkpoint_trust_binding(7, 3)
        .with_key_set_epoch_range(1, 2)
        .with_min_signing_key_set_epoch(1);
    let verifier = AnchorVerifier::new(range_policy, &epoch_keys, &DeterministicAnchorCrypto);

    // 2. End-to-end `AnchorFirstCoordinator::advance_floor` immediately after rotation:
    //    reads anchored head (`latest_key_set_epoch = 1, signing_key_set_epoch = 2`),
    //    appends epoch-2 seq 2, verifies ack, and commits cleanly.
    let mut store = InMemoryIntentStore::default();
    store.floors.insert(t1.clone(), rec1.to_floor_checkpoint());
    let rec2 = AnchoredFloorRecord {
        tenant_id: t1.clone(),
        trust_root_id: 7,
        role_id: 3,
        sequence: 2,
        floors: FloorVector {
            trust_floor: 2,
            revocation_epoch: 2,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        key_set_epoch: 2,
        state_digest: Sha512Digest::from_bytes([0x22; 64]),
        prev_checkpoint_digest: ack1.checkpoint_digest,
    };
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut auth2, verifier)?;
        let outcome = coord
            .advance_floor(&mut store, rec2.clone())
            .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
        assert_eq!(outcome, AdvanceOutcome::Committed);
    }
    assert_eq!(store.floors.get(&t1), Some(&rec2.to_floor_checkpoint()));

    // 3. Idempotent retry of a historical epoch-1 pending intent against the rotated epoch-2
    //    authority commits cleanly (`ack.key_set_epoch = 1, ack.signing_key_set_epoch = 2`).
    let mut retry_store = InMemoryIntentStore::default();
    let retry_pending = PendingAdvance {
        tenant_id: t_retry.clone(),
        trust_root_id: retry_rec1.trust_root_id,
        role_id: retry_rec1.role_id,
        sequence: retry_rec1.sequence,
        checkpoint_digest: retry_rec1.checkpoint_digest()?,
    };
    retry_store
        .pending
        .insert(t_retry.clone(), (retry_rec1.clone(), retry_pending));
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut auth2, verifier)?;
        let outcome = coord
            .retry_pending_advance(&mut retry_store, &t_retry)
            .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
        assert_eq!(outcome, Some(AdvanceOutcome::Committed));
    }
    assert!(retry_store.pending.is_empty());
    assert_eq!(
        retry_store.floors.get(&t_retry),
        Some(&retry_rec1.to_floor_checkpoint())
    );

    // 4. Unit-level monotonicity & policy checks on `signing_key_set_epoch` vs historical epoch.
    let sign_with = |sk: &[munio_custody::sign::SigningComponentKey],
                     subject: &[u8]|
     -> Result<munio_crypto::verify::CoSignatureEnvelope, TrustAnchorError> {
        munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            suite,
            subject,
            sk,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)
    };
    let d1 = rec1.checkpoint_digest()?;
    let d2 = rec2.checkpoint_digest()?;
    let nonce = AnchorNonce::from_bytes([0x77; 32])?;

    // 4a. Valid post-rotation signatures (`historical = 1, signing = 2`, signed by `sk2`) pass
    //     under `range_policy` (epochs 1..=2).
    let rot_ack = SignedAnchorAck {
        anchor_id,
        coordinate: rec1.coordinate(),
        key_set_epoch: 1,
        signing_key_set_epoch: 2,
        checkpoint_digest: d1,
        envelope: sign_with(
            &sk2,
            &crate::codec::encode_ack_subject(anchor_id, &rec1.coordinate(), 1, 2, &d1)?,
        )?,
    };
    verifier.verify_ack(&rot_ack, &InMemorySigningEpochFloorStore::new())?;

    let rot_head_payload = AnchorHeadPayload::Anchored {
        anchor_id,
        tenant_id: t1.clone(),
        nonce,
        trust_root_id: 7,
        role_id: 3,
        latest_sequence: 1,
        latest_floors: rec1.floors,
        latest_key_set_epoch: 1,
        signing_key_set_epoch: 2,
        latest_state_digest: rec1.state_digest,
        latest_checkpoint_digest: d1,
        earliest_retained_sequence: 1,
        earliest_retained_checkpoint_digest: d1,
        retired_head_digest: GENESIS_PREV_DIGEST,
    };
    let rot_head = SignedFreshHead {
        payload: rot_head_payload.clone(),
        envelope: sign_with(
            &sk2,
            &crate::codec::encode_fresh_head_subject(&rot_head_payload)?,
        )?,
    };
    verifier.verify_fresh_head_signature_only(&rot_head, &t1, nonce)?;

    let rot_rollover_payload = crate::RolloverMarkerPayload {
        anchor_id,
        tenant_id: t1.clone(),
        first_retained_sequence: 2,
        retired_head_trust_root_id: 7,
        retired_head_role_id: 3,
        retired_head_floors: rec1.floors,
        retired_head_key_set_epoch: 1,
        signing_key_set_epoch: 2,
        retired_head_digest: d1,
    };
    let rot_rollover = SignedRolloverMarker {
        payload: rot_rollover_payload.clone(),
        envelope: sign_with(
            &sk2,
            &crate::codec::encode_rollover_subject(&rot_rollover_payload)?,
        )?,
    };
    verifier.verify_rollover_marker(&rot_rollover, &t1, &InMemorySigningEpochFloorStore::new())?;

    // 4b. Outer struct `ack.signing_key_set_epoch != decoded.signing_key_set_epoch` fails
    //     closed with `CoordinateMismatch`.
    let mut tampered_sig_epoch_ack = rot_ack.clone();
    tampered_sig_epoch_ack.signing_key_set_epoch = 1;
    assert_eq!(
        verifier.verify_ack(
            &tampered_sig_epoch_ack,
            &InMemorySigningEpochFloorStore::new()
        ),
        Err(TrustAnchorError::CoordinateMismatch)
    );

    // 4c. Monotonicity violation (`signing_key_set_epoch = 1 < historical = 2`, even when
    //     validly signed by `sk1`) MUST fail closed across ack, head, and rollover.
    let regressed_ack = SignedAnchorAck {
        anchor_id,
        coordinate: rec2.coordinate(),
        key_set_epoch: 2,
        signing_key_set_epoch: 1,
        checkpoint_digest: d2,
        envelope: sign_with(
            &sk1,
            &crate::codec::encode_ack_subject(anchor_id, &rec2.coordinate(), 2, 1, &d2)?,
        )?,
    };
    assert!(matches!(
        verifier.verify_ack(&regressed_ack, &InMemorySigningEpochFloorStore::new()),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    let regressed_head_payload = AnchorHeadPayload::Anchored {
        anchor_id,
        tenant_id: t1.clone(),
        nonce,
        trust_root_id: 7,
        role_id: 3,
        latest_sequence: 2,
        latest_floors: rec2.floors,
        latest_key_set_epoch: 2,
        signing_key_set_epoch: 1,
        latest_state_digest: rec2.state_digest,
        latest_checkpoint_digest: d2,
        earliest_retained_sequence: 1,
        earliest_retained_checkpoint_digest: d1,
        retired_head_digest: GENESIS_PREV_DIGEST,
    };
    let regressed_head = SignedFreshHead {
        payload: regressed_head_payload.clone(),
        envelope: sign_with(
            &sk1,
            &crate::codec::encode_fresh_head_subject(&regressed_head_payload)?,
        )?,
    };
    assert!(matches!(
        verifier.verify_fresh_head_signature_only(&regressed_head, &t1, nonce),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    let regressed_rollover_payload = crate::RolloverMarkerPayload {
        anchor_id,
        tenant_id: t1.clone(),
        first_retained_sequence: 3,
        retired_head_trust_root_id: 7,
        retired_head_role_id: 3,
        retired_head_floors: rec2.floors,
        retired_head_key_set_epoch: 2,
        signing_key_set_epoch: 1,
        retired_head_digest: d2,
    };
    let regressed_rollover = SignedRolloverMarker {
        payload: regressed_rollover_payload.clone(),
        envelope: sign_with(
            &sk1,
            &crate::codec::encode_rollover_subject(&regressed_rollover_payload)?,
        )?,
    };
    assert!(matches!(
        verifier.verify_rollover_marker(
            &regressed_rollover,
            &t1,
            &InMemorySigningEpochFloorStore::new()
        ),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    // 4d. Out-of-policy historical epoch MUST fail closed even when `signing_key_set_epoch`
    //     is in policy and validly signed!
    let epoch2_only_policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_expected_anchor_id(anchor_id)
        .with_checkpoint_trust_binding(7, 3)
        .with_key_set_epoch_range(2, 2);
    let epoch2_only_keys = [EpochTrustedKeys::new(2, pk2)];
    let epoch2_only_verifier = AnchorVerifier::new(
        epoch2_only_policy,
        &epoch2_only_keys,
        &DeterministicAnchorCrypto,
    );
    assert!(matches!(
        epoch2_only_verifier.verify_ack(&rot_ack, &InMemorySigningEpochFloorStore::new()),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert!(matches!(
        epoch2_only_verifier.verify_fresh_head_signature_only(&rot_head, &t1, nonce),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert!(matches!(
        epoch2_only_verifier.verify_rollover_marker(
            &rot_rollover,
            &t1,
            &InMemorySigningEpochFloorStore::new()
        ),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    Ok(())
}

#[test]
fn verify_envelope_with_keys_enforces_exact_max_canonical_subject_bytes_and_empty_head_epoch_retirement()
-> Result<(), TrustAnchorError> {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (sk1, pk1) = DeterministicAnchorCrypto::keypair_for_suite(suite, "env-lim-ep1");
    let (_, pk2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "env-lim-ep2");
    let (_, gov) = DeterministicAnchorCrypto::keypair_for_suite(suite, "env-lim-gov");
    let anchor_id = AnchorId::from_bytes([0x11; 32])?;
    let tenant = TenantId::parse("01960f5b-6b6a-7a3b-9b2d-0f4c5e8a9c11")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant"))?;
    let nonce = AnchorNonce::from_bytes([0x55; 32])?;

    let policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_expected_anchor_id(anchor_id)
        .with_checkpoint_trust_binding(7, 3)
        .with_key_set_epoch_range(1, 2);
    let epoch_keys = [
        EpochTrustedKeys::new(1, pk1.clone()),
        EpochTrustedKeys::new(2, pk2.clone()),
    ];
    let verifier = AnchorVerifier::new(policy, &epoch_keys, &DeterministicAnchorCrypto);

    let sign_raw = |sk: &[munio_custody::sign::SigningComponentKey],
                    subject: &[u8]|
     -> Result<munio_crypto::verify::CoSignatureEnvelope, TrustAnchorError> {
        munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            suite,
            subject,
            sk,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)
    };

    // 1. Exact MAX_CANONICAL_SUBJECT_BYTES passes the length guard and reaches signature
    //    verification (kills `>` -> `>=`).
    let at_limit = vec![b'a'; crate::codec::MAX_CANONICAL_SUBJECT_BYTES];
    let env_at_limit = sign_raw(&sk1, &at_limit)?;
    verifier.verify_envelope_with_keys(&env_at_limit, &pk1, "bad sig")?;

    // 2. MAX_CANONICAL_SUBJECT_BYTES + 1 and + 2 fail closed with CapacityExceeded (kills
    //    `>` -> `==` as well as `<` mutations).
    for extra in [1usize, 2usize] {
        let over_limit = vec![b'a'; crate::codec::MAX_CANONICAL_SUBJECT_BYTES + extra];
        let env_over_limit = sign_raw(&sk1, &over_limit)?;
        assert!(matches!(
            verifier.verify_envelope_with_keys(&env_over_limit, &pk1, "bad sig"),
            Err(TrustAnchorError::CapacityExceeded(
                "canonical subject exceeds maximum byte size"
            ))
        ));
    }

    // 3. Empty fresh head is verified strictly against its signed `signing_key_set_epoch`:
    //    retiring epoch 1 either via `epoch_keys` removal or via policy min-epoch rejects it.
    let empty_payload_ep1 = AnchorHeadPayload::Empty {
        anchor_id,
        tenant_id: tenant.clone(),
        nonce,
        signing_key_set_epoch: 1,
    };
    let empty_head_ep1 = SignedFreshHead {
        payload: empty_payload_ep1.clone(),
        envelope: sign_raw(
            &sk1,
            &crate::codec::encode_fresh_head_subject(&empty_payload_ep1)?,
        )?,
    };
    assert_eq!(
        verifier.verify_fresh_head_signature_only(&empty_head_ep1, &tenant, nonce)?,
        empty_payload_ep1
    );

    let only_ep2_keys = [EpochTrustedKeys::new(2, pk2)];
    let retired_by_keys_verifier =
        AnchorVerifier::new(policy, &only_ep2_keys, &DeterministicAnchorCrypto);
    assert!(matches!(
        retired_by_keys_verifier.verify_fresh_head_signature_only(&empty_head_ep1, &tenant, nonce),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    let retired_by_policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_expected_anchor_id(anchor_id)
        .with_checkpoint_trust_binding(7, 3)
        .with_key_set_epoch_range(2, 2);
    let retired_by_policy_verifier =
        AnchorVerifier::new(retired_by_policy, &epoch_keys, &DeterministicAnchorCrypto);
    assert!(matches!(
        retired_by_policy_verifier.verify_fresh_head_signature_only(
            &empty_head_ep1,
            &tenant,
            nonce
        ),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    Ok(())
}

#[cfg(unix)]
#[test]
fn independent_min_signing_key_set_epoch_retires_fresh_signing_while_retaining_historical_checkpoints()
-> Result<(), TrustAnchorError> {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (sk1, pk1) = DeterministicAnchorCrypto::keypair_for_suite(suite, "fresh-retire-ep1");
    let (sk2, pk2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "fresh-retire-ep2");
    let (sk3, pk3) = DeterministicAnchorCrypto::keypair_for_suite(suite, "fresh-retire-ep3");
    let (_, gov) = DeterministicAnchorCrypto::keypair_for_suite(suite, "fresh-retire-gov");
    let anchor_id = AnchorId::from_bytes([0x44; 32])?;
    let t1 = sample_tenant()?;
    let nonce = AnchorNonce::from_bytes([0x91; 32])?;

    // 1. Policy configuration validation: min_signing_key_set_epoch must lie within
    //    key_set_epoch_policy (Exact and Range).
    let base_exact = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_expected_anchor_id(anchor_id)
        .with_checkpoint_trust_binding(7, 3)
        .with_key_set_epoch(2);
    assert!(
        base_exact
            .with_min_signing_key_set_epoch(1)
            .validate_binding_configuration()
            .is_err()
    );
    assert!(
        base_exact
            .with_min_signing_key_set_epoch(2)
            .validate_binding_configuration()
            .is_ok()
    );
    assert!(
        base_exact
            .with_min_signing_key_set_epoch(3)
            .validate_binding_configuration()
            .is_err()
    );

    let base_range = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_expected_anchor_id(anchor_id)
        .with_checkpoint_trust_binding(7, 3)
        .with_key_set_epoch_range(1, 3);
    assert!(
        base_range
            .with_min_signing_key_set_epoch(0)
            .validate_binding_configuration()
            .is_err()
    );
    assert!(
        base_range
            .with_min_signing_key_set_epoch(1)
            .validate_binding_configuration()
            .is_ok()
    );
    assert!(
        base_range
            .with_min_signing_key_set_epoch(2)
            .validate_binding_configuration()
            .is_ok()
    );
    assert!(
        base_range
            .with_min_signing_key_set_epoch(3)
            .validate_binding_configuration()
            .is_ok()
    );
    assert!(
        base_range
            .with_min_signing_key_set_epoch(4)
            .validate_binding_configuration()
            .is_err()
    );

    // Direct boundary checks on validate_signing_key_set_epoch (min - 2, min - 1, min, min + 1).
    let floor3_policy = base_range
        .with_key_set_epoch_range(1, 4)
        .with_min_signing_key_set_epoch(3);
    assert!(floor3_policy.validate_signing_key_set_epoch(1).is_err());
    assert!(floor3_policy.validate_signing_key_set_epoch(2).is_err());
    assert!(floor3_policy.validate_signing_key_set_epoch(3).is_ok());
    assert!(floor3_policy.validate_signing_key_set_epoch(4).is_ok());
    assert!(floor3_policy.validate_signing_key_set_epoch(5).is_err());
    assert!(base_range.validate_signing_key_set_epoch(1).is_ok());

    let sign_with = |sk: &[munio_custody::sign::SigningComponentKey],
                     subject: &[u8]|
     -> Result<munio_crypto::verify::CoSignatureEnvelope, TrustAnchorError> {
        munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            suite,
            subject,
            sk,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)
    };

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
        key_set_epoch: 1,
        state_digest: Sha512Digest::from_bytes([0x11; 64]),
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
    };
    let d1 = rec1.checkpoint_digest()?;
    let entry1 = SignedCheckpointEntry {
        anchor_id,
        record: rec1.clone(),
        checkpoint_digest: d1,
        envelope: sign_with(
            &sk1,
            &crate::codec::encode_checkpoint_subject(anchor_id, &rec1)?,
        )?,
    };
    let rec2 = AnchoredFloorRecord {
        tenant_id: t1.clone(),
        trust_root_id: 7,
        role_id: 3,
        sequence: 2,
        floors: FloorVector {
            trust_floor: 2,
            revocation_epoch: 2,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        key_set_epoch: 2,
        state_digest: Sha512Digest::from_bytes([0x22; 64]),
        prev_checkpoint_digest: d1,
    };
    let d2 = rec2.checkpoint_digest()?;
    let entry2 = SignedCheckpointEntry {
        anchor_id,
        record: rec2.clone(),
        checkpoint_digest: d2,
        envelope: sign_with(
            &sk2,
            &crate::codec::encode_checkpoint_subject(anchor_id, &rec2)?,
        )?,
    };
    let rec3 = AnchoredFloorRecord {
        tenant_id: t1.clone(),
        trust_root_id: 7,
        role_id: 3,
        sequence: 3,
        floors: FloorVector {
            trust_floor: 3,
            revocation_epoch: 3,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        key_set_epoch: 3,
        state_digest: Sha512Digest::from_bytes([0x33; 64]),
        prev_checkpoint_digest: d2,
    };
    let d3 = rec3.checkpoint_digest()?;
    let entry3 = SignedCheckpointEntry {
        anchor_id,
        record: rec3.clone(),
        checkpoint_digest: d3,
        envelope: sign_with(
            &sk3,
            &crate::codec::encode_checkpoint_subject(anchor_id, &rec3)?,
        )?,
    };

    let make_ack = |rec: &AnchoredFloorRecord,
                    digest: Sha512Digest,
                    signing_epoch: u64,
                    sk: &[munio_custody::sign::SigningComponentKey]|
     -> Result<SignedAnchorAck, TrustAnchorError> {
        Ok(SignedAnchorAck {
            anchor_id,
            coordinate: rec.coordinate(),
            key_set_epoch: rec.key_set_epoch,
            signing_key_set_epoch: signing_epoch,
            checkpoint_digest: digest,
            envelope: sign_with(
                sk,
                &crate::codec::encode_ack_subject(
                    anchor_id,
                    &rec.coordinate(),
                    rec.key_set_epoch,
                    signing_epoch,
                    &digest,
                )?,
            )?,
        })
    };

    let make_empty_head = |signing_epoch: u64,
                           sk: &[munio_custody::sign::SigningComponentKey]|
     -> Result<SignedFreshHead, TrustAnchorError> {
        let payload = AnchorHeadPayload::Empty {
            anchor_id,
            tenant_id: t1.clone(),
            nonce,
            signing_key_set_epoch: signing_epoch,
        };
        Ok(SignedFreshHead {
            envelope: sign_with(sk, &crate::codec::encode_fresh_head_subject(&payload)?)?,
            payload,
        })
    };

    let make_anchored_head = |rec: &AnchoredFloorRecord,
                              digest: Sha512Digest,
                              signing_epoch: u64,
                              sk: &[munio_custody::sign::SigningComponentKey]|
     -> Result<SignedFreshHead, TrustAnchorError> {
        let payload = AnchorHeadPayload::Anchored {
            anchor_id,
            tenant_id: t1.clone(),
            nonce,
            trust_root_id: rec.trust_root_id,
            role_id: rec.role_id,
            latest_sequence: rec.sequence,
            latest_floors: rec.floors,
            latest_key_set_epoch: rec.key_set_epoch,
            signing_key_set_epoch: signing_epoch,
            latest_state_digest: rec.state_digest,
            latest_checkpoint_digest: digest,
            earliest_retained_sequence: 1,
            earliest_retained_checkpoint_digest: d1,
            retired_head_digest: GENESIS_PREV_DIGEST,
        };
        Ok(SignedFreshHead {
            envelope: sign_with(sk, &crate::codec::encode_fresh_head_subject(&payload)?)?,
            payload,
        })
    };

    let make_rollover = |retired_rec: &AnchoredFloorRecord,
                         retired_digest: Sha512Digest,
                         signing_epoch: u64,
                         sk: &[munio_custody::sign::SigningComponentKey]|
     -> Result<SignedRolloverMarker, TrustAnchorError> {
        let payload = crate::RolloverMarkerPayload {
            anchor_id,
            tenant_id: t1.clone(),
            first_retained_sequence: retired_rec.sequence + 1,
            retired_head_trust_root_id: retired_rec.trust_root_id,
            retired_head_role_id: retired_rec.role_id,
            retired_head_floors: retired_rec.floors,
            retired_head_key_set_epoch: retired_rec.key_set_epoch,
            signing_key_set_epoch: signing_epoch,
            retired_head_digest: retired_digest,
        };
        Ok(SignedRolloverMarker {
            envelope: sign_with(sk, &crate::codec::encode_rollover_subject(&payload)?)?,
            payload,
        })
    };

    let epoch_keys = [
        EpochTrustedKeys::new(1, pk1),
        EpochTrustedKeys::new(2, pk2),
        EpochTrustedKeys::new(3, pk3),
    ];

    // 2. Policy retains historical epochs 1..=3 while retiring epochs 1 and 2 for fresh
    //    signing (`min_signing_key_set_epoch = Some(3)`).
    let policy = base_range.with_min_signing_key_set_epoch(3);
    let verifier = AnchorVerifier::new(policy, &epoch_keys, &DeterministicAnchorCrypto);

    // Historical checkpoints from epochs 1, 2, 3 and full replay chain STILL PASS.
    verifier.verify_checkpoint_entry(&entry1)?;
    verifier.verify_checkpoint_entry(&entry2)?;
    verifier.verify_checkpoint_entry(&entry3)?;
    verifier.verify_replay_chain(&t1, &[entry1, entry2, entry3], 1, 3, &d3)?;

    // Fresh artifacts signed by retired epoch 1 (min - 2) or epoch 2 (min - 1) ALL FAIL CLOSED.
    for (signing_epoch, sk, rec, digest) in [
        (1u64, &sk1, &rec1, d1),
        (2u64, &sk2, &rec1, d1),
        (2u64, &sk2, &rec2, d2),
    ] {
        let ack = make_ack(rec, digest, signing_epoch, sk)?;
        assert_eq!(
            verifier.verify_ack(&ack, &InMemorySigningEpochFloorStore::new()),
            Err(TrustAnchorError::VerificationFailed(
                "signing_key_set_epoch is below min_signing_key_set_epoch floor"
            ))
        );
        let empty_head = make_empty_head(signing_epoch, sk)?;
        assert_eq!(
            verifier.verify_fresh_head_signature_only(&empty_head, &t1, nonce),
            Err(TrustAnchorError::VerificationFailed(
                "signing_key_set_epoch is below min_signing_key_set_epoch floor"
            ))
        );
        let anchored_head = make_anchored_head(rec, digest, signing_epoch, sk)?;
        assert_eq!(
            verifier.verify_fresh_head_signature_only(&anchored_head, &t1, nonce),
            Err(TrustAnchorError::VerificationFailed(
                "signing_key_set_epoch is below min_signing_key_set_epoch floor"
            ))
        );
        let rollover = make_rollover(rec, digest, signing_epoch, sk)?;
        assert_eq!(
            verifier.verify_rollover_marker(&rollover, &t1, &InMemorySigningEpochFloorStore::new()),
            Err(TrustAnchorError::VerificationFailed(
                "signing_key_set_epoch is below min_signing_key_set_epoch floor"
            ))
        );
    }

    // Fresh artifacts signed by active epoch 3 PASS, even when referencing historical epoch-1
    // checkpoints/heads/rollovers.
    verifier.verify_ack(
        &make_ack(&rec1, d1, 3, &sk3)?,
        &InMemorySigningEpochFloorStore::new(),
    )?;
    verifier.verify_ack(
        &make_ack(&rec3, d3, 3, &sk3)?,
        &InMemorySigningEpochFloorStore::new(),
    )?;
    verifier.verify_fresh_head_signature_only(&make_empty_head(3, &sk3)?, &t1, nonce)?;
    verifier.verify_fresh_head_signature_only(
        &make_anchored_head(&rec1, d1, 3, &sk3)?,
        &t1,
        nonce,
    )?;
    verifier.verify_rollover_marker(
        &make_rollover(&rec1, d1, 3, &sk3)?,
        &t1,
        &InMemorySigningEpochFloorStore::new(),
    )?;

    Ok(())
}

#[cfg(unix)]
#[test]
fn coordinator_persists_and_ratchets_signing_epoch_floor_across_restarts_and_rollovers()
-> Result<(), TrustAnchorError> {
    #[derive(Debug)]
    struct ScriptedSigningEpochAuthority {
        anchor_id: AnchorId,
        heads: std::sync::Mutex<std::collections::VecDeque<SignedFreshHead>>,
        ack_override: Option<SignedAnchorAck>,
        append_rejection: Option<TrustAnchorError>,
        replay_result: std::sync::Mutex<
            std::collections::VecDeque<Result<Vec<SignedCheckpointEntry>, TrustAnchorError>>,
        >,
        rollover_override: Option<SignedRolloverMarker>,
    }

    impl ScriptedSigningEpochAuthority {
        fn with_head(
            anchor_id: AnchorId,
            head: SignedFreshHead,
            ack_override: Option<SignedAnchorAck>,
        ) -> Self {
            Self {
                anchor_id,
                heads: std::sync::Mutex::new(std::collections::VecDeque::from([head])),
                ack_override,
                append_rejection: None,
                replay_result: std::sync::Mutex::new(std::collections::VecDeque::new()),
                rollover_override: None,
            }
        }
    }

    impl AnchorTransport for ScriptedSigningEpochAuthority {
        fn append_checkpoint(
            &mut self,
            _record: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            let _ = self.anchor_id;
            if let Some(err) = self.append_rejection.clone() {
                return Err(map_authority_error(err));
            }
            self.ack_override
                .clone()
                .ok_or(AnchorTransportError::Protocol(
                    TrustAnchorError::InvalidInput("missing scripted ack"),
                ))
        }

        fn read_fresh_head(
            &self,
            _tenant_id: &TenantId,
            _nonce: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            let mut guard = self.heads.lock().map_err(|_| {
                AnchorTransportError::Protocol(TrustAnchorError::Io(String::from("mutex poisoned")))
            })?;
            guard.pop_front().ok_or(AnchorTransportError::Protocol(
                TrustAnchorError::InvalidInput("missing scripted head"),
            ))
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
            tenant_id: &TenantId,
            from_sequence_inclusive: u64,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            self.replay_range(tenant_id, from_sequence_inclusive, usize::MAX)
        }

        fn replay_range(
            &self,
            _tenant_id: &TenantId,
            _from_sequence_inclusive: u64,
            _max_entries: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            let mut guard = self.replay_result.lock().map_err(|_| {
                AnchorTransportError::Protocol(TrustAnchorError::Io(String::from("mutex poisoned")))
            })?;
            guard
                .pop_front()
                .unwrap_or_else(|| Ok(Vec::new()))
                .map_err(map_authority_error)
        }

        fn read_rollover_marker(
            &self,
            _tenant_id: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            Ok(self.rollover_override.clone())
        }
    }

    let dir = TempDir::new("munio-client-ratchet-signing-epoch")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (sk1, pk1) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ratchet-ep1");
    let (sk1_auth, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ratchet-ep1");
    let (sk2, pk2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ratchet-ep2");
    let (sk3, pk3) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ratchet-ep3");
    let (sk3_auth, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ratchet-ep3");
    let (_, gov) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ratchet-gov");
    let t1 = sample_tenant()?;
    let t2 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ee")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant"))?;

    let anchor_root = dir.path().join("anchor-root");
    let hwm = Arc::new(crate::FileTenantHighWaterStore::create(
        dir.path().join("hwm-root"),
    )?);
    let epoch_keys = vec![
        EpochTrustedKeys::new(1, pk1.clone()),
        EpochTrustedKeys::new(2, pk2),
        EpochTrustedKeys::new(3, pk3),
    ];

    // 1. Live epoch-1 advances persist signing epoch 1 and avoid redundant writes when
    //    subsequent verified artifacts carry the exact same signing epoch.
    let mut auth1 = FileAnchorAuthority::open(
        &anchor_root,
        AnchorAuthorityConfig::new(suite, sk1_auth)
            .with_high_water_store(Arc::clone(&hwm) as Arc<dyn crate::TenantHighWaterStore>)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(
                AnchorTailAuthenticator::hybrid_genesis(
                    epoch_keys.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )
                .with_key_set_epoch_policy(KeySetEpochPolicy::Range {
                    min_epoch: 1,
                    max_epoch: 3,
                }),
            ),
        DeterministicAnchorCrypto,
    )?;
    let anchor_id = auth1.anchor_id();
    let range_policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_expected_anchor_id(anchor_id)
        .with_checkpoint_trust_binding(7, 3)
        .with_key_set_epoch_range(1, 3)
        .with_min_signing_key_set_epoch(1);
    let verifier = AnchorVerifier::new(range_policy, &epoch_keys, &DeterministicAnchorCrypto);

    let scope_t1 = SigningEpochFloorScope {
        anchor_id,
        tenant_id: t1.clone(),
        trust_root_id: 7,
        role_id: 3,
    };
    let scope_t2 = SigningEpochFloorScope {
        anchor_id,
        tenant_id: t2.clone(),
        trust_root_id: 7,
        role_id: 3,
    };
    let mut store = InMemoryIntentStore::default();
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
        key_set_epoch: 1,
        state_digest: Sha512Digest::from_bytes([0x11; 64]),
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
    };
    let d1 = rec1.checkpoint_digest()?;
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut auth1, verifier)?;
        let outcome = coord
            .advance_floor(&mut store, rec1.clone())
            .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
        assert_eq!(outcome, AdvanceOutcome::Committed);
    }
    assert_eq!(store.signing_epoch_floors.get(&scope_t1), Some(&1));
    assert_eq!(store.signing_epoch_ratchet_writes, 2);

    let rec2 = AnchoredFloorRecord {
        tenant_id: t1.clone(),
        trust_root_id: 7,
        role_id: 3,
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
    let d2 = rec2.checkpoint_digest()?;
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut auth1, verifier)?;
        let outcome = coord
            .advance_floor(&mut store, rec2.clone())
            .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
        assert_eq!(outcome, AdvanceOutcome::Committed);
    }
    assert_eq!(store.signing_epoch_floors.get(&scope_t1), Some(&1));
    assert_eq!(store.signing_epoch_ratchet_writes, 4);
    drop(auth1);

    // 2. Rotate authority directly to epoch 3 (skipping epoch 2). Advancing `t1` ratchets
    //    the persisted signing epoch to 3 (`writes == 6`), while leaving `t2` untouched.
    let mut auth3 = FileAnchorAuthority::open(
        &anchor_root,
        AnchorAuthorityConfig::new(suite, sk3_auth)
            .with_high_water_store(Arc::clone(&hwm) as Arc<dyn crate::TenantHighWaterStore>)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(
                AnchorTailAuthenticator::hybrid_genesis(
                    epoch_keys.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )
                .with_key_set_epoch_policy(KeySetEpochPolicy::Range {
                    min_epoch: 1,
                    max_epoch: 3,
                }),
            ),
        DeterministicAnchorCrypto,
    )?;
    let rec3 = AnchoredFloorRecord {
        tenant_id: t1.clone(),
        trust_root_id: 7,
        role_id: 3,
        sequence: 3,
        floors: FloorVector {
            trust_floor: 3,
            revocation_epoch: 3,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        key_set_epoch: 3,
        state_digest: Sha512Digest::from_bytes([0x33; 64]),
        prev_checkpoint_digest: d2,
    };
    let d3 = rec3.checkpoint_digest()?;
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut auth3, verifier)?;
        let outcome = coord
            .advance_floor(&mut store, rec3.clone())
            .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
        assert_eq!(outcome, AdvanceOutcome::Committed);
    }
    assert_eq!(store.signing_epoch_floors.get(&scope_t1), Some(&3));
    assert_eq!(store.signing_epoch_ratchet_writes, 6);
    assert_eq!(store.signing_epoch_floors.get(&scope_t2), None);
    drop(auth3);

    // 3. Reconstruct fresh coordinators (simulating process restart) against the SAME store.
    let sign_with = |sk: &[munio_custody::sign::SigningComponentKey],
                     subject: &[u8]|
     -> Result<munio_crypto::verify::CoSignatureEnvelope, TrustAnchorError> {
        munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            suite,
            subject,
            sk,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)
    };
    let seq_nonce_at = |step: u64| -> Result<AnchorNonce, TrustAnchorError> {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&step.to_le_bytes());
        AnchorNonce::from_bytes(bytes)
    };
    let nonce1 = seq_nonce_at(1)?;
    let nonce2 = seq_nonce_at(2)?;

    let make_anchored_head = |tenant: &TenantId,
                              nonce: AnchorNonce,
                              rec: &AnchoredFloorRecord,
                              digest: Sha512Digest,
                              signing_epoch: u64,
                              sk: &[munio_custody::sign::SigningComponentKey],
                              earliest_seq: u64,
                              earliest_digest: Sha512Digest,
                              retired_digest: Sha512Digest|
     -> Result<SignedFreshHead, TrustAnchorError> {
        let payload = AnchorHeadPayload::Anchored {
            anchor_id,
            tenant_id: tenant.clone(),
            nonce,
            trust_root_id: rec.trust_root_id,
            role_id: rec.role_id,
            latest_sequence: rec.sequence,
            latest_floors: rec.floors,
            latest_key_set_epoch: rec.key_set_epoch,
            signing_key_set_epoch: signing_epoch,
            latest_state_digest: rec.state_digest,
            latest_checkpoint_digest: digest,
            earliest_retained_sequence: earliest_seq,
            earliest_retained_checkpoint_digest: earliest_digest,
            retired_head_digest: retired_digest,
        };
        Ok(SignedFreshHead {
            envelope: sign_with(sk, &crate::codec::encode_fresh_head_subject(&payload)?)?,
            payload,
        })
    };
    let make_empty_head = |tenant: &TenantId,
                           nonce: AnchorNonce,
                           signing_epoch: u64,
                           sk: &[munio_custody::sign::SigningComponentKey]|
     -> Result<SignedFreshHead, TrustAnchorError> {
        let payload = AnchorHeadPayload::Empty {
            anchor_id,
            tenant_id: tenant.clone(),
            nonce,
            signing_key_set_epoch: signing_epoch,
        };
        Ok(SignedFreshHead {
            envelope: sign_with(sk, &crate::codec::encode_fresh_head_subject(&payload)?)?,
            payload,
        })
    };
    let make_ack = |rec: &AnchoredFloorRecord,
                    digest: Sha512Digest,
                    signing_epoch: u64,
                    sk: &[munio_custody::sign::SigningComponentKey]|
     -> Result<SignedAnchorAck, TrustAnchorError> {
        Ok(SignedAnchorAck {
            anchor_id,
            coordinate: rec.coordinate(),
            key_set_epoch: rec.key_set_epoch,
            signing_key_set_epoch: signing_epoch,
            checkpoint_digest: digest,
            envelope: sign_with(
                sk,
                &crate::codec::encode_ack_subject(
                    anchor_id,
                    &rec.coordinate(),
                    rec.key_set_epoch,
                    signing_epoch,
                    &digest,
                )?,
            )?,
        })
    };
    let make_rollover = |retired_rec: &AnchoredFloorRecord,
                         retired_digest: Sha512Digest,
                         signing_epoch: u64,
                         sk: &[munio_custody::sign::SigningComponentKey]|
     -> Result<SignedRolloverMarker, TrustAnchorError> {
        let payload = crate::RolloverMarkerPayload {
            anchor_id,
            tenant_id: retired_rec.tenant_id.clone(),
            first_retained_sequence: retired_rec.sequence + 1,
            retired_head_trust_root_id: retired_rec.trust_root_id,
            retired_head_role_id: retired_rec.role_id,
            retired_head_floors: retired_rec.floors,
            retired_head_key_set_epoch: retired_rec.key_set_epoch,
            signing_key_set_epoch: signing_epoch,
            retired_head_digest: retired_digest,
        };
        Ok(SignedRolloverMarker {
            envelope: sign_with(sk, &crate::codec::encode_rollover_subject(&payload)?)?,
            payload,
        })
    };

    let rec4 = AnchoredFloorRecord {
        tenant_id: t1.clone(),
        trust_root_id: 7,
        role_id: 3,
        sequence: 4,
        floors: FloorVector {
            trust_floor: 4,
            revocation_epoch: 4,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        key_set_epoch: 3,
        state_digest: Sha512Digest::from_bytes([0x44; 64]),
        prev_checkpoint_digest: d3,
    };

    // 3a. Downgraded epoch-1 and epoch-2 Empty fresh heads fail closed against persisted floor 3.
    for (downgraded_epoch, sk) in [(1u64, &sk1), (2u64, &sk2)] {
        let mut scripted = ScriptedSigningEpochAuthority::with_head(
            anchor_id,
            make_empty_head(&t1, nonce1, downgraded_epoch, sk)?,
            None,
        );
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut scripted,
            verifier,
            SeqNonce(AtomicU64::new(0)),
        );
        let res = coord.advance_floor(&mut store, rec4.clone());
        assert!(matches!(
            res,
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(
                    "signing_key_set_epoch regressed below persisted tenant signing-epoch floor"
                )
            ))
        ));
    }

    // 3b. Downgraded epoch-1 and epoch-2 Anchored fresh heads fail closed on advance_floor.
    for (downgraded_epoch, sk, rec, dig) in [(1u64, &sk1, &rec1, d1), (2u64, &sk2, &rec2, d2)] {
        let mut scripted = ScriptedSigningEpochAuthority::with_head(
            anchor_id,
            make_anchored_head(
                &t1,
                nonce1,
                rec,
                dig,
                downgraded_epoch,
                sk,
                1,
                d1,
                GENESIS_PREV_DIGEST,
            )?,
            None,
        );
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut scripted,
            verifier,
            SeqNonce(AtomicU64::new(0)),
        );
        let res = coord.advance_floor(&mut store, rec4.clone());
        assert!(matches!(
            res,
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(
                    "signing_key_set_epoch regressed below persisted tenant signing-epoch floor"
                )
            ))
        ));
    }

    // 3c. Valid epoch-3 head followed by a downgraded epoch-2 ack fails closed BEFORE committing
    //     local floor, leaving the pending intent for retry.
    //     Setup: tenant committed `rec2` (seq 2, key_set_epoch=2) and has already observed a
    //     signed epoch-3 artifact (persisted signing-epoch floor = 3). Candidate `rec3_ep2`
    //     (seq 3, key_set_epoch=2) passes pre-checks and is submitted; a forged epoch-2 ack
    //     passes stateless `verify_ack` (`2 >= 2`) yet MUST fail against persisted floor 3.
    let mut ep2_store = InMemoryIntentStore::default();
    ep2_store
        .floors
        .insert(t1.clone(), rec2.to_floor_checkpoint());
    ep2_store.signing_epoch_floors.insert(scope_t1.clone(), 3);
    let rec3_ep2 = AnchoredFloorRecord {
        tenant_id: t1.clone(),
        trust_root_id: 7,
        role_id: 3,
        sequence: 3,
        floors: FloorVector {
            trust_floor: 3,
            revocation_epoch: 3,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        key_set_epoch: 2,
        state_digest: Sha512Digest::from_bytes([0x3b; 64]),
        prev_checkpoint_digest: d2,
    };
    let d3_ep2 = rec3_ep2.checkpoint_digest()?;
    {
        let mut scripted = ScriptedSigningEpochAuthority::with_head(
            anchor_id,
            make_anchored_head(&t1, nonce1, &rec2, d2, 3, &sk3, 1, d1, GENESIS_PREV_DIGEST)?,
            Some(make_ack(&rec3_ep2, d3_ep2, 2, &sk2)?),
        );
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut scripted,
            verifier,
            SeqNonce(AtomicU64::new(0)),
        );
        let res = coord.advance_floor(&mut ep2_store, rec3_ep2.clone());
        assert!(matches!(
            res,
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(
                    "signing_key_set_epoch regressed below persisted tenant signing-epoch floor"
                )
            ))
        ));
        assert_eq!(ep2_store.floors.get(&t1), Some(&rec2.to_floor_checkpoint()));
        assert!(ep2_store.pending.contains_key(&t1));
    }

    // 3d. Protocol rejection (`SequenceJump`) whose follow-up resolution head is downgraded
    //     to epoch 2 stays Unresolved (returning original SequenceJump and preserving pending
    //     intent instead of clearing or accepting it), and a LocalStore error during
    //     resolution signing-epoch enforcement propagates cleanly.
    {
        let head_ep3 =
            make_anchored_head(&t1, nonce1, &rec2, d2, 3, &sk3, 1, d1, GENESIS_PREV_DIGEST)?;
        // Second head (read inside resolve_protocol_rejection) carries seq 3 with a different
        // digest under a downgraded epoch-2 signature: without the signing-epoch ratchet this
        // would wrongly prove ProvenNotCommitted and clear the pending intent!
        let fake_seq3 = AnchoredFloorRecord {
            state_digest: Sha512Digest::from_bytes([0xee; 64]),
            ..rec3_ep2.clone()
        };
        let fake_d3 = fake_seq3.checkpoint_digest()?;
        let downgraded_resolution_head = make_anchored_head(
            &t1,
            nonce2,
            &fake_seq3,
            fake_d3,
            2,
            &sk2,
            1,
            d1,
            GENESIS_PREV_DIGEST,
        )?;
        let mut scripted = ScriptedSigningEpochAuthority {
            anchor_id,
            heads: std::sync::Mutex::new(std::collections::VecDeque::from([
                head_ep3,
                downgraded_resolution_head,
            ])),
            ack_override: None,
            append_rejection: Some(TrustAnchorError::SequenceJump {
                expected: 4,
                candidate: 3,
            }),
            replay_result: std::sync::Mutex::new(std::collections::VecDeque::new()),
            rollover_override: None,
        };
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut scripted,
            verifier,
            SeqNonce(AtomicU64::new(0)),
        );
        let res = coord.retry_pending_advance(&mut ep2_store, &t1);
        assert!(matches!(
            res,
            Err(CoordinatorError::Anchor(TrustAnchorError::SequenceJump {
                expected: 4,
                candidate: 3,
            }))
        ));
        // Pending intent MUST still be preserved (NOT cleared as AnchorRejectedCleared).
        assert!(ep2_store.pending.contains_key(&t1));

        // Direct `resolve_protocol_rejection` propagates LocalStore errors cleanly instead of
        // swallowing them into Unresolved.
        let mut res_err_store = InMemoryIntentStore {
            fail_on_signing_epoch_read: true,
            ..Default::default()
        };
        let mut scripted_err = ScriptedSigningEpochAuthority::with_head(
            anchor_id,
            make_anchored_head(&t1, nonce1, &rec2, d2, 3, &sk3, 1, d1, GENESIS_PREV_DIGEST)?,
            None,
        );
        let mut coord_err = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut scripted_err,
            verifier,
            SeqNonce(AtomicU64::new(0)),
        );
        assert!(matches!(
            coord_err.resolve_protocol_rejection(&mut res_err_store, &rec3_ep2, None),
            Err(CoordinatorError::LocalStore(_))
        ));
    }

    // 3e. `recover_superseded_pending_intent` HistoryCompacted branch:
    //     - Downgraded epoch-2 rollover marker fails closed against persisted floor 3.
    //     - Valid epoch-3 rollover marker on a store at epoch 1 clears compacted intent AND
    //       ratchets persisted signing epoch to 3.
    let rec4_after_ep2 = AnchoredFloorRecord {
        tenant_id: t1.clone(),
        trust_root_id: 7,
        role_id: 3,
        sequence: 4,
        floors: FloorVector {
            trust_floor: 4,
            revocation_epoch: 4,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        key_set_epoch: 2,
        state_digest: Sha512Digest::from_bytes([0x55; 64]),
        prev_checkpoint_digest: d3_ep2,
    };
    let d4_after_ep2 = rec4_after_ep2.checkpoint_digest()?;
    {
        // Head has earliest_retained = 4, retired_head_digest = d3_ep2 (seq 3 with
        // key_set_epoch 2 so rollover signed by sk2 is valid under verifier policy yet
        // regressed below persisted tenant floor 3).
        let mut scripted = ScriptedSigningEpochAuthority {
            anchor_id,
            heads: std::sync::Mutex::new(std::collections::VecDeque::from([make_anchored_head(
                &t1,
                nonce1,
                &rec4_after_ep2,
                d4_after_ep2,
                3,
                &sk3,
                4,
                d4_after_ep2,
                d3_ep2,
            )?])),
            ack_override: None,
            append_rejection: None,
            replay_result: std::sync::Mutex::new(std::collections::VecDeque::from([Err(
                TrustAnchorError::HistoryCompacted {
                    earliest_retained: 4,
                    requested: 3,
                },
            )])),
            rollover_override: Some(make_rollover(&rec3_ep2, d3_ep2, 2, &sk2)?),
        };
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut scripted,
            verifier,
            SeqNonce(AtomicU64::new(0)),
        );
        let res = coord.recover_superseded_pending_intent(&mut ep2_store, &t1);
        assert!(matches!(
            res,
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(
                    "signing_key_set_epoch regressed below persisted tenant signing-epoch floor"
                )
            ))
        ));
        assert!(ep2_store.pending.contains_key(&t1));
    }

    // Valid epoch-3 rollover marker on a store currently at epoch 1 ratchets it to epoch 3
    // (using a fresh head at epoch 2 + rollover marker at epoch 3 so the rollover itself
    // performs the 2 -> 3 ratchet).
    {
        let mut compact_store = InMemoryIntentStore::default();
        compact_store
            .signing_epoch_floors
            .insert(scope_t1.clone(), 1);
        let rec3_pending = rec3_ep2.to_pending_advance()?;
        compact_store
            .pending
            .insert(t1.clone(), (rec3_ep2.clone(), rec3_pending));
        let entry4_ep2 = SignedCheckpointEntry {
            anchor_id,
            record: rec4_after_ep2.clone(),
            checkpoint_digest: d4_after_ep2,
            envelope: sign_with(
                &sk2,
                &crate::codec::encode_checkpoint_subject(anchor_id, &rec4_after_ep2)?,
            )?,
        };
        let mut scripted = ScriptedSigningEpochAuthority {
            anchor_id,
            heads: std::sync::Mutex::new(std::collections::VecDeque::from([make_anchored_head(
                &t1,
                nonce1,
                &rec4_after_ep2,
                d4_after_ep2,
                2,
                &sk2,
                4,
                d4_after_ep2,
                d3_ep2,
            )?])),
            ack_override: None,
            append_rejection: None,
            replay_result: std::sync::Mutex::new(std::collections::VecDeque::from([
                Err(TrustAnchorError::HistoryCompacted {
                    earliest_retained: 4,
                    requested: 3,
                }),
                Ok(vec![entry4_ep2]),
            ])),
            rollover_override: Some(make_rollover(&rec3_ep2, d3_ep2, 3, &sk3)?),
        };
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut scripted,
            verifier,
            SeqNonce(AtomicU64::new(0)),
        );
        let outcome = coord
            .recover_superseded_pending_intent(&mut compact_store, &t1)
            .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
        assert_eq!(
            outcome,
            PendingIntentRecoveryOutcome::ClearedCompacted {
                superseded_sequence: 3,
                earliest_retained: 4,
                anchor_latest_sequence: 4,
            }
        );
        assert_eq!(compact_store.signing_epoch_floors.get(&scope_t1), Some(&3));
    }

    // 3f. Cross-tenant ack mismatch (authority returns `t2`'s epoch-3 ack for `t1`'s epoch-1
    //     submission on a fresh store) MUST NOT poison `t1`'s persisted signing-epoch floor.
    let mut isolated_store = InMemoryIntentStore::default();
    let t2_rec1 = AnchoredFloorRecord {
        tenant_id: t2.clone(),
        ..rec1.clone()
    };
    let t2_d1 = t2_rec1.checkpoint_digest()?;
    {
        let mut scripted = ScriptedSigningEpochAuthority::with_head(
            anchor_id,
            make_empty_head(&t1, nonce1, 1, &sk1)?,
            Some(make_ack(&t2_rec1, t2_d1, 3, &sk3)?),
        );
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut scripted,
            verifier,
            SeqNonce(AtomicU64::new(0)),
        );
        let res = coord.advance_floor(&mut isolated_store, rec1.clone());
        assert!(matches!(
            res,
            Err(CoordinatorError::Anchor(
                TrustAnchorError::CoordinateMismatch
            ))
        ));
        assert_eq!(isolated_store.signing_epoch_floors.get(&scope_t1), Some(&1));
        assert_eq!(isolated_store.signing_epoch_floors.get(&scope_t2), None);
    }

    // 3g. LocalStore I/O errors during signing-epoch read and ratchet write propagate cleanly.
    {
        let mut err_store = InMemoryIntentStore {
            fail_on_signing_epoch_read: true,
            ..Default::default()
        };
        let mut scripted = ScriptedSigningEpochAuthority::with_head(
            anchor_id,
            make_empty_head(&t1, nonce1, 1, &sk1)?,
            Some(make_ack(&rec1, d1, 1, &sk1)?),
        );
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut scripted,
            verifier,
            SeqNonce(AtomicU64::new(0)),
        );
        assert!(matches!(
            coord.advance_floor(&mut err_store, rec1.clone()),
            Err(CoordinatorError::LocalStore(_))
        ));

        err_store.fail_on_signing_epoch_read = false;
        err_store.fail_on_signing_epoch_write = true;
        let mut scripted2 = ScriptedSigningEpochAuthority::with_head(
            anchor_id,
            make_empty_head(&t1, nonce1, 1, &sk1)?,
            Some(make_ack(&rec1, d1, 1, &sk1)?),
        );
        let mut coord2 = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut scripted2,
            verifier,
            SeqNonce(AtomicU64::new(0)),
        );
        assert!(matches!(
            coord2.advance_floor(&mut err_store, rec1.clone()),
            Err(CoordinatorError::LocalStore(_))
        ));
    }

    // 3h. Local-store rollback defense: even if an attacker rolls back or wipes the persisted
    //     local signing-epoch floor back to 1, an independently provisioned policy floor
    //     (`min_signing_key_set_epoch = Some(3)`) STILL rejects epoch-1 and epoch-2 fresh heads!
    store.signing_epoch_floors.insert(scope_t1, 1);
    let pinned_floor_policy = range_policy.with_min_signing_key_set_epoch(3);
    let pinned_floor_verifier =
        AnchorVerifier::new(pinned_floor_policy, &epoch_keys, &DeterministicAnchorCrypto);
    {
        let mut scripted = ScriptedSigningEpochAuthority::with_head(
            anchor_id,
            make_anchored_head(&t1, nonce1, &rec2, d2, 2, &sk2, 1, d1, GENESIS_PREV_DIGEST)?,
            None,
        );
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut scripted,
            pinned_floor_verifier,
            SeqNonce(AtomicU64::new(0)),
        );
        let res = coord.advance_floor(&mut store, rec4);
        assert!(matches!(
            res,
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(
                    "signing_key_set_epoch is below min_signing_key_set_epoch floor"
                )
            ))
        ));
    }

    // 3i. Historical epoch-1 checkpoint entry STILL verifies under the same pinned-floor
    //     verifier, and another tenant `t2` can still advance cleanly under epoch 1 when using
    //     the unpinned range verifier.
    let entry1 = SignedCheckpointEntry {
        anchor_id,
        record: rec1.clone(),
        checkpoint_digest: d1,
        envelope: sign_with(
            &sk1,
            &crate::codec::encode_checkpoint_subject(anchor_id, &rec1)?,
        )?,
    };
    pinned_floor_verifier.verify_checkpoint_entry(&entry1)?;
    let mut t2_store = InMemoryIntentStore::default();
    let mut scripted_t2 = ScriptedSigningEpochAuthority::with_head(
        anchor_id,
        make_empty_head(&t2, nonce1, 1, &sk1)?,
        Some(make_ack(&t2_rec1, t2_d1, 1, &sk1)?),
    );
    let mut coord_t2 = AnchorFirstCoordinator::new_with_test_nonce_provider(
        &mut scripted_t2,
        verifier,
        SeqNonce(AtomicU64::new(0)),
    );
    assert_eq!(
        coord_t2
            .advance_floor(&mut t2_store, t2_rec1)
            .map_err(|e| TrustAnchorError::Io(e.to_string()))?,
        AdvanceOutcome::Committed
    );
    assert_eq!(t2_store.signing_epoch_floors.get(&scope_t2), Some(&1));

    Ok(())
}

#[test]
fn in_memory_intent_store_signing_epoch_floor_enforces_monotonic_ratchet()
-> Result<(), TrustAnchorError> {
    let tenant = sample_tenant()?;
    let scope = SigningEpochFloorScope {
        anchor_id: test_anchor_id()?,
        tenant_id: tenant,
        trust_root_id: 1,
        role_id: 1,
    };
    let mut store = InMemoryIntentStore::default();

    assert_eq!(
        store
            .min_signing_key_set_epoch(&scope)
            .map_err(TrustAnchorError::InvalidInput)?,
        None
    );

    store
        .ratchet_min_signing_key_set_epoch(&scope, 2)
        .map_err(TrustAnchorError::InvalidInput)?;
    assert_eq!(
        store
            .min_signing_key_set_epoch(&scope)
            .map_err(TrustAnchorError::InvalidInput)?,
        Some(2)
    );
    assert_eq!(store.signing_epoch_ratchet_writes, 1);

    // Equal signing epoch is idempotently accepted (non-decreasing).
    store
        .ratchet_min_signing_key_set_epoch(&scope, 2)
        .map_err(TrustAnchorError::InvalidInput)?;
    assert_eq!(
        store
            .min_signing_key_set_epoch(&scope)
            .map_err(TrustAnchorError::InvalidInput)?,
        Some(2)
    );
    assert_eq!(store.signing_epoch_ratchet_writes, 2);

    // Regressing below the persisted floor fails closed without mutating state.
    assert_eq!(
        store.ratchet_min_signing_key_set_epoch(&scope, 1),
        Err("signing epoch floor regression")
    );
    assert_eq!(
        store
            .min_signing_key_set_epoch(&scope)
            .map_err(TrustAnchorError::InvalidInput)?,
        Some(2)
    );
    assert_eq!(store.signing_epoch_ratchet_writes, 2);

    // Strictly advancing updates the persisted floor and write counter.
    store
        .ratchet_min_signing_key_set_epoch(&scope, 3)
        .map_err(TrustAnchorError::InvalidInput)?;
    assert_eq!(
        store
            .min_signing_key_set_epoch(&scope)
            .map_err(TrustAnchorError::InvalidInput)?,
        Some(3)
    );
    assert_eq!(store.signing_epoch_ratchet_writes, 3);

    // Fault injection paths fail closed.
    store.fail_on_signing_epoch_read = true;
    assert_eq!(
        store.min_signing_key_set_epoch(&scope),
        Err("signing epoch floor read failed")
    );
    store.fail_on_signing_epoch_read = false;

    store.fail_on_signing_epoch_write = true;
    assert_eq!(
        store.ratchet_min_signing_key_set_epoch(&scope, 4),
        Err("signing epoch floor write failed")
    );
    store.fail_on_signing_epoch_write = false;
    assert_eq!(
        store
            .min_signing_key_set_epoch(&scope)
            .map_err(TrustAnchorError::InvalidInput)?,
        Some(3)
    );

    Ok(())
}

#[test]
fn verifier_with_max_replay_entries_enforces_positive_and_ceiling_bounds()
-> Result<(), TrustAnchorError> {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "replay-ceil-gov");
    let (_, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "replay-ceil-anchor");
    let pk_e1 = [EpochTrustedKeys::new(1, pk)];
    let policy = test_hybrid_policy(&gov);
    let base = AnchorVerifier::new(policy, &pk_e1, &DeterministicAnchorCrypto);

    assert_eq!(
        base.with_max_replay_entries(0).err(),
        Some(TrustAnchorError::InvalidInput(
            "max_replay_entries must be positive"
        ))
    );
    let one = base.with_max_replay_entries(1)?;
    assert_eq!(one.max_replay_entries(), 1);

    let exact_ceiling = base.with_max_replay_entries(MAX_REPLAY_ENTRIES_CEILING)?;
    assert_eq!(
        exact_ceiling.max_replay_entries(),
        MAX_REPLAY_ENTRIES_CEILING
    );

    assert_eq!(
        base.with_max_replay_entries(MAX_REPLAY_ENTRIES_CEILING + 1)
            .err(),
        Some(TrustAnchorError::CapacityExceeded(
            "max_replay_entries exceeds MAX_REPLAY_ENTRIES_CEILING"
        ))
    );
    assert_eq!(
        base.with_max_replay_entries(usize::MAX).err(),
        Some(TrustAnchorError::CapacityExceeded(
            "max_replay_entries exceeds MAX_REPLAY_ENTRIES_CEILING"
        ))
    );

    // Exact boundary checks on `checked_replay_span`: len < limit, len == limit, and
    // len > limit (both +1 and +4) so off-by-one or equality regressions fail closed.
    let two = base.with_max_replay_entries(2)?;
    assert_eq!(two.checked_replay_span(10, 10)?, 1);
    assert_eq!(two.checked_replay_span(10, 11)?, 2);
    assert_eq!(
        two.checked_replay_span(10, 12),
        Err(TrustAnchorError::ReplaySpanExceedsLimit {
            required_span: 3,
            max_replay_entries: 2,
        })
    );
    assert_eq!(
        two.checked_replay_span(10, 15),
        Err(TrustAnchorError::ReplaySpanExceedsLimit {
            required_span: 6,
            max_replay_entries: 2,
        })
    );

    Ok(())
}

#[test]
fn head_linked_evidence_blocks_unlinked_retired_epoch_checkpoints_and_preserves_linked_history()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-client-head-linked-retired-epoch")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "hl-gov");
    let (sk1, pk1) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hl-epoch1");
    let (sk2, pk2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hl-epoch2");
    let epoch_keys = [EpochTrustedKeys::new(1, pk1), EpochTrustedKeys::new(2, pk2)];

    let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789cd")
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?;

    // Build genuine 2-epoch authority: seq 1..=2 signed under epoch 1, then rotated to
    // epoch 2 for seq 3..=4.
    let anchor_dir = dir.path().join("anchor");
    let hwm: Arc<dyn crate::authority::TenantHighWaterStore> =
        Arc::new(crate::authority::InMemoryHighWaterStore::new());
    let make_tail_auth = || {
        let mut ta = AnchorTailAuthenticator::hybrid_genesis(
            epoch_keys.to_vec(),
            Arc::new(DeterministicAnchorCrypto),
        );
        ta.key_set_epoch_policy = KeySetEpochPolicy::Range {
            min_epoch: 1,
            max_epoch: 2,
        };
        ta
    };
    let mut auth_e1 = FileAnchorAuthority::open(
        &anchor_dir,
        AnchorAuthorityConfig::new(suite, sk1)
            .with_signing_key_set_epoch(1)
            .with_high_water_store(Arc::clone(&hwm))
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(make_tail_auth()),
        DeterministicAnchorCrypto,
    )?;
    let anchor_id = auth_e1.anchor_id();
    let r1 = AnchoredFloorRecord {
        tenant_id: tenant.clone(),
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
    let ack1 = auth_e1.append_checkpoint(r1.clone())?;
    let r2 = AnchoredFloorRecord {
        sequence: 2,
        floors: FloorVector {
            trust_floor: 2,
            revocation_epoch: 2,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        state_digest: Sha512Digest::from_bytes([0x22; 64]),
        prev_checkpoint_digest: ack1.checkpoint_digest,
        ..r1.clone()
    };
    let ack2 = auth_e1.append_checkpoint(r2)?;
    drop(auth_e1);

    let mut auth_e2 = FileAnchorAuthority::open(
        &anchor_dir,
        AnchorAuthorityConfig::new(suite, sk2)
            .with_signing_key_set_epoch(2)
            .with_high_water_store(Arc::clone(&hwm))
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(make_tail_auth()),
        DeterministicAnchorCrypto,
    )?;
    let r3 = AnchoredFloorRecord {
        sequence: 3,
        floors: FloorVector {
            trust_floor: 3,
            revocation_epoch: 3,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        key_set_epoch: 2,
        state_digest: Sha512Digest::from_bytes([0x33; 64]),
        prev_checkpoint_digest: ack2.checkpoint_digest,
        ..r1.clone()
    };
    let ack3 = auth_e2.append_checkpoint(r3)?;
    let r4 = AnchoredFloorRecord {
        sequence: 4,
        floors: FloorVector {
            trust_floor: 4,
            revocation_epoch: 4,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        key_set_epoch: 2,
        state_digest: Sha512Digest::from_bytes([0x44; 64]),
        prev_checkpoint_digest: ack3.checkpoint_digest,
        ..r1.clone()
    };
    let _ack4 = auth_e2.append_checkpoint(r4)?;

    let linked_chain_1_to_4 = auth_e2.replay_range(&tenant, 1, 4)?;
    assert_eq!(linked_chain_1_to_4.len(), 4);
    assert_eq!(linked_chain_1_to_4[0].record.key_set_epoch, 1);
    assert_eq!(linked_chain_1_to_4[3].record.key_set_epoch, 2);

    // Forge an isolated conflicting checkpoint at seq 1 signed with retired epoch-1 key
    // (cryptographically valid under `pk1`, but NOT hash-linked to the epoch-2 head at seq 4).
    let (sk1_forge, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hl-epoch1");
    let forged_r1 = AnchoredFloorRecord {
        state_digest: Sha512Digest::from_bytes([0xf1; 64]),
        ..r1.clone()
    };
    let forged_digest = forged_r1.checkpoint_digest()?;
    let forged_subj = crate::codec::encode_checkpoint_subject(anchor_id, &forged_r1)?;
    let forged_env = munio_custody::sign::sign_cosignature_envelope(
        SignatureDomain::FreshnessAnchor,
        suite,
        &forged_subj,
        &sk1_forge,
        &DeterministicAnchorCrypto,
    )
    .map_err(|_| TrustAnchorError::SigningFailed)?;
    let forged_e1_entry = SignedCheckpointEntry {
        anchor_id,
        record: forged_r1,
        checkpoint_digest: forged_digest,
        envelope: forged_env,
    };

    // Candidate differing from `r1` at seq 1.
    let conflicting_candidate_r1 = AnchoredFloorRecord {
        state_digest: Sha512Digest::from_bytes([0xee; 64]),
        ..r1.clone()
    };
    let conflicting_pending_r1 = conflicting_candidate_r1.to_pending_advance()?;

    // Policy requires fresh heads at epoch >= 2 while retaining epoch 1 in `epoch_keys` for
    // historical replay verification.
    let policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_expected_anchor_id(anchor_id)
        .with_checkpoint_trust_policy(CheckpointTrustPolicy::Pinned(CheckpointTrustBinding {
            trust_root_id: 1,
            role_id: 1,
        }))
        .with_key_set_epoch_policy(KeySetEpochPolicy::Range {
            min_epoch: 1,
            max_epoch: 2,
        })
        .with_min_signing_key_set_epoch(2);
    let verifier = AnchorVerifier::new(policy, &epoch_keys, &DeterministicAnchorCrypto);
    let tight_verifier = verifier.with_max_replay_entries(2)?;

    let sign_empty_e2 = move |t_id: &TenantId, nonce: AnchorNonce| {
        let (sk2_h, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hl-epoch2");
        let payload = AnchorHeadPayload::Empty {
            anchor_id,
            tenant_id: t_id.clone(),
            nonce,
            signing_key_set_epoch: 2,
        };
        let subj = crate::codec::encode_fresh_head_subject(&payload)
            .map_err(AnchorTransportError::Protocol)?;
        let env = munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            suite,
            &subj,
            &sk2_h,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| AnchorTransportError::Protocol(TrustAnchorError::SigningFailed))?;
        Ok(SignedFreshHead {
            payload,
            envelope: env,
        })
    };

    // (A) Conflict path:
    //   A1. Retired-epoch post-Conflict head (signed with sk1 at signing_key_set_epoch=1)
    //       is rejected and preserves pending intent.
    {
        let mut store = InMemoryIntentStore::default();
        store.pending.insert(
            tenant.clone(),
            (
                conflicting_candidate_r1.clone(),
                conflicting_pending_r1.clone(),
            ),
        );
        let forged_head_entry = forged_e1_entry.clone();
        let forged_replay = forged_e1_entry.clone();
        let calls = AtomicUsize::new(0);
        let mut tr = ScriptedTransport::with_head_fn(
            move |t_id, nonce| {
                if calls.fetch_add(1, Ordering::Relaxed) == 0 {
                    sign_empty_e2(t_id, nonce)
                } else {
                    let (sk1_h, _) =
                        DeterministicAnchorCrypto::keypair_for_suite(suite, "hl-epoch1");
                    sign_anchored_head_for_entry(
                        suite,
                        &sk1_h,
                        anchor_id,
                        &forged_head_entry,
                        nonce,
                        1,
                    )
                }
            },
            || {
                Err(AnchorTransportError::Protocol(TrustAnchorError::Conflict {
                    sequence: 1,
                }))
            },
        )
        .with_replay(move || Ok(vec![forged_replay.clone()]));
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut tr,
            verifier,
            SeqNonce(AtomicU64::new(1)),
        );
        assert_eq!(
            coord.retry_pending_advance(&mut store, &tenant),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(
                    "signing_key_set_epoch is below min_signing_key_set_epoch floor"
                )
            ))
        );
        assert!(store.pending.contains_key(&tenant));
    }

    //   A2. Fresh epoch-2 head at seq 4, but unlinked forged retired-epoch entry at seq 1 ->
    //       rejected and preserves pending intent.
    {
        let mut store = InMemoryIntentStore::default();
        store.pending.insert(
            tenant.clone(),
            (
                conflicting_candidate_r1.clone(),
                conflicting_pending_r1.clone(),
            ),
        );
        let mut unlinked_chain = linked_chain_1_to_4.clone();
        unlinked_chain[0] = forged_e1_entry.clone();
        let head_entry = linked_chain_1_to_4[3].clone();
        let calls = AtomicUsize::new(0);
        let mut tr = ScriptedTransport::with_head_fn(
            move |t_id, nonce| {
                if calls.fetch_add(1, Ordering::Relaxed) == 0 {
                    sign_empty_e2(t_id, nonce)
                } else {
                    let (sk2_h, _) =
                        DeterministicAnchorCrypto::keypair_for_suite(suite, "hl-epoch2");
                    sign_anchored_head_for_entry(suite, &sk2_h, anchor_id, &head_entry, nonce, 2)
                }
            },
            || {
                Err(AnchorTransportError::Protocol(TrustAnchorError::Conflict {
                    sequence: 1,
                }))
            },
        )
        .with_replay(move || Ok(unlinked_chain.clone()));
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut tr,
            verifier,
            SeqNonce(AtomicU64::new(10)),
        );
        assert!(matches!(
            coord.retry_pending_advance(&mut store, &tenant),
            Err(CoordinatorError::Anchor(TrustAnchorError::ChainBroken {
                sequence: 2
            }))
        ));
        assert!(store.pending.contains_key(&tenant));
    }

    //   A3. Fresh epoch-2 head trailing `record.sequence` (head at seq 1, candidate at seq 2)
    //       -> VerificationFailed("conflict response ahead of verified anchor head").
    {
        let mut store = InMemoryIntentStore::default();
        let cand_seq2 = AnchoredFloorRecord {
            sequence: 2,
            floors: FloorVector {
                trust_floor: 2,
                revocation_epoch: 2,
                profile_epoch: 1,
                recovery_generation: 0,
            },
            prev_checkpoint_digest: linked_chain_1_to_4[0].checkpoint_digest,
            state_digest: Sha512Digest::from_bytes([0xdd; 64]),
            ..r1.clone()
        };
        let head_seq1 = linked_chain_1_to_4[0].clone();
        let mut tr = ScriptedTransport::with_head_fn(
            move |_t_id, nonce| {
                let (sk2_h, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hl-epoch2");
                sign_anchored_head_for_entry(suite, &sk2_h, anchor_id, &head_seq1, nonce, 2)
            },
            || {
                Err(AnchorTransportError::Protocol(TrustAnchorError::Conflict {
                    sequence: 2,
                }))
            },
        )
        .with_replay(move || Ok(Vec::new()));
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut tr,
            verifier,
            SeqNonce(AtomicU64::new(20)),
        );
        assert_eq!(
            coord.verify_signed_conflict(&mut store, &cand_seq2, Some(anchor_id)),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(
                    "conflict response ahead of verified anchor head"
                )
            ))
        );
    }

    //   A4. Fresh epoch-2 head at seq 4 with replay budget exceeded -> CapacityExceeded and
    //       preserves pending intent.
    {
        let mut store = InMemoryIntentStore::default();
        let head_entry = linked_chain_1_to_4[3].clone();
        let chain_c = linked_chain_1_to_4.clone();
        let mut tr = ScriptedTransport::with_head_fn(
            move |_t_id, nonce| {
                let (sk2_h, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hl-epoch2");
                sign_anchored_head_for_entry(suite, &sk2_h, anchor_id, &head_entry, nonce, 2)
            },
            || {
                Err(AnchorTransportError::Protocol(TrustAnchorError::Conflict {
                    sequence: 1,
                }))
            },
        )
        .with_replay(move || Ok(chain_c.clone()));
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut tr,
            tight_verifier,
            SeqNonce(AtomicU64::new(30)),
        );
        assert_eq!(
            coord.verify_signed_conflict(&mut store, &conflicting_candidate_r1, Some(anchor_id)),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::ReplaySpanExceedsLimit {
                    required_span: 4,
                    max_replay_entries: 2,
                }
            ))
        );
    }

    //   A5. Fresh epoch-2 head at seq 4 with genuine hash-linked chain 1..=4 (where seq 1 was
    //       signed under historical epoch 1) -> succeeds and clears pending intent!
    {
        let mut store = InMemoryIntentStore::default();
        store.pending.insert(
            tenant.clone(),
            (
                conflicting_candidate_r1.clone(),
                conflicting_pending_r1.clone(),
            ),
        );
        let head_entry = linked_chain_1_to_4[3].clone();
        let chain_c = linked_chain_1_to_4.clone();
        let calls = AtomicUsize::new(0);
        let mut tr = ScriptedTransport::with_head_fn(
            move |t_id, nonce| {
                if calls.fetch_add(1, Ordering::Relaxed) == 0 {
                    sign_empty_e2(t_id, nonce)
                } else {
                    let (sk2_h, _) =
                        DeterministicAnchorCrypto::keypair_for_suite(suite, "hl-epoch2");
                    sign_anchored_head_for_entry(suite, &sk2_h, anchor_id, &head_entry, nonce, 2)
                }
            },
            || {
                Err(AnchorTransportError::Protocol(TrustAnchorError::Conflict {
                    sequence: 1,
                }))
            },
        )
        .with_replay(move || Ok(chain_c.clone()));
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut tr,
            verifier,
            SeqNonce(AtomicU64::new(40)),
        );
        assert_eq!(
            coord.retry_pending_advance(&mut store, &tenant),
            Ok(Some(AdvanceOutcome::Conflict))
        );
        assert!(!store.pending.contains_key(&tenant));
        assert_eq!(
            store.signing_epoch_floors.get(&SigningEpochFloorScope {
                anchor_id,
                tenant_id: tenant.clone(),
                trust_root_id: 1,
                role_id: 1,
            }),
            Some(&2)
        );
    }

    // (B) resolve_protocol_rejection older-sequence path (seq 1 < head seq 4):
    {
        let mut unlinked_chain = linked_chain_1_to_4.clone();
        unlinked_chain[0] = forged_e1_entry.clone();
        let head_entry = linked_chain_1_to_4[3].clone();
        let mut tr_unlinked = ScriptedTransport::with_head_fn(
            move |_t_id, nonce| {
                let (sk2_h, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hl-epoch2");
                sign_anchored_head_for_entry(suite, &sk2_h, anchor_id, &head_entry, nonce, 2)
            },
            || Err(AnchorTransportError::Unavailable(String::from("unused"))),
        )
        .with_replay(move || Ok(unlinked_chain.clone()));
        let mut local = InMemoryIntentStore::default();
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut tr_unlinked,
            verifier,
            SeqNonce(AtomicU64::new(50)),
        );
        assert!(matches!(
            coord
                .resolve_protocol_rejection(&mut local, &conflicting_candidate_r1, Some(anchor_id))
                .map_err(|e| TrustAnchorError::Io(e.to_string()))?,
            RejectionResolution::Unresolved
        ));

        // Replay budget overflow -> Unresolved.
        let head_entry = linked_chain_1_to_4[3].clone();
        let chain_c = linked_chain_1_to_4.clone();
        let mut tr_budget = ScriptedTransport::with_head_fn(
            move |_t_id, nonce| {
                let (sk2_h, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hl-epoch2");
                sign_anchored_head_for_entry(suite, &sk2_h, anchor_id, &head_entry, nonce, 2)
            },
            || Err(AnchorTransportError::Unavailable(String::from("unused"))),
        )
        .with_replay(move || Ok(chain_c.clone()));
        let mut coord_tight = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut tr_budget,
            tight_verifier,
            SeqNonce(AtomicU64::new(60)),
        );
        assert!(matches!(
            coord_tight
                .resolve_protocol_rejection(&mut local, &conflicting_candidate_r1, Some(anchor_id))
                .map_err(|e| TrustAnchorError::Io(e.to_string()))?,
            RejectionResolution::Unresolved
        ));

        // Properly hash-linked historical-epoch chain -> ProvenNotCommitted.
        let mut coord_live = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut auth_e2,
            verifier,
            SeqNonce(AtomicU64::new(70)),
        );
        assert!(matches!(
            coord_live
                .resolve_protocol_rejection(&mut local, &conflicting_candidate_r1, Some(anchor_id))
                .map_err(|e| TrustAnchorError::Io(e.to_string()))?,
            RejectionResolution::ProvenNotCommitted
        ));
    }

    // (C) recover_superseded_pending_intent retained-entry path (seq 1 < head seq 4):
    {
        // Unlinked forged retired-epoch entry -> fails closed, pending intent preserved.
        let mut unlinked_chain = linked_chain_1_to_4.clone();
        unlinked_chain[0] = forged_e1_entry.clone();
        let head_entry = linked_chain_1_to_4[3].clone();
        let mut tr_unlinked = ScriptedTransport::with_head_fn(
            move |_t_id, nonce| {
                let (sk2_h, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hl-epoch2");
                sign_anchored_head_for_entry(suite, &sk2_h, anchor_id, &head_entry, nonce, 2)
            },
            || Err(AnchorTransportError::Unavailable(String::from("unused"))),
        )
        .with_replay(move || Ok(unlinked_chain.clone()));
        let mut local = InMemoryIntentStore::default();
        local.pending.insert(
            tenant.clone(),
            (
                conflicting_candidate_r1.clone(),
                conflicting_pending_r1.clone(),
            ),
        );
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut tr_unlinked,
            verifier,
            SeqNonce(AtomicU64::new(80)),
        );
        assert!(matches!(
            coord.recover_superseded_pending_intent(&mut local, &tenant),
            Err(CoordinatorError::Anchor(TrustAnchorError::ChainBroken {
                sequence: 2
            }))
        ));
        assert!(local.pending.contains_key(&tenant));

        // Replay budget exceeded -> ReplaySpanExceedsLimit, pending intent preserved.
        let mut coord_tight = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut auth_e2,
            tight_verifier,
            SeqNonce(AtomicU64::new(90)),
        );
        assert_eq!(
            coord_tight.recover_superseded_pending_intent(&mut local, &tenant),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::ReplaySpanExceedsLimit {
                    required_span: 4,
                    max_replay_entries: 2,
                }
            ))
        );
        assert!(local.pending.contains_key(&tenant));

        // Malicious Ok(entries) when fresh head declares `record.sequence < earliest_retained`
        // -> fails closed with VerificationFailed, pending intent preserved.
        let head_entry = linked_chain_1_to_4[3].clone();
        let chain_c = linked_chain_1_to_4.clone();
        let mut tr_below_earliest = ScriptedTransport::with_head_fn(
            move |_t_id, nonce| {
                let (sk2_h, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hl-epoch2");
                let payload = AnchorHeadPayload::Anchored {
                    anchor_id,
                    tenant_id: head_entry.record.tenant_id.clone(),
                    trust_root_id: head_entry.record.trust_root_id,
                    role_id: head_entry.record.role_id,
                    latest_sequence: head_entry.record.sequence,
                    latest_state_digest: head_entry.record.state_digest,
                    latest_checkpoint_digest: head_entry.checkpoint_digest,
                    latest_floors: head_entry.record.floors,
                    latest_key_set_epoch: head_entry.record.key_set_epoch,
                    signing_key_set_epoch: 2,
                    nonce,
                    earliest_retained_sequence: 3,
                    earliest_retained_checkpoint_digest: head_entry.checkpoint_digest,
                    retired_head_digest: Sha512Digest::from_bytes([0xaa; 64]),
                };
                let subj = crate::codec::encode_fresh_head_subject(&payload)
                    .map_err(AnchorTransportError::Protocol)?;
                let env = munio_custody::sign::sign_cosignature_envelope(
                    SignatureDomain::FreshnessAnchor,
                    suite,
                    &subj,
                    &sk2_h,
                    &DeterministicAnchorCrypto,
                )
                .map_err(|_| AnchorTransportError::Protocol(TrustAnchorError::SigningFailed))?;
                Ok(SignedFreshHead {
                    payload,
                    envelope: env,
                })
            },
            || Err(AnchorTransportError::Unavailable(String::from("unused"))),
        )
        .with_replay(move || Ok(chain_c.clone()));
        let mut coord_below = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut tr_below_earliest,
            verifier,
            SeqNonce(AtomicU64::new(95)),
        );
        assert_eq!(
            coord_below.recover_superseded_pending_intent(&mut local, &tenant),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(
                    "cannot abandon pending intent: anchor returned retained replay below fresh head earliest_retained"
                )
            ))
        );
        assert!(local.pending.contains_key(&tenant));

        // Properly hash-linked historical-epoch chain -> ClearedConflicting!
        let mut coord_ok = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut auth_e2,
            verifier,
            SeqNonce(AtomicU64::new(100)),
        );
        assert_eq!(
            coord_ok.recover_superseded_pending_intent(&mut local, &tenant),
            Ok(PendingIntentRecoveryOutcome::ClearedConflicting {
                superseded_sequence: 1,
                anchor_latest_sequence: 4,
            })
        );
        assert!(!local.pending.contains_key(&tenant));
    }

    // (D) submit_and_finalize `current == Some(candidate_cp)` path (seq 1 < head seq 4):
    {
        let r1_pending = r1.to_pending_advance()?;
        let mut local = InMemoryIntentStore::default();
        local
            .floors
            .insert(tenant.clone(), r1.to_floor_checkpoint());
        local
            .pending
            .insert(tenant.clone(), (r1.clone(), r1_pending));

        // Unlinked forged retired-epoch entry -> fails closed, pending intent preserved.
        let mut unlinked_chain = linked_chain_1_to_4.clone();
        unlinked_chain[0] = forged_e1_entry;
        let head_entry = linked_chain_1_to_4[3].clone();
        let mut tr_unlinked = ScriptedTransport::with_head_fn(
            move |_t_id, nonce| {
                let (sk2_h, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hl-epoch2");
                sign_anchored_head_for_entry(suite, &sk2_h, anchor_id, &head_entry, nonce, 2)
            },
            || Err(AnchorTransportError::Unavailable(String::from("unused"))),
        )
        .with_replay(move || Ok(unlinked_chain.clone()));
        let mut coord_bad = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut tr_unlinked,
            verifier,
            SeqNonce(AtomicU64::new(110)),
        );
        assert!(matches!(
            coord_bad.retry_pending_advance(&mut local, &tenant),
            Err(CoordinatorError::Anchor(TrustAnchorError::ChainBroken {
                sequence: 2
            }))
        ));
        assert!(local.pending.contains_key(&tenant));

        // Genuine hash-linked historical-epoch chain matching `r1` -> Committed & cleared!
        let mut coord_ok = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut auth_e2,
            verifier,
            SeqNonce(AtomicU64::new(120)),
        );
        assert_eq!(
            coord_ok.retry_pending_advance(&mut local, &tenant),
            Ok(Some(AdvanceOutcome::Committed))
        );
        assert!(!local.pending.contains_key(&tenant));
    }

    Ok(())
}

#[cfg(unix)]
#[test]
fn compacted_pending_recovery_succeeds_after_signing_epoch_rotation_with_ratcheted_min_epoch()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("compact-rot-ratchet")?;
    let anchor_dir = dir.path().join("anchor");
    let hwm_dir = dir.path().join("hwm");
    let hwm = std::sync::Arc::new(crate::FileTenantHighWaterStore::create(&hwm_dir)?);
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "compact-rot-gov");
    let (sk1, pk1) = DeterministicAnchorCrypto::keypair_for_suite(suite, "compact-rot-e1");
    let (sk2, pk2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "compact-rot-e2");
    let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant"))?;
    let epoch_keys = vec![
        EpochTrustedKeys::new(1, pk1.clone()),
        EpochTrustedKeys::new(2, pk2.clone()),
    ];
    let make_tail_auth = || {
        crate::AnchorTailAuthenticator::hybrid_genesis(
            epoch_keys.clone(),
            std::sync::Arc::new(DeterministicAnchorCrypto),
        )
        .with_checkpoint_trust_policy(CheckpointTrustPolicy::Pinned(CheckpointTrustBinding {
            trust_root_id: 1,
            role_id: 1,
        }))
        .with_key_set_epoch_policy(KeySetEpochPolicy::Range {
            min_epoch: 1,
            max_epoch: 2,
        })
    };

    // Epoch 1: append seq 1..=3 and compact to retain only seq 3 (marker stored under epoch 1).
    let cfg1 = AnchorAuthorityConfig::new(suite, sk1)
        .with_signing_key_set_epoch(1)
        .with_excluded_governance_keys(gov.clone())
        .with_tail_authenticator(make_tail_auth())
        .with_high_water_store(std::sync::Arc::clone(&hwm)
            as std::sync::Arc<dyn crate::authority::TenantHighWaterStore>);
    let mut auth1 = FileAnchorAuthority::open(&anchor_dir, cfg1, DeterministicAnchorCrypto)?;
    let anchor_id = auth1.anchor_id();
    let r1 = AnchoredFloorRecord {
        tenant_id: tenant.clone(),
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
    let e1 = auth1.append_checkpoint(r1.clone())?;
    let e2 = auth1.append_checkpoint(AnchoredFloorRecord {
        sequence: 2,
        floors: FloorVector {
            trust_floor: 2,
            revocation_epoch: 2,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        state_digest: Sha512Digest::from_bytes([0x22; 64]),
        prev_checkpoint_digest: e1.checkpoint_digest,
        ..r1.clone()
    })?;
    let e3 = auth1.append_checkpoint(AnchoredFloorRecord {
        sequence: 3,
        floors: FloorVector {
            trust_floor: 3,
            revocation_epoch: 3,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        state_digest: Sha512Digest::from_bytes([0x33; 64]),
        prev_checkpoint_digest: e2.checkpoint_digest,
        ..r1.clone()
    })?;
    assert_eq!(auth1.compact_tenant_log(&tenant, 1)?, 2);
    assert_eq!(
        auth1
            .read_rollover_marker(&tenant)?
            .map(|m| m.payload.signing_key_set_epoch),
        Some(1)
    );
    drop(auth1);

    // Rotate authority to epoch 2 and append seq 4 under epoch 2 (without re-compacting).
    let cfg2 = AnchorAuthorityConfig::new(suite, sk2)
        .with_signing_key_set_epoch(2)
        .with_excluded_governance_keys(gov.clone())
        .with_tail_authenticator(make_tail_auth())
        .with_high_water_store(hwm);
    let mut auth2 = FileAnchorAuthority::open(&anchor_dir, cfg2, DeterministicAnchorCrypto)?;
    let _e4 = auth2.append_checkpoint(AnchoredFloorRecord {
        sequence: 4,
        floors: FloorVector {
            trust_floor: 4,
            revocation_epoch: 4,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        key_set_epoch: 2,
        state_digest: Sha512Digest::from_bytes([0x44; 64]),
        prev_checkpoint_digest: e3.checkpoint_digest,
        ..r1.clone()
    })?;

    // Client verifier has already ratcheted `min_signing_key_set_epoch` to 2.
    let verifier = AnchorVerifier::new(
        AnchorCryptoPolicy::default_hybrid_genesis()
            .with_expected_anchor_id(anchor_id)
            .with_checkpoint_trust_policy(CheckpointTrustPolicy::Pinned(CheckpointTrustBinding {
                trust_root_id: 1,
                role_id: 1,
            }))
            .with_key_set_epoch_policy(KeySetEpochPolicy::Range {
                min_epoch: 1,
                max_epoch: 2,
            })
            .with_min_signing_key_set_epoch(2)
            .with_governance_keys(&gov),
        &epoch_keys,
        &DeterministicAnchorCrypto,
    );

    // Pending intent at compacted seq 1 recovers cleanly without hitting a false-positive
    // SigningEpochRegression against the previously epoch-1-signed rollover marker.
    let conflicting_r1 = AnchoredFloorRecord {
        state_digest: Sha512Digest::from_bytes([0x99; 64]),
        ..r1
    };
    let conflicting_pending = conflicting_r1.to_pending_advance()?;
    let mut local = InMemoryIntentStore::default();
    local
        .pending
        .insert(tenant.clone(), (conflicting_r1, conflicting_pending));
    let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
        &mut auth2,
        verifier,
        SeqNonce(AtomicU64::new(200)),
    );
    assert_eq!(
        coord.recover_superseded_pending_intent(&mut local, &tenant),
        Ok(PendingIntentRecoveryOutcome::ClearedCompacted {
            superseded_sequence: 1,
            earliest_retained: 3,
            anchor_latest_sequence: 4,
        })
    );
    assert!(!local.pending.contains_key(&tenant));
    assert_eq!(
        local
            .signing_epoch_floors
            .get(&SigningEpochFloorScope {
                anchor_id,
                tenant_id: tenant,
                trust_root_id: 1,
                role_id: 1,
            })
            .copied(),
        Some(2)
    );
    Ok(())
}

#[test]
fn bootstrap_empty_governance_policy_accepts_empty_but_rejects_overlapping_governance_keys()
-> Result<(), TrustAnchorError> {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "client-boot-anc");
    let epoch_keys = [EpochTrustedKeys::new(1, pk.clone())];
    let anchor_id = AnchorId::from_bytes([0x42; 32])?;
    let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant"))?;
    let nonce = AnchorNonce::from_bytes([0x07; 32])?;
    let payload = AnchorHeadPayload::Empty {
        anchor_id,
        tenant_id: tenant.clone(),
        nonce,
        signing_key_set_epoch: 1,
    };
    let subj = crate::codec::encode_fresh_head_subject(&payload)?;
    let env = munio_custody::sign::sign_cosignature_envelope(
        SignatureDomain::FreshnessAnchor,
        suite,
        &subj,
        &sk,
        &DeterministicAnchorCrypto,
    )
    .map_err(|_| TrustAnchorError::SigningFailed)?;
    let head = SignedFreshHead {
        payload,
        envelope: env,
    };

    // Bootstrap mode accepts empty governance keys.
    let empty_policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_expected_anchor_id(anchor_id)
        .with_checkpoint_trust_policy(CheckpointTrustPolicy::Pinned(CheckpointTrustBinding {
            trust_root_id: 1,
            role_id: 1,
        }))
        .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1))
        .with_bootstrap_empty_governance_keys();
    let verifier_ok = AnchorVerifier::new(empty_policy, &epoch_keys, &DeterministicAnchorCrypto);
    verifier_ok.verify_fresh_head_signature_only(&head, &tenant, nonce)?;

    // Overlapping key_id in supplied governance keys is rejected even in bootstrap mode.
    let mut overlap_id = distinct_gov_keys(suite, "client-boot-gov-id");
    overlap_id[0].key_id = pk[0].key_id.clone();
    let id_policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_expected_anchor_id(anchor_id)
        .with_checkpoint_trust_policy(CheckpointTrustPolicy::Pinned(CheckpointTrustBinding {
            trust_root_id: 1,
            role_id: 1,
        }))
        .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1))
        .with_governance_keys(&overlap_id)
        .with_bootstrap_empty_governance_keys();
    let verifier_id = AnchorVerifier::new(id_policy, &epoch_keys, &DeterministicAnchorCrypto);
    assert_eq!(
        verifier_id.verify_fresh_head_signature_only(&head, &tenant, nonce),
        Err(TrustAnchorError::VerificationFailed(
            "anchor key overlaps with governance key"
        ))
    );

    // Overlapping public_key bytes are rejected even in bootstrap mode.
    let mut overlap_pk = distinct_gov_keys(suite, "client-boot-gov-pk");
    overlap_pk[0].public_key = pk[0].public_key.clone();
    let pk_policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_expected_anchor_id(anchor_id)
        .with_checkpoint_trust_policy(CheckpointTrustPolicy::Pinned(CheckpointTrustBinding {
            trust_root_id: 1,
            role_id: 1,
        }))
        .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1))
        .with_governance_keys(&overlap_pk)
        .with_bootstrap_empty_governance_keys();
    let verifier_pk = AnchorVerifier::new(pk_policy, &epoch_keys, &DeterministicAnchorCrypto);
    assert_eq!(
        verifier_pk.verify_fresh_head_signature_only(&head, &tenant, nonce),
        Err(TrustAnchorError::VerificationFailed(
            "anchor key overlaps with governance key"
        ))
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn mismatched_retention_vs_replay_limit_reports_replay_span_error_and_recovers_after_budget_raise_or_compaction()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("client-replay-span-mismatch")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "span-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "span-anc");
    let epoch_keys = [EpochTrustedKeys::new(1, pk.clone())];
    let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ee")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant"))?;

    let mut cfg = AnchorAuthorityConfig::new(suite, sk)
        .with_excluded_governance_keys(gov.clone())
        .with_ephemeral_in_memory_high_water_store()
        .with_tail_authenticator(
            AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk)],
                Arc::new(DeterministicAnchorCrypto),
            )
            .with_checkpoint_trust_binding(1, 1)
            .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1)),
        );
    cfg.max_entries_per_tenant = 16;
    let mut auth = FileAnchorAuthority::open(dir.path(), cfg, DeterministicAnchorCrypto)?;
    let anchor_id = auth.anchor_id();

    let mut prev = GENESIS_PREV_DIGEST;
    let mut rec1_opt = None;
    for seq in 1..=6u64 {
        let rec = AnchoredFloorRecord {
            tenant_id: tenant.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: seq,
            floors: FloorVector {
                trust_floor: seq,
                revocation_epoch: seq,
                profile_epoch: 1,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([u8::try_from(seq + 10).unwrap_or(0); 64]),
            prev_checkpoint_digest: prev,
        };
        let _ = auth.append_checkpoint(rec.clone())?;
        prev = rec.checkpoint_digest()?;
        if seq == 1 {
            rec1_opt = Some(rec);
        }
    }
    let Some(rec1) = rec1_opt else {
        return Err(TrustAnchorError::InvalidInput("missing rec1"));
    };
    let pending = PendingAdvance {
        tenant_id: tenant.clone(),
        trust_root_id: rec1.trust_root_id,
        role_id: rec1.role_id,
        sequence: rec1.sequence,
        checkpoint_digest: rec1.checkpoint_digest()?,
    };

    let policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_expected_anchor_id(anchor_id)
        .with_governance_keys(&gov)
        .with_checkpoint_trust_policy(CheckpointTrustPolicy::Pinned(CheckpointTrustBinding {
            trust_root_id: 1,
            role_id: 1,
        }))
        .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1));

    // 1. Tight verifier (max_replay_entries = 3) against 6 retained entries fails with
    //    ReplaySpanExceedsLimit { required_span: 6, max_replay_entries: 3 } and preserves the
    //    pending intent.
    let mut local = InMemoryIntentStore::default();
    local
        .pending
        .insert(tenant.clone(), (rec1.clone(), pending.clone()));
    let tight_verifier = AnchorVerifier::new(policy, &epoch_keys, &DeterministicAnchorCrypto)
        .with_max_replay_entries(3)?;
    let mut coord_tight = AnchorFirstCoordinator::new_with_test_nonce_provider(
        &mut auth,
        tight_verifier,
        SeqNonce(AtomicU64::new(1)),
    );
    assert_eq!(
        coord_tight.recover_superseded_pending_intent(&mut local, &tenant),
        Err(CoordinatorError::Anchor(
            TrustAnchorError::ReplaySpanExceedsLimit {
                required_span: 6,
                max_replay_entries: 3,
            }
        ))
    );
    assert!(local.pending.contains_key(&tenant));

    // 2. Raising max_replay_entries to 6 allows recovery to succeed cleanly.
    let raised_verifier = AnchorVerifier::new(policy, &epoch_keys, &DeterministicAnchorCrypto)
        .with_max_replay_entries(6)?;
    let mut coord_raised = AnchorFirstCoordinator::new_with_test_nonce_provider(
        &mut auth,
        raised_verifier,
        SeqNonce(AtomicU64::new(10)),
    );
    let recovered_raised = coord_raised
        .recover_superseded_pending_intent(&mut local, &tenant)
        .map_err(|_| TrustAnchorError::InvalidInput("raised recovery failed"))?;
    assert_eq!(
        recovered_raised,
        PendingIntentRecoveryOutcome::ClearedAnchoredAhead {
            anchored_sequence: 1,
            anchor_latest_sequence: 6,
        }
    );
    assert!(!local.pending.contains_key(&tenant));

    // 3. Alternatively, compacting the tenant log to retain the latest 3 entries lets a
    //    tight verifier (max_replay_entries = 3) recover the compacted superseded intent.
    let mut local_compacted = InMemoryIntentStore::default();
    local_compacted
        .pending
        .insert(tenant.clone(), (rec1, pending));
    let dropped = auth.compact_tenant_log(&tenant, 3)?;
    assert_eq!(dropped, 3);
    let tight_verifier_after_compact =
        AnchorVerifier::new(policy, &epoch_keys, &DeterministicAnchorCrypto)
            .with_max_replay_entries(3)?;
    let mut coord_compacted = AnchorFirstCoordinator::new_with_test_nonce_provider(
        &mut auth,
        tight_verifier_after_compact,
        SeqNonce(AtomicU64::new(20)),
    );
    let recovered_compacted = coord_compacted
        .recover_superseded_pending_intent(&mut local_compacted, &tenant)
        .map_err(|_| TrustAnchorError::InvalidInput("compacted recovery failed"))?;
    assert_eq!(
        recovered_compacted,
        PendingIntentRecoveryOutcome::ClearedCompacted {
            superseded_sequence: 1,
            earliest_retained: 4,
            anchor_latest_sequence: 6,
        }
    );
    assert!(!local_compacted.pending.contains_key(&tenant));
    Ok(())
}

#[cfg(unix)]
#[test]
fn production_constructors_require_min_signing_epoch_for_multi_epoch_range_policy()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-client-range-floor-req")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "range-floor-gov");
    let (sk1, pk1) = DeterministicAnchorCrypto::keypair_for_suite(suite, "range-floor-e1");
    let (_sk2, pk2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "range-floor-e2");
    let epoch_keys = [EpochTrustedKeys::new(1, pk1), EpochTrustedKeys::new(2, pk2)];
    let mut auth = FileAnchorAuthority::open(
        dir.path().join("anchor"),
        AnchorAuthorityConfig::new(suite, sk1)
            .with_signing_key_set_epoch(1)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(
                AnchorTailAuthenticator::hybrid_genesis(
                    epoch_keys.to_vec(),
                    Arc::new(DeterministicAnchorCrypto),
                )
                .with_key_set_epoch_policy(KeySetEpochPolicy::Range {
                    min_epoch: 1,
                    max_epoch: 2,
                }),
            ),
        DeterministicAnchorCrypto,
    )?;
    let anchor_id = auth.anchor_id();

    let range_without_floor = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_expected_anchor_id(anchor_id)
        .with_checkpoint_trust_binding(1, 1)
        .with_key_set_epoch_range(1, 2);
    let bad_verifier =
        AnchorVerifier::new(range_without_floor, &epoch_keys, &DeterministicAnchorCrypto);

    struct DummyTransport;
    impl AnchorTransport for DummyTransport {
        fn append_checkpoint(
            &mut self,
            _: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            Err(AnchorTransportError::Unavailable(String::from("unused")))
        }
        fn read_fresh_head(
            &self,
            _: &TenantId,
            _: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            Err(AnchorTransportError::Unavailable(String::from("unused")))
        }
        fn replay_from(
            &self,
            _: &TenantId,
            _: u64,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            Err(AnchorTransportError::Unavailable(String::from("unused")))
        }
        fn replay_range(
            &self,
            _: &TenantId,
            _: u64,
            _: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            Err(AnchorTransportError::Unavailable(String::from("unused")))
        }
        fn lookup_by_digest(
            &self,
            _: &TenantId,
            _: &Sha512Digest,
        ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(None)
        }
        fn read_rollover_marker(
            &self,
            _: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            Ok(None)
        }
    }

    assert!(matches!(
        AnchorFirstCoordinator::with_os_rng(&mut auth, bad_verifier),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        AnchorFirstCoordinator::new(&mut auth, bad_verifier, OsRngNonceProvider),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        VerifiedFreshnessAnchorClient::with_os_rng(
            DummyTransport,
            bad_verifier,
            Arc::new(InMemorySigningEpochFloorStore::new()),
            1,
            1,
            1
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        VerifiedFreshnessAnchorClient::new(
            DummyTransport,
            bad_verifier,
            OsRngNonceProvider,
            Arc::new(InMemorySigningEpochFloorStore::new()),
            1,
            1,
            1
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));

    // Explicit min_signing_key_set_epoch satisfies the range constructor check.
    let range_with_floor = range_without_floor.with_min_signing_key_set_epoch(1);
    let ok_verifier =
        AnchorVerifier::new(range_with_floor, &epoch_keys, &DeterministicAnchorCrypto);
    assert!(AnchorFirstCoordinator::with_os_rng(&mut auth, ok_verifier).is_ok());
    assert!(AnchorFirstCoordinator::new(&mut auth, ok_verifier, OsRngNonceProvider).is_ok());
    assert!(
        VerifiedFreshnessAnchorClient::with_os_rng(
            DummyTransport,
            ok_verifier,
            Arc::new(InMemorySigningEpochFloorStore::new()),
            1,
            1,
            1
        )
        .is_ok()
    );
    assert!(
        VerifiedFreshnessAnchorClient::new(
            DummyTransport,
            ok_verifier,
            OsRngNonceProvider,
            Arc::new(InMemorySigningEpochFloorStore::new()),
            1,
            1,
            1
        )
        .is_ok()
    );

    // Degenerate single-epoch Range { min == max } and Exact(1) do not require an extra floor.
    let single_epoch_range = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_expected_anchor_id(anchor_id)
        .with_checkpoint_trust_binding(1, 1)
        .with_key_set_epoch_range(1, 1);
    let single_verifier = AnchorVerifier::new(
        single_epoch_range,
        &epoch_keys[..1],
        &DeterministicAnchorCrypto,
    );
    assert!(AnchorFirstCoordinator::with_os_rng(&mut auth, single_verifier).is_ok());
    assert!(
        VerifiedFreshnessAnchorClient::with_os_rng(
            DummyTransport,
            single_verifier,
            Arc::new(InMemorySigningEpochFloorStore::new()),
            1,
            1,
            1
        )
        .is_ok()
    );

    let exact_policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_expected_anchor_id(anchor_id)
        .with_checkpoint_trust_binding(1, 1)
        .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1));
    let exact_verifier =
        AnchorVerifier::new(exact_policy, &epoch_keys[..1], &DeterministicAnchorCrypto);
    assert!(AnchorFirstCoordinator::with_os_rng(&mut auth, exact_verifier).is_ok());
    assert!(
        VerifiedFreshnessAnchorClient::with_os_rng(
            DummyTransport,
            exact_verifier,
            Arc::new(InMemorySigningEpochFloorStore::new()),
            1,
            1,
            1
        )
        .is_ok()
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn live_restore_admission_and_client_enforce_and_ratchet_signing_epoch_floor()
-> Result<(), TrustAnchorError> {
    struct ScriptedSigningTransport<'a> {
        head_epoch: u64,
        ack_epoch: u64,
        anchor_id: AnchorId,
        tenant: TenantId,
        record: AnchoredFloorRecord,
        sk1: &'a [munio_custody::sign::SigningComponentKey],
        sk2: &'a [munio_custody::sign::SigningComponentKey],
        sk3: &'a [munio_custody::sign::SigningComponentKey],
        empty_head: bool,
    }

    impl ScriptedSigningTransport<'_> {
        fn sk_for(&self, epoch: u64) -> &[munio_custody::sign::SigningComponentKey] {
            match epoch {
                1 => self.sk1,
                2 => self.sk2,
                _ => self.sk3,
            }
        }
    }

    impl AnchorTransport for ScriptedSigningTransport<'_> {
        fn append_checkpoint(
            &mut self,
            record: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
            let checkpoint_digest = record
                .checkpoint_digest()
                .map_err(AnchorTransportError::Protocol)?;
            let coordinate = crate::CheckpointCoordinate {
                tenant_id: record.tenant_id,
                trust_root_id: record.trust_root_id,
                role_id: record.role_id,
                sequence: record.sequence,
            };
            let subject = crate::codec::encode_ack_subject(
                self.anchor_id,
                &coordinate,
                record.key_set_epoch,
                self.ack_epoch,
                &checkpoint_digest,
            )
            .map_err(AnchorTransportError::Protocol)?;
            let envelope = munio_custody::sign::sign_cosignature_envelope(
                SignatureDomain::FreshnessAnchor,
                suite,
                &subject,
                self.sk_for(self.ack_epoch),
                &DeterministicAnchorCrypto,
            )
            .map_err(|_| AnchorTransportError::Protocol(TrustAnchorError::SigningFailed))?;
            Ok(SignedAnchorAck {
                anchor_id: self.anchor_id,
                coordinate,
                key_set_epoch: record.key_set_epoch,
                signing_key_set_epoch: self.ack_epoch,
                checkpoint_digest,
                envelope,
            })
        }

        fn read_fresh_head(
            &self,
            tenant_id: &TenantId,
            nonce: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
            let payload = if self.empty_head {
                AnchorHeadPayload::Empty {
                    anchor_id: self.anchor_id,
                    tenant_id: tenant_id.clone(),
                    nonce,
                    signing_key_set_epoch: self.head_epoch,
                }
            } else {
                let digest = self
                    .record
                    .checkpoint_digest()
                    .map_err(AnchorTransportError::Protocol)?;
                AnchorHeadPayload::Anchored {
                    anchor_id: self.anchor_id,
                    tenant_id: self.tenant.clone(),
                    trust_root_id: self.record.trust_root_id,
                    role_id: self.record.role_id,
                    latest_sequence: self.record.sequence,
                    earliest_retained_sequence: self.record.sequence,
                    earliest_retained_checkpoint_digest: digest,
                    retired_head_digest: GENESIS_PREV_DIGEST,
                    latest_floors: self.record.floors,
                    latest_key_set_epoch: self.record.key_set_epoch,
                    signing_key_set_epoch: self.head_epoch,
                    latest_state_digest: self.record.state_digest,
                    latest_checkpoint_digest: digest,
                    nonce,
                }
            };
            let subject = crate::codec::encode_fresh_head_subject(&payload)
                .map_err(AnchorTransportError::Protocol)?;
            let envelope = munio_custody::sign::sign_cosignature_envelope(
                SignatureDomain::FreshnessAnchor,
                suite,
                &subject,
                self.sk_for(self.head_epoch),
                &DeterministicAnchorCrypto,
            )
            .map_err(|_| AnchorTransportError::Protocol(TrustAnchorError::SigningFailed))?;
            Ok(SignedFreshHead { payload, envelope })
        }

        fn replay_from(
            &self,
            tenant_id: &TenantId,
            from_sequence: u64,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            self.replay_range(tenant_id, from_sequence, 16)
        }

        fn replay_range(
            &self,
            tenant_id: &TenantId,
            from_sequence: u64,
            max_entries: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            if self.empty_head
                || max_entries == 0
                || tenant_id != &self.tenant
                || from_sequence > self.record.sequence
            {
                return Ok(Vec::new());
            }
            let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
            let subj = crate::codec::encode_checkpoint_subject(self.anchor_id, &self.record)
                .map_err(AnchorTransportError::Protocol)?;
            let digest = self
                .record
                .checkpoint_digest()
                .map_err(AnchorTransportError::Protocol)?;
            let envelope = munio_custody::sign::sign_cosignature_envelope(
                SignatureDomain::FreshnessAnchor,
                suite,
                &subj,
                self.sk_for(self.record.key_set_epoch),
                &DeterministicAnchorCrypto,
            )
            .map_err(|_| AnchorTransportError::Protocol(TrustAnchorError::SigningFailed))?;
            Ok(vec![SignedCheckpointEntry {
                anchor_id: self.anchor_id,
                record: self.record.clone(),
                checkpoint_digest: digest,
                envelope,
            }])
        }

        fn lookup_by_digest(
            &self,
            _tenant_id: &TenantId,
            _checkpoint_digest: &Sha512Digest,
        ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(None)
        }

        fn read_rollover_marker(
            &self,
            _tenant_id: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            Ok(None)
        }
    }

    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "restore-floor-gov");
    let (sk1, pk1) = DeterministicAnchorCrypto::keypair_for_suite(suite, "restore-floor-e1");
    let (sk2, pk2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "restore-floor-e2");
    let (sk3, pk3) = DeterministicAnchorCrypto::keypair_for_suite(suite, "restore-floor-e3");
    let epoch_keys = [
        EpochTrustedKeys::new(1, pk1),
        EpochTrustedKeys::new(2, pk2),
        EpochTrustedKeys::new(3, pk3),
    ];
    let anchor_id = AnchorId::from_bytes([0x6b; 32])?;
    let wrong_anchor_id = AnchorId::from_bytes([0x6c; 32])?;
    let t1 = sample_tenant()?;
    let t_empty = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ee")
        .map_err(|_| TrustAnchorError::InvalidInput("t_empty"))?;
    let rec1 = AnchoredFloorRecord {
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
        state_digest: Sha512Digest::from_bytes([0x55; 64]),
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
    };
    let d1 = rec1.checkpoint_digest()?;

    let policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_expected_anchor_id(anchor_id)
        .with_checkpoint_trust_binding(1, 1)
        .with_key_set_epoch_range(1, 3)
        .with_min_signing_key_set_epoch(1);
    let verifier = AnchorVerifier::new(policy, &epoch_keys, &DeterministicAnchorCrypto);

    // 1. Coordinator live restore admission ratchets local floor to 2 on epoch-2 head,
    //    avoids redundant writes on equal epoch 2, refuses epoch-1 regression, and does not
    //    ratchet from a mismatched anchor_id carrying epoch 3.
    let mut tr = ScriptedSigningTransport {
        head_epoch: 2,
        ack_epoch: 2,
        anchor_id,
        tenant: t1.clone(),
        record: rec1.clone(),
        sk1: &sk1,
        sk2: &sk2,
        sk3: &sk3,
        empty_head: false,
    };
    let scope_t1 = SigningEpochFloorScope {
        anchor_id,
        tenant_id: t1.clone(),
        trust_root_id: 1,
        role_id: 1,
    };
    let scope_t_empty = SigningEpochFloorScope {
        anchor_id,
        tenant_id: t_empty.clone(),
        trust_root_id: 1,
        role_id: 1,
    };
    let mut local = InMemoryIntentStore::default();
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut tr, verifier)?;
        assert_eq!(
            coord.evaluate_restore_admission_live(&mut local, &t1, &t1, 1, &d1, 1),
            Ok(RestoreDecision::Admit)
        );
        assert_eq!(local.signing_epoch_floors.get(&scope_t1), Some(&2));
        assert_eq!(local.signing_epoch_ratchet_writes, 1);

        // Second call at same signing epoch 2 still performs atomic compare-and-ratchet.
        assert_eq!(
            coord.evaluate_restore_admission_live(&mut local, &t1, &t1, 1, &d1, 1),
            Ok(RestoreDecision::Admit)
        );
        assert_eq!(local.signing_epoch_ratchet_writes, 2);
    }

    // Regression to epoch 1 is refused and preserves persisted floor 2.
    tr.head_epoch = 1;
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut tr, verifier)?;
        assert_eq!(
            coord.evaluate_restore_admission_live(&mut local, &t1, &t1, 1, &d1, 1),
            Ok(RestoreDecision::Refused)
        );
        assert_eq!(local.signing_epoch_floors.get(&scope_t1), Some(&2));
    }

    // Mismatched anchor_id carrying higher epoch 3 is refused BEFORE ratcheting local floor.
    tr.head_epoch = 3;
    tr.anchor_id = wrong_anchor_id;
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut tr, verifier)?;
        assert_eq!(
            coord.evaluate_restore_admission_live(&mut local, &t1, &t1, 1, &d1, 1),
            Ok(RestoreDecision::Refused)
        );
        assert_eq!(local.signing_epoch_floors.get(&scope_t1), Some(&2));
    }

    // Empty head from authentic anchor ratchets floor for empty tenant and blocks later regression.
    tr.anchor_id = anchor_id;
    tr.head_epoch = 2;
    tr.empty_head = true;
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut tr, verifier)?;
        assert_eq!(
            coord.evaluate_restore_admission_live(&mut local, &t_empty, &t_empty, 1, &d1, 1),
            Ok(RestoreDecision::Refused)
        );
        assert_eq!(local.signing_epoch_floors.get(&scope_t_empty), Some(&2));
    }

    // Local store read and ratchet errors propagate as CoordinatorError::LocalStore.
    tr.empty_head = false;
    tr.head_epoch = 3;
    local.fail_on_signing_epoch_read = true;
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut tr, verifier)?;
        assert_eq!(
            coord.evaluate_restore_admission_live(&mut local, &t1, &t1, 1, &d1, 1),
            Err(CoordinatorError::LocalStore(
                "signing epoch floor read failed"
            ))
        );
    }
    local.fail_on_signing_epoch_read = false;
    local.fail_on_signing_epoch_write = true;
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut tr, verifier)?;
        assert_eq!(
            coord.evaluate_restore_admission_live(&mut local, &t1, &t1, 1, &d1, 1),
            Err(CoordinatorError::LocalStore(
                "signing epoch floor write failed"
            ))
        );
    }
    local.fail_on_signing_epoch_write = false;

    // 2. VerifiedFreshnessAnchorClient enforces in-memory monotonic signing-epoch ratchet
    //    across latest_anchor, evaluate_restore_admission_live, and acknowledge_record.
    let shared_tr = ScriptedSigningTransport {
        head_epoch: 2,
        ack_epoch: 2,
        anchor_id,
        tenant: t1.clone(),
        record: rec1.clone(),
        sk1: &sk1,
        sk2: &sk2,
        sk3: &sk3,
        empty_head: false,
    };
    let mut client = VerifiedFreshnessAnchorClient::with_os_rng(
        shared_tr,
        verifier,
        Arc::new(InMemorySigningEpochFloorStore::new()),
        1,
        1,
        1,
    )?;
    assert_eq!(
        client.latest_anchor(&t1)?.map(|c| c.checkpoint().epoch),
        Some(1)
    );
    assert_eq!(
        client.evaluate_restore_admission_live(&t1, &t1, 1, &d1, 1)?,
        RestoreDecision::Admit
    );

    // Downgrading the transport to signing epoch 1 fails closed on every client entry point.
    client.transport.head_epoch = 1;
    client.transport.ack_epoch = 1;
    assert!(matches!(
        client.latest_anchor(&t1),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert_eq!(
        client.evaluate_restore_admission_live(&t1, &t1, 1, &d1, 1)?,
        RestoreDecision::Refused
    );
    assert!(matches!(
        client.acknowledge_record(rec1),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn client_signing_epoch_floor_persists_across_restart_and_isolates_scopes()
-> Result<(), TrustAnchorError> {
    use std::sync::Mutex;

    struct SharedFloorStore {
        inner: InMemorySigningEpochFloorStore,
        fail_read: Mutex<bool>,
        fail_write: Mutex<bool>,
    }

    impl SigningEpochFloorStore for SharedFloorStore {
        fn load_min_signing_epoch(
            &self,
            scope: &SigningEpochFloorScope,
        ) -> Result<Option<u64>, TrustAnchorError> {
            if *self.fail_read.lock().unwrap_or_else(|e| e.into_inner()) {
                return Err(TrustAnchorError::Io(String::from("floor read failure")));
            }
            self.inner.load_min_signing_epoch(scope)
        }

        fn ratchet_min_signing_epoch(
            &self,
            scope: &SigningEpochFloorScope,
            signing_key_set_epoch: u64,
        ) -> Result<(), TrustAnchorError> {
            if *self.fail_write.lock().unwrap_or_else(|e| e.into_inner()) {
                return Err(TrustAnchorError::Io(String::from("floor write failure")));
            }
            self.inner
                .ratchet_min_signing_epoch(scope, signing_key_set_epoch)
        }

        fn load_pinned_anchor_id(
            &self,
            scope: &crate::AnchorPinScope,
        ) -> Result<Option<AnchorId>, TrustAnchorError> {
            if *self.fail_read.lock().unwrap_or_else(|e| e.into_inner()) {
                return Err(TrustAnchorError::Io(String::from("pin read failure")));
            }
            self.inner.load_pinned_anchor_id(scope)
        }

        fn pin_or_verify_anchor_id(
            &self,
            scope: &crate::AnchorPinScope,
            anchor_id: AnchorId,
        ) -> Result<(), TrustAnchorError> {
            if *self.fail_write.lock().unwrap_or_else(|e| e.into_inner()) {
                return Err(TrustAnchorError::Io(String::from("pin write failure")));
            }
            self.inner.pin_or_verify_anchor_id(scope, anchor_id)
        }
    }

    struct EpochTransport<'a> {
        head_epoch: u64,
        ack_epoch: u64,
        anchor_id: AnchorId,
        record: AnchoredFloorRecord,
        sk1: &'a [munio_custody::sign::SigningComponentKey],
        sk2: &'a [munio_custody::sign::SigningComponentKey],
    }

    impl EpochTransport<'_> {
        fn sk_for(&self, epoch: u64) -> &[munio_custody::sign::SigningComponentKey] {
            if epoch == 1 { self.sk1 } else { self.sk2 }
        }
    }

    impl AnchorTransport for EpochTransport<'_> {
        fn append_checkpoint(
            &mut self,
            record: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
            let checkpoint_digest = record
                .checkpoint_digest()
                .map_err(AnchorTransportError::Protocol)?;
            let coordinate = crate::CheckpointCoordinate {
                tenant_id: record.tenant_id,
                trust_root_id: record.trust_root_id,
                role_id: record.role_id,
                sequence: record.sequence,
            };
            let subject = crate::codec::encode_ack_subject(
                self.anchor_id,
                &coordinate,
                record.key_set_epoch,
                self.ack_epoch,
                &checkpoint_digest,
            )
            .map_err(AnchorTransportError::Protocol)?;
            let envelope = munio_custody::sign::sign_cosignature_envelope(
                SignatureDomain::FreshnessAnchor,
                suite,
                &subject,
                self.sk_for(self.ack_epoch),
                &DeterministicAnchorCrypto,
            )
            .map_err(|_| AnchorTransportError::Protocol(TrustAnchorError::SigningFailed))?;
            Ok(SignedAnchorAck {
                anchor_id: self.anchor_id,
                coordinate,
                key_set_epoch: record.key_set_epoch,
                signing_key_set_epoch: self.ack_epoch,
                checkpoint_digest,
                envelope,
            })
        }

        fn read_fresh_head(
            &self,
            tenant_id: &TenantId,
            nonce: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
            let digest = self
                .record
                .checkpoint_digest()
                .map_err(AnchorTransportError::Protocol)?;
            let payload = AnchorHeadPayload::Anchored {
                anchor_id: self.anchor_id,
                tenant_id: tenant_id.clone(),
                trust_root_id: self.record.trust_root_id,
                role_id: self.record.role_id,
                latest_sequence: self.record.sequence,
                earliest_retained_sequence: self.record.sequence,
                earliest_retained_checkpoint_digest: digest,
                retired_head_digest: GENESIS_PREV_DIGEST,
                latest_floors: self.record.floors,
                latest_key_set_epoch: self.record.key_set_epoch,
                signing_key_set_epoch: self.head_epoch,
                latest_state_digest: self.record.state_digest,
                latest_checkpoint_digest: digest,
                nonce,
            };
            let subject = crate::codec::encode_fresh_head_subject(&payload)
                .map_err(AnchorTransportError::Protocol)?;
            let envelope = munio_custody::sign::sign_cosignature_envelope(
                SignatureDomain::FreshnessAnchor,
                suite,
                &subject,
                self.sk_for(self.head_epoch),
                &DeterministicAnchorCrypto,
            )
            .map_err(|_| AnchorTransportError::Protocol(TrustAnchorError::SigningFailed))?;
            Ok(SignedFreshHead { payload, envelope })
        }

        fn replay_from(
            &self,
            tenant_id: &TenantId,
            from_sequence: u64,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            self.replay_range(tenant_id, from_sequence, 8)
        }

        fn replay_range(
            &self,
            _tenant_id: &TenantId,
            _from_sequence: u64,
            _max_entries: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
            let subject = crate::codec::encode_checkpoint_subject(self.anchor_id, &self.record)
                .map_err(AnchorTransportError::Protocol)?;
            let digest = self
                .record
                .checkpoint_digest()
                .map_err(AnchorTransportError::Protocol)?;
            let envelope = munio_custody::sign::sign_cosignature_envelope(
                SignatureDomain::FreshnessAnchor,
                suite,
                &subject,
                self.sk_for(self.record.key_set_epoch),
                &DeterministicAnchorCrypto,
            )
            .map_err(|_| AnchorTransportError::Protocol(TrustAnchorError::SigningFailed))?;
            Ok(vec![SignedCheckpointEntry {
                anchor_id: self.anchor_id,
                record: self.record.clone(),
                checkpoint_digest: digest,
                envelope,
            }])
        }

        fn lookup_by_digest(
            &self,
            _: &TenantId,
            _: &Sha512Digest,
        ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(None)
        }

        fn read_rollover_marker(
            &self,
            _: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            Ok(None)
        }
    }

    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "persist-floor-gov");
    let (sk1, pk1) = DeterministicAnchorCrypto::keypair_for_suite(suite, "persist-floor-e1");
    let (sk2, pk2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "persist-floor-e2");
    let epoch_keys = vec![EpochTrustedKeys::new(1, pk1), EpochTrustedKeys::new(2, pk2)];
    let anchor_id_a = AnchorId::from_bytes([0x61; 32])?;
    let anchor_id_b = AnchorId::from_bytes([0x62; 32])?;
    let t1 = TenantId::parse("01960a1b-2000-7000-8000-000000000a01")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant t1"))?;
    let t2 = TenantId::parse("01960a1b-2000-7000-8000-000000000a02")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant t2"))?;
    let d1 = Sha512Digest::from_bytes([0x71; 64]);
    let rec1 = AnchoredFloorRecord {
        tenant_id: t1.clone(),
        trust_root_id: 1,
        role_id: 1,
        key_set_epoch: 1,
        sequence: 1,
        state_digest: d1,
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        floors: FloorVector {
            trust_floor: 1,
            revocation_epoch: 0,
            profile_epoch: 0,
            recovery_generation: 0,
        },
    };
    let policy_a = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_expected_anchor_id(anchor_id_a)
        .with_checkpoint_trust_binding(1, 1)
        .with_key_set_epoch_range(1, 2)
        .with_min_signing_key_set_epoch(1);
    let verifier_a = AnchorVerifier::new_pinned(policy_a, &epoch_keys, &DeterministicAnchorCrypto)?;
    let store = Arc::new(SharedFloorStore {
        inner: InMemorySigningEpochFloorStore::new(),
        fail_read: Mutex::new(false),
        fail_write: Mutex::new(false),
    });

    // First client observes signing epoch 2, ratcheting the durable floor store, then drops.
    {
        let client1 = VerifiedFreshnessAnchorClient::with_os_rng(
            EpochTransport {
                head_epoch: 2,
                ack_epoch: 2,
                anchor_id: anchor_id_a,
                record: rec1.clone(),
                sk1: &sk1,
                sk2: &sk2,
            },
            verifier_a,
            Arc::clone(&store) as Arc<dyn SigningEpochFloorStore>,
            1,
            1,
            1,
        )?;
        assert_eq!(
            client1.latest_anchor(&t1)?.map(|c| c.checkpoint().epoch),
            Some(1)
        );
    }

    // Reconstructed client with the same policy (min_signing_key_set_epoch = 1) and shared floor
    // store rejects fresh heads, acks, and live restore signed at epoch 1.
    let mut client2 = VerifiedFreshnessAnchorClient::with_os_rng(
        EpochTransport {
            head_epoch: 1,
            ack_epoch: 1,
            anchor_id: anchor_id_a,
            record: rec1.clone(),
            sk1: &sk1,
            sk2: &sk2,
        },
        verifier_a,
        Arc::clone(&store) as Arc<dyn SigningEpochFloorStore>,
        1,
        1,
        1,
    )?;
    assert!(matches!(
        client2.latest_anchor(&t1),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert_eq!(
        client2.evaluate_restore_admission_live(&t1, &t1, 1, &d1, 1)?,
        RestoreDecision::Refused
    );
    assert!(matches!(
        client2.acknowledge_record(rec1.clone()),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    // Historical checkpoint replay of key_set_epoch=1 remains valid when using the dedicated
    // historical replay constructor without min_signing_key_set_epoch.
    let hist_policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_expected_anchor_id(anchor_id_a)
        .with_checkpoint_trust_binding(1, 1)
        .with_key_set_epoch_range(1, 2);
    let hist_verifier = AnchorVerifier::new_for_historical_replay(
        hist_policy,
        &epoch_keys,
        &DeterministicAnchorCrypto,
    )?;
    let replay_tr = EpochTransport {
        head_epoch: 2,
        ack_epoch: 2,
        anchor_id: anchor_id_a,
        record: rec1.clone(),
        sk1: &sk1,
        sk2: &sk2,
    };
    let entries = replay_tr
        .replay_range(&t1, 1, 8)
        .map_err(|e| TrustAnchorError::Io(format!("{e:?}")))?;
    let d_rec1 = rec1.checkpoint_digest()?;
    assert_eq!(
        hist_verifier.max_replay_entries(),
        DEFAULT_MAX_CLIENT_REPLAY_ENTRIES
    );
    let hist_bounded = hist_verifier.with_max_replay_entries(4)?;
    assert_eq!(hist_bounded.max_replay_entries(), 4);
    hist_verifier.ensure_key_separation()?;
    let bad_hist = HistoricalReplayVerifier {
        inner: AnchorVerifier::new_unchecked(hist_policy, &[], &DeterministicAnchorCrypto),
    };
    assert!(bad_hist.ensure_key_separation().is_err());
    hist_verifier.verify_checkpoint_entry(&entries[0])?;
    let mut tampered_entry = entries[0].clone();
    tampered_entry.envelope.canonical_subject.push(b'x');
    assert!(
        hist_verifier
            .verify_checkpoint_entry(&tampered_entry)
            .is_err()
    );
    assert!(
        hist_verifier
            .verify_replay_chain(&t1, &entries, 1, 1, &d_rec1)
            .is_ok()
    );

    // Floor store write errors must fail closed before returning success when advancing an
    // unpersisted/lower signing-epoch floor.
    let rec_t2 = AnchoredFloorRecord {
        tenant_id: t2.clone(),
        ..rec1.clone()
    };
    *store.fail_write.lock().unwrap_or_else(|e| e.into_inner()) = true;
    let client_wfail = VerifiedFreshnessAnchorClient::with_os_rng(
        EpochTransport {
            head_epoch: 1,
            ack_epoch: 1,
            anchor_id: anchor_id_a,
            record: rec_t2.clone(),
            sk1: &sk1,
            sk2: &sk2,
        },
        verifier_a,
        Arc::clone(&store) as Arc<dyn SigningEpochFloorStore>,
        1,
        1,
        1,
    )?;
    assert!(matches!(
        client_wfail.latest_anchor(&t2),
        Err(TrustAnchorError::Io(_))
    ));
    *store.fail_write.lock().unwrap_or_else(|e| e.into_inner()) = false;

    // Scope isolation: different tenant_id, anchor_id, trust_root_id, or role_id do not inherit
    // the epoch-2 floor recorded for (anchor_id_a, t1, 1, 1).
    let client_t2 = VerifiedFreshnessAnchorClient::with_os_rng(
        EpochTransport {
            head_epoch: 1,
            ack_epoch: 1,
            anchor_id: anchor_id_a,
            record: rec_t2,
            sk1: &sk1,
            sk2: &sk2,
        },
        verifier_a,
        Arc::clone(&store) as Arc<dyn SigningEpochFloorStore>,
        1,
        1,
        1,
    )?;
    assert_eq!(
        client_t2.latest_anchor(&t2)?.map(|c| c.checkpoint().epoch),
        Some(1)
    );

    let policy_b = policy_a.with_expected_anchor_id(anchor_id_b);
    let verifier_b = AnchorVerifier::new_pinned(policy_b, &epoch_keys, &DeterministicAnchorCrypto)?;
    let client_b = VerifiedFreshnessAnchorClient::with_os_rng(
        EpochTransport {
            head_epoch: 1,
            ack_epoch: 1,
            anchor_id: anchor_id_b,
            record: rec1.clone(),
            sk1: &sk1,
            sk2: &sk2,
        },
        verifier_b,
        Arc::clone(&store) as Arc<dyn SigningEpochFloorStore>,
        1,
        1,
        1,
    )?;
    assert_eq!(
        client_b.latest_anchor(&t1)?.map(|c| c.checkpoint().epoch),
        Some(1)
    );

    let policy_tr2 = policy_a.with_checkpoint_trust_binding(2, 1);
    let verifier_tr2 =
        AnchorVerifier::new_pinned(policy_tr2, &epoch_keys, &DeterministicAnchorCrypto)?;
    let client_tr2 = VerifiedFreshnessAnchorClient::with_os_rng(
        EpochTransport {
            head_epoch: 1,
            ack_epoch: 1,
            anchor_id: anchor_id_a,
            record: AnchoredFloorRecord {
                trust_root_id: 2,
                ..rec1.clone()
            },
            sk1: &sk1,
            sk2: &sk2,
        },
        verifier_tr2,
        Arc::clone(&store) as Arc<dyn SigningEpochFloorStore>,
        2,
        1,
        1,
    )?;
    assert_eq!(
        client_tr2.latest_anchor(&t1)?.map(|c| c.checkpoint().epoch),
        Some(1)
    );

    let policy_role2 = policy_a.with_checkpoint_trust_binding(1, 2);
    let verifier_role2 =
        AnchorVerifier::new_pinned(policy_role2, &epoch_keys, &DeterministicAnchorCrypto)?;
    let client_role2 = VerifiedFreshnessAnchorClient::with_os_rng(
        EpochTransport {
            head_epoch: 1,
            ack_epoch: 1,
            anchor_id: anchor_id_a,
            record: AnchoredFloorRecord { role_id: 2, ..rec1 },
            sk1: &sk1,
            sk2: &sk2,
        },
        verifier_role2,
        Arc::clone(&store) as Arc<dyn SigningEpochFloorStore>,
        1,
        2,
        1,
    )?;
    assert_eq!(
        client_role2
            .latest_anchor(&t1)?
            .map(|c| c.checkpoint().epoch),
        Some(1)
    );

    // Also test read failure propagation on client_role2.
    *store.fail_read.lock().unwrap_or_else(|e| e.into_inner()) = true;
    assert!(matches!(
        client_role2.latest_anchor(&t1),
        Err(TrustAnchorError::Io(_))
    ));
    Ok(())
}

#[test]
fn anchor_verifier_pinned_and_historical_replay_constructors_enforce_invariants()
-> Result<(), TrustAnchorError> {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "av-ctors-gov");
    let (_, pk1) = DeterministicAnchorCrypto::keypair_for_suite(suite, "av-ctors-e1");
    let (_, pk2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "av-ctors-e2");
    let keys = vec![EpochTrustedKeys::new(1, pk1), EpochTrustedKeys::new(2, pk2)];
    let anchor_id = AnchorId::from_bytes([0x88; 32])?;

    let unpinned = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_checkpoint_trust_binding(1, 1)
        .with_key_set_epoch_range(1, 2)
        .with_min_signing_key_set_epoch(1);
    assert!(matches!(
        AnchorVerifier::new_pinned(unpinned, &keys, &DeterministicAnchorCrypto),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        AnchorVerifier::new_for_historical_replay(unpinned, &keys, &DeterministicAnchorCrypto),
        Err(TrustAnchorError::InvalidInput(_))
    ));

    let pinned_no_floor = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_expected_anchor_id(anchor_id)
        .with_checkpoint_trust_binding(1, 1)
        .with_key_set_epoch_range(1, 2);
    assert!(matches!(
        AnchorVerifier::new_pinned(pinned_no_floor, &keys, &DeterministicAnchorCrypto),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(
        AnchorVerifier::new_for_historical_replay(
            pinned_no_floor,
            &keys,
            &DeterministicAnchorCrypto
        )
        .is_ok()
    );

    let pinned_with_floor = pinned_no_floor.with_min_signing_key_set_epoch(1);
    assert!(
        AnchorVerifier::new_pinned(pinned_with_floor, &keys, &DeterministicAnchorCrypto).is_ok()
    );

    let empty_gov = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_expected_anchor_id(anchor_id)
        .with_checkpoint_trust_binding(1, 1)
        .with_key_set_epoch_range(1, 2)
        .with_min_signing_key_set_epoch(1);
    assert!(matches!(
        AnchorVerifier::new_pinned(empty_gov, &keys, &DeterministicAnchorCrypto),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn client_verification_and_transport_methods_reject_nil_tenant() -> Result<(), TrustAnchorError> {
    struct UnusedTransport;

    impl AnchorTransport for UnusedTransport {
        fn append_checkpoint(
            &mut self,
            _: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            Err(AnchorTransportError::Unavailable(String::from("unused")))
        }
        fn read_fresh_head(
            &self,
            _: &TenantId,
            _: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            Err(AnchorTransportError::Unavailable(String::from("unused")))
        }
        fn replay_from(
            &self,
            _: &TenantId,
            _: u64,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            Err(AnchorTransportError::Unavailable(String::from("unused")))
        }
        fn replay_range(
            &self,
            _: &TenantId,
            _: u64,
            _: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            Err(AnchorTransportError::Unavailable(String::from("unused")))
        }
        fn lookup_by_digest(
            &self,
            _: &TenantId,
            _: &Sha512Digest,
        ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(None)
        }
        fn read_rollover_marker(
            &self,
            _: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            Ok(None)
        }
    }

    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "client-nil-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "client-nil-auth");
    let keys = vec![EpochTrustedKeys::new(1, pk)];
    let anchor_id = AnchorId::from_bytes([0x99; 32])?;
    let policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_expected_anchor_id(anchor_id)
        .with_checkpoint_trust_binding(1, 1)
        .with_key_set_epoch_range(1, 1)
        .with_min_signing_key_set_epoch(1);
    let verifier = AnchorVerifier::new_pinned(policy, &keys, &DeterministicAnchorCrypto)?;
    let nil = TenantId::parse("00000000-0000-0000-0000-000000000000")
        .map_err(|_| TrustAnchorError::InvalidInput("nil tenant"))?;
    let valid = TenantId::parse("01960a1b-2000-7000-8000-000000000b01")
        .map_err(|_| TrustAnchorError::InvalidInput("valid tenant"))?;
    let d1 = Sha512Digest::from_bytes([0x33; 64]);

    let nil_rec = AnchoredFloorRecord {
        tenant_id: nil.clone(),
        trust_root_id: 1,
        role_id: 1,
        key_set_epoch: 1,
        sequence: 1,
        state_digest: d1,
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        floors: FloorVector {
            trust_floor: 1,
            revocation_epoch: 0,
            profile_epoch: 0,
            recovery_generation: 0,
        },
    };
    let ckpt_env = munio_custody::sign::sign_cosignature_envelope(
        SignatureDomain::FreshnessAnchor,
        suite,
        &crate::codec::encode_checkpoint_subject(anchor_id, &nil_rec)?,
        &sk,
        &DeterministicAnchorCrypto,
    )
    .map_err(|_| TrustAnchorError::SigningFailed)?;
    let entry = SignedCheckpointEntry {
        anchor_id,
        record: nil_rec.clone(),
        checkpoint_digest: nil_rec.checkpoint_digest()?,
        envelope: ckpt_env,
    };
    assert!(matches!(
        verifier.verify_checkpoint_entry(&entry),
        Err(TrustAnchorError::InvalidInput(_))
    ));

    let coord = crate::CheckpointCoordinate {
        tenant_id: nil.clone(),
        trust_root_id: 1,
        role_id: 1,
        sequence: 1,
    };
    let ack_env = munio_custody::sign::sign_cosignature_envelope(
        SignatureDomain::FreshnessAnchor,
        suite,
        &crate::codec::encode_ack_subject(anchor_id, &coord, 1, 1, &entry.checkpoint_digest)?,
        &sk,
        &DeterministicAnchorCrypto,
    )
    .map_err(|_| TrustAnchorError::SigningFailed)?;
    let ack = SignedAnchorAck {
        anchor_id,
        coordinate: coord,
        key_set_epoch: 1,
        signing_key_set_epoch: 1,
        checkpoint_digest: entry.checkpoint_digest,
        envelope: ack_env,
    };
    assert!(matches!(
        verifier.verify_ack_with_anchor_id(&ack, &InMemorySigningEpochFloorStore::new()),
        Err(TrustAnchorError::InvalidInput(_))
    ));

    let challenge_nonce = AnchorNonce::from_bytes([0x44; 32])?;
    let head_payload = AnchorHeadPayload::Empty {
        anchor_id,
        tenant_id: nil.clone(),
        nonce: challenge_nonce,
        signing_key_set_epoch: 1,
    };
    let head_env = munio_custody::sign::sign_cosignature_envelope(
        SignatureDomain::FreshnessAnchor,
        suite,
        &crate::codec::encode_fresh_head_subject(&head_payload)?,
        &sk,
        &DeterministicAnchorCrypto,
    )
    .map_err(|_| TrustAnchorError::SigningFailed)?;
    let head = SignedFreshHead {
        payload: head_payload,
        envelope: head_env,
    };
    let challenge = IssuedAnchorChallenge::new_issued(nil.clone(), challenge_nonce);
    assert!(matches!(
        verifier.verify_fresh_head(
            &head,
            challenge,
            &AnchorPinScope {
                trust_root_id: 1,
                role_id: 1
            },
            &InMemorySigningEpochFloorStore::new()
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));

    let rollover_payload = crate::model::RolloverMarkerPayload {
        anchor_id,
        tenant_id: nil.clone(),
        signing_key_set_epoch: 1,
        retired_head_trust_root_id: 1,
        retired_head_role_id: 1,
        first_retained_sequence: 2,
        retired_head_digest: d1,
        retired_head_floors: nil_rec.floors,
        retired_head_key_set_epoch: 1,
    };
    let rollover_env = munio_custody::sign::sign_cosignature_envelope(
        SignatureDomain::FreshnessAnchor,
        suite,
        &crate::codec::encode_rollover_subject(&rollover_payload)?,
        &sk,
        &DeterministicAnchorCrypto,
    )
    .map_err(|_| TrustAnchorError::SigningFailed)?;
    let rollover = SignedRolloverMarker {
        payload: rollover_payload,
        envelope: rollover_env,
    };
    assert!(matches!(
        verifier.verify_rollover_marker(&rollover, &nil, &InMemorySigningEpochFloorStore::new()),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        verifier.verify_replay_chain(&nil, &[], 0, 0, &GENESIS_PREV_DIGEST),
        Err(TrustAnchorError::InvalidInput(_))
    ));

    let mut client = VerifiedFreshnessAnchorClient::with_os_rng(
        UnusedTransport,
        verifier,
        Arc::new(InMemorySigningEpochFloorStore::new()),
        1,
        1,
        1,
    )?;
    assert!(matches!(
        client.latest_anchor(&nil),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        acknowledge_checkpoint(
            &mut client,
            FloorCheckpoint {
                tenant_id: nil.clone(),
                epoch: 1,
                state_digest: d1,
            }
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        client.acknowledge_record(nil_rec),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        client.evaluate_restore_admission_live(&nil, &valid, 1, &d1, 1),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        client.evaluate_restore_admission_live(&valid, &nil, 1, &d1, 1),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    Ok(())
}

#[cfg(feature = "bootstrap-first-use-discovery")]
#[test]
fn first_use_discovery_helpers_preserve_preconfigured_anchor_pin() -> Result<(), TrustAnchorError> {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "fud-pin-gov");
    let (_, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "fud-pin");
    let keys = vec![EpochTrustedKeys::new(1, pk)];
    let anchor_id = AnchorId::from_bytes([0x77; 32])?;
    let pinned_policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_expected_anchor_id(anchor_id)
        .with_checkpoint_trust_binding(1, 1)
        .with_key_set_epoch(1);
    let verifier = AnchorVerifier::new_allow_first_use_discovery(
        pinned_policy,
        &keys,
        &DeterministicAnchorCrypto,
    )?;
    assert_eq!(
        coordinator::resolve_first_use_discovery_coordinator_pin(Some(anchor_id)),
        Some(anchor_id)
    );
    assert_eq!(
        coordinator::resolve_first_use_discovery_coordinator_pin(None),
        None
    );
    let floor_store = InMemorySigningEpochFloorStore::new();
    assert_eq!(
        transport_client::validate_first_use_discovery_client_pin(
            &verifier,
            &floor_store,
            1,
            1,
            1
        )?,
        Some(anchor_id)
    );
    assert!(matches!(
        transport_client::validate_first_use_discovery_client_pin(&verifier, &floor_store, 2, 1, 1),
        Err(TrustAnchorError::CoordinateMismatch)
    ));
    let unpinned_policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_checkpoint_trust_binding(1, 1)
        .with_key_set_epoch(1);
    let unpinned_verifier = AnchorVerifier::new_allow_first_use_discovery(
        unpinned_policy,
        &keys,
        &DeterministicAnchorCrypto,
    )?;
    assert_eq!(
        transport_client::validate_first_use_discovery_client_pin(
            &unpinned_verifier,
            &floor_store,
            1,
            1,
            1,
        )?,
        None
    );
    floor_store.pin_or_verify_anchor_id(
        &AnchorPinScope {
            trust_root_id: 1,
            role_id: 1,
        },
        anchor_id,
    )?;
    assert_eq!(
        transport_client::validate_first_use_discovery_client_pin(
            &unpinned_verifier,
            &floor_store,
            1,
            1,
            1,
        )?,
        Some(anchor_id)
    );
    let empty_gov = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_checkpoint_trust_binding(1, 1)
        .with_key_set_epoch(1);
    assert!(matches!(
        AnchorVerifier::new_allow_first_use_discovery(empty_gov, &keys, &DeterministicAnchorCrypto),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn first_use_anchor_pin_is_never_committed_before_signing_epoch_floor_passes()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("fud-pin-after-epoch")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "fud-epoch-gov");
    let (sk_e1, pk_e1) = DeterministicAnchorCrypto::keypair_for_suite(suite, "fud-epoch-1");
    let (sk_e2, pk_e2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "fud-epoch-2");
    let t = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ee")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant"))?;

    // Anchor A signs with epoch 1 (stale relative to floor=2); Anchor B signs with epoch 2 (valid).
    let auth_a = FileAnchorAuthority::open(
        dir.path().join("anchor-a"),
        AnchorAuthorityConfig::new(suite, sk_e1)
            .with_signing_key_set_epoch(1)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(
                AnchorTailAuthenticator::hybrid_genesis(
                    vec![EpochTrustedKeys::new(1, pk_e1.clone())],
                    Arc::new(DeterministicAnchorCrypto),
                )
                .with_key_set_epoch_policy(KeySetEpochPolicy::Range {
                    min_epoch: 1,
                    max_epoch: 2,
                }),
            )
            .with_ephemeral_in_memory_high_water_store(),
        DeterministicAnchorCrypto,
    )?;
    let mut auth_b = FileAnchorAuthority::open(
        dir.path().join("anchor-b"),
        AnchorAuthorityConfig::new(suite, sk_e2)
            .with_signing_key_set_epoch(2)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(
                AnchorTailAuthenticator::hybrid_genesis(
                    vec![EpochTrustedKeys::new(2, pk_e2.clone())],
                    Arc::new(DeterministicAnchorCrypto),
                )
                .with_key_set_epoch_policy(KeySetEpochPolicy::Range {
                    min_epoch: 1,
                    max_epoch: 2,
                }),
            )
            .with_ephemeral_in_memory_high_water_store(),
        DeterministicAnchorCrypto,
    )?;
    assert_ne!(auth_a.anchor_id(), auth_b.anchor_id());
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
        key_set_epoch: 2,
        state_digest: Sha512Digest::from_bytes([0x51; 64]),
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
    };
    let d1 = r1.checkpoint_digest()?;
    let _ = auth_b.append_checkpoint(r1.clone())?;

    struct ToggleTransport<'a> {
        use_b: std::sync::atomic::AtomicBool,
        a: &'a FileAnchorAuthority<DeterministicAnchorCrypto>,
        b: &'a FileAnchorAuthority<DeterministicAnchorCrypto>,
    }
    impl ToggleTransport<'_> {
        fn current(&self) -> &FileAnchorAuthority<DeterministicAnchorCrypto> {
            if self.use_b.load(Ordering::Relaxed) {
                self.b
            } else {
                self.a
            }
        }
    }
    impl AnchorTransport for ToggleTransport<'_> {
        fn read_fresh_head(
            &self,
            tenant_id: &TenantId,
            nonce: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            self.current()
                .read_fresh_head(tenant_id, nonce)
                .map_err(AnchorTransportError::Protocol)
        }
        fn append_checkpoint(
            &mut self,
            _record: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            Err(AnchorTransportError::Unavailable(String::from("unused")))
        }
        fn replay_range(
            &self,
            tenant_id: &TenantId,
            from_sequence: u64,
            max_entries: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            self.current()
                .replay_range(tenant_id, from_sequence, max_entries)
                .map_err(AnchorTransportError::Protocol)
        }
        fn lookup_by_digest(
            &self,
            tenant_id: &TenantId,
            checkpoint_digest: &Sha512Digest,
        ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
            self.current()
                .lookup_by_digest(tenant_id, checkpoint_digest)
                .map_err(AnchorTransportError::Protocol)
        }
        fn replay_from(
            &self,
            tenant_id: &TenantId,
            from_sequence_inclusive: u64,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            self.current()
                .replay_from(tenant_id, from_sequence_inclusive)
                .map_err(AnchorTransportError::Protocol)
        }
        fn read_rollover_marker(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            self.current()
                .read_rollover_marker(tenant_id)
                .map_err(AnchorTransportError::Protocol)
        }
    }

    let keys = [
        EpochTrustedKeys::new(1, pk_e1),
        EpochTrustedKeys::new(2, pk_e2),
    ];
    let unpinned_policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_checkpoint_trust_binding(1, 1)
        .with_key_set_epoch_policy(KeySetEpochPolicy::Range {
            min_epoch: 1,
            max_epoch: 2,
        });
    let verifier = AnchorVerifier::new(unpinned_policy, &keys, &DeterministicAnchorCrypto);

    // 1. VerifiedFreshnessAnchorClient::latest_anchor & evaluate_restore_admission_live:
    //    stale-epoch Anchor A fails closed WITHOUT pinning Anchor A, so switching to valid Anchor B
    //    succeeds and pins Anchor B; afterwards, switching back to Anchor A fails CoordinateMismatch
    //    without ratcheting floor.
    let floor_store = Arc::new(InMemorySigningEpochFloorStore::new());
    floor_store.ratchet_min_signing_epoch(
        &SigningEpochFloorScope {
            anchor_id: auth_a.anchor_id(),
            tenant_id: t.clone(),
            trust_root_id: 1,
            role_id: 1,
        },
        2,
    )?;
    let mut client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
        ToggleTransport {
            use_b: std::sync::atomic::AtomicBool::new(false),
            a: &auth_a,
            b: &auth_b,
        },
        verifier,
        SeqNonce(AtomicU64::new(1)),
        1,
        1,
        2,
    )?;
    let read_pin =
        |m: &std::sync::Mutex<Option<AnchorId>>| -> Result<Option<AnchorId>, TrustAnchorError> {
            Ok(*m
                .lock()
                .map_err(|_| TrustAnchorError::Io(String::from("pin poisoned")))?)
        };
    client.signing_epoch_floor_store = Arc::clone(&floor_store) as Arc<dyn SigningEpochFloorStore>;
    assert_eq!(read_pin(&client.pinned_anchor_id)?, None);
    assert!(matches!(
        client.latest_anchor(&t),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert_eq!(
        read_pin(&client.pinned_anchor_id)?,
        None,
        "stale-epoch latest_anchor must not poison first-use anchor pin"
    );
    assert_eq!(
        client.evaluate_restore_admission_live(&t, &t, 1, &d1, 0)?,
        RestoreDecision::Refused
    );
    assert_eq!(
        read_pin(&client.pinned_anchor_id)?,
        None,
        "stale-epoch restore admission must not poison first-use anchor pin"
    );

    client.transport.use_b.store(true, Ordering::Relaxed);
    assert_eq!(
        client
            .latest_anchor(&t)?
            .map(AssertedAnchorCheckpoint::into_checkpoint),
        Some(r1.to_floor_checkpoint())
    );
    assert_eq!(
        read_pin(&client.pinned_anchor_id)?,
        Some(auth_b.anchor_id())
    );

    // Once pinned to B, switching back to A fails closed with CoordinateMismatch without mutating pin.
    client.transport.use_b.store(false, Ordering::Relaxed);
    assert_eq!(
        client.latest_anchor(&t),
        Err(TrustAnchorError::CoordinateMismatch)
    );
    assert_eq!(
        read_pin(&client.pinned_anchor_id)?,
        Some(auth_b.anchor_id())
    );

    // 2. AnchorFirstCoordinator::advance_floor, evaluate_restore_admission_live,
    //    recover_superseded_pending_intent, verify_signed_conflict, resolve_protocol_rejection:
    let mut tr = ToggleTransport {
        use_b: std::sync::atomic::AtomicBool::new(false),
        a: &auth_a,
        b: &auth_b,
    };
    let mut local = InMemoryIntentStore::default();
    local.signing_epoch_floors.insert(
        SigningEpochFloorScope {
            anchor_id: auth_a.anchor_id(),
            tenant_id: t.clone(),
            trust_root_id: 1,
            role_id: 1,
        },
        2,
    );
    let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
        &mut tr,
        verifier,
        SeqNonce(AtomicU64::new(50)),
    );
    assert_eq!(coord.pinned_anchor_id, None);

    // 2a. advance_floor rejects Anchor A's stale epoch without pinning Anchor A.
    assert!(matches!(
        coord.advance_floor(&mut local, r1.clone()),
        Err(CoordinatorError::Anchor(
            TrustAnchorError::VerificationFailed(_)
        ))
    ));
    assert_eq!(coord.pinned_anchor_id, None);

    // 2b. evaluate_restore_admission_live rejects Anchor A's stale epoch without pinning Anchor A.
    assert_eq!(
        coord.evaluate_restore_admission_live(&mut local, &t, &t, 1, &d1, 0),
        Ok(RestoreDecision::Refused)
    );
    assert_eq!(coord.pinned_anchor_id, None);

    // 2c. verify_signed_conflict and resolve_protocol_rejection reject stale epoch without pinning.
    assert!(matches!(
        coord.verify_signed_conflict(&mut local, &r1, None),
        Err(CoordinatorError::Anchor(
            TrustAnchorError::VerificationFailed(_)
        ))
    ));
    assert_eq!(coord.pinned_anchor_id, None);
    assert!(matches!(
        coord.resolve_protocol_rejection(&mut local, &r1, None),
        Ok(RejectionResolution::Unresolved)
    ));
    assert_eq!(coord.pinned_anchor_id, None);

    // 2d. recover_superseded_pending_intent rejects stale epoch without pinning.
    let pending_r1 = r1.to_pending_advance()?;
    local.pending.insert(t.clone(), (r1.clone(), pending_r1));
    assert!(matches!(
        coord.recover_superseded_pending_intent(&mut local, &t),
        Err(CoordinatorError::Anchor(
            TrustAnchorError::VerificationFailed(_)
        ))
    ));
    assert_eq!(coord.pinned_anchor_id, None);
    local.pending.remove(&t);

    // 2e. Switching to valid Anchor B succeeds and pins Anchor B cleanly.
    coord.transport.use_b.store(true, Ordering::Relaxed);
    assert_eq!(
        coord.evaluate_restore_admission_live(&mut local, &t, &t, 1, &d1, 0),
        Ok(RestoreDecision::Admit)
    );
    assert_eq!(coord.pinned_anchor_id, Some(auth_b.anchor_id()));

    // 3. VerifiedFreshnessAnchorClient::acknowledge also rejects stale-epoch head without pinning!
    let ack_auth_id_a = auth_a.anchor_id();
    let ack_floor_store = Arc::new(InMemorySigningEpochFloorStore::new());
    ack_floor_store.ratchet_min_signing_epoch(
        &SigningEpochFloorScope {
            anchor_id: ack_auth_id_a,
            tenant_id: t.clone(),
            trust_root_id: 1,
            role_id: 1,
        },
        2,
    )?;
    let mut ack_client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
        auth_a,
        verifier,
        SeqNonce(AtomicU64::new(100)),
        1,
        1,
        1,
    )?;
    ack_client.signing_epoch_floor_store = ack_floor_store as Arc<dyn SigningEpochFloorStore>;
    assert_eq!(read_pin(&ack_client.pinned_anchor_id)?, None);
    assert!(matches!(
        acknowledge_checkpoint(&mut ack_client, r1.to_floor_checkpoint()),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert_eq!(
        read_pin(&ack_client.pinned_anchor_id)?,
        None,
        "stale-epoch acknowledge must not poison first-use anchor pin"
    );
    Ok(())
}

#[test]
fn acknowledge_record_does_not_ratchet_signing_epoch_on_mismatch_or_conflict()
-> Result<(), TrustAnchorError> {
    struct SpoofedAckTransport<'a> {
        anchor_id: AnchorId,
        ack_record: AnchoredFloorRecord,
        ack_signing_epoch: u64,
        sk2: &'a [munio_custody::sign::SigningComponentKey],
    }

    impl AnchorTransport for SpoofedAckTransport<'_> {
        fn append_checkpoint(
            &mut self,
            _record: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
            let checkpoint_digest = self
                .ack_record
                .checkpoint_digest()
                .map_err(AnchorTransportError::Protocol)?;
            let coordinate = crate::CheckpointCoordinate {
                tenant_id: self.ack_record.tenant_id.clone(),
                trust_root_id: self.ack_record.trust_root_id,
                role_id: self.ack_record.role_id,
                sequence: self.ack_record.sequence,
            };
            let subject = crate::codec::encode_ack_subject(
                self.anchor_id,
                &coordinate,
                self.ack_record.key_set_epoch,
                self.ack_signing_epoch,
                &checkpoint_digest,
            )
            .map_err(AnchorTransportError::Protocol)?;
            let envelope = munio_custody::sign::sign_cosignature_envelope(
                SignatureDomain::FreshnessAnchor,
                suite,
                &subject,
                self.sk2,
                &DeterministicAnchorCrypto,
            )
            .map_err(|_| AnchorTransportError::Protocol(TrustAnchorError::SigningFailed))?;
            Ok(SignedAnchorAck {
                anchor_id: self.anchor_id,
                coordinate,
                key_set_epoch: self.ack_record.key_set_epoch,
                signing_key_set_epoch: self.ack_signing_epoch,
                checkpoint_digest,
                envelope,
            })
        }

        fn read_fresh_head(
            &self,
            _: &TenantId,
            _: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            Err(AnchorTransportError::Unavailable(String::from("unused")))
        }

        fn replay_from(
            &self,
            _: &TenantId,
            _: u64,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(Vec::new())
        }

        fn replay_range(
            &self,
            _: &TenantId,
            _: u64,
            _: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(Vec::new())
        }

        fn lookup_by_digest(
            &self,
            _: &TenantId,
            _: &Sha512Digest,
        ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(None)
        }

        fn read_rollover_marker(
            &self,
            _: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            Ok(None)
        }
    }

    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "ack-no-ratchet-gov");
    let (_sk1, pk1) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ack-no-ratchet-e1");
    let (sk2, pk2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ack-no-ratchet-e2");
    let epoch_keys = vec![EpochTrustedKeys::new(1, pk1), EpochTrustedKeys::new(2, pk2)];
    let anchor_id = AnchorId::from_bytes([0x51; 32])?;
    let t1 = TenantId::parse("0196f200-1000-7000-8000-000000000001")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant t1"))?;
    let t2 = TenantId::parse("0196f200-2000-7000-8000-000000000002")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant t2"))?;
    let rec_t1 = AnchoredFloorRecord {
        tenant_id: t1.clone(),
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
        state_digest: Sha512Digest::from_bytes([0x11; 64]),
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
    };
    let rec_t2 = AnchoredFloorRecord {
        tenant_id: t2.clone(),
        ..rec_t1.clone()
    };
    let rec_t1_conflict = AnchoredFloorRecord {
        state_digest: Sha512Digest::from_bytes([0x22; 64]),
        ..rec_t1.clone()
    };
    let policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_expected_anchor_id(anchor_id)
        .with_checkpoint_trust_binding(1, 1)
        .with_key_set_epoch_range(1, 2)
        .with_min_signing_key_set_epoch(1);
    let verifier = AnchorVerifier::new_pinned(policy, &epoch_keys, &DeterministicAnchorCrypto)?;
    let store = Arc::new(InMemorySigningEpochFloorStore::new());

    // 1. Cross-tenant ack (signed at epoch 2 for t2 when submitting t1) MUST fail with
    //    CoordinateMismatch and leave signing-epoch floors for BOTH t1 and t2 untouched.
    let mut client_xtenant = VerifiedFreshnessAnchorClient::with_os_rng(
        SpoofedAckTransport {
            anchor_id,
            ack_record: rec_t2,
            ack_signing_epoch: 2,
            sk2: &sk2,
        },
        verifier,
        Arc::clone(&store) as Arc<dyn SigningEpochFloorStore>,
        1,
        1,
        1,
    )?;
    assert_eq!(
        client_xtenant.acknowledge_record(rec_t1.clone()),
        Err(TrustAnchorError::CoordinateMismatch)
    );
    let scope_t1 = SigningEpochFloorScope {
        anchor_id,
        tenant_id: t1.clone(),
        trust_root_id: 1,
        role_id: 1,
    };
    let scope_t2 = SigningEpochFloorScope {
        anchor_id,
        tenant_id: t2,
        trust_root_id: 1,
        role_id: 1,
    };
    assert_eq!(store.load_min_signing_epoch(&scope_t1)?, None);
    assert_eq!(store.load_min_signing_epoch(&scope_t2)?, None);

    // 2. Conflicting-digest ack for t1 signed at epoch 2 MUST fail with Conflict and leave t1's
    //    signing-epoch floor untouched.
    let mut client_conflict = VerifiedFreshnessAnchorClient::with_os_rng(
        SpoofedAckTransport {
            anchor_id,
            ack_record: rec_t1_conflict,
            ack_signing_epoch: 2,
            sk2: &sk2,
        },
        verifier,
        Arc::clone(&store) as Arc<dyn SigningEpochFloorStore>,
        1,
        1,
        1,
    )?;
    assert_eq!(
        client_conflict.acknowledge_record(rec_t1.clone()),
        Err(TrustAnchorError::Conflict { sequence: 1 })
    );
    assert_eq!(store.load_min_signing_epoch(&scope_t1)?, None);

    // 3. Matching committed ack DOES ratchet t1's signing-epoch floor to 2.
    let mut client_ok = VerifiedFreshnessAnchorClient::with_os_rng(
        SpoofedAckTransport {
            anchor_id,
            ack_record: rec_t1.clone(),
            ack_signing_epoch: 2,
            sk2: &sk2,
        },
        verifier,
        Arc::clone(&store) as Arc<dyn SigningEpochFloorStore>,
        1,
        1,
        1,
    )?;
    let ack = client_ok.acknowledge_record(rec_t1)?;
    assert_eq!(ack.tenant_id(), &t1);
    assert_eq!(store.load_min_signing_epoch(&scope_t1)?, Some(2));
    Ok(())
}

#[test]
fn client_rejects_foreign_trust_coordinates_under_consistent_chain_only_policy()
-> Result<(), TrustAnchorError> {
    struct ForeignCoordTransport<'a> {
        anchor_id: AnchorId,
        record: AnchoredFloorRecord,
        signing_epoch: u64,
        sk2: &'a [munio_custody::sign::SigningComponentKey],
        append_calls: Arc<AtomicUsize>,
    }

    impl AnchorTransport for ForeignCoordTransport<'_> {
        fn append_checkpoint(
            &mut self,
            record: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            self.append_calls.fetch_add(1, Ordering::Relaxed);
            let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
            let digest = record
                .checkpoint_digest()
                .map_err(AnchorTransportError::Protocol)?;
            let coordinate = crate::model::CheckpointCoordinate {
                tenant_id: record.tenant_id,
                trust_root_id: record.trust_root_id,
                role_id: record.role_id,
                sequence: record.sequence,
            };
            let subject = crate::codec::encode_ack_subject(
                self.anchor_id,
                &coordinate,
                record.key_set_epoch,
                self.signing_epoch,
                &digest,
            )
            .map_err(AnchorTransportError::Protocol)?;
            let envelope = munio_custody::sign::sign_cosignature_envelope(
                SignatureDomain::FreshnessAnchor,
                suite,
                &subject,
                self.sk2,
                &DeterministicAnchorCrypto,
            )
            .map_err(|_| AnchorTransportError::Protocol(TrustAnchorError::SigningFailed))?;
            Ok(SignedAnchorAck {
                anchor_id: self.anchor_id,
                coordinate,
                key_set_epoch: record.key_set_epoch,
                signing_key_set_epoch: self.signing_epoch,
                checkpoint_digest: digest,
                envelope,
            })
        }

        fn read_fresh_head(
            &self,
            tenant_id: &TenantId,
            nonce: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
            let digest = self
                .record
                .checkpoint_digest()
                .map_err(AnchorTransportError::Protocol)?;
            let payload = AnchorHeadPayload::Anchored {
                anchor_id: self.anchor_id,
                tenant_id: tenant_id.clone(),
                trust_root_id: self.record.trust_root_id,
                role_id: self.record.role_id,
                latest_sequence: self.record.sequence,
                earliest_retained_sequence: self.record.sequence,
                earliest_retained_checkpoint_digest: digest,
                retired_head_digest: GENESIS_PREV_DIGEST,
                latest_floors: self.record.floors,
                latest_key_set_epoch: self.record.key_set_epoch,
                signing_key_set_epoch: self.signing_epoch,
                latest_state_digest: self.record.state_digest,
                latest_checkpoint_digest: digest,
                nonce,
            };
            let subject = crate::codec::encode_fresh_head_subject(&payload)
                .map_err(AnchorTransportError::Protocol)?;
            let envelope = munio_custody::sign::sign_cosignature_envelope(
                SignatureDomain::FreshnessAnchor,
                suite,
                &subject,
                self.sk2,
                &DeterministicAnchorCrypto,
            )
            .map_err(|_| AnchorTransportError::Protocol(TrustAnchorError::SigningFailed))?;
            Ok(SignedFreshHead { payload, envelope })
        }

        fn replay_from(
            &self,
            _: &TenantId,
            _: u64,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(Vec::new())
        }

        fn replay_range(
            &self,
            _: &TenantId,
            _: u64,
            _: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(Vec::new())
        }

        fn lookup_by_digest(
            &self,
            _: &TenantId,
            _: &Sha512Digest,
        ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(None)
        }

        fn read_rollover_marker(
            &self,
            _: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            Ok(None)
        }
    }

    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "foreign-coord-gov");
    let (_sk1, pk1) = DeterministicAnchorCrypto::keypair_for_suite(suite, "foreign-coord-e1");
    let (sk2, pk2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "foreign-coord-e2");
    let epoch_keys = vec![EpochTrustedKeys::new(1, pk1), EpochTrustedKeys::new(2, pk2)];
    let anchor_id = AnchorId::from_bytes([0x52; 32])?;
    let tenant = TenantId::parse("0196f200-3000-7000-8000-000000000003")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant"))?;
    let d1 = Sha512Digest::from_bytes([0x33; 64]);
    let policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_expected_anchor_id(anchor_id)
        .with_checkpoint_trust_policy(CheckpointTrustPolicy::ConsistentChainOnly)
        .with_key_set_epoch_range(1, 2)
        .with_min_signing_key_set_epoch(1);
    let verifier = AnchorVerifier::new_pinned(policy, &epoch_keys, &DeterministicAnchorCrypto)?;
    let store = Arc::new(InMemorySigningEpochFloorStore::new());
    let scope = SigningEpochFloorScope {
        anchor_id,
        tenant_id: tenant.clone(),
        trust_root_id: 1,
        role_id: 1,
    };

    for (foreign_root, foreign_role) in [(2u64, 1u64), (1u64, 2u64), (2u64, 2u64)] {
        let append_calls = Arc::new(AtomicUsize::new(0));
        let foreign_rec = AnchoredFloorRecord {
            tenant_id: tenant.clone(),
            trust_root_id: foreign_root,
            role_id: foreign_role,
            sequence: 1,
            floors: FloorVector {
                trust_floor: 1,
                revocation_epoch: 0,
                profile_epoch: 0,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: d1,
            prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        };
        let mut client = VerifiedFreshnessAnchorClient::with_os_rng(
            ForeignCoordTransport {
                anchor_id,
                record: foreign_rec.clone(),
                signing_epoch: 2,
                sk2: &sk2,
                append_calls: Arc::clone(&append_calls),
            },
            verifier,
            Arc::clone(&store) as Arc<dyn SigningEpochFloorStore>,
            1,
            1,
            1,
        )?;
        assert_eq!(
            client.latest_anchor(&tenant),
            Err(TrustAnchorError::CoordinateMismatch)
        );
        assert_eq!(
            acknowledge_checkpoint(
                &mut client,
                FloorCheckpoint {
                    tenant_id: tenant.clone(),
                    epoch: 2,
                    state_digest: Sha512Digest::from_bytes([0x44; 64]),
                }
            ),
            Err(TrustAnchorError::CoordinateMismatch)
        );
        assert_eq!(
            client.acknowledge_record(foreign_rec.clone()),
            Err(TrustAnchorError::CoordinateMismatch)
        );
        let mut foreign_bad_epoch = foreign_rec;
        foreign_bad_epoch.key_set_epoch = 99;
        assert_eq!(
            client.acknowledge_record(foreign_bad_epoch),
            Err(TrustAnchorError::CoordinateMismatch),
            "client trust-coordinate binding must fail closed before candidate-policy validation"
        );
        assert_eq!(
            client.evaluate_restore_admission_live(&tenant, &tenant, 1, &d1, 0)?,
            RestoreDecision::Refused
        );
        assert_eq!(
            append_calls.load(Ordering::Relaxed),
            0,
            "foreign-coordinate acknowledge_record must reject before transport append"
        );
        let foreign_scope = SigningEpochFloorScope {
            anchor_id,
            tenant_id: tenant.clone(),
            trust_root_id: foreign_root,
            role_id: foreign_role,
        };
        assert_eq!(
            store.load_min_signing_epoch(&foreign_scope)?,
            None,
            "foreign-coordinate rejection must not mutate foreign signing-epoch floor scope"
        );
    }

    assert_eq!(
        store.load_min_signing_epoch(&scope)?,
        None,
        "foreign-coordinate heads and records must not ratchet client signing-epoch floor"
    );

    // Matching (1, 1) record succeeds even when policy approves an epoch (1) different from the
    // client's default checkpoint key_set_epoch (2), and ratchets the client signing-epoch floor.
    let matching_rec = AnchoredFloorRecord {
        tenant_id: tenant.clone(),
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
        state_digest: d1,
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
    };
    let ok_append_calls = Arc::new(AtomicUsize::new(0));
    let mut client_ok = VerifiedFreshnessAnchorClient::with_os_rng(
        ForeignCoordTransport {
            anchor_id,
            record: matching_rec.clone(),
            signing_epoch: 2,
            sk2: &sk2,
            append_calls: Arc::clone(&ok_append_calls),
        },
        verifier,
        Arc::clone(&store) as Arc<dyn SigningEpochFloorStore>,
        1,
        1,
        2,
    )?;
    let ack = client_ok.acknowledge_record(matching_rec)?;
    assert_eq!(ack.trust_root_id(), 1);
    assert_eq!(ack.role_id(), 1);
    assert_eq!(ok_append_calls.load(Ordering::Relaxed), 1);
    assert_eq!(store.load_min_signing_epoch(&scope)?, Some(2));
    assert_eq!(
        client_ok
            .latest_anchor(&tenant)?
            .map(|c| c.checkpoint().epoch),
        Some(1)
    );

    // Boundary checks on FloorCheckpoint::epoch and InMemorySigningEpochFloorStore invariants.
    assert_eq!(
        acknowledge_checkpoint(
            &mut client_ok,
            FloorCheckpoint {
                tenant_id: tenant.clone(),
                epoch: 0,
                state_digest: d1,
            }
        ),
        Err(TrustAnchorError::InvalidInput(
            "checkpoint epoch must be >= 1"
        ))
    );
    assert_eq!(
        acknowledge_checkpoint(
            &mut client_ok,
            FloorCheckpoint {
                tenant_id: tenant.clone(),
                epoch: u64::MAX,
                state_digest: d1,
            }
        ),
        Err(TrustAnchorError::EpochExhausted)
    );
    assert!(matches!(
        store.ratchet_min_signing_epoch(&scope, 1),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    let pin_scope = crate::AnchorPinScope {
        trust_root_id: 1,
        role_id: 1,
    };
    let other_anchor_id = AnchorId::from_bytes([0x53; 32])?;
    assert_eq!(store.load_pinned_anchor_id(&pin_scope)?, None);
    store.pin_or_verify_anchor_id(&pin_scope, anchor_id)?;
    store.pin_or_verify_anchor_id(&pin_scope, anchor_id)?;
    assert_eq!(
        store.pin_or_verify_anchor_id(&pin_scope, other_anchor_id),
        Err(TrustAnchorError::CoordinateMismatch)
    );
    // Unpinned in-memory client observes pre-persisted conflicting pin and fails closed without
    // ratcheting the foreign anchor's signing epoch.
    let unpinned_policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_checkpoint_trust_policy(CheckpointTrustPolicy::ConsistentChainOnly)
        .with_key_set_epoch_range(1, 2)
        .with_min_signing_key_set_epoch(1);
    let unpinned_verifier =
        AnchorVerifier::new_unchecked(unpinned_policy, &epoch_keys, &DeterministicAnchorCrypto);
    let mut unpinned_client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
        ForeignCoordTransport {
            anchor_id: other_anchor_id,
            record: AnchoredFloorRecord {
                tenant_id: tenant.clone(),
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
                state_digest: d1,
                prev_checkpoint_digest: GENESIS_PREV_DIGEST,
            },
            signing_epoch: 2,
            sk2: &sk2,
            append_calls: Arc::new(AtomicUsize::new(0)),
        },
        unpinned_verifier,
        OsRngNonceProvider,
        1,
        1,
        1,
    )?;
    unpinned_client.signing_epoch_floor_store =
        Arc::clone(&store) as Arc<dyn SigningEpochFloorStore>;
    assert_eq!(
        unpinned_client.latest_anchor(&tenant),
        Err(TrustAnchorError::CoordinateMismatch)
    );
    assert_eq!(
        store.load_min_signing_epoch(&SigningEpochFloorScope {
            anchor_id: other_anchor_id,
            tenant_id: tenant,
            trust_root_id: 1,
            role_id: 1,
        })?,
        None
    );
    Ok(())
}

#[cfg(feature = "bootstrap-first-use-discovery")]
#[test]
fn first_use_discovery_anchor_pin_persists_across_restart_and_blocks_substitution()
-> Result<(), TrustAnchorError> {
    struct StaticHeadTransport<'a> {
        anchor_id: AnchorId,
        record: AnchoredFloorRecord,
        signing_epoch: u64,
        sk1: &'a [munio_custody::sign::SigningComponentKey],
        sk2: &'a [munio_custody::sign::SigningComponentKey],
    }

    impl AnchorTransport for StaticHeadTransport<'_> {
        fn append_checkpoint(
            &mut self,
            _: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            Err(AnchorTransportError::Unavailable(String::from("unused")))
        }

        fn read_fresh_head(
            &self,
            tenant_id: &TenantId,
            nonce: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
            let digest = self
                .record
                .checkpoint_digest()
                .map_err(AnchorTransportError::Protocol)?;
            let payload = AnchorHeadPayload::Anchored {
                anchor_id: self.anchor_id,
                tenant_id: tenant_id.clone(),
                trust_root_id: self.record.trust_root_id,
                role_id: self.record.role_id,
                latest_sequence: self.record.sequence,
                earliest_retained_sequence: self.record.sequence,
                earliest_retained_checkpoint_digest: digest,
                retired_head_digest: GENESIS_PREV_DIGEST,
                latest_floors: self.record.floors,
                latest_key_set_epoch: self.record.key_set_epoch,
                signing_key_set_epoch: self.signing_epoch,
                latest_state_digest: self.record.state_digest,
                latest_checkpoint_digest: digest,
                nonce,
            };
            let subject = crate::codec::encode_fresh_head_subject(&payload)
                .map_err(AnchorTransportError::Protocol)?;
            let sk = if self.signing_epoch == 1 {
                self.sk1
            } else {
                self.sk2
            };
            let envelope = munio_custody::sign::sign_cosignature_envelope(
                SignatureDomain::FreshnessAnchor,
                suite,
                &subject,
                sk,
                &DeterministicAnchorCrypto,
            )
            .map_err(|_| AnchorTransportError::Protocol(TrustAnchorError::SigningFailed))?;
            Ok(SignedFreshHead { payload, envelope })
        }

        fn replay_from(
            &self,
            _: &TenantId,
            _: u64,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(Vec::new())
        }

        fn replay_range(
            &self,
            _: &TenantId,
            _: u64,
            _: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(Vec::new())
        }

        fn lookup_by_digest(
            &self,
            _: &TenantId,
            _: &Sha512Digest,
        ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(None)
        }

        fn read_rollover_marker(
            &self,
            _: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            Ok(None)
        }
    }

    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "tofu-pin-gov");
    let (sk1, pk1) = DeterministicAnchorCrypto::keypair_for_suite(suite, "tofu-pin-e1");
    let (sk2, pk2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "tofu-pin-e2");
    let epoch_keys = vec![EpochTrustedKeys::new(1, pk1), EpochTrustedKeys::new(2, pk2)];
    let anchor_a = AnchorId::from_bytes([0x6a; 32])?;
    let anchor_b = AnchorId::from_bytes([0x6b; 32])?;
    let tenant = TenantId::parse("0196f200-4000-7000-8000-000000000004")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant"))?;
    let d1 = Sha512Digest::from_bytes([0x55; 64]);
    let rec = AnchoredFloorRecord {
        tenant_id: tenant.clone(),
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
        state_digest: d1,
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
    };
    let policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_checkpoint_trust_binding(1, 1)
        .with_key_set_epoch_range(1, 2);
    let verifier = AnchorVerifier::new_allow_first_use_discovery(
        policy,
        &epoch_keys,
        &DeterministicAnchorCrypto,
    )?;
    let store = Arc::new(InMemorySigningEpochFloorStore::new());
    let pin_scope = crate::AnchorPinScope {
        trust_root_id: 1,
        role_id: 1,
    };

    // 1. First-use discovery client observes anchor_a at epoch 2, persisting the anchor pin and
    //    signing-epoch floor, then shuts down.
    {
        let client1 = VerifiedFreshnessAnchorClient::with_os_rng_allow_first_use_discovery(
            StaticHeadTransport {
                anchor_id: anchor_a,
                record: rec.clone(),
                signing_epoch: 2,
                sk1: &sk1,
                sk2: &sk2,
            },
            verifier,
            Arc::clone(&store) as Arc<dyn SigningEpochFloorStore>,
            1,
            1,
            1,
        )?;
        assert_eq!(
            client1
                .latest_anchor(&tenant)?
                .map(|c| c.checkpoint().epoch),
            Some(1)
        );
    }
    assert_eq!(store.load_pinned_anchor_id(&pin_scope)?, Some(anchor_a));
    // Re-pinning same anchor succeeds; conflicting pin fails closed with CoordinateMismatch.
    store.pin_or_verify_anchor_id(&pin_scope, anchor_a)?;
    assert_eq!(
        store.pin_or_verify_anchor_id(&pin_scope, anchor_b),
        Err(TrustAnchorError::CoordinateMismatch)
    );

    // 2. Restarted first-use client sharing the same durable store MUST reject anchor_b
    //    (even when signed with the same shared keys at epoch 2).
    let client_b = VerifiedFreshnessAnchorClient::new_allow_first_use_discovery(
        StaticHeadTransport {
            anchor_id: anchor_b,
            record: rec.clone(),
            signing_epoch: 2,
            sk1: &sk1,
            sk2: &sk2,
        },
        verifier,
        OsRngNonceProvider,
        Arc::clone(&store) as Arc<dyn SigningEpochFloorStore>,
        1,
        1,
        1,
    )?;
    assert_eq!(
        client_b.latest_anchor(&tenant),
        Err(TrustAnchorError::CoordinateMismatch)
    );
    assert_eq!(
        client_b.evaluate_restore_admission_live(&tenant, &tenant, 1, &d1, 0)?,
        RestoreDecision::Refused
    );

    // 3. Restarted client against anchor_a rejects regressed epoch 1 and accepts epoch 2.
    let client_a_regressed = VerifiedFreshnessAnchorClient::with_os_rng_allow_first_use_discovery(
        StaticHeadTransport {
            anchor_id: anchor_a,
            record: rec.clone(),
            signing_epoch: 1,
            sk1: &sk1,
            sk2: &sk2,
        },
        verifier,
        Arc::clone(&store) as Arc<dyn SigningEpochFloorStore>,
        1,
        1,
        1,
    )?;
    assert!(matches!(
        client_a_regressed.latest_anchor(&tenant),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    let client_a_ok = VerifiedFreshnessAnchorClient::with_os_rng_allow_first_use_discovery(
        StaticHeadTransport {
            anchor_id: anchor_a,
            record: rec,
            signing_epoch: 2,
            sk1: &sk1,
            sk2: &sk2,
        },
        verifier,
        Arc::clone(&store) as Arc<dyn SigningEpochFloorStore>,
        1,
        1,
        1,
    )?;
    assert_eq!(
        client_a_ok
            .latest_anchor(&tenant)?
            .map(|c| c.checkpoint().epoch),
        Some(1)
    );

    // 4. Concurrent/pre-populated pin race: a client constructed before the store was pinned still
    //    rejects a conflicting anchor_id during admit_anchor_and_signing_epoch.
    let race_store = Arc::new(InMemorySigningEpochFloorStore::new());
    let client_race = VerifiedFreshnessAnchorClient::with_os_rng_allow_first_use_discovery(
        StaticHeadTransport {
            anchor_id: anchor_b,
            record: AnchoredFloorRecord {
                tenant_id: tenant.clone(),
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
                state_digest: d1,
                prev_checkpoint_digest: GENESIS_PREV_DIGEST,
            },
            signing_epoch: 2,
            sk1: &sk1,
            sk2: &sk2,
        },
        verifier,
        Arc::clone(&race_store) as Arc<dyn SigningEpochFloorStore>,
        1,
        1,
        1,
    )?;
    race_store.pin_or_verify_anchor_id(&pin_scope, anchor_a)?;
    assert_eq!(
        client_race.latest_anchor(&tenant),
        Err(TrustAnchorError::CoordinateMismatch)
    );
    Ok(())
}

#[test]
fn coordinator_signing_epoch_floor_scopes_isolate_anchor_trust_root_and_role()
-> Result<(), TrustAnchorError> {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "coord-scope-gov");
    let (sk1, pk1) = DeterministicAnchorCrypto::keypair_for_suite(suite, "coord-scope-e1");
    let (sk2, pk2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "coord-scope-e2");
    let (sk3, pk3) = DeterministicAnchorCrypto::keypair_for_suite(suite, "coord-scope-e3");
    let sk1 = Arc::new(sk1);
    let sk2 = Arc::new(sk2);
    let sk3 = Arc::new(sk3);
    let epoch_keys = [
        EpochTrustedKeys::new(1, pk1),
        EpochTrustedKeys::new(2, pk2),
        EpochTrustedKeys::new(3, pk3),
    ];
    let anchor_a = AnchorId::from_bytes([0x81; 32])?;
    let anchor_b = AnchorId::from_bytes([0x82; 32])?;
    let tenant = sample_tenant()?;

    fn sign_empty_keyed(
        suite: SignatureSuite,
        sk: &[munio_custody::sign::SigningComponentKey],
        anchor_id: AnchorId,
        tenant_id: &TenantId,
        nonce: AnchorNonce,
        signing_epoch: u64,
    ) -> Result<SignedFreshHead, AnchorTransportError> {
        let payload = AnchorHeadPayload::Empty {
            anchor_id,
            tenant_id: tenant_id.clone(),
            nonce,
            signing_key_set_epoch: signing_epoch,
        };
        let subj = crate::codec::encode_fresh_head_subject(&payload)
            .map_err(AnchorTransportError::Protocol)?;
        let envelope = munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            suite,
            &subj,
            sk,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| AnchorTransportError::Protocol(TrustAnchorError::SigningFailed))?;
        Ok(SignedFreshHead { payload, envelope })
    }

    let sign_ack = |anchor_id: AnchorId,
                    rec: &AnchoredFloorRecord,
                    signing_epoch: u64|
     -> Result<SignedAnchorAck, AnchorTransportError> {
        let sk: &[munio_custody::sign::SigningComponentKey] = match signing_epoch {
            1 => &sk1,
            2 => &sk2,
            _ => &sk3,
        };
        let digest = rec
            .checkpoint_digest()
            .map_err(AnchorTransportError::Protocol)?;
        let subj = crate::codec::encode_ack_subject(
            anchor_id,
            &rec.coordinate(),
            rec.key_set_epoch,
            signing_epoch,
            &digest,
        )
        .map_err(AnchorTransportError::Protocol)?;
        let envelope = munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            suite,
            &subj,
            sk,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| AnchorTransportError::Protocol(TrustAnchorError::SigningFailed))?;
        Ok(SignedAnchorAck {
            anchor_id,
            coordinate: rec.coordinate(),
            key_set_epoch: rec.key_set_epoch,
            signing_key_set_epoch: signing_epoch,
            checkpoint_digest: digest,
            envelope,
        })
    };

    let make_rec = |trust_root_id: u64, role_id: u64, key_set_epoch: u64| AnchoredFloorRecord {
        tenant_id: tenant.clone(),
        trust_root_id,
        role_id,
        sequence: 1,
        floors: FloorVector {
            trust_floor: 1,
            revocation_epoch: 1,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        key_set_epoch,
        state_digest: Sha512Digest::from_bytes([0x41; 64]),
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
    };

    let mut store = InMemoryIntentStore::default();

    // 1. Advance `(anchor_a, tenant, trust_root=1, role=1)` to signing epoch 3.
    let rec_11 = make_rec(1, 1, 1);
    let ack_11 = sign_ack(anchor_a, &rec_11, 3).map_err(|_| TrustAnchorError::SigningFailed)?;
    let sk3_clone = Arc::clone(&sk3);
    let mut tr_a3 = ScriptedTransport::with_head_fn(
        move |t_id, nonce| sign_empty_keyed(suite, &sk3_clone, anchor_a, t_id, nonce, 3),
        move || Ok(ack_11.clone()),
    );
    let v_a_11 = AnchorVerifier::new(
        AnchorCryptoPolicy::default_hybrid_genesis()
            .with_governance_keys(&gov)
            .with_expected_anchor_id(anchor_a)
            .with_checkpoint_trust_binding(1, 1)
            .with_key_set_epoch_range(1, 3)
            .with_min_signing_key_set_epoch(1),
        &epoch_keys,
        &DeterministicAnchorCrypto,
    );
    let mut coord_a11 = AnchorFirstCoordinator::with_os_rng(&mut tr_a3, v_a_11)?;
    assert_eq!(
        coord_a11.advance_floor(&mut store, rec_11.clone()),
        Ok(AdvanceOutcome::Committed)
    );
    let scope_a_11 = SigningEpochFloorScope {
        anchor_id: anchor_a,
        tenant_id: tenant.clone(),
        trust_root_id: 1,
        role_id: 1,
    };
    assert_eq!(store.signing_epoch_floors.get(&scope_a_11), Some(&3));

    // 2. Same `(anchor_a, tenant, trust_root=1, role=1)` rejects regressed epoch 2.
    let sk2_reg = Arc::clone(&sk2);
    let mut tr_a2 = ScriptedTransport::with_head_fn(
        move |t_id, nonce| sign_empty_keyed(suite, &sk2_reg, anchor_a, t_id, nonce, 2),
        || Err(AnchorTransportError::Unavailable(String::from("unused"))),
    );
    let mut coord_a11_reg = AnchorFirstCoordinator::with_os_rng(&mut tr_a2, v_a_11)?;
    assert_eq!(
        coord_a11_reg.evaluate_restore_admission_live(
            &mut store,
            &tenant,
            &tenant,
            1,
            &rec_11.checkpoint_digest()?,
            1,
        ),
        Ok(RestoreDecision::Refused)
    );

    // 3. Different trust_root_id (2, 1), different role_id (1, 2), different anchor_id (anchor_b),
    //    and ConsistentChainOnly (0, 0) are isolated and accept epoch 2 cleanly.
    for (aid, policy, expected_tr, expected_role) in [
        (
            anchor_a,
            AnchorCryptoPolicy::default_hybrid_genesis()
                .with_governance_keys(&gov)
                .with_expected_anchor_id(anchor_a)
                .with_checkpoint_trust_binding(2, 1)
                .with_key_set_epoch_range(1, 3)
                .with_min_signing_key_set_epoch(1),
            2u64,
            1u64,
        ),
        (
            anchor_a,
            AnchorCryptoPolicy::default_hybrid_genesis()
                .with_governance_keys(&gov)
                .with_expected_anchor_id(anchor_a)
                .with_checkpoint_trust_binding(1, 2)
                .with_key_set_epoch_range(1, 3)
                .with_min_signing_key_set_epoch(1),
            1u64,
            2u64,
        ),
        (
            anchor_b,
            AnchorCryptoPolicy::default_hybrid_genesis()
                .with_governance_keys(&gov)
                .with_expected_anchor_id(anchor_b)
                .with_checkpoint_trust_binding(1, 1)
                .with_key_set_epoch_range(1, 3)
                .with_min_signing_key_set_epoch(1),
            1u64,
            1u64,
        ),
        (
            anchor_a,
            AnchorCryptoPolicy::default_hybrid_genesis()
                .with_governance_keys(&gov)
                .with_expected_anchor_id(anchor_a)
                .with_checkpoint_trust_policy(CheckpointTrustPolicy::ConsistentChainOnly)
                .with_key_set_epoch_range(1, 3)
                .with_min_signing_key_set_epoch(1),
            0u64,
            0u64,
        ),
    ] {
        let sk2_iso = Arc::clone(&sk2);
        let mut tr_iso = ScriptedTransport::with_head_fn(
            move |t_id, nonce| sign_empty_keyed(suite, &sk2_iso, aid, t_id, nonce, 2),
            || Err(AnchorTransportError::Unavailable(String::from("unused"))),
        );
        let verifier_iso = AnchorVerifier::new(policy, &epoch_keys, &DeterministicAnchorCrypto);
        let mut coord_iso = AnchorFirstCoordinator::with_os_rng(&mut tr_iso, verifier_iso)?;
        // Empty head -> RestoreDecision::Refused (not error) while ratcheting isolated scope to 2.
        assert_eq!(
            coord_iso.evaluate_restore_admission_live(
                &mut store,
                &tenant,
                &tenant,
                1,
                &rec_11.checkpoint_digest()?,
                1,
            ),
            Ok(RestoreDecision::Refused)
        );
        let iso_scope = SigningEpochFloorScope {
            anchor_id: aid,
            tenant_id: tenant.clone(),
            trust_root_id: expected_tr,
            role_id: expected_role,
        };
        assert_eq!(store.signing_epoch_floors.get(&iso_scope), Some(&2));
    }
    assert_eq!(store.signing_epoch_floors.get(&scope_a_11), Some(&3));
    Ok(())
}

#[cfg(feature = "bootstrap-first-use-discovery")]
#[test]
fn coordinator_first_use_discovery_persists_anchor_pin_across_restarts()
-> Result<(), TrustAnchorError> {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "coord-tofu-gov");
    let (sk1, pk1) = DeterministicAnchorCrypto::keypair_for_suite(suite, "coord-tofu-e1");
    let (sk2, pk2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "coord-tofu-e2");
    let sk1 = Arc::new(sk1);
    let sk2 = Arc::new(sk2);
    let epoch_keys = [EpochTrustedKeys::new(1, pk1), EpochTrustedKeys::new(2, pk2)];
    let anchor_a = AnchorId::from_bytes([0x91; 32])?;
    let anchor_b = AnchorId::from_bytes([0x92; 32])?;
    let tenant = sample_tenant()?;

    let rec1 = AnchoredFloorRecord {
        tenant_id: tenant.clone(),
        trust_root_id: 5,
        role_id: 2,
        sequence: 1,
        floors: FloorVector {
            trust_floor: 1,
            revocation_epoch: 1,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        key_set_epoch: 1,
        state_digest: Sha512Digest::from_bytes([0x51; 64]),
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
    };
    let d1 = rec1.checkpoint_digest()?;
    let rec2 = AnchoredFloorRecord {
        tenant_id: tenant.clone(),
        trust_root_id: 5,
        role_id: 2,
        sequence: 2,
        floors: FloorVector {
            trust_floor: 2,
            revocation_epoch: 2,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        key_set_epoch: 2,
        state_digest: Sha512Digest::from_bytes([0x52; 64]),
        prev_checkpoint_digest: d1,
    };
    let d2 = rec2.checkpoint_digest()?;

    fn sign_head_empty_keyed(
        suite: SignatureSuite,
        sk: &[munio_custody::sign::SigningComponentKey],
        anchor_id: AnchorId,
        tenant_id: &TenantId,
        nonce: AnchorNonce,
        epoch: u64,
    ) -> Result<SignedFreshHead, AnchorTransportError> {
        let payload = AnchorHeadPayload::Empty {
            anchor_id,
            tenant_id: tenant_id.clone(),
            nonce,
            signing_key_set_epoch: epoch,
        };
        let subj = crate::codec::encode_fresh_head_subject(&payload)
            .map_err(AnchorTransportError::Protocol)?;
        let envelope = munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            suite,
            &subj,
            sk,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| AnchorTransportError::Protocol(TrustAnchorError::SigningFailed))?;
        Ok(SignedFreshHead { payload, envelope })
    }

    fn sign_head_anchored_keyed(
        suite: SignatureSuite,
        sk: &[munio_custody::sign::SigningComponentKey],
        anchor_id: AnchorId,
        rec: &AnchoredFloorRecord,
        digest: Sha512Digest,
        nonce: AnchorNonce,
        epoch: u64,
    ) -> Result<SignedFreshHead, AnchorTransportError> {
        let payload = AnchorHeadPayload::Anchored {
            anchor_id,
            tenant_id: rec.tenant_id.clone(),
            nonce,
            trust_root_id: rec.trust_root_id,
            role_id: rec.role_id,
            latest_sequence: rec.sequence,
            latest_floors: rec.floors,
            latest_key_set_epoch: rec.key_set_epoch,
            signing_key_set_epoch: epoch,
            latest_state_digest: rec.state_digest,
            latest_checkpoint_digest: digest,
            earliest_retained_sequence: 1,
            earliest_retained_checkpoint_digest: digest,
            retired_head_digest: GENESIS_PREV_DIGEST,
        };
        let subj = crate::codec::encode_fresh_head_subject(&payload)
            .map_err(AnchorTransportError::Protocol)?;
        let envelope = munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            suite,
            &subj,
            sk,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| AnchorTransportError::Protocol(TrustAnchorError::SigningFailed))?;
        Ok(SignedFreshHead { payload, envelope })
    }

    let sign_ack = |anchor_id: AnchorId,
                    rec: &AnchoredFloorRecord,
                    digest: Sha512Digest,
                    epoch: u64|
     -> Result<SignedAnchorAck, AnchorTransportError> {
        let sk: &[munio_custody::sign::SigningComponentKey] = if epoch == 1 { &sk1 } else { &sk2 };
        let subj = crate::codec::encode_ack_subject(
            anchor_id,
            &rec.coordinate(),
            rec.key_set_epoch,
            epoch,
            &digest,
        )
        .map_err(AnchorTransportError::Protocol)?;
        let envelope = munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            suite,
            &subj,
            sk,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| AnchorTransportError::Protocol(TrustAnchorError::SigningFailed))?;
        Ok(SignedAnchorAck {
            anchor_id,
            coordinate: rec.coordinate(),
            key_set_epoch: rec.key_set_epoch,
            signing_key_set_epoch: epoch,
            checkpoint_digest: digest,
            envelope,
        })
    };

    let sign_entry = |anchor_id: AnchorId,
                      rec: &AnchoredFloorRecord,
                      digest: Sha512Digest|
     -> Result<SignedCheckpointEntry, TrustAnchorError> {
        let sk: &[munio_custody::sign::SigningComponentKey] =
            if rec.key_set_epoch == 1 { &sk1 } else { &sk2 };
        let subj = crate::codec::encode_checkpoint_subject(anchor_id, rec)?;
        let envelope = munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            suite,
            &subj,
            sk,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)?;
        Ok(SignedCheckpointEntry {
            anchor_id,
            record: rec.clone(),
            checkpoint_digest: digest,
            envelope,
        })
    };

    let policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_checkpoint_trust_binding(5, 2)
        .with_key_set_epoch_range(1, 2)
        .with_min_signing_key_set_epoch(1);
    let verifier = AnchorVerifier::new(policy, &epoch_keys, &DeterministicAnchorCrypto);
    let pin_scope = AnchorPinScope {
        trust_root_id: 5,
        role_id: 2,
    };

    // 1. First coordinator discovers anchor_a on first advance and persists pin in local store.
    let mut store = InMemoryIntentStore::default();
    let ack1_a = sign_ack(anchor_a, &rec1, d1, 1).map_err(|_| TrustAnchorError::SigningFailed)?;
    {
        let sk1_c = Arc::clone(&sk1);
        let mut tr1 = ScriptedTransport::with_head_fn(
            move |t_id, nonce| sign_head_empty_keyed(suite, &sk1_c, anchor_a, t_id, nonce, 1),
            move || Ok(ack1_a.clone()),
        );
        let mut coord1 =
            AnchorFirstCoordinator::with_os_rng_allow_first_use_discovery(&mut tr1, verifier);
        assert_eq!(
            coord1.advance_floor(&mut store, rec1.clone()),
            Ok(AdvanceOutcome::Committed)
        );
    }
    assert_eq!(store.pinned_anchors.get(&pin_scope), Some(&anchor_a));

    // 2. Restarted discovery coordinator sharing the SAME store rejects anchor_b on both
    //    `advance_floor` AND `evaluate_restore_admission_live`, without modifying the pin or
    //    ratcheting anchor_b's signing-epoch floor.
    {
        let ack2_b =
            sign_ack(anchor_b, &rec2, d2, 2).map_err(|_| TrustAnchorError::SigningFailed)?;
        let entry1_b = sign_entry(anchor_b, &rec1, d1)?;
        let sk2_c = Arc::clone(&sk2);
        let rec1_c = rec1.clone();
        let mut tr_b = ScriptedTransport::with_head_fn(
            move |_t_id, nonce| {
                sign_head_anchored_keyed(suite, &sk2_c, anchor_b, &rec1_c, d1, nonce, 2)
            },
            move || Ok(ack2_b.clone()),
        )
        .with_replay(move || Ok(vec![entry1_b.clone()]));
        let mut coord_b = AnchorFirstCoordinator::new_allow_first_use_discovery(
            &mut tr_b,
            verifier,
            OsRngNonceProvider,
        );
        assert_eq!(
            coord_b.advance_floor(&mut store, rec2.clone()),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::CoordinateMismatch
            ))
        );
        assert_eq!(
            coord_b.evaluate_restore_admission_live(&mut store, &tenant, &tenant, 1, &d1, 1),
            Ok(RestoreDecision::Refused)
        );
        let scope_b = SigningEpochFloorScope {
            anchor_id: anchor_b,
            tenant_id: tenant.clone(),
            trust_root_id: 5,
            role_id: 2,
        };
        assert_eq!(store.signing_epoch_floors.get(&scope_b), None);
        assert_eq!(store.pinned_anchors.get(&pin_scope), Some(&anchor_a));
    }

    // 3. Restarted discovery coordinator against anchor_a succeeds on advance_floor and
    //    evaluate_restore_admission_live.
    {
        let ack2_a =
            sign_ack(anchor_a, &rec2, d2, 2).map_err(|_| TrustAnchorError::SigningFailed)?;
        let entry1_a = sign_entry(anchor_a, &rec1, d1)?;
        let sk2_c = Arc::clone(&sk2);
        let rec1_c = rec1.clone();
        let mut tr_a = ScriptedTransport::with_head_fn(
            move |_t_id, nonce| {
                sign_head_anchored_keyed(suite, &sk2_c, anchor_a, &rec1_c, d1, nonce, 2)
            },
            move || Ok(ack2_a.clone()),
        )
        .with_replay(move || Ok(vec![entry1_a.clone()]));
        let mut coord_a =
            AnchorFirstCoordinator::with_os_rng_allow_first_use_discovery(&mut tr_a, verifier);
        assert_eq!(
            coord_a.evaluate_restore_admission_live(&mut store, &tenant, &tenant, 1, &d1, 1),
            Ok(RestoreDecision::Admit)
        );
        assert_eq!(
            coord_a.advance_floor(&mut store, rec2.clone()),
            Ok(AdvanceOutcome::Committed)
        );
    }

    // 4. LocalStore failures on `load_pinned_anchor_id` and `pin_or_verify_anchor_id` propagate
    //    cleanly as CoordinatorError::LocalStore on unpinned coordinators.
    let mut err_store = InMemoryIntentStore {
        fail_on_pin_read: true,
        ..Default::default()
    };
    {
        let ack1_a =
            sign_ack(anchor_a, &rec1, d1, 1).map_err(|_| TrustAnchorError::SigningFailed)?;
        let sk1_c = Arc::clone(&sk1);
        let mut tr_err = ScriptedTransport::with_head_fn(
            move |t_id, nonce| sign_head_empty_keyed(suite, &sk1_c, anchor_a, t_id, nonce, 1),
            move || Ok(ack1_a.clone()),
        );
        let mut coord_err =
            AnchorFirstCoordinator::with_os_rng_allow_first_use_discovery(&mut tr_err, verifier);
        assert_eq!(
            coord_err.advance_floor(&mut err_store, rec1.clone()),
            Err(CoordinatorError::LocalStore("anchor pin read failed"))
        );
        assert_eq!(
            coord_err.evaluate_restore_admission_live(
                &mut err_store,
                &tenant,
                &tenant,
                1,
                &rec1.state_digest,
                1,
            ),
            Err(CoordinatorError::LocalStore("anchor pin read failed"))
        );

        err_store.fail_on_pin_read = false;
        err_store.fail_on_pin_write = true;
        assert_eq!(
            coord_err.advance_floor(&mut err_store, rec1.clone()),
            Err(CoordinatorError::LocalStore("anchor pin write failed"))
        );
        assert_eq!(
            coord_err.evaluate_restore_admission_live(
                &mut err_store,
                &tenant,
                &tenant,
                1,
                &rec1.state_digest,
                1,
            ),
            Err(CoordinatorError::LocalStore("anchor pin write failed"))
        );
    }

    // 5. Concurrent/pre-populated pin race: coordinator constructed before the store was pinned
    //    still rejects conflicting anchor_b.
    let mut race_store = InMemoryIntentStore::default();
    let ack1_b = sign_ack(anchor_b, &rec1, d1, 1).map_err(|_| TrustAnchorError::SigningFailed)?;
    let sk1_c = Arc::clone(&sk1);
    let mut tr_race = ScriptedTransport::with_head_fn(
        move |t_id, nonce| sign_head_empty_keyed(suite, &sk1_c, anchor_b, t_id, nonce, 1),
        move || Ok(ack1_b.clone()),
    );
    let mut coord_race =
        AnchorFirstCoordinator::with_os_rng_allow_first_use_discovery(&mut tr_race, verifier);
    race_store.pinned_anchors.insert(pin_scope, anchor_a);
    assert_eq!(
        coord_race.advance_floor(&mut race_store, rec1),
        Err(CoordinatorError::Anchor(
            TrustAnchorError::CoordinateMismatch
        ))
    );
    Ok(())
}

#[test]
fn transport_client_skips_redundant_ratchet_writes_and_maps_post_ack_store_errors_to_outcome_uncertain()
-> Result<(), TrustAnchorError> {
    use std::sync::Mutex;
    use std::sync::atomic::AtomicBool;

    struct InstrumentedFloorStore {
        floors: Mutex<BTreeMap<SigningEpochFloorScope, u64>>,
        pins: Mutex<BTreeMap<AnchorPinScope, AnchorId>>,
        ratchet_calls: AtomicUsize,
        fail_load: AtomicBool,
        fail_ratchet: AtomicBool,
    }
    impl InstrumentedFloorStore {
        fn new() -> Self {
            Self {
                floors: Mutex::new(BTreeMap::new()),
                pins: Mutex::new(BTreeMap::new()),
                ratchet_calls: AtomicUsize::new(0),
                fail_load: AtomicBool::new(false),
                fail_ratchet: AtomicBool::new(false),
            }
        }
    }
    impl SigningEpochFloorStore for InstrumentedFloorStore {
        fn load_min_signing_epoch(
            &self,
            scope: &SigningEpochFloorScope,
        ) -> Result<Option<u64>, TrustAnchorError> {
            if self.fail_load.load(Ordering::Relaxed) {
                return Err(TrustAnchorError::Io(String::from(
                    "injected floor read fail",
                )));
            }
            let guard = self
                .floors
                .lock()
                .map_err(|_| TrustAnchorError::Io(String::from("poison")))?;
            Ok(guard.get(scope).copied())
        }
        fn ratchet_min_signing_epoch(
            &self,
            scope: &SigningEpochFloorScope,
            min_epoch: u64,
        ) -> Result<(), TrustAnchorError> {
            self.ratchet_calls.fetch_add(1, Ordering::Relaxed);
            if self.fail_ratchet.load(Ordering::Relaxed) {
                return Err(TrustAnchorError::Io(String::from(
                    "injected floor ratchet fail",
                )));
            }
            let mut guard = self
                .floors
                .lock()
                .map_err(|_| TrustAnchorError::Io(String::from("poison")))?;
            let next = guard.get(scope).copied().unwrap_or(0).max(min_epoch);
            guard.insert(scope.clone(), next);
            Ok(())
        }
        fn load_pinned_anchor_id(
            &self,
            scope: &AnchorPinScope,
        ) -> Result<Option<AnchorId>, TrustAnchorError> {
            let guard = self
                .pins
                .lock()
                .map_err(|_| TrustAnchorError::Io(String::from("poison")))?;
            Ok(guard.get(scope).copied())
        }
        fn pin_or_verify_anchor_id(
            &self,
            scope: &AnchorPinScope,
            anchor_id: AnchorId,
        ) -> Result<(), TrustAnchorError> {
            let mut guard = self
                .pins
                .lock()
                .map_err(|_| TrustAnchorError::Io(String::from("poison")))?;
            if let Some(&existing) = guard.get(scope) {
                if existing != anchor_id {
                    return Err(TrustAnchorError::CoordinateMismatch);
                }
                return Ok(());
            }
            guard.insert(*scope, anchor_id);
            Ok(())
        }
    }

    struct DynamicAckTransport<'a> {
        anchor_id: AnchorId,
        record: AnchoredFloorRecord,
        head_epoch: Arc<AtomicU64>,
        ack_epoch: Arc<AtomicU64>,
        sk1: &'a [munio_custody::sign::SigningComponentKey],
        sk2: &'a [munio_custody::sign::SigningComponentKey],
        sk3: &'a [munio_custody::sign::SigningComponentKey],
    }
    impl AnchorTransport for DynamicAckTransport<'_> {
        fn read_fresh_head(
            &self,
            tenant_id: &TenantId,
            nonce: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            let epoch = self.head_epoch.load(Ordering::Relaxed);
            let sk = match epoch {
                1 => self.sk1,
                2 => self.sk2,
                _ => self.sk3,
            };
            let digest = self
                .record
                .checkpoint_digest()
                .map_err(AnchorTransportError::Protocol)?;
            let payload = AnchorHeadPayload::Anchored {
                anchor_id: self.anchor_id,
                tenant_id: tenant_id.clone(),
                nonce,
                trust_root_id: self.record.trust_root_id,
                role_id: self.record.role_id,
                latest_sequence: self.record.sequence,
                latest_floors: self.record.floors,
                latest_key_set_epoch: self.record.key_set_epoch,
                signing_key_set_epoch: epoch,
                latest_state_digest: self.record.state_digest,
                latest_checkpoint_digest: digest,
                earliest_retained_sequence: 1,
                earliest_retained_checkpoint_digest: digest,
                retired_head_digest: GENESIS_PREV_DIGEST,
            };
            let subj = crate::codec::encode_fresh_head_subject(&payload)
                .map_err(AnchorTransportError::Protocol)?;
            let envelope = munio_custody::sign::sign_cosignature_envelope(
                SignatureDomain::FreshnessAnchor,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                &subj,
                sk,
                &DeterministicAnchorCrypto,
            )
            .map_err(|_| AnchorTransportError::Protocol(TrustAnchorError::SigningFailed))?;
            Ok(SignedFreshHead { payload, envelope })
        }

        fn append_checkpoint(
            &mut self,
            record: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            let epoch = self.ack_epoch.load(Ordering::Relaxed);
            let sk = match epoch {
                1 => self.sk1,
                2 => self.sk2,
                _ => self.sk3,
            };
            let digest = record
                .checkpoint_digest()
                .map_err(AnchorTransportError::Protocol)?;
            let subj = crate::codec::encode_ack_subject(
                self.anchor_id,
                &record.coordinate(),
                record.key_set_epoch,
                epoch,
                &digest,
            )
            .map_err(AnchorTransportError::Protocol)?;
            let envelope = munio_custody::sign::sign_cosignature_envelope(
                SignatureDomain::FreshnessAnchor,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                &subj,
                sk,
                &DeterministicAnchorCrypto,
            )
            .map_err(|_| AnchorTransportError::Protocol(TrustAnchorError::SigningFailed))?;
            Ok(SignedAnchorAck {
                anchor_id: self.anchor_id,
                coordinate: record.coordinate(),
                key_set_epoch: record.key_set_epoch,
                signing_key_set_epoch: epoch,
                checkpoint_digest: digest,
                envelope,
            })
        }

        fn replay_from(
            &self,
            _tenant_id: &TenantId,
            _from_sequence_inclusive: u64,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(Vec::new())
        }

        fn replay_range(
            &self,
            _tenant_id: &TenantId,
            _from_sequence_inclusive: u64,
            _max_entries: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(Vec::new())
        }

        fn lookup_by_digest(
            &self,
            _tenant_id: &TenantId,
            _checkpoint_digest: &Sha512Digest,
        ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(None)
        }

        fn read_rollover_marker(
            &self,
            _tenant_id: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            Ok(None)
        }
    }

    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "tr-ratchet-gov");
    let (sk1, pk1) = DeterministicAnchorCrypto::keypair_for_suite(suite, "tr-ratchet-e1");
    let (sk2, pk2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "tr-ratchet-e2");
    let (sk3, pk3) = DeterministicAnchorCrypto::keypair_for_suite(suite, "tr-ratchet-e3");
    let epoch_keys = [
        EpochTrustedKeys::new(1, pk1),
        EpochTrustedKeys::new(2, pk2),
        EpochTrustedKeys::new(3, pk3),
    ];
    let anchor_id = AnchorId::from_bytes([0x99; 32])?;
    let tenant = sample_tenant()?;
    let rec = AnchoredFloorRecord {
        tenant_id: tenant.clone(),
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
        state_digest: Sha512Digest::from_bytes([0x66; 64]),
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
    };

    let policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_expected_anchor_id(anchor_id)
        .with_checkpoint_trust_binding(1, 1)
        .with_key_set_epoch_range(1, 3)
        .with_min_signing_key_set_epoch(1);
    let verifier = AnchorVerifier::new(policy, &epoch_keys, &DeterministicAnchorCrypto);
    let store = Arc::new(InstrumentedFloorStore::new());
    let head_epoch = Arc::new(AtomicU64::new(2));
    let ack_epoch = Arc::new(AtomicU64::new(2));

    let mut client = VerifiedFreshnessAnchorClient::with_os_rng(
        DynamicAckTransport {
            anchor_id,
            record: rec.clone(),
            head_epoch: Arc::clone(&head_epoch),
            ack_epoch: Arc::clone(&ack_epoch),
            sk1: &sk1,
            sk2: &sk2,
            sk3: &sk3,
        },
        verifier,
        Arc::clone(&store) as Arc<dyn SigningEpochFloorStore>,
        1,
        1,
        1,
    )?;

    // 1. Every admission (first read, same-epoch read, same-epoch ack) performs an atomic
    //    compare-and-ratchet against the durable store.
    assert_eq!(
        client.latest_anchor(&tenant)?.map(|c| c.checkpoint().epoch),
        Some(1)
    );
    assert_eq!(store.ratchet_calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        client.latest_anchor(&tenant)?.map(|c| c.checkpoint().epoch),
        Some(1)
    );
    assert_eq!(store.ratchet_calls.load(Ordering::Relaxed), 2);
    let _ack = client.acknowledge_record(rec.clone())?;
    assert_eq!(store.ratchet_calls.load(Ordering::Relaxed), 3);

    // 2. Genuine signing-epoch regression on ack (epoch 1 < persisted floor 2) STILL fails with
    //    VerificationFailed (never downgraded to OutcomeUncertain).
    ack_epoch.store(1, Ordering::Relaxed);
    assert!(matches!(
        client.acknowledge_record(rec.clone()),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    // 3. Post-ack store read failure (`load_min_signing_epoch`) maps to `OutcomeUncertain` so
    //    callers know the authority already committed the checkpoint.
    ack_epoch.store(2, Ordering::Relaxed);
    store.fail_load.store(true, Ordering::Relaxed);
    assert!(matches!(
        client.acknowledge_record(rec.clone()),
        Err(TrustAnchorError::OutcomeUncertain(_))
    ));
    store.fail_load.store(false, Ordering::Relaxed);

    // 4. Post-ack store ratchet write failure (`ratchet_min_signing_epoch` when advancing 2 -> 3)
    //    also maps to `OutcomeUncertain` (NOT `Io`), and succeeds once store recovers.
    ack_epoch.store(3, Ordering::Relaxed);
    store.fail_ratchet.store(true, Ordering::Relaxed);
    assert!(matches!(
        client.acknowledge_record(rec.clone()),
        Err(TrustAnchorError::OutcomeUncertain(_))
    ));
    assert_eq!(store.ratchet_calls.load(Ordering::Relaxed), 4);
    store.fail_ratchet.store(false, Ordering::Relaxed);
    let _ack3 = client.acknowledge_record(rec.clone())?;
    assert_eq!(store.ratchet_calls.load(Ordering::Relaxed), 5);
    // Repeated ack at epoch 3 also invokes the atomic compare-and-ratchet.
    let _ack3_again = client.acknowledge_record(rec)?;
    assert_eq!(store.ratchet_calls.load(Ordering::Relaxed), 6);
    Ok(())
}

#[test]
fn coordinator_anchor_pin_mismatch_rejects_before_ratcheting_signing_epoch()
-> Result<(), TrustAnchorError> {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "coord-pin-precheck-gov");
    let (_sk1, pk1) = DeterministicAnchorCrypto::keypair_for_suite(suite, "coord-pin-precheck-e1");
    let (sk2, pk2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "coord-pin-precheck-e2");
    let epoch_keys = [EpochTrustedKeys::new(1, pk1), EpochTrustedKeys::new(2, pk2)];
    let anchor_a = AnchorId::from_bytes([0xa1; 32])?;
    let anchor_b = AnchorId::from_bytes([0xb2; 32])?;
    let tenant = sample_tenant()?;
    let rec = AnchoredFloorRecord {
        tenant_id: tenant.clone(),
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
        state_digest: Sha512Digest::from_bytes([0x77; 64]),
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
    };
    let d1 = rec.checkpoint_digest()?;
    let sk2_arc = Arc::new(sk2);
    let sk2_head = Arc::clone(&sk2_arc);
    let rec_ack = rec.clone();
    let mut tr = ScriptedTransport::with_head_fn(
        move |t_id, nonce| {
            let payload = AnchorHeadPayload::Empty {
                anchor_id: anchor_b,
                tenant_id: t_id.clone(),
                nonce,
                signing_key_set_epoch: 2,
            };
            let subj = crate::codec::encode_fresh_head_subject(&payload)
                .map_err(AnchorTransportError::Protocol)?;
            let envelope = munio_custody::sign::sign_cosignature_envelope(
                SignatureDomain::FreshnessAnchor,
                suite,
                &subj,
                &sk2_head,
                &DeterministicAnchorCrypto,
            )
            .map_err(|_| AnchorTransportError::Protocol(TrustAnchorError::SigningFailed))?;
            Ok(SignedFreshHead { payload, envelope })
        },
        move || {
            let subj = crate::codec::encode_ack_subject(
                anchor_b,
                &rec_ack.coordinate(),
                rec_ack.key_set_epoch,
                2,
                &d1,
            )
            .map_err(AnchorTransportError::Protocol)?;
            let envelope = munio_custody::sign::sign_cosignature_envelope(
                SignatureDomain::FreshnessAnchor,
                suite,
                &subj,
                &sk2_arc,
                &DeterministicAnchorCrypto,
            )
            .map_err(|_| AnchorTransportError::Protocol(TrustAnchorError::SigningFailed))?;
            Ok(SignedAnchorAck {
                anchor_id: anchor_b,
                coordinate: rec_ack.coordinate(),
                key_set_epoch: rec_ack.key_set_epoch,
                signing_key_set_epoch: 2,
                checkpoint_digest: d1,
                envelope,
            })
        },
    );

    let unpinned_policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_checkpoint_trust_binding(1, 1)
        .with_key_set_epoch_range(1, 2)
        .with_min_signing_key_set_epoch(1);
    let verifier = AnchorVerifier::new(unpinned_policy, &epoch_keys, &DeterministicAnchorCrypto);
    let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
        &mut tr,
        verifier,
        SeqNonce(AtomicU64::new(1)),
    );

    let pin_scope = AnchorPinScope {
        trust_root_id: 1,
        role_id: 1,
    };
    let scope_b = SigningEpochFloorScope {
        anchor_id: anchor_b,
        tenant_id: tenant,
        trust_root_id: 1,
        role_id: 1,
    };
    let mut local = InMemoryIntentStore::default();
    local.pinned_anchors.insert(pin_scope, anchor_a);

    assert_eq!(
        coord.advance_floor(&mut local, rec),
        Err(CoordinatorError::Anchor(
            TrustAnchorError::CoordinateMismatch
        ))
    );
    assert_eq!(
        local.signing_epoch_floors.get(&scope_b),
        None,
        "conflicting anchor_b must be rejected before ratcheting its signing-epoch floor"
    );
    assert_eq!(coord.pinned_anchor_id, None);
    assert_eq!(local.pinned_anchors.get(&pin_scope), Some(&anchor_a));
    Ok(())
}

#[test]
fn in_memory_signing_epoch_floor_store_ratchet_is_idempotent_and_rejects_regression()
-> Result<(), TrustAnchorError> {
    let store = InMemorySigningEpochFloorStore::new();
    let scope = SigningEpochFloorScope {
        anchor_id: AnchorId::from_bytes([0xc3; 32])?,
        tenant_id: sample_tenant()?,
        trust_root_id: 1,
        role_id: 1,
    };
    assert_eq!(store.load_min_signing_epoch(&scope)?, None);
    store.ratchet_min_signing_epoch(&scope, 2)?;
    assert_eq!(store.load_min_signing_epoch(&scope)?, Some(2));
    // Re-ratcheting at the exact same persisted epoch MUST remain idempotent (Ok(())).
    store.ratchet_min_signing_epoch(&scope, 2)?;
    assert_eq!(store.load_min_signing_epoch(&scope)?, Some(2));
    // Advancing to a higher epoch succeeds.
    store.ratchet_min_signing_epoch(&scope, 3)?;
    assert_eq!(store.load_min_signing_epoch(&scope)?, Some(3));
    // Regressing below the persisted floor fails closed with VerificationFailed.
    assert!(matches!(
        store.ratchet_min_signing_epoch(&scope, 2),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert_eq!(store.load_min_signing_epoch(&scope)?, Some(3));
    Ok(())
}

#[test]
fn anchor_verifier_public_methods_enforce_and_ratchet_signing_epoch_floor_and_anchor_pin()
-> Result<(), TrustAnchorError> {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "av-floor-gov");
    let (sk3, pk3) = DeterministicAnchorCrypto::keypair_for_suite(suite, "av-floor-e3");
    let (sk4, pk4) = DeterministicAnchorCrypto::keypair_for_suite(suite, "av-floor-e4");
    let (sk5, pk5) = DeterministicAnchorCrypto::keypair_for_suite(suite, "av-floor-e5");
    let epoch_keys = vec![
        EpochTrustedKeys::new(3, pk3),
        EpochTrustedKeys::new(4, pk4),
        EpochTrustedKeys::new(5, pk5),
    ];
    let anchor_a = AnchorId::from_bytes([0xaa; 32])?;
    let anchor_b = AnchorId::from_bytes([0xbb; 32])?;
    let tenant = sample_tenant()?;
    let pin_scope = AnchorPinScope {
        trust_root_id: 7,
        role_id: 3,
    };
    let wrong_pin_scope = AnchorPinScope {
        trust_root_id: 7,
        role_id: 4,
    };

    let policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_expected_anchor_id(anchor_a)
        .with_checkpoint_trust_binding(7, 3)
        .with_key_set_epoch_range(3, 5)
        .with_min_signing_key_set_epoch(3);
    let verifier = AnchorVerifier::new_pinned(policy, &epoch_keys, &DeterministicAnchorCrypto)?;

    let rec = AnchoredFloorRecord {
        tenant_id: tenant.clone(),
        trust_root_id: 7,
        role_id: 3,
        sequence: 1,
        floors: FloorVector {
            trust_floor: 1,
            revocation_epoch: 1,
            profile_epoch: 1,
            recovery_generation: 0,
        },
        key_set_epoch: 3,
        state_digest: Sha512Digest::from_bytes([0x31; 64]),
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
    };
    let digest = rec.checkpoint_digest()?;

    let sign_head = |anchor_id: AnchorId,
                     nonce: AnchorNonce,
                     signing_epoch: u64,
                     empty: bool,
                     sk: &[munio_custody::sign::SigningComponentKey]|
     -> Result<SignedFreshHead, TrustAnchorError> {
        let payload = if empty {
            AnchorHeadPayload::Empty {
                anchor_id,
                tenant_id: tenant.clone(),
                nonce,
                signing_key_set_epoch: signing_epoch,
            }
        } else {
            AnchorHeadPayload::Anchored {
                anchor_id,
                tenant_id: tenant.clone(),
                trust_root_id: 7,
                role_id: 3,
                latest_sequence: 1,
                latest_floors: rec.floors,
                latest_key_set_epoch: 3,
                latest_state_digest: rec.state_digest,
                latest_checkpoint_digest: digest,
                earliest_retained_sequence: 1,
                earliest_retained_checkpoint_digest: digest,
                retired_head_digest: GENESIS_PREV_DIGEST,
                nonce,
                signing_key_set_epoch: signing_epoch,
            }
        };
        let subj = crate::codec::encode_fresh_head_subject(&payload)?;
        let envelope = munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            suite,
            &subj,
            sk,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)?;
        Ok(SignedFreshHead { payload, envelope })
    };

    let sign_ack = |anchor_id: AnchorId,
                    signing_epoch: u64,
                    sk: &[munio_custody::sign::SigningComponentKey]|
     -> Result<SignedAnchorAck, TrustAnchorError> {
        let coord = rec.coordinate();
        let subj = crate::codec::encode_ack_subject(
            anchor_id,
            &coord,
            rec.key_set_epoch,
            signing_epoch,
            &digest,
        )?;
        let envelope = munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            suite,
            &subj,
            sk,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)?;
        Ok(SignedAnchorAck {
            anchor_id,
            coordinate: coord,
            key_set_epoch: rec.key_set_epoch,
            signing_key_set_epoch: signing_epoch,
            checkpoint_digest: digest,
            envelope,
        })
    };

    let sign_rollover = |anchor_id: AnchorId,
                         signing_epoch: u64,
                         sk: &[munio_custody::sign::SigningComponentKey]|
     -> Result<SignedRolloverMarker, TrustAnchorError> {
        let payload = crate::model::RolloverMarkerPayload {
            anchor_id,
            tenant_id: tenant.clone(),
            signing_key_set_epoch: signing_epoch,
            first_retained_sequence: 2,
            retired_head_digest: digest,
            retired_head_floors: rec.floors,
            retired_head_trust_root_id: 7,
            retired_head_role_id: 3,
            retired_head_key_set_epoch: 3,
        };
        let subj = crate::codec::encode_rollover_subject(&payload)?;
        let envelope = munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            suite,
            &subj,
            sk,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)?;
        Ok(SignedRolloverMarker { payload, envelope })
    };

    // 1. With persisted floor = 5, EVERY public fresh-artifact verifier method rejects epoch 3.
    let seeded_store = InMemorySigningEpochFloorStore::new();
    let scope_a = SigningEpochFloorScope {
        anchor_id: anchor_a,
        tenant_id: tenant.clone(),
        trust_root_id: 7,
        role_id: 3,
    };
    seeded_store.ratchet_min_signing_epoch(&scope_a, 5)?;
    let n1 = AnchorNonce::from_bytes([0x11; 32])?;
    let head3_anchored = sign_head(anchor_a, n1, 3, false, &sk3)?;
    let head3_empty = sign_head(anchor_a, n1, 3, true, &sk3)?;
    let ack3 = sign_ack(anchor_a, 3, &sk3)?;
    let rollover3 = sign_rollover(anchor_a, 3, &sk3)?;

    assert!(matches!(
        verifier.verify_fresh_head(
            &head3_anchored,
            issued(&tenant, n1),
            &pin_scope,
            &seeded_store
        ),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert!(matches!(
        verifier.verify_fresh_head(&head3_empty, issued(&tenant, n1), &pin_scope, &seeded_store),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert_eq!(
        verifier.to_anchor_read(
            Ok(head3_anchored.clone()),
            issued(&tenant, n1),
            &pin_scope,
            &seeded_store,
        ),
        AnchorRead::Unverifiable
    );
    assert_eq!(
        verifier.to_anchor_read(
            Ok(head3_empty),
            issued(&tenant, n1),
            &pin_scope,
            &seeded_store,
        ),
        AnchorRead::Unverifiable
    );
    let restored = munio_kernel::trust::RestoredFloorObservation::AssertedVerified {
        tenant_id: tenant.clone(),
        floors: rec.floors,
    };
    assert_eq!(
        verifier.evaluate_reconcile(
            issued(&tenant, n1),
            &pin_scope,
            &seeded_store,
            &restored,
            Ok(head3_anchored.clone()),
            &[],
            4,
        ),
        munio_kernel::trust::ReconcileOutcome::RecoveryRequired
    );
    let restore_input = RestoreAdmissionInput {
        challenge: issued(&tenant, n1),
        anchor_pin_scope: pin_scope,
        signing_epoch_floor_store: &seeded_store,
        backup_tenant: &tenant,
        backup_epoch: 1,
        backup_digest: &digest,
        local_epoch: 1,
        head_result: Ok(head3_anchored.clone()),
        replay_evidence: RestoreReplayEvidence::NotProvided,
    };
    assert!(format!("{restore_input:?}").contains("RestoreAdmissionInput"));
    assert_eq!(
        verifier.to_restore_anchor_read(restore_input),
        RestoreAnchorRead::Unverifiable
    );
    assert_eq!(
        verifier.evaluate_restore_admission(RestoreAdmissionInput {
            challenge: issued(&tenant, n1),
            anchor_pin_scope: pin_scope,
            signing_epoch_floor_store: &seeded_store,
            backup_tenant: &tenant,
            backup_epoch: 1,
            backup_digest: &digest,
            local_epoch: 1,
            head_result: Ok(head3_anchored),
            replay_evidence: RestoreReplayEvidence::NotProvided,
        }),
        RestoreDecision::Refused
    );
    assert!(matches!(
        verifier.verify_ack_with_anchor_id(&ack3, &seeded_store),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert!(matches!(
        verifier.verify_ack(&ack3, &seeded_store),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert!(matches!(
        verifier.verify_rollover_marker(&rollover3, &tenant, &seeded_store),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    // 2. Ratcheting from an empty store advances monotonically across heads, acks, and rollovers,
    //    always checking the current floor atomically (including equal-to-previously-read epochs)
    //    and never writing first-use pins on pinned verifiers or non-head artifacts.
    struct CountingFloorStore {
        inner: InMemorySigningEpochFloorStore,
        ratchet_calls: AtomicUsize,
        pin_calls: AtomicUsize,
    }
    impl SigningEpochFloorStore for CountingFloorStore {
        fn load_min_signing_epoch(
            &self,
            scope: &SigningEpochFloorScope,
        ) -> Result<Option<u64>, TrustAnchorError> {
            self.inner.load_min_signing_epoch(scope)
        }
        fn ratchet_min_signing_epoch(
            &self,
            scope: &SigningEpochFloorScope,
            min_signing_key_set_epoch: u64,
        ) -> Result<(), TrustAnchorError> {
            self.ratchet_calls.fetch_add(1, Ordering::SeqCst);
            self.inner
                .ratchet_min_signing_epoch(scope, min_signing_key_set_epoch)
        }
        fn load_pinned_anchor_id(
            &self,
            scope: &AnchorPinScope,
        ) -> Result<Option<AnchorId>, TrustAnchorError> {
            self.inner.load_pinned_anchor_id(scope)
        }
        fn pin_or_verify_anchor_id(
            &self,
            scope: &AnchorPinScope,
            anchor_id: AnchorId,
        ) -> Result<(), TrustAnchorError> {
            self.pin_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.pin_or_verify_anchor_id(scope, anchor_id)
        }
    }

    let live_store = CountingFloorStore {
        inner: InMemorySigningEpochFloorStore::new(),
        ratchet_calls: AtomicUsize::new(0),
        pin_calls: AtomicUsize::new(0),
    };
    let head4 = sign_head(anchor_a, n1, 4, false, &sk4)?;
    let _ = verifier.verify_fresh_head(&head4, issued(&tenant, n1), &pin_scope, &live_store)?;
    assert_eq!(live_store.load_min_signing_epoch(&scope_a)?, Some(4));
    assert_eq!(live_store.ratchet_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        live_store.pin_calls.load(Ordering::SeqCst),
        0,
        "pinned verifier must not invoke pin_or_verify_anchor_id"
    );
    // Re-verifying at the SAME epoch 4 still performs an atomic compare-and-ratchet check.
    let _ = verifier.verify_fresh_head(&head4, issued(&tenant, n1), &pin_scope, &live_store)?;
    assert_eq!(live_store.ratchet_calls.load(Ordering::SeqCst), 2);
    assert!(matches!(
        verifier.verify_ack(&ack3, &live_store),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    let ack5 = sign_ack(anchor_a, 5, &sk5)?;
    let _ = verifier.verify_ack(&ack5, &live_store)?;
    assert_eq!(live_store.load_min_signing_epoch(&scope_a)?, Some(5));
    assert_eq!(live_store.ratchet_calls.load(Ordering::SeqCst), 3);
    let rollover4 = sign_rollover(anchor_a, 4, &sk4)?;
    assert!(matches!(
        verifier.verify_rollover_marker(&rollover4, &tenant, &live_store),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    let rollover5 = sign_rollover(anchor_a, 5, &sk5)?;
    verifier.verify_rollover_marker(&rollover5, &tenant, &live_store)?;
    assert_eq!(live_store.ratchet_calls.load(Ordering::SeqCst), 4);

    // 3. Mismatched pin_scope against anchored head coordinates fails closed with CoordinateMismatch.
    let consistent_policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_expected_anchor_id(anchor_a)
        .with_checkpoint_trust_policy(CheckpointTrustPolicy::ConsistentChainOnly)
        .with_key_set_epoch_range(3, 5)
        .with_min_signing_key_set_epoch(3);
    let consistent_verifier =
        AnchorVerifier::new_pinned(consistent_policy, &epoch_keys, &DeterministicAnchorCrypto)?;
    let head5 = sign_head(anchor_a, n1, 5, false, &sk5)?;
    assert_eq!(
        consistent_verifier.verify_fresh_head(
            &head5,
            issued(&tenant, n1),
            &wrong_pin_scope,
            &live_store,
        ),
        Err(TrustAnchorError::CoordinateMismatch)
    );

    // 4. Persisted conflicting anchor pin fails closed with CoordinateMismatch across all fresh APIs.
    let conflict_store = InMemorySigningEpochFloorStore::new();
    conflict_store.pin_or_verify_anchor_id(&pin_scope, anchor_b)?;
    assert_eq!(
        verifier.verify_fresh_head(&head5, issued(&tenant, n1), &pin_scope, &conflict_store),
        Err(TrustAnchorError::CoordinateMismatch)
    );
    assert_eq!(
        verifier.verify_ack_with_anchor_id(&ack5, &conflict_store),
        Err(TrustAnchorError::CoordinateMismatch)
    );
    assert_eq!(
        verifier.verify_rollover_marker(&rollover5, &tenant, &conflict_store),
        Err(TrustAnchorError::CoordinateMismatch)
    );

    // 5. Unpinned verifier pins anchor_a on first admitted fresh head ONLY after signing-epoch
    //    admission succeeds, and rejects subsequent heads from anchor_b.
    let unpinned_policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_checkpoint_trust_binding(7, 3)
        .with_key_set_epoch_range(3, 5)
        .with_min_signing_key_set_epoch(3);
    let unpinned_verifier =
        AnchorVerifier::new(unpinned_policy, &epoch_keys, &DeterministicAnchorCrypto);
    let tofu_store = InMemorySigningEpochFloorStore::new();
    tofu_store.ratchet_min_signing_epoch(&scope_a, 5)?;
    // Unpinned verifier checking ack/rollover (non-head) must NOT persist a first-use pin.
    let _ = unpinned_verifier.verify_ack(&ack5, &tofu_store)?;
    unpinned_verifier.verify_rollover_marker(&rollover5, &tenant, &tofu_store)?;
    assert_eq!(
        tofu_store.load_pinned_anchor_id(&pin_scope)?,
        None,
        "ack and rollover verification must not persist first-use anchor pin"
    );
    let head3_again = sign_head(anchor_a, n1, 3, false, &sk3)?;
    assert!(matches!(
        unpinned_verifier.verify_fresh_head(
            &head3_again,
            issued(&tenant, n1),
            &pin_scope,
            &tofu_store
        ),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert_eq!(
        tofu_store.load_pinned_anchor_id(&pin_scope)?,
        None,
        "rejected fresh head must not persist first-use anchor pin"
    );
    let _ = unpinned_verifier.verify_fresh_head(
        &head5,
        issued(&tenant, n1),
        &pin_scope,
        &tofu_store,
    )?;
    assert_eq!(
        tofu_store.load_pinned_anchor_id(&pin_scope)?,
        Some(anchor_a)
    );
    let head5_b = sign_head(anchor_b, n1, 5, false, &sk5)?;
    assert_eq!(
        unpinned_verifier.verify_fresh_head(&head5_b, issued(&tenant, n1), &pin_scope, &tofu_store),
        Err(TrustAnchorError::CoordinateMismatch)
    );
    Ok(())
}

#[test]
fn signing_epoch_atomic_ratchet_rejects_interleaved_floor_advance_on_all_client_paths()
-> Result<(), TrustAnchorError> {
    use std::cell::Cell;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicBool;

    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "interleave-gov");
    let (sk4, pk4) = DeterministicAnchorCrypto::keypair_for_suite(suite, "interleave-e4");
    let (sk5, pk5) = DeterministicAnchorCrypto::keypair_for_suite(suite, "interleave-e5");
    let (sk6, pk6) = DeterministicAnchorCrypto::keypair_for_suite(suite, "interleave-e6");
    let epoch_keys = vec![
        EpochTrustedKeys {
            key_set_epoch: 4,
            trusted_keys: pk4,
        },
        EpochTrustedKeys {
            key_set_epoch: 5,
            trusted_keys: pk5,
        },
        EpochTrustedKeys {
            key_set_epoch: 6,
            trusted_keys: pk6,
        },
    ];
    let anchor_id = AnchorId::from_bytes([0x6a; 32])?;
    let tenant = TenantId::parse("01960000-0000-7000-8000-000000000990")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant"))?;
    let pin_scope = AnchorPinScope {
        trust_root_id: 7,
        role_id: 3,
    };
    let scope = SigningEpochFloorScope {
        anchor_id,
        tenant_id: tenant.clone(),
        trust_root_id: 7,
        role_id: 3,
    };
    let rec1 = AnchoredFloorRecord {
        tenant_id: tenant.clone(),
        trust_root_id: 7,
        role_id: 3,
        sequence: 1,
        floors: FloorVector {
            trust_floor: 1,
            revocation_epoch: 0,
            profile_epoch: 0,
            recovery_generation: 0,
        },
        key_set_epoch: 4,
        state_digest: Sha512Digest::from_bytes([0x41; 64]),
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
    };
    let d1 = rec1.checkpoint_digest()?;
    let rec2 = AnchoredFloorRecord {
        tenant_id: tenant.clone(),
        trust_root_id: 7,
        role_id: 3,
        sequence: 2,
        floors: FloorVector {
            trust_floor: 2,
            revocation_epoch: 0,
            profile_epoch: 0,
            recovery_generation: 0,
        },
        key_set_epoch: 5,
        state_digest: Sha512Digest::from_bytes([0x42; 64]),
        prev_checkpoint_digest: d1,
    };
    let d2 = rec2.checkpoint_digest()?;

    let sign_env = |sk: &[munio_custody::sign::SigningComponentKey], subject: &[u8]| {
        munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            suite,
            subject,
            sk,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)
    };
    let sign_head = |nonce: AnchorNonce,
                     signing_epoch: u64,
                     sk: &[munio_custody::sign::SigningComponentKey]|
     -> Result<SignedFreshHead, TrustAnchorError> {
        let payload = AnchorHeadPayload::Anchored {
            anchor_id,
            tenant_id: tenant.clone(),
            trust_root_id: 7,
            role_id: 3,
            latest_sequence: 1,
            latest_floors: rec1.floors,
            latest_key_set_epoch: rec1.key_set_epoch,
            latest_state_digest: rec1.state_digest,
            latest_checkpoint_digest: d1,
            earliest_retained_sequence: 1,
            earliest_retained_checkpoint_digest: d1,
            retired_head_digest: GENESIS_PREV_DIGEST,
            nonce,
            signing_key_set_epoch: signing_epoch,
        };
        let subj = crate::codec::encode_fresh_head_subject(&payload)?;
        let envelope = sign_env(sk, &subj)?;
        Ok(SignedFreshHead { payload, envelope })
    };
    let sign_ack = |record: &AnchoredFloorRecord,
                    digest: Sha512Digest,
                    signing_epoch: u64,
                    sk: &[munio_custody::sign::SigningComponentKey]|
     -> Result<SignedAnchorAck, TrustAnchorError> {
        let coord = record.coordinate();
        let subj = crate::codec::encode_ack_subject(
            anchor_id,
            &coord,
            record.key_set_epoch,
            signing_epoch,
            &digest,
        )?;
        let envelope = sign_env(sk, &subj)?;
        Ok(SignedAnchorAck {
            anchor_id,
            coordinate: coord,
            key_set_epoch: record.key_set_epoch,
            signing_key_set_epoch: signing_epoch,
            checkpoint_digest: digest,
            envelope,
        })
    };
    let sign_rollover = |signing_epoch: u64,
                         sk: &[munio_custody::sign::SigningComponentKey]|
     -> Result<SignedRolloverMarker, TrustAnchorError> {
        let payload = crate::model::RolloverMarkerPayload {
            anchor_id,
            tenant_id: tenant.clone(),
            signing_key_set_epoch: signing_epoch,
            first_retained_sequence: 2,
            retired_head_digest: d1,
            retired_head_floors: rec1.floors,
            retired_head_trust_root_id: 7,
            retired_head_role_id: 3,
            retired_head_key_set_epoch: rec1.key_set_epoch,
        };
        let subj = crate::codec::encode_rollover_subject(&payload)?;
        let envelope = sign_env(sk, &subj)?;
        Ok(SignedRolloverMarker { payload, envelope })
    };

    let policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_expected_anchor_id(anchor_id)
        .with_checkpoint_trust_binding(7, 3)
        .with_key_set_epoch_range(4, 6)
        .with_min_signing_key_set_epoch(4);
    let verifier = AnchorVerifier::new_pinned(policy, &epoch_keys, &DeterministicAnchorCrypto)?;

    // Deterministic interleaving SigningEpochFloorStore: raises the durable floor to `bump_to`
    // immediately after the initial `load_min_signing_epoch` read returns the pre-bump floor.
    struct InterleavingFloorStore {
        inner: InMemorySigningEpochFloorStore,
        bump_after_next_load: Mutex<Option<(SigningEpochFloorScope, u64)>>,
        fail_ratchet_io: AtomicBool,
    }
    impl InterleavingFloorStore {
        fn seeded(scope: &SigningEpochFloorScope, initial: u64) -> Result<Self, TrustAnchorError> {
            let inner = InMemorySigningEpochFloorStore::new();
            inner.ratchet_min_signing_epoch(scope, initial)?;
            Ok(Self {
                inner,
                bump_after_next_load: Mutex::new(None),
                fail_ratchet_io: AtomicBool::new(false),
            })
        }
        fn arm_bump(&self, scope: SigningEpochFloorScope, bump_to: u64) {
            if let Ok(mut guard) = self.bump_after_next_load.lock() {
                *guard = Some((scope, bump_to));
            }
        }
    }
    impl SigningEpochFloorStore for InterleavingFloorStore {
        fn load_min_signing_epoch(
            &self,
            s: &SigningEpochFloorScope,
        ) -> Result<Option<u64>, TrustAnchorError> {
            let observed = self.inner.load_min_signing_epoch(s)?;
            if let Ok(mut guard) = self.bump_after_next_load.lock()
                && let Some((target, bump_to)) = guard.take()
            {
                self.inner.ratchet_min_signing_epoch(&target, bump_to)?;
            }
            Ok(observed)
        }
        fn ratchet_min_signing_epoch(
            &self,
            s: &SigningEpochFloorScope,
            epoch: u64,
        ) -> Result<(), TrustAnchorError> {
            if self.fail_ratchet_io.load(Ordering::SeqCst) {
                return Err(TrustAnchorError::Io(String::from("injected durable error")));
            }
            self.inner.ratchet_min_signing_epoch(s, epoch)
        }
        fn load_pinned_anchor_id(
            &self,
            s: &AnchorPinScope,
        ) -> Result<Option<AnchorId>, TrustAnchorError> {
            self.inner.load_pinned_anchor_id(s)
        }
        fn pin_or_verify_anchor_id(
            &self,
            s: &AnchorPinScope,
            id: AnchorId,
        ) -> Result<(), TrustAnchorError> {
            self.inner.pin_or_verify_anchor_id(s, id)
        }
    }

    // 1. AnchorVerifier paths (verify_fresh_head, verify_ack, verify_rollover_marker):
    let n1 = AnchorNonce::from_bytes([0x1a; 32])?;
    let head4 = sign_head(n1, 4, &sk4)?;
    let head5 = sign_head(n1, 5, &sk5)?;
    let head6 = sign_head(n1, 6, &sk6)?;
    let ack4 = sign_ack(&rec1, d1, 4, &sk4)?;
    let ack5 = sign_ack(&rec1, d1, 5, &sk5)?;
    let ack6 = sign_ack(&rec1, d1, 6, &sk6)?;
    let rollover4 = sign_rollover(4, &sk4)?;
    let rollover5 = sign_rollover(5, &sk5)?;
    let rollover6 = sign_rollover(6, &sk6)?;

    let v_head_store = InterleavingFloorStore::seeded(&scope, 4)?;
    v_head_store.arm_bump(scope.clone(), 5);
    assert!(matches!(
        verifier.verify_fresh_head(
            &head4,
            IssuedAnchorChallenge::new_issued(tenant.clone(), n1),
            &pin_scope,
            &v_head_store,
        ),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    // Equal-to-current (5) and greater-than-current (6) remain valid; durable IO errors propagate.
    let _ = verifier.verify_fresh_head(
        &head5,
        IssuedAnchorChallenge::new_issued(tenant.clone(), n1),
        &pin_scope,
        &v_head_store,
    )?;
    let _ = verifier.verify_fresh_head(
        &head6,
        IssuedAnchorChallenge::new_issued(tenant.clone(), n1),
        &pin_scope,
        &v_head_store,
    )?;
    assert_eq!(v_head_store.load_min_signing_epoch(&scope)?, Some(6));
    v_head_store.fail_ratchet_io.store(true, Ordering::SeqCst);
    assert!(matches!(
        verifier.verify_fresh_head(
            &head6,
            IssuedAnchorChallenge::new_issued(tenant.clone(), n1),
            &pin_scope,
            &v_head_store,
        ),
        Err(TrustAnchorError::Io(_))
    ));

    let v_ack_store = InterleavingFloorStore::seeded(&scope, 4)?;
    v_ack_store.arm_bump(scope.clone(), 5);
    assert!(matches!(
        verifier.verify_ack(&ack4, &v_ack_store),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    let _ = verifier.verify_ack(&ack5, &v_ack_store)?;
    let _ = verifier.verify_ack(&ack6, &v_ack_store)?;
    assert_eq!(v_ack_store.load_min_signing_epoch(&scope)?, Some(6));

    let v_roll_store = InterleavingFloorStore::seeded(&scope, 4)?;
    v_roll_store.arm_bump(scope.clone(), 5);
    assert!(matches!(
        verifier.verify_rollover_marker(&rollover4, &tenant, &v_roll_store),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    verifier.verify_rollover_marker(&rollover5, &tenant, &v_roll_store)?;
    verifier.verify_rollover_marker(&rollover6, &tenant, &v_roll_store)?;
    assert_eq!(v_roll_store.load_min_signing_epoch(&scope)?, Some(6));

    // 2. VerifiedFreshnessAnchorClient paths (latest_anchor and acknowledge_record):
    struct FixedEpochTransport<'k> {
        head_epoch: u64,
        ack_epoch: u64,
        anchor_id: AnchorId,
        rec1: AnchoredFloorRecord,
        d1: Sha512Digest,
        d2: Sha512Digest,
        sk4: &'k [munio_custody::sign::SigningComponentKey],
        sk5: &'k [munio_custody::sign::SigningComponentKey],
        sk6: &'k [munio_custody::sign::SigningComponentKey],
    }
    impl FixedEpochTransport<'_> {
        fn sk(&self, epoch: u64) -> &[munio_custody::sign::SigningComponentKey] {
            match epoch {
                5 => self.sk5,
                6 => self.sk6,
                _ => self.sk4,
            }
        }
    }
    impl AnchorTransport for FixedEpochTransport<'_> {
        fn append_checkpoint(
            &mut self,
            record: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            let digest = if record.sequence == 2 {
                self.d2
            } else {
                self.d1
            };
            let epoch = self.ack_epoch;
            let coord = record.coordinate();
            let subj = crate::codec::encode_ack_subject(
                self.anchor_id,
                &coord,
                record.key_set_epoch,
                epoch,
                &digest,
            )
            .map_err(AnchorTransportError::Protocol)?;
            let envelope = munio_custody::sign::sign_cosignature_envelope(
                SignatureDomain::FreshnessAnchor,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                &subj,
                self.sk(epoch),
                &DeterministicAnchorCrypto,
            )
            .map_err(|_| AnchorTransportError::Protocol(TrustAnchorError::SigningFailed))?;
            Ok(SignedAnchorAck {
                anchor_id: self.anchor_id,
                coordinate: coord,
                key_set_epoch: record.key_set_epoch,
                signing_key_set_epoch: epoch,
                checkpoint_digest: digest,
                envelope,
            })
        }
        fn read_fresh_head(
            &self,
            tenant_id: &TenantId,
            nonce: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            let epoch = self.head_epoch;
            let payload = AnchorHeadPayload::Anchored {
                anchor_id: self.anchor_id,
                tenant_id: tenant_id.clone(),
                trust_root_id: 7,
                role_id: 3,
                latest_sequence: 1,
                latest_floors: self.rec1.floors,
                latest_key_set_epoch: self.rec1.key_set_epoch,
                latest_state_digest: self.rec1.state_digest,
                latest_checkpoint_digest: self.d1,
                earliest_retained_sequence: 1,
                earliest_retained_checkpoint_digest: self.d1,
                retired_head_digest: GENESIS_PREV_DIGEST,
                nonce,
                signing_key_set_epoch: epoch,
            };
            let subj = crate::codec::encode_fresh_head_subject(&payload)
                .map_err(AnchorTransportError::Protocol)?;
            let envelope = munio_custody::sign::sign_cosignature_envelope(
                SignatureDomain::FreshnessAnchor,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                &subj,
                self.sk(epoch),
                &DeterministicAnchorCrypto,
            )
            .map_err(|_| AnchorTransportError::Protocol(TrustAnchorError::SigningFailed))?;
            Ok(SignedFreshHead { payload, envelope })
        }
        fn lookup_by_digest(
            &self,
            _: &TenantId,
            _: &Sha512Digest,
        ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(None)
        }
        fn replay_from(
            &self,
            _: &TenantId,
            _: u64,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(Vec::new())
        }
        fn replay_range(
            &self,
            _: &TenantId,
            _: u64,
            _: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            let subj = crate::codec::encode_checkpoint_subject(self.anchor_id, &self.rec1)
                .map_err(AnchorTransportError::Protocol)?;
            let envelope = munio_custody::sign::sign_cosignature_envelope(
                SignatureDomain::FreshnessAnchor,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                &subj,
                self.sk(self.rec1.key_set_epoch),
                &DeterministicAnchorCrypto,
            )
            .map_err(|_| AnchorTransportError::Protocol(TrustAnchorError::SigningFailed))?;
            Ok(vec![SignedCheckpointEntry {
                anchor_id: self.anchor_id,
                record: self.rec1.clone(),
                checkpoint_digest: self.d1,
                envelope,
            }])
        }
        fn read_rollover_marker(
            &self,
            _: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            Ok(None)
        }
    }

    let c_store = Arc::new(InterleavingFloorStore::seeded(&scope, 4)?);
    let mut client = VerifiedFreshnessAnchorClient::with_os_rng(
        FixedEpochTransport {
            head_epoch: 4,
            ack_epoch: 4,
            anchor_id,
            rec1: rec1.clone(),
            d1,
            d2,
            sk4: &sk4,
            sk5: &sk5,
            sk6: &sk6,
        },
        verifier,
        Arc::clone(&c_store) as Arc<dyn SigningEpochFloorStore>,
        7,
        3,
        4,
    )?;
    c_store.arm_bump(scope.clone(), 5);
    assert!(matches!(
        client.latest_anchor(&tenant),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    client.transport.head_epoch = 5;
    assert_eq!(
        client.latest_anchor(&tenant)?.map(|c| c.checkpoint().epoch),
        Some(1)
    );
    client.transport.head_epoch = 6;
    assert_eq!(
        client.latest_anchor(&tenant)?.map(|c| c.checkpoint().epoch),
        Some(1)
    );
    assert_eq!(c_store.load_min_signing_epoch(&scope)?, Some(6));

    let c_ack_store = Arc::new(InterleavingFloorStore::seeded(&scope, 4)?);
    let mut ack_client = VerifiedFreshnessAnchorClient::with_os_rng(
        FixedEpochTransport {
            head_epoch: 4,
            ack_epoch: 4,
            anchor_id,
            rec1: rec1.clone(),
            d1,
            d2,
            sk4: &sk4,
            sk5: &sk5,
            sk6: &sk6,
        },
        verifier,
        Arc::clone(&c_ack_store) as Arc<dyn SigningEpochFloorStore>,
        7,
        3,
        4,
    )?;
    c_ack_store.arm_bump(scope.clone(), 5);
    // Interleaved floor advance on acknowledge_record must reject with VerificationFailed
    // (NOT admit and NOT downgrade to OutcomeUncertain).
    assert!(matches!(
        ack_client.acknowledge_record(rec1.clone()),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    ack_client.transport.ack_epoch = 5;
    let _ = ack_client.acknowledge_record(rec1.clone())?;
    ack_client.transport.ack_epoch = 6;
    let _ = ack_client.acknowledge_record(rec1.clone())?;
    assert_eq!(c_ack_store.load_min_signing_epoch(&scope)?, Some(6));
    c_ack_store.fail_ratchet_io.store(true, Ordering::SeqCst);
    assert!(matches!(
        ack_client.acknowledge_record(rec1.clone()),
        Err(TrustAnchorError::OutcomeUncertain(_))
    ));

    // 3. AnchorFirstCoordinator paths (advance_floor and evaluate_restore_admission_live):
    struct InterleavingIntentStore {
        inner: InMemoryIntentStore,
        bump_on_ratchet: Cell<Option<(usize, u64)>>,
        bump_scope: SigningEpochFloorScope,
    }
    impl InterleavingIntentStore {
        fn seeded(scope: SigningEpochFloorScope, initial: u64) -> Self {
            let mut inner = InMemoryIntentStore::default();
            inner.signing_epoch_floors.insert(scope.clone(), initial);
            Self {
                inner,
                bump_on_ratchet: Cell::new(None),
                bump_scope: scope,
            }
        }
    }
    impl LocalFloorIntentStore for InterleavingIntentStore {
        type Error = &'static str;
        fn current_floor(&self, t: &TenantId) -> Result<Option<FloorCheckpoint>, Self::Error> {
            self.inner.current_floor(t)
        }
        fn record_pending_intent(
            &mut self,
            r: &AnchoredFloorRecord,
            p: &PendingAdvance,
        ) -> Result<(), Self::Error> {
            self.inner.record_pending_intent(r, p)
        }
        fn pending_intent(
            &self,
            t: &TenantId,
        ) -> Result<Option<(AnchoredFloorRecord, PendingAdvance)>, Self::Error> {
            self.inner.pending_intent(t)
        }
        fn commit_anchored_advance(
            &mut self,
            expected_prior: Option<&FloorCheckpoint>,
            checkpoint: FloorCheckpoint,
            verified_ack: &AnchorAckRecord,
        ) -> Result<(), Self::Error> {
            self.inner
                .commit_anchored_advance(expected_prior, checkpoint, verified_ack)
        }
        fn clear_pending_intent(&mut self, t: &TenantId) -> Result<(), Self::Error> {
            self.inner.clear_pending_intent(t)
        }
        fn min_signing_key_set_epoch(
            &self,
            s: &SigningEpochFloorScope,
        ) -> Result<Option<u64>, Self::Error> {
            self.inner.min_signing_key_set_epoch(s)
        }
        fn ratchet_min_signing_key_set_epoch(
            &mut self,
            s: &SigningEpochFloorScope,
            epoch: u64,
        ) -> Result<(), Self::Error> {
            if let Some((skip, bump_to)) = self.bump_on_ratchet.take() {
                if skip == 0 {
                    self.inner
                        .signing_epoch_floors
                        .insert(self.bump_scope.clone(), bump_to);
                } else {
                    self.bump_on_ratchet.set(Some((skip - 1, bump_to)));
                }
            }
            self.inner.ratchet_min_signing_key_set_epoch(s, epoch)
        }
        fn load_pinned_anchor_id(
            &self,
            s: &AnchorPinScope,
        ) -> Result<Option<AnchorId>, Self::Error> {
            self.inner.load_pinned_anchor_id(s)
        }
        fn pin_or_verify_anchor_id(
            &mut self,
            s: &AnchorPinScope,
            id: AnchorId,
        ) -> Result<(), Self::Error> {
            self.inner.pin_or_verify_anchor_id(s, id)
        }
    }

    // 3a. Coordinator advance_floor rejects interleaved floor advance on head admission
    //     before recording any pending intent, then succeeds once head/ack match the new floor.
    let mut coord_tr = FixedEpochTransport {
        head_epoch: 4,
        ack_epoch: 4,
        anchor_id,
        rec1: rec1.clone(),
        d1,
        d2,
        sk4: &sk4,
        sk5: &sk5,
        sk6: &sk6,
    };
    let mut coord_store = InterleavingIntentStore::seeded(scope.clone(), 4);
    coord_store.bump_on_ratchet.set(Some((0, 5)));
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut coord_tr, verifier)?;
        assert_eq!(
            coord.advance_floor(&mut coord_store, rec1.clone()),
            Err(CoordinatorError::LocalStore(
                "signing epoch floor regression"
            ))
        );
    }
    assert_eq!(coord_store.inner.floors.get(&tenant), None);
    assert!(!coord_store.inner.pending.contains_key(&tenant));
    // Advancing with epoch 5 (equal to current bumped floor 5) succeeds cleanly.
    coord_tr.head_epoch = 5;
    coord_tr.ack_epoch = 5;
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut coord_tr, verifier)?;
        assert_eq!(
            coord.advance_floor(&mut coord_store, rec1.clone()),
            Ok(AdvanceOutcome::Committed)
        );
    }
    assert_eq!(
        coord_store.inner.floors.get(&tenant).map(|cp| cp.epoch),
        Some(1)
    );

    // 3b. Coordinator advance_floor rejects interleaved floor advance on ack admission
    //     (after head admission and pending-intent persistence), then retry_pending_advance
    //     at epoch 6 succeeds and advances the floor to 6.
    coord_store.bump_on_ratchet.set(Some((1, 6)));
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut coord_tr, verifier)?;
        assert_eq!(
            coord.advance_floor(&mut coord_store, rec2.clone()),
            Err(CoordinatorError::LocalStore(
                "signing epoch floor regression"
            ))
        );
    }
    assert_eq!(
        coord_store.inner.floors.get(&tenant).map(|cp| cp.epoch),
        Some(1),
        "stale ack rejected by atomic ratchet must not commit local floor"
    );
    assert!(
        coord_store.inner.pending.contains_key(&tenant),
        "pending intent must remain retained when ack ratchet fails"
    );
    coord_tr.head_epoch = 6;
    coord_tr.ack_epoch = 6;
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut coord_tr, verifier)?;
        assert_eq!(
            coord.retry_pending_advance(&mut coord_store, &tenant),
            Ok(Some(AdvanceOutcome::Committed))
        );
    }
    assert_eq!(
        coord_store.inner.floors.get(&tenant).map(|cp| cp.epoch),
        Some(2)
    );
    assert_eq!(coord_store.inner.signing_epoch_floors.get(&scope), Some(&6));

    // 3c. Coordinator evaluate_restore_admission_live rejects interleaved floor advance.
    let mut restore_tr = FixedEpochTransport {
        head_epoch: 4,
        ack_epoch: 4,
        anchor_id,
        rec1: rec1.clone(),
        d1,
        d2,
        sk4: &sk4,
        sk5: &sk5,
        sk6: &sk6,
    };
    let mut restore_store = InterleavingIntentStore::seeded(scope.clone(), 4);
    restore_store.bump_on_ratchet.set(Some((0, 5)));
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut restore_tr, verifier)?;
        assert_eq!(
            coord.evaluate_restore_admission_live(&mut restore_store, &tenant, &tenant, 1, &d1, 1),
            Err(CoordinatorError::LocalStore(
                "signing epoch floor regression"
            ))
        );
    }
    restore_tr.head_epoch = 5;
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut restore_tr, verifier)?;
        assert_eq!(
            coord.evaluate_restore_admission_live(&mut restore_store, &tenant, &tenant, 1, &d1, 1),
            Ok(RestoreDecision::Admit)
        );
    }
    restore_tr.head_epoch = 6;
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut restore_tr, verifier)?;
        assert_eq!(
            coord.evaluate_restore_admission_live(&mut restore_store, &tenant, &tenant, 1, &d1, 1),
            Ok(RestoreDecision::Admit)
        );
    }
    assert_eq!(
        restore_store.inner.signing_epoch_floors.get(&scope),
        Some(&6)
    );
    Ok(())
}

#[test]
fn append_transport_pre_commit_rejection_vs_ambiguous_protocol_error_classification()
-> Result<(), TrustAnchorError> {
    use munio_contracts::ports::{FreshnessAnchorError, FreshnessAnchorErrorKind};

    use super::transport_client::map_append_transport_to_anchor_error;

    // 1. Direct unit classification of `map_append_transport_to_anchor_error`:
    //    - Positively confirmed `PreCommitRejected` carrying a ConfirmedRefusal or Conflict
    //      preserves the underlying variant.
    assert_eq!(
        map_append_transport_to_anchor_error(AnchorTransportError::PreCommitRejected(
            TrustAnchorError::SequenceJump {
                expected: 1,
                candidate: 3,
            }
        )),
        TrustAnchorError::SequenceJump {
            expected: 1,
            candidate: 3,
        }
    );
    assert_eq!(
        map_append_transport_to_anchor_error(AnchorTransportError::PreCommitRejected(
            TrustAnchorError::Conflict { sequence: 1 }
        )),
        TrustAnchorError::Conflict { sequence: 1 }
    );
    //    - Even `PreCommitRejected` wrapping an Uncertain-kind error degrades to OutcomeUncertain.
    assert!(matches!(
        map_append_transport_to_anchor_error(AnchorTransportError::PreCommitRejected(
            TrustAnchorError::SigningFailed
        )),
        TrustAnchorError::OutcomeUncertain(_)
    ));
    //    - Ambiguous `Protocol(...)` without pre-commit confirmation ALWAYS degrades to
    //      `OutcomeUncertain`, even when the inner variant is `SequenceJump` or `Conflict`.
    assert!(matches!(
        map_append_transport_to_anchor_error(AnchorTransportError::Protocol(
            TrustAnchorError::SequenceJump {
                expected: 1,
                candidate: 3,
            }
        )),
        TrustAnchorError::OutcomeUncertain(_)
    ));
    assert!(matches!(
        map_append_transport_to_anchor_error(AnchorTransportError::Protocol(
            TrustAnchorError::Conflict { sequence: 1 }
        )),
        TrustAnchorError::OutcomeUncertain(_)
    ));
    assert_eq!(
        map_append_transport_to_anchor_error(AnchorTransportError::LockContention(
            "busy".to_owned()
        )),
        TrustAnchorError::LockContention
    );
    assert!(matches!(
        map_append_transport_to_anchor_error(AnchorTransportError::TimeoutUncertain(
            "timed out".to_owned()
        )),
        TrustAnchorError::OutcomeUncertain(_)
    ));
    assert!(matches!(
        map_append_transport_to_anchor_error(AnchorTransportError::Unavailable("down".to_owned())),
        TrustAnchorError::Io(_)
    ));

    // 2. End-to-end through `VerifiedFreshnessAnchorClient::acknowledge_pending`:
    //    - Confirmed pre-commit rejection from real `FileAnchorAuthority` (sequence jump) surfaces
    //      `ConfirmedRefusal` (`SequenceJump`), NOT `Uncertain`.
    let dir = TempDir::new("munio-ta-precommit-vs-ambiguous")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (_, gov) = DeterministicAnchorCrypto::keypair_for_suite(suite, "precommit-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "precommit-anc");
    let auth = FileAnchorAuthority::open(
        dir.path(),
        AnchorAuthorityConfig::new(suite, sk)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let pk_e1 = [EpochTrustedKeys::new(1, pk.clone())];
    let verifier =
        AnchorVerifier::new(test_hybrid_policy(&gov), &pk_e1, &DeterministicAnchorCrypto);
    let tenant = TenantId::parse("a5a5a5a5-a5a5-4a5a-8a5a-a5a5a5a5a5a5")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant"))?;
    let d_jump = Sha512Digest::from_bytes([0xaa; 64]);

    let mut real_client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
        auth,
        verifier,
        SeqNonce(AtomicU64::new(0)),
        7,
        3,
        1,
    )?;
    let jump_pending = PendingAdvance {
        tenant_id: tenant.clone(),
        trust_root_id: 7,
        role_id: 3,
        sequence: 5,
        checkpoint_digest: d_jump,
    };
    let jump_err = match FreshnessAnchor::acknowledge_pending(&mut real_client, &jump_pending) {
        Err(err) => err,
        Ok(other) => {
            return Err(TrustAnchorError::Io(format!(
                "expected confirmed pre-commit SequenceJump, got {other:?}"
            )));
        }
    };
    assert_eq!(
        jump_err,
        TrustAnchorError::SequenceJump {
            expected: 1,
            candidate: 5,
        }
    );
    assert_eq!(jump_err.kind(), FreshnessAnchorErrorKind::ConfirmedRefusal);

    //    - Ambiguous post-submission `AnchorTransportError::Protocol(SequenceJump)` from a
    //      transport without pre-commit confirmation MUST map to `AnchorAckState::Uncertain`
    //      instead of returning a `ConfirmedRefusal` that would withdraw the pending intent.
    struct AmbiguousProtocolAppendTransport<'a> {
        head_source: &'a FileAnchorAuthority<DeterministicAnchorCrypto>,
        inner_err: TrustAnchorError,
    }
    impl AnchorTransport for AmbiguousProtocolAppendTransport<'_> {
        fn append_checkpoint(
            &mut self,
            _record: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            Err(AnchorTransportError::Protocol(self.inner_err.clone()))
        }
        fn read_fresh_head(
            &self,
            tenant_id: &TenantId,
            nonce: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            AnchorTransport::read_fresh_head(self.head_source, tenant_id, nonce)
        }
        fn read_rollover_marker(
            &self,
            _tenant_id: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            Ok(None)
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
            Ok(Vec::new())
        }
        fn replay_range(
            &self,
            _tenant_id: &TenantId,
            _from_sequence_inclusive: u64,
            _max_entries: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(Vec::new())
        }
    }

    for ambiguous_inner in [
        TrustAnchorError::SequenceJump {
            expected: 1,
            candidate: 5,
        },
        TrustAnchorError::Conflict { sequence: 1 },
    ] {
        let mut ambiguous_client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
            AmbiguousProtocolAppendTransport {
                head_source: &real_client.transport,
                inner_err: ambiguous_inner,
            },
            verifier,
            SeqNonce(AtomicU64::new(0)),
            7,
            3,
            1,
        )?;
        let ack_state = FreshnessAnchor::acknowledge_pending(
            &mut ambiguous_client,
            &PendingAdvance {
                tenant_id: tenant.clone(),
                trust_root_id: 7,
                role_id: 3,
                sequence: 1,
                checkpoint_digest: d_jump,
            },
        )?;
        assert_eq!(ack_state, AnchorAckState::uncertain());
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn file_anchor_authority_transport_append_distinguishes_pre_commit_refusal_from_uncertain_protocol()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-anchor-transport-classify")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "tc-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "tc-auth");
    let anchor_root = dir.path().join("anchor");
    let mut auth = FileAnchorAuthority::open(
        &anchor_root,
        AnchorAuthorityConfig::new(suite, sk)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov)
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk)],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;

    let tenant = sample_tenant()?;

    // 1. Pre-commit ConfirmedRefusal (`sequence == 0`) maps to `PreCommitRejected`
    //    (proves `confirmed_pre_commit` is true when `commit_possible` stays false).
    let invalid_seq = AnchoredFloorRecord {
        tenant_id: tenant.clone(),
        trust_root_id: 1,
        role_id: 1,
        sequence: 0,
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
    let err = AnchorTransport::append_checkpoint(&mut auth, invalid_seq)
        .err()
        .ok_or(TrustAnchorError::InvalidInput("expected invalid sequence"))?;
    assert!(
        matches!(
            err,
            AnchorTransportError::PreCommitRejected(TrustAnchorError::InvalidInput(_))
        ),
        "expected PreCommitRejected(InvalidInput), got {err:?}"
    );

    // 2. Pre-commit Uncertain error (`CorruptLog`) must NOT be promoted to `PreCommitRejected`
    //    even though `confirmed_pre_commit` is true (`&&` must hold on both sides).
    let corrupt_log_path = anchor_root
        .join("tenants")
        .join(format!("{}.anchor.log", tenant.as_str()));
    std::fs::write(&corrupt_log_path, b"corrupt-non-json-line\n")
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
    let valid_r1 = AnchoredFloorRecord {
        tenant_id: tenant,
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
        state_digest: Sha512Digest::from_bytes([0x22; 64]),
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
    };
    let err = AnchorTransport::append_checkpoint(&mut auth, valid_r1)
        .err()
        .ok_or(TrustAnchorError::InvalidInput("expected corrupt log error"))?;
    assert!(
        matches!(
            err,
            AnchorTransportError::Protocol(TrustAnchorError::CorruptLog(_))
        ),
        "expected Protocol(CorruptLog), got {err:?}"
    );
    Ok(())
}

#[test]
fn post_append_ack_verification_maps_confirmed_refusal_and_conflict_to_uncertain()
-> Result<(), TrustAnchorError> {
    use super::transport_client::map_post_append_ack_verification_to_uncertain;
    use munio_contracts::ports::{FreshnessAnchorError, FreshnessAnchorErrorKind};

    // ConfirmedRefusal and Conflict errors from unverified post-append ack validation MUST be
    // downgraded to OutcomeUncertain carrying the sequence context so callers never withdraw
    // a durable pending intent after transport submission.
    let cap_mapped = map_post_append_ack_verification_to_uncertain(
        TrustAnchorError::CapacityExceeded("ack canonical subject exceeds max size"),
        42,
    );
    assert!(
        matches!(cap_mapped, TrustAnchorError::OutcomeUncertain(ref msg) if msg.contains("42") && msg.contains("ack canonical subject exceeds max size")),
        "expected OutcomeUncertain for CapacityExceeded, got {cap_mapped:?}"
    );
    assert_eq!(cap_mapped.kind(), FreshnessAnchorErrorKind::Uncertain);

    let invalid_mapped = map_post_append_ack_verification_to_uncertain(
        TrustAnchorError::InvalidInput("malformed canonical subject"),
        7,
    );
    assert!(
        matches!(invalid_mapped, TrustAnchorError::OutcomeUncertain(ref msg) if msg.contains("7") && msg.contains("malformed canonical subject")),
        "expected OutcomeUncertain for InvalidInput, got {invalid_mapped:?}"
    );
    assert_eq!(invalid_mapped.kind(), FreshnessAnchorErrorKind::Uncertain);

    let conflict_mapped = map_post_append_ack_verification_to_uncertain(
        TrustAnchorError::Conflict { sequence: 9 },
        9,
    );
    assert!(
        matches!(conflict_mapped, TrustAnchorError::OutcomeUncertain(ref msg) if msg.contains("9")),
        "expected OutcomeUncertain for unverified Conflict, got {conflict_mapped:?}"
    );
    assert_eq!(conflict_mapped.kind(), FreshnessAnchorErrorKind::Uncertain);

    // Already-Uncertain errors preserve their exact variant without double-wrapping.
    let sig_err = TrustAnchorError::VerificationFailed("bad signature");
    assert_eq!(
        map_post_append_ack_verification_to_uncertain(sig_err.clone(), 3),
        sig_err
    );
    let existing_uncertain = TrustAnchorError::OutcomeUncertain(String::from("already-uncertain"));
    assert_eq!(
        map_post_append_ack_verification_to_uncertain(existing_uncertain.clone(), 3),
        existing_uncertain
    );

    Ok(())
}

#[cfg(unix)]
#[test]
fn post_append_ack_verification_live_transport_maps_oversized_and_malformed_subject_to_uncertain()
-> Result<(), TrustAnchorError> {
    use munio_contracts::ports::{FreshnessAnchorError, FreshnessAnchorErrorKind};
    use munio_custody::sign::sign_cosignature_envelope;

    // Live transport check: oversized and validly-signed malformed `canonical_subject` returned
    // after `append_checkpoint` must produce `OutcomeUncertain` from `acknowledge_record` and
    // `Ok(AnchorAckState::uncertain())` from `FreshnessAnchor::acknowledge_pending`.
    let dir = TempDir::new("munio-post-append-ack-uncertain")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "post-append-ack-key");
    let (_, gov) = DeterministicAnchorCrypto::keypair_for_suite(suite, "post-append-ack-gov");
    let keys = [EpochTrustedKeys::new(1, pk.clone())];
    let mut auth = FileAnchorAuthority::open(
        dir.path().join("anchor"),
        AnchorAuthorityConfig::new(suite, sk)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let tenant = sample_tenant()?;
    let d1 = Sha512Digest::from_bytes([0x5a; 64]);
    let rec = AnchoredFloorRecord {
        tenant_id: tenant.clone(),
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
        state_digest: d1,
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
    };
    let base_ack = auth.append_checkpoint(rec.clone())?;
    let mut oversized_ack = base_ack.clone();
    oversized_ack.envelope.canonical_subject =
        vec![b'x'; crate::codec::MAX_CANONICAL_SUBJECT_BYTES + 1];

    let (malformed_sk, _) =
        DeterministicAnchorCrypto::keypair_for_suite(suite, "post-append-ack-key");
    let mut malformed_ack = base_ack;
    malformed_ack.envelope = sign_cosignature_envelope(
        SignatureDomain::FreshnessAnchor,
        suite,
        b"not-a-valid-canonical-subject",
        &malformed_sk,
        &DeterministicAnchorCrypto,
    )
    .map_err(|_| TrustAnchorError::InvalidInput("failed to sign malformed subject"))?;

    let head_dir = TempDir::new("munio-post-append-ack-head")?;
    let (head_sk, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "post-append-ack-key");
    let head_auth = FileAnchorAuthority::open(
        head_dir.path().join("anchor"),
        AnchorAuthorityConfig::new(suite, head_sk)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk)],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let head_policy = test_hybrid_policy(&gov)
        .with_expected_anchor_id(head_auth.anchor_id())
        .with_checkpoint_trust_binding(1, 1);
    let head_verifier = AnchorVerifier::new_pinned(head_policy, &keys, &DeterministicAnchorCrypto)?;

    struct FixedAckTransport<'a> {
        ack: SignedAnchorAck,
        head_auth: &'a FileAnchorAuthority<DeterministicAnchorCrypto>,
    }

    impl AnchorTransport for FixedAckTransport<'_> {
        fn append_checkpoint(
            &mut self,
            _record: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            Ok(self.ack.clone())
        }

        fn read_fresh_head(
            &self,
            tenant_id: &TenantId,
            nonce: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            AnchorTransport::read_fresh_head(self.head_auth, tenant_id, nonce)
        }

        fn read_rollover_marker(
            &self,
            _tenant_id: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            Ok(None)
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
            _from_sequence: u64,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(Vec::new())
        }

        fn replay_range(
            &self,
            _tenant_id: &TenantId,
            _from_sequence: u64,
            _max_entries: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            Ok(Vec::new())
        }
    }

    let pending = PendingAdvance {
        tenant_id: tenant,
        trust_root_id: 1,
        role_id: 1,
        sequence: 1,
        checkpoint_digest: d1,
    };

    // Case 0: oversized `canonical_subject` triggers `CapacityExceeded` (`ConfirmedRefusal`)
    // before signature verification and MUST be mapped to `OutcomeUncertain` / `AnchorAckState::uncertain()`.
    let mut oversized_client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
        FixedAckTransport {
            ack: oversized_ack,
            head_auth: &head_auth,
        },
        head_verifier,
        SeqNonce(AtomicU64::new(900)),
        1,
        1,
        1,
    )?;
    let oversized_err = oversized_client
        .acknowledge_record(rec.clone())
        .err()
        .ok_or(TrustAnchorError::InvalidInput(
            "expected uncertain ack error for oversized subject",
        ))?;
    assert!(
        matches!(oversized_err, TrustAnchorError::OutcomeUncertain(_)),
        "expected OutcomeUncertain for oversized subject, got {oversized_err:?}"
    );
    assert_eq!(oversized_err.kind(), FreshnessAnchorErrorKind::Uncertain);
    let oversized_state = FreshnessAnchor::acknowledge_pending(&mut oversized_client, &pending)?;
    assert_eq!(oversized_state, AnchorAckState::uncertain());

    // Case 1: validly-signed malformed `canonical_subject` returns `VerificationFailed`
    // (`FreshnessAnchorErrorKind::Uncertain`), preserving its specific variant without
    // downgrading to `ConfirmedRefusal`.
    let mut malformed_client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
        FixedAckTransport {
            ack: malformed_ack,
            head_auth: &head_auth,
        },
        head_verifier,
        SeqNonce(AtomicU64::new(910)),
        1,
        1,
        1,
    )?;
    let malformed_err =
        malformed_client
            .acknowledge_record(rec)
            .err()
            .ok_or(TrustAnchorError::InvalidInput(
                "expected verification failure for malformed subject",
            ))?;
    assert!(
        matches!(malformed_err, TrustAnchorError::VerificationFailed(_)),
        "expected VerificationFailed for malformed subject, got {malformed_err:?}"
    );
    assert_eq!(malformed_err.kind(), FreshnessAnchorErrorKind::Uncertain);
    let pending_err = FreshnessAnchor::acknowledge_pending(&mut malformed_client, &pending)
        .err()
        .ok_or(TrustAnchorError::InvalidInput(
            "expected uncertain error from acknowledge_pending for malformed subject",
        ))?;
    assert_eq!(pending_err.kind(), FreshnessAnchorErrorKind::Uncertain);

    Ok(())
}

#[test]
fn asserted_anchor_read_lifts_cover_all_variants_and_fail_closed_epochs()
-> Result<(), TrustAnchorError> {
    use munio_contracts::ports::{
        AnchoredFloorSnapshot, AnchoredReplayOrigin, AssertedReconcileAnchorRead,
        AssertedRestoreAnchorRead, MAX_ADMITTED_FLOOR_EPOCH,
    };
    use munio_kernel::trust::{AnchoredCheckpoint, AssertedReplayChain};

    use super::verify::{lift_anchor_read_to_asserted, lift_restore_anchor_read_to_asserted};

    let tenant = sample_tenant()?;
    let d1 = Sha512Digest::from_bytes([0x71; 64]);
    let d2 = Sha512Digest::from_bytes([0x72; 64]);
    let sample_floors = FloorVector {
        trust_floor: 3,
        revocation_epoch: 4,
        profile_epoch: 2,
        recovery_generation: 1,
    };

    // Exhaustive pure lift coverage (including out-of-range epoch fail-closed).
    assert_eq!(
        lift_anchor_read_to_asserted(AnchorRead::Stale),
        AssertedReconcileAnchorRead::stale()
    );
    assert_eq!(
        lift_anchor_read_to_asserted(AnchorRead::Missing),
        AssertedReconcileAnchorRead::missing()
    );
    assert_eq!(
        lift_anchor_read_to_asserted(AnchorRead::Unverifiable),
        AssertedReconcileAnchorRead::unverifiable()
    );
    let lifted_reconcile = lift_anchor_read_to_asserted(AnchorRead::AssertedFreshVerified {
        tenant_id: tenant.clone(),
        floors: sample_floors,
    });
    let Some(reconcile_obs) = lifted_reconcile.asserted_observation() else {
        return Err(TrustAnchorError::InvalidInput(
            "expected verified reconcile observation",
        ));
    };
    assert_eq!(reconcile_obs.tenant_id(), &tenant);
    assert_eq!(
        reconcile_obs.floors(),
        AnchoredFloorSnapshot {
            trust_floor: 3,
            revocation_epoch: 4,
            profile_epoch: 2,
            recovery_generation: 1,
        }
    );

    assert_eq!(
        lift_restore_anchor_read_to_asserted(RestoreAnchorRead::Stale),
        AssertedRestoreAnchorRead::stale()
    );
    assert_eq!(
        lift_restore_anchor_read_to_asserted(RestoreAnchorRead::Missing),
        AssertedRestoreAnchorRead::missing()
    );
    assert_eq!(
        lift_restore_anchor_read_to_asserted(RestoreAnchorRead::Unverifiable),
        AssertedRestoreAnchorRead::unverifiable()
    );
    for invalid_epoch in [0u64, MAX_ADMITTED_FLOOR_EPOCH + 1] {
        assert_eq!(
            lift_restore_anchor_read_to_asserted(RestoreAnchorRead::AssertedFreshVerified {
                tenant_id: tenant.clone(),
                anchor_epoch: invalid_epoch,
                anchor_digest: d1,
                replay_chain: AssertedReplayChain::Incomplete,
            }),
            AssertedRestoreAnchorRead::unverifiable()
        );
    }
    let lifted_restore_with_replay =
        lift_restore_anchor_read_to_asserted(RestoreAnchorRead::AssertedFreshVerified {
            tenant_id: tenant.clone(),
            anchor_epoch: 5,
            anchor_digest: d2,
            replay_chain: AssertedReplayChain::AssertedComplete {
                origin: AnchoredCheckpoint {
                    epoch: 3,
                    digest: d1,
                },
            },
        });
    let Some(restore_obs) = lifted_restore_with_replay.asserted_observation() else {
        return Err(TrustAnchorError::InvalidInput(
            "expected verified restore observation",
        ));
    };
    assert_eq!(restore_obs.tenant_id(), &tenant);
    assert_eq!(restore_obs.anchor_epoch(), 5);
    assert_eq!(restore_obs.anchor_digest(), d2);
    assert_eq!(
        restore_obs.replay_origin(),
        Some(AnchoredReplayOrigin {
            epoch: 3,
            digest: d1,
        })
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn asserted_anchor_read_verifier_methods_wire_into_munio_app() -> Result<(), TrustAnchorError> {
    use munio_contracts::ports::{FloorCheckpoint, FloorReader};
    use munio_kernel::trust::RestoredFloorObservation;

    let tenant = sample_tenant()?;
    let d1 = Sha512Digest::from_bytes([0x71; 64]);
    let d2 = Sha512Digest::from_bytes([0x72; 64]);
    let sample_floors = FloorVector {
        trust_floor: 3,
        revocation_epoch: 4,
        profile_epoch: 2,
        recovery_generation: 1,
    };

    // End-to-end AnchorVerifier -> munio_app::trust wiring for both restore admission and
    // floor reconciliation across verified, stale, missing, and unverifiable paths.
    let dir = TempDir::new("munio-asserted-anchor-reads")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "asserted-read-key");
    let (_, gov) = DeterministicAnchorCrypto::keypair_for_suite(suite, "asserted-read-gov");
    let keys = [EpochTrustedKeys::new(1, pk.clone())];
    let mut auth = FileAnchorAuthority::open(
        dir.path().join("anchor"),
        AnchorAuthorityConfig::new(suite, sk)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk)],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;

    let rec1 = AnchoredFloorRecord {
        tenant_id: tenant.clone(),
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
        state_digest: d1,
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
    };
    let ack1 = auth.append_checkpoint(rec1)?;
    let rec2 = AnchoredFloorRecord {
        tenant_id: tenant.clone(),
        trust_root_id: 1,
        role_id: 1,
        sequence: 2,
        floors: sample_floors,
        key_set_epoch: 1,
        state_digest: d2,
        prev_checkpoint_digest: ack1.checkpoint_digest,
    };
    let ack2 = auth.append_checkpoint(rec2)?;
    let replay_entries = auth.replay_from(&tenant, 1)?;

    let policy = test_hybrid_policy(&gov)
        .with_expected_anchor_id(auth.anchor_id())
        .with_checkpoint_trust_binding(1, 1);
    let verifier = AnchorVerifier::new_pinned(policy, &keys, &DeterministicAnchorCrypto)?;
    let pin_scope = AnchorPinScope {
        trust_root_id: 1,
        role_id: 1,
    };
    let floor_store = InMemorySigningEpochFloorStore::new();
    let mut issuer =
        AnchorChallengeIssuer::new_with_test_nonce_provider(SeqNonce(AtomicU64::new(400)));

    // Verified reconcile anchor read -> munio_app::trust::reconcile_restored_floors succeeds.
    let c_rec = issuer.issue(tenant.clone())?;
    let head_rec = auth.read_fresh_head(&tenant, c_rec.nonce())?;
    let asserted_reconcile =
        verifier.to_asserted_anchor_read(Ok(head_rec), c_rec, &pin_scope, &floor_store);
    let reconciled = munio_app::trust::reconcile_restored_floors(
        &tenant,
        &RestoredFloorObservation::AssertedVerified {
            tenant_id: tenant.clone(),
            floors: sample_floors,
        },
        &asserted_reconcile,
        &[],
        4,
    )
    .map_err(|_| TrustAnchorError::InvalidInput("expected reconcile success"))?;
    assert_eq!(reconciled.trust_floor, sample_floors.trust_floor);
    assert_eq!(
        reconciled.recovery_generation,
        sample_floors.recovery_generation + 1
    );

    // Unavailable transport -> missing asserted reconcile anchor read -> fails closed.
    let c_miss = issuer.issue(tenant.clone())?;
    let missing_reconcile = verifier.to_asserted_anchor_read(
        Err(AnchorTransportError::Unavailable(String::from("offline"))),
        c_miss,
        &pin_scope,
        &floor_store,
    );
    assert!(missing_reconcile.is_missing());
    assert!(
        munio_app::trust::reconcile_restored_floors(
            &tenant,
            &RestoredFloorObservation::AssertedVerified {
                tenant_id: tenant.clone(),
                floors: sample_floors,
            },
            &missing_reconcile,
            &[],
            4,
        )
        .is_err()
    );

    // Verified restore anchor reads (exact admit + trailing replay) -> munio_app::trust::check_restore_admission.
    struct FixedFloorReader(FloorCheckpoint);
    impl FloorReader for FixedFloorReader {
        type Error = &'static str;
        fn current_floor(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<FloorCheckpoint>, Self::Error> {
            Ok((&self.0.tenant_id == tenant_id).then(|| self.0.clone()))
        }
    }
    let local_store = FixedFloorReader(FloorCheckpoint {
        tenant_id: tenant.clone(),
        epoch: 1,
        state_digest: ack1.checkpoint_digest,
    });

    let c_admit = issuer.issue(tenant.clone())?;
    let head_admit = auth.read_fresh_head(&tenant, c_admit.nonce())?;
    let asserted_admit = verifier.to_asserted_restore_anchor_read(RestoreAdmissionInput {
        challenge: c_admit,
        anchor_pin_scope: pin_scope,
        signing_epoch_floor_store: &floor_store,
        backup_tenant: &tenant,
        backup_epoch: 2,
        backup_digest: &ack2.checkpoint_digest,
        local_epoch: 1,
        head_result: Ok(head_admit),
        replay_evidence: RestoreReplayEvidence::NotProvided,
    });
    let admit_report = munio_app::trust::check_restore_admission(
        &local_store,
        &tenant,
        &tenant,
        2,
        &ack2.checkpoint_digest,
        &asserted_admit,
    )
    .map_err(|_| TrustAnchorError::InvalidInput("expected restore check report"))?;
    assert_eq!(admit_report.decision, RestoreDecision::Admit);

    let c_replay = issuer.issue(tenant.clone())?;
    let head_replay = auth.read_fresh_head(&tenant, c_replay.nonce())?;
    let asserted_replay = verifier.to_asserted_restore_anchor_read(RestoreAdmissionInput {
        challenge: c_replay,
        anchor_pin_scope: pin_scope,
        signing_epoch_floor_store: &floor_store,
        backup_tenant: &tenant,
        backup_epoch: 1,
        backup_digest: &ack1.checkpoint_digest,
        local_epoch: 1,
        head_result: Ok(head_replay),
        replay_evidence: RestoreReplayEvidence::Entries(&replay_entries),
    });
    let replay_report = munio_app::trust::check_restore_admission(
        &local_store,
        &tenant,
        &tenant,
        1,
        &ack1.checkpoint_digest,
        &asserted_replay,
    )
    .map_err(|_| TrustAnchorError::InvalidInput("expected replay restore report"))?;
    assert_eq!(replay_report.decision, RestoreDecision::ReplayRequired);

    // Stale nonce -> AssertedRestoreAnchorRead::stale() -> Refused.
    let c_stale = issuer.issue(tenant.clone())?;
    let stale_head = auth.read_fresh_head(&tenant, AnchorNonce::from_bytes([0xee; 32])?)?;
    let asserted_stale = verifier.to_asserted_restore_anchor_read(RestoreAdmissionInput {
        challenge: c_stale,
        anchor_pin_scope: pin_scope,
        signing_epoch_floor_store: &floor_store,
        backup_tenant: &tenant,
        backup_epoch: 2,
        backup_digest: &ack2.checkpoint_digest,
        local_epoch: 1,
        head_result: Ok(stale_head),
        replay_evidence: RestoreReplayEvidence::NotProvided,
    });
    assert!(asserted_stale.is_stale());
    let stale_report = munio_app::trust::check_restore_admission(
        &local_store,
        &tenant,
        &tenant,
        2,
        &ack2.checkpoint_digest,
        &asserted_stale,
    )
    .map_err(|_| TrustAnchorError::InvalidInput("expected stale restore report"))?;
    assert_eq!(stale_report.decision, RestoreDecision::Refused);

    Ok(())
}

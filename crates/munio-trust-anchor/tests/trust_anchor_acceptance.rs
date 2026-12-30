//! Acceptance and property tests for `munio-trust-anchor`.
#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::TenantId;
use munio_contracts::ports::{
    AnchorAckRecord, AnchorAckState, AssertedAnchorCheckpoint, FloorCheckpoint, FreshnessAnchor,
    FreshnessAnchorError, FreshnessAnchorErrorKind, PendingAdvance,
};
use munio_crypto::digest::try_sha512_parts;
use munio_crypto::registry::{SignatureDomain, SignatureSuite};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::TrustedComponentKey;
use munio_custody::secret::SecretVec;
use munio_custody::sign::{
    CustodySignError, SignatureSigner, SigningComponentKey, sign_cosignature_envelope,
};
use munio_kernel::trust::{
    AdvanceOutcome, AnchorRead, AssertedReplayChain, FloorReceiptObservation, FloorVector,
    ReconcileOutcome, RestoreDecision, RestoredFloorObservation,
};
use munio_test_support::DeterministicRng;
use munio_trust_anchor::InMemorySigningEpochFloorStore;
use munio_trust_anchor::codec::{
    decode_log_entry_line, decode_rollover_line, encode_log_entry_line,
};
use munio_trust_anchor::{
    AnchorAuthorityConfig, AnchorChallengeIssuer, AnchorCryptoPolicy, AnchorFirstCoordinator,
    AnchorHeadPayload, AnchorId, AnchorNonce, AnchorPinScope, AnchorTailAuthenticator,
    AnchorTransport, AnchorTransportError, AnchorVerifier, AnchoredFloorRecord,
    CheckpointTrustPolicy, CoordinatorError, DEFAULT_MAX_LOG_BYTES, EpochTrustedKeys,
    FileAnchorAuthority, FileTenantHighWaterStore, GENESIS_PREV_DIGEST, IssuedAnchorChallenge,
    LocalFloorIntentStore, NonceProvider, OsRngNonceProvider, PendingIntentRecoveryOutcome,
    RestoreAdmissionInput, RestoreReplayEvidence, SignedAnchorAck, SignedCheckpointEntry,
    SignedFreshHead, SignedRolloverMarker, SigningEpochFloorScope, TrustAnchorError,
    VerifiedFreshnessAnchorClient, initialize_anchor_dir, inspect_tenant_log,
    verify_tenant_log_authenticated_with_high_water,
    verify_tenant_log_snapshot_without_rollback_check,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn create_test_restricted_dir(path: &Path) -> Result<(), std::io::Error> {
    use std::os::unix::fs::DirBuilderExt as _;
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder.create(path)
}

fn open_test_high_water(path: &Path) -> Result<Arc<FileTenantHighWaterStore>, TrustAnchorError> {
    Ok(Arc::new(FileTenantHighWaterStore::create(path)?))
}

fn reopen_test_high_water(path: &Path) -> Result<Arc<FileTenantHighWaterStore>, TrustAnchorError> {
    Ok(Arc::new(FileTenantHighWaterStore::open_existing(path)?))
}

fn write_test_restricted_file(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn test_policy(gov: &[TrustedComponentKey]) -> AnchorCryptoPolicy<'_> {
    AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(gov)
        .with_checkpoint_trust_policy(CheckpointTrustPolicy::ConsistentChainOnly)
        .with_key_set_epoch(1)
}

struct HermeticTempDir(PathBuf);

impl HermeticTempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let mut candidates: Vec<PathBuf> = Vec::new();
        for var in ["MUNIO_TEST_TMPDIR", "CARGO_TARGET_TMPDIR"] {
            if let Some(val) = std::env::var_os(var).filter(|v| !v.is_empty()) {
                candidates.push(PathBuf::from(val));
            }
        }
        if let Some(target_dir) = std::env::var_os("CARGO_TARGET_DIR").filter(|v| !v.is_empty()) {
            candidates.push(PathBuf::from(target_dir).join("munio-test-tmp"));
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            candidates.push(PathBuf::from(home).join(".cache").join("munio-test-tmp"));
        }
        candidates.push(std::env::temp_dir());

        let pid = std::process::id();
        let mut last_err = std::io::Error::other("no safe temporary directory root available");
        for base in candidates {
            if let Err(err) =
                munio_trust_anchor::fs_guard::TrustedDirHandle::open_or_create_dir_all(&base)
            {
                last_err = std::io::Error::other(err.to_string());
                continue;
            }
            for _ in 0..64 {
                let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
                let path = base.join(format!("{prefix}-{pid}-{seq}"));
                match create_test_restricted_dir(&path) {
                    Ok(()) => return Ok(Self(path)),
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(err) => {
                        last_err = err;
                        break;
                    }
                }
            }
        }
        Err(last_err)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for HermeticTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Deterministic test-only composite signer/verifier modeling composite co-signatures.
#[derive(Debug, Clone, Copy)]
struct DeterministicCrypto;

impl DeterministicCrypto {
    fn derive_pk(algorithm: &str, secret_key: &[u8]) -> Vec<u8> {
        try_sha512_parts(&[
            b"munio.accept.anchor.pk.v1",
            algorithm.as_bytes(),
            secret_key,
        ])
        .map(|d| d.as_bytes()[..32].to_vec())
        .unwrap_or_default()
    }

    fn compute_sig(
        algorithm: &str,
        public_key: &[u8],
        message: &[u8],
        context: Option<&[u8]>,
    ) -> Vec<u8> {
        let ctx_flag = [u8::from(context.is_some())];
        let ctx_bytes = context.unwrap_or(b"");
        try_sha512_parts(&[
            b"munio.accept.anchor.sig.v1",
            algorithm.as_bytes(),
            public_key,
            &ctx_flag,
            ctx_bytes,
            message,
        ])
        .map(|d| d.as_bytes().to_vec())
        .unwrap_or_default()
    }

    fn keypair(
        suite: SignatureSuite,
        tag: &str,
    ) -> (Vec<SigningComponentKey>, Vec<TrustedComponentKey>) {
        let mut sks = Vec::new();
        let mut pks = Vec::new();
        for (idx, &alg) in suite.component_algorithms().iter().enumerate() {
            let key_id = format!("{tag}-{idx}-{alg}");
            let sk = format!("sk-{tag}-{alg}-{idx}").into_bytes();
            let pk = Self::derive_pk(alg, &sk);
            sks.push(SigningComponentKey {
                algorithm: String::from(alg),
                key_id: key_id.clone(),
                secret_key: SecretVec::new(sk),
            });
            pks.push(TrustedComponentKey {
                algorithm: String::from(alg),
                key_id,
                public_key: pk,
            });
        }
        (sks, pks)
    }

    fn epoch1_keypair(
        suite: SignatureSuite,
        tag: &str,
    ) -> (Vec<SigningComponentKey>, Vec<EpochTrustedKeys>) {
        let (sks, pks) = Self::keypair(suite, tag);
        (sks, vec![EpochTrustedKeys::new(1, pks)])
    }
}

impl SignatureSigner for DeterministicCrypto {
    fn sign_component(
        &self,
        algorithm: &str,
        secret_key: &[u8],
        message: &[u8],
        context: Option<&[u8]>,
    ) -> Result<Vec<u8>, CustodySignError> {
        let pk = Self::derive_pk(algorithm, secret_key);
        Ok(Self::compute_sig(algorithm, &pk, message, context))
    }
}

impl SignatureVerifier for DeterministicCrypto {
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

#[derive(Default)]
struct FaultableIntentStore {
    floors: BTreeMap<TenantId, FloorCheckpoint>,
    pending: BTreeMap<TenantId, (AnchoredFloorRecord, PendingAdvance)>,
    signing_epoch_floors: BTreeMap<SigningEpochFloorScope, u64>,
    pinned_anchors: BTreeMap<AnchorPinScope, AnchorId>,
    fail_before_record_pending: bool,
    fail_on_commit: bool,
    fail_on_clear_pending: bool,
    commit_calls: usize,
}

impl LocalFloorIntentStore for FaultableIntentStore {
    type Error = &'static str;

    fn current_floor(&self, tenant_id: &TenantId) -> Result<Option<FloorCheckpoint>, Self::Error> {
        Ok(self.floors.get(tenant_id).cloned())
    }

    fn record_pending_intent(
        &mut self,
        record: &AnchoredFloorRecord,
        pending: &PendingAdvance,
    ) -> Result<(), Self::Error> {
        if self.fail_before_record_pending {
            return Err("crash-before-pending-intent");
        }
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
        self.commit_calls += 1;
        if self.fail_on_commit {
            return Err("crash-before-local-commit");
        }
        let actual = self.floors.get(&checkpoint.tenant_id);
        if actual != expected_prior {
            return Err("cas-mismatch");
        }
        if let Some(prev) = actual
            && checkpoint.epoch <= prev.epoch
        {
            return Err("monotonicity-violation");
        }
        self.floors.insert(checkpoint.tenant_id.clone(), checkpoint);
        Ok(())
    }

    fn clear_pending_intent(&mut self, tenant_id: &TenantId) -> Result<(), Self::Error> {
        if self.fail_on_clear_pending {
            return Err("crash-after-local-commit-before-clear");
        }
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
            return Err("signing-epoch-regression");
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
                return Err("anchor-pin-mismatch");
            }
            return Ok(());
        }
        self.pinned_anchors.insert(*scope, anchor_id);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransportFault {
    None,
    HeadUnavailable,
    AppendUnavailable,
    AppendTimeoutAfterCommit,
    TamperAckSignature,
    TamperAckSequence,
    ProtocolError,
}

struct FaultInjectingTransport<T> {
    inner: T,
    fault: TransportFault,
}

impl<T: AnchorTransport> AnchorTransport for FaultInjectingTransport<T> {
    fn append_checkpoint(
        &mut self,
        record: AnchoredFloorRecord,
    ) -> Result<SignedAnchorAck, AnchorTransportError> {
        match self.fault {
            TransportFault::None | TransportFault::HeadUnavailable => {
                self.inner.append_checkpoint(record)
            }
            TransportFault::AppendUnavailable => Err(AnchorTransportError::Unavailable(
                String::from("anchor-offline"),
            )),
            TransportFault::AppendTimeoutAfterCommit => {
                // Anchor durably appends, then transport times out before delivering ack.
                let _ = self.inner.append_checkpoint(record)?;
                Err(AnchorTransportError::TimeoutUncertain(String::from(
                    "ack-timed-out-after-append",
                )))
            }
            TransportFault::TamperAckSignature => {
                let mut ack = self.inner.append_checkpoint(record)?;
                if let Some(first_sig) = ack.envelope.components.first_mut()
                    && let Some(first_byte) = first_sig.signature.first_mut()
                {
                    *first_byte ^= 0xff;
                }
                Ok(ack)
            }
            TransportFault::TamperAckSequence => {
                let mut ack = self.inner.append_checkpoint(record)?;
                ack.coordinate.sequence = ack.coordinate.sequence.saturating_add(1);
                Ok(ack)
            }
            TransportFault::ProtocolError => Err(AnchorTransportError::Protocol(
                TrustAnchorError::CorruptLog("protocol-fault"),
            )),
        }
    }

    fn read_fresh_head(
        &self,
        tenant_id: &TenantId,
        nonce: AnchorNonce,
    ) -> Result<SignedFreshHead, AnchorTransportError> {
        match self.fault {
            TransportFault::HeadUnavailable => Err(AnchorTransportError::Unavailable(
                String::from("head-offline"),
            )),
            _ => self.inner.read_fresh_head(tenant_id, nonce),
        }
    }

    fn read_rollover_marker(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
        match self.fault {
            TransportFault::HeadUnavailable => Err(AnchorTransportError::Unavailable(
                String::from("head-offline"),
            )),
            _ => self.inner.read_rollover_marker(tenant_id),
        }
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

fn tenant(uuid: &str) -> Result<TenantId, Box<dyn std::error::Error>> {
    Ok(TenantId::parse(uuid)?)
}

fn nonce(seed: u8) -> Result<AnchorNonce, TrustAnchorError> {
    AnchorNonce::from_bytes([seed; 32])
}

fn record_for(
    tenant_id: &TenantId,
    seq: u64,
    prev_digest: Sha512Digest,
    state_byte: u8,
) -> AnchoredFloorRecord {
    AnchoredFloorRecord {
        tenant_id: tenant_id.clone(),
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
        state_digest: Sha512Digest::from_bytes([state_byte; 64]),
        prev_checkpoint_digest: prev_digest,
    }
}

fn distinct_gov_keys(suite: SignatureSuite, tag: &str) -> Vec<TrustedComponentKey> {
    DeterministicCrypto::keypair(suite, tag).1
}

#[test]
fn pending_restriction_crash_cutpoints() -> TestResult {
    let dir = HermeticTempDir::new("munio-ta-cutpoints")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "cutpoints-gov");
    let (sk, pk) = DeterministicCrypto::epoch1_keypair(suite, "cutpoints");
    let auth = FileAnchorAuthority::open(
        dir.path().join("anchor"),
        AnchorAuthorityConfig::new(suite, sk)
            .with_high_water_store(open_test_high_water(&dir.path().join("highwater"))?)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                pk.clone(),
                Arc::new(DeterministicCrypto),
            )),
        DeterministicCrypto,
    )?;
    let t = tenant("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
    let mut transport = FaultInjectingTransport {
        inner: auth,
        fault: TransportFault::None,
    };
    let verifier = AnchorVerifier::new(test_policy(&gov), &pk, &DeterministicCrypto);
    let mut store = FaultableIntentStore {
        fail_before_record_pending: true,
        ..Default::default()
    };

    // Cutpoint 1: crash before pending intent is recorded locally.
    let r1 = record_for(&t, 1, GENESIS_PREV_DIGEST, 0x11);
    {
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut transport,
            verifier,
            CountingNonce(AtomicU64::new(0)),
        );
        let res = coord.advance_floor(&mut store, r1.clone());
        assert!(matches!(res, Err(CoordinatorError::LocalStore(_))));
    }
    assert_eq!(store.commit_calls, 0);
    assert!(store.floors.is_empty());
    assert!(
        inspect_tenant_log(&dir.path().join("anchor"), &t)?
            .latest
            .is_none(),
        "anchor must remain empty when crash happens before pending intent"
    );

    // Cutpoint 2: crash after pending intent is recorded, before anchor append (anchor offline).
    store.fail_before_record_pending = false;
    transport.fault = TransportFault::AppendUnavailable;
    {
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut transport,
            verifier,
            CountingNonce(AtomicU64::new(10)),
        );
        let outcome = coord.advance_floor(&mut store, r1.clone())?;
        assert_eq!(outcome, AdvanceOutcome::Pending);
    }
    assert!(store.pending.contains_key(&t));
    assert_eq!(store.commit_calls, 0);

    // Recover transport -> Cutpoint 3: crash after anchor append, before ack delivery.
    transport.fault = TransportFault::AppendTimeoutAfterCommit;
    {
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut transport,
            verifier,
            CountingNonce(AtomicU64::new(20)),
        );
        let outcome = coord.retry_pending_advance(&mut store, &t)?;
        assert_eq!(outcome, Some(AdvanceOutcome::Unknown));
    }
    assert_eq!(store.commit_calls, 0);
    assert_eq!(
        inspect_tenant_log(&dir.path().join("anchor"), &t)?.entry_count,
        1,
        "anchor durably persisted entry 1 despite timeout"
    );

    // Cutpoint 4: ack delivered, crash before local commit.
    transport.fault = TransportFault::None;
    store.fail_on_commit = true;
    {
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut transport,
            verifier,
            CountingNonce(AtomicU64::new(30)),
        );
        let res = coord.retry_pending_advance(&mut store, &t);
        assert!(matches!(res, Err(CoordinatorError::LocalStore(_))));
    }
    assert!(store.floors.is_empty());
    assert!(store.pending.contains_key(&t));

    // Cutpoint 5: local commit succeeds, crash before pending clear.
    store.fail_on_commit = false;
    store.fail_on_clear_pending = true;
    {
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut transport,
            verifier,
            CountingNonce(AtomicU64::new(40)),
        );
        let res = coord.retry_pending_advance(&mut store, &t);
        assert!(matches!(res, Err(CoordinatorError::LocalStore(_))));
    }
    assert_eq!(store.floors.get(&t).map(|c| c.epoch), Some(1));

    // Recovery after cutpoint 5 completes idempotently with zero duplicate anchor entries.
    store.fail_on_clear_pending = false;
    {
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut transport,
            verifier,
            CountingNonce(AtomicU64::new(50)),
        );
        let outcome = coord.retry_pending_advance(&mut store, &t)?;
        assert_eq!(outcome, Some(AdvanceOutcome::Committed));
    }
    assert!(store.pending.is_empty());
    let summary = inspect_tenant_log(&dir.path().join("anchor"), &t)?;
    assert_eq!(summary.entry_count, 1);

    // Advance to epoch 2, then simulate Cutpoint 6: older backup restored (epoch 1) while newer
    // endpoints were disconnected.
    let e1_digest = summary
        .latest
        .ok_or("missing latest entry 1")?
        .checkpoint_digest;
    let r2 = record_for(&t, 2, e1_digest, 0x22);
    {
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut transport,
            verifier,
            CountingNonce(AtomicU64::new(60)),
        );
        let outcome = coord.advance_floor(&mut store, r2)?;
        assert_eq!(outcome, AdvanceOutcome::Committed);
    }
    let mut issuer = AnchorChallengeIssuer::with_os_rng();
    let challenge = issuer.issue(t.clone())?;
    let head = transport.read_fresh_head(&t, challenge.nonce());
    let restored_old = RestoredFloorObservation::AssertedVerified {
        tenant_id: t.clone(),
        floors: FloorVector {
            trust_floor: 1,
            revocation_epoch: 1,
            profile_epoch: 1,
            recovery_generation: 0,
        },
    };
    let pin_scope = AnchorPinScope {
        trust_root_id: 1,
        role_id: 1,
    };
    let floor_store = InMemorySigningEpochFloorStore::new();
    let reconcile_out = verifier.evaluate_reconcile(
        challenge,
        &pin_scope,
        &floor_store,
        &restored_old,
        head,
        &[],
        4,
    );
    assert_eq!(
        reconcile_out,
        ReconcileOutcome::Reconciled(FloorVector {
            trust_floor: 2,
            revocation_epoch: 2,
            profile_epoch: 1,
            recovery_generation: 1,
        })
    );

    // Also test head-unavailable cutpoint during advance_floor (fail closed as Pending).
    transport.fault = TransportFault::HeadUnavailable;
    let summary2 = inspect_tenant_log(&dir.path().join("anchor"), &t)?;
    let e2_digest = summary2
        .latest
        .ok_or("missing latest entry 2")?
        .checkpoint_digest;
    let r3 = record_for(&t, 3, e2_digest, 0x33);
    {
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut transport,
            verifier,
            CountingNonce(AtomicU64::new(70)),
        );
        let outcome = coord.advance_floor(&mut store, r3)?;
        assert_eq!(outcome, AdvanceOutcome::Pending);
    }
    assert_eq!(store.floors.get(&t).map(|c| c.epoch), Some(2));
    Ok(())
}

#[test]
fn uncertain_ack_idempotent_retry() -> TestResult {
    let dir = HermeticTempDir::new("munio-ta-idempotent")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "idempotent-gov");
    let (sk, pk) = DeterministicCrypto::epoch1_keypair(suite, "idempotent");
    let auth = FileAnchorAuthority::open(
        dir.path().join("anchor"),
        AnchorAuthorityConfig::new(suite, sk)
            .with_high_water_store(open_test_high_water(&dir.path().join("highwater"))?)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                pk.clone(),
                Arc::new(DeterministicCrypto),
            )),
        DeterministicCrypto,
    )?;
    let t = tenant("0193a8b2-7c4d-7e01-8a9b-0123456789ac")?;
    let mut transport = FaultInjectingTransport {
        inner: auth,
        fault: TransportFault::AppendTimeoutAfterCommit,
    };
    let verifier = AnchorVerifier::new(test_policy(&gov), &pk, &DeterministicCrypto);
    let mut store = FaultableIntentStore::default();

    let r1 = record_for(&t, 1, GENESIS_PREV_DIGEST, 0x41);
    {
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut transport,
            verifier,
            CountingNonce(AtomicU64::new(0)),
        );
        let outcome = coord.advance_floor(&mut store, r1)?;
        assert_eq!(outcome, AdvanceOutcome::Unknown);
    }
    assert_eq!(store.commit_calls, 0);
    assert!(store.pending.contains_key(&t));

    // Retry with healthy transport -> idempotent Committed, still exactly 1 anchor entry.
    transport.fault = TransportFault::None;
    {
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut transport,
            verifier,
            CountingNonce(AtomicU64::new(10)),
        );
        let outcome = coord.retry_pending_advance(&mut store, &t)?;
        assert_eq!(outcome, Some(AdvanceOutcome::Committed));
    }
    assert_eq!(store.commit_calls, 1);
    assert_eq!(
        inspect_tenant_log(&dir.path().join("anchor"), &t)?.entry_count,
        1
    );

    // Stale competing intent at sequence 1 when local store already committed sequence 1 ->
    // refused fail-closed before contacting the anchor.
    let competing = record_for(&t, 1, GENESIS_PREV_DIGEST, 0x99);
    let pending_competing = competing.to_pending_advance()?;
    store.record_pending_intent(&competing, &pending_competing)?;
    {
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut transport,
            verifier,
            CountingNonce(AtomicU64::new(20)),
        );
        let res = coord.retry_pending_advance(&mut store, &t);
        assert!(matches!(
            res,
            Err(CoordinatorError::FloorAdmissionDenied(_))
        ));
    }
    assert_eq!(store.commit_calls, 1);

    // Competing conflicting checkpoint at sequence 1 from a peer whose local store is still empty
    // -> hits anchor, returns Conflict with zero commits, and clears the terminal pending intent.
    let mut peer_store = FaultableIntentStore::default();
    peer_store.record_pending_intent(&competing, &pending_competing)?;
    {
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut transport,
            verifier,
            CountingNonce(AtomicU64::new(30)),
        );
        let outcome = coord.retry_pending_advance(&mut peer_store, &t)?;
        assert_eq!(outcome, Some(AdvanceOutcome::Conflict));
    }
    assert_eq!(peer_store.commit_calls, 0);
    assert!(peer_store.pending.is_empty());
    Ok(())
}

#[test]
fn checkpoint_ack_before_use() -> TestResult {
    let dir = HermeticTempDir::new("munio-ta-ack-before-use")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "ack-before-use-gov");
    let (sk, pk) = DeterministicCrypto::epoch1_keypair(suite, "ack-before-use");
    let auth = FileAnchorAuthority::open(
        dir.path().join("anchor"),
        AnchorAuthorityConfig::new(suite, sk)
            .with_high_water_store(open_test_high_water(&dir.path().join("highwater"))?)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                pk.clone(),
                Arc::new(DeterministicCrypto),
            )),
        DeterministicCrypto,
    )?;
    let t = tenant("0193a8b2-7c4d-7e01-8a9b-0123456789ad")?;
    let verifier = AnchorVerifier::new(test_policy(&gov), &pk, &DeterministicCrypto);
    let mut store = FaultableIntentStore::default();

    // 1. Forged signature in ack -> fails closed with Anchor error and never commits locally.
    let mut transport = FaultInjectingTransport {
        inner: auth,
        fault: TransportFault::TamperAckSignature,
    };
    let r1 = record_for(&t, 1, GENESIS_PREV_DIGEST, 0x51);
    {
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut transport,
            verifier,
            CountingNonce(AtomicU64::new(0)),
        );
        let res = coord.advance_floor(&mut store, r1);
        assert!(matches!(
            res,
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(_)
            ))
        ));
    }
    assert_eq!(store.commit_calls, 0);
    assert!(store.floors.is_empty());

    // 2. Tampered coordinate in ack -> fails closed with Anchor error and never commits locally.
    transport.fault = TransportFault::TamperAckSequence;
    {
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut transport,
            verifier,
            CountingNonce(AtomicU64::new(10)),
        );
        let res = coord.retry_pending_advance(&mut store, &t);
        assert!(matches!(
            res,
            Err(CoordinatorError::Anchor(
                TrustAnchorError::CoordinateMismatch
            ))
        ));
    }
    assert_eq!(store.commit_calls, 0);

    // 3. Non-conflict protocol error -> fails closed with Anchor error and never commits locally.
    transport.fault = TransportFault::ProtocolError;
    {
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut transport,
            verifier,
            CountingNonce(AtomicU64::new(20)),
        );
        let res = coord.retry_pending_advance(&mut store, &t);
        assert!(matches!(
            res,
            Err(CoordinatorError::Anchor(TrustAnchorError::CorruptLog(_)))
        ));
    }
    assert_eq!(store.commit_calls, 0);

    // 4. Genuine verified ack finally unlocks local commit.
    transport.fault = TransportFault::None;
    {
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut transport,
            verifier,
            CountingNonce(AtomicU64::new(30)),
        );
        let outcome = coord.retry_pending_advance(&mut store, &t)?;
        assert_eq!(outcome, Some(AdvanceOutcome::Committed));
    }
    assert_eq!(store.commit_calls, 1);
    assert_eq!(store.floors.get(&t).map(|c| c.epoch), Some(1));
    Ok(())
}

#[test]
fn self_restore_with_and_without_anchor() -> TestResult {
    let dir = HermeticTempDir::new("munio-ta-restore")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "restore-gov");
    let (sk, pk) = DeterministicCrypto::epoch1_keypair(suite, "restore");
    let mut auth = FileAnchorAuthority::open(
        dir.path().join("anchor"),
        AnchorAuthorityConfig::new(suite, sk)
            .with_high_water_store(open_test_high_water(&dir.path().join("highwater"))?)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                pk.clone(),
                Arc::new(DeterministicCrypto),
            )),
        DeterministicCrypto,
    )?;
    let verifier = AnchorVerifier::new(test_policy(&gov), &pk, &DeterministicCrypto);
    let t = tenant("0193a8b2-7c4d-7e01-8a9b-0123456789ae")?;

    let r1 = record_for(&t, 1, GENESIS_PREV_DIGEST, 0x61);
    let a1 = auth.append_checkpoint(r1)?;
    let r2 = record_for(&t, 2, a1.checkpoint_digest, 0x62);
    let a2 = auth.append_checkpoint(r2)?;
    let r3 = record_for(&t, 3, a2.checkpoint_digest, 0x63);
    let a3 = auth.append_checkpoint(r3)?;

    let mut issuer = AnchorChallengeIssuer::with_os_rng();
    let full_replay = auth.replay_from(&t, 1)?;
    assert_eq!(full_replay.len(), 3);

    let pin_scope = AnchorPinScope {
        trust_root_id: 1,
        role_id: 1,
    };
    let floor_store = InMemorySigningEpochFloorStore::new();

    // 1. Restoring older backup (epoch 1) with valid contiguous replay chain -> ReplayRequired.
    let c1 = issuer.issue(t.clone())?;
    let head1 = auth.read_fresh_head(&t, c1.nonce())?;
    let decision = verifier.evaluate_restore_admission(RestoreAdmissionInput {
        challenge: c1,
        anchor_pin_scope: pin_scope,
        signing_epoch_floor_store: &floor_store,
        backup_tenant: &t,
        backup_epoch: 1,
        backup_digest: &a1.checkpoint_digest,
        local_epoch: 1,
        head_result: Ok(head1),
        replay_evidence: RestoreReplayEvidence::Entries(&full_replay),
    });
    assert_eq!(decision, RestoreDecision::ReplayRequired);

    // 2. Restoring older backup WITHOUT replay chain -> Refused.
    let c2 = issuer.issue(t.clone())?;
    let head2 = auth.read_fresh_head(&t, c2.nonce())?;
    let decision_no_chain = verifier.evaluate_restore_admission(RestoreAdmissionInput {
        challenge: c2,
        anchor_pin_scope: pin_scope,
        signing_epoch_floor_store: &floor_store,
        backup_tenant: &t,
        backup_epoch: 1,
        backup_digest: &a1.checkpoint_digest,
        local_epoch: 1,
        head_result: Ok(head2),
        replay_evidence: RestoreReplayEvidence::NotProvided,
    });
    assert_eq!(decision_no_chain, RestoreDecision::Refused);

    // 3. Restoring backup with equivocating digest at latest epoch -> DigestMismatch.
    let c3 = issuer.issue(t.clone())?;
    let head3 = auth.read_fresh_head(&t, c3.nonce())?;
    let decision_equiv = verifier.evaluate_restore_admission(RestoreAdmissionInput {
        challenge: c3,
        anchor_pin_scope: pin_scope,
        signing_epoch_floor_store: &floor_store,
        backup_tenant: &t,
        backup_epoch: 3,
        backup_digest: &Sha512Digest::from_bytes([0xee; 64]),
        local_epoch: 3,
        head_result: Ok(head3),
        replay_evidence: RestoreReplayEvidence::NotProvided,
    });
    assert_eq!(decision_equiv, RestoreDecision::DigestMismatch);

    // 4. Restoring matching latest backup (epoch 3, exact digest) -> Admit.
    let c4 = issuer.issue(t.clone())?;
    let head4 = auth.read_fresh_head(&t, c4.nonce())?;
    let decision_admit = verifier.evaluate_restore_admission(RestoreAdmissionInput {
        challenge: c4,
        anchor_pin_scope: pin_scope,
        signing_epoch_floor_store: &floor_store,
        backup_tenant: &t,
        backup_epoch: 3,
        backup_digest: &a3.checkpoint_digest,
        local_epoch: 3,
        head_result: Ok(head4),
        replay_evidence: RestoreReplayEvidence::NotProvided,
    });
    assert_eq!(decision_admit, RestoreDecision::Admit);

    // 5. Restoring when anchor is missing/unavailable -> Refused (fail closed).
    let c5 = issuer.issue(t.clone())?;
    let decision_missing = verifier.evaluate_restore_admission(RestoreAdmissionInput {
        challenge: c5,
        anchor_pin_scope: pin_scope,
        signing_epoch_floor_store: &floor_store,
        backup_tenant: &t,
        backup_epoch: 3,
        backup_digest: &a3.checkpoint_digest,
        local_epoch: 3,
        head_result: Err(AnchorTransportError::Unavailable(String::from("offline"))),
        replay_evidence: RestoreReplayEvidence::NotProvided,
    });
    assert_eq!(decision_missing, RestoreDecision::Refused);
    Ok(())
}

#[test]
fn stale_checkpoint_replay() -> TestResult {
    let dir = HermeticTempDir::new("munio-ta-stale")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "stale-gov");
    let (sk, pk) = DeterministicCrypto::epoch1_keypair(suite, "stale");
    let mut auth = FileAnchorAuthority::open(
        dir.path().join("anchor"),
        AnchorAuthorityConfig::new(suite, sk)
            .with_high_water_store(open_test_high_water(&dir.path().join("highwater"))?)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                pk.clone(),
                Arc::new(DeterministicCrypto),
            )),
        DeterministicCrypto,
    )?;
    let verifier = AnchorVerifier::new(test_policy(&gov), &pk, &DeterministicCrypto);
    let t = tenant("0193a8b2-7c4d-7e01-8a9b-0123456789af")?;

    let r1 = record_for(&t, 1, GENESIS_PREV_DIGEST, 0x71);
    let a1 = auth.append_checkpoint(r1)?;

    let mut issuer = AnchorChallengeIssuer::with_os_rng();
    let old_challenge = issuer.issue(t.clone())?;
    let captured_head = auth.read_fresh_head(&t, old_challenge.nonce())?;

    let pin_scope = AnchorPinScope {
        trust_root_id: 1,
        role_id: 1,
    };
    let floor_store = InMemorySigningEpochFloorStore::new();

    // Replaying `captured_head` against a fresh challenge must fail with StaleNonce.
    let fresh_c1 = issuer.issue(t.clone())?;
    let res = verifier.verify_fresh_head(&captured_head, fresh_c1, &pin_scope, &floor_store);
    assert_eq!(res, Err(TrustAnchorError::StaleNonce));

    // Kernel anchor read mapping produces AnchorRead::Stale.
    let fresh_c2 = issuer.issue(t.clone())?;
    assert_eq!(
        verifier.to_anchor_read(
            Ok(captured_head.clone()),
            fresh_c2,
            &pin_scope,
            &floor_store,
        ),
        AnchorRead::Stale
    );

    // Reconcile fails closed to RecoveryRequired even when receipts exist.
    let restored = RestoredFloorObservation::AssertedVerified {
        tenant_id: t.clone(),
        floors: FloorVector {
            trust_floor: 1,
            revocation_epoch: 1,
            profile_epoch: 1,
            recovery_generation: 0,
        },
    };
    let receipt = FloorReceiptObservation::AssertedVerified {
        tenant_id: t.clone(),
        floors: FloorVector {
            trust_floor: 2,
            revocation_epoch: 2,
            profile_epoch: 1,
            recovery_generation: 0,
        },
    };
    let fresh_c3 = issuer.issue(t.clone())?;
    let reconcile_out = verifier.evaluate_reconcile(
        fresh_c3,
        &pin_scope,
        &floor_store,
        &restored,
        Ok(captured_head.clone()),
        &[receipt],
        4,
    );
    assert_eq!(reconcile_out, ReconcileOutcome::RecoveryRequired);

    // Restore admission also refuses stale heads.
    let fresh_c4 = issuer.issue(t.clone())?;
    let restore_out = verifier.evaluate_restore_admission(RestoreAdmissionInput {
        challenge: fresh_c4,
        anchor_pin_scope: pin_scope,
        signing_epoch_floor_store: &floor_store,
        backup_tenant: &t,
        backup_epoch: 1,
        backup_digest: &a1.checkpoint_digest,
        local_epoch: 1,
        head_result: Ok(captured_head),
        replay_evidence: RestoreReplayEvidence::NotProvided,
    });
    assert_eq!(restore_out, RestoreDecision::Refused);
    Ok(())
}

#[test]
fn deterministic_property_nonce_log_roundtrip_and_monotonic_chain() -> TestResult {
    let mut rng = DeterministicRng::new(0x5eed_cafe_1234_5678);
    for _ in 0..128 {
        let mut raw = [0u8; 32];
        for b in &mut raw {
            *b = rng.next_u8();
        }
        if raw.iter().any(|&b| b != 0) {
            let n = AnchorNonce::from_bytes(raw)?;
            assert_eq!(AnchorNonce::from_hex(&n.to_hex()), Ok(n));
            assert_eq!(n.as_bytes(), &raw);
        } else {
            assert!(AnchorNonce::from_bytes(raw).is_err());
        }
    }

    // Multi-step hash chain and log-line roundtrip verification property.
    let dir = HermeticTempDir::new("munio-ta-prop-chain")?;
    let anchor_dir = dir.path().join("anchor");
    initialize_anchor_dir(&anchor_dir)?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "prop-chain-gov");
    let (sk, pk) = DeterministicCrypto::epoch1_keypair(suite, "prop-chain");
    let mut auth = FileAnchorAuthority::open(
        &anchor_dir,
        AnchorAuthorityConfig::new(suite, sk)
            .with_high_water_store(open_test_high_water(&dir.path().join("highwater"))?)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                pk.clone(),
                Arc::new(DeterministicCrypto),
            )),
        DeterministicCrypto,
    )?;
    let verifier = AnchorVerifier::new(test_policy(&gov), &pk, &DeterministicCrypto);
    let t = tenant("0193a8b2-7c4d-7e01-8a9b-0123456789b0")?;
    let mut prev = GENESIS_PREV_DIGEST;
    for seq in 1..=8 {
        let mut state = [0u8; 64];
        for b in &mut state {
            *b = rng.next_u8();
        }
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
            state_digest: Sha512Digest::from_bytes(state),
            prev_checkpoint_digest: prev,
        };
        let ack = auth.append_checkpoint(rec)?;
        prev = ack.checkpoint_digest;
    }
    let replay = auth.replay_from(&t, 1)?;
    for entry in &replay {
        let line = encode_log_entry_line(entry)?;
        let decoded = decode_log_entry_line(&line)?;
        assert_eq!(&decoded, entry);
    }
    let chain = verifier.verify_replay_chain(&t, &replay, 1, 8, &prev)?;
    assert!(matches!(
        chain,
        AssertedReplayChain::AssertedComplete { .. }
    ));
    Ok(())
}

#[test]
fn anchor_head_payload_empty_maps_to_missing() -> TestResult {
    let dir = HermeticTempDir::new("munio-ta-empty")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "empty-gov");
    let (sk, pk) = DeterministicCrypto::epoch1_keypair(suite, "empty");
    let auth = FileAnchorAuthority::open(
        dir.path().join("anchor"),
        AnchorAuthorityConfig::new(suite, sk)
            .with_high_water_store(open_test_high_water(&dir.path().join("highwater"))?)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                pk.clone(),
                Arc::new(DeterministicCrypto),
            )),
        DeterministicCrypto,
    )?;
    let verifier = AnchorVerifier::new(test_policy(&gov), &pk, &DeterministicCrypto);
    let t = tenant("0193a8b2-7c4d-7e01-8a9b-0123456789b1")?;
    let mut issuer = AnchorChallengeIssuer::with_os_rng();
    let c1 = issuer.issue(t.clone())?;
    let head1 = auth.read_fresh_head(&t, c1.nonce())?;
    let pin_scope = AnchorPinScope {
        trust_root_id: 1,
        role_id: 1,
    };
    let floor_store = InMemorySigningEpochFloorStore::new();
    let verified = verifier.verify_fresh_head(&head1, c1, &pin_scope, &floor_store)?;
    assert!(matches!(verified, AnchorHeadPayload::Empty { .. }));
    let c2 = issuer.issue(t.clone())?;
    let head2 = auth.read_fresh_head(&t, c2.nonce())?;
    assert_eq!(
        verifier.to_anchor_read(Ok(head2), c2, &pin_scope, &floor_store),
        AnchorRead::Missing
    );
    Ok(())
}

struct CountingNonce(AtomicU64);

impl NonceProvider for CountingNonce {
    fn next_nonce(&self) -> Result<AnchorNonce, TrustAnchorError> {
        let v = self.0.fetch_add(1, Ordering::Relaxed) + 1;
        let mut raw = [0u8; 32];
        raw[..8].copy_from_slice(&v.to_le_bytes());
        AnchorNonce::from_bytes(raw)
    }
}

#[test]
fn verified_client_recovers_after_append_committed_ack_lost() -> TestResult {
    let dir = HermeticTempDir::new("munio-ta-client-ack-lost")?;
    let anchor_dir = dir.path().join("anchor");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "ack-lost-gov");
    let (sk, pk) = DeterministicCrypto::epoch1_keypair(suite, "ack-lost");
    let (sk_retry, _) = DeterministicCrypto::keypair(suite, "ack-lost");
    let hw_dir = dir.path().join("highwater");
    let auth = FileAnchorAuthority::open(
        &anchor_dir,
        AnchorAuthorityConfig::new(suite, sk)
            .with_high_water_store(open_test_high_water(&hw_dir)?)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                pk.clone(),
                Arc::new(DeterministicCrypto),
            )),
        DeterministicCrypto,
    )?;
    let verifier = AnchorVerifier::new(test_policy(&gov), &pk, &DeterministicCrypto);
    let t = tenant("0193a8b2-7c4d-7e01-8a9b-0123456789b2")?;

    let cp1 = FloorCheckpoint {
        tenant_id: t.clone(),
        epoch: 1,
        state_digest: Sha512Digest::from_bytes([0xaa; 64]),
    };

    // First attempt: anchor commits entry 1, then transport drops the ack.
    let faulty = FaultInjectingTransport {
        inner: auth,
        fault: TransportFault::AppendTimeoutAfterCommit,
    };
    let mut faulty_client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
        faulty,
        verifier,
        CountingNonce(AtomicU64::new(0)),
        1,
        1,
        1,
    )?;
    let pending1 = PendingAdvance {
        tenant_id: t.clone(),
        trust_root_id: 1,
        role_id: 1,
        sequence: 1,
        checkpoint_digest: cp1.state_digest,
    };
    assert_eq!(
        faulty_client.acknowledge_pending(&pending1)?,
        AnchorAckState::uncertain()
    );
    drop(faulty_client);

    // Retry with healthy transport: client sees anchored head at seq 1, replays and authenticates
    // the committed record, and completes idempotently without duplicating log entries.
    let auth_retry = FileAnchorAuthority::open(
        &anchor_dir,
        AnchorAuthorityConfig::new(suite, sk_retry)
            .with_high_water_store(reopen_test_high_water(&hw_dir)?)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                pk.clone(),
                Arc::new(DeterministicCrypto),
            )),
        DeterministicCrypto,
    )?;
    let mut healthy_client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
        auth_retry,
        verifier,
        CountingNonce(AtomicU64::new(10)),
        1,
        1,
        1,
    )?;
    assert_eq!(
        healthy_client.acknowledge_pending(&pending1)?,
        AnchorAckState::asserted_verified(AnchorAckRecord::asserted_verified(
            t.clone(),
            1,
            1,
            1,
            cp1.state_digest,
        ))
    );
    assert_eq!(
        healthy_client
            .latest_anchor(&t)?
            .map(AssertedAnchorCheckpoint::into_checkpoint),
        Some(cp1)
    );
    assert_eq!(inspect_tenant_log(&anchor_dir, &t)?.entry_count, 1);

    // Conflicting state digest at epoch 1 is refused with Conflict.
    let conflicting = PendingAdvance {
        tenant_id: t,
        trust_root_id: 1,
        role_id: 1,
        sequence: 1,
        checkpoint_digest: Sha512Digest::from_bytes([0xbb; 64]),
    };
    assert_eq!(
        healthy_client.acknowledge_pending(&conflicting),
        Err(TrustAnchorError::Conflict { sequence: 1 })
    );
    Ok(())
}

#[test]
fn compaction_rollover_authenticated_verification_and_domain_separation() -> TestResult {
    let dir = HermeticTempDir::new("munio-ta-compaction-auth")?;
    let anchor_dir = dir.path().join("anchor");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (sk, pk) = DeterministicCrypto::epoch1_keypair(suite, "compact-auth");
    let (_, gov_pk) = DeterministicCrypto::keypair(suite, "gov-auth");
    let t = tenant("0193a8b2-7c4d-7e01-8a9b-0123456789b3")?;

    // Authority open refuses any anchor signing key listed in excluded_governance_keys.
    let (bad_sk, _) = DeterministicCrypto::keypair(suite, "compact-auth");
    let mut bad_cfg = AnchorAuthorityConfig::new(suite, bad_sk)
        .with_high_water_store(open_test_high_water(&dir.path().join("highwater-bad"))?)
        .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
            pk.clone(),
            Arc::new(DeterministicCrypto),
        ));
    bad_cfg.excluded_governance_keys = vec![pk[0].trusted_keys[0].clone()];
    assert!(matches!(
        FileAnchorAuthority::open(&anchor_dir, bad_cfg, DeterministicCrypto),
        Err(TrustAnchorError::InvalidInput(_))
    ));

    let (auth_sk, _) = DeterministicCrypto::keypair(suite, "compact-auth");
    let mut cfg = AnchorAuthorityConfig::new(suite, auth_sk)
        .with_high_water_store(open_test_high_water(&dir.path().join("highwater"))?)
        .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
            pk.clone(),
            Arc::new(DeterministicCrypto),
        ));
    cfg.excluded_governance_keys.clone_from(&gov_pk);
    let mut auth = FileAnchorAuthority::open(&anchor_dir, cfg, DeterministicCrypto)?;

    let mut prev = GENESIS_PREV_DIGEST;
    for seq in 1..=5 {
        let rec = record_for(&t, seq, prev, u8::try_from(seq)?);
        let ack = auth.append_checkpoint(rec)?;
        prev = ack.checkpoint_digest;
    }

    // Compact to retain the last 2 entries (sequences 4..=5) behind a signed rollover marker.
    let retired = auth.compact_tenant_log(&t, 2)?;
    assert_eq!(retired, 3);

    // Append sequence 6 after compaction and authenticate the full log.
    let ack6 = auth.append_checkpoint(record_for(&t, 6, prev, 6))?;
    let policy = test_policy(&gov_pk);
    let verifier = AnchorVerifier::new(policy, &pk, &DeterministicCrypto);
    let summary = verify_tenant_log_snapshot_without_rollback_check(
        &anchor_dir,
        &t,
        &policy,
        &pk,
        &DeterministicCrypto,
        DEFAULT_MAX_LOG_BYTES,
    )?;
    assert_eq!(summary.first_retained_sequence, Some(4));
    assert_eq!(summary.entry_count, 3);
    assert_eq!(
        summary.latest.map(|e| e.checkpoint_digest),
        Some(ack6.checkpoint_digest)
    );

    // Retired sequence 2 reports HistoryCompacted on replay.
    assert_eq!(
        auth.replay_from(&t, 2),
        Err(TrustAnchorError::HistoryCompacted {
            earliest_retained: 4,
            requested: 2,
        })
    );

    // Envelope signed under SignatureDomain::TrustRootUpdate is rejected by AnchorVerifier.
    let mut issuer = AnchorChallengeIssuer::with_os_rng();
    let challenge = issuer.issue(t.clone())?;
    let head = auth.read_fresh_head(&t, challenge.nonce())?;
    let wrong_domain_env = sign_cosignature_envelope(
        SignatureDomain::TrustRootUpdate,
        suite,
        &head.envelope.canonical_subject,
        &sk,
        &DeterministicCrypto,
    )?;
    let mut bad_head = head;
    bad_head.envelope = wrong_domain_env;
    let pin_scope = AnchorPinScope {
        trust_root_id: 1,
        role_id: 1,
    };
    let floor_store = InMemorySigningEpochFloorStore::new();
    assert!(matches!(
        verifier.verify_fresh_head(&bad_head, challenge, &pin_scope, &floor_store),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    Ok(())
}

#[test]
fn durable_file_high_water_store_detects_cross_restart_snapshot_rollback_and_deletion() -> TestResult
{
    let dir = HermeticTempDir::new("munio-anchor-durable-hwm")?;
    let anchor_dir = dir.path().join("anchor");
    let hw_dir = dir.path().join("highwater");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (sk_1, pk) = DeterministicCrypto::epoch1_keypair(suite, "durable-hwm");
    let (sk_2, _) = DeterministicCrypto::keypair(suite, "durable-hwm");
    let (_, gov_pk) = DeterministicCrypto::keypair(suite, "durable-hwm-gov");
    let t = tenant("71717171-7171-4717-8717-717171717171")?;

    // 1. Open authority backed by durable FileTenantHighWaterStore and append seq 1 & seq 2.
    let hw_store_1 = Arc::new(FileTenantHighWaterStore::create(&hw_dir)?);
    let cfg_1 = AnchorAuthorityConfig::new(suite, sk_1)
        .with_excluded_governance_keys(gov_pk.clone())
        .with_high_water_store(hw_store_1)
        .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
            pk.clone(),
            Arc::new(DeterministicCrypto),
        ));
    let mut auth = FileAnchorAuthority::open(&anchor_dir, cfg_1, DeterministicCrypto)?;
    let ack1 = auth.append_checkpoint(record_for(&t, 1, GENESIS_PREV_DIGEST, 1))?;
    let log_path = anchor_dir
        .join("tenants")
        .join(format!("{}.anchor.log", t.as_str()));
    let snapshot_seq1 = fs::read(&log_path)?;
    let _ack2 = auth.append_checkpoint(record_for(&t, 2, ack1.checkpoint_digest, 2))?;
    drop(auth);

    // 2. Simulate whole-file snapshot rollback back to seq 1, then reopen with a fresh
    //    FileTenantHighWaterStore pointing at the same out-of-domain high-water directory.
    write_test_restricted_file(&log_path, &snapshot_seq1)?;
    let hw_store_2 = Arc::new(FileTenantHighWaterStore::open_existing(&hw_dir)?);
    let cfg_2 = AnchorAuthorityConfig::new(suite, sk_2)
        .with_excluded_governance_keys(gov_pk.clone())
        .with_high_water_store(hw_store_2)
        .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
            pk.clone(),
            Arc::new(DeterministicCrypto),
        ));
    let reopened = FileAnchorAuthority::open(&anchor_dir, cfg_2, DeterministicCrypto)?;
    assert_eq!(
        reopened.read_fresh_head(&t, nonce(91)?),
        Err(TrustAnchorError::SequenceRegression {
            current: 2,
            candidate: 1,
        })
    );

    // Offline authenticated verification with FileTenantHighWaterStore also detects the rollback.
    let policy = test_policy(&gov_pk);
    let verify_hw = FileTenantHighWaterStore::open_existing(&hw_dir)?;
    assert_eq!(
        verify_tenant_log_authenticated_with_high_water(
            &anchor_dir,
            &t,
            &policy,
            &pk,
            &DeterministicCrypto,
            DEFAULT_MAX_LOG_BYTES,
            &verify_hw,
        ),
        Err(TrustAnchorError::SequenceRegression {
            current: 2,
            candidate: 1,
        })
    );

    // 3. Complete tenant log deletion also fails closed across restarts.
    fs::remove_file(&log_path)?;
    assert_eq!(
        reopened.read_fresh_head(&t, nonce(92)?),
        Err(TrustAnchorError::SequenceRegression {
            current: 2,
            candidate: 0,
        })
    );
    assert_eq!(
        verify_tenant_log_authenticated_with_high_water(
            &anchor_dir,
            &t,
            &policy,
            &pk,
            &DeterministicCrypto,
            DEFAULT_MAX_LOG_BYTES,
            &verify_hw,
        ),
        Err(TrustAnchorError::SequenceRegression {
            current: 2,
            candidate: 0,
        })
    );
    Ok(())
}

#[test]
fn external_crate_generic_constructors_enforce_strict_nonce_quota_and_csprng_opt_in_enables_sliding_window()
-> TestResult {
    struct ExternalSeqNonce(AtomicU64);

    impl NonceProvider for ExternalSeqNonce {
        fn next_nonce(&self) -> Result<AnchorNonce, TrustAnchorError> {
            let v = self.0.fetch_add(1, Ordering::Relaxed) + 1;
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&v.to_le_bytes());
            AnchorNonce::from_bytes(bytes)
        }
    }

    let dir = HermeticTempDir::new("munio-anchor-ext-nonce-quota")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "ext-nonce-gov");
    let (sk, pk) = DeterministicCrypto::epoch1_keypair(suite, "ext-nonce");
    let mut auth = FileAnchorAuthority::open(
        dir.path().join("anchor"),
        AnchorAuthorityConfig::new(suite, sk)
            .with_high_water_store(open_test_high_water(&dir.path().join("highwater"))?)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                pk.clone(),
                Arc::new(DeterministicCrypto),
            )),
        DeterministicCrypto,
    )?;
    let t = tenant("72727272-7272-4727-8727-727272727272")?;
    let zero_digest = Sha512Digest::from_bytes([0u8; 64]);
    let policy = test_policy(&gov);
    let verifier = AnchorVerifier::new(policy, &pk, &DeterministicCrypto);

    // 1. Test-support AnchorFirstCoordinator::new_with_test_nonce_provider with external
    //    NonceProvider fails closed at quota.
    let mut local = FaultableIntentStore::default();
    {
        let mut coord = AnchorFirstCoordinator::new_with_test_nonce_provider(
            &mut auth,
            verifier,
            ExternalSeqNonce(AtomicU64::new(0)),
        )
        .with_max_tracked_nonces(2)?;
        for _ in 0..2 {
            let _ =
                coord.evaluate_restore_admission_live(&mut local, &t, &t, 0, &zero_digest, 0)?;
        }
        assert_eq!(
            coord.evaluate_restore_admission_live(&mut local, &t, &t, 0, &zero_digest, 0),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::NonceQuotaExhausted
            ))
        );
    }

    // 2. AnchorFirstCoordinator::new with OsRngNonceProvider defaults to bounded sliding-window
    //    deduplication (never stalling on NonceQuotaExhausted) and still supports explicit rotation.
    let pinned_policy = test_policy(&gov).with_expected_anchor_id(auth.anchor_id());
    let pinned_verifier = AnchorVerifier::new(pinned_policy, &pk, &DeterministicCrypto);
    {
        let mut coord =
            AnchorFirstCoordinator::new(&mut auth, pinned_verifier, OsRngNonceProvider)?
                .with_max_tracked_nonces(2)?;
        for _ in 0..5 {
            let _ =
                coord.evaluate_restore_admission_live(&mut local, &t, &t, 0, &zero_digest, 0)?;
        }
        coord.rotate_csprng_nonce_tracker();
        let _ = coord.evaluate_restore_admission_live(&mut local, &t, &t, 0, &zero_digest, 0)?;
    }

    // 3. Explicit CSPRNG sliding-window constructors on AnchorFirstCoordinator advance past the
    //    configured window without stalling.
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut auth, pinned_verifier)?
            .with_max_tracked_nonces(2)?;
        for _ in 0..5 {
            let _ =
                coord.evaluate_restore_admission_live(&mut local, &t, &t, 0, &zero_digest, 0)?;
        }
    }
    {
        let mut coord =
            AnchorFirstCoordinator::new(&mut auth, pinned_verifier, OsRngNonceProvider)?
                .with_csprng_sliding_window(2)?;
        for _ in 0..5 {
            let _ =
                coord.evaluate_restore_admission_live(&mut local, &t, &t, 0, &zero_digest, 0)?;
        }
    }

    struct ReadOnlyRefTransport<'a, T>(&'a T);

    impl<T: AnchorTransport> AnchorTransport for ReadOnlyRefTransport<'_, T> {
        fn append_checkpoint(
            &mut self,
            _record: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            Err(AnchorTransportError::Unavailable(String::from("read-only")))
        }

        fn read_fresh_head(
            &self,
            tenant_id: &TenantId,
            nonce: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            self.0.read_fresh_head(tenant_id, nonce)
        }

        fn read_rollover_marker(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            self.0.read_rollover_marker(tenant_id)
        }

        fn lookup_by_digest(
            &self,
            tenant_id: &TenantId,
            checkpoint_digest: &Sha512Digest,
        ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
            self.0.lookup_by_digest(tenant_id, checkpoint_digest)
        }

        fn replay_from(
            &self,
            tenant_id: &TenantId,
            from_sequence: u64,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            self.0.replay_from(tenant_id, from_sequence)
        }

        fn replay_range(
            &self,
            tenant_id: &TenantId,
            from_sequence: u64,
            max_entries: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            self.0.replay_range(tenant_id, from_sequence, max_entries)
        }
    }

    // 4. Test-support VerifiedFreshnessAnchorClient::new_with_test_nonce_provider enforces strict
    //    lifetime quota, while CSPRNG VerifiedFreshnessAnchorClient::new defaults to sliding-window
    //    deduplication and supports explicit rotation.
    {
        let client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
            ReadOnlyRefTransport(&auth),
            verifier,
            ExternalSeqNonce(AtomicU64::new(100)),
            1,
            1,
            1,
        )?
        .with_max_tracked_nonces(2)?;
        for _ in 0..2 {
            let _ = client.latest_anchor(&t)?;
        }
        assert_eq!(
            client.latest_anchor(&t),
            Err(TrustAnchorError::NonceQuotaExhausted)
        );
    }
    {
        let client = VerifiedFreshnessAnchorClient::new(
            ReadOnlyRefTransport(&auth),
            pinned_verifier,
            OsRngNonceProvider,
            Arc::new(InMemorySigningEpochFloorStore::new()),
            1,
            1,
            1,
        )?
        .with_max_tracked_nonces(2)?;
        for _ in 0..5 {
            let _ = client.latest_anchor(&t)?;
        }
        client.rotate_csprng_nonce_tracker()?;
        let _ = client.latest_anchor(&t)?;
    }

    // 5. Explicit CSPRNG sliding-window constructors on VerifiedFreshnessAnchorClient advance
    //    past the configured window without stalling.
    {
        let client = VerifiedFreshnessAnchorClient::with_os_rng(
            ReadOnlyRefTransport(&auth),
            pinned_verifier,
            Arc::new(InMemorySigningEpochFloorStore::new()),
            1,
            1,
            1,
        )?
        .with_max_tracked_nonces(2)?;
        for _ in 0..5 {
            let _ = client.latest_anchor(&t)?;
        }
    }
    {
        let client = VerifiedFreshnessAnchorClient::new(
            ReadOnlyRefTransport(&auth),
            pinned_verifier,
            OsRngNonceProvider,
            Arc::new(InMemorySigningEpochFloorStore::new()),
            1,
            1,
            1,
        )?
        .with_csprng_sliding_window(2)?;
        for _ in 0..5 {
            let _ = client.latest_anchor(&t)?;
        }
    }

    Ok(())
}

#[test]
fn strict_client_blocks_out_of_policy_writes_and_authority_bounds_tenant_tail_cache() -> TestResult
{
    let dir = HermeticTempDir::new("munio-anchor-strict-and-lru")?;
    let anchor_dir = dir.path().join("anchor");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "strict-lru-gov");
    let (sk, pk) = DeterministicCrypto::epoch1_keypair(suite, "strict-lru");
    let mut auth = FileAnchorAuthority::open(
        &anchor_dir,
        AnchorAuthorityConfig::new(suite, sk)
            .with_high_water_store(open_test_high_water(&dir.path().join("highwater"))?)
            .with_excluded_governance_keys(gov.clone())
            .with_max_cached_tenants(2)
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                pk.clone(),
                Arc::new(DeterministicCrypto),
            )),
        DeterministicCrypto,
    )?;
    assert_eq!(auth.max_cached_tenants(), 2);

    let strict_policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_checkpoint_trust_binding(1, 1)
        .with_key_set_epoch(1)
        .with_expected_anchor_id(auth.anchor_id());
    let strict_verifier = AnchorVerifier::new(strict_policy, &pk, &DeterministicCrypto);

    let t1 = tenant("81818181-8181-4818-8818-818181818181")?;
    let t2 = tenant("82828282-8282-4828-8828-828282828282")?;
    let t3 = tenant("83838383-8383-4838-8838-838383838383")?;

    // Strict coordinator refuses an out-of-policy candidate BEFORE touching the permissive authority.
    let mut store = FaultableIntentStore::default();
    let mut bad_rec = record_for(&t1, 1, GENESIS_PREV_DIGEST, 1);
    bad_rec.key_set_epoch = 2;
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut auth, strict_verifier)?;
        assert!(matches!(
            coord.advance_floor(&mut store, bad_rec),
            Err(CoordinatorError::Anchor(
                TrustAnchorError::VerificationFailed(_)
            ))
        ));
    }
    assert!(store.pending.is_empty());
    assert_eq!(inspect_tenant_log(&anchor_dir, &t1)?.entry_count, 0);

    // Authority bounds its in-memory tenant tail cache to 2 entries across 3 tenants while
    // preserving full on-disk chain continuity after eviction and cold reload.
    let a1 = auth.append_checkpoint(record_for(&t1, 1, GENESIS_PREV_DIGEST, 11))?;
    let _a2 = auth.append_checkpoint(record_for(&t2, 1, GENESIS_PREV_DIGEST, 12))?;
    assert_eq!(auth.cached_tenant_count(), 2);
    let _a3 = auth.append_checkpoint(record_for(&t3, 1, GENESIS_PREV_DIGEST, 13))?;
    assert_eq!(auth.cached_tenant_count(), 2);
    let _a1_next = auth.append_checkpoint(record_for(&t1, 2, a1.checkpoint_digest, 14))?;
    assert_eq!(auth.cached_tenant_count(), 2);
    assert_eq!(inspect_tenant_log(&anchor_dir, &t1)?.entry_count, 2);

    Ok(())
}

#[test]
fn multi_component_cosignature_tamper_truncate_and_reorder_fail_across_all_four_verifiers()
-> TestResult {
    let dir = HermeticTempDir::new("munio-anchor-multi-comp-neg")?;
    let anchor_dir = dir.path().join("anchor");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "multi-comp-gov");
    let (sk, pk) = DeterministicCrypto::epoch1_keypair(suite, "multi-comp-anc");
    let mut auth = FileAnchorAuthority::open(
        &anchor_dir,
        AnchorAuthorityConfig::new(suite, sk)
            .with_high_water_store(open_test_high_water(&dir.path().join("highwater"))?)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                pk.clone(),
                Arc::new(DeterministicCrypto),
            )),
        DeterministicCrypto,
    )?;
    let t = tenant("91919191-9191-4919-8919-919191919191")?;
    let verifier = AnchorVerifier::new(test_policy(&gov), &pk, &DeterministicCrypto);

    // Append 3 checkpoints and compact to retain 1 so we have valid signed samples of all 4
    // co-signed objects: checkpoint entry, ack, fresh head, and rollover marker.
    let ack1 = auth.append_checkpoint(record_for(&t, 1, GENESIS_PREV_DIGEST, 1))?;
    let ack2 = auth.append_checkpoint(record_for(&t, 2, ack1.checkpoint_digest, 2))?;
    let ack3 = auth.append_checkpoint(record_for(&t, 3, ack2.checkpoint_digest, 3))?;
    assert_eq!(auth.compact_tenant_log(&t, 1)?, 2);

    let replayed = auth.replay_range(&t, 3, 1)?;
    let valid_entry = replayed
        .first()
        .cloned()
        .ok_or("missing retained checkpoint entry 3")?;
    let head_nonce = nonce(0x7a)?;
    let valid_head = auth.read_fresh_head(&t, head_nonce)?;
    let log_raw = fs::read_to_string(
        anchor_dir
            .join("tenants")
            .join(format!("{}.anchor.log", t.as_str())),
    )?;
    let rollover_line = log_raw
        .lines()
        .next()
        .ok_or("missing rollover marker line")?;
    let valid_rollover = decode_rollover_line(rollover_line)?;

    let issue_fixed_challenge = || -> Result<IssuedAnchorChallenge, TrustAnchorError> {
        struct FixedNonceProvider(AnchorNonce);
        impl NonceProvider for FixedNonceProvider {
            fn next_nonce(&self) -> Result<AnchorNonce, TrustAnchorError> {
                Ok(self.0)
            }
        }
        let mut issuer =
            AnchorChallengeIssuer::new_with_test_nonce_provider(FixedNonceProvider(head_nonce));
        issuer.issue(t.clone())
    };

    // Baseline: all 4 valid 3-component envelopes pass verification.
    assert_eq!(valid_entry.envelope.components.len(), 3);
    assert_eq!(ack3.envelope.components.len(), 3);
    assert_eq!(valid_head.envelope.components.len(), 3);
    assert_eq!(valid_rollover.envelope.components.len(), 3);
    let pin_scope = AnchorPinScope {
        trust_root_id: 1,
        role_id: 1,
    };
    let floor_store = InMemorySigningEpochFloorStore::new();
    verifier.verify_checkpoint_entry(&valid_entry)?;
    let _ = verifier.verify_ack(&ack3, &floor_store)?;
    let _ = verifier.verify_fresh_head(
        &valid_head,
        issue_fixed_challenge()?,
        &pin_scope,
        &floor_store,
    )?;
    verifier.verify_rollover_marker(&valid_rollover, &t, &floor_store)?;

    // Helper applying each structural/component mutation while leaving components[0] untouched.
    enum EnvelopeMutation {
        TamperComponent(usize),
        TruncateLast,
        ReorderTail,
    }
    let apply = |env: &mut munio_crypto::verify::CoSignatureEnvelope, m: &EnvelopeMutation| match m
    {
        EnvelopeMutation::TamperComponent(idx) => {
            if let Some(comp) = env.components.get_mut(*idx)
                && let Some(byte) = comp.signature.first_mut()
            {
                *byte ^= 0x5a;
            }
        }
        EnvelopeMutation::TruncateLast => {
            let _ = env.components.pop();
        }
        EnvelopeMutation::ReorderTail => {
            env.components.swap(1, 2);
        }
    };

    for mutation in [
        EnvelopeMutation::TamperComponent(1),
        EnvelopeMutation::TamperComponent(2),
        EnvelopeMutation::TruncateLast,
        EnvelopeMutation::ReorderTail,
    ] {
        // 1. Checkpoint entry verifier
        let mut entry = valid_entry.clone();
        apply(&mut entry.envelope, &mutation);
        assert!(
            matches!(
                verifier.verify_checkpoint_entry(&entry),
                Err(TrustAnchorError::VerificationFailed(_))
            ),
            "checkpoint verifier must reject multi-component mutation"
        );

        // 2. Ack verifier
        let mut ack = ack3.clone();
        apply(&mut ack.envelope, &mutation);
        assert!(
            matches!(
                verifier.verify_ack(&ack, &floor_store),
                Err(TrustAnchorError::VerificationFailed(_))
            ),
            "ack verifier must reject multi-component mutation"
        );

        // 3. Fresh-head verifier
        let mut head = valid_head.clone();
        apply(&mut head.envelope, &mutation);
        assert!(
            matches!(
                verifier.verify_fresh_head(
                    &head,
                    issue_fixed_challenge()?,
                    &pin_scope,
                    &floor_store,
                ),
                Err(TrustAnchorError::VerificationFailed(_))
            ),
            "fresh-head verifier must reject multi-component mutation"
        );

        // 4. Rollover marker verifier
        let mut rollover = valid_rollover.clone();
        apply(&mut rollover.envelope, &mutation);
        assert!(
            matches!(
                verifier.verify_rollover_marker(&rollover, &t, &floor_store),
                Err(TrustAnchorError::VerificationFailed(_))
            ),
            "rollover verifier must reject multi-component mutation"
        );
    }

    Ok(())
}

#[test]
fn coordinator_recovers_superseded_and_compacted_pending_intents_end_to_end() -> TestResult {
    let dir = HermeticTempDir::new("munio-anchor-pending-recovery")?;
    let anchor_dir = dir.path().join("anchor");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "pend-rec-gov");
    let (sk, pk) = DeterministicCrypto::epoch1_keypair(suite, "pend-rec-anc");
    let mut auth = FileAnchorAuthority::open(
        &anchor_dir,
        AnchorAuthorityConfig::new(suite, sk)
            .with_high_water_store(open_test_high_water(&dir.path().join("highwater"))?)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                pk.clone(),
                Arc::new(DeterministicCrypto),
            )),
        DeterministicCrypto,
    )?;
    let t = tenant("92929292-9292-4929-8929-929292929292")?;
    let verifier = AnchorVerifier::new(
        test_policy(&gov).with_expected_anchor_id(auth.anchor_id()),
        &pk,
        &DeterministicCrypto,
    );

    // Advance anchor to seq 4 via peer/normal commits.
    let r1 = record_for(&t, 1, GENESIS_PREV_DIGEST, 1);
    let a1 = auth.append_checkpoint(r1.clone())?;
    let r2 = record_for(&t, 2, a1.checkpoint_digest, 2);
    let a2 = auth.append_checkpoint(r2)?;
    let r3 = record_for(&t, 3, a2.checkpoint_digest, 3);
    let a3 = auth.append_checkpoint(r3)?;
    let r4 = record_for(&t, 4, a3.checkpoint_digest, 4);
    let a4 = auth.append_checkpoint(r4.clone())?;

    // 1. Local store already committed seq 4, with a stale pending intent at seq 1.
    let mut local = FaultableIntentStore::default();
    local.floors.insert(t.clone(), r4.to_floor_checkpoint());
    let stale_r1 = record_for(&t, 1, GENESIS_PREV_DIGEST, 0xaa);
    let stale_p1 = stale_r1.to_pending_advance()?;
    local.record_pending_intent(&stale_r1, &stale_p1)?;
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut auth, verifier)?;
        assert_eq!(
            coord.recover_superseded_pending_intent(&mut local, &t)?,
            PendingIntentRecoveryOutcome::ClearedSuperseded {
                superseded_sequence: 1,
                local_floor_epoch: 4,
                anchor_latest_sequence: 4,
            }
        );
        assert!(local.pending.is_empty());
        // Coordinator is now unblocked for seq 5.
        let r5 = record_for(&t, 5, a4.checkpoint_digest, 5);
        assert_eq!(
            coord.advance_floor(&mut local, r5)?,
            AdvanceOutcome::Committed
        );
    }

    // 2. Compact anchor to retain sequences 4..=5 while a lagging node still has local floor 0
    //    and a stuck pending intent at seq 1 -> ClearedCompacted after verifying seq 4.
    assert_eq!(auth.compact_tenant_log(&t, 2)?, 3);
    let mut lagging_local = FaultableIntentStore::default();
    lagging_local.record_pending_intent(&stale_r1, &stale_p1)?;
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut auth, verifier)?;
        assert_eq!(
            coord.recover_superseded_pending_intent(&mut lagging_local, &t)?,
            PendingIntentRecoveryOutcome::ClearedCompacted {
                superseded_sequence: 1,
                earliest_retained: 4,
                anchor_latest_sequence: 5,
            }
        );
    }
    assert!(lagging_local.pending.is_empty());
    Ok(())
}

#[test]
fn verified_client_implements_authenticated_freshness_anchor_with_coordinate_checks() -> TestResult
{
    let dir = HermeticTempDir::new("munio-ta-auth-freshness-port")?;
    let anchor_dir = dir.path().join("anchor");
    let hw_dir = dir.path().join("highwater");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "auth-port-gov");
    let (sk, pk) = DeterministicCrypto::epoch1_keypair(suite, "auth-port-anc");
    let (sk_retry, _) = DeterministicCrypto::epoch1_keypair(suite, "auth-port-anc");
    let auth = FileAnchorAuthority::open(
        &anchor_dir,
        AnchorAuthorityConfig::new(suite, sk)
            .with_high_water_store(open_test_high_water(&hw_dir)?)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                pk.clone(),
                Arc::new(DeterministicCrypto),
            )),
        DeterministicCrypto,
    )?;
    let verifier = AnchorVerifier::new(test_policy(&gov), &pk, &DeterministicCrypto);
    let t = tenant("93939393-9393-4939-8939-939393939393")?;
    let digest = Sha512Digest::from_bytes([0x77; 64]);

    let mut client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
        auth,
        verifier,
        CountingNonce(AtomicU64::new(0)),
        7,
        3,
        1,
    )?;

    // 1. Mismatched trust_root_id or role_id fails closed before any anchor mutation with a
    //    confirmed pre-submission refusal (`PendingCoordinateRefused`) so callers can withdraw
    //    their pending intent safely.
    let bad_root = PendingAdvance {
        tenant_id: t.clone(),
        trust_root_id: 8,
        role_id: 3,
        sequence: 1,
        checkpoint_digest: digest,
    };
    assert!(matches!(
        FreshnessAnchor::acknowledge_pending(&mut client, &bad_root),
        Err(TrustAnchorError::PendingCoordinateRefused)
    ));
    let bad_role = PendingAdvance {
        tenant_id: t.clone(),
        trust_root_id: 7,
        role_id: 4,
        sequence: 1,
        checkpoint_digest: digest,
    };
    assert!(matches!(
        FreshnessAnchor::acknowledge_pending(&mut client, &bad_role),
        Err(TrustAnchorError::PendingCoordinateRefused)
    ));
    assert_eq!(FreshnessAnchor::latest_anchor(&client, &t)?, None);

    // 2. Matching coordinates return verified full-coordinate AnchorAckState.
    let valid_pending = PendingAdvance {
        tenant_id: t.clone(),
        trust_root_id: 7,
        role_id: 3,
        sequence: 1,
        checkpoint_digest: digest,
    };
    let ack = FreshnessAnchor::acknowledge_pending(&mut client, &valid_pending)?;
    assert_eq!(
        ack,
        AnchorAckState::asserted_verified(AnchorAckRecord::asserted_verified(
            t.clone(),
            7,
            3,
            1,
            digest,
        ))
    );
    assert_eq!(
        munio_kernel::trust::commit_advance(&valid_pending, &ack),
        munio_kernel::trust::AdvanceOutcome::Committed
    );
    // Idempotent retry at sequence 1 with the same state digest succeeds; conflicting state
    // digest at sequence 1 fails closed with Conflict.
    assert_eq!(
        FreshnessAnchor::acknowledge_pending(&mut client, &valid_pending)?,
        ack
    );
    let conflicting_pending = PendingAdvance {
        tenant_id: t.clone(),
        trust_root_id: 7,
        role_id: 3,
        sequence: 1,
        checkpoint_digest: Sha512Digest::from_bytes([0x78; 64]),
    };
    assert!(matches!(
        FreshnessAnchor::acknowledge_pending(&mut client, &conflicting_pending),
        Err(TrustAnchorError::Conflict { sequence: 1 })
    ));
    assert_eq!(
        FreshnessAnchor::latest_anchor(&client, &t)?.map(AssertedAnchorCheckpoint::into_checkpoint),
        Some(FloorCheckpoint {
            tenant_id: t.clone(),
            epoch: 1,
            state_digest: digest,
        })
    );
    drop(client);

    // 3. OutcomeUncertain transport failure maps to Ok(AnchorAckState::Uncertain).
    let auth_faulty = FileAnchorAuthority::open(
        &anchor_dir,
        AnchorAuthorityConfig::new(suite, sk_retry)
            .with_high_water_store(reopen_test_high_water(&hw_dir)?)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                pk.clone(),
                Arc::new(DeterministicCrypto),
            )),
        DeterministicCrypto,
    )?;
    let faulty_transport = FaultInjectingTransport {
        inner: auth_faulty,
        fault: TransportFault::AppendTimeoutAfterCommit,
    };
    let mut faulty_client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
        faulty_transport,
        verifier,
        CountingNonce(AtomicU64::new(10)),
        7,
        3,
        1,
    )?;
    let pending_epoch2 = PendingAdvance {
        tenant_id: t,
        trust_root_id: 7,
        role_id: 3,
        sequence: 2,
        checkpoint_digest: Sha512Digest::from_bytes([0x88; 64]),
    };
    assert_eq!(
        FreshnessAnchor::acknowledge_pending(&mut faulty_client, &pending_epoch2)?,
        AnchorAckState::uncertain()
    );
    Ok(())
}

#[test]
fn verified_freshness_anchor_client_rejects_validly_signed_conflicting_ack_at_adapter_boundary()
-> TestResult {
    struct ConflictingSignedAckTransport<T> {
        inner: T,
        substitute_state_digest: Sha512Digest,
    }

    impl<T: AnchorTransport> AnchorTransport for ConflictingSignedAckTransport<T> {
        fn append_checkpoint(
            &mut self,
            mut record: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            // Hostile transport swaps the state digest before submitting to the authority,
            // returning a cryptographically valid SignedAnchorAck for a conflicting checkpoint.
            record.state_digest = self.substitute_state_digest;
            self.inner.append_checkpoint(record)
        }

        fn read_fresh_head(
            &self,
            tenant_id: &TenantId,
            nonce: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            self.inner.read_fresh_head(tenant_id, nonce)
        }

        fn read_rollover_marker(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            self.inner.read_rollover_marker(tenant_id)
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
            from_sequence: u64,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            self.inner.replay_from(tenant_id, from_sequence)
        }

        fn replay_range(
            &self,
            tenant_id: &TenantId,
            from_sequence: u64,
            limit: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            self.inner.replay_range(tenant_id, from_sequence, limit)
        }
    }

    let dir = HermeticTempDir::new("munio-ta-conflicting-signed-ack")?;
    let anchor_dir = dir.path().join("anchor");
    let hw_dir = dir.path().join("highwater");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (sk, pk) = DeterministicCrypto::epoch1_keypair(suite, "conflict-ack");
    let (_, gov) = DeterministicCrypto::keypair(suite, "conflict-ack-gov");
    let auth = FileAnchorAuthority::open(
        &anchor_dir,
        AnchorAuthorityConfig::new(suite, sk)
            .with_high_water_store(open_test_high_water(&hw_dir)?)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                pk.clone(),
                Arc::new(DeterministicCrypto),
            )),
        DeterministicCrypto,
    )?;
    let verifier = AnchorVerifier::new(test_policy(&gov), &pk, &DeterministicCrypto);
    let t = tenant("94949494-9494-4949-8949-949494949494")?;
    let transport = ConflictingSignedAckTransport {
        inner: auth,
        substitute_state_digest: Sha512Digest::from_bytes([0xde; 64]),
    };
    let mut client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
        transport,
        verifier,
        CountingNonce(AtomicU64::new(0)),
        7,
        3,
        1,
    )?;
    let pending = PendingAdvance {
        tenant_id: t,
        trust_root_id: 7,
        role_id: 3,
        sequence: 1,
        checkpoint_digest: Sha512Digest::from_bytes([0xad; 64]),
    };
    let err = match FreshnessAnchor::acknowledge_pending(&mut client, &pending) {
        Err(err) => err,
        Ok(other) => {
            return Err(format!("expected Conflict error, got {other:?}").into());
        }
    };
    assert_eq!(err, TrustAnchorError::Conflict { sequence: 1 });
    assert_eq!(err.kind(), FreshnessAnchorErrorKind::Conflict);
    Ok(())
}

#[test]
fn verified_client_through_app_withdraws_pending_on_local_coordinate_refusal_and_allows_retry()
-> Result<(), Box<dyn std::error::Error>> {
    use munio_app::trust::advance_trust_floor_anchor_first;
    use munio_contracts::ids::MunioExitCode;
    use munio_contracts::ports::{AnchoredFloorStore, FloorReader};

    #[derive(Default)]
    struct StrictPendingFloorStore {
        floors: BTreeMap<TenantId, FloorCheckpoint>,
        pending: Vec<PendingAdvance>,
    }

    impl FloorReader for StrictPendingFloorStore {
        type Error = &'static str;

        fn current_floor(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<FloorCheckpoint>, Self::Error> {
            Ok(self.floors.get(tenant_id).cloned())
        }
    }

    impl AnchoredFloorStore for StrictPendingFloorStore {
        fn record_pending_intent(&mut self, pending: &PendingAdvance) -> Result<(), Self::Error> {
            if self.pending.iter().any(|existing| {
                existing.tenant_id == pending.tenant_id
                    && existing.sequence == pending.sequence
                    && existing != pending
            }) {
                return Err("conflicting pending intent at same tenant and sequence");
            }
            if !self.pending.iter().any(|existing| existing == pending) {
                self.pending.push(pending.clone());
            }
            Ok(())
        }

        fn withdraw_pending_intent(
            &mut self,
            pending: &PendingAdvance,
        ) -> Result<bool, Self::Error> {
            if self.pending.iter().any(|existing| {
                existing.tenant_id == pending.tenant_id
                    && existing.sequence == pending.sequence
                    && existing != pending
            }) {
                return Err("conflicting pending intent on withdraw");
            }
            let before = self.pending.len();
            self.pending.retain(|existing| existing != pending);
            Ok(self.pending.len() != before)
        }

        fn commit_anchored_advance(
            &mut self,
            pending: &PendingAdvance,
            ack: &AnchorAckState,
            next: FloorCheckpoint,
            latest_anchor: Option<&AssertedAnchorCheckpoint>,
        ) -> Result<(), Self::Error> {
            if !self.pending.iter().any(|existing| existing == pending) {
                return Err("pending intent required");
            }
            if munio_kernel::trust::commit_advance(pending, ack) != AdvanceOutcome::Committed {
                return Err("anchor not committed");
            }
            let current = self.floors.get(&next.tenant_id);
            if munio_kernel::trust::evaluate_trust_floor(
                current,
                latest_anchor.map(AssertedAnchorCheckpoint::checkpoint),
                &next,
            )
            .is_err()
            {
                return Err("kernel floor check refused");
            }
            self.floors.insert(next.tenant_id.clone(), next.clone());
            self.pending
                .retain(|p| !(p.tenant_id == next.tenant_id && p.sequence <= next.epoch));
            Ok(())
        }
    }

    let dir = HermeticTempDir::new("munio-ta-app-coord-refusal-retry")?;
    let anchor_dir = dir.path().join("anchor");
    let hw_dir = dir.path().join("highwater");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "app-coord-gov");
    let (sk, pk) = DeterministicCrypto::epoch1_keypair(suite, "app-coord-anc");
    let auth = FileAnchorAuthority::open(
        &anchor_dir,
        AnchorAuthorityConfig::new(suite, sk)
            .with_high_water_store(open_test_high_water(&hw_dir)?)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                pk.clone(),
                Arc::new(DeterministicCrypto),
            )),
        DeterministicCrypto,
    )?;
    let verifier = AnchorVerifier::new(test_policy(&gov), &pk, &DeterministicCrypto);
    let mut client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
        auth,
        verifier,
        CountingNonce(AtomicU64::new(0)),
        7,
        3,
        1,
    )?;
    let mut store = StrictPendingFloorStore::default();
    let t = tenant("95959595-9595-4959-8959-959595959595")?;
    let d_wrong = Sha512Digest::from_bytes([0x61; 64]);
    let d_fixed = Sha512Digest::from_bytes([0x62; 64]);

    // 1. Wrong trust_root_id fails closed before submission with PolicyRefused and withdraws the
    //    exact pending intent so sequence 1 is not wedged.
    let bad_root = PendingAdvance {
        tenant_id: t.clone(),
        trust_root_id: 99,
        role_id: 3,
        sequence: 1,
        checkpoint_digest: d_wrong,
    };
    let bad_root_cp = FloorCheckpoint {
        tenant_id: t.clone(),
        epoch: 1,
        state_digest: d_wrong,
    };
    let Err(root_err) =
        advance_trust_floor_anchor_first(&mut store, &mut client, &bad_root, bad_root_cp)
    else {
        return Err(
            "expected trust_root_id refusal through advance_trust_floor_anchor_first".into(),
        );
    };
    assert_eq!(root_err.code(), "anchor_acknowledge_refused");
    assert_eq!(root_err.exit_code(), MunioExitCode::PolicyRefused);
    assert!(store.pending.is_empty());
    assert_eq!(store.floors.get(&t), None);
    assert_eq!(FreshnessAnchor::latest_anchor(&client, &t)?, None);

    // 2. Wrong role_id behaves identically and leaves zero orphaned pending records.
    let bad_role = PendingAdvance {
        tenant_id: t.clone(),
        trust_root_id: 7,
        role_id: 44,
        sequence: 1,
        checkpoint_digest: d_wrong,
    };
    let bad_role_cp = FloorCheckpoint {
        tenant_id: t.clone(),
        epoch: 1,
        state_digest: d_wrong,
    };
    let Err(role_err) =
        advance_trust_floor_anchor_first(&mut store, &mut client, &bad_role, bad_role_cp)
    else {
        return Err("expected role_id refusal through advance_trust_floor_anchor_first".into());
    };
    assert_eq!(role_err.code(), "anchor_acknowledge_refused");
    assert_eq!(role_err.exit_code(), MunioExitCode::PolicyRefused);
    assert!(store.pending.is_empty());
    assert_eq!(FreshnessAnchor::latest_anchor(&client, &t)?, None);

    // 3. Corrected intent at the same (tenant_id, sequence = 1) succeeds end-to-end against the
    //    real VerifiedFreshnessAnchorClient and FileAnchorAuthority.
    let good = PendingAdvance {
        tenant_id: t.clone(),
        trust_root_id: 7,
        role_id: 3,
        sequence: 1,
        checkpoint_digest: d_fixed,
    };
    let good_cp = FloorCheckpoint {
        tenant_id: t.clone(),
        epoch: 1,
        state_digest: d_fixed,
    };
    let report = advance_trust_floor_anchor_first(&mut store, &mut client, &good, good_cp.clone())?;
    assert_eq!(report.previous_epoch, 0);
    assert_eq!(report.committed_epoch, 1);
    assert_eq!(report.state_digest, d_fixed);
    assert_eq!(report.outcome, AdvanceOutcome::Committed);
    assert_eq!(store.floors.get(&t), Some(&good_cp));
    assert!(store.pending.is_empty());
    assert_eq!(
        FreshnessAnchor::latest_anchor(&client, &t)?.map(|cp| cp.checkpoint().clone()),
        Some(good_cp)
    );
    Ok(())
}

#[test]
fn verified_freshness_anchor_client_idempotent_retry_incomplete_or_mismatched_replay_is_uncertain_and_preserves_pending()
-> TestResult {
    use munio_app::trust::advance_trust_floor_anchor_first;
    use munio_contracts::ids::MunioExitCode;
    use munio_contracts::ports::{
        AnchoredFloorStore, FloorReader, FreshnessAnchorError, FreshnessAnchorErrorKind,
    };

    #[derive(Clone, Copy)]
    enum ReplayFault {
        Empty,
        MismatchedDigest,
        ReplayHistoryCompacted,
        ReplayProtocolInvalidInput,
        ReplayProtocolConflict,
        ReplayPreCommitInvalidInput,
        HeadProtocolHistoryCompacted,
        HeadProtocolInvalidInput,
        HeadProtocolConflict,
        HeadPreCommitInvalidInput,
        AppendPreCommitRejectedAfterVerifiedReplay,
    }

    struct ReplayFaultTransport<T> {
        inner: T,
        fault: ReplayFault,
        head_calls_before_fault: AtomicU64,
    }

    impl<T: AnchorTransport> AnchorTransport for ReplayFaultTransport<T> {
        fn read_fresh_head(
            &self,
            tenant_id: &TenantId,
            nonce: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            if matches!(
                self.fault,
                ReplayFault::HeadProtocolHistoryCompacted
                    | ReplayFault::HeadProtocolInvalidInput
                    | ReplayFault::HeadProtocolConflict
                    | ReplayFault::HeadPreCommitInvalidInput
            ) {
                let remaining = self.head_calls_before_fault.load(Ordering::Relaxed);
                if remaining > 0 {
                    self.head_calls_before_fault.fetch_sub(1, Ordering::Relaxed);
                    return self.inner.read_fresh_head(tenant_id, nonce);
                }
            }
            match self.fault {
                ReplayFault::HeadProtocolHistoryCompacted => Err(AnchorTransportError::Protocol(
                    TrustAnchorError::HistoryCompacted {
                        earliest_retained: 2,
                        requested: 1,
                    },
                )),
                ReplayFault::HeadProtocolInvalidInput => Err(AnchorTransportError::Protocol(
                    TrustAnchorError::InvalidInput("bad"),
                )),
                ReplayFault::HeadProtocolConflict => {
                    Err(AnchorTransportError::Protocol(TrustAnchorError::Conflict {
                        sequence: 1,
                    }))
                }
                ReplayFault::HeadPreCommitInvalidInput => Err(
                    AnchorTransportError::PreCommitRejected(TrustAnchorError::InvalidInput("bad")),
                ),
                _ => self.inner.read_fresh_head(tenant_id, nonce),
            }
        }

        fn append_checkpoint(
            &mut self,
            record: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            if matches!(
                self.fault,
                ReplayFault::AppendPreCommitRejectedAfterVerifiedReplay
            ) {
                return Err(AnchorTransportError::PreCommitRejected(
                    TrustAnchorError::InvalidInput("spurious pre-commit refusal on retry"),
                ));
            }
            self.inner.append_checkpoint(record)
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

        fn read_rollover_marker(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            self.inner.read_rollover_marker(tenant_id)
        }

        fn replay_range(
            &self,
            tenant_id: &TenantId,
            from_sequence: u64,
            max_entries: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            match self.fault {
                ReplayFault::Empty => Ok(Vec::new()),
                ReplayFault::MismatchedDigest => {
                    let mut entries =
                        self.inner
                            .replay_range(tenant_id, from_sequence, max_entries)?;
                    if let Some(first) = entries.first_mut() {
                        first.checkpoint_digest = Sha512Digest::from_bytes([0xEE; 64]);
                    }
                    Ok(entries)
                }
                ReplayFault::ReplayHistoryCompacted => Err(AnchorTransportError::Protocol(
                    TrustAnchorError::HistoryCompacted {
                        earliest_retained: 2,
                        requested: 1,
                    },
                )),
                ReplayFault::ReplayProtocolInvalidInput => Err(AnchorTransportError::Protocol(
                    TrustAnchorError::InvalidInput("bad"),
                )),
                ReplayFault::ReplayProtocolConflict => {
                    Err(AnchorTransportError::Protocol(TrustAnchorError::Conflict {
                        sequence: 1,
                    }))
                }
                ReplayFault::ReplayPreCommitInvalidInput => Err(
                    AnchorTransportError::PreCommitRejected(TrustAnchorError::InvalidInput("bad")),
                ),
                ReplayFault::HeadProtocolHistoryCompacted
                | ReplayFault::HeadProtocolInvalidInput
                | ReplayFault::HeadProtocolConflict
                | ReplayFault::HeadPreCommitInvalidInput
                | ReplayFault::AppendPreCommitRejectedAfterVerifiedReplay => self
                    .inner
                    .replay_range(tenant_id, from_sequence, max_entries),
            }
        }
    }

    #[derive(Default)]
    struct TrackingPendingFloorStore {
        floors: BTreeMap<TenantId, FloorCheckpoint>,
        pending: Vec<PendingAdvance>,
    }

    impl FloorReader for TrackingPendingFloorStore {
        type Error = &'static str;

        fn current_floor(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<FloorCheckpoint>, Self::Error> {
            Ok(self.floors.get(tenant_id).cloned())
        }
    }

    impl AnchoredFloorStore for TrackingPendingFloorStore {
        fn record_pending_intent(&mut self, pending: &PendingAdvance) -> Result<(), Self::Error> {
            if !self.pending.iter().any(|existing| existing == pending) {
                self.pending.push(pending.clone());
            }
            Ok(())
        }

        fn withdraw_pending_intent(
            &mut self,
            pending: &PendingAdvance,
        ) -> Result<bool, Self::Error> {
            let before = self.pending.len();
            self.pending.retain(|existing| existing != pending);
            Ok(self.pending.len() != before)
        }

        fn commit_anchored_advance(
            &mut self,
            _pending: &PendingAdvance,
            _ack: &AnchorAckState,
            _next: FloorCheckpoint,
            _latest_anchor: Option<&AssertedAnchorCheckpoint>,
        ) -> Result<(), Self::Error> {
            Err("commit must not execute when idempotent head replay fails")
        }
    }

    let dir = HermeticTempDir::new("munio-ta-replay-fault-uncertain")?;
    let anchor_dir = dir.path().join("anchor");
    let hw_dir = dir.path().join("highwater");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "replay-fault-gov");
    let (sk, pk) = DeterministicCrypto::epoch1_keypair(suite, "replay-fault-anc");

    let auth = FileAnchorAuthority::open(
        &anchor_dir,
        AnchorAuthorityConfig::new(suite, sk)
            .with_high_water_store(open_test_high_water(&hw_dir)?)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                pk.clone(),
                Arc::new(DeterministicCrypto),
            )),
        DeterministicCrypto,
    )?;
    let verifier = AnchorVerifier::new(test_policy(&gov), &pk, &DeterministicCrypto);
    let mut seed_client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
        auth,
        verifier,
        CountingNonce(AtomicU64::new(0)),
        7,
        3,
        1,
    )?;
    let t = tenant("96969696-9696-4969-8969-969696969696")?;
    let d1 = Sha512Digest::from_bytes([0x71; 64]);
    let p1 = PendingAdvance {
        tenant_id: t.clone(),
        trust_root_id: 7,
        role_id: 3,
        sequence: 1,
        checkpoint_digest: d1,
    };
    let cp1 = FloorCheckpoint {
        tenant_id: t.clone(),
        epoch: 1,
        state_digest: d1,
    };
    // Seed sequence 1 on the anchor so subsequent retries hit the `epoch == latest_sequence` path.
    let _ = FreshnessAnchor::acknowledge_pending(&mut seed_client, &p1)?;
    drop(seed_client);

    for (idx, fault) in [ReplayFault::Empty, ReplayFault::MismatchedDigest]
        .into_iter()
        .enumerate()
    {
        let (sk_iter, _) = DeterministicCrypto::epoch1_keypair(suite, "replay-fault-anc");
        let auth_fault = FileAnchorAuthority::open(
            &anchor_dir,
            AnchorAuthorityConfig::new(suite, sk_iter)
                .with_high_water_store(reopen_test_high_water(&hw_dir)?)
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk.clone(),
                    Arc::new(DeterministicCrypto),
                )),
            DeterministicCrypto,
        )?;
        let mut faulty_client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
            ReplayFaultTransport {
                inner: auth_fault,
                fault,
                head_calls_before_fault: AtomicU64::new(0),
            },
            verifier,
            CountingNonce(AtomicU64::new(100 + idx as u64 * 10)),
            7,
            3,
            1,
        )?;

        let Err(direct_err) = FreshnessAnchor::acknowledge_pending(&mut faulty_client, &p1) else {
            return Err("incomplete or mismatched replay must fail closed".into());
        };
        assert!(matches!(direct_err, TrustAnchorError::CorruptLog(_)));
        assert_eq!(direct_err.kind(), FreshnessAnchorErrorKind::Uncertain);

        let mut store = TrackingPendingFloorStore::default();
        let Err(app_err) =
            advance_trust_floor_anchor_first(&mut store, &mut faulty_client, &p1, cp1.clone())
        else {
            return Err("expected uncertain storage error preserving pending intent".into());
        };
        assert_eq!(app_err.code(), "anchor_acknowledge_failed");
        assert_eq!(app_err.exit_code(), MunioExitCode::GeneralError);
        assert_eq!(store.pending, vec![p1.clone()]);
        assert!(store.floors.is_empty());
    }

    // Recovery read transport faults (both `read_fresh_head` and `replay_range`) and a spurious
    // `PreCommitRejected` on `append_checkpoint` after replay already authenticated the existing
    // commit must all collapse to `AnchorAckState::uncertain()` so `advance_trust_floor_anchor_first`
    // refuses local commit while preserving the pending intent untouched.
    for (idx, fault) in [
        ReplayFault::ReplayHistoryCompacted,
        ReplayFault::ReplayProtocolInvalidInput,
        ReplayFault::ReplayProtocolConflict,
        ReplayFault::ReplayPreCommitInvalidInput,
        ReplayFault::HeadProtocolHistoryCompacted,
        ReplayFault::HeadProtocolInvalidInput,
        ReplayFault::HeadProtocolConflict,
        ReplayFault::HeadPreCommitInvalidInput,
        ReplayFault::AppendPreCommitRejectedAfterVerifiedReplay,
    ]
    .into_iter()
    .enumerate()
    {
        let (sk_iter, _) = DeterministicCrypto::epoch1_keypair(suite, "replay-fault-anc");
        let auth_fault = FileAnchorAuthority::open(
            &anchor_dir,
            AnchorAuthorityConfig::new(suite, sk_iter)
                .with_high_water_store(reopen_test_high_water(&hw_dir)?)
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk.clone(),
                    Arc::new(DeterministicCrypto),
                )),
            DeterministicCrypto,
        )?;
        let mut faulty_client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
            ReplayFaultTransport {
                inner: auth_fault,
                fault,
                head_calls_before_fault: AtomicU64::new(0),
            },
            verifier,
            CountingNonce(AtomicU64::new(200 + idx as u64 * 10)),
            7,
            3,
            1,
        )?;

        let direct_ack = FreshnessAnchor::acknowledge_pending(&mut faulty_client, &p1)?;
        assert_eq!(direct_ack, AnchorAckState::uncertain());

        // Let `advance_trust_floor_anchor_first`'s initial `latest_anchor` read succeed so the
        // injected `read_fresh_head` fault lands inside `acknowledge_pending` after the pending
        // intent has been recorded.
        let (sk_iter_app, _) = DeterministicCrypto::epoch1_keypair(suite, "replay-fault-anc");
        let auth_fault_app = FileAnchorAuthority::open(
            &anchor_dir,
            AnchorAuthorityConfig::new(suite, sk_iter_app)
                .with_high_water_store(reopen_test_high_water(&hw_dir)?)
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk.clone(),
                    Arc::new(DeterministicCrypto),
                )),
            DeterministicCrypto,
        )?;
        let mut faulty_app_client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
            ReplayFaultTransport {
                inner: auth_fault_app,
                fault,
                head_calls_before_fault: AtomicU64::new(1),
            },
            verifier,
            CountingNonce(AtomicU64::new(350 + idx as u64 * 10)),
            7,
            3,
            1,
        )?;
        let mut store = TrackingPendingFloorStore::default();
        let Err(app_err) =
            advance_trust_floor_anchor_first(&mut store, &mut faulty_app_client, &p1, cp1.clone())
        else {
            return Err("expected uncertain ack refusal preserving pending intent".into());
        };
        assert_eq!(app_err.code(), "anchor_commit_unknown");
        assert_eq!(app_err.exit_code(), MunioExitCode::PolicyRefused);
        assert_eq!(store.pending, vec![p1.clone()]);
        assert!(store.floors.is_empty());
    }

    // Simulate a concurrent writer advancing the real anchor to sequence 2 between
    // `advance_trust_floor_anchor_first`'s initial `latest_anchor` read and its
    // `acknowledge_pending` call so retries for sequence 1 hit `checkpoint.epoch < latest_sequence`:
    // 1. Re-acknowledging committed historical `p1` (matching authenticated history) returns
    //    `Ok(AnchorAckState::uncertain())` and preserves pending without committing stale floor.
    // 2. A conflicting non-committed candidate at sequence 1 whose authenticated history proves
    //    `p1` committed returns `SequenceRegression` (`ConfirmedRefusal`) and withdraws pending.
    // 3. Compacted/empty historical replay also returns `Ok(AnchorAckState::uncertain())` and
    //    preserves pending.
    let d2 = Sha512Digest::from_bytes([0x72; 64]);
    let p2 = PendingAdvance {
        tenant_id: t.clone(),
        trust_root_id: 7,
        role_id: 3,
        sequence: 2,
        checkpoint_digest: d2,
    };

    struct ConcurrentAdvanceTransport<T> {
        inner: std::sync::Mutex<T>,
        records_on_second_head: std::sync::Mutex<Vec<AnchoredFloorRecord>>,
        head_calls: AtomicU64,
        replay_fault: Option<ReplayFault>,
    }

    impl<T: AnchorTransport> AnchorTransport for ConcurrentAdvanceTransport<T> {
        fn read_fresh_head(
            &self,
            tenant_id: &TenantId,
            nonce: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            let call_num = self.head_calls.fetch_add(1, Ordering::Relaxed);
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| AnchorTransportError::Unavailable(String::from("lock poisoned")))?;
            if call_num == 1 {
                let mut pending = self.records_on_second_head.lock().map_err(|_| {
                    AnchorTransportError::Unavailable(String::from("lock poisoned"))
                })?;
                for rec in pending.drain(..) {
                    let _ = inner.append_checkpoint(rec)?;
                }
            }
            inner.read_fresh_head(tenant_id, nonce)
        }

        fn append_checkpoint(
            &mut self,
            record: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            let mut inner = self
                .inner
                .lock()
                .map_err(|_| AnchorTransportError::Unavailable(String::from("lock poisoned")))?;
            inner.append_checkpoint(record)
        }

        fn lookup_by_digest(
            &self,
            tenant_id: &TenantId,
            checkpoint_digest: &Sha512Digest,
        ) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
            let inner = self
                .inner
                .lock()
                .map_err(|_| AnchorTransportError::Unavailable(String::from("lock poisoned")))?;
            inner.lookup_by_digest(tenant_id, checkpoint_digest)
        }

        fn replay_from(
            &self,
            tenant_id: &TenantId,
            from_sequence_inclusive: u64,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            let inner = self
                .inner
                .lock()
                .map_err(|_| AnchorTransportError::Unavailable(String::from("lock poisoned")))?;
            inner.replay_from(tenant_id, from_sequence_inclusive)
        }

        fn read_rollover_marker(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            let inner = self
                .inner
                .lock()
                .map_err(|_| AnchorTransportError::Unavailable(String::from("lock poisoned")))?;
            inner.read_rollover_marker(tenant_id)
        }

        fn replay_range(
            &self,
            tenant_id: &TenantId,
            from_sequence: u64,
            max_entries: usize,
        ) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
            match self.replay_fault {
                Some(ReplayFault::Empty) => Ok(Vec::new()),
                Some(ReplayFault::ReplayHistoryCompacted) => Err(AnchorTransportError::Protocol(
                    TrustAnchorError::HistoryCompacted {
                        earliest_retained: 2,
                        requested: 1,
                    },
                )),
                _ => {
                    let inner = self.inner.lock().map_err(|_| {
                        AnchorTransportError::Unavailable(String::from("lock poisoned"))
                    })?;
                    inner.replay_range(tenant_id, from_sequence, max_entries)
                }
            }
        }
    }

    // Build exact real records for sequences 1 and 2 on isolated fresh anchor dirs so each
    // concurrent-advance scenario runs cleanly without leaking state across cases.
    let p1_record = AnchoredFloorRecord {
        tenant_id: t.clone(),
        trust_root_id: 7,
        role_id: 3,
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
    let p1_cp_digest = p1_record.checkpoint_digest()?;
    let p2_record = AnchoredFloorRecord {
        tenant_id: t.clone(),
        trust_root_id: 7,
        role_id: 3,
        sequence: 2,
        floors: FloorVector {
            trust_floor: 2,
            revocation_epoch: 0,
            profile_epoch: 0,
            recovery_generation: 0,
        },
        key_set_epoch: 1,
        state_digest: d2,
        prev_checkpoint_digest: p1_cp_digest,
    };

    // Case A: `p1` committed at seq 1, then a concurrent peer commits `p2` at seq 2 before
    // `acknowledge_pending(&p1)` runs -> `Ok(AnchorAckState::uncertain())`, pending preserved.
    let (sk_sup, _) = DeterministicCrypto::epoch1_keypair(suite, "replay-fault-anc");
    let auth_sup = FileAnchorAuthority::open(
        &anchor_dir,
        AnchorAuthorityConfig::new(suite, sk_sup)
            .with_high_water_store(reopen_test_high_water(&hw_dir)?)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                pk.clone(),
                Arc::new(DeterministicCrypto),
            )),
        DeterministicCrypto,
    )?;
    let mut sup_client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
        ConcurrentAdvanceTransport {
            inner: std::sync::Mutex::new(auth_sup),
            records_on_second_head: std::sync::Mutex::new(vec![p2_record.clone()]),
            head_calls: AtomicU64::new(0),
            replay_fault: None,
        },
        verifier,
        CountingNonce(AtomicU64::new(500)),
        7,
        3,
        1,
    )?;
    let mut superseded_store = TrackingPendingFloorStore::default();
    let Err(superseded_err) =
        advance_trust_floor_anchor_first(&mut superseded_store, &mut sup_client, &p1, cp1.clone())
    else {
        return Err("superseded committed pending intent must return uncertain refusal".into());
    };
    assert_eq!(superseded_err.code(), "anchor_commit_unknown");
    assert_eq!(superseded_err.exit_code(), MunioExitCode::PolicyRefused);
    assert_eq!(superseded_store.pending, vec![p1.clone()]);
    assert!(superseded_store.floors.is_empty());

    // Direct `acknowledge_pending(&p1)` on the now-at-seq-2 anchor also returns `uncertain()`.
    let superseded_ack = FreshnessAnchor::acknowledge_pending(&mut sup_client, &p1)?;
    assert_eq!(superseded_ack, AnchorAckState::uncertain());
    drop(sup_client);

    // Case B: conflicting non-committed candidate at seq 1 when concurrent peer commits `p1`
    // and `p2` on a fresh anchor between `latest_anchor` (Empty) and `acknowledge_pending` ->
    // `SequenceRegression` (`ConfirmedRefusal`) and `advance_trust_floor_anchor_first` withdraws
    // the non-committed pending intent.
    let conflict_dir = HermeticTempDir::new("munio-ta-concurrent-conflict")?;
    let (sk_conf, _) = DeterministicCrypto::epoch1_keypair(suite, "replay-fault-anc");
    let auth_conf = FileAnchorAuthority::open(
        conflict_dir.path().join("anchor"),
        AnchorAuthorityConfig::new(suite, sk_conf)
            .with_high_water_store(open_test_high_water(
                &conflict_dir.path().join("highwater"),
            )?)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                pk.clone(),
                Arc::new(DeterministicCrypto),
            )),
        DeterministicCrypto,
    )?;
    let mut conf_client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
        ConcurrentAdvanceTransport {
            inner: std::sync::Mutex::new(auth_conf),
            records_on_second_head: std::sync::Mutex::new(vec![
                p1_record.clone(),
                p2_record.clone(),
            ]),
            head_calls: AtomicU64::new(0),
            replay_fault: None,
        },
        verifier,
        CountingNonce(AtomicU64::new(550)),
        7,
        3,
        1,
    )?;
    let d1_conflict = Sha512Digest::from_bytes([0x79; 64]);
    let p1_conflict = PendingAdvance {
        tenant_id: t.clone(),
        trust_root_id: 7,
        role_id: 3,
        sequence: 1,
        checkpoint_digest: d1_conflict,
    };
    let cp1_conflict = FloorCheckpoint {
        tenant_id: t,
        epoch: 1,
        state_digest: d1_conflict,
    };
    let mut conflict_store = TrackingPendingFloorStore::default();
    let Err(conflict_app_err) = advance_trust_floor_anchor_first(
        &mut conflict_store,
        &mut conf_client,
        &p1_conflict,
        cp1_conflict,
    ) else {
        return Err("diverging historical candidate must be refused and withdrawn".into());
    };
    assert_eq!(conflict_app_err.code(), "anchor_acknowledge_refused");
    assert_eq!(conflict_app_err.exit_code(), MunioExitCode::PolicyRefused);
    assert!(conflict_store.pending.is_empty());
    assert!(conflict_store.floors.is_empty());
    let Err(reg_err) = FreshnessAnchor::acknowledge_pending(&mut conf_client, &p1_conflict) else {
        return Err("diverging historical candidate must return SequenceRegression".into());
    };
    assert_eq!(
        reg_err,
        TrustAnchorError::SequenceRegression {
            current: 2,
            candidate: 1,
        }
    );
    drop(conf_client);
    let _ = p2;

    // Case C: empty or compacted historical replay below head (`checkpoint.epoch < latest_sequence`)
    // also collapses to `Ok(AnchorAckState::uncertain())` and preserves pending intent.
    for (idx, fault) in [ReplayFault::Empty, ReplayFault::ReplayHistoryCompacted]
        .into_iter()
        .enumerate()
    {
        let hist_dir = HermeticTempDir::new(&format!("munio-ta-hist-fault-{idx}"))?;
        let (sk_hist, _) = DeterministicCrypto::epoch1_keypair(suite, "replay-fault-anc");
        let mut auth_hist = FileAnchorAuthority::open(
            hist_dir.path().join("anchor"),
            AnchorAuthorityConfig::new(suite, sk_hist)
                .with_high_water_store(open_test_high_water(&hist_dir.path().join("highwater"))?)
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk.clone(),
                    Arc::new(DeterministicCrypto),
                )),
            DeterministicCrypto,
        )?;
        let _ = auth_hist.append_checkpoint(p1_record.clone())?;
        let mut hist_client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
            ConcurrentAdvanceTransport {
                inner: std::sync::Mutex::new(auth_hist),
                records_on_second_head: std::sync::Mutex::new(vec![p2_record.clone()]),
                head_calls: AtomicU64::new(0),
                replay_fault: Some(fault),
            },
            verifier,
            CountingNonce(AtomicU64::new(600 + idx as u64 * 10)),
            7,
            3,
            1,
        )?;
        let mut hist_store = TrackingPendingFloorStore::default();
        let Err(hist_err) =
            advance_trust_floor_anchor_first(&mut hist_store, &mut hist_client, &p1, cp1.clone())
        else {
            return Err(
                "unverifiable historical replay below head must preserve pending intent".into(),
            );
        };
        assert_eq!(hist_err.code(), "anchor_commit_unknown");
        assert_eq!(hist_err.exit_code(), MunioExitCode::PolicyRefused);
        assert_eq!(hist_store.pending, vec![p1.clone()]);
        assert!(hist_store.floors.is_empty());
        let hist_ack = FreshnessAnchor::acknowledge_pending(&mut hist_client, &p1)?;
        assert_eq!(hist_ack, AnchorAckState::uncertain());
    }
    Ok(())
}

#[test]
fn app_floor_advance_preserves_pending_intent_on_post_append_ack_validation_errors() -> TestResult {
    use munio_app::trust::advance_trust_floor_anchor_first;
    use munio_contracts::ids::MunioExitCode;
    use munio_contracts::ports::{AnchoredFloorStore, FloorReader};

    const OVERSIZED_CANONICAL_SUBJECT_BYTES: usize = 4_096 + 1;

    #[derive(Default)]
    struct TrackingPendingFloorStore {
        floors: BTreeMap<TenantId, FloorCheckpoint>,
        pending: Vec<PendingAdvance>,
    }

    impl FloorReader for TrackingPendingFloorStore {
        type Error = &'static str;

        fn current_floor(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<FloorCheckpoint>, Self::Error> {
            Ok(self.floors.get(tenant_id).cloned())
        }
    }

    impl AnchoredFloorStore for TrackingPendingFloorStore {
        fn record_pending_intent(&mut self, pending: &PendingAdvance) -> Result<(), Self::Error> {
            if !self.pending.contains(pending) {
                self.pending.push(pending.clone());
            }
            Ok(())
        }

        fn withdraw_pending_intent(
            &mut self,
            pending: &PendingAdvance,
        ) -> Result<bool, Self::Error> {
            let before = self.pending.len();
            self.pending.retain(|item| item != pending);
            Ok(self.pending.len() != before)
        }

        fn commit_anchored_advance(
            &mut self,
            pending: &PendingAdvance,
            _ack: &AnchorAckState,
            next: FloorCheckpoint,
            _latest_anchor: Option<&AssertedAnchorCheckpoint>,
        ) -> Result<(), Self::Error> {
            self.pending.retain(|item| item != pending);
            self.floors.insert(next.tenant_id.clone(), next);
            Ok(())
        }
    }

    #[derive(Clone, Copy)]
    enum AckPostAppendFault {
        OversizedCanonicalSubject,
        MalformedCanonicalSubject,
        TamperedSignature,
        WrongAnchorId,
    }

    struct PostAppendFaultTransport<T> {
        inner: T,
        fault: AckPostAppendFault,
        wrong_anchor_ack: Option<SignedAnchorAck>,
        signed_malformed_envelope: Option<munio_crypto::verify::CoSignatureEnvelope>,
    }

    impl<T: AnchorTransport> AnchorTransport for PostAppendFaultTransport<T> {
        fn append_checkpoint(
            &mut self,
            record: AnchoredFloorRecord,
        ) -> Result<SignedAnchorAck, AnchorTransportError> {
            let mut ack = self.inner.append_checkpoint(record)?;
            match self.fault {
                AckPostAppendFault::OversizedCanonicalSubject => {
                    ack.envelope.canonical_subject = vec![b'z'; OVERSIZED_CANONICAL_SUBJECT_BYTES];
                    Ok(ack)
                }
                AckPostAppendFault::MalformedCanonicalSubject => {
                    ack.envelope = self.signed_malformed_envelope.clone().ok_or_else(|| {
                        AnchorTransportError::Unavailable(String::from("missing-envelope"))
                    })?;
                    Ok(ack)
                }
                AckPostAppendFault::TamperedSignature => {
                    if let Some(first_sig) = ack.envelope.components.first_mut()
                        && let Some(first_byte) = first_sig.signature.first_mut()
                    {
                        *first_byte ^= 0xff;
                    }
                    Ok(ack)
                }
                AckPostAppendFault::WrongAnchorId => self
                    .wrong_anchor_ack
                    .clone()
                    .ok_or_else(|| AnchorTransportError::Unavailable(String::from("missing-ack"))),
            }
        }

        fn read_fresh_head(
            &self,
            tenant_id: &TenantId,
            nonce: AnchorNonce,
        ) -> Result<SignedFreshHead, AnchorTransportError> {
            self.inner.read_fresh_head(tenant_id, nonce)
        }

        fn read_rollover_marker(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<SignedRolloverMarker>, AnchorTransportError> {
            self.inner.read_rollover_marker(tenant_id)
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

    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (_, pk) = DeterministicCrypto::epoch1_keypair(suite, "post-append-e2e-anc");
    let gov = distinct_gov_keys(suite, "post-append-e2e-gov");
    let t = tenant("77777777-7777-4777-8777-777777777777")?;
    let d1 = Sha512Digest::from_bytes([0x81; 64]);
    let p1 = PendingAdvance {
        tenant_id: t.clone(),
        trust_root_id: 7,
        role_id: 3,
        sequence: 1,
        checkpoint_digest: d1,
    };
    let cp1 = FloorCheckpoint {
        tenant_id: t.clone(),
        epoch: 1,
        state_digest: d1,
    };

    // Build a valid ack from a second distinct anchor identity sharing the same signing key.
    let other_dir = HermeticTempDir::new("munio-ta-post-append-other-anchor")?;
    let (sk_other, _) = DeterministicCrypto::epoch1_keypair(suite, "post-append-e2e-anc");
    let mut other_auth = FileAnchorAuthority::open(
        other_dir.path().join("anchor"),
        AnchorAuthorityConfig::new(suite, sk_other)
            .with_high_water_store(open_test_high_water(&other_dir.path().join("highwater"))?)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                pk.clone(),
                Arc::new(DeterministicCrypto),
            )),
        DeterministicCrypto,
    )?;
    let wrong_anchor_ack = other_auth.append_checkpoint(AnchoredFloorRecord {
        tenant_id: t.clone(),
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
        state_digest: d1,
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
    })?;

    let (sk_malformed, _) = DeterministicCrypto::epoch1_keypair(suite, "post-append-e2e-anc");
    let signed_malformed_envelope = sign_cosignature_envelope(
        SignatureDomain::FreshnessAnchor,
        suite,
        b"corrupted-canonical-subject",
        &sk_malformed,
        &DeterministicCrypto,
    )?;

    for (idx, (fault, expected_code, expected_exit)) in [
        (
            AckPostAppendFault::OversizedCanonicalSubject,
            "anchor_commit_unknown",
            MunioExitCode::PolicyRefused,
        ),
        (
            AckPostAppendFault::MalformedCanonicalSubject,
            "anchor_acknowledge_failed",
            MunioExitCode::GeneralError,
        ),
        (
            AckPostAppendFault::TamperedSignature,
            "anchor_acknowledge_failed",
            MunioExitCode::GeneralError,
        ),
        (
            AckPostAppendFault::WrongAnchorId,
            "anchor_acknowledge_failed",
            MunioExitCode::GeneralError,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let dir = HermeticTempDir::new(&format!("munio-ta-post-append-e2e-{idx}"))?;
        let (sk, _) = DeterministicCrypto::epoch1_keypair(suite, "post-append-e2e-anc");
        let auth = FileAnchorAuthority::open(
            dir.path().join("anchor"),
            AnchorAuthorityConfig::new(suite, sk)
                .with_high_water_store(open_test_high_water(&dir.path().join("highwater"))?)
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk.clone(),
                    Arc::new(DeterministicCrypto),
                )),
            DeterministicCrypto,
        )?;
        let policy = test_policy(&gov)
            .with_checkpoint_trust_binding(7, 3)
            .with_expected_anchor_id(auth.anchor_id());
        let verifier = AnchorVerifier::new_pinned(policy, &pk, &DeterministicCrypto)?;
        let mut client = VerifiedFreshnessAnchorClient::new_with_test_nonce_provider(
            PostAppendFaultTransport {
                inner: auth,
                fault,
                wrong_anchor_ack: Some(wrong_anchor_ack.clone()),
                signed_malformed_envelope: Some(signed_malformed_envelope.clone()),
            },
            verifier,
            CountingNonce(AtomicU64::new(700 + idx as u64 * 10)),
            7,
            3,
            1,
        )?;
        let mut store = TrackingPendingFloorStore::default();
        let Err(err) = advance_trust_floor_anchor_first(&mut store, &mut client, &p1, cp1.clone())
        else {
            return Err(format!("case {idx}: post-append ack fault must fail closed").into());
        };
        assert_eq!(err.code(), expected_code, "case {idx}");
        assert_eq!(err.exit_code(), expected_exit, "case {idx}");
        assert_eq!(
            store.pending,
            vec![p1.clone()],
            "case {idx}: durable pending intent must be preserved after append_checkpoint submission"
        );
        assert!(
            store.floors.is_empty(),
            "case {idx}: local floor must not commit on unverifiable ack"
        );
    }

    Ok(())
}

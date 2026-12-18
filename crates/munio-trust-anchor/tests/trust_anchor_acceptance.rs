//! Acceptance and property tests for `munio-trust-anchor`.
#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::TenantId;
use munio_contracts::ports::{FloorCheckpoint, FreshnessAnchor};
use munio_crypto::digest::try_sha512_parts;
use munio_crypto::registry::{SignatureDomain, SignatureSuite};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::TrustedComponentKey;
use munio_custody::secret::SecretVec;
use munio_custody::sign::{
    CustodySignError, SignatureSigner, SigningComponentKey, sign_cosignature_envelope,
};
use munio_kernel::trust::{
    AdvanceOutcome, AnchorAckRecord, AnchorRead, AssertedReplayChain, FloorReceiptObservation,
    FloorVector, PendingAdvance, ReconcileOutcome, RestoreDecision, RestoredFloorObservation,
};
use munio_test_support::DeterministicRng;
use munio_trust_anchor::codec::{decode_log_entry_line, encode_log_entry_line};
use munio_trust_anchor::{
    AnchorAuthorityConfig, AnchorChallengeIssuer, AnchorCryptoPolicy, AnchorFirstCoordinator,
    AnchorHeadPayload, AnchorNonce, AnchorTailAuthenticator, AnchorTransport, AnchorTransportError,
    AnchorVerifier, AnchoredFloorRecord, CheckpointTrustPolicy, CoordinatorError,
    DEFAULT_MAX_LOG_BYTES, FileAnchorAuthority, FileTenantHighWaterStore, GENESIS_PREV_DIGEST,
    LocalFloorIntentStore, NonceProvider, OsRngNonceProvider, RestoreAdmissionInput,
    RestoreReplayEvidence, SELF_ANCHOR_LIMITATION_ID, SelfAnchorPosture, SignedAnchorAck,
    SignedCheckpointEntry, SignedFreshHead, TrustAnchorError, VerifiedFreshnessAnchorClient,
    initialize_anchor_dir, inspect_tenant_log, verify_tenant_log_authenticated,
    verify_tenant_log_authenticated_with_high_water,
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
        .with_key_set_epoch_range(0, u64::MAX)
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
    let (sk, pk) = DeterministicCrypto::keypair(suite, "cutpoints");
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
        let mut coord =
            AnchorFirstCoordinator::new(&mut transport, verifier, CountingNonce(AtomicU64::new(0)));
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
        let mut coord = AnchorFirstCoordinator::new(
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
        let mut coord = AnchorFirstCoordinator::new(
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
        let mut coord = AnchorFirstCoordinator::new(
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
        let mut coord = AnchorFirstCoordinator::new(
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
        let mut coord = AnchorFirstCoordinator::new(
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
        let mut coord = AnchorFirstCoordinator::new(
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
    let reconcile_out = verifier.evaluate_reconcile(challenge, &restored_old, head, &[], 4);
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
        let mut coord = AnchorFirstCoordinator::new(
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
    let (sk, pk) = DeterministicCrypto::keypair(suite, "idempotent");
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
        let mut coord =
            AnchorFirstCoordinator::new(&mut transport, verifier, CountingNonce(AtomicU64::new(0)));
        let outcome = coord.advance_floor(&mut store, r1)?;
        assert_eq!(outcome, AdvanceOutcome::Unknown);
    }
    assert_eq!(store.commit_calls, 0);
    assert!(store.pending.contains_key(&t));

    // Retry with healthy transport -> idempotent Committed, still exactly 1 anchor entry.
    transport.fault = TransportFault::None;
    {
        let mut coord = AnchorFirstCoordinator::new(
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
        let mut coord = AnchorFirstCoordinator::new(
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
        let mut coord = AnchorFirstCoordinator::new(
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
    let (sk, pk) = DeterministicCrypto::keypair(suite, "ack-before-use");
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
        let mut coord =
            AnchorFirstCoordinator::new(&mut transport, verifier, CountingNonce(AtomicU64::new(0)));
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
        let mut coord = AnchorFirstCoordinator::new(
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
        let mut coord = AnchorFirstCoordinator::new(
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
        let mut coord = AnchorFirstCoordinator::new(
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
    let (sk, pk) = DeterministicCrypto::keypair(suite, "restore");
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

    // 1. Restoring older backup (epoch 1) with valid contiguous replay chain -> ReplayRequired.
    let c1 = issuer.issue(t.clone())?;
    let head1 = auth.read_fresh_head(&t, c1.nonce())?;
    let decision = verifier.evaluate_restore_admission(RestoreAdmissionInput {
        challenge: c1,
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
        backup_tenant: &t,
        backup_epoch: 3,
        backup_digest: &a3.checkpoint_digest,
        local_epoch: 3,
        head_result: Err(AnchorTransportError::Unavailable(String::from("offline"))),
        replay_evidence: RestoreReplayEvidence::NotProvided,
    });
    assert_eq!(decision_missing, RestoreDecision::Refused);

    // 6. Explicit self-mode posture surfacing `LIM-SELF-ANCHOR` vs independent authority.
    let co_located = SelfAnchorPosture::co_located_fallback();
    assert!(!co_located.is_independent());
    assert_eq!(co_located.limitation_id(), Some(SELF_ANCHOR_LIMITATION_ID));
    let independent = SelfAnchorPosture::SeparatedPrincipal;
    assert!(independent.is_independent());
    assert_eq!(independent.limitation_id(), None);
    Ok(())
}

#[test]
fn stale_checkpoint_replay() -> TestResult {
    let dir = HermeticTempDir::new("munio-ta-stale")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "stale-gov");
    let (sk, pk) = DeterministicCrypto::keypair(suite, "stale");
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

    // Replaying `captured_head` against a fresh challenge must fail with StaleNonce.
    let fresh_c1 = issuer.issue(t.clone())?;
    let res = verifier.verify_fresh_head(&captured_head, fresh_c1);
    assert_eq!(res, Err(TrustAnchorError::StaleNonce));

    // Kernel anchor read mapping produces AnchorRead::Stale.
    let fresh_c2 = issuer.issue(t.clone())?;
    assert_eq!(
        verifier.to_anchor_read(Ok(captured_head.clone()), fresh_c2),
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
    let (sk, pk) = DeterministicCrypto::keypair(suite, "prop-chain");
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
    let (sk, pk) = DeterministicCrypto::keypair(suite, "empty");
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
    let verified = verifier.verify_fresh_head(&head1, c1)?;
    assert!(matches!(verified, AnchorHeadPayload::Empty { .. }));
    let c2 = issuer.issue(t.clone())?;
    let head2 = auth.read_fresh_head(&t, c2.nonce())?;
    assert_eq!(verifier.to_anchor_read(Ok(head2), c2), AnchorRead::Missing);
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
    let (sk, pk) = DeterministicCrypto::keypair(suite, "ack-lost");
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
    let mut faulty_client = VerifiedFreshnessAnchorClient::new(
        faulty,
        verifier,
        CountingNonce(AtomicU64::new(0)),
        1,
        1,
        1,
    )?;
    assert!(matches!(
        faulty_client.acknowledge(cp1.clone()),
        Err(TrustAnchorError::OutcomeUncertain(_))
    ));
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
    let mut healthy_client = VerifiedFreshnessAnchorClient::new(
        auth_retry,
        verifier,
        CountingNonce(AtomicU64::new(10)),
        1,
        1,
        1,
    )?;
    healthy_client.acknowledge(cp1.clone())?;
    assert_eq!(healthy_client.latest_anchor(&t)?, Some(cp1));
    assert_eq!(inspect_tenant_log(&anchor_dir, &t)?.entry_count, 1);

    // Conflicting state digest at epoch 1 is refused with Conflict.
    let conflicting = FloorCheckpoint {
        tenant_id: t,
        epoch: 1,
        state_digest: Sha512Digest::from_bytes([0xbb; 64]),
    };
    assert_eq!(
        healthy_client.acknowledge(conflicting),
        Err(TrustAnchorError::Conflict { sequence: 1 })
    );
    Ok(())
}

#[test]
fn compaction_rollover_authenticated_verification_and_domain_separation() -> TestResult {
    let dir = HermeticTempDir::new("munio-ta-compaction-auth")?;
    let anchor_dir = dir.path().join("anchor");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (sk, pk) = DeterministicCrypto::keypair(suite, "compact-auth");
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
    bad_cfg.excluded_governance_keys = vec![pk[0].clone()];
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
    let summary = verify_tenant_log_authenticated(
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
    assert!(matches!(
        verifier.verify_fresh_head(&bad_head, challenge),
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
    let (sk_1, pk) = DeterministicCrypto::keypair(suite, "durable-hwm");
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
            Some(&verify_hw),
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
            Some(&verify_hw),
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
    let (sk, pk) = DeterministicCrypto::keypair(suite, "ext-nonce");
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

    // 1. Generic AnchorFirstCoordinator::new with external NonceProvider fails closed at quota.
    {
        let mut coord =
            AnchorFirstCoordinator::new(&mut auth, verifier, ExternalSeqNonce(AtomicU64::new(0)))
                .with_max_tracked_nonces(2)?;
        for _ in 0..2 {
            let _ = coord.evaluate_restore_admission_live(&t, &t, 0, &zero_digest, 0)?;
        }
        assert_eq!(
            coord.evaluate_restore_admission_live(&t, &t, 0, &zero_digest, 0),
            Err(TrustAnchorError::NonceQuotaExhausted)
        );
    }

    // 2. Generic AnchorFirstCoordinator::new with OsRngNonceProvider ALSO enforces strict
    //    lifetime quota until explicit rotation or explicit CSPRNG sliding-window opt-in.
    {
        let mut coord = AnchorFirstCoordinator::new(&mut auth, verifier, OsRngNonceProvider)
            .with_max_tracked_nonces(2)?;
        for _ in 0..2 {
            let _ = coord.evaluate_restore_admission_live(&t, &t, 0, &zero_digest, 0)?;
        }
        assert_eq!(
            coord.evaluate_restore_admission_live(&t, &t, 0, &zero_digest, 0),
            Err(TrustAnchorError::NonceQuotaExhausted)
        );
        coord.rotate_csprng_nonce_tracker();
        let _ = coord.evaluate_restore_admission_live(&t, &t, 0, &zero_digest, 0)?;
    }

    // 3. Explicit CSPRNG sliding-window constructors on AnchorFirstCoordinator advance past the
    //    configured window without stalling.
    {
        let mut coord =
            AnchorFirstCoordinator::with_os_rng(&mut auth, verifier).with_max_tracked_nonces(2)?;
        for _ in 0..5 {
            let _ = coord.evaluate_restore_admission_live(&t, &t, 0, &zero_digest, 0)?;
        }
    }
    {
        let mut coord = AnchorFirstCoordinator::new(&mut auth, verifier, OsRngNonceProvider)
            .with_csprng_sliding_window(2)?;
        for _ in 0..5 {
            let _ = coord.evaluate_restore_admission_live(&t, &t, 0, &zero_digest, 0)?;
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

    // 4. Generic VerifiedFreshnessAnchorClient::new enforces strict lifetime quota for both
    //    external NonceProvider and OsRngNonceProvider.
    {
        let client = VerifiedFreshnessAnchorClient::new(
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
            verifier,
            OsRngNonceProvider,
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
        client.rotate_csprng_nonce_tracker()?;
        let _ = client.latest_anchor(&t)?;
    }

    // 5. Explicit CSPRNG sliding-window constructors on VerifiedFreshnessAnchorClient advance
    //    past the configured window without stalling.
    {
        let client = VerifiedFreshnessAnchorClient::with_os_rng(
            ReadOnlyRefTransport(&auth),
            verifier,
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
            verifier,
            OsRngNonceProvider,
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
    let (sk, pk) = DeterministicCrypto::keypair(suite, "strict-lru");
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
        .with_key_set_epoch(1);
    let strict_verifier = AnchorVerifier::new(strict_policy, &pk, &DeterministicCrypto);

    let t1 = tenant("81818181-8181-4818-8818-818181818181")?;
    let t2 = tenant("82828282-8282-4828-8828-828282828282")?;
    let t3 = tenant("83838383-8383-4838-8838-838383838383")?;

    // Strict coordinator refuses an out-of-policy candidate BEFORE touching the permissive authority.
    let mut store = FaultableIntentStore::default();
    let mut bad_rec = record_for(&t1, 1, GENESIS_PREV_DIGEST, 1);
    bad_rec.key_set_epoch = 2;
    {
        let mut coord = AnchorFirstCoordinator::with_os_rng(&mut auth, strict_verifier);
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

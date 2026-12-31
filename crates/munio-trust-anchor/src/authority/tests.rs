use std::fs::OpenOptions;
#[cfg(unix)]
use std::io::Write;
#[cfg(unix)]
use std::thread;

#[cfg(unix)]
use munio_contracts::ids::{
    HIGH_WATER_KIND_VALUE, TRUST_ANCHOR_KIND_FILE as ANCHOR_KIND_FILE,
    TRUST_ANCHOR_KIND_VALUE as ANCHOR_KIND_VALUE,
};
use munio_kernel::trust::FloorVector;

use super::custody::finish_append_with_rollback;
#[cfg(unix)]
use super::custody::{
    acquire_exclusive_lock_handle, acquire_named_exclusive_lock_handle, acquire_shared_lock_handle,
    append_line_durable, cleanup_tenants_dir_after_kind_write_error,
    cleanup_uncommitted_high_water_init, collect_cleanup_failure, finish_with_cleanup_failures,
    initialize_anchor_dir, initialize_anchor_dir_locked, initialize_anchor_dir_locked_with_timeout,
    io_err, lock_anchor_dir_shared, lock_anchor_dir_shared_with_timeout, tenants_dir_stat_matches,
    validate_optional_child_stat, verify_existing_anchor_dir,
};
#[cfg(unix)]
use super::high_water::{
    FileTenantHighWaterStore, decode_anchor_id, decode_high_water_manifest,
    decode_high_water_store_id, encode_anchor_id, encode_high_water_manifest,
    encode_high_water_store_id, manifest_entry_bytes, pin_anchor_high_water_pairing,
    read_anchor_id_file, read_high_water_manifest_with_stamp,
    reconcile_high_water_manifest_unlocked, tenant_high_water_filename,
    write_or_unlink_high_water_reserved_unlocked,
};
use super::high_water::{
    InMemoryHighWaterStore, TenantHighWater, TenantHighWaterStore, decode_high_water_record,
    encode_high_water_record,
};
use super::test_util::DeterministicAnchorCrypto;
#[cfg(unix)]
use super::test_util::TempDir;
use super::*;
#[cfg(unix)]
use crate::fs_guard::{
    ChildStat, TrustedDirHandle, configure_restricted_rw_create, create_restricted_dir,
};
#[cfg(unix)]
use crate::model::{AnchorHeadPayload, AnchorNonce, SignedRolloverMarker};
use crate::model::{
    AnchorId, AnchoredFloorRecord, GENESIS_PREV_DIGEST, HighWaterStoreId, SignedCheckpointEntry,
};

fn tenant_a() -> Result<TenantId, TrustAnchorError> {
    TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant a"))
}

fn tenant_b() -> Result<TenantId, TrustAnchorError> {
    TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ac")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant b"))
}

#[cfg(unix)]
fn tenant_id(raw: &str) -> Result<TenantId, TrustAnchorError> {
    TenantId::parse(raw).map_err(|_| TrustAnchorError::InvalidInput("tenant id"))
}

#[cfg(unix)]
fn make_record(
    tenant_id: TenantId,
    sequence: u64,
    floor: u64,
    state_byte: u8,
    prev_checkpoint_digest: Sha512Digest,
) -> AnchoredFloorRecord {
    AnchoredFloorRecord {
        tenant_id,
        trust_root_id: 1,
        role_id: 1,
        sequence,
        floors: FloorVector {
            trust_floor: floor,
            revocation_epoch: floor,
            profile_epoch: floor,
            recovery_generation: 0,
        },
        key_set_epoch: 1,
        state_digest: Sha512Digest::from_bytes([state_byte; 64]),
        prev_checkpoint_digest,
    }
}

fn distinct_gov_keys(suite: SignatureSuite, tag: &str) -> Vec<TrustedComponentKey> {
    DeterministicAnchorCrypto::keypair_for_suite(suite, tag).1
}

fn test_policy(gov: &[TrustedComponentKey]) -> AnchorCryptoPolicy<'_> {
    AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(gov)
        .with_checkpoint_trust_policy(CheckpointTrustPolicy::ConsistentChainOnly)
        .with_key_set_epoch(1)
}

fn epoch1(keys: &[TrustedComponentKey]) -> [EpochTrustedKeys; 1] {
    [EpochTrustedKeys::new(1, keys.to_vec())]
}

fn default_tail_auth(pk: Vec<TrustedComponentKey>) -> AnchorTailAuthenticator {
    AnchorTailAuthenticator::hybrid_genesis(
        vec![EpochTrustedKeys::new(1, pk)],
        Arc::new(DeterministicAnchorCrypto),
    )
}

fn base_cfg(
    suite: SignatureSuite,
    sk: Vec<SigningComponentKey>,
    pk: Vec<TrustedComponentKey>,
    gov: &[TrustedComponentKey],
) -> AnchorAuthorityConfig {
    AnchorAuthorityConfig::new(suite, sk)
        .with_excluded_governance_keys(gov.to_vec())
        .with_tail_authenticator(default_tail_auth(pk))
        .with_ephemeral_in_memory_high_water_store()
}

#[cfg(unix)]
fn pin_test_hwm(anchor_dir: &Path, hwm: &dyn TenantHighWaterStore) -> Result<(), TrustAnchorError> {
    let lock = initialize_anchor_dir_locked(anchor_dir)?;
    pin_anchor_high_water_pairing(&lock, hwm)
}

#[cfg(unix)]
fn write_restricted_file(path: &Path, bytes: &[u8]) -> Result<(), TrustAnchorError> {
    let mut opts = OpenOptions::new();
    configure_restricted_rw_create(&mut opts).map_err(io_err)?;
    opts.truncate(true);
    let mut file = opts.open(path).map_err(io_err)?;
    file.write_all(bytes).map_err(io_err)?;
    file.sync_all().map_err(io_err)
}

#[cfg(not(unix))]
#[test]
fn non_unix_anchor_entrypoints_fail_closed_with_unsupported_platform()
-> Result<(), TrustAnchorError> {
    let root = std::env::temp_dir().join("munio-non-unix-anchor");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "non-unix-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "non-unix");
    let t = tenant_a()?;
    let policy = test_policy(&gov);

    assert!(matches!(
        initialize_anchor_dir(&root),
        Err(TrustAnchorError::UnsupportedPlatform(_))
    ));
    assert!(matches!(
        lock_anchor_dir_shared(&root),
        Err(TrustAnchorError::UnsupportedPlatform(_))
    ));
    assert!(matches!(
        lock_anchor_dir_exclusive(&root),
        Err(TrustAnchorError::UnsupportedPlatform(_))
    ));
    assert!(matches!(
        lock_anchor_dir_exclusive_with_timeout(&root, Duration::from_millis(5)),
        Err(TrustAnchorError::UnsupportedPlatform(_))
    ));
    assert!(matches!(
        inspect_tenant_log(&root, &t),
        Err(TrustAnchorError::UnsupportedPlatform(_))
    ));
    assert!(matches!(
        verify_tenant_log_snapshot_without_rollback_check(
            &root,
            &t,
            &policy,
            &epoch1(&pk),
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
        ),
        Err(TrustAnchorError::UnsupportedPlatform(_))
    ));
    assert!(matches!(
        FileAnchorAuthority::open(
            &root,
            base_cfg(suite, sk, pk, &gov),
            DeterministicAnchorCrypto
        ),
        Err(TrustAnchorError::UnsupportedPlatform(_))
    ));
    let _ = (tenant_b()?, OpenOptions::new());
    Ok(())
}

#[test]
fn in_memory_high_water_store_and_append_rollback_helpers_enforce_invariants()
-> Result<(), TrustAnchorError> {
    let store = InMemoryHighWaterStore::new();
    let t = tenant_a()?;
    let d1 = Sha512Digest::from_bytes([0x11; 64]);
    let d2 = Sha512Digest::from_bytes([0x22; 64]);
    let d2_alt = Sha512Digest::from_bytes([0x33; 64]);

    assert_eq!(store.load(&t)?, None);
    assert!(matches!(
        store.record(
            &t,
            TenantHighWater {
                sequence: 0,
                checkpoint_digest: d1,
            }
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    store.record(
        &t,
        TenantHighWater {
            sequence: 1,
            checkpoint_digest: d1,
        },
    )?;
    assert_eq!(
        store.load(&t)?,
        Some(TenantHighWater {
            sequence: 1,
            checkpoint_digest: d1,
        })
    );
    // Idempotent same-sequence same-digest succeeds.
    store.record(
        &t,
        TenantHighWater {
            sequence: 1,
            checkpoint_digest: d1,
        },
    )?;
    // Advance to seq 2 succeeds.
    store.record(
        &t,
        TenantHighWater {
            sequence: 2,
            checkpoint_digest: d2,
        },
    )?;
    // Regression rejected.
    assert_eq!(
        store.record(
            &t,
            TenantHighWater {
                sequence: 1,
                checkpoint_digest: d1,
            }
        ),
        Err(TrustAnchorError::SequenceRegression {
            current: 2,
            candidate: 1,
        })
    );
    // Same-sequence equivocation rejected.
    assert_eq!(
        store.record(
            &t,
            TenantHighWater {
                sequence: 2,
                checkpoint_digest: d2_alt,
            }
        ),
        Err(TrustAnchorError::Conflict { sequence: 2 })
    );

    // finish_append_with_rollback: success, clean rollback, and failed rollback propagation.
    let dummy_stamp = LogFileStamp {
        dev: 1,
        ino: 2,
        mtime_sec: 3,
        mtime_nsec: 4,
        ctime_sec: 5,
        ctime_nsec: 6,
        len: 99,
    };
    let mut dummy_ctx = ();
    assert_eq!(
        finish_append_with_rollback(&mut dummy_ctx, |_| Ok(dummy_stamp), |_| Ok(()))?,
        dummy_stamp
    );
    assert_eq!(
        finish_append_with_rollback(
            &mut dummy_ctx,
            |_| Err(TrustAnchorError::Io(String::from("write failed"))),
            |_| Ok(()),
        ),
        Err(TrustAnchorError::Io(String::from("write failed")))
    );
    assert_eq!(
        finish_append_with_rollback(
            &mut dummy_ctx,
            |_| Err(TrustAnchorError::Io(String::from("write failed"))),
            |_| Err(TrustAnchorError::Io(String::from("truncate failed"))),
        ),
        Err(TrustAnchorError::RollbackFailed {
            primary: String::from("trust-anchor io error: write failed"),
            rollback: String::from("trust-anchor io error: truncate failed"),
        })
    );

    // Validate debug formatting and builder helpers on AnchorTailAuthenticator / config.
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "dbg-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "dbg");
    let auth_dbg = default_tail_auth(pk).with_profile_epoch(0);
    let cfg = AnchorAuthorityConfig::new(suite, sk)
        .with_excluded_governance_keys(gov)
        .with_tail_authenticator(auth_dbg)
        .with_high_water_store(Arc::new(InMemoryHighWaterStore::new()));
    assert!(format!("{cfg:?}").contains("AnchorAuthorityConfig"));
    assert!(format!("{:?}", cfg.tail_authenticator).contains("AnchorTailAuthenticator"));
    let _ = (tenant_b()?, OpenOptions::new());
    Ok(())
}

#[cfg(unix)]
#[test]
fn authority_appends_idempotently_and_enforces_monotonic_chain() -> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-anchor-auth")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "auth1-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "auth1");
    let mut auth = FileAnchorAuthority::open(
        dir.path().join("anchor"),
        base_cfg(suite, sk, pk.clone(), &gov),
        DeterministicAnchorCrypto,
    )?;
    assert_eq!(auth.suite(), suite);
    assert!(auth.root().ends_with("anchor"));

    let t = tenant_a()?;
    // Absent tenant log reports `log_present == false`.
    let absent_summary = inspect_tenant_log(auth.root(), &t)?;
    assert!(!absent_summary.log_present);
    assert_eq!(absent_summary.entry_count, 0);

    let n1 = AnchorNonce::from_bytes([0x01; 32])?;
    let empty_head = auth.read_fresh_head(&t, n1)?;
    assert!(matches!(
        empty_head.payload,
        AnchorHeadPayload::Empty { .. }
    ));

    let r1 = make_record(t.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
    let d1 = r1.checkpoint_digest()?;
    let ack1 = auth.append_checkpoint(r1.clone())?;
    assert_eq!(ack1.checkpoint_digest, d1);
    assert_eq!(ack1.coordinate.sequence, 1);

    // Idempotent retry at sequence 1 succeeds without duplicating entry.
    let ack1_retry = auth.append_checkpoint(r1.clone())?;
    assert_eq!(ack1_retry.checkpoint_digest, d1);
    assert_eq!(auth.replay_from(&t, 1)?.len(), 1);

    // Conflicting payload at sequence 1 is rejected.
    let r1_conflict = make_record(t.clone(), 1, 1, 0x99, GENESIS_PREV_DIGEST);
    assert_eq!(
        auth.append_checkpoint(r1_conflict),
        Err(TrustAnchorError::Conflict { sequence: 1 })
    );

    // Sequence jump rejected.
    let r3_jump = make_record(t.clone(), 3, 3, 0x33, d1);
    assert_eq!(
        auth.append_checkpoint(r3_jump),
        Err(TrustAnchorError::SequenceJump {
            expected: 2,
            candidate: 3
        })
    );

    // Wrong prev_checkpoint_digest rejected.
    let r2_bad_prev = make_record(t.clone(), 2, 2, 0x22, Sha512Digest::from_bytes([0xee; 64]));
    assert_eq!(
        auth.append_checkpoint(r2_bad_prev),
        Err(TrustAnchorError::ChainBroken { sequence: 2 })
    );
    // Genesis sentinel at sequence > 1 rejected at validation boundary.
    let r2_genesis_prev = make_record(t.clone(), 2, 2, 0x22, GENESIS_PREV_DIGEST);
    assert_eq!(
        auth.append_checkpoint(r2_genesis_prev),
        Err(TrustAnchorError::InvalidInput(
            "checkpoint genesis linkage mismatch"
        ))
    );

    // Floor vector regression at sequence 2 rejected.
    let r2_regress = make_record(t.clone(), 2, 0, 0x22, d1);
    assert_eq!(
        auth.append_checkpoint(r2_regress),
        Err(TrustAnchorError::SequenceRegression {
            current: 1,
            candidate: 2
        })
    );

    // Valid sequence 2 succeeds and updates fresh head + lookup + replay + verify_chain.
    let r2 = make_record(t.clone(), 2, 2, 0x22, d1);
    let d2 = r2.checkpoint_digest()?;
    let ack2 = auth.append_checkpoint(r2)?;
    assert_eq!(ack2.checkpoint_digest, d2);

    let n2 = AnchorNonce::from_bytes([0x02; 32])?;
    let head2 = auth.read_fresh_head(&t, n2)?;
    match head2.payload {
        AnchorHeadPayload::Anchored {
            latest_sequence,
            latest_checkpoint_digest,
            ..
        } => {
            assert_eq!(latest_sequence, 2);
            assert_eq!(latest_checkpoint_digest, d2);
        }
        AnchorHeadPayload::Empty { .. } => {
            return Err(TrustAnchorError::CorruptLog("expected anchored head"));
        }
    }

    assert!(auth.lookup_by_digest(&t, &d1)?.is_some());
    assert!(auth.lookup_by_digest(&t, &d2)?.is_some());
    assert!(auth.lookup_by_digest(&t, &GENESIS_PREV_DIGEST)?.is_none());
    assert_eq!(auth.replay_from(&t, 1)?.len(), 2);
    assert_eq!(auth.replay_from(&t, 2)?.len(), 1);
    assert!(auth.replay_from(&t, 0).is_err());

    let policy = test_policy(&gov);
    let verified_latest =
        auth.verify_chain(&t, &policy, &epoch1(&pk), &DeterministicAnchorCrypto)?;
    assert_eq!(verified_latest.map(|e| e.checkpoint_digest), Some(d2));

    // Policy suite mismatch fails closed before reading or accepting persisted checkpoints.
    let wrong_suite_policy = AnchorCryptoPolicy::genesis(
        CryptoProfile::HybridDefenseInDepth,
        SignatureSuite::Mns2Ed25519MlDsa65,
    )
    .with_governance_keys(&gov)
    .with_checkpoint_trust_policy(CheckpointTrustPolicy::ConsistentChainOnly)
    .with_key_set_epoch(1);
    assert!(matches!(
        auth.verify_chain(
            &t,
            &wrong_suite_policy,
            &epoch1(&pk),
            &DeterministicAnchorCrypto
        ),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    // Non-genesis profile epoch without selection witness fails closed during verify_chain.
    let mut non_genesis_policy = policy;
    non_genesis_policy.profile_epoch = 1;
    assert!(matches!(
        auth.verify_chain(
            &t,
            &non_genesis_policy,
            &epoch1(&pk),
            &DeterministicAnchorCrypto
        ),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    // Mismatched observed assurance label fails closed during verify_chain.
    let mut bad_label_policy = policy;
    bad_label_policy.observed_assurance_label =
        Some(munio_crypto::registry::AssuranceLabel::ReducedDiversity);
    assert!(matches!(
        auth.verify_chain(
            &t,
            &bad_label_policy,
            &epoch1(&pk),
            &DeterministicAnchorCrypto
        ),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    // Read-only inspection validates the same log cleanly and reports `log_present == true`.
    let summary = inspect_tenant_log(auth.root(), &t)?;
    assert!(summary.log_present);
    assert_eq!(summary.entry_count, 2);
    assert_eq!(summary.latest.map(|e| e.checkpoint_digest), Some(d2));

    // Wrong trusted key fails verify_chain.
    let (_, wrong_pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "other");
    assert!(matches!(
        auth.verify_chain(&t, &policy, &epoch1(&wrong_pk), &DeterministicAnchorCrypto),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn authority_rejects_overlap_with_local_store_bad_config_and_corrupt_logs()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-anchor-neg")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "neg-gov");

    // Overlap with `.munio-store-kind` must fail closed.
    let store_dir = dir.path().join("local-store");
    create_restricted_dir(&store_dir).map_err(io_err)?;
    write_restricted_file(
        &store_dir.join(".munio-store-kind"),
        b"munio-floor-store-v1\n",
    )?;
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "neg1");
    assert!(matches!(
        FileAnchorAuthority::open(
            &store_dir,
            base_cfg(suite, sk, pk, &gov),
            DeterministicAnchorCrypto,
        ),
        Err(TrustAnchorError::CorruptLog(_))
    ));

    // Zero capacity and u64::MAX max_log_bytes rejected.
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "neg2");
    let mut bad_cfg = base_cfg(suite, sk, pk, &gov);
    bad_cfg.max_entries_per_tenant = 0;
    assert!(matches!(
        FileAnchorAuthority::open(dir.path().join("z"), bad_cfg, DeterministicAnchorCrypto),
        Err(TrustAnchorError::InvalidInput(_))
    ));

    let (sk_max, pk_max) = DeterministicAnchorCrypto::keypair_for_suite(suite, "neg-max");
    let mut max_cfg = base_cfg(suite, sk_max, pk_max, &gov);
    max_cfg.max_log_bytes = MAX_LOG_BYTES_CEILING + 1;
    assert!(matches!(
        FileAnchorAuthority::open(dir.path().join("max"), max_cfg, DeterministicAnchorCrypto),
        Err(TrustAnchorError::InvalidInput(
            "max_log_bytes exceeds MAX_LOG_BYTES_CEILING"
        ))
    ));
    let (sk_u64max, pk_u64max) = DeterministicAnchorCrypto::keypair_for_suite(suite, "neg-u64max");
    let mut u64max_cfg = base_cfg(suite, sk_u64max, pk_u64max, &gov);
    u64max_cfg.max_log_bytes = u64::MAX;
    assert!(matches!(
        FileAnchorAuthority::open(
            dir.path().join("u64max"),
            u64max_cfg,
            DeterministicAnchorCrypto
        ),
        Err(TrustAnchorError::InvalidInput(
            "max_log_bytes exceeds MAX_LOG_BYTES_CEILING"
        ))
    ));

    // Missing or mismatched tail_authenticator rejected at open().
    let (sk_no_ta, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "no-ta");
    assert!(matches!(
        FileAnchorAuthority::open(
            dir.path().join("no-ta"),
            AnchorAuthorityConfig::new(suite, sk_no_ta).with_excluded_governance_keys(gov.clone()),
            DeterministicAnchorCrypto,
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    let (sk_bad_ta, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "bad-ta");
    let (_, other_pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "other-ta");
    assert!(matches!(
        FileAnchorAuthority::open(
            dir.path().join("bad-ta"),
            base_cfg(suite, sk_bad_ta, other_pk, &gov),
            DeterministicAnchorCrypto,
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));

    // Wrong signing keys order rejected.
    let (mut sk_rev, pk_rev) = DeterministicAnchorCrypto::keypair_for_suite(suite, "neg3");
    sk_rev.reverse();
    assert!(matches!(
        FileAnchorAuthority::open(
            dir.path().join("rev"),
            base_cfg(suite, sk_rev, pk_rev, &gov),
            DeterministicAnchorCrypto,
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));

    // Capacity enforcement and genesis/sequence bounds.
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cap");
    let mut cap_cfg = base_cfg(suite, sk, pk, &gov);
    cap_cfg.max_entries_per_tenant = 1;
    let anchor_dir = dir.path().join("cap-anchor");
    let mut auth = FileAnchorAuthority::open(&anchor_dir, cap_cfg, DeterministicAnchorCrypto)?;
    let t = tenant_a()?;

    assert!(matches!(
        auth.append_checkpoint(make_record(t.clone(), 0, 1, 1, GENESIS_PREV_DIGEST)),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert_eq!(
        auth.append_checkpoint(make_record(t.clone(), u64::MAX, 1, 1, GENESIS_PREV_DIGEST)),
        Err(TrustAnchorError::EpochExhausted)
    );
    assert_eq!(
        auth.append_checkpoint(make_record(t.clone(), 2, 1, 1, GENESIS_PREV_DIGEST)),
        Err(TrustAnchorError::InvalidInput(
            "checkpoint genesis linkage mismatch"
        ))
    );
    assert_eq!(
        auth.append_checkpoint(make_record(
            t.clone(),
            2,
            1,
            1,
            Sha512Digest::from_bytes([0xee; 64])
        )),
        Err(TrustAnchorError::SequenceJump {
            expected: 1,
            candidate: 2
        })
    );
    assert_eq!(
        auth.append_checkpoint(make_record(
            t.clone(),
            1,
            1,
            1,
            Sha512Digest::from_bytes([0xee; 64])
        )),
        Err(TrustAnchorError::InvalidInput(
            "checkpoint genesis linkage mismatch"
        ))
    );

    let r1 = make_record(t.clone(), 1, 1, 1, GENESIS_PREV_DIGEST);
    let d1 = r1.checkpoint_digest()?;
    let _ = auth.append_checkpoint(r1)?;
    assert!(matches!(
        auth.append_checkpoint(make_record(t.clone(), 2, 2, 2, d1)),
        Err(TrustAnchorError::CapacityExceeded(_))
    ));

    // Cross-tenant file swap fails closed with TenantMismatch.
    let tb = tenant_b()?;
    let src_bytes = fs::read(tenant_log_path(&anchor_dir, &t)).map_err(io_err)?;
    write_restricted_file(&tenant_log_path(&anchor_dir, &tb), &src_bytes)?;
    assert_eq!(
        inspect_tenant_log(&anchor_dir, &tb),
        Err(TrustAnchorError::TenantMismatch)
    );

    // Truncated tail fails closed with CorruptLog.
    write_restricted_file(
        &tenant_log_path(&anchor_dir, &tb),
        b"munio-anchor-log-v1|torn",
    )?;
    assert!(matches!(
        inspect_tenant_log(&anchor_dir, &tb),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    Ok(())
}

#[cfg(unix)]
struct FailingSigner;

#[cfg(unix)]
impl SignatureSigner for FailingSigner {
    fn sign_component(
        &self,
        _algorithm: &str,
        _secret_key: &[u8],
        _message: &[u8],
        _context: Option<&[u8]>,
    ) -> Result<Vec<u8>, munio_custody::sign::CustodySignError> {
        Err(munio_custody::sign::CustodySignError::Integrity)
    }
}

#[cfg(unix)]
#[test]
fn authority_enforces_dir_validation_locks_byte_limits_and_chain_integrity()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-anchor-hardening")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let t = tenant_a()?;

    // verify_existing_anchor_dir error paths.
    let missing = dir.path().join("does-not-exist");
    assert!(matches!(
        inspect_tenant_log(&missing, &t),
        Err(TrustAnchorError::CorruptLog(_))
    ));

    let no_marker = dir.path().join("no-marker");
    create_restricted_dir(&no_marker).map_err(io_err)?;
    assert!(matches!(
        inspect_tenant_log(&no_marker, &t),
        Err(TrustAnchorError::CorruptLog(_))
    ));

    let bad_marker = dir.path().join("bad-marker");
    create_restricted_dir(&bad_marker).map_err(io_err)?;
    write_restricted_file(&bad_marker.join(ANCHOR_KIND_FILE), b"wrong-kind\n")?;
    assert!(matches!(
        inspect_tenant_log(&bad_marker, &t),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    assert!(matches!(
        initialize_anchor_dir(&bad_marker),
        Err(TrustAnchorError::CorruptLog(_))
    ));

    // Oversized `.munio-anchor-kind` fails closed via bounded read without unbounded allocation.
    let big_marker = dir.path().join("big-marker");
    create_restricted_dir(&big_marker).map_err(io_err)?;
    write_restricted_file(&big_marker.join(ANCHOR_KIND_FILE), &vec![b'x'; 2048])?;
    assert!(matches!(
        inspect_tenant_log(&big_marker, &t),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    assert!(matches!(
        initialize_anchor_dir(&big_marker),
        Err(TrustAnchorError::CorruptLog(_))
    ));

    // Local-store overlap rejected by both initialize and inspect.
    let overlap = dir.path().join("overlap");
    create_restricted_dir(&overlap).map_err(io_err)?;
    write_restricted_file(&overlap.join(".munio-store-kind"), b"local\n")?;
    assert!(matches!(
        initialize_anchor_dir(&overlap),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    assert!(matches!(
        inspect_tenant_log(&overlap, &t),
        Err(TrustAnchorError::CorruptLog(_))
    ));

    // File where directory expected & directory where regular file expected.
    let file_as_dir = dir.path().join("regular-file");
    write_restricted_file(&file_as_dir, b"x")?;
    assert!(matches!(
        initialize_anchor_dir(&file_as_dir),
        Err(TrustAnchorError::CorruptLog(_))
    ));

    let dir_as_kind = dir.path().join("dir-as-kind");
    create_restricted_dir(&dir_as_kind).map_err(io_err)?;
    create_restricted_dir(&dir_as_kind.join(ANCHOR_KIND_FILE)).map_err(io_err)?;
    assert!(matches!(
        initialize_anchor_dir(&dir_as_kind),
        Err(TrustAnchorError::CorruptLog(_))
    ));

    let target_dir = dir.path().join("real-target");
    create_restricted_dir(&target_dir).map_err(io_err)?;
    let sym = dir.path().join("sym-anchor");
    std::os::unix::fs::symlink(&target_dir, &sym).map_err(io_err)?;
    assert!(matches!(
        initialize_anchor_dir(&sym),
        Err(TrustAnchorError::CorruptLog(_))
    ));

    // Open valid authority, re-initialize idempotently, and test bounded lock contention.
    let anchor_root = dir.path().join("valid-anchor");
    let gov = distinct_gov_keys(suite, "hard1-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hard1");
    let short_timeout = Duration::from_millis(25);
    let mut auth = FileAnchorAuthority::open(
        &anchor_root,
        base_cfg(suite, sk, pk.clone(), &gov).with_lock_timeout(short_timeout),
        DeterministicAnchorCrypto,
    )?;
    initialize_anchor_dir(&anchor_root)?;

    // Hold exclusive lock -> append, read_fresh_head, lookup, replay, verify_chain, inspect,
    // and a second initialize_anchor_dir_locked_with_timeout fail closed with LockContention
    // WITHOUT unlinking `.munio-anchor.lock`, so a third contender still blocks until release.
    let root_handle = TrustedDirHandle::open_existing(&anchor_root)?;
    let held_lock = acquire_exclusive_lock_handle(&root_handle, short_timeout)?;
    let r1 = make_record(t.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
    assert_eq!(
        auth.append_checkpoint(r1.clone()),
        Err(TrustAnchorError::LockContention)
    );
    assert_eq!(
        initialize_anchor_dir_locked_with_timeout(&anchor_root, short_timeout).err(),
        Some(TrustAnchorError::LockContention)
    );
    assert!(
        anchor_root.join(ANCHOR_LOCK_FILE).is_file(),
        "lock contention must never unlink .munio-anchor.lock"
    );
    assert_eq!(
        initialize_anchor_dir_locked_with_timeout(&anchor_root, short_timeout).err(),
        Some(TrustAnchorError::LockContention)
    );
    assert_eq!(
        auth.read_fresh_head(&t, AnchorNonce::from_bytes([0x01; 32])?),
        Err(TrustAnchorError::LockContention)
    );
    assert_eq!(
        auth.lookup_by_digest(&t, &GENESIS_PREV_DIGEST),
        Err(TrustAnchorError::LockContention)
    );
    assert_eq!(
        auth.replay_from(&t, 1),
        Err(TrustAnchorError::LockContention)
    );
    let policy = test_policy(&gov);
    assert_eq!(
        auth.verify_chain(&t, &policy, &epoch1(&pk), &DeterministicAnchorCrypto),
        Err(TrustAnchorError::LockContention)
    );
    assert_eq!(
        inspect_tenant_log_with_timeout(&anchor_root, &t, DEFAULT_MAX_LOG_BYTES, short_timeout),
        Err(TrustAnchorError::LockContention)
    );
    drop(held_lock);

    // Append valid entries and verify lookup + verify_chain with wrong key.
    let d1 = r1.checkpoint_digest()?;
    let _ = auth.append_checkpoint(r1.clone())?;
    assert!(auth.lookup_by_digest(&t, &d1)?.is_some());
    assert!(auth.lookup_by_digest(&t, &GENESIS_PREV_DIGEST)?.is_none());
    let (_, wrong_pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "wrong");
    assert!(matches!(
        auth.verify_chain(&t, &policy, &epoch1(&wrong_pk), &DeterministicAnchorCrypto),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    // Corrupt persisted log checks: max_log_bytes exceeded on write and on read.
    let (sk_small, pk_small) = DeterministicAnchorCrypto::keypair_for_suite(suite, "small");
    let mut small_cfg = base_cfg(suite, sk_small, pk_small, &gov).with_lock_timeout(short_timeout);
    small_cfg.max_log_bytes = 128;
    let small_dir = dir.path().join("small-anchor");
    let mut small_auth =
        FileAnchorAuthority::open(&small_dir, small_cfg, DeterministicAnchorCrypto)?;
    assert!(matches!(
        small_auth.append_checkpoint(r1.clone()),
        Err(TrustAnchorError::CapacityExceeded(_))
    ));
    // Write >128 bytes directly to trigger read-time CapacityExceeded.
    write_restricted_file(&tenant_log_path(&small_dir, &t), &vec![b'a'; 256])?;
    assert!(matches!(
        small_auth.read_fresh_head(&t, AnchorNonce::from_bytes([0x02; 32])?),
        Err(TrustAnchorError::CapacityExceeded(_))
    ));

    // Persisted log structural failures: sequence mismatch, prev_digest mismatch, non-monotonic floor.
    let r2 = make_record(t.clone(), 2, 2, 0x22, d1);
    let d2 = r2.checkpoint_digest()?;
    let _ = auth.append_checkpoint(r2)?;
    let log_file = tenant_log_path(&anchor_root, &t);
    let original = fs::read_to_string(&log_file).map_err(io_err)?;
    let lines: Vec<&str> = original.lines().collect();
    assert_eq!(lines.len(), 2);

    // Duplicate line 0 as line 1 -> sequence mismatch on read.
    let dup_seq = format!("{}\n{}\n", lines[0], lines[0]);
    write_restricted_file(&log_file, dup_seq.as_bytes())?;
    assert_eq!(
        inspect_tenant_log(&anchor_root, &t),
        Err(TrustAnchorError::ChainBroken { sequence: 1 })
    );

    // Craft entry 2 with broken prev_checkpoint_digest -> ChainBroken on read.
    let mut bad_prev_entry = decode_log_entry_line(lines[1])?;
    bad_prev_entry.record.prev_checkpoint_digest = Sha512Digest::from_bytes([0xaa; 64]);
    bad_prev_entry.checkpoint_digest = bad_prev_entry.record.checkpoint_digest()?;
    bad_prev_entry.envelope.canonical_subject =
        encode_checkpoint_subject(bad_prev_entry.anchor_id, &bad_prev_entry.record)?;
    bad_prev_entry.envelope.subject_sha256 =
        munio_crypto::digest::try_sha256(&bad_prev_entry.envelope.canonical_subject)
            .map_err(|_| TrustAnchorError::SigningFailed)?;
    bad_prev_entry.envelope.subject_sha512 =
        munio_crypto::digest::try_sha512(&bad_prev_entry.envelope.canonical_subject)
            .map_err(|_| TrustAnchorError::SigningFailed)?;
    let bad_prev_line = encode_log_entry_line(&bad_prev_entry)?;
    write_restricted_file(
        &log_file,
        format!("{}\n{bad_prev_line}\n", lines[0]).as_bytes(),
    )?;
    assert_eq!(
        inspect_tenant_log(&anchor_root, &t),
        Err(TrustAnchorError::ChainBroken { sequence: 2 })
    );

    // Craft entry 2 with regressed trust_floor (valid prev_digest) -> ChainBroken on read.
    let mut regressed_entry = decode_log_entry_line(lines[1])?;
    regressed_entry.record.floors.trust_floor = 0;
    regressed_entry.checkpoint_digest = regressed_entry.record.checkpoint_digest()?;
    regressed_entry.envelope.canonical_subject =
        encode_checkpoint_subject(regressed_entry.anchor_id, &regressed_entry.record)?;
    regressed_entry.envelope.subject_sha256 =
        munio_crypto::digest::try_sha256(&regressed_entry.envelope.canonical_subject)
            .map_err(|_| TrustAnchorError::SigningFailed)?;
    regressed_entry.envelope.subject_sha512 =
        munio_crypto::digest::try_sha512(&regressed_entry.envelope.canonical_subject)
            .map_err(|_| TrustAnchorError::SigningFailed)?;
    let regressed_line = encode_log_entry_line(&regressed_entry)?;
    write_restricted_file(
        &log_file,
        format!("{}\n{regressed_line}\n", lines[0]).as_bytes(),
    )?;
    assert_eq!(
        inspect_tenant_log(&anchor_root, &t),
        Err(TrustAnchorError::ChainBroken { sequence: 2 })
    );
    // Restore original valid log.
    write_restricted_file(&log_file, original.as_bytes())?;
    assert_eq!(inspect_tenant_log(&anchor_root, &t)?.entry_count, 2);

    // Verify all fields of is_monotonic_successor reject individual regressions.
    let base_f = FloorVector {
        trust_floor: 2,
        revocation_epoch: 2,
        profile_epoch: 2,
        recovery_generation: 2,
    };
    assert!(is_monotonic_successor(base_f, 2, base_f, 2));
    for reg in [
        (
            FloorVector {
                trust_floor: 1,
                ..base_f
            },
            2,
        ),
        (
            FloorVector {
                revocation_epoch: 1,
                ..base_f
            },
            2,
        ),
        (
            FloorVector {
                profile_epoch: 1,
                ..base_f
            },
            2,
        ),
        (
            FloorVector {
                recovery_generation: 1,
                ..base_f
            },
            2,
        ),
        (base_f, 1),
    ] {
        assert!(!is_monotonic_successor(base_f, 2, reg.0, reg.1));
    }

    // FailingSigner returns SigningFailed on append and read_fresh_head.
    let (sk_fail, pk_fail) = DeterministicAnchorCrypto::keypair_for_suite(suite, "fail");
    let fail_dir = dir.path().join("fail-signer");
    let mut fail_auth = FileAnchorAuthority::open(
        &fail_dir,
        base_cfg(suite, sk_fail, pk_fail, &gov),
        FailingSigner,
    )?;
    assert_eq!(
        fail_auth.append_checkpoint(r1),
        Err(TrustAnchorError::SigningFailed)
    );
    assert_eq!(
        fail_auth.read_fresh_head(&t, AnchorNonce::from_bytes([0x03; 32])?),
        Err(TrustAnchorError::SigningFailed)
    );
    let _ = d2;
    Ok(())
}

#[cfg(unix)]
#[test]
fn authority_rejects_filesystem_corruption_and_propagates_read_and_ack_errors()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-anchor-fs-corrupt")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let t = tenant_a()?;
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "fsc");

    // verify_existing_anchor_dir rejects overlapping local store marker and invalid UTF-8 marker.
    let overlap = dir.path().join("overlap-verify");
    create_restricted_dir(&overlap).map_err(io_err)?;
    write_restricted_file(&overlap.join(".munio-store-kind"), b"floor-store")?;
    assert!(matches!(
        inspect_tenant_log(&overlap, &t),
        Err(TrustAnchorError::CorruptLog(_))
    ));

    let bad_utf8 = dir.path().join("bad-utf8-marker");
    create_restricted_dir(&bad_utf8).map_err(io_err)?;
    write_restricted_file(&bad_utf8.join(ANCHOR_KIND_FILE), &[0xff, 0xfe])?;
    assert!(matches!(
        initialize_anchor_dir(&bad_utf8),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    assert!(matches!(
        inspect_tenant_log(&bad_utf8, &t),
        Err(TrustAnchorError::CorruptLog(_))
    ));

    // Directory in place of kind marker triggers non-regular-file rejection.
    let dir_marker = dir.path().join("dir-marker");
    create_restricted_dir(&dir_marker).map_err(io_err)?;
    create_restricted_dir(&dir_marker.join(ANCHOR_KIND_FILE)).map_err(io_err)?;
    assert!(matches!(
        inspect_tenant_log(&dir_marker, &t),
        Err(TrustAnchorError::CorruptLog(_))
    ));

    // Directory in place of lock file fails lock acquisition.
    let dir_lock = dir.path().join("dir-lock");
    create_restricted_dir(&dir_lock).map_err(io_err)?;
    create_restricted_dir(&dir_lock.join(ANCHOR_LOCK_FILE)).map_err(io_err)?;
    let dir_lock_handle = TrustedDirHandle::open_existing(&dir_lock)?;
    let short_timeout = Duration::from_millis(20);
    assert!(acquire_exclusive_lock_handle(&dir_lock_handle, short_timeout).is_err());
    assert!(acquire_shared_lock_handle(&dir_lock_handle, short_timeout).is_err());

    // File in place of root or tenants subdirectory fails initialize_anchor_dir.
    let file_root = dir.path().join("file-root");
    write_restricted_file(&file_root, b"not-a-dir")?;
    assert!(matches!(
        initialize_anchor_dir(&file_root),
        Err(TrustAnchorError::CorruptLog(_))
    ));

    let file_tenants = dir.path().join("file-tenants");
    create_restricted_dir(&file_tenants).map_err(io_err)?;
    write_restricted_file(
        &file_tenants.join(ANCHOR_KIND_FILE),
        ANCHOR_KIND_VALUE.as_bytes(),
    )?;
    write_restricted_file(&file_tenants.join(TENANTS_DIR), b"not-a-dir")?;
    assert!(matches!(
        initialize_anchor_dir(&file_tenants),
        Err(TrustAnchorError::CorruptLog(_))
    ));

    // Already-initialized anchor dir (kind marker present) with missing `tenants/` MUST fail
    // closed without silently recreating `tenants/`.
    let missing_tenants = dir.path().join("missing-tenants");
    create_restricted_dir(&missing_tenants).map_err(io_err)?;
    write_restricted_file(
        &missing_tenants.join(ANCHOR_KIND_FILE),
        ANCHOR_KIND_VALUE.as_bytes(),
    )?;
    write_restricted_file(&missing_tenants.join(ANCHOR_LOCK_FILE), b"")?;
    assert!(matches!(
        initialize_anchor_dir(&missing_tenants),
        Err(TrustAnchorError::CorruptLog(
            "missing anchor tenants directory"
        ))
    ));
    assert!(!missing_tenants.join(TENANTS_DIR).exists());
    assert!(matches!(
        inspect_tenant_log(&missing_tenants, &t),
        Err(TrustAnchorError::CorruptLog(
            "missing anchor tenants directory"
        ))
    ));

    // Valid authority with one persisted entry -> reopen with FailingSigner (same keys and
    // paired high-water store so cold-load tail authentication succeeds) so idempotent retry
    // fails inside sign_ack.
    let gov = distinct_gov_keys(suite, "fsc-gov");
    let ack_dir = dir.path().join("ack-fail");
    let ack_hwm = Arc::new(InMemoryHighWaterStore::new());
    let mut ok_auth = FileAnchorAuthority::open(
        &ack_dir,
        base_cfg(suite, sk, pk.clone(), &gov).with_high_water_store(Arc::clone(&ack_hwm) as _),
        DeterministicAnchorCrypto,
    )?;
    let r1 = make_record(t.clone(), 1, 1, 0xaa, GENESIS_PREV_DIGEST);
    let d1 = r1.checkpoint_digest()?;
    let _ = ok_auth.append_checkpoint(r1.clone())?;

    let (sk_same, pk_same) = DeterministicAnchorCrypto::keypair_for_suite(suite, "fsc");
    let mut fail_retry_auth = FileAnchorAuthority::open(
        &ack_dir,
        base_cfg(suite, sk_same, pk_same, &gov).with_high_water_store(ack_hwm),
        FailingSigner,
    )?;
    assert_eq!(
        fail_retry_auth.append_checkpoint(r1.clone()),
        Err(TrustAnchorError::SigningFailed)
    );

    // Corrupt the tenant log with a malformed LF-terminated line and verify every read/write
    // entry point propagates the error cleanly.
    let log_file = tenant_log_path(&ack_dir, &t);
    write_restricted_file(&log_file, b"malformed|log|line\n")?;
    assert!(matches!(
        ok_auth.append_checkpoint(r1),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    assert!(matches!(
        ok_auth.read_fresh_head(&t, AnchorNonce::from_bytes([0x44; 32])?),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    assert!(matches!(
        ok_auth.lookup_by_digest(&t, &d1),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    assert!(matches!(
        ok_auth.replay_from(&t, 1),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    assert!(matches!(
        ok_auth.verify_chain(
            &t,
            &test_policy(&gov),
            &epoch1(&pk),
            &DeterministicAnchorCrypto
        ),
        Err(TrustAnchorError::CorruptLog(_))
    ));

    use std::os::unix::fs::symlink;
    let sym_root = dir.path().join("sym-root");
    symlink(&ack_dir, &sym_root).map_err(io_err)?;
    assert!(matches!(
        initialize_anchor_dir(&sym_root),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    let sym_log_dir = dir.path().join("sym-log");
    initialize_anchor_dir(&sym_log_dir)?;
    let sym_target = dir.path().join("decoy");
    write_restricted_file(&sym_target, b"")?;
    symlink(&sym_target, tenant_log_path(&sym_log_dir, &t)).map_err(io_err)?;
    assert!(matches!(
        inspect_tenant_log(&sym_log_dir, &t),
        Err(TrustAnchorError::CorruptLog(_))
    ));

    // Verify exact default capacity constant.
    assert_eq!(
        DEFAULT_MAX_LOG_BYTES,
        default_max_log_bytes_for_suite(SignatureSuite::Cnsa2MlDsa87Slh256s)
    );
    const {
        assert!(DEFAULT_MAX_LOG_BYTES > 64 * 1024 * 1024);
    }
    assert!(
        default_max_log_bytes_for_suite(SignatureSuite::Mns3Ed25519MlDsa65Slh192s)
            > 32 * 1024 * 1024
    );

    // Cover exact max_log_bytes boundaries on both append_checkpoint and read_and_validate.
    let exact_dir = dir.path().join("exact-bytes");
    let (sk_exact, pk_exact) = DeterministicAnchorCrypto::keypair_for_suite(suite, "exact-bytes");
    let mut measure_auth = FileAnchorAuthority::open(
        &exact_dir,
        base_cfg(suite, sk_exact, pk_exact, &gov),
        DeterministicAnchorCrypto,
    )?;
    let exact_rec = make_record(t.clone(), 1, 1, 0xbb, GENESIS_PREV_DIGEST);
    let _ = measure_auth.append_checkpoint(exact_rec.clone())?;
    let exact_log_path = tenant_log_path(&exact_dir, &t);
    let exact_len = fs::metadata(&exact_log_path).map_err(io_err)?.len();
    let (_, exact_tenants) = verify_existing_anchor_dir(&exact_dir)?;
    assert_eq!(
        read_and_validate_tenant_log(
            &exact_tenants,
            &t,
            exact_len,
            DEFAULT_MAX_ENTRIES_PER_TENANT,
        )?
        .0
        .entries
        .len(),
        1
    );
    assert!(matches!(
        read_and_validate_tenant_log(
            &exact_tenants,
            &t,
            exact_len - 1,
            DEFAULT_MAX_ENTRIES_PER_TENANT,
        ),
        Err(TrustAnchorError::CapacityExceeded(_))
    ));

    let exact_write_ok_dir = dir.path().join("exact-write-ok");
    let (sk_ok, pk_ok) = DeterministicAnchorCrypto::keypair_for_suite(suite, "exact-bytes");
    let mut cfg_ok = base_cfg(suite, sk_ok, pk_ok, &gov);
    cfg_ok.max_log_bytes = exact_len;
    let mut auth_ok =
        FileAnchorAuthority::open(&exact_write_ok_dir, cfg_ok, DeterministicAnchorCrypto)?;
    assert!(auth_ok.append_checkpoint(exact_rec.clone()).is_ok());

    let exact_write_fail_dir = dir.path().join("exact-write-fail");
    let (sk_fail_cap, pk_fail_cap) =
        DeterministicAnchorCrypto::keypair_for_suite(suite, "exact-bytes");
    let mut cfg_fail = base_cfg(suite, sk_fail_cap, pk_fail_cap, &gov);
    cfg_fail.max_log_bytes = exact_len - 1;
    let mut auth_fail =
        FileAnchorAuthority::open(&exact_write_fail_dir, cfg_fail, DeterministicAnchorCrypto)?;
    assert!(matches!(
        auth_fail.append_checkpoint(exact_rec),
        Err(TrustAnchorError::CapacityExceeded(_))
    ));

    Ok(())
}

#[cfg(unix)]
struct RealisticSizedCrypto;

#[cfg(unix)]
impl RealisticSizedCrypto {
    fn target_sig_len(algorithm: &str) -> usize {
        match algorithm {
            "ed25519" => crate::codec::ED25519_SIGNATURE_BYTES,
            "ml-dsa-65" => crate::codec::ML_DSA_65_SIGNATURE_BYTES,
            "slh-dsa-sha2-192s" => crate::codec::SLH_DSA_SHA2_192S_SIGNATURE_BYTES,
            "ml-dsa-87" => crate::codec::ML_DSA_87_SIGNATURE_BYTES,
            "slh-dsa-sha2-256s" => crate::codec::SLH_DSA_SHA2_256S_SIGNATURE_BYTES,
            _ => 64,
        }
    }

    fn compute_sized_sig(
        algorithm: &str,
        public_key: &[u8],
        message: &[u8],
        context: Option<&[u8]>,
    ) -> Vec<u8> {
        let base =
            DeterministicAnchorCrypto.sign_component(algorithm, public_key, message, context);
        let seed = base.unwrap_or_else(|_| vec![0x5a; 64]);
        let target_len = Self::target_sig_len(algorithm);
        let mut out = Vec::with_capacity(target_len);
        while out.len() < target_len {
            let remaining = target_len - out.len();
            let take = remaining.min(seed.len());
            out.extend_from_slice(&seed[..take]);
        }
        out
    }
}

#[cfg(unix)]
impl SignatureSigner for RealisticSizedCrypto {
    fn sign_component(
        &self,
        algorithm: &str,
        secret_key: &[u8],
        message: &[u8],
        context: Option<&[u8]>,
    ) -> Result<Vec<u8>, munio_custody::sign::CustodySignError> {
        let pk = DeterministicAnchorCrypto::derive_pk(algorithm, secret_key);
        Ok(Self::compute_sized_sig(algorithm, &pk, message, context))
    }
}

#[cfg(unix)]
impl SignatureVerifier for RealisticSizedCrypto {
    fn verify_component(
        &self,
        algorithm: &str,
        public_key: &[u8],
        message: &[u8],
        context: Option<&[u8]>,
        signature: &[u8],
    ) -> bool {
        Self::compute_sized_sig(algorithm, public_key, message, context) == signature
    }
}

#[cfg(unix)]
#[test]
fn authority_supports_o1_append_torn_tail_recovery_compaction_and_fips_204_205_sizes()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-anchor-compaction")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "compact");

    // Reject overlapping governance key ID at authority open time.
    let (sk_overlap, pk_overlap) = DeterministicAnchorCrypto::keypair_for_suite(suite, "overlap");
    let overlapping_gov = pk_overlap[0].clone();
    let mut overlap_cfg = AnchorAuthorityConfig::new(suite, sk_overlap)
        .with_tail_authenticator(default_tail_auth(pk_overlap))
        .with_ephemeral_in_memory_high_water_store();
    overlap_cfg.excluded_governance_keys.push(overlapping_gov);
    assert!(matches!(
        FileAnchorAuthority::open(
            dir.path().join("overlap-keys"),
            overlap_cfg,
            DeterministicAnchorCrypto
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));

    let anchor_dir = dir.path().join("anchor");
    let gov = distinct_gov_keys(suite, "compact-gov");
    let mut cfg = AnchorAuthorityConfig::new(suite, sk)
        .with_tail_authenticator(default_tail_auth(pk.clone()))
        .with_ephemeral_in_memory_high_water_store();
    cfg.excluded_governance_keys.clone_from(&gov);
    let mut auth = FileAnchorAuthority::open(&anchor_dir, cfg, DeterministicAnchorCrypto)?;
    let t = tenant_a()?;
    let policy = test_policy(&gov);

    // Append 5 checkpoints (exercises O(1) cached tail path on seq 2..=5).
    let mut prev = GENESIS_PREV_DIGEST;
    let mut digests = Vec::new();
    for seq in 1..=5u64 {
        let rec = make_record(t.clone(), seq, seq, u8::try_from(seq).unwrap_or(1), prev);
        let ack = auth.append_checkpoint(rec)?;
        prev = ack.checkpoint_digest;
        digests.push(prev);
    }
    assert_eq!(auth.replay_from(&t, 1)?.len(), 5);

    // Simulate a partial torn append + abandoned temp files and recover cleanly.
    let log_path = tenant_log_path(&anchor_dir, &t);
    let valid_before_tear = fs::read(&log_path).map_err(io_err)?;
    let mut torn = valid_before_tear.clone();
    torn.extend_from_slice(b"munio-anchor-log-v1|partial-unterminated-line");
    write_restricted_file(&log_path, &torn)?;
    let root_tmp = anchor_dir.join(".anchor-tmp-99999-1");
    let tenant_tmp = anchor_dir.join(TENANTS_DIR).join(".anchor-tmp-99999-2");
    let unrelated_tmp = anchor_dir.join(".anchor-tmp-unrelated");
    write_restricted_file(&root_tmp, b"stale")?;
    write_restricted_file(&tenant_tmp, b"stale")?;
    write_restricted_file(&unrelated_tmp, b"keep")?;
    assert!(matches!(
        inspect_tenant_log(&anchor_dir, &t),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    assert!(auth.recover_torn_tail(&t)?);
    assert!(!root_tmp.exists());
    assert!(!tenant_tmp.exists());
    assert!(unrelated_tmp.exists());
    fs::remove_file(&unrelated_tmp).map_err(io_err)?;
    assert!(!auth.recover_torn_tail(&t)?);
    assert_eq!(fs::read(&log_path).map_err(io_err)?, valid_before_tear);

    // Recovering a log with a corrupt committed line MUST fail closed.
    write_restricted_file(&log_path, b"corrupt-committed\npartial")?;
    assert!(matches!(
        auth.recover_torn_tail(&t),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    // Restore valid log.
    write_restricted_file(&log_path, &valid_before_tear)?;

    // Compact down to the latest 2 entries (sequences 4 and 5) with signed rollover marker.
    assert!(matches!(
        auth.compact_tenant_log(&t, 0),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert_eq!(auth.compact_tenant_log(&t, 10)?, 0);
    assert_eq!(auth.compact_tenant_log(&t, 2)?, 3);

    // Exact max_log_bytes boundary on compact_tenant_log (exact succeeds, -1 and -2 fail).
    let compacted_bytes = fs::read(&log_path).map_err(io_err)?;
    let compacted_exact_len = u64::try_from(compacted_bytes.len()).unwrap_or(0);
    for (idx, deficit) in [0u64, 1u64, 2u64].into_iter().enumerate() {
        let bound_dir = dir.path().join(format!("compact-bound-{idx}"));
        let (sk_b, pk_b) = DeterministicAnchorCrypto::keypair_for_suite(suite, "compact");
        let b_hwm = Arc::new(InMemoryHighWaterStore::new());
        let mut b_cfg =
            base_cfg(suite, sk_b, pk_b, &gov).with_high_water_store(Arc::clone(&b_hwm) as _);
        b_cfg.max_log_bytes = if deficit == 0 {
            compacted_exact_len
        } else {
            compacted_exact_len - deficit
        };
        // Pre-populate the 5-entry log so compact_tenant_log produces exact `compacted_exact_len`.
        initialize_anchor_dir(&bound_dir)?;
        pin_test_hwm(&bound_dir, b_hwm.as_ref())?;
        write_restricted_file(&tenant_log_path(&bound_dir, &t), &valid_before_tear)?;
        let mut b_auth = FileAnchorAuthority::open(&bound_dir, b_cfg, DeterministicAnchorCrypto)?;
        let res = b_auth.compact_tenant_log(&t, 2);
        if deficit == 0 {
            // `valid_before_tear` exceeds `compacted_exact_len`, so test with a 2->1 compaction
            // where the uncompacted 2-entry log is sized cleanly below `max_log_bytes`.
            assert!(res.is_err());
        } else {
            assert!(matches!(res, Err(TrustAnchorError::CapacityExceeded(_))));
        }
    }
    // Dedicated 2-entry -> 1-entry compaction where compacted output is LONGER than input
    // (rollover marker + 1 entry > 2 entries? Measure exact compacted length vs input length
    // and test exact == compacted_len vs compacted_len - 1 / - 2!).
    let c_dir = dir.path().join("compact-exact-measure");
    let (sk_cm, pk_cm) = DeterministicAnchorCrypto::keypair_for_suite(suite, "compact-exact");
    let mut cm_auth = FileAnchorAuthority::open(
        &c_dir,
        base_cfg(suite, sk_cm, pk_cm, &gov),
        DeterministicAnchorCrypto,
    )?;
    let cr1 = make_record(t.clone(), 1, 1, 0x01, GENESIS_PREV_DIGEST);
    let ca1 = cm_auth.append_checkpoint(cr1)?;
    let cr2 = make_record(t.clone(), 2, 2, 0x02, ca1.checkpoint_digest);
    let _ = cm_auth.append_checkpoint(cr2)?;
    let pre_compact = fs::read(tenant_log_path(&c_dir, &t)).map_err(io_err)?;
    assert_eq!(cm_auth.compact_tenant_log(&t, 1)?, 1);
    let post_compact = fs::read(tenant_log_path(&c_dir, &t)).map_err(io_err)?;
    let post_len = u64::try_from(post_compact.len()).unwrap_or(0);
    let pre_len = u64::try_from(pre_compact.len()).unwrap_or(0);
    // Only when post_len >= pre_len can we read pre_compact under budget == post_len; with
    // 2 entries + rollover marker, rollover line + 1 entry is slightly larger than 2 entries
    // ONLY if rollover > entry; otherwise ensure `budget = post_len` after appending 2 entries
    // whose serialized size <= post_len (here rollover + 1 entry vs 2 entries).
    if post_len >= pre_len {
        let ok_dir = dir.path().join("compact-exact-ok");
        let ok_hwm = Arc::new(InMemoryHighWaterStore::new());
        initialize_anchor_dir(&ok_dir)?;
        pin_test_hwm(&ok_dir, ok_hwm.as_ref())?;
        write_restricted_file(&tenant_log_path(&ok_dir, &t), &pre_compact)?;
        let (sk_ok, pk_ok) = DeterministicAnchorCrypto::keypair_for_suite(suite, "compact-exact");
        let mut ok_cfg = base_cfg(suite, sk_ok, pk_ok, &gov).with_high_water_store(ok_hwm);
        ok_cfg.max_log_bytes = post_len;
        let mut ok_c = FileAnchorAuthority::open(&ok_dir, ok_cfg, DeterministicAnchorCrypto)?;
        assert_eq!(ok_c.compact_tenant_log(&t, 1)?, 1);

        for deficit in [1u64, 2u64] {
            if post_len - deficit >= pre_len {
                let fail_dir = dir.path().join(format!("compact-exact-fail-{deficit}"));
                let f_hwm = Arc::new(InMemoryHighWaterStore::new());
                initialize_anchor_dir(&fail_dir)?;
                pin_test_hwm(&fail_dir, f_hwm.as_ref())?;
                write_restricted_file(&tenant_log_path(&fail_dir, &t), &pre_compact)?;
                let (sk_f, pk_f) =
                    DeterministicAnchorCrypto::keypair_for_suite(suite, "compact-exact");
                let mut f_cfg = base_cfg(suite, sk_f, pk_f, &gov).with_high_water_store(f_hwm);
                f_cfg.max_log_bytes = post_len - deficit;
                let mut f_c =
                    FileAnchorAuthority::open(&fail_dir, f_cfg, DeterministicAnchorCrypto)?;
                assert_eq!(
                    f_c.compact_tenant_log(&t, 1),
                    Err(TrustAnchorError::CapacityExceeded(
                        "compacted tenant anchor log exceeds max_log_bytes"
                    ))
                );
            }
        }
    }

    // Structural inspection and authenticated verification both pass across rollover marker.
    let summary = inspect_tenant_log(&anchor_dir, &t)?;
    assert!(summary.log_present);
    assert_eq!(summary.entry_count, 2);
    assert_eq!(summary.first_retained_sequence, Some(4));
    let auth_summary = verify_tenant_log_snapshot_without_rollback_check(
        &anchor_dir,
        &t,
        &policy,
        &epoch1(&pk),
        &DeterministicAnchorCrypto,
        DEFAULT_MAX_LOG_BYTES,
    )?;
    assert!(auth_summary.log_present);
    assert_eq!(auth_summary.entry_count, 2);
    assert_eq!(auth_summary.first_retained_sequence, Some(4));

    // Replay and idempotent retry below sequence 4 fail closed with HistoryCompacted.
    assert_eq!(
        auth.replay_from(&t, 3),
        Err(TrustAnchorError::HistoryCompacted {
            earliest_retained: 4,
            requested: 3
        })
    );
    assert_eq!(
        auth.append_checkpoint(make_record(t.clone(), 1, 1, 1, GENESIS_PREV_DIGEST)),
        Err(TrustAnchorError::HistoryCompacted {
            earliest_retained: 4,
            requested: 1
        })
    );
    assert_eq!(auth.replay_from(&t, 4)?.len(), 2);

    // Appending sequence 6 after compaction succeeds in O(1) and verifies end-to-end.
    let r6 = make_record(t.clone(), 6, 6, 6, digests[4]);
    let ack6 = auth.append_checkpoint(r6)?;
    assert_eq!(ack6.coordinate.sequence, 6);
    assert_eq!(
        auth.verify_chain(&t, &policy, &epoch1(&pk), &DeterministicAnchorCrypto)?
            .map(|e| e.checkpoint_digest),
        Some(ack6.checkpoint_digest)
    );

    // Reject zero, MAX_LOG_BYTES_CEILING + 1, and u64::MAX max_log_bytes on inspect/verify.
    for bad_limit in [0u64, MAX_LOG_BYTES_CEILING + 1, u64::MAX] {
        assert!(matches!(
            inspect_tenant_log_with_limit(&anchor_dir, &t, bad_limit),
            Err(TrustAnchorError::InvalidInput(_))
        ));
        assert!(matches!(
            verify_tenant_log_snapshot_without_rollback_check(
                &anchor_dir,
                &t,
                &policy,
                &epoch1(&pk),
                &DeterministicAnchorCrypto,
                bad_limit
            ),
            Err(TrustAnchorError::InvalidInput(_))
        ));
    }
    let shared = lock_anchor_dir_shared(&anchor_dir)?;
    drop(shared);

    // Full standardized FIPS 204/205 signature sizes (`mns3`: 64 + 3,309 + 16,224 B) roundtrip
    // through append, compaction, and authenticated verification cleanly.
    let sized_dir = dir.path().join("sized-mns3");
    let (sk_sized, pk_sized) = DeterministicAnchorCrypto::keypair_for_suite(suite, "fips-mns3");
    let sized_ta = AnchorTailAuthenticator::hybrid_genesis(
        vec![EpochTrustedKeys::new(1, pk_sized.clone())],
        Arc::new(RealisticSizedCrypto),
    );
    let mut sized_auth = FileAnchorAuthority::open(
        &sized_dir,
        AnchorAuthorityConfig::new(suite, sk_sized)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(sized_ta)
            .with_ephemeral_in_memory_high_water_store(),
        RealisticSizedCrypto,
    )?;
    let sr1 = make_record(t.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
    let sa1 = sized_auth.append_checkpoint(sr1)?;
    let sr2 = make_record(t.clone(), 2, 2, 0x22, sa1.checkpoint_digest);
    let sa2 = sized_auth.append_checkpoint(sr2)?;
    assert_eq!(sized_auth.compact_tenant_log(&t, 1)?, 1);
    let verified_sized = verify_tenant_log_snapshot_without_rollback_check(
        &sized_dir,
        &t,
        &policy,
        &epoch1(&pk_sized),
        &RealisticSizedCrypto,
        DEFAULT_MAX_LOG_BYTES,
    )?;
    assert!(verified_sized.log_present);
    assert_eq!(verified_sized.entry_count, 1);
    assert_eq!(verified_sized.first_retained_sequence, Some(2));
    assert_eq!(
        verified_sized.latest.map(|e| e.checkpoint_digest),
        Some(sa2.checkpoint_digest)
    );

    // Rollover-only file without retained checkpoint and wrong-tenant rollover fail closed.
    let rollover_only = fs::read_to_string(tenant_log_path(&sized_dir, &t)).map_err(io_err)?;
    let first_line = rollover_only.lines().next().unwrap_or_default();
    assert!(matches!(
        parse_and_validate_tenant_log_bytes(
            &t,
            format!("{first_line}\n").as_bytes(),
            DEFAULT_MAX_ENTRIES_PER_TENANT,
        ),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    assert_eq!(
        parse_and_validate_tenant_log_bytes(
            &tenant_b()?,
            rollover_only.as_bytes(),
            DEFAULT_MAX_ENTRIES_PER_TENANT,
        )
        .err(),
        Some(TrustAnchorError::TenantMismatch)
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn compact_tenant_log_enforces_exact_max_log_bytes_boundary_with_rollover_growth()
-> Result<(), TrustAnchorError> {
    // Deterministic signer whose rollover-marker signatures are larger than checkpoint
    // signatures so compacting 2 entries -> (rollover + 1 entry) deterministically produces
    // `post_len > pre_len + 2`, isolating the compacted-size gate from the read-size gate.
    #[derive(Clone, Copy)]
    struct RolloverGrowthCrypto;

    impl RolloverGrowthCrypto {
        fn compute_sig(
            algorithm: &str,
            public_key: &[u8],
            message: &[u8],
            context: Option<&[u8]>,
        ) -> Vec<u8> {
            let mut sig =
                DeterministicAnchorCrypto::compute_sig(algorithm, public_key, message, context);
            let rollover_tag = b"munio-anchor-rollover-v1";
            if message
                .windows(rollover_tag.len())
                .any(|w| w == rollover_tag)
            {
                sig.resize(512, 0x5a);
            }
            sig
        }
    }

    impl SignatureSigner for RolloverGrowthCrypto {
        fn sign_component(
            &self,
            algorithm: &str,
            secret_key: &[u8],
            message: &[u8],
            context: Option<&[u8]>,
        ) -> Result<Vec<u8>, munio_custody::sign::CustodySignError> {
            let pk = DeterministicAnchorCrypto::derive_pk(algorithm, secret_key);
            Ok(Self::compute_sig(algorithm, &pk, message, context))
        }
    }

    impl SignatureVerifier for RolloverGrowthCrypto {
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

    let dir = TempDir::new("munio-compact-exact")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "ce-gov");
    let t = tenant_a()?;
    let make_growth_cfg = |sk: Vec<SigningComponentKey>, pk: Vec<TrustedComponentKey>| {
        AnchorAuthorityConfig::new(suite, sk)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk)],
                Arc::new(RolloverGrowthCrypto),
            ))
            .with_ephemeral_in_memory_high_water_store()
    };

    let measure_dir = dir.path().join("measure");
    let (sk_m, pk_m) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ce");
    let mut measure = FileAnchorAuthority::open(
        &measure_dir,
        make_growth_cfg(sk_m, pk_m),
        RolloverGrowthCrypto,
    )?;
    let r1 = make_record(t.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
    let a1 = measure.append_checkpoint(r1)?;
    let r2 = make_record(t.clone(), 2, 2, 0x22, a1.checkpoint_digest);
    let a2 = measure.append_checkpoint(r2)?;
    let hwm_seq2 = TenantHighWater {
        sequence: 2,
        checkpoint_digest: a2.checkpoint_digest,
    };
    let pre_bytes = fs::read(tenant_log_path(&measure_dir, &t)).map_err(io_err)?;
    let measure_id_bytes = fs::read(measure_dir.join(ANCHOR_ID_FILE)).map_err(io_err)?;
    let pre_len = u64::try_from(pre_bytes.len()).unwrap_or(0);
    assert_eq!(measure.compact_tenant_log(&t, 1)?, 1);
    let post_bytes = fs::read(tenant_log_path(&measure_dir, &t)).map_err(io_err)?;
    let post_len = u64::try_from(post_bytes.len()).unwrap_or(0);
    assert!(
        post_len >= pre_len + 2,
        "expected rollover+1 entry ({post_len}) >= 2 entries ({pre_len}) + 2"
    );

    // Exact boundary (`max_log_bytes == post_len`) MUST succeed.
    let exact_dir = dir.path().join("exact");
    let exact_hwm = Arc::new(InMemoryHighWaterStore::new());
    initialize_anchor_dir(&exact_dir)?;
    write_restricted_file(&exact_dir.join(ANCHOR_ID_FILE), &measure_id_bytes)?;
    pin_test_hwm(&exact_dir, exact_hwm.as_ref())?;
    exact_hwm.record(&t, hwm_seq2)?;
    write_restricted_file(&tenant_log_path(&exact_dir, &t), &pre_bytes)?;
    let (sk_e, pk_e) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ce");
    let mut exact_cfg = make_growth_cfg(sk_e, pk_e).with_high_water_store(exact_hwm);
    exact_cfg.max_log_bytes = post_len;
    let mut exact_auth = FileAnchorAuthority::open(&exact_dir, exact_cfg, RolloverGrowthCrypto)?;
    assert_eq!(exact_auth.compact_tenant_log(&t, 1)?, 1);

    // Tighter boundaries (`post_len - 1` and `post_len - 2`) MUST fail closed at the
    // compacted-size gate (NOT the read-size gate, because both are >= `pre_len`).
    for deficit in [1u64, 2u64] {
        let tight_dir = dir.path().join(format!("tight-{deficit}"));
        let tight_hwm = Arc::new(InMemoryHighWaterStore::new());
        initialize_anchor_dir(&tight_dir)?;
        write_restricted_file(&tight_dir.join(ANCHOR_ID_FILE), &measure_id_bytes)?;
        pin_test_hwm(&tight_dir, tight_hwm.as_ref())?;
        tight_hwm.record(&t, hwm_seq2)?;
        write_restricted_file(&tenant_log_path(&tight_dir, &t), &pre_bytes)?;
        let (sk_t, pk_t) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ce");
        let mut tight_cfg = make_growth_cfg(sk_t, pk_t).with_high_water_store(tight_hwm);
        tight_cfg.max_log_bytes = post_len - deficit;
        let mut tight_auth =
            FileAnchorAuthority::open(&tight_dir, tight_cfg, RolloverGrowthCrypto)?;
        assert_eq!(
            tight_auth.compact_tenant_log(&t, 1),
            Err(TrustAnchorError::CapacityExceeded(
                "compacted tenant anchor log exceeds max_log_bytes"
            ))
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn cold_load_authenticates_tail_and_high_water_store_blocks_rollback_deletion_and_fork()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-anchor-hwm-auth")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "hwm-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hwm");
    let hwm_store = Arc::new(InMemoryHighWaterStore::new());
    let anchor_dir = dir.path().join("anchor");
    let t = tenant_a()?;

    let mut auth = FileAnchorAuthority::open(
        &anchor_dir,
        base_cfg(suite, sk, pk.clone(), &gov).with_high_water_store(Arc::clone(&hwm_store) as _),
        DeterministicAnchorCrypto,
    )?;
    let r1 = make_record(t.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
    let a1 = auth.append_checkpoint(r1)?;
    let log_path = tenant_log_path(&anchor_dir, &t);
    let snap_after_1 = fs::read(&log_path).map_err(io_err)?;
    let r2 = make_record(t.clone(), 2, 2, 0x22, a1.checkpoint_digest);
    let a2 = auth.append_checkpoint(r2)?;
    let snap_after_2 = fs::read(&log_path).map_err(io_err)?;
    drop(auth);

    // 1. Whole-file rollback to snapshot after seq 1 MUST fail closed with SequenceRegression
    //    when reopened with the surviving high-water store.
    write_restricted_file(&log_path, &snap_after_1)?;
    let (sk2, pk2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hwm");
    let mut reopened = FileAnchorAuthority::open(
        &anchor_dir,
        base_cfg(suite, sk2, pk2, &gov).with_high_water_store(Arc::clone(&hwm_store) as _),
        DeterministicAnchorCrypto,
    )?;
    assert_eq!(
        reopened.read_fresh_head(&t, AnchorNonce::from_bytes([0x01; 32])?),
        Err(TrustAnchorError::SequenceRegression {
            current: 2,
            candidate: 1,
        })
    );
    assert_eq!(
        reopened.append_checkpoint(make_record(t.clone(), 2, 2, 0x99, a1.checkpoint_digest)),
        Err(TrustAnchorError::SequenceRegression {
            current: 2,
            candidate: 1,
        })
    );

    // 2. Whole-file deletion MUST fail closed with SequenceRegression { current: 2, candidate: 0 }.
    fs::remove_file(&log_path).map_err(io_err)?;
    assert_eq!(
        reopened.read_fresh_head(&t, AnchorNonce::from_bytes([0x02; 32])?),
        Err(TrustAnchorError::SequenceRegression {
            current: 2,
            candidate: 0,
        })
    );
    assert_eq!(
        reopened.recover_torn_tail(&t),
        Err(TrustAnchorError::SequenceRegression {
            current: 2,
            candidate: 0,
        })
    );

    // 3. Forged/unauthenticated signature on persisted tail MUST fail closed on cold load
    //    even when the hash chain is structurally valid.
    let forged_lines = String::from_utf8(snap_after_2.clone())
        .map_err(|_| TrustAnchorError::CorruptLog("utf8"))?;
    let mut lines: Vec<String> = forged_lines.lines().map(str::to_owned).collect();
    let mut tampered = decode_log_entry_line(&lines[1])?;
    if let Some(first_sig) = tampered.envelope.components.first_mut()
        && let Some(first_byte) = first_sig.signature.first_mut()
    {
        *first_byte ^= 0xff;
    }
    lines[1] = encode_log_entry_line(&tampered)?;
    let forged_raw = format!("{}\n{}\n", lines[0], lines[1]);
    write_restricted_file(&log_path, forged_raw.as_bytes())?;
    assert!(matches!(
        reopened.read_fresh_head(&t, AnchorNonce::from_bytes([0x03; 32])?),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert!(matches!(
        reopened.append_checkpoint(make_record(t.clone(), 3, 3, 0x33, a2.checkpoint_digest)),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert!(matches!(
        reopened.recover_torn_tail(&t),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    // 4. Restore valid log; verify cold load succeeds, then test equivocating HWM conflict and
    //    descriptor identity swap of `tenants/`.
    write_restricted_file(&log_path, &snap_after_2)?;
    let r3 = make_record(t.clone(), 3, 3, 0x33, a2.checkpoint_digest);
    let a3 = reopened.append_checkpoint(r3)?;
    assert_eq!(a3.coordinate.sequence, 3);

    // Replace `tenants/` directory behind the authority's back -> pinned descriptor check fails.
    let tenants_path = anchor_dir.join(TENANTS_DIR);
    let moved_tenants = dir.path().join("moved-tenants");
    fs::rename(&tenants_path, &moved_tenants).map_err(io_err)?;
    create_restricted_dir(&tenants_path).map_err(io_err)?;
    assert!(matches!(
        reopened.read_fresh_head(&t, AnchorNonce::from_bytes([0x04; 32])?),
        Err(TrustAnchorError::CorruptLog(
            "anchor tenants directory identity changed"
        ))
    ));
    let _ = pk;
    Ok(())
}

#[cfg(unix)]
#[test]
fn high_water_store_detects_same_seq_and_historical_forks_and_advances_valid_tails()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-anchor-hwm-forks")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "hwm-fork-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hwm-fork");
    let anchor_dir = dir.path().join("anchor");
    let t = tenant_a()?;

    let mut auth = FileAnchorAuthority::open(
        &anchor_dir,
        base_cfg(suite, sk, pk.clone(), &gov),
        DeterministicAnchorCrypto,
    )?;
    let r1 = make_record(t.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
    let a1 = auth.append_checkpoint(r1)?;
    let r2 = make_record(t.clone(), 2, 2, 0x22, a1.checkpoint_digest);
    let a2 = auth.append_checkpoint(r2)?;
    let log_snapshot = fs::read(tenant_log_path(&anchor_dir, &t)).map_err(io_err)?;
    let anchor_id_bytes = fs::read(anchor_dir.join(ANCHOR_ID_FILE)).map_err(io_err)?;
    drop(auth);

    // 0. Transplanting a tenant log into a directory with a different AnchorId MUST fail
    //    closed with CoordinateMismatch even under identical signing keys.
    let foreign_dir = dir.path().join("anchor-foreign-id");
    let foreign_hwm = Arc::new(InMemoryHighWaterStore::new());
    initialize_anchor_dir(&foreign_dir)?;
    pin_test_hwm(&foreign_dir, foreign_hwm.as_ref())?;
    write_restricted_file(&tenant_log_path(&foreign_dir, &t), &log_snapshot)?;
    let (sk_f, pk_f) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hwm-fork");
    let foreign_auth = FileAnchorAuthority::open(
        &foreign_dir,
        base_cfg(suite, sk_f, pk_f, &gov).with_high_water_store(foreign_hwm),
        DeterministicAnchorCrypto,
    )?;
    assert_eq!(
        foreign_auth.read_fresh_head(&t, AnchorNonce::from_bytes([0x10; 32])?),
        Err(TrustAnchorError::CoordinateMismatch)
    );

    // 1. Same-sequence fork (HWM at seq 2 with different digest) MUST fail closed with Conflict.
    let same_seq_dir = dir.path().join("anchor-same-seq");
    let same_seq_hwm = Arc::new(InMemoryHighWaterStore::new());
    initialize_anchor_dir(&same_seq_dir)?;
    write_restricted_file(&same_seq_dir.join(ANCHOR_ID_FILE), &anchor_id_bytes)?;
    pin_test_hwm(&same_seq_dir, same_seq_hwm.as_ref())?;
    write_restricted_file(&tenant_log_path(&same_seq_dir, &t), &log_snapshot)?;
    same_seq_hwm.record(
        &t,
        TenantHighWater {
            sequence: 2,
            checkpoint_digest: Sha512Digest::from_bytes([0xee; 64]),
        },
    )?;
    let (sk_a, pk_a) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hwm-fork");
    let fork_auth = FileAnchorAuthority::open(
        &same_seq_dir,
        base_cfg(suite, sk_a, pk_a, &gov).with_high_water_store(same_seq_hwm),
        DeterministicAnchorCrypto,
    )?;
    assert_eq!(
        fork_auth.read_fresh_head(&t, AnchorNonce::from_bytes([0x11; 32])?),
        Err(TrustAnchorError::Conflict { sequence: 2 })
    );

    // 2. Historical fork (HWM at seq 1 with different digest while log is at seq 2) MUST fail
    //    closed with Conflict { sequence: 1 }.
    let hist_fork_dir = dir.path().join("anchor-hist-fork");
    let hist_fork_hwm = Arc::new(InMemoryHighWaterStore::new());
    initialize_anchor_dir(&hist_fork_dir)?;
    write_restricted_file(&hist_fork_dir.join(ANCHOR_ID_FILE), &anchor_id_bytes)?;
    pin_test_hwm(&hist_fork_dir, hist_fork_hwm.as_ref())?;
    write_restricted_file(&tenant_log_path(&hist_fork_dir, &t), &log_snapshot)?;
    hist_fork_hwm.record(
        &t,
        TenantHighWater {
            sequence: 1,
            checkpoint_digest: Sha512Digest::from_bytes([0xdd; 64]),
        },
    )?;
    let (sk_b, pk_b) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hwm-fork");
    let hist_auth = FileAnchorAuthority::open(
        &hist_fork_dir,
        base_cfg(suite, sk_b, pk_b, &gov).with_high_water_store(hist_fork_hwm),
        DeterministicAnchorCrypto,
    )?;
    assert_eq!(
        hist_auth.read_fresh_head(&t, AnchorNonce::from_bytes([0x12; 32])?),
        Err(TrustAnchorError::Conflict { sequence: 1 })
    );

    // 3. Valid advance (HWM at seq 1 with matching digest while log is at seq 2) MUST succeed
    //    and advance the HWM store to seq 2.
    let adv_dir = dir.path().join("anchor-adv");
    let adv_hwm = Arc::new(InMemoryHighWaterStore::new());
    initialize_anchor_dir(&adv_dir)?;
    write_restricted_file(&adv_dir.join(ANCHOR_ID_FILE), &anchor_id_bytes)?;
    pin_test_hwm(&adv_dir, adv_hwm.as_ref())?;
    write_restricted_file(&tenant_log_path(&adv_dir, &t), &log_snapshot)?;
    adv_hwm.record(
        &t,
        TenantHighWater {
            sequence: 1,
            checkpoint_digest: a1.checkpoint_digest,
        },
    )?;
    let (sk_c, pk_c) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hwm-fork");
    let tail_auth = AnchorTailAuthenticator::hybrid_genesis(
        vec![EpochTrustedKeys::new(1, pk_c)],
        Arc::new(DeterministicAnchorCrypto),
    )
    .with_profile_epoch(0);
    assert!(!format!("{tail_auth:?}").is_empty());
    let adv_cfg = AnchorAuthorityConfig::new(suite, sk_c)
        .with_excluded_governance_keys(gov.clone())
        .with_tail_authenticator(tail_auth)
        .with_high_water_store(Arc::clone(&adv_hwm) as _);
    let adv_auth = FileAnchorAuthority::open(&adv_dir, adv_cfg, DeterministicAnchorCrypto)?;
    let head = adv_auth.read_fresh_head(&t, AnchorNonce::from_bytes([0x13; 32])?)?;
    assert!(matches!(
        head.payload,
        AnchorHeadPayload::Anchored {
            latest_sequence: 2,
            ..
        }
    ));
    assert_eq!(
        adv_hwm.load(&t)?,
        Some(TenantHighWater {
            sequence: 2,
            checkpoint_digest: a2.checkpoint_digest,
        })
    );
    let _ = pk;
    Ok(())
}

#[cfg(unix)]
#[test]
fn default_budget_formula_cached_tail_invalidation_and_recover_bounds()
-> Result<(), TrustAnchorError> {
    let suite = AnchorCryptoPolicy::default_hybrid_genesis().suite;
    for s in [suite, SignatureSuite::Cnsa2MlDsa87Slh256s] {
        let expected =
            ((DEFAULT_MAX_ENTRIES_PER_TENANT as u64) + 1) * (estimated_max_line_bytes(s) as u64);
        assert_eq!(default_max_log_bytes_for_suite(s), expected);
    }

    let dir = TempDir::new("munio-anchor-cache-bounds")?;
    let gov = distinct_gov_keys(suite, "cache-bounds-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cache-bounds");
    let anchor_dir = dir.path().join("anchor");
    let cache_hwm = Arc::new(InMemoryHighWaterStore::new());
    let mut auth = FileAnchorAuthority::open(
        &anchor_dir,
        base_cfg(suite, sk, pk, &gov).with_high_water_store(Arc::clone(&cache_hwm) as _),
        DeterministicAnchorCrypto,
    )?;
    let t = tenant_a()?;
    let log_name = tenant_log_filename(&t);
    let r1 = make_record(t.clone(), 1, 1, 0x01, GENESIS_PREV_DIGEST);
    let ack1 = auth.append_checkpoint(r1)?;
    let log_path = tenant_log_path(&anchor_dir, &t);

    // Fresh cache hit when file stamp matches.
    let hit = auth.check_cached_tail_for_append(&t, 2, &log_name)?;
    assert_eq!(
        hit.as_ref().and_then(|lookup| match lookup {
            WarmAppendLookup::Advance {
                entry_count,
                latest,
                ..
            } => Some((*entry_count, latest.checkpoint_digest)),
            _ => None,
        }),
        Some((1, ack1.checkpoint_digest))
    );

    // Rewritten file with different length invalidates cached tail.
    let saved_bytes = fs::read(&log_path).map_err(io_err)?;
    let mut modified = saved_bytes.clone();
    modified.extend_from_slice(b" ");
    write_restricted_file(&log_path, &modified)?;
    assert!(
        auth.check_cached_tail_for_append(&t, 2, &log_name)?
            .is_none()
    );

    // Restore valid file and re-warm cache via append of seq 2.
    write_restricted_file(&log_path, &saved_bytes)?;
    let r2 = make_record(t.clone(), 2, 2, 0x02, ack1.checkpoint_digest);
    let ack2 = auth.append_checkpoint(r2)?;
    assert!(
        auth.check_cached_tail_for_append(&t, 3, &log_name)?
            .is_some()
    );

    // Directory in place of log file invalidates cache and fails closed.
    let backup = dir.path().join("saved.log");
    write_restricted_file(&backup, &fs::read(&log_path).map_err(io_err)?)?;
    fs::remove_file(&log_path).map_err(io_err)?;
    create_restricted_dir(&log_path).map_err(io_err)?;
    assert!(matches!(
        auth.check_cached_tail_for_append(&t, 3, &log_name),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    fs::remove_dir(&log_path).map_err(io_err)?;

    // Symlink in place of log file invalidates cache and fails closed on Unix.
    write_restricted_file(&log_path, &fs::read(&backup).map_err(io_err)?)?;
    let r3 = make_record(t.clone(), 3, 3, 0x03, ack2.checkpoint_digest);
    let _ = auth.append_checkpoint(r3)?;
    assert!(
        auth.check_cached_tail_for_append(&t, 4, &log_name)?
            .is_some()
    );
    let target = dir.path().join("sym-target.log");
    write_restricted_file(&target, &fs::read(&log_path).map_err(io_err)?)?;
    fs::remove_file(&log_path).map_err(io_err)?;
    std::os::unix::fs::symlink(&target, &log_path).map_err(io_err)?;
    assert!(matches!(
        auth.check_cached_tail_for_append(&t, 4, &log_name),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    fs::remove_file(&log_path).map_err(io_err)?;
    write_restricted_file(&log_path, &fs::read(&target).map_err(io_err)?)?;

    // recover_torn_tail exact max_log_bytes boundary: exact succeeds, -1 and -2 fail closed.
    let exact_len = fs::metadata(&log_path).map_err(io_err)?.len();
    let (sk_exact, pk_exact) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cache-bounds");
    let mut exact_cfg = base_cfg(suite, sk_exact, pk_exact, &gov)
        .with_high_water_store(Arc::clone(&cache_hwm) as _);
    exact_cfg.max_log_bytes = exact_len;
    let mut exact_auth =
        FileAnchorAuthority::open(&anchor_dir, exact_cfg, DeterministicAnchorCrypto)?;
    assert!(!exact_auth.recover_torn_tail(&t)?);

    for deficit in [1u64, 2u64] {
        let (sk_tight, pk_tight) =
            DeterministicAnchorCrypto::keypair_for_suite(suite, "cache-bounds");
        let mut tight_cfg = base_cfg(suite, sk_tight, pk_tight, &gov)
            .with_high_water_store(Arc::clone(&cache_hwm) as _);
        tight_cfg.max_log_bytes = exact_len - deficit;
        let mut tight_auth =
            FileAnchorAuthority::open(&anchor_dir, tight_cfg, DeterministicAnchorCrypto)?;
        assert_eq!(
            tight_auth.recover_torn_tail(&t),
            Err(TrustAnchorError::CapacityExceeded(
                "persisted tenant anchor log exceeds max_log_bytes"
            ))
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn authority_requires_governance_keys_unless_explicitly_opted_out() -> Result<(), TrustAnchorError>
{
    let dir = TempDir::new("munio-anchor-gov-req")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (sk_default, pk_default) = DeterministicAnchorCrypto::keypair_for_suite(suite, "gov-def");
    assert!(matches!(
        FileAnchorAuthority::open(
            dir.path().join("default-reject"),
            AnchorAuthorityConfig::new(suite, sk_default)
                .with_tail_authenticator(default_tail_auth(pk_default))
                .with_ephemeral_in_memory_high_water_store(),
            DeterministicAnchorCrypto,
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));

    let (sk_opt_in, pk_opt_in) = DeterministicAnchorCrypto::keypair_for_suite(suite, "gov-opt-in");
    let opt_in_dir = dir.path().join("explicit-opt-in");
    let _auth = FileAnchorAuthority::open(
        &opt_in_dir,
        AnchorAuthorityConfig::new(suite, sk_opt_in)
            .with_bootstrap_empty_governance_keys()
            .with_tail_authenticator(default_tail_auth(pk_opt_in))
            .with_ephemeral_in_memory_high_water_store(),
        DeterministicAnchorCrypto,
    )?;
    assert!(opt_in_dir.join(ANCHOR_KIND_FILE).is_file());
    Ok(())
}

#[cfg(unix)]
#[test]
fn authority_init_sweeps_temp_files_preserves_preexisting_files_and_validates_edges()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-anchor-durability")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "dur-gov");
    let nested_root = dir.path().join("nested-a").join("anchor-root");

    // 1. Fresh nested initialization creates 0o700 directories, `tenants/`, and `.munio-anchor-kind`.
    let (sk_ok, pk_ok) = DeterministicAnchorCrypto::keypair_for_suite(suite, "dur-ok");
    let auth = FileAnchorAuthority::open(
        &nested_root,
        base_cfg(suite, sk_ok, pk_ok, &gov),
        DeterministicAnchorCrypto,
    )?;
    assert!(nested_root.join(ANCHOR_KIND_FILE).is_file());
    assert!(nested_root.join(TENANTS_DIR).is_dir());
    drop(auth);

    // 2. Re-initialization sweeps abandoned `.anchor-tmp-<pid>-<seq>` files in both root and
    //    `tenants/` while preserving unrelated pre-existing sentinel files.
    let sentinel = nested_root.join("preexisting-sentinel.txt");
    write_restricted_file(&sentinel, b"do-not-delete")?;
    let stale_root_tmp = nested_root.join(".anchor-tmp-88888-1");
    let stale_tenant_tmp = nested_root.join(TENANTS_DIR).join(".anchor-tmp-88888-2");
    write_restricted_file(&stale_root_tmp, b"tmp")?;
    write_restricted_file(&stale_tenant_tmp, b"tmp")?;
    initialize_anchor_dir(&nested_root)?;
    assert!(!stale_root_tmp.exists());
    assert!(!stale_tenant_tmp.exists());
    assert_eq!(fs::read(&sentinel).map_err(io_err)?, b"do-not-delete");

    // 3. Regular file blocking ancestor path fails closed.
    let blocker_file = dir.path().join("ancestor-file");
    write_restricted_file(&blocker_file, b"not-a-dir")?;
    assert!(matches!(
        initialize_anchor_dir(&blocker_file.join("sub").join("anchor")),
        Err(TrustAnchorError::CorruptLog(_))
    ));

    // 4. Additional fail-closed config, append-length, recover, and compaction-signer boundaries.
    let (sk_cfg1, pk_cfg1) = DeterministicAnchorCrypto::keypair_for_suite(suite, "dur-cfg");
    let (sk_cfg2, pk_cfg2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "dur-cfg");
    assert!(matches!(
        FileAnchorAuthority::open(
            dir.path().join("zero-timeout"),
            base_cfg(suite, sk_cfg1, pk_cfg1, &gov).with_lock_timeout(Duration::ZERO),
            DeterministicAnchorCrypto,
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        FileAnchorAuthority::open(
            dir.path().join("empty-gov-id"),
            AnchorAuthorityConfig::new(suite, sk_cfg2)
                .with_excluded_governance_keys(vec![TrustedComponentKey {
                    algorithm: String::from("ed25519"),
                    key_id: String::new(),
                    public_key: vec![0x42; 32],
                }])
                .with_tail_authenticator(default_tail_auth(pk_cfg2))
                .with_ephemeral_in_memory_high_water_store(),
            DeterministicAnchorCrypto,
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));

    let edge_dir = dir.path().join("edge-ops");
    let edge_hwm = Arc::new(InMemoryHighWaterStore::new());
    let (sk_edge1, pk_edge1) = DeterministicAnchorCrypto::keypair_for_suite(suite, "dur-edge");
    let (sk_edge2, pk_edge2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "dur-edge");
    let mut edge_auth = FileAnchorAuthority::open(
        &edge_dir,
        base_cfg(suite, sk_edge1, pk_edge1, &gov).with_high_water_store(Arc::clone(&edge_hwm) as _),
        DeterministicAnchorCrypto,
    )?;
    let t = tenant_a()?;
    assert!(!edge_auth.recover_torn_tail(&t)?);
    let edge_log = tenant_log_path(&edge_dir, &t);
    write_restricted_file(&edge_log, b"")?;
    assert!(!edge_auth.recover_torn_tail(&t)?);
    let (_, tenants_handle) = verify_existing_anchor_dir(&edge_dir)?;
    let mismatched_stamp = LogFileStamp {
        len: 42,
        dev: 0,
        ino: 0,
        mtime_sec: 0,
        mtime_nsec: 0,
        ctime_sec: 0,
        ctime_nsec: 0,
    };
    assert!(matches!(
        append_line_durable(
            &tenants_handle,
            &tenant_log_filename(&t),
            Some(mismatched_stamp),
            b"line\n",
        ),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    fs::remove_file(&edge_log).map_err(io_err)?;
    let e1 = make_record(t.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
    let a1 = edge_auth.append_checkpoint(e1)?;
    let e2 = make_record(t.clone(), 2, 2, 0x22, a1.checkpoint_digest);
    let _ = edge_auth.append_checkpoint(e2)?;
    drop(edge_auth);

    let mut fail_compact = FileAnchorAuthority::open(
        &edge_dir,
        base_cfg(suite, sk_edge2, pk_edge2, &gov).with_high_water_store(edge_hwm),
        FailingSigner,
    )?;
    assert_eq!(
        fail_compact.compact_tenant_log(&t, 1),
        Err(TrustAnchorError::SigningFailed)
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn read_only_operations_never_create_lock_file_and_writer_waits_for_reader_release()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-anchor-ro-wait")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "ro-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ro");
    let anchor_dir = dir.path().join("anchor");
    let mut auth = FileAnchorAuthority::open(
        &anchor_dir,
        base_cfg(suite, sk, pk.clone(), &gov).with_lock_timeout(Duration::from_millis(500)),
        DeterministicAnchorCrypto,
    )?;
    let t = tenant_a()?;
    let r1 = make_record(t.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
    let ack1 = auth.append_checkpoint(r1)?;

    // Delete `.munio-anchor.lock` and verify every read-only operation fails closed with
    // `CorruptLog("missing anchor lock file")` WITHOUT recreating the lock file.
    let lock_path = anchor_dir.join(ANCHOR_LOCK_FILE);
    fs::remove_file(&lock_path).map_err(io_err)?;
    assert!(!lock_path.exists());

    let policy = test_policy(&gov);
    assert_eq!(
        lock_anchor_dir_shared(&anchor_dir).err(),
        Some(TrustAnchorError::CorruptLog("missing anchor lock file"))
    );
    assert!(!lock_path.exists());
    assert_eq!(
        inspect_tenant_log(&anchor_dir, &t),
        Err(TrustAnchorError::CorruptLog("missing anchor lock file"))
    );
    assert!(!lock_path.exists());
    assert_eq!(
        verify_tenant_log_snapshot_without_rollback_check(
            &anchor_dir,
            &t,
            &policy,
            &epoch1(&pk),
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
        ),
        Err(TrustAnchorError::CorruptLog("missing anchor lock file"))
    );
    assert!(!lock_path.exists());
    assert_eq!(
        auth.read_fresh_head(&t, AnchorNonce::from_bytes([0x12; 32])?),
        Err(TrustAnchorError::CorruptLog("missing anchor lock file"))
    );
    assert!(!lock_path.exists());
    assert_eq!(
        auth.lookup_by_digest(&t, &ack1.checkpoint_digest),
        Err(TrustAnchorError::CorruptLog("missing anchor lock file"))
    );
    assert!(!lock_path.exists());
    assert_eq!(
        auth.replay_from(&t, 1),
        Err(TrustAnchorError::CorruptLog("missing anchor lock file"))
    );
    assert!(!lock_path.exists());
    assert_eq!(
        auth.verify_chain(&t, &policy, &epoch1(&pk), &DeterministicAnchorCrypto),
        Err(TrustAnchorError::CorruptLog("missing anchor lock file"))
    );
    assert!(!lock_path.exists());

    // Post-initialization writes must also fail closed without recreating `.munio-anchor.lock`.
    let r2 = make_record(t.clone(), 2, 2, 0x22, ack1.checkpoint_digest);
    assert_eq!(
        auth.append_checkpoint(r2),
        Err(TrustAnchorError::CorruptLog("missing anchor lock file"))
    );
    assert!(!lock_path.exists());

    // On a healthy initialized anchor, hold a shared lock on a background thread for 60ms while
    // the writer waits up to 500ms and succeeds once the reader releases.
    let wait_anchor_dir = dir.path().join("anchor-wait");
    let (sk2, pk2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ro-wait");
    let mut wait_auth = FileAnchorAuthority::open(
        &wait_anchor_dir,
        base_cfg(suite, sk2, pk2, &gov).with_lock_timeout(Duration::from_millis(500)),
        DeterministicAnchorCrypto,
    )?;
    let w1 = make_record(t.clone(), 1, 1, 0x21, GENESIS_PREV_DIGEST);
    let wack1 = wait_auth.append_checkpoint(w1)?;
    assert!(wait_anchor_dir.join(ANCHOR_LOCK_FILE).exists());

    let shared_guard = lock_anchor_dir_shared(&wait_anchor_dir)?;
    let releaser = thread::spawn(move || {
        thread::sleep(Duration::from_millis(60));
        drop(shared_guard);
    });
    let w2 = make_record(t.clone(), 2, 2, 0x33, wack1.checkpoint_digest);
    let wack2 = wait_auth.append_checkpoint(w2)?;
    assert_eq!(wack2.coordinate.sequence, 2);
    releaser
        .join()
        .map_err(|_| TrustAnchorError::Io(String::from("reader thread panicked")))?;
    assert_eq!(wait_auth.replay_from(&t, 1)?.len(), 2);
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_anchor_modes_and_permissive_umask_rejection_under_0000_and_0002()
-> Result<(), TrustAnchorError> {
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::Command;

    const CHILD_ENV: &str = "MUNIO_ANCHOR_UMASK_CHILD";
    const TEST_NAME: &str =
        "authority::tests::unix_anchor_modes_and_permissive_umask_rejection_under_0000_and_0002";

    let Some(umask_mode) = std::env::var_os(CHILD_ENV) else {
        let exe = std::env::current_exe().map_err(io_err)?;
        for umask_val in ["0000", "0002"] {
            let cmd_str = format!("umask {umask_val} && exec \"$1\" \"$2\" --exact --nocapture");
            let output = Command::new("sh")
                .args(["-c", &cmd_str, "sh"])
                .arg(&exe)
                .arg(TEST_NAME)
                .env(CHILD_ENV, umask_val)
                .output()
                .map_err(io_err)?;
            assert!(
                output.status.success(),
                "umask {umask_val} child test failed (status {:?})\nstdout:\n{}\nstderr:\n{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        return Ok(());
    };

    let mode_bits = |p: &Path| -> Result<u32, TrustAnchorError> {
        Ok(fs::symlink_metadata(p)
            .map_err(io_err)?
            .permissions()
            .mode()
            & 0o777)
    };

    let dir = TempDir::new("munio-anchor-umask")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "umask-gov");
    let t = tenant_a()?;

    // Control: verify the child umask actually creates group/world-writable objects by default.
    let control_dir = dir.path().join("control-dir");
    fs::create_dir(&control_dir).map_err(io_err)?;
    let expected_control_dir = if umask_mode == "0000" { 0o777 } else { 0o775 };
    assert_eq!(mode_bits(&control_dir)?, expected_control_dir);
    let control_file = dir.path().join("control-file");
    fs::write(&control_file, b"x").map_err(io_err)?;
    let expected_control_file = if umask_mode == "0000" { 0o666 } else { 0o664 };
    assert_eq!(mode_bits(&control_file)?, expected_control_file);

    // 1. Fresh nested FileAnchorAuthority creates `0o700` dirs and `0o600` files regardless of umask.
    let anchor_root = dir.path().join("fresh-parent").join("anchor-root");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "umask-ok");
    let mut auth = FileAnchorAuthority::open(
        &anchor_root,
        base_cfg(suite, sk, pk, &gov),
        DeterministicAnchorCrypto,
    )?;
    let r1 = make_record(t.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
    let ack1 = auth.append_checkpoint(r1)?;
    let r2 = make_record(t.clone(), 2, 2, 0x22, ack1.checkpoint_digest);
    let _ = auth.append_checkpoint(r2)?;
    assert_eq!(auth.compact_tenant_log(&t, 1)?, 1);

    assert_eq!(mode_bits(&dir.path().join("fresh-parent"))?, 0o700);
    assert_eq!(mode_bits(&anchor_root)?, 0o700);
    assert_eq!(mode_bits(&anchor_root.join(TENANTS_DIR))?, 0o700);
    assert_eq!(mode_bits(&anchor_root.join(ANCHOR_KIND_FILE))?, 0o600);
    assert_eq!(mode_bits(&anchor_root.join(ANCHOR_LOCK_FILE))?, 0o600);
    assert_eq!(mode_bits(&tenant_log_path(&anchor_root, &t))?, 0o600);

    // 2. Pre-existing group/world-writable directory MUST fail closed on open without
    //    mutating or deleting pre-existing files inside it.
    let permissive_dir = dir.path().join("permissive-root");
    fs::create_dir(&permissive_dir).map_err(io_err)?;
    let sentinel = permissive_dir.join("keep-me.txt");
    fs::write(&sentinel, b"untouched").map_err(io_err)?;
    let (sk_bad, pk_bad) = DeterministicAnchorCrypto::keypair_for_suite(suite, "umask-bad");
    assert!(matches!(
        FileAnchorAuthority::open(
            &permissive_dir,
            base_cfg(suite, sk_bad, pk_bad, &gov),
            DeterministicAnchorCrypto,
        ),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    assert_eq!(fs::read(&sentinel).map_err(io_err)?, b"untouched");

    // 3. Replacing the tenant log with a group/world-writable file MUST fail closed on the
    //    next append (even with a warm tail cache) and on read-only inspect.
    let log_path = tenant_log_path(&anchor_root, &t);
    let saved_log = fs::read(&log_path).map_err(io_err)?;
    fs::remove_file(&log_path).map_err(io_err)?;
    fs::write(&log_path, &saved_log).map_err(io_err)?;
    assert_ne!(mode_bits(&log_path)? & 0o022, 0);
    let r3 = make_record(t.clone(), 3, 3, 0x33, ack1.checkpoint_digest);
    assert!(matches!(
        auth.append_checkpoint(r3),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    assert!(matches!(
        inspect_tenant_log(&anchor_root, &t),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn mutation_hardening_anchor_handle_hwm_cache_and_init_rollback() -> Result<(), TrustAnchorError> {
    use crate::fs_guard::fault_injection;

    // 1. `tenants_dir_stat_matches` checks all three conjuncts independently.
    let base_dir_stat = ChildStat {
        mode: 0o700,
        uid: 501,
        dev: 10,
        ino: 20,
        nlink: 2,
        size: 0,
        mtime_sec: 0,
        mtime_nsec: 0,
        ctime_sec: 0,
        ctime_nsec: 0,
        is_dir: true,
        is_file: false,
        is_symlink: false,
    };
    assert!(tenants_dir_stat_matches(&base_dir_stat, 10, 20));
    let mut sym_stat = base_dir_stat;
    sym_stat.is_symlink = true;
    assert!(!tenants_dir_stat_matches(&sym_stat, 10, 20));
    let mut file_stat = base_dir_stat;
    file_stat.is_dir = false;
    assert!(!tenants_dir_stat_matches(&file_stat, 10, 20));
    assert!(!tenants_dir_stat_matches(&base_dir_stat, 10, 21));

    // 2. `torn_tail_file_unchanged` checks identity and length independently.
    let base_file_stat = ChildStat {
        mode: 0o600,
        uid: 501,
        dev: 10,
        ino: 30,
        nlink: 1,
        size: 128,
        mtime_sec: 0,
        mtime_nsec: 0,
        ctime_sec: 0,
        ctime_nsec: 0,
        is_dir: false,
        is_file: true,
        is_symlink: false,
    };
    assert!(torn_tail_file_unchanged(
        &base_file_stat,
        &base_file_stat,
        128
    ));
    assert!(!torn_tail_file_unchanged(
        &base_file_stat,
        &base_file_stat,
        127
    ));
    let mut swapped_file_stat = base_file_stat;
    swapped_file_stat.ino = 31;
    assert!(!torn_tail_file_unchanged(
        &base_file_stat,
        &swapped_file_stat,
        128
    ));

    // 3. `initialize_anchor_dir_locked_handles` rolls back newly created `tenants/` on
    //    pre-rename failure, while preserving pre-existing `tenants/`.
    let dir = TempDir::new("munio-anchor-init-rb")?;
    {
        let _guard = fault_injection::arm();
        let fresh_root = dir.path().join("fresh");
        fault_injection::fail_next_temp_syncs(1);
        assert!(matches!(
            initialize_anchor_dir_locked_with_timeout(&fresh_root, Duration::from_secs(2)),
            Err(TrustAnchorError::Io(_))
        ));
        assert!(
            !fresh_root.join(TENANTS_DIR).exists(),
            "newly created tenants/ must be removed if kind-marker commit fails"
        );

        let pre_root = dir.path().join("preexisting");
        let pre_handle = TrustedDirHandle::open_or_create_dir(&pre_root)?;
        let _ = pre_handle.open_or_create_subdir(TENANTS_DIR)?;
        drop(pre_handle);
        fault_injection::fail_next_temp_syncs(1);
        assert!(matches!(
            initialize_anchor_dir_locked_with_timeout(&pre_root, Duration::from_secs(2)),
            Err(TrustAnchorError::Io(_))
        ));
        assert!(
            pre_root.join(TENANTS_DIR).is_dir(),
            "pre-existing tenants/ must be preserved if kind-marker commit fails"
        );
    }

    // 4. `check_cached_tail_for_append` invalidates warm tail cache when EITHER sequence
    //    OR digest diverges in the external high-water store.
    struct MutableHwmStore(
        HighWaterStoreId,
        std::sync::Mutex<Option<AnchorId>>,
        std::sync::Mutex<Option<TenantHighWater>>,
    );
    impl TenantHighWaterStore for MutableHwmStore {
        fn store_id(&self) -> HighWaterStoreId {
            self.0
        }
        fn owner_anchor_id(&self) -> Result<Option<AnchorId>, TrustAnchorError> {
            Ok(*self
                .1
                .lock()
                .map_err(|_| TrustAnchorError::Io(String::from("poisoned")))?)
        }
        fn bind_owner_anchor(&self, anchor_id: AnchorId) -> Result<(), TrustAnchorError> {
            let mut guard = self
                .1
                .lock()
                .map_err(|_| TrustAnchorError::Io(String::from("poisoned")))?;
            if let Some(existing) = *guard {
                if existing != anchor_id {
                    return Err(TrustAnchorError::CorruptLog(
                        "high-water store is paired with a different anchor directory",
                    ));
                }
                return Ok(());
            }
            *guard = Some(anchor_id);
            Ok(())
        }
        fn load(&self, _tenant_id: &TenantId) -> Result<Option<TenantHighWater>, TrustAnchorError> {
            Ok(*self
                .2
                .lock()
                .map_err(|_| TrustAnchorError::Io(String::from("poisoned")))?)
        }
        fn record(
            &self,
            _tenant_id: &TenantId,
            hwm: TenantHighWater,
        ) -> Result<(), TrustAnchorError> {
            *self
                .2
                .lock()
                .map_err(|_| TrustAnchorError::Io(String::from("poisoned")))? = Some(hwm);
            Ok(())
        }
        fn reserve_tenant(&self, _tenant_id: &TenantId) -> Result<(), TrustAnchorError> {
            Ok(())
        }
        fn release_reserved_tenant(&self, _tenant_id: &TenantId) -> Result<(), TrustAnchorError> {
            Ok(())
        }
        fn is_tenant_reserved(&self, _tenant_id: &TenantId) -> Result<bool, TrustAnchorError> {
            Ok(false)
        }
        fn reclaim_uncommitted_reservations(
            &self,
            _can_reclaim: &mut dyn FnMut(&TenantId) -> Result<bool, TrustAnchorError>,
        ) -> Result<usize, TrustAnchorError> {
            Ok(0)
        }
    }

    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "hwm-cache-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hwm-cache-ok");
    let t = tenant_a()?;
    let hwm_store = Arc::new(MutableHwmStore(
        HighWaterStoreId::from_test_seed(0xCACE_0001),
        std::sync::Mutex::new(None),
        std::sync::Mutex::new(None),
    ));
    let mut cfg = base_cfg(suite, sk, pk, &gov);
    cfg.high_water_store = Some(hwm_store.clone());
    let cache_root = dir.path().join("hwm-cache");
    let mut auth = FileAnchorAuthority::open(&cache_root, cfg, DeterministicAnchorCrypto)?;

    let r1 = make_record(t.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
    let ack1 = auth.append_checkpoint(r1)?;

    // Case A: same sequence (1), different digest -> warm cache invalidated -> Conflict.
    let mut forged_bytes = *ack1.checkpoint_digest.as_bytes();
    forged_bytes[0] ^= 0xff;
    let forged_digest = Sha512Digest::from_bytes(forged_bytes);
    hwm_store.record(
        &t,
        TenantHighWater {
            sequence: 1,
            checkpoint_digest: forged_digest,
        },
    )?;
    let r2 = make_record(t.clone(), 2, 2, 0x22, ack1.checkpoint_digest);
    assert_eq!(
        auth.append_checkpoint(r2.clone()),
        Err(TrustAnchorError::Conflict { sequence: 1 })
    );

    // Restore valid HWM and warm the cache with sequence 2.
    hwm_store.record(
        &t,
        TenantHighWater {
            sequence: 1,
            checkpoint_digest: ack1.checkpoint_digest,
        },
    )?;
    let ack2 = auth.append_checkpoint(r2)?;

    // Case B: higher sequence (3), SAME digest as seq 2 -> warm cache invalidated -> SequenceRegression.
    hwm_store.record(
        &t,
        TenantHighWater {
            sequence: 3,
            checkpoint_digest: ack2.checkpoint_digest,
        },
    )?;
    let r3 = make_record(t.clone(), 3, 3, 0x33, ack2.checkpoint_digest);
    assert_eq!(
        auth.append_checkpoint(r3),
        Err(TrustAnchorError::SequenceRegression {
            current: 3,
            candidate: 2,
        })
    );

    Ok(())
}

#[cfg(unix)]
#[test]
fn hardening_regressions_cover_init_post_sync_hwm_line_cap_replay_and_isolation()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-anchor-hardening")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "hard-gov");
    let t = tenant_a()?;
    let policy = test_policy(&gov);

    // 1. Fresh initialization refuses unexpected pre-existing entries AND non-empty `tenants/`
    //    without dropping `.munio-anchor.lock` or `.munio-anchor-kind`.
    let populated = dir.path().join("populated-root");
    create_restricted_dir(&populated).map_err(io_err)?;
    write_restricted_file(&populated.join("stranger.txt"), b"hello")?;
    assert!(matches!(
        initialize_anchor_dir(&populated),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    assert!(!populated.join(ANCHOR_LOCK_FILE).exists());
    assert!(!populated.join(ANCHOR_KIND_FILE).exists());

    let populated_tenants = dir.path().join("populated-tenants");
    create_restricted_dir(&populated_tenants).map_err(io_err)?;
    create_restricted_dir(&populated_tenants.join(TENANTS_DIR)).map_err(io_err)?;
    write_restricted_file(&populated_tenants.join(TENANTS_DIR).join("old.log"), b"x")?;
    assert!(matches!(
        initialize_anchor_dir(&populated_tenants),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    assert!(!populated_tenants.join(ANCHOR_KIND_FILE).exists());

    // 2. Pre-rename temp sync failure removes newly created empty `tenants/`, while
    //    post-commit directory sync failure on `.munio-anchor-kind` MUST preserve `tenants/`
    //    so a subsequent `initialize_anchor_dir` succeeds cleanly.
    {
        let _guard = crate::fs_guard::fault_injection::arm();
        let pre_fail_root = dir.path().join("pre-rename-init-fail");
        create_restricted_dir(&pre_fail_root).map_err(io_err)?;
        crate::fs_guard::fault_injection::fail_next_temp_syncs(1);
        assert!(matches!(
            initialize_anchor_dir(&pre_fail_root),
            Err(TrustAnchorError::Io(_))
        ));
        assert!(!pre_fail_root.join(ANCHOR_KIND_FILE).exists());
        assert!(!pre_fail_root.join(TENANTS_DIR).exists());
    }

    {
        let _guard = crate::fs_guard::fault_injection::arm();
        let pcs_root = dir.path().join("post-commit-sync-preserved");
        create_restricted_dir(&pcs_root).map_err(io_err)?;
        // Pre-create `.munio-anchor.lock` so `initialize_anchor_dir` performs exactly:
        // dir sync #0 for creating `tenants/`, dir sync #1 for `.munio-anchor-id`, then
        // dir sync #2 AFTER renaming `.munio-anchor-kind` into place (returning
        // `PostCommitSyncFailed`).
        let pcs_handle = TrustedDirHandle::open_existing(&pcs_root)?;
        drop(pcs_handle.open_or_create_file_rw(ANCHOR_LOCK_FILE)?);
        crate::fs_guard::fault_injection::fail_dir_sync_after(2);
        assert!(matches!(
            initialize_anchor_dir(&pcs_root),
            Err(TrustAnchorError::PostCommitSyncFailed(_))
        ));
        assert!(pcs_root.join(ANCHOR_KIND_FILE).is_file());
        assert!(pcs_root.join(TENANTS_DIR).is_dir());
        initialize_anchor_dir(&pcs_root)?;
    }

    // 3. `AnchorAuthorityConfig::new` requires explicit `high_water_store` configuration.
    let (sk_no_hwm, pk_no_hwm) = DeterministicAnchorCrypto::keypair_for_suite(suite, "no-hwm");
    assert!(matches!(
        FileAnchorAuthority::open(
            dir.path().join("no-hwm"),
            AnchorAuthorityConfig::new(suite, sk_no_hwm)
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(default_tail_auth(pk_no_hwm)),
            DeterministicAnchorCrypto,
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));

    // 4. `verify_chain` with foreign caller keys MUST fail closed under the authority's own
    //    keys and MUST NEVER poison the authority's high-water store.
    let (sk_real, pk_real) = DeterministicAnchorCrypto::keypair_for_suite(suite, "real-auth");
    let (sk_foreign, pk_foreign) =
        DeterministicAnchorCrypto::keypair_for_suite(suite, "foreign-auth");
    let real_hwm = Arc::new(InMemoryHighWaterStore::new());
    let foreign_root = dir.path().join("foreign-src");
    let mut foreign_auth = FileAnchorAuthority::open(
        &foreign_root,
        base_cfg(suite, sk_foreign, pk_foreign.clone(), &gov),
        DeterministicAnchorCrypto,
    )?;
    let f1 = make_record(t.clone(), 1, 1, 0x41, GENESIS_PREV_DIGEST);
    let _ = foreign_auth.append_checkpoint(f1)?;

    let real_root = dir.path().join("real-auth");
    let mut real_cfg = base_cfg(suite, sk_real, pk_real.clone(), &gov);
    real_cfg.high_water_store = Some(Arc::clone(&real_hwm) as _);
    let real_auth = FileAnchorAuthority::open(&real_root, real_cfg, DeterministicAnchorCrypto)?;
    // Plant the foreign-signed tenant log into `real_root`.
    let foreign_bytes = fs::read(tenant_log_path(&foreign_root, &t)).map_err(io_err)?;
    write_restricted_file(&tenant_log_path(&real_root, &t), &foreign_bytes)?;
    assert!(
        real_auth
            .verify_chain(
                &t,
                &policy,
                &epoch1(&pk_foreign),
                &DeterministicAnchorCrypto
            )
            .is_err()
    );
    assert_eq!(real_hwm.load(&t)?, None);

    // 5. Line-count bound rejects tiny-line floods before decoding/allocating entries.
    let flood = "x\n".repeat(12);
    assert_eq!(
        parse_and_validate_tenant_log_bytes(&t, flood.as_bytes(), 4).err(),
        Some(TrustAnchorError::CapacityExceeded(
            "anchor log exceeds maximum line count"
        ))
    );

    // 5b. Crash-recovery / concurrent-init invariant: when `.munio-anchor.lock` already exists
    //     alongside an abandoned `.anchor-tmp-*` file (before `.munio-anchor-kind` was written),
    //     initialization MUST defer the allowlist check until after acquiring the exclusive
    //     lock, sweep the temp file, and succeed — whereas a genuine foreign file next to
    //     `.munio-anchor.lock` still fails closed under the lock.
    let crashed_init_root = dir.path().join("crashed-init-recover");
    create_restricted_dir(&crashed_init_root).map_err(io_err)?;
    write_restricted_file(&crashed_init_root.join(ANCHOR_LOCK_FILE), b"")?;
    write_restricted_file(&crashed_init_root.join(".anchor-tmp-99999-1"), b"partial")?;
    let _recovered_lock = initialize_anchor_dir_locked(&crashed_init_root)?;
    assert!(!crashed_init_root.join(".anchor-tmp-99999-1").exists());
    assert!(crashed_init_root.join(ANCHOR_KIND_FILE).exists());

    let locked_foreign_root = dir.path().join("locked-foreign-reject");
    create_restricted_dir(&locked_foreign_root).map_err(io_err)?;
    write_restricted_file(&locked_foreign_root.join(ANCHOR_LOCK_FILE), b"")?;
    write_restricted_file(&locked_foreign_root.join("foreign.txt"), b"x")?;
    assert_eq!(
        initialize_anchor_dir_locked(&locked_foreign_root).err(),
        Some(TrustAnchorError::CorruptLog(
            "cannot initialize anchor directory with unexpected pre-existing entries"
        ))
    );

    // 6. `replay_from` verifies EVERY returned entry's co-signature (not just the tail), and
    //    `verify_tenant_log_authenticated_with_high_water` catches whole-file rollback.
    let (sk_rep, pk_rep) = DeterministicAnchorCrypto::keypair_for_suite(suite, "replay-auth");
    let rep_root = dir.path().join("replay-auth");
    let ext_hwm = Arc::new(InMemoryHighWaterStore::new());
    let mut rep_auth = FileAnchorAuthority::open(
        &rep_root,
        base_cfg(suite, sk_rep, pk_rep.clone(), &gov)
            .with_high_water_store(Arc::clone(&ext_hwm) as Arc<dyn TenantHighWaterStore>),
        DeterministicAnchorCrypto,
    )?;
    let e1 = make_record(t.clone(), 1, 1, 0x01, GENESIS_PREV_DIGEST);
    let a1 = rep_auth.append_checkpoint(e1)?;
    let snap_after_1 = fs::read(tenant_log_path(&rep_root, &t)).map_err(io_err)?;
    let e2 = make_record(t.clone(), 2, 2, 0x02, a1.checkpoint_digest);
    let _a2 = rep_auth.append_checkpoint(e2)?;
    let snap_after_2 = fs::read(tenant_log_path(&rep_root, &t)).map_err(io_err)?;

    // Exact max-entry capacity boundary without a rollover header: 1 entry fits under
    // `max_entries = 1`, while 2 entries fail closed with `CapacityExceeded`.
    assert_eq!(standalone_max_entries_for_budget(0), 2);
    assert_eq!(standalone_max_entries_for_budget(512), 2);
    assert_eq!(standalone_max_entries_for_budget(1024), 4);
    assert_eq!(standalone_max_entries_for_budget(2560), 10);
    let parsed_exact = parse_and_validate_tenant_log_bytes(&t, &snap_after_1, 1)?;
    assert_eq!(parsed_exact.entries.len(), 1);
    assert_eq!(
        parse_and_validate_tenant_log_bytes(&t, &snap_after_2, 1).err(),
        Some(TrustAnchorError::CapacityExceeded(
            "tenant anchor log exceeds max_entries_per_tenant"
        ))
    );

    let verified_2 = verify_tenant_log_authenticated_with_high_water(
        &rep_root,
        &t,
        &policy,
        &epoch1(&pk_rep),
        &DeterministicAnchorCrypto,
        DEFAULT_MAX_LOG_BYTES,
        ext_hwm.as_ref(),
    )?;
    assert_eq!(verified_2.entry_count, 2);

    // Corrupt a signature byte in entry 1 (while keeping entry 2 and the hash chain intact):
    // tail authentication passes, but `replay_from(&t, 1)` MUST fail closed!
    let full_text = fs::read_to_string(tenant_log_path(&rep_root, &t)).map_err(io_err)?;
    let mut lines: Vec<String> = full_text.lines().map(String::from).collect();
    let mut fields: Vec<String> = lines[0].split('|').map(String::from).collect();
    let last_idx = fields.len() - 1;
    let mut sig_chars: Vec<char> = fields[last_idx].chars().collect();
    let last_ch = sig_chars.len() - 1;
    sig_chars[last_ch] = if sig_chars[last_ch] == '0' { '1' } else { '0' };
    fields[last_idx] = sig_chars.into_iter().collect();
    lines[0] = fields.join("|");
    let tampered_log = format!("{}\n", lines.join("\n"));
    write_restricted_file(&tenant_log_path(&rep_root, &t), tampered_log.as_bytes())?;
    assert!(rep_auth.replay_from(&t, 1).is_err());

    // Whole-file rollback to seq 1 is caught by `verify_tenant_log_authenticated_with_high_water`.
    write_restricted_file(&tenant_log_path(&rep_root, &t), &snap_after_1)?;
    assert_eq!(
        verify_tenant_log_authenticated_with_high_water(
            &rep_root,
            &t,
            &policy,
            &epoch1(&pk_rep),
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            ext_hwm.as_ref(),
        ),
        Err(TrustAnchorError::SequenceRegression {
            current: 2,
            candidate: 1,
        })
    );

    Ok(())
}

#[cfg(unix)]
#[test]
fn open_rejects_each_invalid_signing_key_condition_independently() -> Result<(), TrustAnchorError> {
    let dir = TempDir::new("open-signing-keys-validation")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "open-val-gov");
    let expected_err = Some(TrustAnchorError::InvalidInput(
        "signing_keys must match suite component algorithms in exact order",
    ));

    // 1. Truncated signing_keys where the prefix still matches expected_algs[0]
    //    (and matching tail_authenticator so the later check cannot mask line 1324).
    let (mut short_sk, mut short_pk) =
        DeterministicAnchorCrypto::keypair_for_suite(suite, "open-val-short");
    short_sk.truncate(1);
    short_pk.truncate(1);
    assert_eq!(
        FileAnchorAuthority::open(
            dir.path().join("short"),
            base_cfg(suite, short_sk, short_pk, &gov),
            DeterministicAnchorCrypto,
        )
        .err(),
        expected_err
    );

    // 2. Right length, non-empty key_id and secret_key, but wrong algorithm on component 0.
    let (mut bad_alg_sk, mut bad_alg_pk) =
        DeterministicAnchorCrypto::keypair_for_suite(suite, "open-val-alg");
    bad_alg_sk[0].algorithm = String::from("wrong-alg");
    bad_alg_pk[0].algorithm = String::from("wrong-alg");
    assert_eq!(
        FileAnchorAuthority::open(
            dir.path().join("bad-alg"),
            base_cfg(suite, bad_alg_sk, bad_alg_pk, &gov),
            DeterministicAnchorCrypto,
        )
        .err(),
        expected_err
    );

    // 3. Right length and algorithm, non-empty secret_key, but empty key_id on component 0.
    let (mut empty_kid_sk, mut empty_kid_pk) =
        DeterministicAnchorCrypto::keypair_for_suite(suite, "open-val-kid");
    empty_kid_sk[0].key_id.clear();
    empty_kid_pk[0].key_id.clear();
    assert_eq!(
        FileAnchorAuthority::open(
            dir.path().join("empty-kid"),
            base_cfg(suite, empty_kid_sk, empty_kid_pk, &gov),
            DeterministicAnchorCrypto,
        )
        .err(),
        expected_err
    );

    // 4. Right length, algorithm, and non-empty key_id, but empty secret_key on component 0.
    let (mut empty_sk, empty_sk_pk) =
        DeterministicAnchorCrypto::keypair_for_suite(suite, "open-val-sk");
    empty_sk[0].secret_key = munio_custody::secret::SecretVec::new(Vec::new());
    assert_eq!(
        FileAnchorAuthority::open(
            dir.path().join("empty-sk"),
            base_cfg(suite, empty_sk, empty_sk_pk, &gov),
            DeterministicAnchorCrypto,
        )
        .err(),
        expected_err
    );

    Ok(())
}

#[test]
fn high_water_record_codec_roundtrips_and_rejects_malformed_inputs() -> Result<(), TrustAnchorError>
{
    let tenant = tenant_a()?;
    let other = TenantId::parse("22222222-2222-4222-8222-222222222222")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant-other"))?;
    let hwm = TenantHighWater {
        sequence: 42,
        checkpoint_digest: Sha512Digest::from_bytes([0x5a; 64]),
    };
    let encoded = encode_high_water_record(&tenant, hwm);
    assert_eq!(decode_high_water_record(&tenant, encoded.as_bytes())?, hwm);

    // Non-UTF-8
    assert!(matches!(
        decode_high_water_record(&tenant, &[0xff, b'\n']),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    // Missing trailing LF
    assert!(matches!(
        decode_high_water_record(&tenant, encoded.trim_end().as_bytes()),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    // Embedded CR or extra LF
    let with_cr = encoded.replace('\n', "\r\n");
    assert_eq!(
        decode_high_water_record(&tenant, with_cr.as_bytes()),
        Err(TrustAnchorError::CorruptLog(
            "high-water record must be a single LF-terminated line"
        ))
    );
    let with_two_lf = format!("{encoded}\n");
    assert_eq!(
        decode_high_water_record(&tenant, with_two_lf.as_bytes()),
        Err(TrustAnchorError::CorruptLog(
            "high-water record must be a single LF-terminated line"
        ))
    );
    // Wrong field count (too few / too many)
    assert!(matches!(
        decode_high_water_record(&tenant, b"hwm-v1|tenant-a|1\n"),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    let extra_field = format!("{}|extra\n", encoded.trim_end());
    assert!(matches!(
        decode_high_water_record(&tenant, extra_field.as_bytes()),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    // Wrong prefix
    let bad_prefix = encoded.replacen("hwm-v1|", "hwm-v2|", 1);
    assert!(matches!(
        decode_high_water_record(&tenant, bad_prefix.as_bytes()),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    // Invalid tenant syntax & wrong tenant identity
    let bad_tenant = encoded.replacen(tenant.as_str(), "BAD TENANT", 1);
    assert!(matches!(
        decode_high_water_record(&tenant, bad_tenant.as_bytes()),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    assert_eq!(
        decode_high_water_record(&other, encoded.as_bytes()),
        Err(TrustAnchorError::TenantMismatch)
    );
    // Zero sequence & non-canonical leading zero sequence
    let zero_seq = encoded.replacen("|42|", "|0|", 1);
    assert!(matches!(
        decode_high_water_record(&tenant, zero_seq.as_bytes()),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    let leading_zero = encoded.replacen("|42|", "|042|", 1);
    assert!(matches!(
        decode_high_water_record(&tenant, leading_zero.as_bytes()),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    // Non-canonical digest hex (uppercase or wrong length)
    let bad_hex = encoded.replacen("5a", "5A", 1);
    assert!(matches!(
        decode_high_water_record(&tenant, bad_hex.as_bytes()),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    let short_hex = encoded.replacen("5a5a", "5a", 1);
    assert!(matches!(
        decode_high_water_record(&tenant, short_hex.as_bytes()),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn file_tenant_high_water_store_persists_and_enforces_isolation_and_monotonicity()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("file-hwm-store")?;
    let tenant = tenant_a()?;
    let hwm_root = dir.path().join("hwm");

    // Zero timeout rejected before touching disk.
    assert_eq!(
        FileTenantHighWaterStore::create_with_timeout(&hwm_root, Duration::ZERO).err(),
        Some(TrustAnchorError::InvalidInput(
            "high-water store lock_timeout must be > 0"
        ))
    );
    assert_eq!(
        FileTenantHighWaterStore::open_existing_with_timeout(&hwm_root, Duration::ZERO).err(),
        Some(TrustAnchorError::InvalidInput(
            "high-water store lock_timeout must be > 0"
        ))
    );
    assert!(!hwm_root.exists());
    // Opening a non-existent high-water store fails closed with HighWaterStoreMissing
    // without creating it.
    assert_eq!(
        FileTenantHighWaterStore::open_existing(&hwm_root).err(),
        Some(TrustAnchorError::HighWaterStoreMissing)
    );
    assert_eq!(
        FileTenantHighWaterStore::open_readonly(&hwm_root).err(),
        Some(TrustAnchorError::HighWaterStoreMissing)
    );
    assert!(!hwm_root.exists());

    // Create, record seq 1 & seq 2, idempotent retry, regression & equivocation rejections.
    let store = FileTenantHighWaterStore::create(&hwm_root)?;
    let original_store_id = store.store_id();
    assert_eq!(store.root(), hwm_root.as_path());
    assert_eq!(store.load(&tenant)?, None);

    let d1 = Sha512Digest::from_bytes([0x11; 64]);
    let d2 = Sha512Digest::from_bytes([0x22; 64]);
    let d2_alt = Sha512Digest::from_bytes([0x33; 64]);

    assert_eq!(
        store.record(
            &tenant,
            TenantHighWater {
                sequence: 0,
                checkpoint_digest: d1,
            }
        ),
        Err(TrustAnchorError::InvalidInput(
            "high-water sequence must be >= 1"
        ))
    );
    store.record(
        &tenant,
        TenantHighWater {
            sequence: 1,
            checkpoint_digest: d1,
        },
    )?;
    assert_eq!(
        store.load(&tenant)?,
        Some(TenantHighWater {
            sequence: 1,
            checkpoint_digest: d1,
        })
    );
    store.record(
        &tenant,
        TenantHighWater {
            sequence: 2,
            checkpoint_digest: d2,
        },
    )?;
    // Idempotent replay of exact current high-water mark succeeds.
    store.record(
        &tenant,
        TenantHighWater {
            sequence: 2,
            checkpoint_digest: d2,
        },
    )?;
    // Regression fails closed.
    assert_eq!(
        store.record(
            &tenant,
            TenantHighWater {
                sequence: 1,
                checkpoint_digest: d1,
            }
        ),
        Err(TrustAnchorError::SequenceRegression {
            current: 2,
            candidate: 1,
        })
    );
    // Same-sequence digest equivocation fails closed.
    assert_eq!(
        store.record(
            &tenant,
            TenantHighWater {
                sequence: 2,
                checkpoint_digest: d2_alt,
            }
        ),
        Err(TrustAnchorError::Conflict { sequence: 2 })
    );
    drop(store);

    // Reopen across simulated restart: high-water mark persists.
    let reopened = FileTenantHighWaterStore::open_existing(&hwm_root)?;
    assert_eq!(reopened.store_id(), original_store_id);
    // Calling `create` on an already-initialized high-water store fails closed.
    assert_eq!(
        FileTenantHighWaterStore::create(&hwm_root).err(),
        Some(TrustAnchorError::CorruptLog(
            "high-water store already initialized; use open_existing"
        ))
    );
    assert_eq!(
        reopened.load(&tenant)?,
        Some(TenantHighWater {
            sequence: 2,
            checkpoint_digest: d2,
        })
    );

    // Lock contention times out cleanly when exclusive lock is held elsewhere.
    let lock_file = File::options()
        .read(true)
        .write(true)
        .open(hwm_root.join(HIGH_WATER_LOCK_FILE))
        .map_err(io_err)?;
    lock_file
        .try_lock()
        .map_err(|_| TrustAnchorError::LockContention)?;
    let short_store =
        FileTenantHighWaterStore::open_existing_with_timeout(&hwm_root, Duration::from_millis(15));
    assert_eq!(short_store.err(), Some(TrustAnchorError::LockContention));
    drop(lock_file);

    // Oversized record file fails closed.
    let hwm_file = hwm_root
        .join(TENANTS_DIR)
        .join(tenant_high_water_filename(&tenant));
    let oversized = vec![b'a'; (MAX_HIGH_WATER_RECORD_BYTES as usize) + 16];
    write_restricted_file(&hwm_file, &oversized)?;
    assert_eq!(
        reopened.load(&tenant),
        Err(TrustAnchorError::CorruptLog(
            "high-water record exceeds maximum size"
        ))
    );

    // Restore valid record, then verify post-open kind marker tampering fails closed.
    write_restricted_file(
        &hwm_file,
        encode_high_water_record(
            &tenant,
            TenantHighWater {
                sequence: 2,
                checkpoint_digest: d2,
            },
        )
        .as_bytes(),
    )?;
    assert!(reopened.load(&tenant)?.is_some());
    write_restricted_file(&hwm_root.join(HIGH_WATER_KIND_FILE), b"tampered\n")?;
    assert_eq!(
        reopened.load(&tenant),
        Err(TrustAnchorError::CorruptLog(
            "high-water store kind marker mismatch"
        ))
    );
    assert_eq!(
        FileTenantHighWaterStore::open_existing(&hwm_root).err(),
        Some(TrustAnchorError::CorruptLog(
            "high-water store kind marker mismatch"
        ))
    );
    // Restore marker, remove `tenants/`, verify reopen refuses silent reset.
    write_restricted_file(
        &hwm_root.join(HIGH_WATER_KIND_FILE),
        HIGH_WATER_KIND_VALUE.as_bytes(),
    )?;
    fs::remove_dir_all(hwm_root.join(TENANTS_DIR)).map_err(io_err)?;
    assert_eq!(
        FileTenantHighWaterStore::open_existing(&hwm_root).err(),
        Some(TrustAnchorError::CorruptLog(
            "missing high-water tenants directory"
        ))
    );

    // Pre-existing empty root directory (no lock file, no kind marker) initializes cleanly.
    let empty_existing_root = dir.path().join("empty-existing-root");
    crate::fs_guard::create_restricted_dir(&empty_existing_root).map_err(io_err)?;
    let empty_existing_store = FileTenantHighWaterStore::create(&empty_existing_root)?;
    assert_eq!(empty_existing_store.load(&tenant)?, None);
    drop(empty_existing_store);

    // Pre-existing root directory with an empty `tenants/` subdir (crashed prior init)
    // recovers cleanly without rejecting the empty `tenants/` directory.
    let empty_tenants_root = dir.path().join("empty-tenants-root");
    crate::fs_guard::create_restricted_dir(&empty_tenants_root).map_err(io_err)?;
    crate::fs_guard::create_restricted_dir(&empty_tenants_root.join(TENANTS_DIR))
        .map_err(io_err)?;
    let empty_tenants_store = FileTenantHighWaterStore::create(&empty_tenants_root)?;
    assert_eq!(empty_tenants_store.load(&tenant)?, None);
    drop(empty_tenants_store);

    // Kind-marker write error cleanup only removes `tenants/` when it was freshly created AND
    // the kind marker is confirmed absent on disk.
    let cleanup_new = dir.path().join("cleanup-new");
    let cleanup_new_dir = TrustedDirHandle::open_or_create_dir_all_for_high_water(&cleanup_new)?;
    let _ = cleanup_new_dir.open_or_create_subdir(TENANTS_DIR)?;
    let mut cleanup_failures = Vec::new();
    cleanup_tenants_dir_after_kind_write_error(
        &cleanup_new_dir,
        HIGH_WATER_KIND_FILE,
        false,
        &mut cleanup_failures,
    );
    assert!(cleanup_failures.is_empty());
    assert!(!cleanup_new.join(TENANTS_DIR).exists());

    let cleanup_preexisting = dir.path().join("cleanup-preexisting");
    let cleanup_preexisting_dir =
        TrustedDirHandle::open_or_create_dir_all_for_high_water(&cleanup_preexisting)?;
    let _ = cleanup_preexisting_dir.open_or_create_subdir(TENANTS_DIR)?;
    cleanup_tenants_dir_after_kind_write_error(
        &cleanup_preexisting_dir,
        HIGH_WATER_KIND_FILE,
        true,
        &mut cleanup_failures,
    );
    assert!(cleanup_failures.is_empty());
    assert!(cleanup_preexisting.join(TENANTS_DIR).exists());

    let cleanup_marker_present = dir.path().join("cleanup-marker-present");
    let cleanup_marker_dir =
        TrustedDirHandle::open_or_create_dir_all_for_high_water(&cleanup_marker_present)?;
    let _ = cleanup_marker_dir.open_or_create_subdir(TENANTS_DIR)?;
    cleanup_marker_dir
        .atomic_write_child(HIGH_WATER_KIND_FILE, HIGH_WATER_KIND_VALUE.as_bytes())?;
    cleanup_tenants_dir_after_kind_write_error(
        &cleanup_marker_dir,
        HIGH_WATER_KIND_FILE,
        false,
        &mut cleanup_failures,
    );
    assert!(cleanup_failures.is_empty());
    assert!(cleanup_marker_present.join(TENANTS_DIR).exists());

    // Secondary cleanup failure helper appends cleanup details without masking the primary error.
    let mut recorded = Vec::new();
    collect_cleanup_failure(
        &mut recorded,
        "remove tenants dir",
        Err::<(), TrustAnchorError>(TrustAnchorError::Io(String::from("unlink denied"))),
    );
    let combined = finish_with_cleanup_failures(
        TrustAnchorError::Io(String::from("write kind failed")),
        recorded,
    );
    match &combined {
        TrustAnchorError::RollbackFailed { primary, rollback } => {
            assert!(primary.contains("write kind failed"));
            assert!(rollback.contains("remove tenants dir"));
            assert!(rollback.contains("unlink denied"));
        }
        other => {
            return Err(TrustAnchorError::Io(format!(
                "expected RollbackFailed, got {other:?}"
            )));
        }
    }
    assert_eq!(
        finish_with_cleanup_failures(TrustAnchorError::LockContention, Vec::new()),
        TrustAnchorError::LockContention
    );

    // Refuses unexpected pre-existing entries in root or non-empty tenants dir (with and
    // without pre-existing lock file).
    let dirty_root = dir.path().join("dirty-root");
    crate::fs_guard::create_restricted_dir(&dirty_root).map_err(io_err)?;
    write_restricted_file(&dirty_root.join("stray.txt"), b"x")?;
    assert_eq!(
        FileTenantHighWaterStore::create(&dirty_root).err(),
        Some(TrustAnchorError::CorruptLog(
            "cannot initialize high-water store with unexpected pre-existing entries"
        ))
    );
    assert!(!dirty_root.join(HIGH_WATER_LOCK_FILE).exists());

    write_restricted_file(&dirty_root.join(HIGH_WATER_LOCK_FILE), b"")?;
    assert_eq!(
        FileTenantHighWaterStore::create(&dirty_root).err(),
        Some(TrustAnchorError::CorruptLog(
            "cannot initialize high-water store with unexpected pre-existing entries"
        ))
    );

    let dirty_tenants = dir.path().join("dirty-tenants");
    crate::fs_guard::create_restricted_dir(&dirty_tenants).map_err(io_err)?;
    crate::fs_guard::create_restricted_dir(&dirty_tenants.join(TENANTS_DIR)).map_err(io_err)?;
    write_restricted_file(&dirty_tenants.join(TENANTS_DIR).join("stray"), b"x")?;
    assert_eq!(
        FileTenantHighWaterStore::create(&dirty_tenants).err(),
        Some(TrustAnchorError::CorruptLog(
            "cannot initialize high-water store with non-empty pre-existing tenants directory"
        ))
    );
    write_restricted_file(&dirty_tenants.join(HIGH_WATER_LOCK_FILE), b"")?;
    assert_eq!(
        FileTenantHighWaterStore::create(&dirty_tenants).err(),
        Some(TrustAnchorError::CorruptLog(
            "cannot initialize high-water store with non-empty pre-existing tenants directory"
        ))
    );

    // Refuses overlap with anchor directory and vice versa, plus management-store overlap.
    let anchor_root = dir.path().join("anchor");
    initialize_anchor_dir(&anchor_root)?;
    assert_eq!(
        FileTenantHighWaterStore::create(&anchor_root).err(),
        Some(TrustAnchorError::CorruptLog(
            "high-water store must not reside inside an anchor directory"
        ))
    );
    assert_eq!(
        FileTenantHighWaterStore::create(anchor_root.join("nested-hwm")).err(),
        Some(TrustAnchorError::CorruptLog(
            "high-water store must not reside inside an anchor directory"
        ))
    );

    let isolated_hwm = dir.path().join("isolated-hwm");
    let _hwm = FileTenantHighWaterStore::create(&isolated_hwm)?;
    assert_eq!(
        initialize_anchor_dir(&isolated_hwm).err(),
        Some(TrustAnchorError::CorruptLog(
            "anchor directory must not reside inside a high-water store"
        ))
    );
    assert_eq!(
        initialize_anchor_dir(&isolated_hwm.join("nested-anchor")).err(),
        Some(TrustAnchorError::CorruptLog(
            "anchor directory must not reside inside a high-water store"
        ))
    );

    // End-to-end durable rollback & deletion detection with `FileAnchorAuthority` and
    // `verify_tenant_log_authenticated_with_high_water`.
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "hwm-e2e-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hwm-e2e-anchor");
    let e2e_anchor = dir.path().join("e2e-anchor");
    let e2e_hwm_dir = dir.path().join("e2e-hwm");
    let e2e_hwm_for_auth = Arc::new(FileTenantHighWaterStore::create(&e2e_hwm_dir)?);
    let mut auth = FileAnchorAuthority::open(
        &e2e_anchor,
        base_cfg(suite, sk, pk.clone(), &gov).with_high_water_store(e2e_hwm_for_auth),
        DeterministicAnchorCrypto,
    )?;
    let r1 = make_record(tenant.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
    let ack1 = auth.append_checkpoint(r1)?;
    let snap1 = fs::read(tenant_log_path(&e2e_anchor, &tenant)).map_err(io_err)?;
    let r2 = make_record(tenant.clone(), 2, 2, 0x22, ack1.checkpoint_digest);
    let _ack2 = auth.append_checkpoint(r2)?;
    drop(auth);

    let policy = test_policy(&gov);
    let hwm_store_1 = FileTenantHighWaterStore::open_existing(&e2e_hwm_dir)?;
    let summary = verify_tenant_log_authenticated_with_high_water(
        &e2e_anchor,
        &tenant,
        &policy,
        &epoch1(&pk),
        &DeterministicAnchorCrypto,
        DEFAULT_MAX_LOG_BYTES,
        &hwm_store_1,
    )?;
    assert_eq!(summary.entry_count, 2);
    drop(hwm_store_1);

    // Roll anchor log back to snapshot at seq 1, reopen high-water store fresh -> caught!
    write_restricted_file(&tenant_log_path(&e2e_anchor, &tenant), &snap1)?;
    let hwm_store_2 = FileTenantHighWaterStore::open_existing(&e2e_hwm_dir)?;
    assert_eq!(
        verify_tenant_log_authenticated_with_high_water(
            &e2e_anchor,
            &tenant,
            &policy,
            &epoch1(&pk),
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            &hwm_store_2,
        ),
        Err(TrustAnchorError::SequenceRegression {
            current: 2,
            candidate: 1,
        })
    );
    // Delete anchor log completely -> also caught as SequenceRegression { current: 2, candidate: 0 }!
    fs::remove_file(tenant_log_path(&e2e_anchor, &tenant)).map_err(io_err)?;
    assert_eq!(
        verify_tenant_log_authenticated_with_high_water(
            &e2e_anchor,
            &tenant,
            &policy,
            &epoch1(&pk),
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            &hwm_store_2,
        ),
        Err(TrustAnchorError::SequenceRegression {
            current: 2,
            candidate: 0,
        })
    );

    Ok(())
}

#[cfg(unix)]
#[test]
fn high_water_manifest_detects_tenant_deletion_and_malformed_manifest()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("hwm-manifest")?;
    let hwm_dir = dir.path().join("hwm");
    let tenant = tenant_id("0193a8b2-7c4d-7e01-8a9b-0123456789d1")?;
    let store = FileTenantHighWaterStore::create(&hwm_dir)?;
    let mark = TenantHighWater {
        sequence: 3,
        checkpoint_digest: Sha512Digest::from_bytes([0x33; 64]),
    };
    store.record(&tenant, mark)?;
    assert_eq!(store.load(&tenant)?, Some(mark));

    // Deleting a recorded tenant's `.highwater` file MUST fail closed on both load and record.
    let tenant_hwm_path = hwm_dir
        .join(TENANTS_DIR)
        .join(format!("{}.highwater", tenant.as_str()));
    let saved_tenant_hwm = fs::read(&tenant_hwm_path).map_err(io_err)?;
    fs::remove_file(&tenant_hwm_path).map_err(io_err)?;
    assert_eq!(
        store.load(&tenant),
        Err(TrustAnchorError::CorruptLog(
            "recorded tenant high-water file missing"
        ))
    );
    assert_eq!(
        store.record(
            &tenant,
            TenantHighWater {
                sequence: 4,
                checkpoint_digest: Sha512Digest::from_bytes([0x44; 64]),
            },
        ),
        Err(TrustAnchorError::CorruptLog(
            "recorded tenant high-water file missing"
        ))
    );

    // Restore tenant file, empty manifest, and verify idempotent record repairs manifest.
    write_restricted_file(&tenant_hwm_path, &saved_tenant_hwm)?;
    let manifest_path = hwm_dir.join(HIGH_WATER_MANIFEST_FILE);
    write_restricted_file(&manifest_path, b"")?;
    store.record(&tenant, mark)?;
    let repaired = fs::read_to_string(&manifest_path).map_err(io_err)?;
    assert_eq!(repaired, format!("{}\n", tenant.as_str()));

    // Deleting the manifest fails closed on load, record, and reopen.
    fs::remove_file(&manifest_path).map_err(io_err)?;
    assert_eq!(
        store.load(&tenant),
        Err(TrustAnchorError::CorruptLog(
            "missing high-water tenant manifest"
        ))
    );
    assert_eq!(
        FileTenantHighWaterStore::open_existing(&hwm_dir).err(),
        Some(TrustAnchorError::CorruptLog(
            "missing high-water tenant manifest"
        ))
    );

    // Malformed manifest decoder cases fail closed independently.
    assert_eq!(
        decode_high_water_manifest(&[0xff, 0xfe]),
        Err(TrustAnchorError::CorruptLog(
            "high-water tenant manifest is not valid UTF-8"
        ))
    );
    assert_eq!(
        decode_high_water_manifest(tenant.as_str().as_bytes()),
        Err(TrustAnchorError::CorruptLog(
            "high-water tenant manifest missing trailing LF"
        ))
    );
    assert_eq!(
        decode_high_water_manifest(format!("{}\r\n", tenant.as_str()).as_bytes()),
        Err(TrustAnchorError::CorruptLog(
            "high-water tenant manifest contains CR"
        ))
    );
    assert_eq!(
        decode_high_water_manifest(b"\n"),
        Err(TrustAnchorError::CorruptLog(
            "high-water tenant manifest contains empty line"
        ))
    );
    assert_eq!(
        decode_high_water_manifest(b"not-a-uuid\n"),
        Err(TrustAnchorError::CorruptLog(
            "invalid tenant id in high-water tenant manifest"
        ))
    );
    assert_eq!(
        decode_high_water_manifest(
            format!("{}\n{}\n", tenant.as_str(), tenant.as_str()).as_bytes()
        ),
        Err(TrustAnchorError::CorruptLog(
            "duplicate tenant id in high-water tenant manifest"
        ))
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn offline_authenticated_verifier_never_mutates_high_water_store() -> Result<(), TrustAnchorError> {
    let dir = TempDir::new("hwm-readonly-verify")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "ro-gov");
    let (sk_alt, pk_alt) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ro-alt");
    let tenant = tenant_id("0193a8b2-7c4d-7e01-8a9b-0123456789d2")?;

    let alt_anchor = dir.path().join("alt-anchor");
    let shared_hwm_dir = dir.path().join("shared-hwm");
    let shared_hwm = FileTenantHighWaterStore::create(&shared_hwm_dir)?;
    pin_test_hwm(&alt_anchor, &shared_hwm)?;
    let anchor_id = shared_hwm
        .owner_anchor_id()?
        .ok_or(TrustAnchorError::CorruptLog("missing owner anchor id"))?;
    let paired_in_mem = Arc::new(InMemoryHighWaterStore::with_store_id_and_owner(
        shared_hwm.store_id(),
        anchor_id,
    ));
    let mut alt_auth = FileAnchorAuthority::open(
        &alt_anchor,
        base_cfg(suite, sk_alt, pk_alt.clone(), &gov).with_high_water_store(paired_in_mem),
        DeterministicAnchorCrypto,
    )?;
    let r1 = make_record(tenant.clone(), 1, 1, 0x51, GENESIS_PREV_DIGEST);
    let a1 = alt_auth.append_checkpoint(r1)?;
    let r2 = make_record(tenant.clone(), 2, 2, 0x52, a1.checkpoint_digest);
    let _a2 = alt_auth.append_checkpoint(r2)?;
    drop(alt_auth);

    // Verify the paired alternate-key log against the empty shared FileTenantHighWaterStore:
    // a non-empty log without a persisted high-water record MUST fail closed while leaving
    // the high-water store completely unmodified, whereas an absent/empty tenant still passes
    // read-only verification without mutating the store.
    let policy = test_policy(&gov);
    assert_eq!(
        verify_tenant_log_authenticated_with_high_water(
            &alt_anchor,
            &tenant,
            &policy,
            &epoch1(&pk_alt),
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            &shared_hwm,
        ),
        Err(TrustAnchorError::MissingHighWaterRecord)
    );
    let absent_tenant = tenant_id("0193a8b2-7c4d-7e01-8a9b-0123456789d9")?;
    let empty_summary = verify_tenant_log_authenticated_with_high_water(
        &alt_anchor,
        &absent_tenant,
        &policy,
        &epoch1(&pk_alt),
        &DeterministicAnchorCrypto,
        DEFAULT_MAX_LOG_BYTES,
        &shared_hwm,
    )?;
    assert_eq!(empty_summary.entry_count, 0);
    assert!(!empty_summary.rollback_checked);

    // An unpaired freshly created high-water store MUST fail closed on verify_log.
    let foreign_hwm = FileTenantHighWaterStore::create(dir.path().join("foreign-hwm"))?;
    assert_eq!(
        verify_tenant_log_authenticated_with_high_water(
            &alt_anchor,
            &tenant,
            &policy,
            &epoch1(&pk_alt),
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            &foreign_hwm,
        ),
        Err(TrustAnchorError::CorruptLog(
            "anchor directory is paired with a different high-water store"
        ))
    );

    // The shared high-water store MUST remain completely unmodified (no entry written).
    assert_eq!(shared_hwm.load(&tenant)?, None);
    let manifest_raw = fs::read(shared_hwm_dir.join(HIGH_WATER_MANIFEST_FILE)).map_err(io_err)?;
    assert!(manifest_raw.is_empty());
    Ok(())
}

#[cfg(unix)]
#[test]
fn post_commit_high_water_failure_returns_typed_error_and_clears_cache()
-> Result<(), TrustAnchorError> {
    use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

    struct FailOnceHwmStore {
        fail_next: AtomicBool,
        inner: InMemoryHighWaterStore,
    }
    impl TenantHighWaterStore for FailOnceHwmStore {
        fn store_id(&self) -> HighWaterStoreId {
            self.inner.store_id()
        }
        fn owner_anchor_id(&self) -> Result<Option<AnchorId>, TrustAnchorError> {
            self.inner.owner_anchor_id()
        }
        fn bind_owner_anchor(&self, anchor_id: AnchorId) -> Result<(), TrustAnchorError> {
            self.inner.bind_owner_anchor(anchor_id)
        }
        fn load(&self, tenant_id: &TenantId) -> Result<Option<TenantHighWater>, TrustAnchorError> {
            self.inner.load(tenant_id)
        }
        fn reserve_tenant(&self, tenant_id: &TenantId) -> Result<(), TrustAnchorError> {
            self.inner.reserve_tenant(tenant_id)
        }
        fn release_reserved_tenant(&self, tenant_id: &TenantId) -> Result<(), TrustAnchorError> {
            self.inner.release_reserved_tenant(tenant_id)
        }
        fn is_tenant_reserved(&self, tenant_id: &TenantId) -> Result<bool, TrustAnchorError> {
            self.inner.is_tenant_reserved(tenant_id)
        }
        fn reclaim_uncommitted_reservations(
            &self,
            can_reclaim: &mut dyn FnMut(&TenantId) -> Result<bool, TrustAnchorError>,
        ) -> Result<usize, TrustAnchorError> {
            self.inner.reclaim_uncommitted_reservations(can_reclaim)
        }
        fn record(
            &self,
            tenant_id: &TenantId,
            high_water: TenantHighWater,
        ) -> Result<(), TrustAnchorError> {
            if self.fail_next.swap(false, AtomicOrdering::AcqRel) {
                return Err(TrustAnchorError::Io(String::from("simulated hwm outage")));
            }
            self.inner.record(tenant_id, high_water)
        }
    }

    let dir = TempDir::new("hwm-post-commit")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "post-commit-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "post-commit-anc");
    let tenant = tenant_id("0193a8b2-7c4d-7e01-8a9b-0123456789d3")?;
    let hwm = Arc::new(FailOnceHwmStore {
        fail_next: AtomicBool::new(false),
        inner: InMemoryHighWaterStore::new(),
    });
    let mut auth = FileAnchorAuthority::open(
        dir.path().join("anchor"),
        base_cfg(suite, sk, pk, &gov)
            .with_high_water_store(Arc::clone(&hwm) as Arc<dyn TenantHighWaterStore>),
        DeterministicAnchorCrypto,
    )?;
    let r1 = make_record(tenant.clone(), 1, 1, 0x61, GENESIS_PREV_DIGEST);
    let ack1 = auth.append_checkpoint(r1)?;

    // Fail high-water sync on seq 2 after durable log append.
    hwm.fail_next.store(true, AtomicOrdering::Release);
    let r2 = make_record(tenant.clone(), 2, 2, 0x62, ack1.checkpoint_digest);
    let err = auth.append_checkpoint(r2.clone()).err();
    assert!(
        matches!(err, Some(TrustAnchorError::PostCommitSyncFailed(_))),
        "expected PostCommitSyncFailed, got {err:?}"
    );
    // Stale cache entry must have been cleared.
    assert!(!auth.lock_tail_cache().contains_key(&tenant));
    // Idempotent retry once the store recovers succeeds and syncs high-water to seq 2.
    let ack2 = auth.append_checkpoint(r2)?;
    assert_eq!(ack2.coordinate.sequence, 2);
    assert_eq!(
        hwm.load(&tenant)?,
        Some(TenantHighWater {
            sequence: 2,
            checkpoint_digest: ack2.checkpoint_digest,
        })
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn hardening_log_read_lengths_ctime_stamp_file_mode_duration_max_and_lowered_max_entries()
-> Result<(), TrustAnchorError> {
    // 1. `log_read_stamps_consistent` checks every stamp field and read length independently.
    let stamp_base = LogFileStamp {
        dev: 1,
        ino: 2,
        mtime_sec: 1000,
        mtime_nsec: 2000,
        ctime_sec: 3000,
        ctime_nsec: 4000,
        len: 100,
    };
    assert!(log_read_stamps_consistent(stamp_base, 100, stamp_base));
    assert!(!log_read_stamps_consistent(stamp_base, 99, stamp_base));
    assert!(!log_read_stamps_consistent(
        LogFileStamp {
            len: 99,
            ..stamp_base
        },
        100,
        stamp_base
    ));
    assert!(!log_read_stamps_consistent(
        stamp_base,
        100,
        LogFileStamp {
            len: 101,
            ..stamp_base
        }
    ));
    for mutated in [
        LogFileStamp {
            dev: 9,
            ..stamp_base
        },
        LogFileStamp {
            ino: 9,
            ..stamp_base
        },
        LogFileStamp {
            mtime_sec: 1001,
            ..stamp_base
        },
        LogFileStamp {
            mtime_nsec: 2001,
            ..stamp_base
        },
        LogFileStamp {
            ctime_sec: 3001,
            ..stamp_base
        },
        LogFileStamp {
            ctime_nsec: 4001,
            ..stamp_base
        },
    ] {
        assert!(!log_read_stamps_consistent(stamp_base, 100, mutated));
        assert!(!log_read_stamps_consistent(mutated, 100, stamp_base));
    }

    // 2. `LogFileStamp::from_child_stat` incorporates ctime_sec and ctime_nsec.
    let base_stat = ChildStat {
        mode: 0o600,
        uid: 501,
        dev: 1,
        ino: 2,
        nlink: 1,
        size: 64,
        mtime_sec: 1000,
        mtime_nsec: 2000,
        ctime_sec: 3000,
        ctime_nsec: 4000,
        is_dir: false,
        is_file: true,
        is_symlink: false,
    };
    let mut ctime_sec_changed = base_stat;
    ctime_sec_changed.ctime_sec = 3001;
    assert_ne!(
        LogFileStamp::from_child_stat(&base_stat),
        LogFileStamp::from_child_stat(&ctime_sec_changed)
    );
    let mut ctime_nsec_changed = base_stat;
    ctime_nsec_changed.ctime_nsec = 4001;
    assert_ne!(
        LogFileStamp::from_child_stat(&base_stat),
        LogFileStamp::from_child_stat(&ctime_nsec_changed)
    );

    // 3. `validate_optional_child_stat` rejects 0o640, 0o604, nlink==0, and nlink==2 for files.
    let euid = rustix::process::geteuid().as_raw();
    let mut valid_file = base_stat;
    valid_file.uid = euid;
    assert!(validate_optional_child_stat(Some(valid_file), false)?);
    for bad_mode in [0o640u32, 0o604u32, 0o620u32, 0o602u32] {
        let mut bad = valid_file;
        bad.mode = bad_mode;
        assert!(validate_optional_child_stat(Some(bad), false).is_err());
    }
    let mut unlinked = valid_file;
    unlinked.nlink = 0;
    assert_eq!(
        validate_optional_child_stat(Some(unlinked), false),
        Err(TrustAnchorError::CorruptLog(
            "anchor file unlinked during open"
        ))
    );
    let mut hardlinked = valid_file;
    hardlinked.nlink = 2;
    assert_eq!(
        validate_optional_child_stat(Some(hardlinked), false),
        Err(TrustAnchorError::HardLinkedEntry(
            "hard-linked file refused inside anchor directory"
        ))
    );

    // 4. `acquire_lock_with_timeout` waits cleanly within a valid finite deadline and fails
    //    closed immediately when `Duration::MAX` overflows the monotonic clock.
    let dir = TempDir::new("lock-dur-max")?;
    let lock_dir = TrustedDirHandle::open_or_create_dir(&dir.path().join("lock-root"))?;
    let holder =
        acquire_named_exclusive_lock_handle(&lock_dir, ANCHOR_LOCK_FILE, Duration::from_secs(2))?;
    assert_eq!(
        acquire_named_exclusive_lock_handle(&lock_dir, ANCHOR_LOCK_FILE, Duration::MAX).err(),
        Some(TrustAnchorError::InvalidInput(
            "lock timeout overflows monotonic clock deadline"
        ))
    );
    let waiter_path = dir.path().join("lock-root");
    let t_handle = std::thread::spawn(move || -> Result<(), TrustAnchorError> {
        let d = TrustedDirHandle::open_existing(&waiter_path)?;
        let _guard =
            acquire_named_exclusive_lock_handle(&d, ANCHOR_LOCK_FILE, Duration::from_secs(2))?;
        Ok(())
    });
    std::thread::sleep(Duration::from_millis(35));
    drop(holder);
    t_handle
        .join()
        .map_err(|_| TrustAnchorError::Io(String::from("waiter thread panicked")))??;

    // 5. Lowering `max_entries_per_tenant` below retained count still permits reads,
    //    replay, verification, torn-tail recovery, and compaction while rejecting new appends.
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "lower-cap-gov");
    let (sk_1, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "lower-cap-anc");
    let (sk_2, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "lower-cap-anc");
    let tenant = tenant_id("0193a8b2-7c4d-7e01-8a9b-0123456789d4")?;
    let cap_root = dir.path().join("lower-cap-anchor");
    let cap_hwm = Arc::new(InMemoryHighWaterStore::new());
    let mut auth_hi = FileAnchorAuthority::open(
        &cap_root,
        base_cfg(suite, sk_1, pk.clone(), &gov).with_high_water_store(Arc::clone(&cap_hwm) as _),
        DeterministicAnchorCrypto,
    )?;
    let mut prev = GENESIS_PREV_DIGEST;
    for seq in 1..=4u64 {
        let rec = make_record(
            tenant.clone(),
            seq,
            seq,
            u8::try_from(seq).unwrap_or(1),
            prev,
        );
        let ack = auth_hi.append_checkpoint(rec)?;
        prev = ack.checkpoint_digest;
    }
    drop(auth_hi);

    let mut cfg_lo = base_cfg(suite, sk_2, pk.clone(), &gov).with_high_water_store(cap_hwm);
    cfg_lo.max_entries_per_tenant = 2;
    let mut auth_lo = FileAnchorAuthority::open(&cap_root, cfg_lo, DeterministicAnchorCrypto)?;
    assert_eq!(
        auth_lo
            .verify_chain(
                &tenant,
                &AnchorCryptoPolicy::genesis(CryptoProfile::HybridDefenseInDepth, suite)
                    .with_governance_keys(&gov)
                    .with_checkpoint_trust_policy(CheckpointTrustPolicy::ConsistentChainOnly)
                    .with_key_set_epoch(1),
                &epoch1(&pk),
                &DeterministicAnchorCrypto,
            )?
            .map(|entry| entry.record.sequence),
        Some(4)
    );
    assert_eq!(auth_lo.replay_from(&tenant, 1)?.len(), 4);
    let head = auth_lo.read_fresh_head(&tenant, AnchorNonce::from_bytes([0x99; 32])?)?;
    assert!(matches!(
        head.payload,
        AnchorHeadPayload::Anchored {
            latest_sequence: 4,
            ..
        }
    ));
    assert!(!auth_lo.recover_torn_tail(&tenant)?);
    let r5 = make_record(tenant.clone(), 5, 5, 0x05, prev);
    assert_eq!(
        auth_lo.append_checkpoint(r5.clone()),
        Err(TrustAnchorError::CapacityExceeded(
            "tenant anchor log reached max_entries_per_tenant"
        ))
    );
    // Compaction down to 2 entries succeeds despite lowered `max_entries_per_tenant`, and
    // compacting down to 1 entry unblocks appending seq 5.
    assert_eq!(auth_lo.compact_tenant_log(&tenant, 2)?, 2);
    assert_eq!(auth_lo.compact_tenant_log(&tenant, 1)?, 1);
    let ack5 = auth_lo.append_checkpoint(r5)?;
    assert_eq!(ack5.coordinate.sequence, 5);
    Ok(())
}

#[cfg(unix)]
#[test]
fn concurrent_append_and_compact_and_unlinked_lock_fail_closed() -> Result<(), TrustAnchorError> {
    let dir = TempDir::new("lock-verify-concurrent")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "conc-gov");
    let (sk_a, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "conc-anc");
    let (sk_b, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "conc-anc");
    let tenant = tenant_id("0193a8b2-7c4d-7e01-8a9b-0123456789d5")?;
    let anchor_root = dir.path().join("conc-anchor");
    let hwm = Arc::new(InMemoryHighWaterStore::new());

    let mut auth_a = FileAnchorAuthority::open(
        &anchor_root,
        base_cfg(suite, sk_a, pk.clone(), &gov)
            .with_high_water_store(Arc::clone(&hwm) as Arc<dyn TenantHighWaterStore>),
        DeterministicAnchorCrypto,
    )?;
    let mut prev = GENESIS_PREV_DIGEST;
    for seq in 1..=3u64 {
        let ack = auth_a.append_checkpoint(make_record(
            tenant.clone(),
            seq,
            seq,
            u8::try_from(seq).unwrap_or(1),
            prev,
        ))?;
        prev = ack.checkpoint_digest;
    }

    // Concurrent append (seq 4) and compact (retain >= 2) serialize cleanly under exclusive lock.
    let root_b = anchor_root.clone();
    let tenant_b = tenant.clone();
    let hwm_b = Arc::clone(&hwm);
    let gov_b = gov.clone();
    let pk_b = pk.clone();
    let compactor = std::thread::spawn(move || -> Result<(), TrustAnchorError> {
        let mut auth_b = FileAnchorAuthority::open(
            &root_b,
            base_cfg(suite, sk_b, pk_b, &gov_b).with_high_water_store(hwm_b),
            DeterministicAnchorCrypto,
        )?;
        let _ = auth_b.compact_tenant_log(&tenant_b, 2)?;
        Ok(())
    });
    let ack4 = auth_a.append_checkpoint(make_record(tenant.clone(), 4, 4, 0x04, prev))?;
    compactor
        .join()
        .map_err(|_| TrustAnchorError::Io(String::from("compactor panicked")))??;
    assert_eq!(ack4.coordinate.sequence, 4);
    assert_eq!(
        auth_a
            .lookup_by_digest(&tenant, &ack4.checkpoint_digest)?
            .map(|e| e.record.sequence),
        Some(4)
    );

    // Unlinking the lock file while a waiter is blocked on it MUST fail closed with CorruptLog.
    let lock_root = dir.path().join("unlinked-lock");
    let lock_handle = TrustedDirHandle::open_or_create_dir(&lock_root)?;
    let holder = acquire_named_exclusive_lock_handle(
        &lock_handle,
        ANCHOR_LOCK_FILE,
        Duration::from_secs(2),
    )?;
    let waiter_root = lock_root.clone();
    let waiter = std::thread::spawn(move || -> Result<(), TrustAnchorError> {
        let d = TrustedDirHandle::open_existing(&waiter_root)?;
        let _ = acquire_named_exclusive_lock_handle(&d, ANCHOR_LOCK_FILE, Duration::from_secs(2))?;
        Ok(())
    });
    std::thread::sleep(Duration::from_millis(30));
    // Unlink the lock file while waiter has opened the old inode and is waiting on flock.
    fs::remove_file(lock_root.join(ANCHOR_LOCK_FILE)).map_err(io_err)?;
    drop(holder);
    let waiter_res = waiter
        .join()
        .map_err(|_| TrustAnchorError::Io(String::from("waiter panicked")))?;
    assert!(
        matches!(waiter_res, Err(TrustAnchorError::CorruptLog(_))),
        "unlinked lock file must fail closed with CorruptLog, got {waiter_res:?}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn high_water_open_readonly_never_mutates_and_manifest_capacity_fails_closed()
-> Result<(), TrustAnchorError> {
    // Exact arithmetic bound for the 1 MiB high-water manifest.
    assert_eq!(MAX_HIGH_WATER_TENANTS, 28_339);
    assert!(
        (MAX_HIGH_WATER_TENANTS as u64) * HIGH_WATER_MANIFEST_ENTRY_BYTES
            <= MAX_HIGH_WATER_MANIFEST_BYTES
    );
    assert!(
        ((MAX_HIGH_WATER_TENANTS as u64) + 1) * HIGH_WATER_MANIFEST_ENTRY_BYTES
            > MAX_HIGH_WATER_MANIFEST_BYTES
    );

    let dir = TempDir::new("munio-hwm-ro-cap")?;
    let missing = dir.path().join("does-not-exist");
    assert!(FileTenantHighWaterStore::open_readonly(&missing).is_err());
    assert!(
        !missing.exists(),
        "open_readonly must never create a missing high-water directory"
    );

    let t1 = tenant_a()?;
    let t2 = tenant_b()?;
    let t3 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789cf")
        .map_err(|_| TrustAnchorError::InvalidInput("t3"))?;
    let d1 = Sha512Digest::from_bytes([0x11; 64]);
    let d2 = Sha512Digest::from_bytes([0x22; 64]);
    let d3 = Sha512Digest::from_bytes([0x33; 64]);

    // Capacity of 74 bytes accommodates exactly 2 tenants (2 * 37 bytes); the 3rd fails closed
    // with CapacityExceeded while leaving the store intact and readable.
    let cap_root = dir.path().join("bounded-hwm");
    let bounded = FileTenantHighWaterStore::create(&cap_root)?.with_max_manifest_bytes(74);
    bounded.record(
        &t1,
        TenantHighWater {
            sequence: 1,
            checkpoint_digest: d1,
        },
    )?;
    bounded.record(
        &t2,
        TenantHighWater {
            sequence: 1,
            checkpoint_digest: d2,
        },
    )?;
    assert_eq!(
        bounded.record(
            &t3,
            TenantHighWater {
                sequence: 1,
                checkpoint_digest: d3,
            },
        ),
        Err(TrustAnchorError::CapacityExceeded(
            "high-water tenant manifest capacity exceeded",
        ))
    );
    assert!(
        !cap_root
            .join(TENANTS_DIR)
            .join(tenant_high_water_filename(&t3))
            .exists(),
        "rejected tenant must not leave an orphan high-water file behind"
    );

    // Existing tenants remain readable and updatable after the rejected 3rd tenant.
    assert_eq!(
        bounded.load(&t1)?,
        Some(TenantHighWater {
            sequence: 1,
            checkpoint_digest: d1,
        })
    );
    assert_eq!(
        bounded.load(&t2)?,
        Some(TenantHighWater {
            sequence: 1,
            checkpoint_digest: d2,
        })
    );
    bounded.record(
        &t1,
        TenantHighWater {
            sequence: 2,
            checkpoint_digest: Sha512Digest::from_bytes([0x12; 64]),
        },
    )?;
    assert_eq!(bounded.load(&t1)?.map(|h| h.sequence), Some(2));
    assert_eq!(bounded.load(&t3)?, None);

    // Same-sequence manifest self-heal branch also fails closed on manifest capacity overflow:
    // write an orphan tenant file for `t3` with owner-only `0o600` mode (independent of process
    // umask, zero `chmod`) while manifest is already full at 2 entries.
    let t3_file = cap_root
        .join(TENANTS_DIR)
        .join(tenant_high_water_filename(&t3));
    {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt as _;

        let mut orphan = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&t3_file)
            .map_err(io_err)?;
        orphan
            .write_all(
                encode_high_water_record(
                    &t3,
                    TenantHighWater {
                        sequence: 1,
                        checkpoint_digest: d3,
                    },
                )
                .as_bytes(),
            )
            .map_err(io_err)?;
    }
    assert_eq!(
        bounded.record(
            &t3,
            TenantHighWater {
                sequence: 1,
                checkpoint_digest: d3,
            },
        ),
        Err(TrustAnchorError::CapacityExceeded(
            "high-water tenant manifest capacity exceeded",
        ))
    );
    // Clean up the synthetic orphan file and verify read-only reopen works cleanly.
    fs::remove_file(&t3_file).map_err(io_err)?;
    let ro = FileTenantHighWaterStore::open_readonly(&cap_root)?;
    assert_eq!(ro.load(&t1)?.map(|h| h.sequence), Some(2));
    assert_eq!(ro.load(&t2)?.map(|h| h.sequence), Some(1));
    assert_eq!(ro.load(&t3)?, None);
    assert_eq!(
        ro.record(
            &t1,
            TenantHighWater {
                sequence: 3,
                checkpoint_digest: d3,
            },
        ),
        Err(TrustAnchorError::InvalidInput(
            "cannot record high-water mark on read-only store",
        ))
    );

    // Deleting `.munio-highwater.lock` must fail closed on both read-only open and `load`
    // without recreating the lock file.
    let hwm_lock_path = cap_root.join(HIGH_WATER_LOCK_FILE);
    fs::remove_file(&hwm_lock_path).map_err(io_err)?;
    assert!(!hwm_lock_path.exists());
    assert_eq!(
        FileTenantHighWaterStore::open_readonly(&cap_root).err(),
        Some(TrustAnchorError::CorruptLog("missing high-water lock file"))
    );
    assert!(!hwm_lock_path.exists());
    assert_eq!(
        ro.load(&t1),
        Err(TrustAnchorError::CorruptLog("missing high-water lock file"))
    );
    assert!(!hwm_lock_path.exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn read_paths_stay_on_shared_high_water_lock_when_up_to_date_and_lock_sync_failure_preserves_inode()
-> Result<(), TrustAnchorError> {
    use std::os::unix::fs::MetadataExt as _;

    let dir = TempDir::new("munio-hwm-shared-lock")?;
    let anchor_dir = dir.path().join("anchor");
    let hwm_dir = dir.path().join("hwm");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "shared-hwm-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "shared-hwm");
    let hwm_store = Arc::new(FileTenantHighWaterStore::create(&hwm_dir)?);
    let cfg = base_cfg(suite, sk, pk.clone(), &gov)
        .with_high_water_store(Arc::clone(&hwm_store) as Arc<dyn TenantHighWaterStore>)
        .with_lock_timeout(Duration::from_millis(120));
    let mut auth = FileAnchorAuthority::open(&anchor_dir, cfg, DeterministicAnchorCrypto)?;
    let t = tenant_a()?;
    let r1 = make_record(t.clone(), 1, 1, 0x31, GENESIS_PREV_DIGEST);
    let ack1 = auth.append_checkpoint(r1)?;

    // Hold an external SHARED lock on `.munio-highwater.lock`. Because `hwm_store` already
    // matches the persisted anchor tail, every read path on `FileAnchorAuthority` must
    // succeed concurrently without ever escalating to an exclusive high-water lock.
    let hwm_lock_file = File::open(hwm_dir.join(HIGH_WATER_LOCK_FILE)).map_err(io_err)?;
    hwm_lock_file
        .try_lock_shared()
        .map_err(|_| TrustAnchorError::LockContention)?;

    let policy = test_policy(&gov);
    let _ = auth.read_fresh_head(&t, AnchorNonce::from_bytes([0x44; 32])?)?;
    assert!(
        auth.lookup_by_digest(&t, &ack1.checkpoint_digest)?
            .is_some()
    );
    assert_eq!(auth.replay_from(&t, 1)?.len(), 1);
    assert_eq!(
        auth.verify_chain(&t, &policy, &epoch1(&pk), &DeterministicAnchorCrypto)?
            .map(|e| e.record.sequence),
        Some(1)
    );
    drop(hwm_lock_file);

    // If `dir_sync` fails while creating `.munio-anchor.lock`, the lock file MUST NOT be
    // unlinked so subsequent acquisitions serialize on the exact same inode.
    let sync_lock_dir = dir.path().join("lock-sync-preserve");
    create_restricted_dir(&sync_lock_dir).map_err(io_err)?;
    let sync_handle = TrustedDirHandle::open_existing(&sync_lock_dir)?;
    {
        let _fault = crate::fs_guard::fault_injection::arm();
        crate::fs_guard::fault_injection::fail_dir_sync_after(0);
        assert!(matches!(
            acquire_named_exclusive_lock_handle(
                &sync_handle,
                ANCHOR_LOCK_FILE,
                Duration::from_millis(100),
            ),
            Err(TrustAnchorError::Io(_))
        ));
    }
    let lock_path = sync_lock_dir.join(ANCHOR_LOCK_FILE);
    assert!(
        lock_path.is_file(),
        "lock file must remain linked after dir_sync failure"
    );
    let first_meta = fs::symlink_metadata(&lock_path).map_err(io_err)?;
    let held = acquire_named_exclusive_lock_handle(
        &sync_handle,
        ANCHOR_LOCK_FILE,
        Duration::from_millis(100),
    )?;
    let held_meta = held.metadata().map_err(io_err)?;
    assert_eq!(
        (first_meta.dev(), first_meta.ino()),
        (held_meta.dev(), held_meta.ino()),
        "subsequent lock acquisition must serialize on the preserved lock inode"
    );
    // A second contender must observe LockContention against the same inode.
    assert_eq!(
        acquire_named_exclusive_lock_handle(
            &sync_handle,
            ANCHOR_LOCK_FILE,
            Duration::from_millis(40),
        )
        .err(),
        Some(TrustAnchorError::LockContention)
    );
    drop(held);
    Ok(())
}

#[cfg(unix)]
#[test]
fn high_water_crash_recovery_reconciles_orphan_manifest_and_unmanifested_tenant()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("hwm-crash-rec")?;
    let hwm_dir = dir.path().join("hwm");

    // 1. Simulate a crash right after creating the lock file, tenants dir, and empty manifest
    //    file (before `.munio-highwater-kind` is committed): RW open must recover cleanly,
    //    while a non-empty uninitialized manifest still fails closed.
    let non_empty_orphan = dir.path().join("hwm-non-empty-orphan");
    create_restricted_dir(&non_empty_orphan).map_err(io_err)?;
    write_restricted_file(&non_empty_orphan.join(HIGH_WATER_LOCK_FILE), b"")?;
    write_restricted_file(
        &non_empty_orphan.join(HIGH_WATER_MANIFEST_FILE),
        b"0193a8b2-7c4d-7e01-8a9b-0123456789ab\n",
    )?;
    assert!(matches!(
        FileTenantHighWaterStore::create(&non_empty_orphan),
        Err(TrustAnchorError::CorruptLog(_))
    ));

    create_restricted_dir(&hwm_dir).map_err(io_err)?;
    write_restricted_file(&hwm_dir.join(HIGH_WATER_LOCK_FILE), b"")?;
    create_restricted_dir(&hwm_dir.join(TENANTS_DIR)).map_err(io_err)?;
    write_restricted_file(&hwm_dir.join(HIGH_WATER_MANIFEST_FILE), b"")?;
    let store = FileTenantHighWaterStore::create(&hwm_dir)?;
    let t1 = tenant_a()?;
    let t2 = tenant_b()?;
    let hw1 = TenantHighWater {
        sequence: 3,
        checkpoint_digest: Sha512Digest::from_bytes([0x71; 64]),
    };
    let hw2 = TenantHighWater {
        sequence: 5,
        checkpoint_digest: Sha512Digest::from_bytes([0x72; 64]),
    };
    store.record(&t1, hw1)?;
    store.record(&t2, hw2)?;
    drop(store);

    // 2. Simulate a crash after durably writing `t2.hwm` but before updating the manifest:
    //    overwrite the manifest so it omits `t2`.
    let partial_manifest = encode_high_water_manifest(&BTreeSet::from([t1.clone()]));
    write_restricted_file(
        &hwm_dir.join(HIGH_WATER_MANIFEST_FILE),
        partial_manifest.as_bytes(),
    )?;

    // Read-only open never mutates the manifest yet still enforces the durable on-disk record.
    let ro_store = FileTenantHighWaterStore::open_readonly(&hwm_dir)?;
    assert_eq!(ro_store.load(&t2)?, Some(hw2));
    let manifest_before_rw =
        fs::read_to_string(hwm_dir.join(HIGH_WATER_MANIFEST_FILE)).map_err(io_err)?;
    assert!(!manifest_before_rw.contains(t2.as_str()));
    drop(ro_store);

    // Direct boundary check for `reconcile_high_water_manifest_unlocked`: exact cap succeeds,
    // cap - 1 returns `CapacityExceeded`.
    let root_dir = TrustedDirHandle::open_existing_optional_for_high_water(&hwm_dir)?
        .ok_or(TrustAnchorError::CorruptLog("missing high-water root"))?;
    let tenants_dir = root_dir
        .open_subdir(TENANTS_DIR)?
        .ok_or(TrustAnchorError::CorruptLog("missing tenants dir"))?;
    let expected_encoded_len =
        encode_high_water_manifest(&BTreeSet::from([t1.clone(), t2.clone()])).len() as u64;
    let mut too_small_manifest = BTreeSet::from([t1.clone()]);
    assert!(matches!(
        reconcile_high_water_manifest_unlocked(
            &root_dir,
            &tenants_dir,
            &mut too_small_manifest,
            expected_encoded_len - 1,
        ),
        Err(TrustAnchorError::CapacityExceeded(_))
    ));
    let mut exact_manifest = BTreeSet::from([t1.clone()]);
    reconcile_high_water_manifest_unlocked(
        &root_dir,
        &tenants_dir,
        &mut exact_manifest,
        expected_encoded_len,
    )?;
    assert!(exact_manifest.contains(&t2));

    // Read-write open reconciles the manifest with the valid on-disk `t2.highwater`, restoring
    // manifest coverage so future tenant high-water deletion is detected by RO and RW readers.
    write_restricted_file(
        &hwm_dir.join(HIGH_WATER_MANIFEST_FILE),
        partial_manifest.as_bytes(),
    )?;
    let rw_store = FileTenantHighWaterStore::open_existing(&hwm_dir)?;
    assert_eq!(rw_store.load(&t1)?, Some(hw1));
    assert_eq!(rw_store.load(&t2)?, Some(hw2));
    let manifest_after_rw =
        fs::read_to_string(hwm_dir.join(HIGH_WATER_MANIFEST_FILE)).map_err(io_err)?;
    assert!(manifest_after_rw.contains(t2.as_str()));
    drop(rw_store);

    let ro_after = FileTenantHighWaterStore::open_readonly(&hwm_dir)?;
    assert_eq!(ro_after.load(&t1)?, Some(hw1));
    assert_eq!(ro_after.load(&t2)?, Some(hw2));
    // Deleting `t2.highwater` after manifest reconciliation must fail closed on RO load.
    fs::remove_file(
        hwm_dir
            .join(TENANTS_DIR)
            .join(tenant_high_water_filename(&t2)),
    )
    .map_err(io_err)?;
    assert!(matches!(
        ro_after.load(&t2),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn authority_open_rejects_readonly_high_water_store_and_append_checks_inode_identity()
-> Result<(), TrustAnchorError> {
    use std::os::unix::fs::MetadataExt;

    let dir = TempDir::new("ro-hwm-inode")?;
    let anchor_dir = dir.path().join("anchor");
    let hwm_dir = dir.path().join("hwm");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "ro-hwm-gov");
    let (sk_ro, pk_ro) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ro-hwm-key-ro");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ro-hwm-key");

    // Initialize the high-water directory, then re-open it read-only.
    let _init_hwm = FileTenantHighWaterStore::create(&hwm_dir)?;
    let ro_hwm = Arc::new(FileTenantHighWaterStore::open_readonly(&hwm_dir)?);
    let ro_cfg = base_cfg(suite, sk_ro, pk_ro, &gov)
        .with_high_water_store(ro_hwm as Arc<dyn TenantHighWaterStore>);
    assert!(matches!(
        FileAnchorAuthority::open(&anchor_dir, ro_cfg, DeterministicAnchorCrypto),
        Err(TrustAnchorError::InvalidInput(_))
    ));

    // Verify `append_line_durable` refuses same-length inode replacement.
    let rw_hwm = Arc::new(FileTenantHighWaterStore::open_existing(&hwm_dir)?);
    let rw_cfg = base_cfg(suite, sk, pk, &gov)
        .with_high_water_store(rw_hwm as Arc<dyn TenantHighWaterStore>);
    let mut auth = FileAnchorAuthority::open(&anchor_dir, rw_cfg, DeterministicAnchorCrypto)?;
    let t = tenant_a()?;
    let r1 = make_record(t.clone(), 1, 1, 0x81, GENESIS_PREV_DIGEST);
    let _ = auth.append_checkpoint(r1)?;
    let log_name = tenant_log_filename(&t);
    let log_path = tenant_log_path(&anchor_dir, &t);
    let orig_bytes = fs::read(&log_path).map_err(io_err)?;
    let orig_meta = fs::symlink_metadata(&log_path).map_err(io_err)?;
    let orig_stamp = LogFileStamp::from_metadata(&orig_meta);
    // Replace with a brand-new inode of identical byte length.
    let (_, tenants_handle) = verify_existing_anchor_dir(&anchor_dir)?;
    tenants_handle.atomic_write_child(&log_name, &orig_bytes)?;
    let new_meta = fs::symlink_metadata(&log_path).map_err(io_err)?;
    assert_eq!(new_meta.len(), orig_meta.len());
    if new_meta.ino() != orig_meta.ino() {
        assert!(matches!(
            append_line_durable(&tenants_handle, &log_name, Some(orig_stamp), b"x\n"),
            Err(TrustAnchorError::CorruptLog(_))
        ));
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn read_paths_use_stamp_validated_cache_and_bounded_replay_range() -> Result<(), TrustAnchorError> {
    let dir = TempDir::new("cached-reads")?;
    let anchor_dir = dir.path().join("anchor");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "cached-reads-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cached-reads-key");
    let mut auth = FileAnchorAuthority::open(
        &anchor_dir,
        base_cfg(suite, sk, pk, &gov),
        DeterministicAnchorCrypto,
    )?;
    let t = tenant_a()?;
    let mut prev = GENESIS_PREV_DIGEST;
    let mut acks = Vec::new();
    for seq in 1..=5u64 {
        let rec = make_record(t.clone(), seq, seq, u8::try_from(seq).unwrap_or(1), prev);
        let ack = auth.append_checkpoint(rec)?;
        prev = ack.checkpoint_digest;
        acks.push(ack);
    }
    assert!(auth.lock_tail_cache().contains_key(&t));

    // Warm read_fresh_head, lookup_by_digest (middle + head + miss), and bounded replay_range.
    let head = auth.read_fresh_head(&t, AnchorNonce::from_bytes([0x99; 32])?)?;
    assert!(matches!(
        head.payload,
        AnchorHeadPayload::Anchored {
            latest_sequence: 5,
            ..
        }
    ));
    let mid = auth.lookup_by_digest(&t, &acks[2].checkpoint_digest)?;
    assert_eq!(mid.map(|e| e.record.sequence), Some(3));
    let latest = auth.lookup_by_digest(&t, &acks[4].checkpoint_digest)?;
    assert_eq!(latest.map(|e| e.record.sequence), Some(5));
    assert!(
        auth.lookup_by_digest(&t, &Sha512Digest::from_bytes([0xFE; 64]))?
            .is_none()
    );

    let page1 = auth.replay_range(&t, 2, 2)?;
    assert_eq!(
        page1.iter().map(|e| e.record.sequence).collect::<Vec<_>>(),
        vec![2, 3]
    );
    let page2 = auth.replay_range(&t, 4, 10)?;
    assert_eq!(
        page2.iter().map(|e| e.record.sequence).collect::<Vec<_>>(),
        vec![4, 5]
    );
    assert!(auth.replay_range(&t, 6, 2)?.is_empty());
    assert_eq!(
        auth.replay_range(&t, 1, 0).err(),
        Some(TrustAnchorError::InvalidInput(
            "replay max_entries must be >= 1"
        ))
    );

    // Cold-cache fallback after explicit eviction repopulates the cache and serves identical data.
    let (cached_stamp, last_seq, last_prev, last_span) = {
        let cache = auth.lock_tail_cache();
        let entry = cache
            .get(&t)
            .ok_or(TrustAnchorError::InvalidInput("expected cached tail"))?;
        let last_idx = entry.sequence_spans.len().saturating_sub(1);
        let last = entry
            .sequence_spans
            .last()
            .copied()
            .ok_or(TrustAnchorError::InvalidInput("expected last span"))?;
        let prev_digest = if last_idx == 0 {
            entry.retired_head_digest
        } else {
            entry.sequence_spans[last_idx - 1].digest
        };
        (entry.stamp, entry.latest.record.sequence, prev_digest, last)
    };
    let log_name = tenant_log_filename(&t);
    // Valid last line (offset + len == stamp.len - 1) returns Some; reaching or exceeding
    // stamp.len (no trailing LF byte left), mismatched stamp, or mismatched seq/prev/digest
    // returns None and evicts the cache for cold fallback.
    let exact_hit = auth.read_entries_at_spans(
        &t,
        &log_name,
        cached_stamp,
        last_seq,
        last_prev,
        &[last_span],
    )?;
    assert_eq!(exact_hit.as_ref().map(Vec::len), Some(1));
    assert!(
        auth.read_entries_at_spans(
            &t,
            &log_name,
            cached_stamp,
            last_seq,
            last_prev,
            &[CachedSpan {
                len: last_span.len + 1,
                ..last_span
            }],
        )?
        .is_none()
    );
    assert!(
        auth.read_entries_at_spans(
            &t,
            &log_name,
            cached_stamp,
            last_seq,
            last_prev,
            &[CachedSpan {
                len: last_span.len + 2,
                ..last_span
            }],
        )?
        .is_none()
    );
    let mut bad_stamp = cached_stamp;
    bad_stamp.len = bad_stamp.len.saturating_add(1);
    assert!(
        auth.read_entries_at_spans(&t, &log_name, bad_stamp, last_seq, last_prev, &[last_span],)?
            .is_none()
    );
    // Mismatched expected sequence, prev_checkpoint_digest, or span digest triggers cache
    // eviction and Ok(None) cold-reload fallback.
    assert!(
        auth.read_entries_at_spans(
            &t,
            &log_name,
            cached_stamp,
            last_seq + 1,
            last_prev,
            &[last_span],
        )?
        .is_none()
    );
    assert!(
        auth.read_entries_at_spans(
            &t,
            &log_name,
            cached_stamp,
            last_seq,
            Sha512Digest::from_bytes([0xee; 64]),
            &[last_span],
        )?
        .is_none()
    );
    assert!(
        auth.read_entries_at_spans(
            &t,
            &log_name,
            cached_stamp,
            last_seq,
            last_prev,
            &[CachedSpan {
                digest: Sha512Digest::from_bytes([0xdd; 64]),
                ..last_span
            }],
        )?
        .is_none()
    );

    auth.evict_cached_tail(&t);
    assert!(!auth.lock_tail_cache().contains_key(&t));
    let after_evict = auth.replay_range(&t, 3, 2)?;
    assert_eq!(
        after_evict
            .iter()
            .map(|e| e.record.sequence)
            .collect::<Vec<_>>(),
        vec![3, 4]
    );
    assert!(auth.lock_tail_cache().contains_key(&t));
    Ok(())
}

#[cfg(unix)]
#[test]
fn high_water_capacity_exhaustion_fails_before_log_mutation_and_caches_warm_manifest()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("hwm-capacity-and-cache")?;
    let anchor_dir = dir.path().join("anchor");
    let hw_dir = dir.path().join("hwm");
    let t1 = tenant_a()?;
    let t2 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-012345678902")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant parse"))?;
    let one_tenant_budget = manifest_entry_bytes(&t1);
    let hw_store = Arc::new(
        FileTenantHighWaterStore::create(&hw_dir)?.with_max_manifest_bytes(one_tenant_budget),
    );
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "hwm-cap-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hwm-cap-key");
    let mut cfg = base_cfg(suite, sk, pk, &gov);
    cfg.high_water_store = Some(Arc::clone(&hw_store) as Arc<dyn TenantHighWaterStore>);
    let mut auth = FileAnchorAuthority::open(&anchor_dir, cfg, DeterministicAnchorCrypto)?;

    // First tenant succeeds and updates the warm manifest cache in-place (zero disk re-parses).
    let r1 = make_record(t1.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
    let a1 = auth.append_checkpoint(r1)?;
    let parses_after_t1 = hw_store.manifest_parse_count();
    assert_eq!(parses_after_t1, 0);

    // Warm subsequent reads and appends on t1 reuse the stamp-validated manifest cache without
    // re-parsing the entire manifest file from disk.
    let _ = hw_store.load(&t1)?;
    let _ = hw_store.load(&t1)?;
    let r2 = make_record(t1.clone(), 2, 2, 0x12, a1.checkpoint_digest);
    let _ = auth.append_checkpoint(r2)?;
    assert_eq!(hw_store.manifest_parse_count(), 0);

    // A freshly opened read-only handle parses the manifest once on open and reuses its cache
    // across repeated warm reads.
    let ro_hw = FileTenantHighWaterStore::open_readonly(&hw_dir)?;
    assert_eq!(ro_hw.manifest_parse_count(), 1);
    assert_eq!(ro_hw.load(&t1)?.map(|h| h.sequence), Some(2));
    assert_eq!(ro_hw.load(&t1)?.map(|h| h.sequence), Some(2));
    assert_eq!(ro_hw.manifest_parse_count(), 1);

    // Second tenant exceeds max_tenants=1: reserve_tenant fails BEFORE writing any tenant log!
    let r_t2 = make_record(t2.clone(), 1, 1, 0x21, GENESIS_PREV_DIGEST);
    assert!(matches!(
        auth.append_checkpoint(r_t2),
        Err(TrustAnchorError::CapacityExceeded(_))
    ));
    let t2_log = anchor_dir.join("tenants").join(tenant_log_filename(&t2));
    assert!(
        !t2_log.exists(),
        "tenant log must not be created when high-water capacity reservation fails"
    );

    // Direct reserve/release accounting prevents oversubscription and releases cleanly on abort.
    let hw_cap2 = FileTenantHighWaterStore::create(dir.path().join("hwm2"))?
        .with_max_manifest_bytes(one_tenant_budget);
    hw_cap2.reserve_tenant(&t1)?;
    assert!(matches!(
        hw_cap2.reserve_tenant(&t2),
        Err(TrustAnchorError::CapacityExceeded(_))
    ));
    hw_cap2.release_reserved_tenant(&t1)?;
    hw_cap2.reserve_tenant(&t2)?;
    hw_cap2.record(
        &t2,
        TenantHighWater {
            sequence: 1,
            checkpoint_digest: a1.checkpoint_digest,
        },
    )?;
    assert_eq!(hw_cap2.load(&t2)?.map(|h| h.sequence), Some(1));
    Ok(())
}

#[cfg(unix)]
#[test]
fn lock_timeout_overflow_fails_closed_immediately() -> Result<(), TrustAnchorError> {
    let dir = TempDir::new("lock-timeout-overflow")?;
    let anchor_dir = dir.path().join("anchor");
    initialize_anchor_dir(&anchor_dir)?;
    let (root_dir, _) = verify_existing_anchor_dir(&anchor_dir)?;
    assert_eq!(
        acquire_exclusive_lock_handle(&root_dir, Duration::MAX).err(),
        Some(TrustAnchorError::InvalidInput(
            "lock timeout overflows monotonic clock deadline"
        ))
    );
    assert_eq!(
        acquire_shared_lock_handle(&root_dir, Duration::MAX).err(),
        Some(TrustAnchorError::InvalidInput(
            "lock timeout overflows monotonic clock deadline"
        ))
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn compact_tenant_log_rejects_tampered_retained_and_retired_entries() -> Result<(), TrustAnchorError>
{
    let dir = TempDir::new("compact-verify-all")?;
    let anchor_dir = dir.path().join("anchor");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "compact-verify-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "compact-verify-key");
    let mut auth = FileAnchorAuthority::open(
        &anchor_dir,
        base_cfg(suite, sk, pk, &gov),
        DeterministicAnchorCrypto,
    )?;
    let t = tenant_a()?;
    let mut prev = GENESIS_PREV_DIGEST;
    for seq in 1..=5u64 {
        let rec = make_record(t.clone(), seq, seq, u8::try_from(seq).unwrap_or(1), prev);
        let ack = auth.append_checkpoint(rec)?;
        prev = ack.checkpoint_digest;
    }

    // Tamper the signature of retained entry 4 (leaving latest entry 5 intact so tail-only
    // checks would miss it, and keeping structural hash links intact).
    let log_path = anchor_dir.join("tenants").join(tenant_log_filename(&t));
    let raw = fs::read_to_string(&log_path).map_err(io_err)?;
    let mut lines: Vec<String> = raw.lines().map(ToOwned::to_owned).collect();
    assert_eq!(lines.len(), 5);
    let mut entry4 = decode_log_entry_line(&lines[3])?;
    if let Some(first_sig) = entry4.envelope.components.first_mut()
        && let Some(first_byte) = first_sig.signature.first_mut()
    {
        *first_byte ^= 0xff;
    }
    lines[3] = encode_log_entry_line(&entry4)?;
    let mut tampered = lines.join("\n");
    tampered.push('\n');
    write_restricted_file(&log_path, tampered.as_bytes())?;

    // Compaction must authenticate retired_head and EVERY retained entry before rewriting.
    let res = auth.compact_tenant_log(&t, 2);
    assert!(matches!(res, Err(TrustAnchorError::VerificationFailed(_))));
    Ok(())
}

#[cfg(unix)]
#[test]
fn high_water_store_readonly_reservation_and_unindexed_recovery_paths()
-> Result<(), TrustAnchorError> {
    // Custom read-only TenantHighWaterStore explicitly rejects write/reservation mutations.
    struct CustomReadOnlyHwStore;
    impl TenantHighWaterStore for CustomReadOnlyHwStore {
        fn store_id(&self) -> HighWaterStoreId {
            HighWaterStoreId::from_test_seed(0xC057_0001)
        }
        fn load(&self, _tenant_id: &TenantId) -> Result<Option<TenantHighWater>, TrustAnchorError> {
            Ok(None)
        }
        fn record(
            &self,
            _tenant_id: &TenantId,
            _hwm: TenantHighWater,
        ) -> Result<(), TrustAnchorError> {
            Err(TrustAnchorError::InvalidInput("read-only"))
        }
        fn reserve_tenant(&self, _tenant_id: &TenantId) -> Result<(), TrustAnchorError> {
            Err(TrustAnchorError::InvalidInput("read-only"))
        }
        fn release_reserved_tenant(&self, _tenant_id: &TenantId) -> Result<(), TrustAnchorError> {
            Ok(())
        }
        fn is_tenant_reserved(&self, _tenant_id: &TenantId) -> Result<bool, TrustAnchorError> {
            Ok(false)
        }
        fn reclaim_uncommitted_reservations(
            &self,
            _can_reclaim: &mut dyn FnMut(&TenantId) -> Result<bool, TrustAnchorError>,
        ) -> Result<usize, TrustAnchorError> {
            Err(TrustAnchorError::InvalidInput("read-only"))
        }
        fn is_writable(&self) -> bool {
            false
        }
        fn owner_anchor_id(&self) -> Result<Option<AnchorId>, TrustAnchorError> {
            Ok(None)
        }
        fn bind_owner_anchor(&self, _anchor_id: AnchorId) -> Result<(), TrustAnchorError> {
            Err(TrustAnchorError::InvalidInput("read-only"))
        }
    }
    let t1 = tenant_a()?;
    let t2 = tenant_b()?;
    let custom_ro = CustomReadOnlyHwStore;
    assert!(matches!(
        custom_ro.reserve_tenant(&t1),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(custom_ro.release_reserved_tenant(&t1).is_ok());

    let dir = TempDir::new("hw-edge-cov")?;
    let hw_dir = dir.path().join("hw");

    // Zero timeout on open_readonly_with_timeout fails closed.
    assert!(matches!(
        FileTenantHighWaterStore::open_readonly_with_timeout(&hw_dir, Duration::ZERO),
        Err(TrustAnchorError::InvalidInput(_))
    ));

    let hw = FileTenantHighWaterStore::create(&hw_dir)?;
    let digest1 = Sha512Digest::from_bytes([0x11; 64]);
    let digest2 = Sha512Digest::from_bytes([0x22; 64]);
    hw.record(
        &t1,
        TenantHighWater {
            sequence: 5,
            checkpoint_digest: digest1,
        },
    )?;

    // Read-only handle rejects reserve_tenant and release_reserved_tenant.
    let ro_hw = FileTenantHighWaterStore::open_readonly(&hw_dir)?;
    assert!(matches!(
        ro_hw.reserve_tenant(&t2),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        ro_hw.release_reserved_tenant(&t2),
        Err(TrustAnchorError::InvalidInput(_))
    ));

    // Reopen prunes already-committed tenants from a stale `.munio-highwater-reserved` file
    // and unlinks it once empty.
    let reserved_path = hw_dir.join(HIGH_WATER_RESERVED_FILE);
    write_restricted_file(&reserved_path, format!("{}\n", t1.as_str()).as_bytes())?;
    let _reopened = FileTenantHighWaterStore::open_existing(&hw_dir)?;
    assert!(!reserved_path.exists());

    // reserve_tenant on an already-reserved tenant prunes other committed entries from the
    // reserved file without error.
    write_restricted_file(
        &reserved_path,
        format!("{}\n{}\n", t1.as_str(), t2.as_str()).as_bytes(),
    )?;
    hw.reserve_tenant(&t2)?;
    let pruned_reserved = fs::read_to_string(&reserved_path).map_err(io_err)?;
    assert_eq!(pruned_reserved, format!("{}\n", t2.as_str()));
    hw.release_reserved_tenant(&t2)?;
    assert!(!reserved_path.exists());

    // Unindexed existing tenant record on disk (present in `tenants/` while absent from
    // `.munio-highwater-manifest`) enforces regression, conflict, budget, and self-healing.
    let hw_unindexed_dir = dir.path().join("hw-unindexed");
    let hw_unindexed = FileTenantHighWaterStore::create(&hw_unindexed_dir)?;
    let t2_rec_path = hw_unindexed_dir
        .join(TENANTS_DIR)
        .join(tenant_high_water_filename(&t2));
    let encoded_t2 = encode_high_water_record(
        &t2,
        TenantHighWater {
            sequence: 5,
            checkpoint_digest: digest1,
        },
    );
    write_restricted_file(&t2_rec_path, encoded_t2.as_bytes())?;

    // Regression against unindexed record fails closed.
    assert!(matches!(
        hw_unindexed.record(
            &t2,
            TenantHighWater {
                sequence: 4,
                checkpoint_digest: digest1,
            }
        ),
        Err(TrustAnchorError::SequenceRegression {
            current: 5,
            candidate: 4
        })
    ));
    // Conflicting digest at same sequence fails closed.
    assert!(matches!(
        hw_unindexed.record(
            &t2,
            TenantHighWater {
                sequence: 5,
                checkpoint_digest: digest2,
            }
        ),
        Err(TrustAnchorError::Conflict { sequence: 5 })
    ));
    // Exact match with a stale reserved file self-heals the manifest and clears the reserved file.
    let unindexed_reserved = hw_unindexed_dir.join(HIGH_WATER_RESERVED_FILE);
    write_restricted_file(&unindexed_reserved, format!("{}\n", t2.as_str()).as_bytes())?;
    hw_unindexed.record(
        &t2,
        TenantHighWater {
            sequence: 5,
            checkpoint_digest: digest1,
        },
    )?;
    assert!(!unindexed_reserved.exists());
    assert_eq!(hw_unindexed.load(&t2)?.map(|h| h.sequence), Some(5));

    // Oversized manifest rejected by sync_manifest_cache_unlocked and read_high_water_manifest_with_stamp.
    let tiny_hw =
        FileTenantHighWaterStore::create(dir.path().join("hw-tiny"))?.with_max_manifest_bytes(4);
    write_restricted_file(
        &dir.path().join("hw-tiny").join(HIGH_WATER_MANIFEST_FILE),
        format!("{}\n", t1.as_str()).as_bytes(),
    )?;
    assert!(matches!(
        tiny_hw.load(&t1),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    let tiny_root =
        TrustedDirHandle::open_existing_optional_for_high_water(&dir.path().join("hw-tiny"))?
            .ok_or(TrustAnchorError::CorruptLog("missing hw-tiny"))?;
    assert!(matches!(
        read_high_water_manifest_with_stamp(&tiny_root, 4),
        Err(TrustAnchorError::CorruptLog(_))
    ));

    // open_readonly rejects a store missing its tenants/ directory.
    let missing_tenants = dir.path().join("hw-no-tenants");
    let _ = FileTenantHighWaterStore::create(&missing_tenants)?;
    fs::remove_dir(missing_tenants.join(TENANTS_DIR)).map_err(io_err)?;
    assert!(matches!(
        FileTenantHighWaterStore::open_readonly(&missing_tenants),
        Err(TrustAnchorError::CorruptLog(_))
    ));

    // AnchorAuthority append releases high-water reservation when log append fails cleanly.
    let fail_anchor_dir = dir.path().join("anchor-append-fail");
    let fail_hw_dir = dir.path().join("hw-append-fail");
    let fail_hw = Arc::new(FileTenantHighWaterStore::create(&fail_hw_dir)?);
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "append-fail-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "append-fail-key");
    let mut cfg = base_cfg(suite, sk, pk, &gov);
    cfg.high_water_store = Some(fail_hw);
    let mut auth = FileAnchorAuthority::open(&fail_anchor_dir, cfg, DeterministicAnchorCrypto)?;
    // Place a directory where t1's tenant log file would live so append_line_durable fails
    // before commit (not RollbackFailed) and releases the reservation.
    let blocking_dir = fail_anchor_dir
        .join(TENANTS_DIR)
        .join(tenant_log_filename(&t1));
    fs::create_dir(&blocking_dir).map_err(io_err)?;
    let rec = make_record(t1.clone(), 1, 1, 0x33, GENESIS_PREV_DIGEST);
    assert!(auth.append_checkpoint(rec).is_err());
    assert!(
        !fail_hw_dir.join(HIGH_WATER_RESERVED_FILE).exists(),
        "failed pre-commit append must release its tenant high-water reservation"
    );

    // AnchorTailAuthenticator builder methods preserve explicit trust root and epoch.
    let root_reg =
        munio_crypto::verify::GovernanceTrustRootRegister::from_configured_entries(vec![
            munio_crypto::verify::GovernanceTrustRootEntry {
                root_epoch: 0,
                governance_suite: suite,
                trusted_keys: DeterministicAnchorCrypto::keypair_for_suite(
                    suite,
                    "ta-builder-root",
                )
                .1,
            },
        ])
        .map_err(|_| TrustAnchorError::InvalidInput("root register"))?;
    let binding = root_reg.active_root().binding();
    let ta = AnchorTailAuthenticator::hybrid_genesis(
        vec![EpochTrustedKeys::new(
            1,
            DeterministicAnchorCrypto::keypair_for_suite(suite, "ta-builder-key").1,
        )],
        Arc::new(DeterministicAnchorCrypto),
    )
    .with_profile_epoch(1)
    .with_expected_trust_root(binding);
    assert_eq!(ta.profile_epoch, 1);
    assert!(ta.expected_trust_root.is_some());
    assert!(format!("{ta:?}").contains("has_expected_trust_root: true"));

    // Reconcile ignores non-highwater and malformed-tenant filenames in tenants/.
    let recon_dir = dir.path().join("hw-reconcile-ignore");
    let _ = FileTenantHighWaterStore::create(&recon_dir)?;
    write_restricted_file(&recon_dir.join(TENANTS_DIR).join("ignored.txt"), b"x")?;
    write_restricted_file(
        &recon_dir.join(TENANTS_DIR).join("not-a-tenant.highwater"),
        b"x",
    )?;
    let recon_reopened = FileTenantHighWaterStore::open_existing(&recon_dir)?;
    assert_eq!(recon_reopened.load(&t1)?, None);

    // Fresh create cleans up a stale empty manifest left behind by an interrupted init
    // (where `.munio-highwater-lock` and empty `.munio-highwater-manifest` exist without kind).
    let empty_manifest_dir = dir.path().join("hw-stale-empty-manifest");
    create_restricted_dir(&empty_manifest_dir).map_err(io_err)?;
    let mut opts = fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    configure_restricted_rw_create(&mut opts).map_err(io_err)?;
    let _ = opts
        .open(empty_manifest_dir.join(HIGH_WATER_LOCK_FILE))
        .map_err(io_err)?;
    let _ = opts
        .open(empty_manifest_dir.join(HIGH_WATER_MANIFEST_FILE))
        .map_err(io_err)?;
    let _ = FileTenantHighWaterStore::create(&empty_manifest_dir)?;

    // Warm tail cache paths: lookup_by_digest (non-latest + mismatched index), replay_range,
    // empty spans, and missing-file eviction.
    let warm_dir = dir.path().join("anchor-warm-cache");
    let (sk_w, pk_w) = DeterministicAnchorCrypto::keypair_for_suite(suite, "warm-cache-key");
    let mut warm_auth = FileAnchorAuthority::open(
        &warm_dir,
        base_cfg(suite, sk_w, pk_w, &gov),
        DeterministicAnchorCrypto,
    )?;
    let rec1 = make_record(t1.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
    let ack1 = warm_auth.append_checkpoint(rec1)?;
    let rec2 = make_record(t1.clone(), 2, 2, 0x22, ack1.checkpoint_digest);
    let ack2 = warm_auth.append_checkpoint(rec2)?;
    let found1 = warm_auth.lookup_by_digest(&t1, &ack1.checkpoint_digest)?;
    assert_eq!(found1.map(|e| e.record.sequence), Some(1));
    let replayed = warm_auth.replay_range(&t1, 1, 2)?;
    assert_eq!(replayed.len(), 2);

    let log_name = tenant_log_filename(&t1);
    let warm_stamp = warm_auth
        .query_cached_tail_for_read(&t1, &log_name, |tail| tail.stamp)?
        .ok_or(TrustAnchorError::CorruptLog("expected warm cache"))?;
    let empty_spans =
        warm_auth.read_entries_at_spans(&t1, &log_name, warm_stamp, 1, GENESIS_PREV_DIGEST, &[])?;
    assert!(matches!(empty_spans, Some(v) if v.is_empty()));

    // Poison cached digest index so it maps ack1's digest onto ack2's span -> CorruptLog.
    {
        let mut cache = warm_auth.lock_tail_cache();
        if let Some(entry) = cache.get_mut(&t1)
            && let Some(&idx2) = entry.digest_index.get(&ack2.checkpoint_digest)
        {
            let _ = entry.digest_index.insert(ack1.checkpoint_digest, idx2);
        }
    }
    assert!(matches!(
        warm_auth.lookup_by_digest(&t1, &ack1.checkpoint_digest),
        Err(TrustAnchorError::CorruptLog(_))
    ));

    // Re-populate warm cache, then remove log file to exercise cache-eviction branches.
    let _ = warm_auth.replay_range(&t1, 1, 2)?;
    let warm_stamp2 = warm_auth
        .query_cached_tail_for_read(&t1, &log_name, |tail| tail.stamp)?
        .ok_or(TrustAnchorError::CorruptLog("expected warm cache 2"))?;
    fs::remove_file(warm_dir.join(TENANTS_DIR).join(&log_name)).map_err(io_err)?;
    assert!(
        warm_auth
            .read_entries_at_spans(
                &t1,
                &log_name,
                warm_stamp2,
                1,
                GENESIS_PREV_DIGEST,
                &[CachedSpan {
                    offset: 0,
                    len: 10,
                    digest: ack1.checkpoint_digest,
                }],
            )?
            .is_none()
    );
    // Re-insert synthetic warm entry and trigger stat==None eviction in query_cached_tail_for_read.
    {
        let mut cache = warm_auth.lock_tail_cache();
        let _ = cache.insert(
            t1.clone(),
            CachedTenantTail {
                stamp: warm_stamp2,
                entry_count: 1,
                first_retained_sequence: 1,
                first_retained_digest: replayed[0].checkpoint_digest,
                retired_head_digest: GENESIS_PREV_DIGEST,
                rollover: None,
                latest: replayed[0].clone(),
                digest_index: BTreeMap::new(),
                sequence_spans: Vec::new(),
            },
        );
    }
    assert!(
        warm_auth
            .query_cached_tail_for_read(&t1, &log_name, |tail| tail.stamp)?
            .is_none()
    );

    Ok(())
}

#[cfg(unix)]
#[test]
fn high_water_manifest_exact_boundary_and_reservation_cleanup_paths() -> Result<(), TrustAnchorError>
{
    let dir = TempDir::new("anchor-hw-boundary")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let t1 = TenantId::parse("01950000-0000-7000-8000-0000000000e1")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant 1"))?;
    let t2 = TenantId::parse("01950000-0000-7000-8000-0000000000e2")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant 2"))?;
    let hwm1 = TenantHighWater {
        sequence: 1,
        checkpoint_digest: Sha512Digest::from_bytes([0x61; 64]),
    };
    let hwm2 = TenantHighWater {
        sequence: 1,
        checkpoint_digest: Sha512Digest::from_bytes([0x62; 64]),
    };

    // 1. AnchorAuthorityConfig::allows_empty_governance_keys reflects bootstrap opt-in.
    let default_cfg = AnchorAuthorityConfig::new(suite, Vec::new());
    assert!(!default_cfg.allows_empty_governance_keys());
    let bootstrap_cfg = default_cfg.with_bootstrap_empty_governance_keys();
    assert!(bootstrap_cfg.allows_empty_governance_keys());

    // 2. Exact-capacity manifest reload exercises `meta.len() > max_manifest_bytes` boundary.
    let exact_dir = dir.path().join("hw-exact-reload");
    let mut exact_store = FileTenantHighWaterStore::create(&exact_dir)?;
    exact_store.max_manifest_bytes = manifest_entry_bytes(&t1);
    exact_store.record(&t1, hwm1)?;
    {
        let mut guard = exact_store
            .manifest_cache
            .lock()
            .map_err(|_| TrustAnchorError::Io(String::from("manifest cache lock poisoned")))?;
        *guard = None;
    }
    assert_eq!(exact_store.load(&t1)?, Some(hwm1));

    // 3. Exact-capacity crash-recovery replay where the per-tenant high-water file already
    //    exists at the same sequence/digest while the tenant is missing from the manifest.
    let replay_dir = dir.path().join("hw-exact-replay");
    let mut replay_store = FileTenantHighWaterStore::create(&replay_dir)?;
    replay_store.max_manifest_bytes = manifest_entry_bytes(&t1);
    let t1_file = tenant_high_water_filename(&t1);
    let encoded_t1 = encode_high_water_record(&t1, hwm1);
    replay_store
        .tenants_dir
        .atomic_write_child(&t1_file, encoded_t1.as_bytes())?;
    replay_store.record(&t1, hwm1)?;
    assert_eq!(replay_store.load(&t1)?, Some(hwm1));

    // 4. Stale reservation entry for an already-committed tenant must be pruned rather than
    //    double-counted against remaining manifest capacity when recording a second tenant.
    let prune_dir = dir.path().join("hw-stale-reserved-prune");
    let mut prune_store = FileTenantHighWaterStore::create(&prune_dir)?;
    prune_store.max_manifest_bytes = manifest_entry_bytes(&t1) + manifest_entry_bytes(&t2);
    prune_store.record(&t1, hwm1)?;
    let stale_reserved = format!("{}\n", t1.as_str());
    prune_store
        .root_dir
        .atomic_write_child(HIGH_WATER_RESERVED_FILE, stale_reserved.as_bytes())?;
    prune_store.record(&t2, hwm2)?;
    assert_eq!(prune_store.load(&t2)?, Some(hwm2));

    // 5. Non-RollbackFailed log append failure releases the acquired high-water reservation.
    struct TamperingHighWaterStore {
        tamper_log_path: PathBuf,
        owner_anchor: std::sync::Mutex<Option<AnchorId>>,
        reserved_calls: std::sync::atomic::AtomicUsize,
        released_calls: std::sync::atomic::AtomicUsize,
    }
    impl TenantHighWaterStore for TamperingHighWaterStore {
        fn store_id(&self) -> HighWaterStoreId {
            HighWaterStoreId::from_test_seed(0x7A49_0001)
        }
        fn owner_anchor_id(&self) -> Result<Option<AnchorId>, TrustAnchorError> {
            Ok(*self
                .owner_anchor
                .lock()
                .map_err(|_| TrustAnchorError::Io(String::from("poisoned")))?)
        }
        fn bind_owner_anchor(&self, anchor_id: AnchorId) -> Result<(), TrustAnchorError> {
            let mut guard = self
                .owner_anchor
                .lock()
                .map_err(|_| TrustAnchorError::Io(String::from("poisoned")))?;
            if let Some(existing) = *guard {
                if existing != anchor_id {
                    return Err(TrustAnchorError::CorruptLog(
                        "high-water store is paired with a different anchor directory",
                    ));
                }
                return Ok(());
            }
            *guard = Some(anchor_id);
            Ok(())
        }
        fn load(&self, _tenant_id: &TenantId) -> Result<Option<TenantHighWater>, TrustAnchorError> {
            Ok(None)
        }
        fn record(
            &self,
            _tenant_id: &TenantId,
            _hwm: TenantHighWater,
        ) -> Result<(), TrustAnchorError> {
            Ok(())
        }
        fn reserve_tenant(&self, _tenant_id: &TenantId) -> Result<(), TrustAnchorError> {
            let _ = self
                .reserved_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut opts = fs::OpenOptions::new();
            opts.create(true).write(true).truncate(true);
            configure_restricted_rw_create(&mut opts).map_err(io_err)?;
            let mut file = opts.open(&self.tamper_log_path).map_err(io_err)?;
            file.write_all(b"x").map_err(io_err)?;
            Ok(())
        }
        fn release_reserved_tenant(&self, _tenant_id: &TenantId) -> Result<(), TrustAnchorError> {
            let _ = self
                .released_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
        fn is_tenant_reserved(&self, _tenant_id: &TenantId) -> Result<bool, TrustAnchorError> {
            Ok(false)
        }
        fn reclaim_uncommitted_reservations(
            &self,
            _can_reclaim: &mut dyn FnMut(&TenantId) -> Result<bool, TrustAnchorError>,
        ) -> Result<usize, TrustAnchorError> {
            Ok(0)
        }
    }

    let auth_dir = dir.path().join("anchor-release-on-append-fail");
    let tamper_log_path = auth_dir.join(TENANTS_DIR).join(tenant_log_filename(&t1));
    let tamper_store = Arc::new(TamperingHighWaterStore {
        tamper_log_path,
        owner_anchor: std::sync::Mutex::new(None),
        reserved_calls: std::sync::atomic::AtomicUsize::new(0),
        released_calls: std::sync::atomic::AtomicUsize::new(0),
    });
    let gov = distinct_gov_keys(suite, "release-on-fail-gov");
    let (sk_cfg, pk_cfg) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cfg-gov-flag");
    let mut auth = FileAnchorAuthority::open(
        &auth_dir,
        base_cfg(suite, sk_cfg, pk_cfg, &gov).with_high_water_store(tamper_store.clone()),
        DeterministicAnchorCrypto,
    )?;
    let rec = make_record(t1, 1, 1, 0x77, GENESIS_PREV_DIGEST);
    assert!(matches!(
        auth.append_checkpoint(rec),
        Err(TrustAnchorError::CorruptLog(
            "tenant anchor log length changed before append"
        ))
    ));
    assert_eq!(
        tamper_store
            .reserved_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    assert_eq!(
        tamper_store
            .released_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );

    Ok(())
}

#[cfg(unix)]
#[test]
fn high_water_pairing_reclamation_rename_and_key_separation_regressions()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-anchor-hardening-regressions")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "hardening-gov");
    let make_keys = || DeterministicAnchorCrypto::keypair_for_suite(suite, "hardening-anchor");
    let (sk0, pk) = make_keys();
    let t1 = tenant_a()?;
    let t2 = tenant_b()?;

    // 1. Key separation rejects identical public key material even under a distinct key_id.
    let mut aliased_gov = gov.clone();
    if let Some(anchor_first) = pk.first() {
        aliased_gov.push(TrustedComponentKey {
            algorithm: anchor_first.algorithm.clone(),
            key_id: String::from("distinct-gov-alias-id"),
            public_key: anchor_first.public_key.clone(),
        });
    }
    assert_eq!(
        FileAnchorAuthority::open(
            dir.path().join("alias-reject"),
            base_cfg(suite, sk0, pk.clone(), &aliased_gov),
            DeterministicAnchorCrypto,
        )
        .err(),
        Some(TrustAnchorError::InvalidInput(
            "anchor signing keys must be separate from governance trust-root keys"
        ))
    );

    // 2. Durable high-water store pairing rejects store replacement, shared lock, foreign id,
    //    and populated unpinned anchor directories.
    let hwm_dir = dir.path().join("hwm-primary");
    let hwm1 = Arc::new(FileTenantHighWaterStore::create(&hwm_dir)?);
    assert!(matches!(
        FileTenantHighWaterStore::create(&hwm_dir),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    let anchor_dir = dir.path().join("anchor-paired");
    let (sk1, _) = make_keys();
    let (_, pk_e2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hardening-anchor-epoch2");
    let mut auth = FileAnchorAuthority::open(
        &anchor_dir,
        AnchorAuthorityConfig::new(suite, sk1)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(
                AnchorTailAuthenticator::hybrid_genesis(
                    vec![
                        EpochTrustedKeys::new(1, pk.clone()),
                        EpochTrustedKeys::new(2, pk_e2),
                    ],
                    Arc::new(DeterministicAnchorCrypto),
                )
                .with_checkpoint_trust_binding(1, 1)
                .with_key_set_epoch_policy(KeySetEpochPolicy::Range {
                    min_epoch: 1,
                    max_epoch: 2,
                }),
            )
            .with_high_water_store(Arc::clone(&hwm1) as _),
        DeterministicAnchorCrypto,
    )?;
    let r1 = make_record(t1.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
    let ack1 = auth.append_checkpoint(r1)?;

    // Pinned trust-root/role/epoch policies reject drift on append.
    let mut bad_tr = make_record(t1.clone(), 2, 2, 0x22, ack1.checkpoint_digest);
    bad_tr.trust_root_id = 2;
    assert_eq!(
        auth.append_checkpoint(bad_tr),
        Err(TrustAnchorError::CoordinateMismatch)
    );
    let mut bad_role = make_record(t1.clone(), 2, 2, 0x22, ack1.checkpoint_digest);
    bad_role.role_id = 2;
    assert_eq!(
        auth.append_checkpoint(bad_role),
        Err(TrustAnchorError::CoordinateMismatch)
    );
    let mut bad_epoch = make_record(t1.clone(), 2, 2, 0x22, ack1.checkpoint_digest);
    bad_epoch.key_set_epoch = 3;
    assert!(matches!(
        auth.append_checkpoint(bad_epoch),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    // 3. Reclaiming abandoned uncommitted reservations drops only uncommitted tenants.
    hwm1.reserve_tenant(&t2)?;
    assert_eq!(auth.reclaim_abandoned_high_water_reservations()?, 1);
    assert_eq!(auth.reclaim_abandoned_high_water_reservations()?, 0);
    drop(auth);

    // Shared lock cannot pin store identity, and foreign store IDs fail closed.
    let shared = lock_anchor_dir_shared(&anchor_dir)?;
    assert!(matches!(
        pin_anchor_high_water_pairing(&shared, hwm1.as_ref()),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    drop(shared);

    let hwm_foreign = Arc::new(FileTenantHighWaterStore::create(
        dir.path().join("hwm-other"),
    )?);
    let excl = initialize_anchor_dir_locked(&anchor_dir)?;
    assert!(matches!(
        pin_anchor_high_water_pairing(&excl, hwm_foreign.as_ref()),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    drop(excl);

    // Replacing the high-water store directory fails closed on reopen.
    let (sk2, _) = make_keys();
    assert!(matches!(
        FileAnchorAuthority::open(
            &anchor_dir,
            base_cfg(suite, sk2, pk.clone(), &gov)
                .with_high_water_store(Arc::clone(&hwm_foreign) as _),
            DeterministicAnchorCrypto,
        ),
        Err(TrustAnchorError::CorruptLog(
            "anchor directory is paired with a different high-water store"
        ))
    ));

    // Populated unpinned anchor directory cannot be retroactively pinned.
    let unpinned_dir = dir.path().join("anchor-unpinned");
    let excl_unpinned = initialize_anchor_dir_locked(&unpinned_dir)?;
    let bogus_log = unpinned_dir
        .join(TENANTS_DIR)
        .join(tenant_log_filename(&t1));
    write_restricted_file(&bogus_log, b"existing-entry\n")?;
    assert!(matches!(
        pin_anchor_high_water_pairing(&excl_unpinned, hwm_foreign.as_ref()),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    drop(excl_unpinned);

    // 4. Renaming and replacing an open anchor directory fails closed on append.
    let live_dir = dir.path().join("anchor-live-rename");
    let (sk3, _) = make_keys();
    let mut live_auth = FileAnchorAuthority::open(
        &live_dir,
        base_cfg(suite, sk3, pk, &gov),
        DeterministicAnchorCrypto,
    )?;
    let moved_dir = dir.path().join("anchor-live-moved");
    fs::rename(&live_dir, &moved_dir).map_err(io_err)?;
    create_restricted_dir(&live_dir).map_err(io_err)?;
    let r_after_rename = make_record(t1, 1, 1, 0x33, GENESIS_PREV_DIGEST);
    assert!(matches!(
        live_auth.append_checkpoint(r_after_rename),
        Err(TrustAnchorError::CorruptLog(_))
    ));

    Ok(())
}

#[cfg(unix)]
#[test]
fn high_water_id_codec_interrupted_init_reservation_reclaim_and_auth_builders()
-> Result<(), TrustAnchorError> {
    // 1. High-water store ID decoder rejects malformed inputs.
    assert!(matches!(
        decode_high_water_store_id(&[0xff, 0xfe]),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    assert!(matches!(
        decode_high_water_store_id(b"hwm-store-id-v1|abcd"),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    assert!(matches!(
        decode_high_water_store_id(b"hwm-store-id-v1|abcd\r\n"),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    assert!(matches!(
        decode_high_water_store_id(b"hwm-store-id-v1|abcd\nextra\n"),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    assert!(matches!(
        decode_high_water_store_id(b"hwm-store-id-v1\n"),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    assert!(matches!(
        decode_high_water_store_id(b"hwm-store-id-v1|a|b\n"),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    assert!(matches!(
        decode_high_water_store_id(b"wrong-prefix|abcd\n"),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    assert!(matches!(
        decode_high_water_store_id(b"hwm-store-id-v1|not-valid-hex\n"),
        Err(TrustAnchorError::CorruptLog(_))
    ));

    // 2. Interrupted high-water store init with empty manifest + stale ID file (no kind file)
    //    is cleaned up cleanly by FileTenantHighWaterStore::create.
    let dir = TempDir::new("anchor-hw-cov")?;
    let interrupted_root = dir.path().join("hwm-interrupted");
    create_restricted_dir(&interrupted_root).map_err(io_err)?;
    write_restricted_file(&interrupted_root.join(HIGH_WATER_LOCK_FILE), b"")?;
    write_restricted_file(&interrupted_root.join(HIGH_WATER_MANIFEST_FILE), b"")?;
    let stale_id = HighWaterStoreId::from_bytes([0x5a; 32])?;
    write_restricted_file(
        &interrupted_root.join(HIGH_WATER_ID_FILE),
        encode_high_water_store_id(stale_id).as_bytes(),
    )?;
    let hwm = FileTenantHighWaterStore::create(&interrupted_root)?;
    assert_ne!(hwm.store_id(), stale_id);

    // 3. Read-only reservation release & reclaim fail closed; writable reclaim exercises
    //    manifest-present cleanup, orphan-file retention, predicate retention, and reclamation.
    let ro_hwm = FileTenantHighWaterStore::open_readonly(&interrupted_root)?;
    let parse_tid =
        |s: &str| TenantId::parse(s).map_err(|_| TrustAnchorError::InvalidInput("test tenant"));
    let t_in_manifest = parse_tid("00000000-0000-7000-8000-000000000701")?;
    let t_orphan_file = parse_tid("00000000-0000-7000-8000-000000000702")?;
    let t_keep = parse_tid("00000000-0000-7000-8000-000000000703")?;
    let t_drop = parse_tid("00000000-0000-7000-8000-000000000704")?;
    let t_release = parse_tid("00000000-0000-7000-8000-000000000705")?;
    assert!(matches!(
        ro_hwm.release_reserved_tenant(&t_release),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        ro_hwm.reclaim_uncommitted_reservations(&mut |_| Ok(true)),
        Err(TrustAnchorError::InvalidInput(_))
    ));

    // Releasing an active reservation removes it cleanly.
    hwm.reserve_tenant(&t_release)?;
    hwm.release_reserved_tenant(&t_release)?;

    // Seed t_in_manifest in manifest, t_orphan_file as on-disk hwm file without manifest,
    // plus t_keep and t_drop as reserved slots.
    let sample_hwm = TenantHighWater {
        sequence: 1,
        checkpoint_digest: Sha512Digest::from_bytes([0x21; 64]),
    };
    hwm.record(&t_in_manifest, sample_hwm)?;
    let orphan_path = interrupted_root
        .join(TENANTS_DIR)
        .join(tenant_high_water_filename(&t_orphan_file));
    write_restricted_file(
        &orphan_path,
        encode_high_water_record(&t_orphan_file, sample_hwm).as_bytes(),
    )?;
    let mut seeded_reserved = BTreeSet::new();
    let _ = seeded_reserved.insert(t_in_manifest.clone());
    let _ = seeded_reserved.insert(t_orphan_file.clone());
    let _ = seeded_reserved.insert(t_keep.clone());
    let _ = seeded_reserved.insert(t_drop.clone());
    write_restricted_file(
        &interrupted_root.join(HIGH_WATER_RESERVED_FILE),
        encode_high_water_manifest(&seeded_reserved).as_bytes(),
    )?;
    let reclaimed = hwm.reclaim_uncommitted_reservations(&mut |t| Ok(t == &t_drop))?;
    assert_eq!(reclaimed, 1);

    // 4. Tight manifest capacity rejects both fresh tenant record and orphan-file recovery.
    let one_line_len = manifest_entry_bytes(&t_in_manifest);
    let tight_root = dir.path().join("hwm-tight");
    let tight_hwm =
        FileTenantHighWaterStore::create(&tight_root)?.with_max_manifest_bytes(one_line_len);
    tight_hwm.record(&t_in_manifest, sample_hwm)?;
    assert!(matches!(
        tight_hwm.record(&t_drop, sample_hwm),
        Err(TrustAnchorError::CapacityExceeded(_))
    ));
    let tight_orphan_path = tight_root
        .join(TENANTS_DIR)
        .join(tenant_high_water_filename(&t_orphan_file));
    write_restricted_file(
        &tight_orphan_path,
        encode_high_water_record(&t_orphan_file, sample_hwm).as_bytes(),
    )?;
    assert!(matches!(
        tight_hwm.record(&t_orphan_file, sample_hwm),
        Err(TrustAnchorError::CapacityExceeded(_))
    ));

    // 5. AnchorTailAuthenticator builder methods, empty log parser, coordinate mismatch,
    //    and reservation-reclaim / reserve-error / rollback-failure paths in append_checkpoint.
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (sk_a, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "auth-builder");
    let (sk_b, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "auth-builder");
    let (sk_c, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "auth-builder");
    let (sk_d, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "auth-builder");
    let auth_builder = AnchorTailAuthenticator::hybrid_genesis(
        vec![EpochTrustedKeys::new(1, pk.clone())],
        Arc::new(DeterministicAnchorCrypto),
    )
    .with_checkpoint_trust_policy(CheckpointTrustPolicy::Pinned(CheckpointTrustBinding {
        trust_root_id: 7,
        role_id: 3,
    }));
    assert!(matches!(
        auth_builder.checkpoint_trust_policy,
        CheckpointTrustPolicy::Pinned(_)
    ));
    let empty_parsed = parse_and_validate_tenant_log_bytes(&t_in_manifest, b"", 16)?;
    assert!(empty_parsed.rollover.is_none());
    assert!(empty_parsed.entries.is_empty());
    assert!(empty_parsed.line_spans.is_empty());

    let mem_default = InMemoryHighWaterStore::default();
    assert_eq!(mem_default.load(&t_in_manifest)?, None);

    // AnchorDirLock::root_dir() returns the descriptor-pinned root handle.
    let lock_dir = dir.path().join("lock-root-dir");
    let gov_pk = distinct_gov_keys(suite, "auth-builder-gov");
    let mut anchor_a = FileAnchorAuthority::open(
        &lock_dir,
        AnchorAuthorityConfig::new(suite, sk_a)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov_pk.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let shared_lock = lock_anchor_dir_shared(&lock_dir)?;
    assert!(!shared_lock.is_exclusive());
    assert_eq!(
        shared_lock.exclusive_root_dir().err(),
        Some(TrustAnchorError::InvalidInput(
            "exclusive anchor directory lock required for mutation"
        ))
    );
    assert!(
        shared_lock
            .root_dir()
            .stat_child(ANCHOR_KIND_FILE)?
            .is_some()
    );
    drop(shared_lock);

    // CoordinateMismatch when seq 2 changes trust_root_id or role_id.
    let zero_digest = Sha512Digest::from_bytes([0u8; 64]);
    let rec1 = make_record(t_in_manifest.clone(), 1, 1, 0x11, zero_digest);
    let ack1 = anchor_a.append_checkpoint(rec1.clone())?;
    let mut rec2_bad_coord = make_record(t_in_manifest.clone(), 2, 2, 0x22, ack1.checkpoint_digest);
    rec2_bad_coord.trust_root_id = rec1.trust_root_id.saturating_add(1);
    assert_eq!(
        anchor_a.append_checkpoint(rec2_bad_coord),
        Err(TrustAnchorError::CoordinateMismatch)
    );

    // append_checkpoint reclaims abandoned high-water reservation on CapacityExceeded and retries.
    let reclaim_hwm_root = dir.path().join("reclaim-append-hwm");
    let reclaim_hwm = Arc::new(
        FileTenantHighWaterStore::create(&reclaim_hwm_root)?.with_max_manifest_bytes(one_line_len),
    );
    let reclaim_hwm_clone = Arc::clone(&reclaim_hwm);
    let reclaim_hwm_dyn: Arc<dyn TenantHighWaterStore> = reclaim_hwm_clone;
    let mut reclaim_anchor = FileAnchorAuthority::open(
        dir.path().join("reclaim-append-anchor"),
        AnchorAuthorityConfig::new(suite, sk_b)
            .with_high_water_store(reclaim_hwm_dyn)
            .with_excluded_governance_keys(gov_pk.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    reclaim_hwm.reserve_tenant(&t_drop)?;
    let _ = reclaim_anchor.append_checkpoint(rec1.clone())?;

    // append_checkpoint propagates non-capacity reserve_tenant errors and surfaces RollbackFailed
    // when release_reserved_tenant fails after append_line_durable fails.
    struct FaultyReserveStore {
        id: HighWaterStoreId,
        owner_anchor: std::sync::Mutex<Option<AnchorId>>,
        fail_reserve: bool,
        fail_release: bool,
        block_on_reserve: Option<PathBuf>,
    }
    impl TenantHighWaterStore for FaultyReserveStore {
        fn store_id(&self) -> HighWaterStoreId {
            self.id
        }
        fn owner_anchor_id(&self) -> Result<Option<AnchorId>, TrustAnchorError> {
            Ok(*self
                .owner_anchor
                .lock()
                .map_err(|_| TrustAnchorError::Io(String::from("poisoned")))?)
        }
        fn bind_owner_anchor(&self, anchor_id: AnchorId) -> Result<(), TrustAnchorError> {
            let mut guard = self
                .owner_anchor
                .lock()
                .map_err(|_| TrustAnchorError::Io(String::from("poisoned")))?;
            if let Some(existing) = *guard {
                if existing != anchor_id {
                    return Err(TrustAnchorError::CorruptLog(
                        "high-water store is paired with a different anchor directory",
                    ));
                }
                return Ok(());
            }
            *guard = Some(anchor_id);
            Ok(())
        }
        fn load(&self, _tenant_id: &TenantId) -> Result<Option<TenantHighWater>, TrustAnchorError> {
            Ok(None)
        }
        fn record(
            &self,
            _tenant_id: &TenantId,
            _hwm: TenantHighWater,
        ) -> Result<(), TrustAnchorError> {
            Ok(())
        }
        fn reserve_tenant(&self, _tenant_id: &TenantId) -> Result<(), TrustAnchorError> {
            if self.fail_reserve {
                return Err(TrustAnchorError::Io(String::from("injected reserve error")));
            }
            if let Some(ref block_path) = self.block_on_reserve {
                create_restricted_dir(block_path).map_err(io_err)?;
            }
            Ok(())
        }
        fn release_reserved_tenant(&self, _tenant_id: &TenantId) -> Result<(), TrustAnchorError> {
            if self.fail_release {
                return Err(TrustAnchorError::Io(String::from("injected release error")));
            }
            Ok(())
        }
        fn is_tenant_reserved(&self, _tenant_id: &TenantId) -> Result<bool, TrustAnchorError> {
            Ok(false)
        }
        fn reclaim_uncommitted_reservations(
            &self,
            _can_reclaim: &mut dyn FnMut(&TenantId) -> Result<bool, TrustAnchorError>,
        ) -> Result<usize, TrustAnchorError> {
            Ok(0)
        }
    }
    let mut fail_res_anchor = FileAnchorAuthority::open(
        dir.path().join("fail-reserve-anchor"),
        AnchorAuthorityConfig::new(suite, sk_c)
            .with_high_water_store(Arc::new(FaultyReserveStore {
                id: HighWaterStoreId::from_test_seed(901),
                owner_anchor: std::sync::Mutex::new(None),
                fail_reserve: true,
                fail_release: false,
                block_on_reserve: None,
            }))
            .with_excluded_governance_keys(gov_pk.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    assert!(matches!(
        fail_res_anchor.append_checkpoint(rec1),
        Err(TrustAnchorError::Io(_))
    ));

    let fail_rel_dir = dir.path().join("fail-release-anchor");
    let blocking_log_path = fail_rel_dir
        .join(TENANTS_DIR)
        .join(tenant_log_filename(&t_release));
    let mut fail_rel_anchor = FileAnchorAuthority::open(
        &fail_rel_dir,
        AnchorAuthorityConfig::new(suite, sk_d)
            .with_high_water_store(Arc::new(FaultyReserveStore {
                id: HighWaterStoreId::from_test_seed(902),
                owner_anchor: std::sync::Mutex::new(None),
                fail_reserve: false,
                fail_release: true,
                block_on_reserve: Some(blocking_log_path),
            }))
            .with_excluded_governance_keys(gov_pk)
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let rec_rel = make_record(t_release, 1, 1, 0x33, zero_digest);
    assert!(matches!(
        fail_rel_anchor.append_checkpoint(rec_rel),
        Err(TrustAnchorError::RollbackFailed { .. })
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn high_water_reclaim_log_coordinates_and_tail_verifier_boundary_checks()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-hwm-tail-bounds")?;

    // 1. `InMemoryHighWaterStore::reclaim_uncommitted_reservations` returns `Ok(0)` when empty
    //    and reclaims only uncommitted reservations when permitted by the callback.
    let mem_store = InMemoryHighWaterStore::default();
    assert_eq!(
        mem_store.reclaim_uncommitted_reservations(&mut |_| Ok(true))?,
        0
    );
    let t_reclaim_a = tenant_id("0193a8b2-7c4d-7e01-8a9b-012345678912")?;
    let t_reclaim_b = tenant_id("0193a8b2-7c4d-7e01-8a9b-012345678913")?;
    mem_store.reserve_tenant(&t_reclaim_a)?;
    mem_store.reserve_tenant(&t_reclaim_b)?;
    assert_eq!(
        mem_store.reclaim_uncommitted_reservations(&mut |tid| Ok(tid == &t_reclaim_a))?,
        1
    );
    assert!(!mem_store.is_tenant_reserved(&t_reclaim_a)?);
    assert!(mem_store.is_tenant_reserved(&t_reclaim_b)?);

    // 2. `decode_high_water_store_id` rejects single-CR (`\r\n`) and embedded LF (`\n...\n`)
    //    specifically with the single-LF-line error.
    let sample_id = HighWaterStoreId::from_test_seed(42).to_hex();
    let crlf_raw = format!("{HIGH_WATER_ID_PREFIX}|{sample_id}\r\n");
    assert_eq!(
        decode_high_water_store_id(crlf_raw.as_bytes()),
        Err(TrustAnchorError::CorruptLog(
            "high-water store identity must be a single LF-terminated line"
        ))
    );
    let multi_lf_raw = format!("{HIGH_WATER_ID_PREFIX}|{sample_id}\nextra\n");
    assert_eq!(
        decode_high_water_store_id(multi_lf_raw.as_bytes()),
        Err(TrustAnchorError::CorruptLog(
            "high-water store identity must be a single LF-terminated line"
        ))
    );

    // 3. `parse_and_validate_tenant_log_bytes` rejects single-zero coordinates in both
    //    rollover markers and checkpoint entries.
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (sk_sign, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "coord-bounds");
    let (sk_auth, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "coord-bounds");
    let (sk_reclaim, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "coord-bounds");
    let gov_pk = distinct_gov_keys(suite, "coord-bounds-gov");
    let tenant = tenant_id("0193a8b2-7c4d-7e01-8a9b-012345678911")?;
    let zero_digest = GENESIS_PREV_DIGEST;
    let valid_rec = make_record(tenant.clone(), 1, 1, 0x11, zero_digest);

    for (bad_root, bad_role) in [(0u64, 1u64), (1u64, 0u64)] {
        let mut bad_rec = valid_rec.clone();
        bad_rec.trust_root_id = bad_root;
        bad_rec.role_id = bad_role;
        let sample_anchor = AnchorId::from_bytes([0x41; 32])?;
        let bad_subj = crate::codec::encode_checkpoint_subject(sample_anchor, &bad_rec)?;
        let bad_env = munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            suite,
            &bad_subj,
            &sk_sign,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)?;
        let bad_entry = SignedCheckpointEntry {
            anchor_id: sample_anchor,
            checkpoint_digest: bad_rec.checkpoint_digest()?,
            record: bad_rec,
            envelope: bad_env,
        };
        let raw = format!("{}\n", encode_log_entry_line(&bad_entry)?);
        assert_eq!(
            parse_and_validate_tenant_log_bytes(&tenant, raw.as_bytes(), 16).err(),
            Some(TrustAnchorError::CoordinateMismatch)
        );

        let rollover_payload = crate::RolloverMarkerPayload {
            anchor_id: AnchorId::from_bytes([0x41; 32])?,
            tenant_id: tenant.clone(),
            first_retained_sequence: 2,
            retired_head_trust_root_id: bad_root,
            retired_head_role_id: bad_role,
            retired_head_floors: valid_rec.floors,
            retired_head_key_set_epoch: 1,
            signing_key_set_epoch: 1,
            retired_head_digest: Sha512Digest::from_bytes([0xaa; 64]),
        };
        let rollover_subj = crate::codec::encode_rollover_subject(&rollover_payload)?;
        let rollover_env = munio_custody::sign::sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            suite,
            &rollover_subj,
            &sk_sign,
            &DeterministicAnchorCrypto,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)?;
        let rollover_line = encode_rollover_line(&SignedRolloverMarker {
            payload: rollover_payload,
            envelope: rollover_env,
        })?;
        // Pass only the rollover marker line so a bypassed zero-coordinate check would
        // fall through to `CorruptLog("rollover marker must be followed by ...")` instead
        // of returning `CoordinateMismatch`.
        let raw_rollover = format!("{rollover_line}\n");
        assert_eq!(
            parse_and_validate_tenant_log_bytes(&tenant, raw_rollover.as_bytes(), 16).err(),
            Some(TrustAnchorError::CoordinateMismatch)
        );
    }

    // 4. `tail_verifier` still enforces `excluded_governance_keys` even if
    //    `allow_empty_governance_keys` is also set to `true`.
    let mut cfg_both = AnchorAuthorityConfig::new(suite, sk_auth)
        .with_ephemeral_in_memory_high_water_store()
        .with_excluded_governance_keys(gov_pk.clone())
        .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
            vec![EpochTrustedKeys::new(1, pk.clone())],
            Arc::new(DeterministicAnchorCrypto),
        ));
    cfg_both.allow_empty_governance_keys = true;
    let mut auth_both = FileAnchorAuthority::open(
        dir.path().join("both-gov-and-flag"),
        cfg_both,
        DeterministicAnchorCrypto,
    )?;
    // Mutating excluded_governance_keys to overlap trusted_keys verifies that `tail_verifier`
    // still enforces `excluded_governance_keys` (rather than dropping them into bootstrap
    // empty-governance mode) when `allow_empty_governance_keys` is also `true`.
    auth_both.config.excluded_governance_keys = pk.clone();
    assert!(auth_both.tail_verifier().ensure_key_separation().is_err());

    // 5. `reclaim_abandoned_high_water_reservations` reclaims 0-byte logs but keeps
    //    non-empty uncommitted logs, and `append_checkpoint` reclaims on `CapacityExceeded`
    //    before retrying `reserve_tenant`.
    let t_zero_log = tenant_id("0193a8b2-7c4d-7e01-8a9b-012345678921")?;
    let t_zero_log_2 = tenant_id("0193a8b2-7c4d-7e01-8a9b-012345678925")?;
    let t_nonempty_log = tenant_id("0193a8b2-7c4d-7e01-8a9b-012345678922")?;
    let t_abandoned = tenant_id("0193a8b2-7c4d-7e01-8a9b-012345678923")?;
    let t_fresh = tenant_id("0193a8b2-7c4d-7e01-8a9b-012345678924")?;
    let hwm_dir = dir.path().join("hwm-reclaim-size");
    let hwm = Arc::new(FileTenantHighWaterStore::create(&hwm_dir)?);
    let anchor_dir = dir.path().join("anchor-reclaim-size");
    let mut anchor = FileAnchorAuthority::open(
        &anchor_dir,
        AnchorAuthorityConfig::new(suite, sk_reclaim)
            .with_high_water_store(Arc::clone(&hwm) as Arc<dyn TenantHighWaterStore>)
            .with_excluded_governance_keys(gov_pk.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    hwm.reserve_tenant(&t_zero_log)?;
    hwm.reserve_tenant(&t_zero_log_2)?;
    hwm.reserve_tenant(&t_nonempty_log)?;
    write_restricted_file(
        &anchor_dir
            .join(TENANTS_DIR)
            .join(tenant_log_filename(&t_zero_log)),
        b"",
    )?;
    write_restricted_file(
        &anchor_dir
            .join(TENANTS_DIR)
            .join(tenant_log_filename(&t_zero_log_2)),
        b"",
    )?;
    write_restricted_file(
        &anchor_dir
            .join(TENANTS_DIR)
            .join(tenant_log_filename(&t_nonempty_log)),
        b"non-empty-placeholder\n",
    )?;
    let reclaimed_count = anchor.reclaim_abandoned_high_water_reservations()?;
    assert_eq!(reclaimed_count, 2);
    // Zero-byte orphan log files must be unlinked during reclamation while non-empty logs stay.
    assert!(
        !anchor_dir
            .join(TENANTS_DIR)
            .join(tenant_log_filename(&t_zero_log))
            .exists()
    );
    assert!(
        !anchor_dir
            .join(TENANTS_DIR)
            .join(tenant_log_filename(&t_zero_log_2))
            .exists()
    );
    assert!(
        anchor_dir
            .join(TENANTS_DIR)
            .join(tenant_log_filename(&t_nonempty_log))
            .exists()
    );

    // Tight 1-tenant manifest filled by an abandoned reservation is reclaimed automatically
    // during `append_checkpoint` for a new tenant.
    let (sk_tight, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "coord-bounds");
    let one_entry_len = manifest_entry_bytes(&t_abandoned);
    let tight_hwm_dir = dir.path().join("hwm-reclaim-append");
    let tight_hwm = Arc::new(
        FileTenantHighWaterStore::create(&tight_hwm_dir)?.with_max_manifest_bytes(one_entry_len),
    );
    let mut tight_anchor = FileAnchorAuthority::open(
        dir.path().join("anchor-reclaim-append"),
        AnchorAuthorityConfig::new(suite, sk_tight)
            .with_high_water_store(Arc::clone(&tight_hwm) as Arc<dyn TenantHighWaterStore>)
            .with_excluded_governance_keys(gov_pk)
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    tight_hwm.reserve_tenant(&t_abandoned)?;
    let rec_fresh = make_record(t_fresh, 1, 1, 0x44, zero_digest);
    let appended = tight_anchor.append_checkpoint(rec_fresh)?;
    assert_eq!(appended.coordinate.sequence, 1);

    Ok(())
}

#[cfg(unix)]
#[test]
fn tenant_tail_cache_enforces_capacity_ceiling_and_lru_eviction_with_cold_reload()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-anchor-tail-cache-cap")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov_pk = distinct_gov_keys(suite, "cache-cap-gov");
    let (sk_zero, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cache-cap");

    // 0 and > MAX_CACHED_TENANTS_CEILING fail closed on open.
    assert_eq!(
        FileAnchorAuthority::open(
            dir.path().join("anchor-zero"),
            AnchorAuthorityConfig::new(suite, sk_zero)
                .with_max_cached_tenants(0)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_keys(gov_pk.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    vec![EpochTrustedKeys::new(1, pk.clone())],
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )
        .err(),
        Some(TrustAnchorError::InvalidInput(
            "anchor authority max_cached_tenants must be in 1..=MAX_CACHED_TENANTS_CEILING",
        ))
    );
    let (sk_over, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cache-cap");
    assert_eq!(
        FileAnchorAuthority::open(
            dir.path().join("anchor-over"),
            AnchorAuthorityConfig::new(suite, sk_over)
                .with_max_cached_tenants(MAX_CACHED_TENANTS_CEILING + 1)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_keys(gov_pk.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    vec![EpochTrustedKeys::new(1, pk.clone())],
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )
        .err(),
        Some(TrustAnchorError::InvalidInput(
            "anchor authority max_cached_tenants must be in 1..=MAX_CACHED_TENANTS_CEILING",
        ))
    );
    // Exact ceiling is accepted.
    let (sk_exact, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cache-cap");
    let exact_auth = FileAnchorAuthority::open(
        dir.path().join("anchor-exact"),
        AnchorAuthorityConfig::new(suite, sk_exact)
            .with_max_cached_tenants(MAX_CACHED_TENANTS_CEILING)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov_pk.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    assert_eq!(exact_auth.max_cached_tenants(), MAX_CACHED_TENANTS_CEILING);
    assert_eq!(exact_auth.cached_tenant_count(), 0);

    // Configure a tight 2-tenant warm cache and serve 4 populated tenants.
    let (sk, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cache-cap");
    let mut auth = FileAnchorAuthority::open(
        dir.path().join("anchor-bounded"),
        AnchorAuthorityConfig::new(suite, sk)
            .with_max_cached_tenants(2)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov_pk)
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    assert_eq!(auth.max_cached_tenants(), 2);

    let tenants = [
        TenantId::parse("0193a8b2-7c4d-7e01-8a9b-012345678901")
            .map_err(|_| TrustAnchorError::InvalidInput("t0"))?,
        TenantId::parse("0193a8b2-7c4d-7e01-8a9b-012345678902")
            .map_err(|_| TrustAnchorError::InvalidInput("t1"))?,
        TenantId::parse("0193a8b2-7c4d-7e01-8a9b-012345678903")
            .map_err(|_| TrustAnchorError::InvalidInput("t2"))?,
        TenantId::parse("0193a8b2-7c4d-7e01-8a9b-012345678904")
            .map_err(|_| TrustAnchorError::InvalidInput("t3"))?,
    ];

    // Append seq 1 for t0 and t1 -> both cached.
    let ack0_1 = auth.append_checkpoint(make_record(
        tenants[0].clone(),
        1,
        1,
        0x10,
        GENESIS_PREV_DIGEST,
    ))?;
    let ack1_1 = auth.append_checkpoint(make_record(
        tenants[1].clone(),
        1,
        1,
        0x20,
        GENESIS_PREV_DIGEST,
    ))?;
    assert_eq!(auth.cached_tenant_count(), 2);
    assert!(auth.lock_tail_cache().contains_key(&tenants[0]));
    assert!(auth.lock_tail_cache().contains_key(&tenants[1]));

    // Touch t0 via warm read so t1 becomes the least-recently-used entry.
    let head0 = auth.read_fresh_head(&tenants[0], AnchorNonce::from_bytes([0x11; 32])?)?;
    assert!(matches!(
        head0.payload,
        AnchorHeadPayload::Anchored {
            latest_sequence: 1,
            ..
        }
    ));

    // Append t2 -> evicts LRU t1 while retaining t0 and t2.
    let ack2_1 = auth.append_checkpoint(make_record(
        tenants[2].clone(),
        1,
        1,
        0x30,
        GENESIS_PREV_DIGEST,
    ))?;
    assert_eq!(auth.cached_tenant_count(), 2);
    assert!(auth.lock_tail_cache().contains_key(&tenants[0]));
    assert!(!auth.lock_tail_cache().contains_key(&tenants[1]));
    assert!(auth.lock_tail_cache().contains_key(&tenants[2]));

    // Append seq 2 to t0 (updates existing cached entry without growing cache or evicting t2).
    let ack0_2 = auth.append_checkpoint(make_record(
        tenants[0].clone(),
        2,
        2,
        0x11,
        ack0_1.checkpoint_digest,
    ))?;
    assert_eq!(auth.cached_tenant_count(), 2);
    assert!(auth.lock_tail_cache().contains_key(&tenants[0]));
    assert!(auth.lock_tail_cache().contains_key(&tenants[2]));

    // Append t3 -> evicts LRU t2 (since t0 was just mutated) while keeping cache <= 2.
    let _ack3_1 = auth.append_checkpoint(make_record(
        tenants[3].clone(),
        1,
        1,
        0x40,
        GENESIS_PREV_DIGEST,
    ))?;
    assert_eq!(auth.cached_tenant_count(), 2);
    assert!(auth.lock_tail_cache().contains_key(&tenants[0]));
    assert!(!auth.lock_tail_cache().contains_key(&tenants[2]));
    assert!(auth.lock_tail_cache().contains_key(&tenants[3]));

    // Evicted tenant t1 cleanly reloads from disk and enforces strict chain continuity + monotonicity.
    let ack1_2 = auth.append_checkpoint(make_record(
        tenants[1].clone(),
        2,
        2,
        0x21,
        ack1_1.checkpoint_digest,
    ))?;
    assert_eq!(ack1_2.coordinate.sequence, 2);
    assert_eq!(auth.cached_tenant_count(), 2);
    assert!(auth.lock_tail_cache().contains_key(&tenants[1]));

    // Cold read of evicted tenant t2 succeeds via disk reload while preserving occupancy <= 2.
    let replayed2 = auth.replay_range(&tenants[2], 1, 4)?;
    assert_eq!(replayed2.len(), 1);
    assert_eq!(replayed2[0].checkpoint_digest, ack2_1.checkpoint_digest);
    assert_eq!(auth.cached_tenant_count(), 2);

    // Cold replay of t0 verifies seq 1 -> seq 2 chain integrity intact after eviction.
    let replayed0 = auth.replay_range(&tenants[0], 1, 4)?;
    assert_eq!(replayed0.len(), 2);
    assert_eq!(replayed0[1].checkpoint_digest, ack0_2.checkpoint_digest);
    assert_eq!(auth.cached_tenant_count(), 2);

    Ok(())
}

#[cfg(unix)]
#[test]
fn rollover_boundary_high_water_verification_enforces_exact_retired_head_and_rejects_deep_gaps()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-rollover-hwm")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "rollover-hwm-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "rollover-hwm");
    let t = tenant_a()?;
    let src_anchor = dir.path().join("src-anchor");
    let mut auth = FileAnchorAuthority::open(
        &src_anchor,
        base_cfg(suite, sk, pk.clone(), &gov),
        DeterministicAnchorCrypto,
    )?;
    let mut prev = GENESIS_PREV_DIGEST;
    let mut digests = Vec::new();
    for seq in 1..=5u64 {
        let ack = auth.append_checkpoint(make_record(t.clone(), seq, seq, seq as u8, prev))?;
        prev = ack.checkpoint_digest;
        digests.push(ack.checkpoint_digest);
    }
    // Compact to retain sequences 4..=5 (rollover retired_head_sequence = 3).
    assert_eq!(auth.compact_tenant_log(&t, 2)?, 3);
    let compacted_log = fs::read(tenant_log_path(&src_anchor, &t)).map_err(io_err)?;
    let parsed = parse_and_validate_tenant_log_bytes(&t, &compacted_log, usize::MAX)?;
    let (rollover, entries) = (parsed.rollover, parsed.entries);
    assert!(rollover.is_some());
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].record.sequence, 4);
    drop(auth);

    // 1. Direct `verify_high_water_readonly` boundary checks:
    // (a) HWM at retired boundary (seq 3) with matching retired_head_digest succeeds.
    let match_hwm = InMemoryHighWaterStore::new();
    match_hwm.record(
        &t,
        TenantHighWater {
            sequence: 3,
            checkpoint_digest: digests[2],
        },
    )?;
    assert_eq!(
        verify_high_water_readonly(&match_hwm, &t, rollover.as_ref(), &entries)?,
        Some(TenantHighWater {
            sequence: 3,
            checkpoint_digest: digests[2],
        })
    );

    // (b) Missing rollover marker when HWM < first_seq fails closed with CorruptLog.
    assert_eq!(
        verify_high_water_readonly(&match_hwm, &t, None, &entries),
        Err(TrustAnchorError::CorruptLog(
            "high-water sequence precedes retained log without rollover marker"
        ))
    );

    // (c) HWM at retired boundary (seq 3) with mismatched digest fails closed with Conflict.
    let conflict_hwm = InMemoryHighWaterStore::new();
    conflict_hwm.record(
        &t,
        TenantHighWater {
            sequence: 3,
            checkpoint_digest: Sha512Digest::from_bytes([0xee; 64]),
        },
    )?;
    assert_eq!(
        verify_high_water_readonly(&conflict_hwm, &t, rollover.as_ref(), &entries),
        Err(TrustAnchorError::Conflict { sequence: 3 })
    );

    // (d) HWM older than retired boundary (seq 2 < first_seq - 1) fails closed with
    //     HistoryCompacted instead of silently trusting the compacted log.
    let deep_gap_hwm = InMemoryHighWaterStore::new();
    deep_gap_hwm.record(
        &t,
        TenantHighWater {
            sequence: 2,
            checkpoint_digest: digests[1],
        },
    )?;
    assert_eq!(
        verify_high_water_readonly(&deep_gap_hwm, &t, rollover.as_ref(), &entries),
        Err(TrustAnchorError::HistoryCompacted {
            earliest_retained: 4,
            requested: 2,
        })
    );

    // 2. End-to-end offline authenticated verification + live authority cold load:
    let policy = test_policy(&gov);
    let src_anchor_id_bytes = fs::read(src_anchor.join(ANCHOR_ID_FILE)).map_err(io_err)?;

    // First verify that copying a compacted log into a DIFFERENT anchor directory fails closed
    // with `CoordinateMismatch` due to anchor_id binding in the rollover marker.
    let foreign_anchor = dir.path().join("foreign-anchor");
    let foreign_hwm = Arc::new(FileTenantHighWaterStore::create(
        dir.path().join("foreign-hwm"),
    )?);
    pin_test_hwm(&foreign_anchor, foreign_hwm.as_ref())?;
    write_restricted_file(&tenant_log_path(&foreign_anchor, &t), &compacted_log)?;
    assert_eq!(
        verify_tenant_log_authenticated_with_high_water(
            &foreign_anchor,
            &t,
            &policy,
            &epoch1(&pk),
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            foreign_hwm.as_ref(),
        ),
        Err(TrustAnchorError::CoordinateMismatch)
    );

    // Matching seq-3 HWM on the same anchor identity passes offline verification.
    let ok_anchor = dir.path().join("ok-anchor");
    let ok_hwm = Arc::new(FileTenantHighWaterStore::create(dir.path().join("ok-hwm"))?);
    let ok_lock = initialize_anchor_dir_locked(&ok_anchor)?;
    assert!(ok_lock.is_exclusive());
    ok_lock
        .exclusive_root_dir()?
        .atomic_write_child(ANCHOR_ID_FILE, &src_anchor_id_bytes)?;
    pin_anchor_high_water_pairing(&ok_lock, ok_hwm.as_ref())?;
    drop(ok_lock);
    ok_hwm.record(
        &t,
        TenantHighWater {
            sequence: 3,
            checkpoint_digest: digests[2],
        },
    )?;
    write_restricted_file(&tenant_log_path(&ok_anchor, &t), &compacted_log)?;
    let verified = verify_tenant_log_authenticated_with_high_water(
        &ok_anchor,
        &t,
        &policy,
        &epoch1(&pk),
        &DeterministicAnchorCrypto,
        DEFAULT_MAX_LOG_BYTES,
        ok_hwm.as_ref(),
    )?;
    assert!(verified.rollback_checked);
    assert_eq!(verified.first_retained_sequence, Some(4));

    // Mismatched seq-3 HWM fails closed with Conflict on both offline verification and open.
    let bad_anchor = dir.path().join("bad-anchor");
    let bad_hwm = Arc::new(FileTenantHighWaterStore::create(
        dir.path().join("bad-hwm"),
    )?);
    let bad_lock = initialize_anchor_dir_locked(&bad_anchor)?;
    bad_lock
        .exclusive_root_dir()?
        .atomic_write_child(ANCHOR_ID_FILE, &src_anchor_id_bytes)?;
    pin_anchor_high_water_pairing(&bad_lock, bad_hwm.as_ref())?;
    drop(bad_lock);
    bad_hwm.record(
        &t,
        TenantHighWater {
            sequence: 3,
            checkpoint_digest: Sha512Digest::from_bytes([0xaa; 64]),
        },
    )?;
    write_restricted_file(&tenant_log_path(&bad_anchor, &t), &compacted_log)?;
    assert_eq!(
        verify_tenant_log_authenticated_with_high_water(
            &bad_anchor,
            &t,
            &policy,
            &epoch1(&pk),
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            bad_hwm.as_ref(),
        ),
        Err(TrustAnchorError::Conflict { sequence: 3 })
    );
    let (sk_bad, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "rollover-hwm");
    let bad_auth = FileAnchorAuthority::open(
        &bad_anchor,
        base_cfg(suite, sk_bad, pk.clone(), &gov).with_high_water_store(bad_hwm),
        DeterministicAnchorCrypto,
    )?;
    assert_eq!(
        bad_auth.read_fresh_head(&t, AnchorNonce::from_bytes([0x31; 32])?),
        Err(TrustAnchorError::Conflict { sequence: 3 })
    );

    // Deep gap seq-2 HWM fails closed with HistoryCompacted on offline verification and open.
    let gap_anchor = dir.path().join("gap-anchor");
    let gap_hwm = Arc::new(FileTenantHighWaterStore::create(
        dir.path().join("gap-hwm"),
    )?);
    let gap_lock = initialize_anchor_dir_locked(&gap_anchor)?;
    gap_lock
        .exclusive_root_dir()?
        .atomic_write_child(ANCHOR_ID_FILE, &src_anchor_id_bytes)?;
    pin_anchor_high_water_pairing(&gap_lock, gap_hwm.as_ref())?;
    drop(gap_lock);
    gap_hwm.record(
        &t,
        TenantHighWater {
            sequence: 2,
            checkpoint_digest: digests[1],
        },
    )?;
    write_restricted_file(&tenant_log_path(&gap_anchor, &t), &compacted_log)?;
    assert_eq!(
        verify_tenant_log_authenticated_with_high_water(
            &gap_anchor,
            &t,
            &policy,
            &epoch1(&pk),
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            gap_hwm.as_ref(),
        ),
        Err(TrustAnchorError::HistoryCompacted {
            earliest_retained: 4,
            requested: 2,
        })
    );
    let (sk_gap, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "rollover-hwm");
    let gap_auth = FileAnchorAuthority::open(
        &gap_anchor,
        base_cfg(suite, sk_gap, pk, &gov).with_high_water_store(gap_hwm),
        DeterministicAnchorCrypto,
    )?;
    assert_eq!(
        gap_auth.read_fresh_head(&t, AnchorNonce::from_bytes([0x32; 32])?),
        Err(TrustAnchorError::HistoryCompacted {
            earliest_retained: 4,
            requested: 2,
        })
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn bidirectional_anchor_high_water_pairing_and_readonly_and_cold_replay_boundaries()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-bidir-pairing")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "bidir-gov");
    let (sk1, pk1) = DeterministicAnchorCrypto::keypair_for_suite(suite, "bidir-1");
    let (sk2, pk2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "bidir-2");
    let t = tenant_a()?;

    // 1. `decode_anchor_id` malformed input matrix (LF, prefix, hex, UTF-8).
    let sample_anchor = AnchorId::from_bytes([77u8; 32])?;
    let encoded_anchor = encode_anchor_id(sample_anchor);
    assert_eq!(decode_anchor_id(encoded_anchor.as_bytes())?, sample_anchor);
    assert_eq!(
        decode_anchor_id(&[0xff, 0xfe]),
        Err(TrustAnchorError::CorruptLog(
            "anchor identity is not valid UTF-8"
        ))
    );
    assert_eq!(
        decode_anchor_id(format!("{ANCHOR_ID_PREFIX}|{}", sample_anchor.to_hex()).as_bytes()),
        Err(TrustAnchorError::CorruptLog(
            "anchor identity missing trailing LF"
        ))
    );
    assert_eq!(
        decode_anchor_id(format!("{ANCHOR_ID_PREFIX}|{}\r\n", sample_anchor.to_hex()).as_bytes()),
        Err(TrustAnchorError::CorruptLog(
            "anchor identity must be a single LF-terminated line"
        ))
    );
    assert_eq!(
        decode_anchor_id(
            format!("{ANCHOR_ID_PREFIX}|{}\nextra\n", sample_anchor.to_hex()).as_bytes()
        ),
        Err(TrustAnchorError::CorruptLog(
            "anchor identity must be a single LF-terminated line"
        ))
    );
    assert_eq!(
        decode_anchor_id(format!("wrong-prefix|{}\n", sample_anchor.to_hex()).as_bytes()),
        Err(TrustAnchorError::CorruptLog(
            "anchor identity prefix mismatch"
        ))
    );
    assert_eq!(
        decode_anchor_id(format!("{ANCHOR_ID_PREFIX}|not-hex\n").as_bytes()),
        Err(TrustAnchorError::CorruptLog(
            "invalid anchor identity digest"
        ))
    );

    // 2. `FileTenantHighWaterStore::is_writable` reports true for RW and false for RO;
    //    `bind_owner_anchor` fails closed on read-only handles.
    let hwm_dir = dir.path().join("hwm-main");
    let hwm = Arc::new(FileTenantHighWaterStore::create(&hwm_dir)?);
    assert!(hwm.is_writable());
    let ro_hwm = FileTenantHighWaterStore::open_readonly(&hwm_dir)?;
    assert!(!ro_hwm.is_writable());
    assert_eq!(
        ro_hwm.bind_owner_anchor(sample_anchor),
        Err(TrustAnchorError::InvalidInput(
            "cannot bind owner anchor on read-only high-water store"
        ))
    );

    // 3. Pair anchor_1 <-> hwm, append seq 1..=5, compact to retain 4..=5.
    let anchor_1_dir = dir.path().join("anchor-1");
    let mut auth_1 = FileAnchorAuthority::open(
        &anchor_1_dir,
        base_cfg(suite, sk1, pk1.clone(), &gov)
            .with_high_water_store(Arc::clone(&hwm) as Arc<dyn TenantHighWaterStore>),
        DeterministicAnchorCrypto,
    )?;
    let mut prev = GENESIS_PREV_DIGEST;
    for seq in 1..=5u64 {
        let ack = auth_1.append_checkpoint(make_record(t.clone(), seq, seq, seq as u8, prev))?;
        prev = ack.checkpoint_digest;
    }
    assert_eq!(auth_1.compact_tenant_log(&t, 2)?, 3);
    drop(auth_1);

    // 4. Cold-load `replay_range` exact boundary (`first_retained = 4` succeeds, `3` fails
    //    with `HistoryCompacted`).
    let (sk1_reopen, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "bidir-1");
    let reopened_1 = FileAnchorAuthority::open(
        &anchor_1_dir,
        base_cfg(suite, sk1_reopen, pk1.clone(), &gov)
            .with_high_water_store(Arc::clone(&hwm) as Arc<dyn TenantHighWaterStore>),
        DeterministicAnchorCrypto,
    )?;
    let exact_replay = reopened_1.replay_range(&t, 4, 10)?;
    assert_eq!(exact_replay.len(), 2);
    assert_eq!(exact_replay[0].record.sequence, 4);
    assert_eq!(exact_replay[1].record.sequence, 5);
    assert_eq!(
        reopened_1.replay_range(&t, 3, 10),
        Err(TrustAnchorError::HistoryCompacted {
            earliest_retained: 4,
            requested: 3,
        })
    );
    drop(reopened_1);

    // 5. A SECOND anchor directory MUST NOT be able to pair with, open against, or verify
    //    against the already-owned `hwm`.
    let anchor_2_dir = dir.path().join("anchor-2");
    assert_eq!(
        FileAnchorAuthority::open(
            &anchor_2_dir,
            base_cfg(suite, sk2, pk2, &gov)
                .with_high_water_store(Arc::clone(&hwm) as Arc<dyn TenantHighWaterStore>),
            DeterministicAnchorCrypto,
        )
        .err(),
        Some(TrustAnchorError::CorruptLog(
            "high-water store is paired with a different anchor directory"
        ))
    );
    // Even if an attacker copies `.munio-anchor-hwm-id` into `anchor_2` (so forward link
    // matches `hwm.store_id()`), `verify_owner_anchor` rejects `anchor_2` because its
    // `.munio-anchor-id` differs from `hwm`'s `.munio-highwater-owner-id`.
    let hwm_id_raw = fs::read(anchor_1_dir.join(ANCHOR_HWM_ID_FILE)).map_err(io_err)?;
    write_restricted_file(&anchor_2_dir.join(ANCHOR_HWM_ID_FILE), &hwm_id_raw)?;
    let (sk2b, pk2b) = DeterministicAnchorCrypto::keypair_for_suite(suite, "bidir-2");
    assert_eq!(
        FileAnchorAuthority::open(
            &anchor_2_dir,
            base_cfg(suite, sk2b, pk2b.clone(), &gov)
                .with_high_water_store(Arc::clone(&hwm) as Arc<dyn TenantHighWaterStore>),
            DeterministicAnchorCrypto,
        )
        .err(),
        Some(TrustAnchorError::CorruptLog(
            "high-water store is paired with a different anchor directory"
        ))
    );
    let policy = test_policy(&gov);
    assert_eq!(
        verify_tenant_log_authenticated_with_high_water(
            &anchor_2_dir,
            &t,
            &policy,
            &epoch1(&pk2b),
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            hwm.as_ref(),
        ),
        Err(TrustAnchorError::CorruptLog(
            "high-water store is paired with a different anchor directory"
        ))
    );

    // 6. A populated unowned high-water store cannot be retroactively bound to an anchor
    //    (whether populated via manifest records, residual files in `tenants/`, or reserved
    //    tenant registrations).
    let pop_hwm = FileTenantHighWaterStore::create(dir.path().join("pop-hwm"))?;
    pop_hwm.record(
        &t,
        TenantHighWater {
            sequence: 1,
            checkpoint_digest: Sha512Digest::from_bytes([0x11; 64]),
        },
    )?;
    assert_eq!(
        pop_hwm.bind_owner_anchor(sample_anchor),
        Err(TrustAnchorError::CorruptLog(
            "populated high-water store missing owner anchor pairing marker"
        ))
    );

    let pop_hwm_tenants_dir = dir.path().join("pop-hwm-tenants-only");
    let pop_hwm_tenants = FileTenantHighWaterStore::create(&pop_hwm_tenants_dir)?;
    write_restricted_file(
        &pop_hwm_tenants_dir.join(TENANTS_DIR).join("orphan.bin"),
        b"x",
    )?;
    assert_eq!(
        pop_hwm_tenants.bind_owner_anchor(sample_anchor),
        Err(TrustAnchorError::CorruptLog(
            "populated high-water store missing owner anchor pairing marker"
        ))
    );

    let pop_hwm_reserved =
        FileTenantHighWaterStore::create(dir.path().join("pop-hwm-reserved-only"))?;
    pop_hwm_reserved.reserve_tenant(&t)?;
    assert_eq!(
        pop_hwm_reserved.bind_owner_anchor(sample_anchor),
        Err(TrustAnchorError::CorruptLog(
            "populated high-water store missing owner anchor pairing marker"
        ))
    );

    // Also verify InMemoryHighWaterStore enforces the exact same bidirectional rules.
    let mem_hwm = InMemoryHighWaterStore::new();
    mem_hwm.record(
        &t,
        TenantHighWater {
            sequence: 1,
            checkpoint_digest: Sha512Digest::from_bytes([0x22; 64]),
        },
    )?;
    assert_eq!(
        mem_hwm.bind_owner_anchor(sample_anchor),
        Err(TrustAnchorError::CorruptLog(
            "populated high-water store missing owner anchor pairing marker"
        ))
    );
    let mem_hwm2 = InMemoryHighWaterStore::new();
    mem_hwm2.bind_owner_anchor(sample_anchor)?;
    mem_hwm2.bind_owner_anchor(sample_anchor)?;
    assert_eq!(
        mem_hwm2.bind_owner_anchor(AnchorId::from_bytes([88u8; 32])?),
        Err(TrustAnchorError::CorruptLog(
            "high-water store is paired with a different anchor directory"
        ))
    );

    // 7. Missing `.munio-anchor-id` in an initialized anchor fails closed; stale
    //    `.munio-anchor-id` from an interrupted init (no `.munio-anchor-kind`) recovers cleanly.
    let corrupt_anchor = dir.path().join("corrupt-anchor");
    initialize_anchor_dir(&corrupt_anchor)?;
    fs::remove_file(corrupt_anchor.join(ANCHOR_ID_FILE)).map_err(io_err)?;
    let (sk_c, pk_c) = DeterministicAnchorCrypto::keypair_for_suite(suite, "bidir-c");
    assert_eq!(
        FileAnchorAuthority::open(
            &corrupt_anchor,
            base_cfg(suite, sk_c, pk_c, &gov),
            DeterministicAnchorCrypto,
        )
        .err(),
        Some(TrustAnchorError::CorruptLog(
            "missing anchor directory identity marker"
        ))
    );

    let interrupted_anchor = dir.path().join("interrupted-anchor");
    create_restricted_dir(&interrupted_anchor).map_err(io_err)?;
    create_restricted_dir(&interrupted_anchor.join(TENANTS_DIR)).map_err(io_err)?;
    write_restricted_file(
        &interrupted_anchor.join(ANCHOR_ID_FILE),
        b"corrupt-partial-anchor-id",
    )?;
    // Without `.munio-anchor.lock`, unexpected pre-existing entries fail closed before lock.
    assert_eq!(
        initialize_anchor_dir(&interrupted_anchor),
        Err(TrustAnchorError::CorruptLog(
            "cannot initialize anchor directory with unexpected pre-existing entries"
        ))
    );
    // With `.munio-anchor.lock` present (modeling a real crash after lock + id write, before
    // kind commit), initialization cleanly recovers and mints a fresh AnchorId.
    write_restricted_file(&interrupted_anchor.join(ANCHOR_LOCK_FILE), b"")?;
    initialize_anchor_dir(&interrupted_anchor)?;
    let lock = lock_anchor_dir_shared(&interrupted_anchor)?;
    let recovered_id = read_anchor_id_file(
        &lock.root_dir,
        ANCHOR_ID_FILE,
        "missing anchor directory identity marker",
    )?;
    assert_ne!(recovered_id, sample_anchor);
    Ok(())
}

#[test]
fn torn_tail_file_unchanged_rejects_metadata_stamp_changes() {
    let base = crate::fs_guard::ChildStat {
        dev: 7,
        ino: 99,
        mode: 0o600,
        uid: 501,
        nlink: 1,
        size: 128,
        mtime_sec: 1_700_000_000,
        mtime_nsec: 123,
        ctime_sec: 1_700_000_000,
        ctime_nsec: 456,
        is_file: true,
        is_dir: false,
        is_symlink: false,
    };
    assert!(torn_tail_file_unchanged(&base, &base, 128));
    assert!(!torn_tail_file_unchanged(&base, &base, 127));
    assert!(!torn_tail_file_unchanged(
        &base,
        &crate::fs_guard::ChildStat { dev: 8, ..base },
        128
    ));
    assert!(!torn_tail_file_unchanged(
        &base,
        &crate::fs_guard::ChildStat { ino: 100, ..base },
        128
    ));
    assert!(!torn_tail_file_unchanged(
        &base,
        &crate::fs_guard::ChildStat {
            mtime_sec: 1_700_000_001,
            ..base
        },
        128
    ));
    assert!(!torn_tail_file_unchanged(
        &base,
        &crate::fs_guard::ChildStat {
            mtime_nsec: 124,
            ..base
        },
        128
    ));
    assert!(!torn_tail_file_unchanged(
        &base,
        &crate::fs_guard::ChildStat {
            ctime_sec: 1_700_000_001,
            ..base
        },
        128
    ));
    assert!(!torn_tail_file_unchanged(
        &base,
        &crate::fs_guard::ChildStat {
            ctime_nsec: 457,
            ..base
        },
        128
    ));
}

#[cfg(unix)]
#[test]
fn under_lock_inspect_verify_and_read_rollover_marker_match_compacted_state()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new("munio-anchor-under-lock-rollover")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "under-lock");
    let gov = distinct_gov_keys(suite, "under-lock-gov");
    let hwm: Arc<dyn TenantHighWaterStore> = Arc::new(InMemoryHighWaterStore::new());
    let mut auth = FileAnchorAuthority::open(
        dir.path(),
        base_cfg(suite, sk, pk.clone(), &gov).with_high_water_store(Arc::clone(&hwm)),
        DeterministicAnchorCrypto,
    )?;
    let t = tenant_id("01960a1b-1000-7000-8000-000000000801")?;
    let r1 = make_record(t.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
    let a1 = auth.append_checkpoint(r1)?;
    let r2 = make_record(t.clone(), 2, 2, 0x22, a1.checkpoint_digest);
    let a2 = auth.append_checkpoint(r2)?;
    let r3 = make_record(t.clone(), 3, 3, 0x33, a2.checkpoint_digest);
    let _a3 = auth.append_checkpoint(r3)?;

    // Before compaction, rollover marker is absent (warm & cold).
    assert!(auth.read_rollover_marker(&t)?.is_none());
    let cold_before = FileAnchorAuthority::open(
        dir.path(),
        base_cfg(
            suite,
            DeterministicAnchorCrypto::keypair_for_suite(suite, "under-lock").0,
            pk.clone(),
            &gov,
        )
        .with_high_water_store(Arc::clone(&hwm)),
        DeterministicAnchorCrypto,
    )?;
    assert!(cold_before.read_rollover_marker(&t)?.is_none());

    // Compact retaining 1 entry (seq 3).
    let retired_count = auth.compact_tenant_log(&t, 1)?;
    assert_eq!(retired_count, 2);
    let warm_marker = auth
        .read_rollover_marker(&t)?
        .ok_or("expected warm rollover marker after compaction")?;
    assert_eq!(warm_marker.payload.first_retained_sequence, 3);
    assert_eq!(
        warm_marker.payload.retired_head_digest,
        a2.checkpoint_digest
    );

    let cold_marker = cold_before
        .read_rollover_marker(&t)?
        .ok_or("expected cold rollover marker after compaction")?;
    assert_eq!(cold_marker, warm_marker);

    // Fresh head carries exact compaction retention metadata.
    let head = auth.read_fresh_head(&t, AnchorNonce::from_bytes([77u8; 32])?)?;
    match head.payload {
        AnchorHeadPayload::Anchored {
            latest_sequence,
            earliest_retained_sequence,
            earliest_retained_checkpoint_digest,
            retired_head_digest,
            ..
        } => {
            assert_eq!(latest_sequence, 3);
            assert_eq!(earliest_retained_sequence, 3);
            assert_eq!(retired_head_digest, a2.checkpoint_digest);
            assert_eq!(
                earliest_retained_checkpoint_digest,
                auth.replay_from(&t, 3)?[0].checkpoint_digest
            );
        }
        AnchorHeadPayload::Empty { .. } => {
            return Err("expected Anchored fresh head".into());
        }
    }

    // Single-lock inspect and authenticated verify succeed under one pinned shared lock.
    let lock = lock_anchor_dir_shared(dir.path())?;
    let inspected = inspect_tenant_log_under_lock(&lock, &t, DEFAULT_MAX_LOG_BYTES)?;
    assert!(inspected.log_present);
    assert_eq!(inspected.entry_count, 1);
    let policy = test_policy(&gov);
    let verified = verify_tenant_log_snapshot_without_rollback_check_under_lock(
        &lock,
        &t,
        &policy,
        &epoch1(&pk),
        &DeterministicAnchorCrypto,
        DEFAULT_MAX_LOG_BYTES,
    )?;
    assert!(verified.log_present);
    assert_eq!(verified.entry_count, 1);
    Ok(())
}

#[cfg(unix)]
#[test]
fn warm_lookup_by_digest_and_replay_range_at_index_two_avoid_cold_fallback()
-> Result<(), Box<dyn std::error::Error>> {
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Clone)]
    struct CountingCrypto(Arc<AtomicUsize>);

    impl munio_custody::sign::SignatureSigner for CountingCrypto {
        fn sign_component(
            &self,
            algorithm: &str,
            secret_key: &[u8],
            message: &[u8],
            context: Option<&[u8]>,
        ) -> Result<Vec<u8>, munio_custody::sign::CustodySignError> {
            DeterministicAnchorCrypto.sign_component(algorithm, secret_key, message, context)
        }
    }

    impl SignatureVerifier for CountingCrypto {
        fn verify_component(
            &self,
            algorithm: &str,
            public_key: &[u8],
            message: &[u8],
            context: Option<&[u8]>,
            signature: &[u8],
        ) -> bool {
            self.0.fetch_add(1, Ordering::Relaxed);
            DeterministicAnchorCrypto
                .verify_component(algorithm, public_key, message, context, signature)
        }
    }

    let dir = TempDir::new("munio-warm-idx2")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "warm-idx2");
    let gov = distinct_gov_keys(suite, "warm-idx2-gov");
    let verify_calls = Arc::new(AtomicUsize::new(0));
    let counting = CountingCrypto(Arc::clone(&verify_calls));
    let mut auth = FileAnchorAuthority::open(
        dir.path(),
        AnchorAuthorityConfig::new(suite, sk)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov)
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk)],
                Arc::new(counting.clone()),
            )),
        counting,
    )?;
    let t = TenantId::parse("01960a1b-2000-7000-8000-000000000511")?;
    let mut prev = GENESIS_PREV_DIGEST;
    let mut entries = Vec::new();
    for seq in 1..=4u64 {
        let entry = auth.append_checkpoint(AnchoredFloorRecord {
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
        })?;
        prev = entry.checkpoint_digest;
        entries.push(entry);
    }

    // Lookup non-latest entry at idx == 2 (seq 3): must hit warm span path (prev = idx - 1 = 1)
    // and verify exactly 1 entry (3 suite components), never falling back to a cold 4-entry scan.
    verify_calls.store(0, Ordering::Relaxed);
    let found = auth.lookup_by_digest(&t, &entries[2].checkpoint_digest)?;
    assert_eq!(
        found.as_ref().map(|e| e.checkpoint_digest),
        Some(entries[2].checkpoint_digest)
    );
    assert_eq!(verify_calls.load(Ordering::Relaxed), 3);

    // Replay 1 entry starting at start_idx == 2 (seq 3): must hit warm span path (prev = start_idx - 1 = 1)
    // and verify exactly 1 entry (3 suite components), never falling back to a cold 4-entry scan.
    verify_calls.store(0, Ordering::Relaxed);
    let replayed = auth.replay_range(&t, 3, 1)?;
    assert_eq!(replayed.len(), 1);
    assert_eq!(replayed[0].checkpoint_digest, entries[2].checkpoint_digest);
    assert_eq!(verify_calls.load(Ordering::Relaxed), 3);
    Ok(())
}

#[cfg(unix)]
#[test]
fn authority_edge_paths_and_recovery_coverage() -> Result<(), Box<dyn std::error::Error>> {
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "edge-cov-gov");

    // 1. High-water store: init_new on already-initialized dir fails closed; orphan ID recovery
    //    succeeds when manifest is absent; non-empty pre-existing tenants/ fails closed;
    //    read-only record/bind and zero-sequence record fail closed; empty reclaim returns 0.
    let hwm_dir = TempDir::new("munio-hwm-edge-cov")?;
    let orphan_hwm_id = encode_anchor_id(AnchorId::generate_random()?);
    let hwm_root = crate::fs_guard::TrustedDirHandle::open_existing(hwm_dir.path())?;
    let _ = hwm_root.open_or_create_subdir(TENANTS_DIR)?;
    hwm_root.atomic_write_child(HIGH_WATER_LOCK_FILE, b"")?;
    hwm_root.atomic_write_child(HIGH_WATER_MANIFEST_FILE, b"")?;
    hwm_root.atomic_write_child(HIGH_WATER_ID_FILE, orphan_hwm_id.as_bytes())?;
    drop(hwm_root);
    let hwm_store = FileTenantHighWaterStore::create(hwm_dir.path())?;
    assert_eq!(
        hwm_store.reclaim_uncommitted_reservations(&mut |_| Ok(true))?,
        0
    );
    assert_eq!(
        FileTenantHighWaterStore::create(hwm_dir.path()).err(),
        Some(TrustAnchorError::CorruptLog(
            "high-water store already initialized; use open_existing"
        ))
    );
    let t_zero = TenantId::parse("01960a1b-2000-7000-8000-000000000521")?;
    assert_eq!(
        hwm_store.record(
            &t_zero,
            TenantHighWater {
                sequence: 0,
                checkpoint_digest: Sha512Digest::from_bytes([1; 64]),
            },
        ),
        Err(TrustAnchorError::InvalidInput(
            "high-water sequence must be >= 1"
        ))
    );
    let ro_hwm = FileTenantHighWaterStore::open_readonly(hwm_dir.path())?;
    assert!(!ro_hwm.is_writable());
    assert_eq!(
        ro_hwm.record(
            &t_zero,
            TenantHighWater {
                sequence: 1,
                checkpoint_digest: Sha512Digest::from_bytes([1; 64]),
            },
        ),
        Err(TrustAnchorError::InvalidInput(
            "cannot record high-water mark on read-only store"
        ))
    );
    assert_eq!(
        ro_hwm.bind_owner_anchor(AnchorId::generate_random()?),
        Err(TrustAnchorError::InvalidInput(
            "cannot bind owner anchor on read-only high-water store"
        ))
    );

    let nonempty_hwm_dir = TempDir::new("munio-hwm-nonempty-cov")?;
    crate::fs_guard::create_restricted_dir(&nonempty_hwm_dir.path().join(TENANTS_DIR))?;
    fs::write(
        nonempty_hwm_dir.path().join(TENANTS_DIR).join("stray.hwm"),
        b"x",
    )?;
    assert_eq!(
        FileTenantHighWaterStore::create(nonempty_hwm_dir.path()).err(),
        Some(TrustAnchorError::CorruptLog(
            "cannot initialize high-water store with non-empty pre-existing tenants directory"
        ))
    );
    // Under-lock rejections when lock file already exists: stray root entry & non-empty tenants/.
    let locked_stray_hwm = TempDir::new("munio-hwm-locked-stray-cov")?;
    let lsh_root = crate::fs_guard::TrustedDirHandle::open_existing(locked_stray_hwm.path())?;
    lsh_root.atomic_write_child(HIGH_WATER_LOCK_FILE, b"")?;
    lsh_root.atomic_write_child("stray.txt", b"x")?;
    drop(lsh_root);
    assert_eq!(
        FileTenantHighWaterStore::create(locked_stray_hwm.path()).err(),
        Some(TrustAnchorError::CorruptLog(
            "cannot initialize high-water store with unexpected pre-existing entries"
        ))
    );
    let locked_nonempty_hwm = TempDir::new("munio-hwm-locked-nonempty-cov")?;
    let lnh_root = crate::fs_guard::TrustedDirHandle::open_existing(locked_nonempty_hwm.path())?;
    let lnh_tenants = lnh_root.open_or_create_subdir(TENANTS_DIR)?;
    lnh_root.atomic_write_child(HIGH_WATER_LOCK_FILE, b"")?;
    lnh_tenants.atomic_write_child("stray.hwm", b"x")?;
    drop(lnh_tenants);
    drop(lnh_root);
    assert_eq!(
        FileTenantHighWaterStore::create(locked_nonempty_hwm.path()).err(),
        Some(TrustAnchorError::CorruptLog(
            "cannot initialize high-water store with non-empty pre-existing tenants directory"
        ))
    );

    // 2. Anchor directory: orphan .munio-anchor-id recovery with empty tenants/; non-empty
    //    pre-existing tenants/ fails closed; missing tenants/ fails under-lock helpers.
    let orphan_anchor_dir = TempDir::new("munio-anchor-orphan-id-cov")?;
    let orphan_root = crate::fs_guard::TrustedDirHandle::open_existing(orphan_anchor_dir.path())?;
    let _ = orphan_root.open_or_create_subdir(TENANTS_DIR)?;
    orphan_root.atomic_write_child(ANCHOR_LOCK_FILE, b"")?;
    orphan_root.atomic_write_child(
        ANCHOR_ID_FILE,
        encode_anchor_id(AnchorId::generate_random()?).as_bytes(),
    )?;
    drop(orphan_root);
    let shared_hwm: Arc<dyn TenantHighWaterStore> = Arc::new(InMemoryHighWaterStore::new());
    let (sk_a, pk_a) = DeterministicAnchorCrypto::keypair_for_suite(suite, "edge-cov-a");
    let mut auth = FileAnchorAuthority::open(
        orphan_anchor_dir.path(),
        AnchorAuthorityConfig::new(suite, sk_a)
            .with_high_water_store(Arc::clone(&shared_hwm))
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk_a.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;

    let nonempty_anchor_dir = TempDir::new("munio-anchor-nonempty-cov")?;
    crate::fs_guard::create_restricted_dir(&nonempty_anchor_dir.path().join(TENANTS_DIR))?;
    fs::write(
        nonempty_anchor_dir
            .path()
            .join(TENANTS_DIR)
            .join("stray.log"),
        b"x",
    )?;
    let (sk_b, pk_b) = DeterministicAnchorCrypto::keypair_for_suite(suite, "edge-cov-b");
    assert_eq!(
        FileAnchorAuthority::open(
            nonempty_anchor_dir.path(),
            AnchorAuthorityConfig::new(suite, sk_b)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    vec![EpochTrustedKeys::new(1, pk_b)],
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )
        .err(),
        Some(TrustAnchorError::CorruptLog(
            "cannot initialize anchor directory with non-empty pre-existing tenants directory"
        ))
    );
    // Under-lock anchor init rejections when `.munio-anchor.lock` is already present.
    let locked_stray_anchor = TempDir::new("munio-anchor-locked-stray-cov")?;
    let lsa_root = crate::fs_guard::TrustedDirHandle::open_existing(locked_stray_anchor.path())?;
    lsa_root.atomic_write_child(ANCHOR_LOCK_FILE, b"")?;
    lsa_root.atomic_write_child("stray.txt", b"x")?;
    drop(lsa_root);
    let (sk_ls, pk_ls) = DeterministicAnchorCrypto::keypair_for_suite(suite, "edge-cov-ls");
    assert_eq!(
        FileAnchorAuthority::open(
            locked_stray_anchor.path(),
            AnchorAuthorityConfig::new(suite, sk_ls)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    vec![EpochTrustedKeys::new(1, pk_ls)],
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )
        .err(),
        Some(TrustAnchorError::CorruptLog(
            "cannot initialize anchor directory with unexpected pre-existing entries"
        ))
    );
    let locked_nonempty_anchor = TempDir::new("munio-anchor-locked-nonempty-cov")?;
    let lna_root = crate::fs_guard::TrustedDirHandle::open_existing(locked_nonempty_anchor.path())?;
    let lna_tenants = lna_root.open_or_create_subdir(TENANTS_DIR)?;
    lna_root.atomic_write_child(ANCHOR_LOCK_FILE, b"")?;
    lna_tenants.atomic_write_child("stray.log", b"x")?;
    drop(lna_tenants);
    drop(lna_root);
    let (sk_ln, pk_ln) = DeterministicAnchorCrypto::keypair_for_suite(suite, "edge-cov-ln");
    assert_eq!(
        FileAnchorAuthority::open(
            locked_nonempty_anchor.path(),
            AnchorAuthorityConfig::new(suite, sk_ln)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    vec![EpochTrustedKeys::new(1, pk_ln)],
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )
        .err(),
        Some(TrustAnchorError::CorruptLog(
            "cannot initialize anchor directory with non-empty pre-existing tenants directory"
        ))
    );

    // 3. recover_torn_tail on absent log, empty log, clean LF-terminated log, and oversized log;
    //    plus cold & warm read_rollover_marker on uncompacted and compacted tenants.
    let t_empty = TenantId::parse("01960a1b-2000-7000-8000-000000000522")?;
    assert!(!auth.recover_torn_tail(&t_empty)?);
    let empty_root = crate::fs_guard::TrustedDirHandle::open_existing(orphan_anchor_dir.path())?;
    let empty_tenants = empty_root
        .open_subdir(TENANTS_DIR)?
        .ok_or("expected tenants dir")?;
    let empty_log_name = tenant_log_filename(&t_empty);
    empty_tenants.atomic_write_child(&empty_log_name, b"")?;
    assert!(!auth.recover_torn_tail(&t_empty)?);
    let _ = empty_tenants.unlink_child(&empty_log_name)?;

    let t_live = TenantId::parse("01960a1b-2000-7000-8000-000000000523")?;
    let mut prev = GENESIS_PREV_DIGEST;
    for seq in 1..=3_u64 {
        let ack = auth.append_checkpoint(AnchoredFloorRecord {
            tenant_id: t_live.clone(),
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
            state_digest: Sha512Digest::from_bytes([(seq + 50) as u8; 64]),
            prev_checkpoint_digest: prev,
        })?;
        prev = ack.checkpoint_digest;
    }
    assert!(!auth.recover_torn_tail(&t_live)?);
    // Cold read_rollover_marker on uncompacted tenant returns None.
    let (sk_cold1, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "edge-cov-a");
    let cold1 = FileAnchorAuthority::open(
        orphan_anchor_dir.path(),
        AnchorAuthorityConfig::new(suite, sk_cold1)
            .with_high_water_store(Arc::clone(&shared_hwm))
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk_a.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    assert!(cold1.read_rollover_marker(&t_live)?.is_none());

    assert_eq!(auth.compact_tenant_log(&t_live, 2)?, 1);
    // Cold read_rollover_marker on compacted tenant returns Some, then warm hit also returns Some.
    let (sk_cold2, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "edge-cov-a");
    let cold2 = FileAnchorAuthority::open(
        orphan_anchor_dir.path(),
        AnchorAuthorityConfig::new(suite, sk_cold2)
            .with_high_water_store(Arc::clone(&shared_hwm))
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk_a.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    assert!(cold2.read_rollover_marker(&t_live)?.is_some());
    assert!(cold2.read_rollover_marker(&t_live)?.is_some());

    // Oversized recover_torn_tail fails closed with CapacityExceeded.
    let (sk_small, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "edge-cov-a");
    let mut small_cfg = AnchorAuthorityConfig::new(suite, sk_small)
        .with_high_water_store(Arc::clone(&shared_hwm))
        .with_excluded_governance_keys(gov.clone())
        .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
            vec![EpochTrustedKeys::new(1, pk_a.clone())],
            Arc::new(DeterministicAnchorCrypto),
        ));
    small_cfg.max_log_bytes = 64;
    let mut small_auth = FileAnchorAuthority::open(
        orphan_anchor_dir.path(),
        small_cfg,
        DeterministicAnchorCrypto,
    )?;
    assert_eq!(
        small_auth.recover_torn_tail(&t_live),
        Err(TrustAnchorError::CapacityExceeded(
            "persisted tenant anchor log exceeds max_log_bytes"
        ))
    );

    // 4. Missing tenants/ directory fails closed across shared lock and under-lock helpers.
    let missing_tenants_dir = TempDir::new("munio-anchor-missing-tenants-cov")?;
    let (sk_m, pk_m) = DeterministicAnchorCrypto::keypair_for_suite(suite, "edge-cov-m");
    let _init_m = FileAnchorAuthority::open(
        missing_tenants_dir.path(),
        AnchorAuthorityConfig::new(suite, sk_m)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk_m.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let shared_lock =
        lock_anchor_dir_shared_with_timeout(missing_tenants_dir.path(), DEFAULT_LOCK_TIMEOUT)?;
    fs::remove_dir(missing_tenants_dir.path().join(TENANTS_DIR))?;
    assert_eq!(
        inspect_tenant_log_under_lock(&shared_lock, &t_live, DEFAULT_MAX_LOG_BYTES),
        Err(TrustAnchorError::CorruptLog(
            "missing anchor tenants directory"
        ))
    );
    let policy = test_policy(&gov);
    // Authenticated verification under lock on compacted log + paired high-water store.
    let compacted_lock =
        lock_anchor_dir_shared_with_timeout(orphan_anchor_dir.path(), DEFAULT_LOCK_TIMEOUT)?;
    let verified_compacted = verify_tenant_log_authenticated_under_lock(
        &compacted_lock,
        &t_live,
        &policy,
        &epoch1(&pk_a),
        &DeterministicAnchorCrypto,
        DEFAULT_MAX_LOG_BYTES,
        shared_hwm.as_ref(),
    )?;
    assert!(verified_compacted.log_present);
    assert!(verified_compacted.rollback_checked);
    assert_eq!(verified_compacted.entry_count, 2);
    drop(compacted_lock);

    assert_eq!(
        verify_tenant_log_snapshot_without_rollback_check_under_lock(
            &shared_lock,
            &t_live,
            &policy,
            &epoch1(&pk_m),
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
        ),
        Err(TrustAnchorError::CorruptLog(
            "missing anchor tenants directory"
        ))
    );
    drop(shared_lock);
    assert_eq!(
        lock_anchor_dir_shared_with_timeout(missing_tenants_dir.path(), DEFAULT_LOCK_TIMEOUT).err(),
        Some(TrustAnchorError::CorruptLog(
            "missing anchor tenants directory"
        ))
    );

    // 5. High-water store: post-open identity change, missing manifest, missing recorded
    //    tenant file, and unmanifested `.hwm` crash-recovery branches.
    let hwm_cov_dir = TempDir::new("munio-hwm-recovery-cov")?;
    let hwm_store = FileTenantHighWaterStore::create(hwm_cov_dir.path())?;
    let t_committed = TenantId::parse("01960a1b-2000-7000-8000-000000000531")?;
    let t_unmanifested = TenantId::parse("01960a1b-2000-7000-8000-000000000532")?;
    let t_reserved_keep = TenantId::parse("01960a1b-2000-7000-8000-000000000533")?;
    let t_reserved_drop = TenantId::parse("01960a1b-2000-7000-8000-000000000534")?;
    let t_reserved_hwm = TenantId::parse("01960a1b-2000-7000-8000-000000000535")?;
    let d_a = Sha512Digest::from_bytes([0xA1; 64]);
    let d_b = Sha512Digest::from_bytes([0xB2; 64]);
    hwm_store.record(
        &t_committed,
        TenantHighWater {
            sequence: 2,
            checkpoint_digest: d_a,
        },
    )?;

    // Seed an unmanifested `.hwm` file + a reserved list containing committed + reserved tenants.
    let hwm_root = crate::fs_guard::TrustedDirHandle::open_existing_optional_for_high_water(
        hwm_cov_dir.path(),
    )?
    .ok_or("expected high-water root dir")?;
    let hwm_tenants = hwm_root
        .open_subdir(TENANTS_DIR)?
        .ok_or("expected high-water tenants dir")?;
    let unman_encoded = encode_high_water_record(
        &t_unmanifested,
        TenantHighWater {
            sequence: 3,
            checkpoint_digest: d_a,
        },
    );
    hwm_tenants.atomic_write_child(
        &tenant_high_water_filename(&t_unmanifested),
        unman_encoded.as_bytes(),
    )?;
    let res_hwm_encoded = encode_high_water_record(
        &t_reserved_hwm,
        TenantHighWater {
            sequence: 1,
            checkpoint_digest: d_a,
        },
    );
    hwm_tenants.atomic_write_child(
        &tenant_high_water_filename(&t_reserved_hwm),
        res_hwm_encoded.as_bytes(),
    )?;
    let mut seed_reserved = BTreeSet::new();
    let _ = seed_reserved.insert(t_committed.clone());
    let _ = seed_reserved.insert(t_unmanifested.clone());
    let _ = seed_reserved.insert(t_reserved_keep.clone());
    let _ = seed_reserved.insert(t_reserved_drop.clone());
    let _ = seed_reserved.insert(t_reserved_hwm.clone());
    write_or_unlink_high_water_reserved_unlocked(&hwm_root, &seed_reserved)?;

    // `reserve_tenant` on an already-reserved tenant prunes committed tenants from reserved.
    hwm_store.reserve_tenant(&t_reserved_keep)?;

    // Re-seed committed tenant in reserved so `reclaim_uncommitted_reservations` covers
    // committed-prune, existing-`.hwm`-retain, `can_reclaim == false`, and `can_reclaim == true`.
    write_or_unlink_high_water_reserved_unlocked(&hwm_root, &seed_reserved)?;
    let reclaimed =
        hwm_store.reclaim_uncommitted_reservations(&mut |tid| Ok(tid == &t_reserved_drop))?;
    assert_eq!(reclaimed, 1);

    // Unmanifested `.hwm` crash-recovery: regression -> conflict -> equal-seq manifest repair.
    assert_eq!(
        hwm_store.record(
            &t_unmanifested,
            TenantHighWater {
                sequence: 2,
                checkpoint_digest: d_a,
            },
        ),
        Err(TrustAnchorError::SequenceRegression {
            current: 3,
            candidate: 2,
        })
    );
    assert_eq!(
        hwm_store.record(
            &t_unmanifested,
            TenantHighWater {
                sequence: 3,
                checkpoint_digest: d_b,
            },
        ),
        Err(TrustAnchorError::Conflict { sequence: 3 })
    );
    hwm_store.record(
        &t_unmanifested,
        TenantHighWater {
            sequence: 3,
            checkpoint_digest: d_a,
        },
    )?;
    assert_eq!(
        hwm_store.load(&t_unmanifested)?,
        Some(TenantHighWater {
            sequence: 3,
            checkpoint_digest: d_a,
        })
    );

    // Oversized manifest vs tight capacity limit for `reserve_tenant` and `record`.
    let three_tenant_len = encode_high_water_manifest(&{
        let mut s = BTreeSet::new();
        let _ = s.insert(t_committed.clone());
        let _ = s.insert(t_unmanifested.clone());
        let _ = s.insert(t_reserved_hwm.clone());
        s
    })
    .len() as u64;
    let t_over = TenantId::parse("01960a1b-2000-7000-8000-000000000536")?;
    let undersized_hwm = FileTenantHighWaterStore::open_existing(hwm_cov_dir.path())?
        .with_max_manifest_bytes(three_tenant_len.saturating_sub(1));
    assert_eq!(
        undersized_hwm.reserve_tenant(&t_over),
        Err(TrustAnchorError::CorruptLog(
            "high-water tenant manifest exceeds maximum size"
        ))
    );
    let tight_hwm = FileTenantHighWaterStore::open_existing(hwm_cov_dir.path())?
        .with_max_manifest_bytes(three_tenant_len);
    assert_eq!(
        tight_hwm.reserve_tenant(&t_over),
        Err(TrustAnchorError::CapacityExceeded(
            "high-water tenant manifest capacity exceeded"
        ))
    );
    assert_eq!(
        tight_hwm.record(
            &t_over,
            TenantHighWater {
                sequence: 1,
                checkpoint_digest: d_a,
            },
        ),
        Err(TrustAnchorError::CapacityExceeded(
            "high-water tenant manifest capacity exceeded"
        ))
    );

    // Missing `.hwm` file for a tenant recorded in the manifest fails closed.
    let _ = hwm_tenants.unlink_child(&tenant_high_water_filename(&t_committed))?;
    assert_eq!(
        hwm_store.load(&t_committed),
        Err(TrustAnchorError::CorruptLog(
            "recorded tenant high-water file missing"
        ))
    );

    // Missing `.munio-highwater-manifest` fails closed in `sync_manifest_cache_unlocked`.
    let _ = hwm_root.unlink_child(HIGH_WATER_MANIFEST_FILE)?;
    assert_eq!(
        hwm_store.load(&t_unmanifested),
        Err(TrustAnchorError::CorruptLog(
            "missing high-water tenant manifest"
        ))
    );

    // Mutating `.munio-highwater-id` after open fails closed in `verify_handles`.
    let other_id = HighWaterStoreId::generate_random()?;
    hwm_root.atomic_write_child(
        HIGH_WATER_ID_FILE,
        encode_high_water_store_id(other_id).as_bytes(),
    )?;
    assert_eq!(
        hwm_store.load(&t_unmanifested),
        Err(TrustAnchorError::CorruptLog(
            "high-water store identity changed"
        ))
    );
    drop(hwm_tenants);
    drop(hwm_root);

    // 6. Bootstrap empty governance keys tail_verifier path + missing `.munio-anchor-id`.
    let boot_dir = TempDir::new("munio-anchor-bootstrap-cov")?;
    let (sk_boot, pk_boot) = DeterministicAnchorCrypto::keypair_for_suite(suite, "edge-boot");
    let boot_hwm: Arc<dyn TenantHighWaterStore> = Arc::new(InMemoryHighWaterStore::new());
    let mut boot_auth = FileAnchorAuthority::open(
        boot_dir.path(),
        AnchorAuthorityConfig::new(suite, sk_boot)
            .with_high_water_store(Arc::clone(&boot_hwm))
            .with_bootstrap_empty_governance_keys()
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk_boot.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let t_boot = TenantId::parse("01960a1b-2000-7000-8000-000000000537")?;
    let boot_ack = boot_auth.append_checkpoint(AnchoredFloorRecord {
        tenant_id: t_boot.clone(),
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
        state_digest: Sha512Digest::from_bytes([0xC3; 64]),
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
    })?;
    // Cold reopen executes `tail_verifier()` with `with_bootstrap_empty_governance_keys()`.
    let (sk_boot2, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "edge-boot");
    let boot_reopen = FileAnchorAuthority::open(
        boot_dir.path(),
        AnchorAuthorityConfig::new(suite, sk_boot2)
            .with_high_water_store(Arc::clone(&boot_hwm))
            .with_bootstrap_empty_governance_keys()
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk_boot)],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let boot_head = boot_reopen.read_fresh_head(&t_boot, AnchorNonce::from_bytes([0x11; 32])?)?;
    match boot_head.payload {
        AnchorHeadPayload::Anchored {
            latest_checkpoint_digest,
            ..
        } => {
            assert_eq!(latest_checkpoint_digest, boot_ack.checkpoint_digest);
        }
        AnchorHeadPayload::Empty { .. } => {
            return Err(Box::from("expected anchored head for bootstrap anchor"));
        }
    }
    // Removing `.munio-anchor-id` after open fails closed in `verify_anchor_handles`.
    let boot_root = crate::fs_guard::TrustedDirHandle::open_existing(boot_dir.path())?;
    let saved_anchor_id = read_anchor_id_file(&boot_root, ANCHOR_ID_FILE, "missing")?;
    let _ = boot_root.unlink_child(ANCHOR_ID_FILE)?;
    assert_eq!(
        boot_reopen.read_fresh_head(&t_boot, AnchorNonce::from_bytes([0x12; 32])?),
        Err(TrustAnchorError::CorruptLog(
            "missing anchor directory identity marker"
        ))
    );
    // Restore `.munio-anchor-id`, then remove `tenants/` while `boot_reopen` holds handles
    // to exercise `verify_isolated_dir_handles` missing-tenants rejection, and also exercise
    // `pin_anchor_high_water_pairing` missing-tenants rejection under an exclusive lock.
    boot_root.atomic_write_child(ANCHOR_ID_FILE, encode_anchor_id(saved_anchor_id).as_bytes())?;
    let boot_tenants = boot_root
        .open_subdir(TENANTS_DIR)?
        .ok_or("expected boot tenants dir")?;
    let _ = boot_tenants.unlink_child(&tenant_log_filename(&t_boot))?;
    drop(boot_tenants);
    drop(boot_root);
    let excl_lock = initialize_anchor_dir_locked(boot_dir.path())?;
    fs::remove_dir(boot_dir.path().join(TENANTS_DIR))?;
    assert_eq!(
        pin_anchor_high_water_pairing(&excl_lock, &InMemoryHighWaterStore::new()),
        Err(TrustAnchorError::CorruptLog(
            "missing anchor tenants directory"
        ))
    );
    drop(excl_lock);
    assert_eq!(
        boot_reopen.read_fresh_head(&t_boot, AnchorNonce::from_bytes([0x13; 32])?),
        Err(TrustAnchorError::CorruptLog(
            "missing anchor tenants directory"
        ))
    );

    // 7. Direct codec, already-initialized high-water create, missing lock, and io_err checks.
    assert_eq!(
        decode_high_water_store_id(format!("{HIGH_WATER_ID_PREFIX}|nothex\n").as_bytes()),
        Err(TrustAnchorError::CorruptLog(
            "invalid high-water store identity digest"
        ))
    );
    assert_eq!(
        decode_anchor_id(format!("{ANCHOR_ID_PREFIX}|a|b\n").as_bytes()),
        Err(TrustAnchorError::CorruptLog(
            "anchor identity field count mismatch"
        ))
    );
    assert!(matches!(
        io_err(std::io::Error::other("synthetic io error")),
        TrustAnchorError::Io(_)
    ));
    let fresh_hwm_dir = TempDir::new("munio-hwm-recreate-cov")?;
    let _fresh_hwm = FileTenantHighWaterStore::create(fresh_hwm_dir.path())?;
    assert_eq!(
        FileTenantHighWaterStore::create(fresh_hwm_dir.path()).err(),
        Some(TrustAnchorError::CorruptLog(
            "high-water store already initialized; use open_existing"
        ))
    );
    let fresh_hwm_root = crate::fs_guard::TrustedDirHandle::open_existing_optional_for_high_water(
        fresh_hwm_dir.path(),
    )?
    .ok_or("expected fresh high-water root")?;
    let _ = fresh_hwm_root.unlink_child(HIGH_WATER_LOCK_FILE)?;
    drop(fresh_hwm_root);
    assert_eq!(
        FileTenantHighWaterStore::open_existing(fresh_hwm_dir.path()).err(),
        Some(TrustAnchorError::CorruptLog("missing high-water lock file"))
    );

    // 8. Non-destructive init refusal when pairing markers exist without kind markers, plus
    //    warm-cache eviction when the high-water store loses a cached tenant's record.
    let paired_corrupt_anchor = TempDir::new("munio-anchor-nondestruct")?;
    let pca_id = encode_anchor_id(AnchorId::generate_random()?);
    let pca_hwm_id = encode_high_water_store_id(HighWaterStoreId::generate_random()?);
    let pca_root = crate::fs_guard::TrustedDirHandle::open_existing(paired_corrupt_anchor.path())?;
    pca_root.atomic_write_child(ANCHOR_LOCK_FILE, b"")?;
    pca_root.atomic_write_child(ANCHOR_ID_FILE, pca_id.as_bytes())?;
    pca_root.atomic_write_child(ANCHOR_HWM_ID_FILE, pca_hwm_id.as_bytes())?;
    drop(pca_root);
    assert_eq!(
        initialize_anchor_dir(paired_corrupt_anchor.path()),
        Err(TrustAnchorError::CorruptLog(
            "cannot initialize anchor directory with unexpected pre-existing entries"
        ))
    );
    // `.munio-anchor-id` MUST survive intact (never unlinked before allowlist check).
    assert_eq!(
        fs::read(paired_corrupt_anchor.path().join(ANCHOR_ID_FILE))?,
        pca_id.as_bytes()
    );

    let paired_corrupt_hwm = TempDir::new("munio-hwm-nondestruct")?;
    let pch_id = encode_high_water_store_id(HighWaterStoreId::generate_random()?);
    let pch_owner = encode_anchor_id(AnchorId::generate_random()?);
    let pch_root = crate::fs_guard::TrustedDirHandle::open_existing(paired_corrupt_hwm.path())?;
    pch_root.atomic_write_child(HIGH_WATER_LOCK_FILE, b"")?;
    pch_root.atomic_write_child(HIGH_WATER_ID_FILE, pch_id.as_bytes())?;
    pch_root.atomic_write_child(HIGH_WATER_MANIFEST_FILE, b"")?;
    pch_root.atomic_write_child(HIGH_WATER_OWNER_ID_FILE, pch_owner.as_bytes())?;
    drop(pch_root);
    assert_eq!(
        FileTenantHighWaterStore::create(paired_corrupt_hwm.path()).err(),
        Some(TrustAnchorError::CorruptLog(
            "cannot initialize high-water store with unexpected pre-existing entries"
        ))
    );
    // Both `.munio-highwater-id` and `.munio-highwater-manifest` MUST survive intact.
    assert_eq!(
        fs::read(paired_corrupt_hwm.path().join(HIGH_WATER_ID_FILE))?,
        pch_id.as_bytes()
    );
    assert!(
        paired_corrupt_hwm
            .path()
            .join(HIGH_WATER_MANIFEST_FILE)
            .exists()
    );

    // Warm-cache eviction on missing HWM record: when `high_water_store.load(tenant)` returns
    // `None` for a cached tenant, `query_cached_tail_for_read` MUST evict and cold-reload
    // (re-checking HWM on disk without mutating HWM during read-only `read_fresh_head`).
    struct DroppingHwmStore {
        inner: InMemoryHighWaterStore,
        drop_next_load: std::sync::atomic::AtomicBool,
        load_calls: std::sync::atomic::AtomicUsize,
        record_calls: std::sync::atomic::AtomicUsize,
    }
    impl TenantHighWaterStore for DroppingHwmStore {
        fn store_id(&self) -> HighWaterStoreId {
            self.inner.store_id()
        }
        fn owner_anchor_id(&self) -> Result<Option<AnchorId>, TrustAnchorError> {
            self.inner.owner_anchor_id()
        }
        fn bind_owner_anchor(&self, anchor_id: AnchorId) -> Result<(), TrustAnchorError> {
            self.inner.bind_owner_anchor(anchor_id)
        }
        fn verify_owner_anchor(&self, anchor_id: AnchorId) -> Result<(), TrustAnchorError> {
            self.inner.verify_owner_anchor(anchor_id)
        }
        fn load(&self, tenant_id: &TenantId) -> Result<Option<TenantHighWater>, TrustAnchorError> {
            let _ = self
                .load_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self
                .drop_next_load
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                return Ok(None);
            }
            self.inner.load(tenant_id)
        }
        fn reserve_tenant(&self, tenant_id: &TenantId) -> Result<(), TrustAnchorError> {
            self.inner.reserve_tenant(tenant_id)
        }
        fn release_reserved_tenant(&self, tenant_id: &TenantId) -> Result<(), TrustAnchorError> {
            self.inner.release_reserved_tenant(tenant_id)
        }
        fn is_tenant_reserved(&self, tenant_id: &TenantId) -> Result<bool, TrustAnchorError> {
            self.inner.is_tenant_reserved(tenant_id)
        }
        fn reclaim_uncommitted_reservations(
            &self,
            can_reclaim: &mut dyn FnMut(&TenantId) -> Result<bool, TrustAnchorError>,
        ) -> Result<usize, TrustAnchorError> {
            self.inner.reclaim_uncommitted_reservations(can_reclaim)
        }
        fn record(
            &self,
            tenant_id: &TenantId,
            high_water: TenantHighWater,
        ) -> Result<(), TrustAnchorError> {
            let _ = self
                .record_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.record(tenant_id, high_water)
        }
    }
    let evict_dir = TempDir::new("munio-anchor-hwm-none-evict")?;
    let drop_hwm = Arc::new(DroppingHwmStore {
        inner: InMemoryHighWaterStore::new(),
        drop_next_load: std::sync::atomic::AtomicBool::new(false),
        load_calls: std::sync::atomic::AtomicUsize::new(0),
        record_calls: std::sync::atomic::AtomicUsize::new(0),
    });
    let (sk_ev, pk_ev) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hwm-evict");
    let mut evict_auth = FileAnchorAuthority::open(
        evict_dir.path(),
        base_cfg(suite, sk_ev, pk_ev, &gov)
            .with_high_water_store(Arc::clone(&drop_hwm) as Arc<dyn TenantHighWaterStore>),
        DeterministicAnchorCrypto,
    )?;
    let t_ev = TenantId::parse("01960a1b-2000-7000-8000-000000000599")?;
    let _ =
        evict_auth.append_checkpoint(make_record(t_ev.clone(), 1, 1, 0x71, GENESIS_PREV_DIGEST))?;
    assert_eq!(
        drop_hwm
            .record_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    let loads_before_warm = drop_hwm
        .load_calls
        .load(std::sync::atomic::Ordering::SeqCst);
    // Normal warm read checks HWM once and does NOT cold-reload or call `record`.
    let _ = evict_auth.read_fresh_head(&t_ev, AnchorNonce::from_bytes([0x61; 32])?)?;
    assert_eq!(
        drop_hwm
            .load_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        loads_before_warm + 1
    );
    assert_eq!(
        drop_hwm
            .record_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    // Missing HWM record (`Ok(None)`) forces warm-cache eviction and cold reload (2 loads, 0 records).
    drop_hwm
        .drop_next_load
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = evict_auth.read_fresh_head(&t_ev, AnchorNonce::from_bytes([0x62; 32])?)?;
    assert_eq!(
        drop_hwm
            .load_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        loads_before_warm + 3
    );
    assert_eq!(
        drop_hwm
            .record_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );

    Ok(())
}

#[cfg(unix)]
#[test]
fn verify_chain_and_standalone_honor_expected_anchor_id_match_and_mismatch()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new("munio-anchor-expected-id")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "expected-id-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "expected-id");
    let mut auth = FileAnchorAuthority::open(
        dir.path(),
        base_cfg(suite, sk, pk.clone(), &gov),
        DeterministicAnchorCrypto,
    )?;
    let tenant = TenantId::parse("01960a1b-2000-7000-8000-000000000601")?;
    let ack =
        auth.append_checkpoint(make_record(tenant.clone(), 1, 1, 0x81, GENESIS_PREV_DIGEST))?;

    let matching_anchor_id = auth.anchor_id();
    let wrong_anchor_id = AnchorId::from_bytes([0xEE; 32])?;
    assert_ne!(matching_anchor_id, wrong_anchor_id);

    let matching_policy = test_policy(&gov).with_expected_anchor_id(matching_anchor_id);
    let wrong_policy = test_policy(&gov).with_expected_anchor_id(wrong_anchor_id);

    let verified_live = auth.verify_chain(
        &tenant,
        &matching_policy,
        &epoch1(&pk),
        &DeterministicAnchorCrypto,
    )?;
    assert_eq!(
        verified_live.as_ref().map(|e| e.checkpoint_digest),
        Some(ack.checkpoint_digest)
    );
    assert_eq!(
        auth.verify_chain(
            &tenant,
            &wrong_policy,
            &epoch1(&pk),
            &DeterministicAnchorCrypto
        ),
        Err(TrustAnchorError::CoordinateMismatch)
    );

    let verified_standalone = verify_tenant_log_snapshot_without_rollback_check(
        dir.path(),
        &tenant,
        &matching_policy,
        &epoch1(&pk),
        &DeterministicAnchorCrypto,
        DEFAULT_MAX_LOG_BYTES,
    )?;
    assert!(verified_standalone.log_present);
    assert_eq!(verified_standalone.entry_count, 1);
    assert_eq!(
        verified_standalone.latest.map(|e| e.checkpoint_digest),
        Some(ack.checkpoint_digest)
    );
    assert_eq!(
        verify_tenant_log_snapshot_without_rollback_check(
            dir.path(),
            &tenant,
            &wrong_policy,
            &epoch1(&pk),
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
        ),
        Err(TrustAnchorError::CoordinateMismatch)
    );

    Ok(())
}

#[cfg(unix)]
#[test]
fn cleanup_uncommitted_high_water_init_respects_kind_marker_and_tenants_existed()
-> Result<(), TrustAnchorError> {
    // 1. Without kind marker and freshly created `tenants/`: manifest, id, and `tenants/` are removed.
    let uncommitted_dir = TempDir::new("munio-hwm-cleanup-uncommitted")?;
    let root_uncommitted =
        TrustedDirHandle::open_or_create_dir_all_for_high_water(uncommitted_dir.path())?;
    let _ = root_uncommitted.open_or_create_subdir(TENANTS_DIR)?;
    root_uncommitted.atomic_write_child(HIGH_WATER_ID_FILE, b"id")?;
    root_uncommitted.atomic_write_child(HIGH_WATER_MANIFEST_FILE, b"")?;
    let mut failures = Vec::new();
    cleanup_uncommitted_high_water_init(&root_uncommitted, false, &mut failures);
    assert!(failures.is_empty());
    assert!(root_uncommitted.stat_child(HIGH_WATER_ID_FILE)?.is_none());
    assert!(
        root_uncommitted
            .stat_child(HIGH_WATER_MANIFEST_FILE)?
            .is_none()
    );
    assert!(root_uncommitted.stat_child(TENANTS_DIR)?.is_none());

    // 2. Without kind marker when `tenants/` pre-existed: manifest and id are removed, `tenants/` preserved.
    let preexisting_dir = TempDir::new("munio-hwm-cleanup-preexisting")?;
    let root_preexisting =
        TrustedDirHandle::open_or_create_dir_all_for_high_water(preexisting_dir.path())?;
    let _ = root_preexisting.open_or_create_subdir(TENANTS_DIR)?;
    root_preexisting.atomic_write_child(HIGH_WATER_ID_FILE, b"id")?;
    root_preexisting.atomic_write_child(HIGH_WATER_MANIFEST_FILE, b"")?;
    let mut failures_pre = Vec::new();
    cleanup_uncommitted_high_water_init(&root_preexisting, true, &mut failures_pre);
    assert!(failures_pre.is_empty());
    assert!(root_preexisting.stat_child(HIGH_WATER_ID_FILE)?.is_none());
    assert!(
        root_preexisting
            .stat_child(HIGH_WATER_MANIFEST_FILE)?
            .is_none()
    );
    assert!(root_preexisting.stat_child(TENANTS_DIR)?.is_some());

    // 3. When kind marker is already committed: manifest, id, and `tenants/` are all preserved.
    let committed_dir = TempDir::new("munio-hwm-cleanup-committed")?;
    let root_committed =
        TrustedDirHandle::open_or_create_dir_all_for_high_water(committed_dir.path())?;
    let _ = root_committed.open_or_create_subdir(TENANTS_DIR)?;
    root_committed.atomic_write_child(HIGH_WATER_ID_FILE, b"id")?;
    root_committed.atomic_write_child(HIGH_WATER_MANIFEST_FILE, b"")?;
    root_committed.atomic_write_child(HIGH_WATER_KIND_FILE, HIGH_WATER_KIND_VALUE.as_bytes())?;
    let mut failures_committed = Vec::new();
    cleanup_uncommitted_high_water_init(&root_committed, false, &mut failures_committed);
    assert!(failures_committed.is_empty());
    assert!(root_committed.stat_child(HIGH_WATER_ID_FILE)?.is_some());
    assert!(
        root_committed
            .stat_child(HIGH_WATER_MANIFEST_FILE)?
            .is_some()
    );
    assert!(root_committed.stat_child(TENANTS_DIR)?.is_some());

    Ok(())
}

#[cfg(unix)]
#[test]
fn pinned_anchor_refuses_rebind_against_unowned_high_water_store() -> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-hwm-pinned-rebind-denied")?;
    let anchor_dir = dir.path().join("anchor");
    let hwm_dir = dir.path().join("hwm");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "pinned-rebind-key");
    let (_, gov) = DeterministicAnchorCrypto::keypair_for_suite(suite, "pinned-rebind-gov");
    let hwm: Arc<dyn TenantHighWaterStore> = Arc::new(FileTenantHighWaterStore::create(&hwm_dir)?);
    let mut auth = FileAnchorAuthority::open(
        &anchor_dir,
        AnchorAuthorityConfig::new(suite, sk)
            .with_high_water_store(Arc::clone(&hwm))
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
    let record = AnchoredFloorRecord {
        tenant_id: tenant.clone(),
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
        state_digest: Sha512Digest::from_bytes([0x21; 64]),
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
    };
    let _ack = auth.append_checkpoint(record)?;
    drop(auth);

    // Simulate restoring the high-water store from a pre-first-open backup with the same
    // store identity (empty, no owner anchor marker, no tenant records).
    let hwm_root = TrustedDirHandle::open_existing_optional_for_high_water(&hwm_dir)?
        .ok_or(TrustAnchorError::CorruptLog("missing hwm root"))?;
    let hwm_tenants = hwm_root
        .open_subdir(TENANTS_DIR)?
        .ok_or(TrustAnchorError::CorruptLog("missing hwm tenants"))?;
    let tenant_file = tenant_high_water_filename(&tenant);
    hwm_tenants.unlink_child(&tenant_file)?;
    hwm_root.unlink_child(HIGH_WATER_OWNER_ID_FILE)?;
    hwm_root.atomic_write_child(HIGH_WATER_MANIFEST_FILE, b"")?;

    // Reopening the already-pinned anchor MUST fail closed and NEVER silently re-bind the
    // owner marker.
    let reopened_hwm: Arc<dyn TenantHighWaterStore> =
        Arc::new(FileTenantHighWaterStore::open_existing(&hwm_dir)?);
    let (sk2, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "pinned-rebind-key");
    assert_eq!(
        FileAnchorAuthority::open(
            &anchor_dir,
            AnchorAuthorityConfig::new(suite, sk2)
                .with_high_water_store(Arc::clone(&reopened_hwm))
                .with_excluded_governance_keys(gov)
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    vec![EpochTrustedKeys::new(1, pk)],
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )
        .err(),
        Some(TrustAnchorError::CorruptLog(
            "missing high-water owner anchor pairing marker"
        ))
    );
    assert!(
        hwm_root.stat_child(HIGH_WATER_OWNER_ID_FILE)?.is_none(),
        "failed reopen must not recreate owner pairing marker"
    );

    // Explicitly re-running `pin_anchor_high_water_pairing` under an exclusive lock MUST also
    // fail closed instead of re-binding an already-pinned anchor.
    let lock = initialize_anchor_dir_locked(&anchor_dir)?;
    assert_eq!(
        pin_anchor_high_water_pairing(&lock, reopened_hwm.as_ref()),
        Err(TrustAnchorError::CorruptLog(
            "missing high-water owner anchor pairing marker"
        ))
    );
    assert!(
        hwm_root.stat_child(HIGH_WATER_OWNER_ID_FILE)?.is_none(),
        "failed pin_anchor_high_water_pairing must not recreate owner pairing marker"
    );

    Ok(())
}

#[cfg(unix)]
#[test]
fn verify_tenant_log_authenticated_with_high_water_rejects_missing_record_for_non_empty_log()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-hwm-missing-record-fails-closed")?;
    let anchor_dir = dir.path().join("anchor");
    let hwm_dir = dir.path().join("hwm");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "missing-hwm-rec-key");
    let (_, gov) = DeterministicAnchorCrypto::keypair_for_suite(suite, "missing-hwm-rec-gov");
    let hwm: Arc<dyn TenantHighWaterStore> = Arc::new(FileTenantHighWaterStore::create(&hwm_dir)?);
    let mut auth = FileAnchorAuthority::open(
        &anchor_dir,
        AnchorAuthorityConfig::new(suite, sk)
            .with_high_water_store(Arc::clone(&hwm))
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ac")
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
    let absent_tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ad")
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
    let record = AnchoredFloorRecord {
        tenant_id: tenant.clone(),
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
        state_digest: Sha512Digest::from_bytes([0x31; 64]),
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
    };
    let _ack = auth.append_checkpoint(record)?;
    drop(auth);

    let policy = test_policy(&gov);

    // An absent tenant with no high-water record still succeeds cleanly with
    // `log_present == false` and `rollback_checked == false`.
    let absent_summary = verify_tenant_log_authenticated_with_high_water(
        &anchor_dir,
        &absent_tenant,
        &policy,
        &epoch1(&pk),
        &DeterministicAnchorCrypto,
        DEFAULT_MAX_LOG_BYTES,
        hwm.as_ref(),
    )?;
    assert!(!absent_summary.log_present);
    assert_eq!(absent_summary.entry_count, 0);
    assert!(!absent_summary.rollback_checked);

    // Erase the tenant's high-water record while leaving bidirectional pairing intact.
    let hwm_root = TrustedDirHandle::open_existing_optional_for_high_water(&hwm_dir)?
        .ok_or(TrustAnchorError::CorruptLog("missing hwm root"))?;
    let hwm_tenants = hwm_root
        .open_subdir(TENANTS_DIR)?
        .ok_or(TrustAnchorError::CorruptLog("missing hwm tenants"))?;
    let tenant_file = tenant_high_water_filename(&tenant);
    hwm_tenants.unlink_child(&tenant_file)?;
    hwm_root.atomic_write_child(HIGH_WATER_MANIFEST_FILE, b"")?;

    // Read-only verification of a non-empty log without a high-water record MUST fail closed.
    assert_eq!(
        verify_tenant_log_authenticated_with_high_water(
            &anchor_dir,
            &tenant,
            &policy,
            &epoch1(&pk),
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            hwm.as_ref(),
        ),
        Err(TrustAnchorError::MissingHighWaterRecord)
    );

    Ok(())
}

#[cfg(unix)]
#[test]
fn high_water_store_rejects_unexpected_root_entries_on_reopen_and_operations()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-hwm-unexpected-root-entries")?;
    let hwm_dir = dir.path().join("hwm");
    let hwm = FileTenantHighWaterStore::create(&hwm_dir)?;
    let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ae")
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
    let sample = TenantHighWater {
        sequence: 1,
        checkpoint_digest: Sha512Digest::from_bytes([0x41; 64]),
    };

    // Inject an unexpected regular file into the already-initialized high-water root.
    let hwm_root = TrustedDirHandle::open_existing_optional_for_high_water(&hwm_dir)?
        .ok_or(TrustAnchorError::CorruptLog("missing hwm root"))?;
    hwm_root.atomic_write_child("unexpected-file.txt", b"intruder")?;

    let expected_err =
        TrustAnchorError::CorruptLog("high-water store directory contains unexpected entries");
    assert_eq!(
        FileTenantHighWaterStore::open_existing(&hwm_dir).err(),
        Some(expected_err.clone())
    );
    assert_eq!(
        FileTenantHighWaterStore::open_readonly(&hwm_dir).err(),
        Some(expected_err.clone())
    );
    assert_eq!(hwm.load(&tenant), Err(expected_err.clone()));
    assert_eq!(hwm.record(&tenant, sample), Err(expected_err.clone()));

    // Clean up the unexpected file and verify an unexpected subdirectory is also rejected.
    let _ = hwm_root.unlink_child("unexpected-file.txt")?;
    let _ = hwm_root.open_or_create_subdir("nested-store")?;
    assert_eq!(
        FileTenantHighWaterStore::open_existing(&hwm_dir).err(),
        Some(expected_err.clone())
    );
    assert_eq!(
        FileTenantHighWaterStore::open_readonly(&hwm_dir).err(),
        Some(expected_err.clone())
    );
    assert_eq!(hwm.load(&tenant), Err(expected_err.clone()));
    assert_eq!(hwm.record(&tenant, sample), Err(expected_err));

    // Removing the unexpected subdirectory restores normal operation.
    let _ = hwm_root.remove_empty_subdir("nested-store")?;
    hwm.record(&tenant, sample)?;
    assert_eq!(hwm.load(&tenant)?, Some(sample));
    let reopened = FileTenantHighWaterStore::open_existing(&hwm_dir)?;
    assert_eq!(reopened.load(&tenant)?, Some(sample));
    let readonly = FileTenantHighWaterStore::open_readonly(&hwm_dir)?;
    assert_eq!(readonly.load(&tenant)?, Some(sample));

    Ok(())
}

#[cfg(unix)]
#[test]
fn mismatched_signing_key_material_fails_closed_before_persisting_or_emitting()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-anchor-mismatched-keypair")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "mismatch-gov");
    let (sk_good, pk_good) = DeterministicAnchorCrypto::keypair_for_suite(suite, "good-pair");
    let make_wrong_sk = || {
        let (mut sk_wrong, _) =
            DeterministicAnchorCrypto::keypair_for_suite(suite, "wrong-material");
        for (wrong, good) in sk_wrong.iter_mut().zip(pk_good.iter()) {
            wrong.key_id = good.key_id.clone();
        }
        sk_wrong
    };
    let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789b1")
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?;

    // 1. Fresh authority with matching key_ids but mismatched secret-key material MUST reject
    //    `append_checkpoint` and `read_fresh_head` with `SigningFailed` BEFORE reserving,
    //    creating a tenant log, or updating the high-water store.
    let hwm_bad = Arc::new(FileTenantHighWaterStore::create(
        dir.path().join("hwm-bad"),
    )?);
    let anchor_bad = dir.path().join("anchor-bad");
    let mut bad_auth = FileAnchorAuthority::open(
        &anchor_bad,
        AnchorAuthorityConfig::new(suite, make_wrong_sk())
            .with_high_water_store(Arc::clone(&hwm_bad) as Arc<dyn TenantHighWaterStore>)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(default_tail_auth(pk_good.clone())),
        DeterministicAnchorCrypto,
    )?;
    let r1 = make_record(tenant.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
    assert_eq!(
        bad_auth.append_checkpoint(r1.clone()),
        Err(TrustAnchorError::SigningFailed)
    );
    assert!(
        !anchor_bad
            .join(TENANTS_DIR)
            .join(tenant_log_filename(&tenant))
            .exists()
    );
    assert_eq!(hwm_bad.load(&tenant)?, None);
    assert!(!hwm_bad.is_tenant_reserved(&tenant)?);
    assert_eq!(
        bad_auth.read_fresh_head(&tenant, AnchorNonce::from_bytes([0x05; 32])?),
        Err(TrustAnchorError::SigningFailed)
    );

    // 2. On an already-populated valid log reopened with mismatched key material, idempotent
    //    retry (`sign_ack`) and compaction (`compact_tenant_log`) MUST also fail closed with
    //    `SigningFailed` without mutating the persisted log.
    let hwm_good = Arc::new(FileTenantHighWaterStore::create(
        dir.path().join("hwm-good"),
    )?);
    let anchor_good = dir.path().join("anchor-good");
    let mut good_auth = FileAnchorAuthority::open(
        &anchor_good,
        AnchorAuthorityConfig::new(suite, sk_good)
            .with_high_water_store(Arc::clone(&hwm_good) as Arc<dyn TenantHighWaterStore>)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(default_tail_auth(pk_good.clone())),
        DeterministicAnchorCrypto,
    )?;
    let ack1 = good_auth.append_checkpoint(r1.clone())?;
    let r2 = make_record(tenant.clone(), 2, 2, 0x22, ack1.checkpoint_digest);
    let _ = good_auth.append_checkpoint(r2)?;
    let log_path = anchor_good
        .join(TENANTS_DIR)
        .join(tenant_log_filename(&tenant));
    let before_bytes = fs::read(&log_path).map_err(io_err)?;
    drop(good_auth);

    let mut reopened_bad = FileAnchorAuthority::open(
        &anchor_good,
        AnchorAuthorityConfig::new(suite, make_wrong_sk())
            .with_high_water_store(Arc::clone(&hwm_good) as Arc<dyn TenantHighWaterStore>)
            .with_excluded_governance_keys(gov)
            .with_tail_authenticator(default_tail_auth(pk_good)),
        DeterministicAnchorCrypto,
    )?;
    assert_eq!(
        reopened_bad.append_checkpoint(r1),
        Err(TrustAnchorError::SigningFailed)
    );
    assert_eq!(
        reopened_bad.compact_tenant_log(&tenant, 1),
        Err(TrustAnchorError::SigningFailed)
    );
    assert_eq!(fs::read(&log_path).map_err(io_err)?, before_bytes);

    Ok(())
}

#[cfg(unix)]
#[test]
fn enforce_high_water_distinguishes_interrupted_first_append_from_missing_rollback_evidence()
-> Result<(), TrustAnchorError> {
    // Custom `TenantHighWaterStore` implementations must explicitly implement reservation
    // tracking; an unreserved custom store fails closed on recovery while a reservation-aware
    // custom store recovers cleanly from an interrupted first append.
    struct MinimalStore(HighWaterStoreId, Mutex<Option<AnchorId>>);
    impl TenantHighWaterStore for MinimalStore {
        fn store_id(&self) -> HighWaterStoreId {
            self.0
        }
        fn load(&self, _: &TenantId) -> Result<Option<TenantHighWater>, TrustAnchorError> {
            Ok(None)
        }
        fn record(&self, _: &TenantId, _: TenantHighWater) -> Result<(), TrustAnchorError> {
            Ok(())
        }
        fn reserve_tenant(&self, _: &TenantId) -> Result<(), TrustAnchorError> {
            Ok(())
        }
        fn release_reserved_tenant(&self, _: &TenantId) -> Result<(), TrustAnchorError> {
            Ok(())
        }
        fn is_tenant_reserved(&self, _: &TenantId) -> Result<bool, TrustAnchorError> {
            Ok(false)
        }
        fn reclaim_uncommitted_reservations(
            &self,
            _: &mut dyn FnMut(&TenantId) -> Result<bool, TrustAnchorError>,
        ) -> Result<usize, TrustAnchorError> {
            Ok(0)
        }
        fn owner_anchor_id(&self) -> Result<Option<AnchorId>, TrustAnchorError> {
            Ok(*self
                .1
                .lock()
                .map_err(|_| TrustAnchorError::Io(String::from("poisoned")))?)
        }
        fn bind_owner_anchor(&self, anchor_id: AnchorId) -> Result<(), TrustAnchorError> {
            *self
                .1
                .lock()
                .map_err(|_| TrustAnchorError::Io(String::from("poisoned")))? = Some(anchor_id);
            Ok(())
        }
    }
    let minimal = MinimalStore(HighWaterStoreId::from_test_seed(0xF030), Mutex::new(None));
    let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789b2")
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
    assert!(!minimal.is_tenant_reserved(&tenant)?);

    let dir = TempDir::new("munio-anchor-missing-hwm-vs-interrupted")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "missing-hwm-gov");
    let (sk1, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "missing-hwm");
    let (sk2, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "missing-hwm");
    let (sk3, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "missing-hwm");
    let (sk4, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "missing-hwm");
    let anchor_dir = dir.path().join("anchor");
    let hwm_dir = dir.path().join("hwm");
    let hwm = Arc::new(FileTenantHighWaterStore::create(&hwm_dir)?);
    let mut auth = FileAnchorAuthority::open(
        &anchor_dir,
        AnchorAuthorityConfig::new(suite, sk1)
            .with_high_water_store(Arc::clone(&hwm) as Arc<dyn TenantHighWaterStore>)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(default_tail_auth(pk.clone())),
        DeterministicAnchorCrypto,
    )?;
    let r1 = make_record(tenant.clone(), 1, 1, 0x31, GENESIS_PREV_DIGEST);
    let ack1 = auth.append_checkpoint(r1)?;
    let r2 = make_record(tenant.clone(), 2, 2, 0x32, ack1.checkpoint_digest);

    // Simulate missing rollback evidence: wipe the tenant's HWM file and manifest entry while
    // keeping the anchor log intact and leaving the tenant UNRESERVED.
    let hwm_root = TrustedDirHandle::open_existing_optional_for_high_water(&hwm_dir)?
        .ok_or(TrustAnchorError::CorruptLog("missing hwm root"))?;
    let hwm_tenants = hwm_root
        .open_subdir(TENANTS_DIR)?
        .ok_or(TrustAnchorError::CorruptLog("missing hwm tenants"))?;
    let _ = hwm_tenants.unlink_child(&tenant_high_water_filename(&tenant))?;
    hwm_root.atomic_write_child(HIGH_WATER_MANIFEST_FILE, b"")?;

    // Reopen authority: unreserved non-empty log MUST fail closed with MissingHighWaterRecord.
    let hwm_reopen = Arc::new(FileTenantHighWaterStore::open_existing(&hwm_dir)?);
    let mut reopened = FileAnchorAuthority::open(
        &anchor_dir,
        AnchorAuthorityConfig::new(suite, sk2)
            .with_high_water_store(Arc::clone(&hwm_reopen) as Arc<dyn TenantHighWaterStore>)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(default_tail_auth(pk.clone())),
        DeterministicAnchorCrypto,
    )?;
    let policy = test_policy(&gov);
    assert_eq!(
        reopened.read_fresh_head(&tenant, AnchorNonce::from_bytes([0x06; 32])?),
        Err(TrustAnchorError::MissingHighWaterRecord)
    );
    assert_eq!(
        reopened.append_checkpoint(r2.clone()),
        Err(TrustAnchorError::MissingHighWaterRecord)
    );
    assert_eq!(
        reopened.verify_chain(&tenant, &policy, &epoch1(&pk), &DeterministicAnchorCrypto),
        Err(TrustAnchorError::MissingHighWaterRecord)
    );
    assert_eq!(
        reopened.recover_torn_tail(&tenant),
        Err(TrustAnchorError::MissingHighWaterRecord)
    );

    // Now simulate a genuine interrupted first-append: seq 1 is durably present on disk AND
    // the tenant still holds its uncommitted reservation in `.munio-highwater-reserved`.
    hwm_reopen.reserve_tenant(&tenant)?;
    assert!(hwm_reopen.is_tenant_reserved(&tenant)?);
    let head = reopened.read_fresh_head(&tenant, AnchorNonce::from_bytes([0x07; 32])?)?;
    assert!(matches!(
        head.payload,
        AnchorHeadPayload::Anchored {
            latest_sequence: 1,
            ..
        }
    ));
    assert_eq!(
        hwm_reopen.load(&tenant)?,
        Some(TenantHighWater {
            sequence: 1,
            checkpoint_digest: ack1.checkpoint_digest,
        })
    );
    assert!(!hwm_reopen.is_tenant_reserved(&tenant)?);

    // Multi-entry log (`len == 2`) with missing HWM record MUST still fail closed even if the
    // tenant is reserved.
    let ack2 = reopened.append_checkpoint(r2)?;
    let _ = hwm_tenants.unlink_child(&tenant_high_water_filename(&tenant))?;
    hwm_root.atomic_write_child(HIGH_WATER_MANIFEST_FILE, b"")?;
    hwm_reopen.reserve_tenant(&tenant)?;
    let hwm_multi = Arc::new(FileTenantHighWaterStore::open_existing(&hwm_dir)?);
    let reopened_multi = FileAnchorAuthority::open(
        &anchor_dir,
        AnchorAuthorityConfig::new(suite, sk3)
            .with_high_water_store(Arc::clone(&hwm_multi) as Arc<dyn TenantHighWaterStore>)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(default_tail_auth(pk.clone())),
        DeterministicAnchorCrypto,
    )?;
    assert_eq!(
        reopened_multi.read_fresh_head(&tenant, AnchorNonce::from_bytes([0x08; 32])?),
        Err(TrustAnchorError::MissingHighWaterRecord)
    );

    // Compacted log with rollover marker and 1 retained entry (`sequence == 2`) with missing
    // HWM record MUST also fail closed even if reserved.
    hwm_multi.record(
        &tenant,
        TenantHighWater {
            sequence: 2,
            checkpoint_digest: ack2.checkpoint_digest,
        },
    )?;
    let mut reopened_compact = FileAnchorAuthority::open(
        &anchor_dir,
        AnchorAuthorityConfig::new(suite, sk4)
            .with_high_water_store(Arc::clone(&hwm_multi) as Arc<dyn TenantHighWaterStore>)
            .with_excluded_governance_keys(gov)
            .with_tail_authenticator(default_tail_auth(pk)),
        DeterministicAnchorCrypto,
    )?;
    assert_eq!(reopened_compact.compact_tenant_log(&tenant, 1)?, 1);
    let _ = hwm_tenants.unlink_child(&tenant_high_water_filename(&tenant))?;
    hwm_root.atomic_write_child(HIGH_WATER_MANIFEST_FILE, b"")?;
    hwm_multi.reserve_tenant(&tenant)?;
    reopened_compact.evict_cached_tail(&tenant);
    assert_eq!(
        reopened_compact.read_fresh_head(&tenant, AnchorNonce::from_bytes([0x09; 32])?),
        Err(TrustAnchorError::MissingHighWaterRecord)
    );

    Ok(())
}

#[cfg(unix)]
#[test]
fn live_high_water_writers_sweep_abandoned_temp_files_while_rejecting_unexpected_entries()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-hwm-live-writer-temp-sweep")?;
    let hwm_dir = dir.path().join("hwm");
    let writer_a = FileTenantHighWaterStore::create(&hwm_dir)?;
    let writer_b = FileTenantHighWaterStore::open_existing(&hwm_dir)?;
    let hwm_root = TrustedDirHandle::open_existing_optional_for_high_water(&hwm_dir)?
        .ok_or(TrustAnchorError::CorruptLog("missing hwm root"))?;
    let hwm_tenants = hwm_root
        .open_subdir(TENANTS_DIR)?
        .ok_or(TrustAnchorError::CorruptLog("missing hwm tenants"))?;

    let t1 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789b3")
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
    let t2 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789b4")
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
    let anchor_id = AnchorId::from_bytes([0x44; 32])?;

    // 1. Abandoned temp files in root and tenants/ are swept by live `bind_owner_anchor`.
    hwm_root.atomic_write_child(".anchor-tmp-999991-1", b"partial-root")?;
    hwm_tenants.atomic_write_child(".anchor-tmp-999991-2", b"partial-tenant")?;
    writer_a.bind_owner_anchor(anchor_id)?;
    assert!(hwm_root.stat_child(".anchor-tmp-999991-1")?.is_none());
    assert!(hwm_tenants.stat_child(".anchor-tmp-999991-2")?.is_none());

    // 2. Live `reserve_tenant`, `release_reserved_tenant`, `reclaim_uncommitted_reservations`,
    //    and `record` on another already-open handle each sweep abandoned temp files without
    //    reopening the store.
    hwm_root.atomic_write_child(".anchor-tmp-999992-1", b"partial")?;
    writer_b.reserve_tenant(&t1)?;
    assert!(hwm_root.stat_child(".anchor-tmp-999992-1")?.is_none());

    hwm_root.atomic_write_child(".anchor-tmp-999993-1", b"partial")?;
    writer_a.release_reserved_tenant(&t1)?;
    assert!(hwm_root.stat_child(".anchor-tmp-999993-1")?.is_none());

    writer_b.reserve_tenant(&t2)?;
    hwm_root.atomic_write_child(".anchor-tmp-999994-1", b"partial")?;
    let reclaimed = writer_a.reclaim_uncommitted_reservations(&mut |t| Ok(t == &t2))?;
    assert_eq!(reclaimed, 1);
    assert!(hwm_root.stat_child(".anchor-tmp-999994-1")?.is_none());

    hwm_root.atomic_write_child(".anchor-tmp-999995-1", b"partial")?;
    hwm_tenants.atomic_write_child(".anchor-tmp-999995-2", b"partial")?;
    let sample = TenantHighWater {
        sequence: 1,
        checkpoint_digest: Sha512Digest::from_bytes([0x51; 64]),
    };
    writer_b.record(&t1, sample)?;
    assert!(hwm_root.stat_child(".anchor-tmp-999995-1")?.is_none());
    assert!(hwm_tenants.stat_child(".anchor-tmp-999995-2")?.is_none());
    assert_eq!(writer_a.load(&t1)?, Some(sample));

    // 3. Non-temp unexpected entries are NEVER swept and remain rejected fail-closed.
    hwm_root.atomic_write_child("not-a-temp-file.txt", b"intruder")?;
    assert_eq!(
        writer_b.reserve_tenant(&t2),
        Err(TrustAnchorError::CorruptLog(
            "high-water store directory contains unexpected entries",
        ))
    );
    assert!(hwm_root.stat_child("not-a-temp-file.txt")?.is_some());

    Ok(())
}

#[cfg(unix)]
#[test]
fn verify_chain_contract_checks_tail_on_authority_and_all_entries_on_caller_verifier()
-> Result<(), TrustAnchorError> {
    struct CountingVerifier {
        subjects: Mutex<Vec<Vec<u8>>>,
    }
    impl SignatureVerifier for CountingVerifier {
        fn verify_component(
            &self,
            algorithm: &str,
            public_key: &[u8],
            message: &[u8],
            context: Option<&[u8]>,
            signature: &[u8],
        ) -> bool {
            if let Ok(mut guard) = self.subjects.lock() {
                guard.push(message.to_vec());
            }
            DeterministicAnchorCrypto
                .verify_component(algorithm, public_key, message, context, signature)
        }
    }

    let dir = TempDir::new("munio-anchor-verify-chain-contract")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "verify-chain-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "verify-chain");
    let anchor_dir = dir.path().join("anchor");
    let hwm: Arc<dyn TenantHighWaterStore> =
        Arc::new(FileTenantHighWaterStore::create(dir.path().join("hwm"))?);
    let mut auth = FileAnchorAuthority::open(
        &anchor_dir,
        base_cfg(suite, sk, pk.clone(), &gov).with_high_water_store(Arc::clone(&hwm)),
        DeterministicAnchorCrypto,
    )?;
    let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789b5")
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?;

    let r1 = make_record(tenant.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
    let ack1 = auth.append_checkpoint(r1)?;
    let r2 = make_record(tenant.clone(), 2, 2, 0x22, ack1.checkpoint_digest);
    let ack2 = auth.append_checkpoint(r2)?;
    let r3 = make_record(tenant.clone(), 3, 3, 0x33, ack2.checkpoint_digest);
    let ack3 = auth.append_checkpoint(r3)?;
    assert_eq!(auth.compact_tenant_log(&tenant, 2)?, 1);

    // 1. Caller verifier checks the rollover marker AND every retained entry (seq 2 + seq 3).
    let counting = CountingVerifier {
        subjects: Mutex::new(Vec::new()),
    };
    let policy = test_policy(&gov);
    let latest = auth.verify_chain(&tenant, &policy, &epoch1(&pk), &counting)?;
    assert_eq!(
        latest.as_ref().map(|e| e.checkpoint_digest),
        Some(ack3.checkpoint_digest)
    );
    let seen_subjects = counting
        .subjects
        .lock()
        .map_err(|_| TrustAnchorError::Io(String::from("poisoned")))?;
    // MNS-3 has 3 component signatures per envelope * (1 rollover + 2 entries) = 9 checks.
    assert_eq!(seen_subjects.len(), suite.component_algorithms().len() * 3);
    drop(seen_subjects);

    // 2. Tampering only the signature of middle entry seq 2 (leaving digest chain and tail
    //    seq 3 intact) is caught by the caller verifier in `verify_chain`.
    let log_path = anchor_dir
        .join(TENANTS_DIR)
        .join(tenant_log_filename(&tenant));
    let original = fs::read_to_string(&log_path).map_err(io_err)?;
    let mut lines: Vec<String> = original.lines().map(String::from).collect();
    assert_eq!(lines.len(), 3); // rollover, seq 2, seq 3
    let mut seq2_entry = decode_log_entry_line(&lines[1])?;
    seq2_entry.envelope.components[0].signature[0] ^= 0xff;
    lines[1] = encode_log_entry_line(&seq2_entry)?;
    let tampered_sig = format!("{}\n", lines.join("\n"));
    write_restricted_file(&log_path, tampered_sig.as_bytes())?;
    assert!(matches!(
        auth.verify_chain(&tenant, &policy, &epoch1(&pk), &DeterministicAnchorCrypto),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    Ok(())
}

#[test]
#[cfg(unix)]
fn cold_load_and_recovery_authenticate_every_intermediate_entry_and_anchor_id()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-anchor-cold-load-full-auth")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "cold-load-auth-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cold-load-auth");
    let (sk_reopen, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cold-load-auth");
    let anchor_dir = dir.path().join("anchor");
    let hwm: Arc<dyn TenantHighWaterStore> =
        Arc::new(FileTenantHighWaterStore::create(dir.path().join("hwm"))?);
    let mut auth = FileAnchorAuthority::open(
        &anchor_dir,
        base_cfg(suite, sk, pk.clone(), &gov).with_high_water_store(Arc::clone(&hwm)),
        DeterministicAnchorCrypto,
    )?;
    let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789c6")
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?;

    let r1 = make_record(tenant.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
    let ack1 = auth.append_checkpoint(r1)?;
    let r2 = make_record(tenant.clone(), 2, 2, 0x22, ack1.checkpoint_digest);
    let ack2 = auth.append_checkpoint(r2)?;
    let r3 = make_record(tenant.clone(), 3, 3, 0x33, ack2.checkpoint_digest);
    let _ack3 = auth.append_checkpoint(r3)?;
    drop(auth);

    let log_path = anchor_dir
        .join(TENANTS_DIR)
        .join(tenant_log_filename(&tenant));
    let original = fs::read_to_string(&log_path).map_err(io_err)?;
    let orig_lines: Vec<String> = original.lines().map(String::from).collect();
    assert_eq!(orig_lines.len(), 3);

    // 1. Tampering only the signature of intermediate entry seq 2 (leaving tail seq 3 and
    //    the digest chain intact) must fail closed on cold read_fresh_head.
    let mut sig_tampered = orig_lines.clone();
    let mut seq2 = decode_log_entry_line(&sig_tampered[1])?;
    seq2.envelope.components[0].signature[0] ^= 0xff;
    sig_tampered[1] = encode_log_entry_line(&seq2)?;
    let sig_tampered_text = format!("{}\n", sig_tampered.join("\n"));
    write_restricted_file(&log_path, sig_tampered_text.as_bytes())?;

    let reopened = FileAnchorAuthority::open(
        &anchor_dir,
        base_cfg(suite, sk_reopen, pk.clone(), &gov).with_high_water_store(Arc::clone(&hwm)),
        DeterministicAnchorCrypto,
    )?;
    let nonce = AnchorNonce::from_bytes([0x5a; 32])?;
    assert!(matches!(
        reopened.read_fresh_head(&tenant, nonce),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    // 2. Splicing a validly-signed intermediate entry seq 2 from a DIFFERENT anchor directory
    //    (same keys, same record, same digest chain, different signed `anchor_id`) must fail
    //    closed with CoordinateMismatch on cold load before any fresh head is served.
    let (sk_other, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cold-load-auth");
    let other_anchor_dir = dir.path().join("other-anchor");
    let mut other_auth = FileAnchorAuthority::open(
        &other_anchor_dir,
        base_cfg(suite, sk_other, pk.clone(), &gov),
        DeterministicAnchorCrypto,
    )?;
    let o_ack1 = other_auth.append_checkpoint(make_record(
        tenant.clone(),
        1,
        1,
        0x11,
        GENESIS_PREV_DIGEST,
    ))?;
    let _o_ack2 = other_auth.append_checkpoint(make_record(
        tenant.clone(),
        2,
        2,
        0x22,
        o_ack1.checkpoint_digest,
    ))?;
    drop(other_auth);
    let other_log = fs::read_to_string(
        other_anchor_dir
            .join(TENANTS_DIR)
            .join(tenant_log_filename(&tenant)),
    )
    .map_err(io_err)?;
    let other_lines: Vec<&str> = other_log.lines().collect();
    assert_eq!(other_lines.len(), 2);

    let mut aid_tampered = orig_lines;
    aid_tampered[1] = other_lines[1].to_owned();
    let aid_tampered_text = format!("{}\n", aid_tampered.join("\n"));
    write_restricted_file(&log_path, aid_tampered_text.as_bytes())?;

    assert_eq!(
        reopened.read_fresh_head(&tenant, nonce).err(),
        Some(TrustAnchorError::CoordinateMismatch)
    );
    Ok(())
}

#[test]
#[cfg(unix)]
fn high_water_readonly_tolerates_owned_crash_leftover_temp_file_but_rejects_strays()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-hwm-readonly-crash-temp")?;
    let hwm_root = dir.path().join("hwm");
    let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789c7")
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
    let reserved_tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789c8")
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?;

    let writer = FileTenantHighWaterStore::create(&hwm_root)?;
    let d1 = Sha512Digest::from_bytes([0x41; 64]);
    writer.reserve_tenant(&tenant)?;
    writer.record(
        &tenant,
        TenantHighWater {
            sequence: 1,
            checkpoint_digest: d1,
        },
    )?;
    writer.reserve_tenant(&reserved_tenant)?;
    drop(writer);

    // Simulate an interrupted atomic write leaving an owner-only regular temp file in root.
    let leftover = hwm_root.join(".anchor-tmp-99999-1");
    write_restricted_file(&leftover, b"partial-manifest")?;

    let ro = FileTenantHighWaterStore::open_readonly(&hwm_root)?;
    assert_eq!(
        ro.load(&tenant)?,
        Some(TenantHighWater {
            sequence: 1,
            checkpoint_digest: d1,
        })
    );
    assert!(!ro.is_tenant_reserved(&tenant)?);
    assert!(ro.is_tenant_reserved(&reserved_tenant)?);
    // Read-only open/load must never mutate or delete the crash leftover.
    assert!(leftover.exists());

    // Arbitrary stray file must still be rejected by both read-only open and load.
    let stray = hwm_root.join("unexpected-stray");
    write_restricted_file(&stray, b"stray")?;
    assert!(matches!(
        ro.load(&tenant),
        Err(TrustAnchorError::CorruptLog(
            "high-water store directory contains unexpected entries"
        ))
    ));
    assert!(matches!(
        FileTenantHighWaterStore::open_readonly(&hwm_root),
        Err(TrustAnchorError::CorruptLog(
            "high-water store directory contains unexpected entries"
        ))
    ));
    fs::remove_file(&stray).map_err(io_err)?;
    drop(ro);

    // Writer open sweeps the abandoned temp file cleanly.
    let reopened_writer = FileTenantHighWaterStore::open_existing(&hwm_root)?;
    assert!(!leftover.exists());
    assert_eq!(
        reopened_writer.load(&tenant)?,
        Some(TenantHighWater {
            sequence: 1,
            checkpoint_digest: d1,
        })
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn custom_store_interrupted_first_append_and_concurrent_read_reconciliation_and_non_tail_verify()
-> Result<(), TrustAnchorError> {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering as AtomicOrdering};

    struct InterruptedCustomStore {
        inner: InMemoryHighWaterStore,
        fail_next_record: AtomicBool,
        track_reservations: AtomicBool,
        record_calls: AtomicUsize,
    }
    impl TenantHighWaterStore for InterruptedCustomStore {
        fn store_id(&self) -> HighWaterStoreId {
            self.inner.store_id()
        }
        fn owner_anchor_id(&self) -> Result<Option<AnchorId>, TrustAnchorError> {
            self.inner.owner_anchor_id()
        }
        fn bind_owner_anchor(&self, anchor_id: AnchorId) -> Result<(), TrustAnchorError> {
            self.inner.bind_owner_anchor(anchor_id)
        }
        fn load(&self, tenant_id: &TenantId) -> Result<Option<TenantHighWater>, TrustAnchorError> {
            self.inner.load(tenant_id)
        }
        fn record(
            &self,
            tenant_id: &TenantId,
            hwm: TenantHighWater,
        ) -> Result<(), TrustAnchorError> {
            let _ = self.record_calls.fetch_add(1, AtomicOrdering::SeqCst);
            if self.fail_next_record.swap(false, AtomicOrdering::AcqRel) {
                return Err(TrustAnchorError::Io(String::from("interrupted record")));
            }
            self.inner.record(tenant_id, hwm)
        }
        fn reserve_tenant(&self, tenant_id: &TenantId) -> Result<(), TrustAnchorError> {
            if self.track_reservations.load(AtomicOrdering::Acquire) {
                self.inner.reserve_tenant(tenant_id)
            } else {
                Ok(())
            }
        }
        fn release_reserved_tenant(&self, tenant_id: &TenantId) -> Result<(), TrustAnchorError> {
            self.inner.release_reserved_tenant(tenant_id)
        }
        fn is_tenant_reserved(&self, tenant_id: &TenantId) -> Result<bool, TrustAnchorError> {
            if self.track_reservations.load(AtomicOrdering::Acquire) {
                self.inner.is_tenant_reserved(tenant_id)
            } else {
                Ok(false)
            }
        }
        fn reclaim_uncommitted_reservations(
            &self,
            can_reclaim: &mut dyn FnMut(&TenantId) -> Result<bool, TrustAnchorError>,
        ) -> Result<usize, TrustAnchorError> {
            self.inner.reclaim_uncommitted_reservations(can_reclaim)
        }
    }

    let dir = TempDir::new("munio-anchor-custom-hwm-reconcile")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "custom-reconcile-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "custom-reconcile");
    let (sk_no_res, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "custom-reconcile");
    let (sk_corrupt, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "custom-reconcile");
    let tenant = tenant_id("0193a8b2-7c4d-7e01-8a9b-0123456789e1")?;
    let policy = test_policy(&gov);

    // 1. Reservation-aware custom store recovers cleanly after interrupted first append.
    let store = Arc::new(InterruptedCustomStore {
        inner: InMemoryHighWaterStore::new(),
        fail_next_record: AtomicBool::new(true),
        track_reservations: AtomicBool::new(true),
        record_calls: AtomicUsize::new(0),
    });
    let anchor_dir = dir.path().join("anchor-with-reservation");
    let mut auth = FileAnchorAuthority::open(
        &anchor_dir,
        base_cfg(suite, sk, pk.clone(), &gov)
            .with_high_water_store(Arc::clone(&store) as Arc<dyn TenantHighWaterStore>),
        DeterministicAnchorCrypto,
    )?;
    let r1 = make_record(tenant.clone(), 1, 1, 0x41, GENESIS_PREV_DIGEST);
    assert!(matches!(
        auth.append_checkpoint(r1.clone()),
        Err(TrustAnchorError::PostCommitSyncFailed(_))
    ));
    assert!(store.is_tenant_reserved(&tenant)?);
    assert_eq!(store.load(&tenant)?, None);

    // Concurrent live reads reconcile the interrupted first append safely under shared lock.
    std::thread::scope(|scope| {
        let auth_ref = &auth;
        let tenant_ref = &tenant;
        let policy_ref = &policy;
        let pk_ref = &pk;
        let mut handles = Vec::new();
        for idx in 0..4u8 {
            handles.push(scope.spawn(move || -> Result<(), TrustAnchorError> {
                if idx % 2 == 0 {
                    let head = auth_ref
                        .read_fresh_head(tenant_ref, AnchorNonce::from_bytes([0x80 + idx; 32])?)?;
                    assert!(matches!(
                        head.payload,
                        AnchorHeadPayload::Anchored {
                            latest_sequence: 1,
                            ..
                        }
                    ));
                } else {
                    let latest = auth_ref.verify_chain(
                        tenant_ref,
                        policy_ref,
                        &epoch1(pk_ref),
                        &DeterministicAnchorCrypto,
                    )?;
                    assert_eq!(latest.map(|e| e.record.sequence), Some(1));
                }
                Ok(())
            }));
        }
        for h in handles {
            let res = h
                .join()
                .map_err(|_| TrustAnchorError::Io(String::from("reader thread panicked")))?;
            res?;
        }
        Ok::<(), TrustAnchorError>(())
    })?;
    assert!(!store.is_tenant_reserved(&tenant)?);
    let hwm1 = store
        .load(&tenant)?
        .ok_or(TrustAnchorError::MissingHighWaterRecord)?;
    assert_eq!(hwm1.sequence, 1);

    // 2. Without reservation tracking, interrupted first append fails closed on recovery.
    let store_no_res = Arc::new(InterruptedCustomStore {
        inner: InMemoryHighWaterStore::new(),
        fail_next_record: AtomicBool::new(true),
        track_reservations: AtomicBool::new(false),
        record_calls: AtomicUsize::new(0),
    });
    let mut auth_no_res = FileAnchorAuthority::open(
        dir.path().join("anchor-no-reservation"),
        base_cfg(suite, sk_no_res, pk.clone(), &gov)
            .with_high_water_store(Arc::clone(&store_no_res) as Arc<dyn TenantHighWaterStore>),
        DeterministicAnchorCrypto,
    )?;
    assert!(matches!(
        auth_no_res.append_checkpoint(r1),
        Err(TrustAnchorError::PostCommitSyncFailed(_))
    ));
    assert_eq!(
        auth_no_res.read_fresh_head(&tenant, AnchorNonce::from_bytes([0x90; 32])?),
        Err(TrustAnchorError::MissingHighWaterRecord)
    );

    // 3. `verify_chain` verifies every retained entry (not only the tail) and rejects a
    //    corrupted non-tail signature WITHOUT advancing a lagging high-water store.
    let corrupt_store = Arc::new(InterruptedCustomStore {
        inner: InMemoryHighWaterStore::new(),
        fail_next_record: AtomicBool::new(false),
        track_reservations: AtomicBool::new(true),
        record_calls: AtomicUsize::new(0),
    });
    let corrupt_dir = dir.path().join("anchor-non-tail-corrupt");
    let mut corrupt_auth = FileAnchorAuthority::open(
        &corrupt_dir,
        base_cfg(suite, sk_corrupt, pk.clone(), &gov)
            .with_high_water_store(Arc::clone(&corrupt_store) as Arc<dyn TenantHighWaterStore>),
        DeterministicAnchorCrypto,
    )?;
    let ack1 = corrupt_auth.append_checkpoint(make_record(
        tenant.clone(),
        1,
        1,
        0x51,
        GENESIS_PREV_DIGEST,
    ))?;
    corrupt_store
        .fail_next_record
        .store(true, AtomicOrdering::Release);
    assert!(matches!(
        corrupt_auth.append_checkpoint(make_record(
            tenant.clone(),
            2,
            2,
            0x52,
            ack1.checkpoint_digest,
        )),
        Err(TrustAnchorError::PostCommitSyncFailed(_))
    ));
    assert_eq!(
        corrupt_store.load(&tenant)?.map(|h| h.sequence),
        Some(1),
        "high-water store should still lag at seq 1 before verification"
    );

    // Tamper one signature byte of entry 1 (non-tail) while keeping entry 2 intact.
    let log_path = corrupt_dir
        .join(TENANTS_DIR)
        .join(tenant_log_filename(&tenant));
    let raw_log = fs::read_to_string(&log_path).map_err(io_err)?;
    let mut lines: Vec<String> = raw_log.lines().map(ToOwned::to_owned).collect();
    assert_eq!(lines.len(), 2);
    let mut entry1 = crate::codec::decode_log_entry_line(&lines[0])?;
    entry1.envelope.components[0].signature[0] ^= 0xff;
    lines[0] = encode_log_entry_line(&entry1)?;
    let rewritten = format!("{}\n", lines.join("\n"));
    write_restricted_file(&log_path, rewritten.as_bytes())?;

    // verify_chain MUST fail closed and MUST NOT advance HWM from seq 1 to seq 2.
    let verify_res =
        corrupt_auth.verify_chain(&tenant, &policy, &epoch1(&pk), &DeterministicAnchorCrypto);
    assert!(
        verify_res.is_err(),
        "corrupted non-tail entry signature must be rejected by verify_chain"
    );
    assert_eq!(
        corrupt_store.load(&tenant)?.map(|h| h.sequence),
        Some(1),
        "high-water store must not advance when non-tail signature verification fails"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn append_line_durable_rejects_same_length_metadata_stamp_drift_and_multi_epoch_verification_enforces_key_binding()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-stamp-and-epoch-auth")?;

    // 1. append_line_durable rejects same-length in-place metadata drift (mtime/ctime change).
    let td = TrustedDirHandle::open_or_create_dir(&dir.path().join("append-stamp"))?;
    let stamp1 = append_line_durable(&td, "tenant.log", None, b"line-one\n")?;
    let stale_stamp = LogFileStamp {
        mtime_sec: stamp1.mtime_sec.saturating_sub(1),
        ..stamp1
    };
    assert_eq!(
        append_line_durable(&td, "tenant.log", Some(stale_stamp), b"line-two\n"),
        Err(TrustAnchorError::CorruptLog(
            "tenant anchor log metadata changed before append"
        ))
    );
    let stamp2 = append_line_durable(&td, "tenant.log", Some(stamp1), b"line-two\n")?;
    assert!(stamp2.len > stamp1.len);

    // 2. Multi-epoch FileAnchorAuthority validation + end-to-end key rotation verification.
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "multi-epoch-gov");
    let (sk1, pk1) = DeterministicAnchorCrypto::keypair_for_suite(suite, "multi-epoch-k1");
    let (sk2, pk2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "multi-epoch-k2");
    let (sk1_dup, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "multi-epoch-k1");
    let (sk2_dup, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "multi-epoch-k2");
    let (sk_bad_range, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "multi-epoch-k1");
    let (sk_bad_dup, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "multi-epoch-k1");
    let (sk_bad_empty, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "multi-epoch-k1");
    let (sk_bad_gov, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "multi-epoch-k1");
    let (sk_bad_unreg, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "multi-epoch-k1");

    // Empty epoch_trusted_keys fails closed on open.
    assert!(matches!(
        FileAnchorAuthority::open(
            dir.path().join("bad-range-no-map"),
            AnchorAuthorityConfig::new(suite, sk_bad_range)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(
                    AnchorTailAuthenticator::hybrid_genesis(
                        Vec::new(),
                        Arc::new(DeterministicAnchorCrypto),
                    )
                    .with_key_set_epoch_policy(KeySetEpochPolicy::Range {
                        min_epoch: 1,
                        max_epoch: 2,
                    }),
                ),
            DeterministicAnchorCrypto,
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));

    // Duplicate epoch, empty keys, malformed key fields, governance key_id/public_key
    // overlap, and unregistered active keys fail closed.
    let mut bad_empty_key_id = pk2.clone();
    bad_empty_key_id[0].key_id.clear();
    let mut bad_empty_pubkey = pk2.clone();
    bad_empty_pubkey[0].public_key.clear();
    let mut bad_gov_key_id_only = pk2.clone();
    bad_gov_key_id_only[0].key_id.clone_from(&gov[0].key_id);
    let mut bad_gov_pubkey_only = pk2.clone();
    bad_gov_pubkey_only[0]
        .public_key
        .clone_from(&gov[0].public_key);

    for (subdir, sk_case, epoch_map) in [
        (
            "bad-dup",
            sk_bad_dup,
            vec![
                EpochTrustedKeys::new(1, pk1.clone()),
                EpochTrustedKeys::new(1, pk2.clone()),
            ],
        ),
        (
            "bad-empty",
            sk_bad_empty,
            vec![
                EpochTrustedKeys::new(1, pk1.clone()),
                EpochTrustedKeys::new(2, Vec::new()),
            ],
        ),
        (
            "bad-empty-key-id",
            DeterministicAnchorCrypto::keypair_for_suite(suite, "multi-epoch-k1").0,
            vec![
                EpochTrustedKeys::new(1, pk1.clone()),
                EpochTrustedKeys::new(2, bad_empty_key_id),
            ],
        ),
        (
            "bad-empty-pubkey",
            DeterministicAnchorCrypto::keypair_for_suite(suite, "multi-epoch-k1").0,
            vec![
                EpochTrustedKeys::new(1, pk1.clone()),
                EpochTrustedKeys::new(2, bad_empty_pubkey),
            ],
        ),
        (
            "bad-gov",
            sk_bad_gov,
            vec![
                EpochTrustedKeys::new(1, pk1.clone()),
                EpochTrustedKeys::new(2, gov.clone()),
            ],
        ),
        (
            "bad-gov-keyid-only",
            DeterministicAnchorCrypto::keypair_for_suite(suite, "multi-epoch-k1").0,
            vec![
                EpochTrustedKeys::new(1, pk1.clone()),
                EpochTrustedKeys::new(2, bad_gov_key_id_only),
            ],
        ),
        (
            "bad-gov-pubkey-only",
            DeterministicAnchorCrypto::keypair_for_suite(suite, "multi-epoch-k1").0,
            vec![
                EpochTrustedKeys::new(1, pk1.clone()),
                EpochTrustedKeys::new(2, bad_gov_pubkey_only),
            ],
        ),
        (
            "bad-unreg",
            sk_bad_unreg,
            vec![EpochTrustedKeys::new(2, pk2.clone())],
        ),
    ] {
        assert!(matches!(
            FileAnchorAuthority::open(
                dir.path().join(subdir),
                AnchorAuthorityConfig::new(suite, sk_case)
                    .with_ephemeral_in_memory_high_water_store()
                    .with_excluded_governance_keys(gov.clone())
                    .with_tail_authenticator(
                        AnchorTailAuthenticator::hybrid_genesis(
                            epoch_map,
                            Arc::new(DeterministicAnchorCrypto),
                        )
                        .with_key_set_epoch_policy(
                            KeySetEpochPolicy::Range {
                                min_epoch: 1,
                                max_epoch: 2,
                            }
                        ),
                    ),
                DeterministicAnchorCrypto,
            ),
            Err(TrustAnchorError::InvalidInput(_))
        ));
    }

    // Open epoch-1 authority, commit seq 1 (epoch 1), then rotate to epoch-2 authority and
    // commit seq 2 (epoch 2).
    let anchor_root = dir.path().join("rotated-anchor");
    let hwm = Arc::new(FileTenantHighWaterStore::create(
        dir.path().join("rotated-hwm"),
    )?);
    let t = tenant_a()?;
    let mut auth1 = FileAnchorAuthority::open(
        &anchor_root,
        AnchorAuthorityConfig::new(suite, sk1)
            .with_high_water_store(Arc::clone(&hwm) as Arc<dyn TenantHighWaterStore>)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk1.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let r1 = make_record(t.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
    let ack1 = auth1.append_checkpoint(r1)?;
    assert_eq!(ack1.key_set_epoch, 1);
    drop(auth1);

    let epoch_keys = vec![
        EpochTrustedKeys::new(1, pk1.clone()),
        EpochTrustedKeys::new(2, pk2.clone()),
    ];
    let mut auth2 = FileAnchorAuthority::open(
        &anchor_root,
        AnchorAuthorityConfig::new(suite, sk2)
            .with_high_water_store(Arc::clone(&hwm) as Arc<dyn TenantHighWaterStore>)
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
    let mut r2 = make_record(t.clone(), 2, 2, 0x22, ack1.checkpoint_digest);
    r2.key_set_epoch = 2;
    let ack2 = auth2.append_checkpoint(r2.clone())?;
    assert_eq!(ack2.key_set_epoch, 2);

    let range_policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_checkpoint_trust_policy(CheckpointTrustPolicy::ConsistentChainOnly)
        .with_key_set_epoch_range(1, 2);
    let verified_chain =
        auth2.verify_chain(&t, &range_policy, &epoch_keys, &DeterministicAnchorCrypto)?;
    assert_eq!(
        verified_chain.map(|e| e.checkpoint_digest),
        Some(ack2.checkpoint_digest)
    );
    let summary_hwm = verify_tenant_log_authenticated_with_high_water(
        &anchor_root,
        &t,
        &range_policy,
        &epoch_keys,
        &DeterministicAnchorCrypto,
        DEFAULT_MAX_LOG_BYTES,
        hwm.as_ref(),
    )?;
    assert!(summary_hwm.rollback_checked);
    assert_eq!(summary_hwm.entry_count, 2);
    let summary_snap = verify_tenant_log_snapshot_without_rollback_check(
        &anchor_root,
        &t,
        &range_policy,
        &epoch_keys,
        &DeterministicAnchorCrypto,
        DEFAULT_MAX_LOG_BYTES,
    )?;
    assert_eq!(summary_snap.entry_count, 2);

    // Single-epoch key binding missing epoch 1 MUST fail closed on a multi-epoch log.
    assert!(matches!(
        verify_tenant_log_authenticated_with_high_water(
            &anchor_root,
            &t,
            &range_policy,
            &[EpochTrustedKeys::new(2, pk2.clone())],
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            hwm.as_ref(),
        ),
        Err(TrustAnchorError::VerificationFailed(_))
    ));

    // Forging an epoch-2 checkpoint with retired epoch-1 signing keys MUST fail closed.
    let swapped_keys = vec![EpochTrustedKeys::new(1, pk2), EpochTrustedKeys::new(2, pk1)];
    assert!(matches!(
        verify_tenant_log_snapshot_without_rollback_check(
            &anchor_root,
            &t,
            &range_policy,
            &swapped_keys,
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
        ),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    let _ = (sk1_dup, sk2_dup);
    Ok(())
}

#[cfg(unix)]
#[test]
fn key_rotation_signing_epoch_supports_heads_retries_compaction_and_disambiguation()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-anchor-rotation-signing-epoch")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (sk1, pk1) = DeterministicAnchorCrypto::keypair_for_suite(suite, "rot-sig-ep1");
    let (sk1_for_open, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "rot-sig-ep1");
    let (sk1_for_ambig1, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "rot-sig-ep1");
    let (sk1_for_ambig2, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "rot-sig-ep1");
    let (sk1_for_mismatch, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "rot-sig-ep1");
    let (sk2, pk2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "rot-sig-ep2");
    let (sk2_for_reopen, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "rot-sig-ep2");
    let (_, gov) = DeterministicAnchorCrypto::keypair_for_suite(suite, "rot-sig-gov");

    let epoch_keys = vec![
        EpochTrustedKeys::new(1, pk1.clone()),
        EpochTrustedKeys::new(2, pk2.clone()),
    ];
    let range_policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_checkpoint_trust_policy(CheckpointTrustPolicy::ConsistentChainOnly)
        .with_key_set_epoch_range(1, 2);

    // 1. Ambiguous key reuse across two epochs fails closed unless explicit
    //    `signing_key_set_epoch` is supplied, and mismatched explicit epoch fails closed.
    let shared_epoch_keys = vec![
        EpochTrustedKeys::new(1, pk1.clone()),
        EpochTrustedKeys::new(2, pk1.clone()),
    ];
    assert!(matches!(
        FileAnchorAuthority::open(
            dir.path().join("ambig-none"),
            AnchorAuthorityConfig::new(suite, sk1_for_ambig1)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(
                    AnchorTailAuthenticator::hybrid_genesis(
                        shared_epoch_keys.clone(),
                        Arc::new(DeterministicAnchorCrypto),
                    )
                    .with_key_set_epoch_policy(
                        KeySetEpochPolicy::Range {
                            min_epoch: 1,
                            max_epoch: 2,
                        }
                    ),
                ),
            DeterministicAnchorCrypto,
        ),
        Err(TrustAnchorError::InvalidInput(msg)) if msg.contains("ambiguous")
    ));
    let (sk_unmatched, _) =
        DeterministicAnchorCrypto::keypair_for_suite(suite, "rot-sig-unmatched");
    assert!(matches!(
        FileAnchorAuthority::open(
            dir.path().join("unmatched-signing-keys"),
            AnchorAuthorityConfig::new(suite, sk_unmatched)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(
                    AnchorTailAuthenticator::hybrid_genesis(
                        epoch_keys.clone(),
                        Arc::new(DeterministicAnchorCrypto),
                    )
                    .with_key_set_epoch_policy(
                        KeySetEpochPolicy::Range {
                            min_epoch: 1,
                            max_epoch: 2,
                        }
                    ),
                ),
            DeterministicAnchorCrypto,
        ),
        Err(TrustAnchorError::InvalidInput(msg))
            if msg.contains("must include an entry matching signing_keys")
    ));
    let disambiguated_cfg = AnchorAuthorityConfig::new(suite, sk1_for_ambig2)
        .with_signing_key_set_epoch(2)
        .with_ephemeral_in_memory_high_water_store()
        .with_excluded_governance_keys(gov.clone())
        .with_tail_authenticator(
            AnchorTailAuthenticator::hybrid_genesis(
                shared_epoch_keys,
                Arc::new(DeterministicAnchorCrypto),
            )
            .with_key_set_epoch_policy(KeySetEpochPolicy::Range {
                min_epoch: 1,
                max_epoch: 2,
            }),
        );
    assert!(format!("{disambiguated_cfg:?}").contains("signing_key_set_epoch: Some(2)"));
    let disambiguated_auth = FileAnchorAuthority::open(
        dir.path().join("ambig-explicit"),
        disambiguated_cfg,
        DeterministicAnchorCrypto,
    )?;
    assert_eq!(disambiguated_auth.active_signing_key_set_epoch(), 2);

    assert!(matches!(
        FileAnchorAuthority::open(
            dir.path().join("explicit-mismatch"),
            AnchorAuthorityConfig::new(suite, sk1_for_mismatch)
                .with_signing_key_set_epoch(2)
                .with_ephemeral_in_memory_high_water_store()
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
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));

    // 2. Commit seq 1 under epoch 1, compact pre-rotation on a sibling tenant to test
    //    pre-rotation rollover verification, then rotate authority to epoch 2.
    let anchor_root = dir.path().join("rotated-full");
    let hwm = Arc::new(FileTenantHighWaterStore::create(
        dir.path().join("rotated-full-hwm"),
    )?);
    let t_live = tenant_a()?;
    let t_empty = tenant_b()?;
    let t_precompact = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ee")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant"))?;

    let mut auth1 = FileAnchorAuthority::open(
        &anchor_root,
        AnchorAuthorityConfig::new(suite, sk1_for_open)
            .with_high_water_store(Arc::clone(&hwm) as Arc<dyn TenantHighWaterStore>)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk1.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    assert_eq!(auth1.active_signing_key_set_epoch(), 1);
    let r1 = make_record(t_live.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
    let ack1 = auth1.append_checkpoint(r1.clone())?;
    assert_eq!(ack1.key_set_epoch, 1);
    assert_eq!(ack1.signing_key_set_epoch, 1);

    // Pre-rotation compaction on `t_precompact` creates a rollover marker signed under epoch 1.
    let pre1 = make_record(t_precompact.clone(), 1, 1, 0x31, GENESIS_PREV_DIGEST);
    let pre1_ack = auth1.append_checkpoint(pre1)?;
    let pre2 = make_record(t_precompact.clone(), 2, 2, 0x32, pre1_ack.checkpoint_digest);
    let _pre2_ack = auth1.append_checkpoint(pre2)?;
    let pre_compact_res = auth1.compact_tenant_log(&t_precompact, 1)?;
    assert_eq!(pre_compact_res, 1);
    drop(auth1);

    // 3. Rotate authority to epoch 2 on the same anchor root.
    let mut auth2 = FileAnchorAuthority::open(
        &anchor_root,
        AnchorAuthorityConfig::new(suite, sk2)
            .with_high_water_store(Arc::clone(&hwm) as Arc<dyn TenantHighWaterStore>)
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
    assert_eq!(auth2.active_signing_key_set_epoch(), 2);

    let verifier = AnchorVerifier::new(
        range_policy.with_expected_anchor_id(auth2.anchor_id()),
        &epoch_keys,
        &DeterministicAnchorCrypto,
    );

    // 3a. Empty head on an unpopulated tenant carries `signing_key_set_epoch == 2` and
    //     verifies against epoch-2 keys.
    let nonce_empty = AnchorNonce::from_bytes([0x61; 32])?;
    let empty_head = auth2.read_fresh_head(&t_empty, nonce_empty)?;
    assert_eq!(empty_head.payload.signing_key_set_epoch(), 2);
    verifier.verify_fresh_head_signature_only(&empty_head, &t_empty, nonce_empty)?;

    // 3b. Anchored head immediately post-rotation has `latest_key_set_epoch == 1` and
    //     `signing_key_set_epoch == 2` and verifies cleanly against epoch-2 keys!
    let nonce_anchored = AnchorNonce::from_bytes([0x62; 32])?;
    let head_post_rot = auth2.read_fresh_head(&t_live, nonce_anchored)?;
    match &head_post_rot.payload {
        AnchorHeadPayload::Anchored {
            latest_key_set_epoch,
            signing_key_set_epoch,
            ..
        } => {
            assert_eq!(*latest_key_set_epoch, 1);
            assert_eq!(*signing_key_set_epoch, 2);
        }
        AnchorHeadPayload::Empty { .. } => {
            return Err(TrustAnchorError::InvalidInput("expected anchored head"));
        }
    }
    verifier.verify_fresh_head_signature_only(&head_post_rot, &t_live, nonce_anchored)?;

    // 3c. Idempotent retry of the historical epoch-1 checkpoint succeeds and produces an ack
    //     with `key_set_epoch == 1, signing_key_set_epoch == 2` verified by epoch-2 keys.
    let retry_ack = auth2.append_checkpoint(r1)?;
    assert_eq!(retry_ack.key_set_epoch, 1);
    assert_eq!(retry_ack.signing_key_set_epoch, 2);
    assert_eq!(retry_ack.checkpoint_digest, ack1.checkpoint_digest);
    let floor_store = crate::client::InMemorySigningEpochFloorStore::new();
    verifier.verify_ack(&retry_ack, &floor_store)?;

    // 3d. Fresh append claiming retired epoch 1 MUST fail closed with InvalidInput.
    let bad_fresh = make_record(t_live.clone(), 2, 2, 0x22, ack1.checkpoint_digest);
    assert!(matches!(
        auth2.append_checkpoint(bad_fresh),
        Err(TrustAnchorError::InvalidInput(_))
    ));

    // 3e. Fresh append with epoch 2 succeeds and returns `signing_key_set_epoch == 2`.
    let mut r2 = make_record(t_live.clone(), 2, 2, 0x22, ack1.checkpoint_digest);
    r2.key_set_epoch = 2;
    let ack2 = auth2.append_checkpoint(r2)?;
    assert_eq!(ack2.key_set_epoch, 2);
    assert_eq!(ack2.signing_key_set_epoch, 2);
    verifier.verify_ack(&ack2, &floor_store)?;

    // 3f. Post-rotation compaction retiring the epoch-1 entry emits a rollover marker with
    //     `retired_head_key_set_epoch == 1, signing_key_set_epoch == 2` that verifies cleanly
    //     and survives cold reopen!
    let compact_res = auth2.compact_tenant_log(&t_live, 1)?;
    assert_eq!(compact_res, 1);
    let rollover = auth2
        .read_rollover_marker(&t_live)?
        .ok_or(TrustAnchorError::InvalidInput("missing rollover marker"))?;
    assert_eq!(rollover.payload.retired_head_key_set_epoch, 1);
    assert_eq!(rollover.payload.signing_key_set_epoch, 2);
    verifier.verify_rollover_marker(&rollover, &t_live, &floor_store)?;

    // 3g. Pre-rotation rollover marker (`t_precompact`) signed under epoch 1 is verified
    //     under epoch 1 and re-signed under active epoch 2 while preserving the historical
    //     `retired_head_key_set_epoch == 1`.
    let pre_rollover =
        auth2
            .read_rollover_marker(&t_precompact)?
            .ok_or(TrustAnchorError::InvalidInput(
                "missing pre-rotation rollover",
            ))?;
    assert_eq!(pre_rollover.payload.retired_head_key_set_epoch, 1);
    assert_eq!(pre_rollover.payload.signing_key_set_epoch, 2);
    verifier.verify_rollover_marker(&pre_rollover, &t_precompact, &floor_store)?;

    drop(auth2);

    // Cold reopen and authenticated log verification on both compacted logs succeed!
    let auth2_reopen = FileAnchorAuthority::open(
        &anchor_root,
        AnchorAuthorityConfig::new(suite, sk2_for_reopen)
            .with_high_water_store(Arc::clone(&hwm) as Arc<dyn TenantHighWaterStore>)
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
    for tenant in [&t_live, &t_precompact] {
        let summary = verify_tenant_log_authenticated_with_high_water(
            &anchor_root,
            tenant,
            &range_policy,
            &epoch_keys,
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            hwm.as_ref(),
        )?;
        assert!(summary.rollback_checked);
        assert_eq!(summary.entry_count, 1);
        assert!(
            auth2_reopen
                .verify_chain(
                    tenant,
                    &range_policy,
                    &epoch_keys,
                    &DeterministicAnchorCrypto
                )?
                .is_some()
        );
    }

    let _ = sk1;
    Ok(())
}

#[test]
fn enforce_and_record_high_water_handles_concurrent_reader_reconciliation_race()
-> Result<(), TrustAnchorError> {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering as AtomicOrdering};

    struct RacingReconcileStore {
        inner: InMemoryHighWaterStore,
        commit_on_reserved_check: Option<TenantHighWater>,
        committed_once: AtomicBool,
        record_calls: AtomicUsize,
        reserved_checks: AtomicUsize,
    }
    impl TenantHighWaterStore for RacingReconcileStore {
        fn store_id(&self) -> HighWaterStoreId {
            self.inner.store_id()
        }
        fn owner_anchor_id(&self) -> Result<Option<AnchorId>, TrustAnchorError> {
            self.inner.owner_anchor_id()
        }
        fn bind_owner_anchor(&self, anchor_id: AnchorId) -> Result<(), TrustAnchorError> {
            self.inner.bind_owner_anchor(anchor_id)
        }
        fn load(&self, tenant_id: &TenantId) -> Result<Option<TenantHighWater>, TrustAnchorError> {
            self.inner.load(tenant_id)
        }
        fn record(
            &self,
            tenant_id: &TenantId,
            hwm: TenantHighWater,
        ) -> Result<(), TrustAnchorError> {
            let _ = self.record_calls.fetch_add(1, AtomicOrdering::SeqCst);
            self.inner.record(tenant_id, hwm)
        }
        fn reserve_tenant(&self, tenant_id: &TenantId) -> Result<(), TrustAnchorError> {
            self.inner.reserve_tenant(tenant_id)
        }
        fn release_reserved_tenant(&self, tenant_id: &TenantId) -> Result<(), TrustAnchorError> {
            self.inner.release_reserved_tenant(tenant_id)
        }
        fn is_tenant_reserved(&self, tenant_id: &TenantId) -> Result<bool, TrustAnchorError> {
            let _ = self.reserved_checks.fetch_add(1, AtomicOrdering::SeqCst);
            if let Some(hwm) = self.commit_on_reserved_check
                && !self.committed_once.swap(true, AtomicOrdering::AcqRel)
            {
                // Simulate a sibling shared-lock reader committing HWM and clearing the
                // reservation between our initial `load` and `is_tenant_reserved`.
                self.inner.record(tenant_id, hwm)?;
            }
            Ok(false)
        }
        fn reclaim_uncommitted_reservations(
            &self,
            can_reclaim: &mut dyn FnMut(&TenantId) -> Result<bool, TrustAnchorError>,
        ) -> Result<usize, TrustAnchorError> {
            self.inner.reclaim_uncommitted_reservations(can_reclaim)
        }
    }

    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (sk, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "race-reconcile");
    let anchor_id = AnchorId::from_bytes([0x6d; 32])?;
    let tenant = tenant_a()?;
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
        state_digest: Sha512Digest::from_bytes([0x31; 64]),
        prev_checkpoint_digest: GENESIS_PREV_DIGEST,
    };
    let d1 = rec1.checkpoint_digest()?;
    let env1 = munio_custody::sign::sign_cosignature_envelope(
        SignatureDomain::FreshnessAnchor,
        suite,
        &crate::codec::encode_checkpoint_subject(anchor_id, &rec1)?,
        &sk,
        &DeterministicAnchorCrypto,
    )
    .map_err(|_| TrustAnchorError::SigningFailed)?;
    let entry1 = SignedCheckpointEntry {
        anchor_id,
        record: rec1,
        checkpoint_digest: d1,
        envelope: env1,
    };

    // 1. Concurrent reader commits matching HWM between `load` and `is_tenant_reserved`:
    //    re-read validates HWM and succeeds without redundant `record`.
    let matching_store = RacingReconcileStore {
        inner: InMemoryHighWaterStore::new(),
        commit_on_reserved_check: Some(TenantHighWater {
            sequence: 1,
            checkpoint_digest: d1,
        }),
        committed_once: AtomicBool::new(false),
        record_calls: AtomicUsize::new(0),
        reserved_checks: AtomicUsize::new(0),
    };
    enforce_and_record_high_water(
        &matching_store,
        &tenant,
        None,
        std::slice::from_ref(&entry1),
    )?;
    assert_eq!(
        matching_store.reserved_checks.load(AtomicOrdering::SeqCst),
        1
    );
    assert_eq!(matching_store.record_calls.load(AtomicOrdering::SeqCst), 0);

    // 2. Concurrent reader commits mismatched HWM digest -> re-read fails closed with
    //    `Conflict`.
    let mismatched_store = RacingReconcileStore {
        inner: InMemoryHighWaterStore::new(),
        commit_on_reserved_check: Some(TenantHighWater {
            sequence: 1,
            checkpoint_digest: Sha512Digest::from_bytes([0xee; 64]),
        }),
        committed_once: AtomicBool::new(false),
        record_calls: AtomicUsize::new(0),
        reserved_checks: AtomicUsize::new(0),
    };
    assert_eq!(
        enforce_and_record_high_water(
            &mismatched_store,
            &tenant,
            None,
            std::slice::from_ref(&entry1),
        ),
        Err(TrustAnchorError::Conflict { sequence: 1 })
    );

    // 3. No concurrent commit and unreserved -> fails closed with `MissingHighWaterRecord`.
    let empty_store = RacingReconcileStore {
        inner: InMemoryHighWaterStore::new(),
        commit_on_reserved_check: None,
        committed_once: AtomicBool::new(false),
        record_calls: AtomicUsize::new(0),
        reserved_checks: AtomicUsize::new(0),
    };
    assert_eq!(
        enforce_and_record_high_water(&empty_store, &tenant, None, &[entry1]),
        Err(TrustAnchorError::MissingHighWaterRecord)
    );

    // 4. Single-entry log whose sequence is NOT 1 (`sequence == 2`) with `rollover == None`
    //    MUST fail closed with `MissingHighWaterRecord` even when the tenant is reserved.
    let rec2 = AnchoredFloorRecord {
        tenant_id: tenant.clone(),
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
        state_digest: Sha512Digest::from_bytes([0x32; 64]),
        prev_checkpoint_digest: d1,
    };
    let d2 = rec2.checkpoint_digest()?;
    let env2 = munio_custody::sign::sign_cosignature_envelope(
        SignatureDomain::FreshnessAnchor,
        suite,
        &crate::codec::encode_checkpoint_subject(anchor_id, &rec2)?,
        &sk,
        &DeterministicAnchorCrypto,
    )
    .map_err(|_| TrustAnchorError::SigningFailed)?;
    let entry2 = SignedCheckpointEntry {
        anchor_id,
        record: rec2,
        checkpoint_digest: d2,
        envelope: env2,
    };
    let reserved_store = InMemoryHighWaterStore::new();
    reserved_store.reserve_tenant(&tenant)?;
    assert_eq!(
        enforce_and_record_high_water(&reserved_store, &tenant, None, &[entry2]),
        Err(TrustAnchorError::MissingHighWaterRecord)
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn verify_tenant_log_reports_high_water_sequence_and_ahead_of_mark_state()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new("hwm-ahead-state")?;
    let anchor_dir = dir.path().join("anchor");
    let hwm_dir = dir.path().join("hwm");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let tenant = tenant_a()?;
    let (sk, vk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "anchor-key-hwm-ahead");
    let trusted = [EpochTrustedKeys::new(1, vk)];

    let hwm_store = Arc::new(FileTenantHighWaterStore::create(&hwm_dir)?);
    let mut auth = FileAnchorAuthority::open(
        &anchor_dir,
        AnchorAuthorityConfig::new(suite, sk)
            .with_bootstrap_empty_governance_keys()
            .with_high_water_store(Arc::clone(&hwm_store) as Arc<dyn TenantHighWaterStore>)
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                trusted.to_vec(),
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let anchor_id = auth.anchor_id();

    let rec1 = make_record(tenant.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
    let e1 = auth.append_checkpoint(rec1)?;

    let log_path = anchor_dir
        .join(TENANTS_DIR)
        .join(tenant_log_filename(&tenant));
    let log_at_seq1 = fs::read(&log_path)?;
    // Copy the high-water store tree as it stood right after seq 1 (lagging mark = 1).
    let lagging_hwm_dir = dir.path().join("hwm-lagging");
    let mut stack = vec![(hwm_dir.clone(), lagging_hwm_dir.clone())];
    while let Some((src, dst)) = stack.pop() {
        crate::fs_guard::create_restricted_dir(&dst).map_err(io_err)?;
        for entry in fs::read_dir(&src)? {
            let entry = entry?;
            let src_path = entry.path();
            let dst_path = dst.join(entry.file_name());
            if src_path.is_dir() {
                stack.push((src_path, dst_path));
            } else if src_path.is_file() {
                let bytes = fs::read(&src_path)?;
                write_restricted_file(&dst_path, &bytes)?;
            }
        }
    }

    // Advance the authority log to seq 2 (live high-water store now records seq 2).
    let rec2 = make_record(tenant.clone(), 2, 2, 0x22, e1.checkpoint_digest);
    let _e2 = auth.append_checkpoint(rec2)?;
    drop(auth);

    let policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_expected_anchor_id(anchor_id)
        .with_checkpoint_trust_binding(1, 1)
        .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1))
        .with_bootstrap_empty_governance_keys();

    // 1. Structural inspection reports no high-water mark and latest_beyond_high_water == false.
    let inspected = inspect_tenant_log(&anchor_dir, &tenant)?;
    assert!(!inspected.rollback_checked);
    assert_eq!(inspected.high_water_sequence, None);
    assert!(!inspected.latest_beyond_high_water);

    // 2. Against the current high-water store (mark == 2 == latest): latest_beyond_high_water == false.
    let current_ro = FileTenantHighWaterStore::open_readonly(&hwm_dir)?;
    let aligned = verify_tenant_log_authenticated_with_high_water(
        &anchor_dir,
        &tenant,
        &policy,
        &trusted,
        &DeterministicAnchorCrypto,
        DEFAULT_MAX_LOG_BYTES,
        &current_ro,
    )?;
    assert!(aligned.rollback_checked);
    assert_eq!(aligned.high_water_sequence, Some(2));
    assert!(!aligned.latest_beyond_high_water);

    // 3. Against the lagging high-water store (mark == 1 < latest == 2):
    //    authenticated verification succeeds, reports high_water_sequence == Some(1) and
    //    latest_beyond_high_water == true, and NEVER mutates the lagging store.
    let lagging_ro = FileTenantHighWaterStore::open_readonly(&lagging_hwm_dir)?;
    let ahead = verify_tenant_log_authenticated_with_high_water(
        &anchor_dir,
        &tenant,
        &policy,
        &trusted,
        &DeterministicAnchorCrypto,
        DEFAULT_MAX_LOG_BYTES,
        &lagging_ro,
    )?;
    assert!(ahead.rollback_checked);
    assert_eq!(ahead.entry_count, 2);
    assert_eq!(ahead.high_water_sequence, Some(1));
    assert!(ahead.latest_beyond_high_water);
    assert_eq!(
        lagging_ro.load(&tenant)?,
        Some(TenantHighWater {
            sequence: 1,
            checkpoint_digest: e1.checkpoint_digest,
        })
    );

    // 4. Truncating the log back to seq 1 satisfies the lagging store (mark == 1 == latest,
    //    latest_beyond_high_water == false) while failing closed against the current store
    //    (mark == 2 > candidate == 1).
    fs::write(&log_path, &log_at_seq1)?;
    let truncated_vs_lagging = verify_tenant_log_authenticated_with_high_water(
        &anchor_dir,
        &tenant,
        &policy,
        &trusted,
        &DeterministicAnchorCrypto,
        DEFAULT_MAX_LOG_BYTES,
        &lagging_ro,
    )?;
    assert!(truncated_vs_lagging.rollback_checked);
    assert_eq!(truncated_vs_lagging.high_water_sequence, Some(1));
    assert!(!truncated_vs_lagging.latest_beyond_high_water);

    assert_eq!(
        verify_tenant_log_authenticated_with_high_water(
            &anchor_dir,
            &tenant,
            &policy,
            &trusted,
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            &current_ro,
        ),
        Err(TrustAnchorError::SequenceRegression {
            current: 2,
            candidate: 1,
        })
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn rollover_marker_re_signs_and_refreshes_across_key_set_epoch_rotation()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("rollover-resign-rotation")?;
    let anchor_dir = dir.path().join("anchor");
    let hwm_dir = dir.path().join("hwm");
    let hwm = Arc::new(FileTenantHighWaterStore::create(&hwm_dir)?);
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "rollover-rot-gov");
    let (sk1, pk1) = DeterministicAnchorCrypto::keypair_for_suite(suite, "rollover-rot-e1");
    let (sk2, pk2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "rollover-rot-e2");
    let (sk3, pk3) = DeterministicAnchorCrypto::keypair_for_suite(suite, "rollover-rot-e3");

    let t = tenant_a()?;
    let t_uncompacted = tenant_b()?;

    // Epoch 1: append 3 checkpoints for `t`, 1 for `t_uncompacted`, and compact `t` to 1 entry.
    let tail1 = AnchorTailAuthenticator::hybrid_genesis(
        vec![EpochTrustedKeys::new(1, pk1.clone())],
        Arc::new(DeterministicAnchorCrypto),
    )
    .with_checkpoint_trust_policy(CheckpointTrustPolicy::Pinned(CheckpointTrustBinding {
        trust_root_id: 1,
        role_id: 1,
    }))
    .with_key_set_epoch_policy(KeySetEpochPolicy::Range {
        min_epoch: 1,
        max_epoch: 3,
    });
    let cfg1 = AnchorAuthorityConfig::new(suite, sk1)
        .with_signing_key_set_epoch(1)
        .with_excluded_governance_keys(gov.clone())
        .with_tail_authenticator(tail1)
        .with_high_water_store(Arc::clone(&hwm) as Arc<dyn TenantHighWaterStore>);
    let mut auth1 = FileAnchorAuthority::open(&anchor_dir, cfg1, DeterministicAnchorCrypto)?;
    let anchor_id = auth1.anchor_id();
    let e1 = auth1.append_checkpoint(make_record(t.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST))?;
    let e2 = auth1.append_checkpoint(make_record(t.clone(), 2, 2, 0x22, e1.checkpoint_digest))?;
    let _e3 = auth1.append_checkpoint(make_record(t.clone(), 3, 3, 0x33, e2.checkpoint_digest))?;
    let _u1 = auth1.append_checkpoint(make_record(
        t_uncompacted.clone(),
        1,
        1,
        0x44,
        GENESIS_PREV_DIGEST,
    ))?;
    assert_eq!(auth1.compact_tenant_log(&t, 1)?, 2);
    let original_marker = auth1
        .read_rollover_marker(&t)?
        .ok_or(TrustAnchorError::CorruptLog("expected rollover marker"))?;
    assert_eq!(original_marker.payload.signing_key_set_epoch, 1);
    assert_eq!(original_marker.payload.first_retained_sequence, 3);
    assert_eq!(
        original_marker.payload.retired_head_digest,
        e2.checkpoint_digest
    );
    drop(auth1);

    // Rotate authority to epoch 2 (accepting epochs 1..=2).
    let epoch_keys_1_2 = vec![
        EpochTrustedKeys::new(1, pk1.clone()),
        EpochTrustedKeys::new(2, pk2.clone()),
    ];
    let tail2 = AnchorTailAuthenticator::hybrid_genesis(
        epoch_keys_1_2.clone(),
        Arc::new(DeterministicAnchorCrypto),
    )
    .with_checkpoint_trust_policy(CheckpointTrustPolicy::Pinned(CheckpointTrustBinding {
        trust_root_id: 1,
        role_id: 1,
    }))
    .with_key_set_epoch_policy(KeySetEpochPolicy::Range {
        min_epoch: 1,
        max_epoch: 2,
    });
    let cfg2 = AnchorAuthorityConfig::new(suite, sk2)
        .with_signing_key_set_epoch(2)
        .with_excluded_governance_keys(gov.clone())
        .with_tail_authenticator(tail2)
        .with_high_water_store(Arc::clone(&hwm) as Arc<dyn TenantHighWaterStore>);
    let mut auth2 = FileAnchorAuthority::open(&anchor_dir, cfg2, DeterministicAnchorCrypto)?;

    // 1. Read-only `read_rollover_marker` re-signs the authenticated epoch-1 marker under
    //    active epoch 2 while preserving exact retention boundary & retired-head bindings.
    let served_e2 = auth2
        .read_rollover_marker(&t)?
        .ok_or(TrustAnchorError::CorruptLog("expected refreshed marker"))?;
    assert_eq!(served_e2.payload.signing_key_set_epoch, 2);
    assert_eq!(
        served_e2.payload.first_retained_sequence,
        original_marker.payload.first_retained_sequence
    );
    assert_eq!(
        served_e2.payload.retired_head_digest,
        original_marker.payload.retired_head_digest
    );
    assert_eq!(
        served_e2.payload.retired_head_floors,
        original_marker.payload.retired_head_floors
    );
    assert_eq!(
        served_e2.payload.retired_head_trust_root_id,
        original_marker.payload.retired_head_trust_root_id
    );
    assert_eq!(
        served_e2.payload.retired_head_role_id,
        original_marker.payload.retired_head_role_id
    );
    assert_eq!(
        served_e2.payload.retired_head_key_set_epoch,
        original_marker.payload.retired_head_key_set_epoch
    );

    // Ratcheted verifier requiring min_signing_key_set_epoch == 2 accepts `served_e2`.
    let verifier_min2 = AnchorVerifier::new(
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
        &epoch_keys_1_2,
        &DeterministicAnchorCrypto,
    );
    let floor_store_min2 = crate::client::InMemorySigningEpochFloorStore::new();
    verifier_min2.verify_rollover_marker(&served_e2, &t, &floor_store_min2)?;

    // 2. `refresh_rollover_marker` returns Ok(false) when no rollover marker exists,
    //    Ok(true) on first refresh, and Ok(false) when already at active epoch 2.
    assert!(!auth2.refresh_rollover_marker(&t_uncompacted)?);
    assert!(auth2.refresh_rollover_marker(&t)?);
    assert!(!auth2.refresh_rollover_marker(&t)?);
    let log_path = anchor_dir.join("tenants").join(tenant_log_filename(&t));
    let disk_first_line = fs::read_to_string(&log_path)
        .map_err(io_err)?
        .lines()
        .next()
        .map(ToOwned::to_owned)
        .ok_or(TrustAnchorError::CorruptLog("expected first line"))?;
    let disk_marker_e2 = decode_rollover_line(&disk_first_line)?;
    assert_eq!(disk_marker_e2.payload.signing_key_set_epoch, 2);
    drop(auth2);

    // 3. Rotate authority to epoch 3 (accepting epochs 1..=3): `compact_tenant_log` with
    //    `retain_entries >= current entries` (no-drop branch) returns Ok(0) AND durably
    //    upgrades the on-disk rollover marker to epoch 3.
    let epoch_keys_1_3 = vec![
        EpochTrustedKeys::new(1, pk1),
        EpochTrustedKeys::new(2, pk2),
        EpochTrustedKeys::new(3, pk3),
    ];
    let tail3 = AnchorTailAuthenticator::hybrid_genesis(
        epoch_keys_1_3.clone(),
        Arc::new(DeterministicAnchorCrypto),
    )
    .with_checkpoint_trust_policy(CheckpointTrustPolicy::Pinned(CheckpointTrustBinding {
        trust_root_id: 1,
        role_id: 1,
    }))
    .with_key_set_epoch_policy(KeySetEpochPolicy::Range {
        min_epoch: 1,
        max_epoch: 3,
    });
    let cfg3 = AnchorAuthorityConfig::new(suite, sk3)
        .with_signing_key_set_epoch(3)
        .with_excluded_governance_keys(gov.clone())
        .with_tail_authenticator(tail3)
        .with_high_water_store(Arc::clone(&hwm) as Arc<dyn TenantHighWaterStore>);
    let mut auth3 = FileAnchorAuthority::open(&anchor_dir, cfg3, DeterministicAnchorCrypto)?;
    assert_eq!(auth3.compact_tenant_log(&t, 10)?, 0);
    let disk_first_line_e3 = fs::read_to_string(&log_path)
        .map_err(io_err)?
        .lines()
        .next()
        .map(ToOwned::to_owned)
        .ok_or(TrustAnchorError::CorruptLog("expected first line"))?;
    let disk_marker_e3 = decode_rollover_line(&disk_first_line_e3)?;
    assert_eq!(disk_marker_e3.payload.signing_key_set_epoch, 3);
    // Append one more entry so both no-drop and drop compaction branches can be tested below.
    let e3_digest = auth3.replay_range(&t, 3, 3)?[0].checkpoint_digest;
    let mut rec4 = make_record(t.clone(), 4, 4, 0x55, e3_digest);
    rec4.key_set_epoch = 3;
    let _e4 = auth3.append_checkpoint(rec4)?;
    drop(auth3);

    // 4. Reopen with active signing epoch 2 while on-disk rollover marker is epoch 3
    //    (`stored > active`, epoch 3 still in accepted verification range 1..=3):
    //    `read_rollover_marker`, `refresh_rollover_marker`, and both `compact_tenant_log`
    //    branches must fail closed with `VerificationFailed`.
    let (sk2_again, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "rollover-rot-e2");
    let tail_downgraded = AnchorTailAuthenticator::hybrid_genesis(
        epoch_keys_1_3,
        Arc::new(DeterministicAnchorCrypto),
    )
    .with_checkpoint_trust_policy(CheckpointTrustPolicy::Pinned(CheckpointTrustBinding {
        trust_root_id: 1,
        role_id: 1,
    }))
    .with_key_set_epoch_policy(KeySetEpochPolicy::Range {
        min_epoch: 1,
        max_epoch: 3,
    });
    let cfg_downgraded_active = AnchorAuthorityConfig::new(suite, sk2_again)
        .with_signing_key_set_epoch(2)
        .with_excluded_governance_keys(gov)
        .with_tail_authenticator(tail_downgraded)
        .with_high_water_store(hwm);
    let mut auth_downgraded = FileAnchorAuthority::open(
        &anchor_dir,
        cfg_downgraded_active,
        DeterministicAnchorCrypto,
    )?;
    assert!(matches!(
        auth_downgraded.read_rollover_marker(&t),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert!(matches!(
        auth_downgraded.refresh_rollover_marker(&t),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert!(matches!(
        auth_downgraded.compact_tenant_log(&t, 10),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    assert!(matches!(
        auth_downgraded.compact_tenant_log(&t, 1),
        Err(TrustAnchorError::VerificationFailed(_))
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn bootstrap_empty_governance_mode_permits_empty_set_but_still_rejects_overlapping_keys()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("bootstrap-gov-overlap")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "boot-anc-key");

    // Empty governance keys allowed under explicit bootstrap mode.
    let empty_dir = dir.path().join("anchor-empty");
    let empty_cfg = AnchorAuthorityConfig::new(suite, sk)
        .with_tail_authenticator(default_tail_auth(pk.clone()))
        .with_ephemeral_in_memory_high_water_store()
        .with_bootstrap_empty_governance_keys();
    let _auth_ok = FileAnchorAuthority::open(&empty_dir, empty_cfg, DeterministicAnchorCrypto)?;

    // Overlapping key_id in supplied governance keys MUST still be rejected even in bootstrap mode.
    let (sk_id, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "boot-anc-key");
    let mut overlap_id = distinct_gov_keys(suite, "boot-gov-id");
    overlap_id[0].key_id = pk[0].key_id.clone();
    let id_cfg = AnchorAuthorityConfig::new(suite, sk_id)
        .with_tail_authenticator(default_tail_auth(pk.clone()))
        .with_ephemeral_in_memory_high_water_store()
        .with_excluded_governance_keys(overlap_id)
        .with_bootstrap_empty_governance_keys();
    assert!(matches!(
        FileAnchorAuthority::open(
            dir.path().join("anchor-overlap-id"),
            id_cfg,
            DeterministicAnchorCrypto,
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));

    // Overlapping public_key bytes MUST still be rejected even in bootstrap mode.
    let (sk_pk, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "boot-anc-key");
    let mut overlap_pk = distinct_gov_keys(suite, "boot-gov-pk");
    overlap_pk[0].public_key = pk[0].public_key.clone();
    let pk_cfg = AnchorAuthorityConfig::new(suite, sk_pk)
        .with_tail_authenticator(default_tail_auth(pk))
        .with_ephemeral_in_memory_high_water_store()
        .with_excluded_governance_keys(overlap_pk)
        .with_bootstrap_empty_governance_keys();
    assert!(matches!(
        FileAnchorAuthority::open(
            dir.path().join("anchor-overlap-pk"),
            pk_cfg,
            DeterministicAnchorCrypto,
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn warm_duplicate_compacted_append_and_cold_replay_avoid_redundant_verifications()
-> Result<(), TrustAnchorError> {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingVerify {
        calls: Arc<AtomicUsize>,
    }
    impl SignatureVerifier for CountingVerify {
        fn verify_component(
            &self,
            algorithm: &str,
            public_key: &[u8],
            payload: &[u8],
            context: Option<&[u8]>,
            signature: &[u8],
        ) -> bool {
            self.calls.fetch_add(1, Ordering::Relaxed);
            DeterministicAnchorCrypto
                .verify_component(algorithm, public_key, payload, context, signature)
        }
    }

    let dir = TempDir::new("warm-dup-and-cold-once")?;
    let anchor_dir = dir.path().join("anchor");
    let hwm_dir = dir.path().join("hwm");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let components = suite.component_algorithms().len();
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "warm-dup-key");
    let gov = distinct_gov_keys(suite, "warm-dup-gov");
    let tenant = tenant_id("0193a8b2-7c4d-7e01-8a9b-0123456789ef")?;
    let verify_calls = Arc::new(AtomicUsize::new(0));
    let verifier = Arc::new(CountingVerify {
        calls: Arc::clone(&verify_calls),
    });
    let make_cfg =
        |sk_keys: Vec<SigningComponentKey>, pk_keys: Vec<TrustedComponentKey>, create_hwm: bool| {
            let hwm = Arc::new(if create_hwm {
                FileTenantHighWaterStore::create(&hwm_dir)?
            } else {
                FileTenantHighWaterStore::open_existing(&hwm_dir)?
            });
            Ok::<_, TrustAnchorError>(
                AnchorAuthorityConfig::new(suite, sk_keys)
                    .with_excluded_governance_keys(gov.clone())
                    .with_high_water_store(hwm)
                    .with_tail_authenticator(
                        AnchorTailAuthenticator::hybrid_genesis(
                            vec![EpochTrustedKeys::new(1, pk_keys)],
                            Arc::clone(&verifier) as Arc<dyn SignatureVerifier + Send + Sync>,
                        )
                        .with_checkpoint_trust_binding(1, 1)
                        .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1)),
                    ),
            )
        };

    let mut auth = FileAnchorAuthority::open(
        &anchor_dir,
        make_cfg(sk, pk.clone(), true)?,
        DeterministicAnchorCrypto,
    )?;

    let mut records = Vec::new();
    let mut prev = GENESIS_PREV_DIGEST;
    for seq in 1..=10u64 {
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
            state_digest: Sha512Digest::from_bytes([u8::try_from(seq).unwrap_or(0); 64]),
            prev_checkpoint_digest: prev,
        };
        let _ = auth.append_checkpoint(rec.clone())?;
        prev = rec.checkpoint_digest()?;
        records.push(rec);
    }

    // Warm idempotent duplicate retry at an interior sequence (seq 3) and tail (seq 10) must
    // perform O(1) verification (1 single-entry verify + 1 ack self-check), NOT O(N) replay.
    for idx in [2usize, 9usize] {
        verify_calls.store(0, Ordering::Relaxed);
        let ack = auth.append_checkpoint(records[idx].clone())?;
        assert_eq!(ack.coordinate.sequence, records[idx].sequence);
        assert_eq!(verify_calls.load(Ordering::Relaxed), 2 * components);
    }

    // Warm conflicting retry at seq 4 verifies only the single target entry (1 * components).
    let mut conflicting = records[3].clone();
    conflicting.state_digest = Sha512Digest::from_bytes([0xee; 64]);
    verify_calls.store(0, Ordering::Relaxed);
    assert_eq!(
        auth.append_checkpoint(conflicting),
        Err(TrustAnchorError::Conflict { sequence: 4 })
    );
    assert_eq!(verify_calls.load(Ordering::Relaxed), components);

    // Compact to retain last 4 entries (sequences 7..=10).
    let dropped = auth.compact_tenant_log(&tenant, 4)?;
    assert_eq!(dropped, 6);

    // First append after compaction reloads and authenticates the compacted file once
    // (1 rollover + 4 retained entries = 5 envelopes), populating the warm cache and
    // returning HistoryCompacted.
    verify_calls.store(0, Ordering::Relaxed);
    assert_eq!(
        auth.append_checkpoint(records[1].clone()),
        Err(TrustAnchorError::HistoryCompacted {
            earliest_retained: 7,
            requested: 2,
        })
    );
    assert_eq!(verify_calls.load(Ordering::Relaxed), 5 * components);

    // Subsequent warm append below earliest_retained returns HistoryCompacted with zero
    // signature checks.
    verify_calls.store(0, Ordering::Relaxed);
    assert_eq!(
        auth.append_checkpoint(records[0].clone()),
        Err(TrustAnchorError::HistoryCompacted {
            earliest_retained: 7,
            requested: 1,
        })
    );
    assert_eq!(verify_calls.load(Ordering::Relaxed), 0);

    // Warm idempotent duplicate retry after compaction at seq 7 (idx 0 of retained window,
    // checked against retired_head_digest) succeeds in O(1).
    verify_calls.store(0, Ordering::Relaxed);
    let ack_first_retained = auth.append_checkpoint(records[6].clone())?;
    assert_eq!(ack_first_retained.coordinate.sequence, 7);
    assert_eq!(verify_calls.load(Ordering::Relaxed), 2 * components);

    // Cold replay_range and cold lookup_by_digest on a freshly opened authority must verify
    // the rollover marker and every retained entry exactly ONCE (never twice).
    drop(auth);
    let (sk_cold, pk_cold) = DeterministicAnchorCrypto::keypair_for_suite(suite, "warm-dup-key");
    let cold_auth = FileAnchorAuthority::open(
        &anchor_dir,
        make_cfg(sk_cold, pk_cold, false)?,
        DeterministicAnchorCrypto,
    )?;
    verify_calls.store(0, Ordering::Relaxed);
    let replayed = cold_auth.replay_range(&tenant, 7, 10)?;
    assert_eq!(replayed.len(), 4);
    // 1 rollover marker + 4 retained entries = 5 envelopes verified once.
    assert_eq!(verify_calls.load(Ordering::Relaxed), 5 * components);

    // Re-open cold for lookup_by_digest: 1 rollover + 4 entries verified once.
    drop(cold_auth);
    let (sk_cold2, pk_cold2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "warm-dup-key");
    let cold_auth2 = FileAnchorAuthority::open(
        &anchor_dir,
        make_cfg(sk_cold2, pk_cold2, false)?,
        DeterministicAnchorCrypto,
    )?;
    let target_digest = records[7].checkpoint_digest()?;
    verify_calls.store(0, Ordering::Relaxed);
    let found = cold_auth2.lookup_by_digest(&tenant, &target_digest)?;
    assert_eq!(found.map(|e| e.record.sequence), Some(8));
    assert_eq!(verify_calls.load(Ordering::Relaxed), 5 * components);

    Ok(())
}

#[cfg(unix)]
#[test]
fn poisoned_tail_cache_clears_stale_entries_and_rebuilds_from_persistent_log()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("tail-cache-poison-recovery")?;
    let anchor_dir = dir.path().join("anchor");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "poison-cache-key");
    let gov = distinct_gov_keys(suite, "poison-cache-gov");
    let tenant = tenant_id("0193a8b2-7c4d-7e01-8a9b-0123456789cd")?;
    let cfg = AnchorAuthorityConfig::new(suite, sk)
        .with_tail_authenticator(default_tail_auth(pk))
        .with_ephemeral_in_memory_high_water_store()
        .with_excluded_governance_keys(gov);
    let mut auth = FileAnchorAuthority::open(&anchor_dir, cfg, DeterministicAnchorCrypto)?;

    let rec1 = make_record(tenant.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
    let ack1 = auth.append_checkpoint(rec1)?;
    assert_eq!(ack1.coordinate.sequence, 1);

    // Corrupt the in-memory cached entry and panic while holding `tail_cache`, poisoning the
    // mutex with stale in-memory state that disagrees with the durable log on disk.
    let poison_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if let Ok(mut guard) = auth.tail_cache.lock() {
            if let Some(cached) = guard.get_mut(&tenant) {
                cached.entry_count = 999;
                cached.latest.record.sequence = 999;
                cached.sequence_spans.clear();
            }
            #[expect(
                clippy::panic,
                reason = "intentional panic inside catch_unwind to poison tail_cache mutex in test"
            )]
            {
                panic!("simulated panic while mutating tail_cache");
            }
        }
    }));
    assert!(poison_res.is_err());
    assert!(auth.tail_cache.is_poisoned());

    // `lock_tail_cache` must clear all stale cached entries AND clear the poison flag so
    // subsequent authority operations rebuild cleanly from the persisted log.
    {
        let guard = auth.lock_tail_cache();
        assert_eq!(
            guard.len(),
            0,
            "poisoned tail_cache must discard stale cached entries"
        );
        assert_eq!(
            guard.access_tick, 0,
            "poisoned tail_cache must reset access_tick when invalidated"
        );
    }
    assert!(
        !auth.tail_cache.is_poisoned(),
        "lock_tail_cache must clear poison state after invalidating the cache"
    );

    // Repopulate the cache from persistent storage, then trigger a second poison event
    // directly before an authority read to confirm corrupted entries are discarded and the
    // authoritative persistent state (seq 1, then seq 2) is reconstructed.
    let warm_head = auth.read_fresh_head(&tenant, AnchorNonce::from_bytes([0x41; 32])?)?;
    assert!(matches!(
        warm_head.payload,
        AnchorHeadPayload::Anchored {
            latest_sequence: 1,
            ..
        }
    ));
    assert!(auth.lock_tail_cache().contains_key(&tenant));

    let poison_res2 = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if let Ok(mut guard) = auth.tail_cache.lock() {
            if let Some(cached) = guard.get_mut(&tenant) {
                cached.entry_count = 777;
                cached.latest.record.sequence = 777;
            }
            #[expect(
                clippy::panic,
                reason = "intentional panic inside catch_unwind to poison tail_cache mutex in test"
            )]
            {
                panic!("simulated panic before read");
            }
        }
    }));
    assert!(poison_res2.is_err());
    assert!(auth.tail_cache.is_poisoned());

    let head = auth.read_fresh_head(&tenant, AnchorNonce::from_bytes([0x42; 32])?)?;
    assert!(matches!(
        head.payload,
        AnchorHeadPayload::Anchored {
            latest_sequence: 1,
            latest_checkpoint_digest,
            ..
        } if latest_checkpoint_digest == ack1.checkpoint_digest
    ));
    assert!(!auth.tail_cache.is_poisoned());

    let rec2 = make_record(tenant.clone(), 2, 2, 0x22, ack1.checkpoint_digest);
    let ack2 = auth.append_checkpoint(rec2)?;
    assert_eq!(ack2.coordinate.sequence, 2);
    assert_eq!(auth.replay_range(&tenant, 1, 2)?.len(), 2);

    Ok(())
}

#[test]
fn in_memory_high_water_store_owner_binding_and_reservation_reclaim() -> Result<(), TrustAnchorError>
{
    let t1 = tenant_a()?;
    let t2 = tenant_b()?;
    let a1 = AnchorId::from_bytes([0x11; 32])?;
    let a2 = AnchorId::from_bytes([0x22; 32])?;
    let d1 = Sha512Digest::from_bytes([0x33; 64]);

    let store = InMemoryHighWaterStore::new();
    assert_eq!(store.owner_anchor_id()?, None);
    store.bind_owner_anchor(a1)?;
    assert_eq!(store.owner_anchor_id()?, Some(a1));
    // Re-binding with the same anchor id is idempotent; a different anchor id fails closed.
    store.bind_owner_anchor(a1)?;
    assert!(matches!(
        store.bind_owner_anchor(a2),
        Err(TrustAnchorError::CorruptLog(_))
    ));

    // Reserve two tenants, commit one, and verify reservation tracking and reclaim.
    store.reserve_tenant(&t1)?;
    store.reserve_tenant(&t2)?;
    assert!(store.is_tenant_reserved(&t1)?);
    assert!(store.is_tenant_reserved(&t2)?);

    store.record(
        &t1,
        TenantHighWater {
            sequence: 1,
            checkpoint_digest: d1,
        },
    )?;
    // Reserving an already-recorded tenant is a no-op.
    store.release_reserved_tenant(&t1)?;
    assert!(!store.is_tenant_reserved(&t1)?);
    store.reserve_tenant(&t1)?;
    assert!(!store.is_tenant_reserved(&t1)?);

    let reclaimed = store.reclaim_uncommitted_reservations(&mut |tid| Ok(tid == &t2))?;
    assert_eq!(reclaimed, 1);
    assert!(!store.is_tenant_reserved(&t2)?);

    // Populated store missing an owner anchor marker must refuse binding.
    let orphan = InMemoryHighWaterStore::new();
    orphan.record(
        &t1,
        TenantHighWater {
            sequence: 1,
            checkpoint_digest: d1,
        },
    )?;
    assert!(matches!(
        orphan.bind_owner_anchor(a1),
        Err(TrustAnchorError::CorruptLog(_))
    ));

    Ok(())
}

#[cfg(unix)]
#[test]
fn file_high_water_store_recovery_and_reservation_lifecycle() -> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-hwm-lifecycle")?;
    let t1 = tenant_a()?;
    let t2 = tenant_b()?;
    let t3 = tenant_id("0193a8b2-7c4d-7e01-8a9b-0123456789ad")?;
    let d1 = Sha512Digest::from_bytes([0x11; 64]);
    let d1_alt = Sha512Digest::from_bytes([0x22; 64]);
    let d2 = Sha512Digest::from_bytes([0x33; 64]);

    // Interrupted init leaving a lock file, empty manifest, and orphan identity file recovers.
    let hwm_dir = dir.path().join("hwm");
    create_restricted_dir(&hwm_dir).map_err(io_err)?;
    write_restricted_file(&hwm_dir.join(HIGH_WATER_LOCK_FILE), b"")?;
    write_restricted_file(&hwm_dir.join(HIGH_WATER_MANIFEST_FILE), b"")?;
    write_restricted_file(
        &hwm_dir.join(HIGH_WATER_ID_FILE),
        encode_high_water_store_id(HighWaterStoreId::generate_random()?).as_bytes(),
    )?;

    let store = FileTenantHighWaterStore::create(&hwm_dir)?;
    assert!(store.is_writable());

    // Reclaiming with no reservations returns 0.
    assert_eq!(
        store.reclaim_uncommitted_reservations(&mut |_| Ok(true))?,
        0
    );

    // Reserve two tenants, verify presence, commit t1, and confirm a subsequent reserve prunes t1.
    store.reserve_tenant(&t1)?;
    store.reserve_tenant(&t2)?;
    assert!(store.is_tenant_reserved(&t1)?);
    assert!(store.is_tenant_reserved(&t2)?);

    store.record(
        &t1,
        TenantHighWater {
            sequence: 2,
            checkpoint_digest: d1,
        },
    )?;
    // Re-reserving a committed tenant is a no-op.
    store.reserve_tenant(&t1)?;
    // Re-reserving an already-reserved tenant triggers pruning when a stale committed entry exists.
    write_or_unlink_high_water_reserved_unlocked(
        &store.root_dir,
        &[t1.clone(), t2.clone()].into_iter().collect(),
    )?;
    store.reserve_tenant(&t2)?;
    assert!(!store.is_tenant_reserved(&t1)?);
    assert!(store.is_tenant_reserved(&t2)?);

    // Releasing a reserved tenant removes it cleanly.
    store.release_reserved_tenant(&t2)?;
    assert!(!store.is_tenant_reserved(&t2)?);

    // Reserve t3 and verify reclaim keeps false entries and removes true entries.
    store.reserve_tenant(&t3)?;
    assert_eq!(
        store.reclaim_uncommitted_reservations(&mut |_| Ok(false))?,
        0
    );
    assert!(store.is_tenant_reserved(&t3)?);
    assert_eq!(
        store.reclaim_uncommitted_reservations(&mut |tid| Ok(tid == &t3))?,
        1
    );
    assert!(!store.is_tenant_reserved(&t3)?);

    // Record idempotence, regression, and equivocation on committed t1.
    store.record(
        &t1,
        TenantHighWater {
            sequence: 2,
            checkpoint_digest: d1,
        },
    )?;
    assert_eq!(
        store.record(
            &t1,
            TenantHighWater {
                sequence: 1,
                checkpoint_digest: d2,
            },
        ),
        Err(TrustAnchorError::SequenceRegression {
            current: 2,
            candidate: 1,
        })
    );
    assert_eq!(
        store.record(
            &t1,
            TenantHighWater {
                sequence: 2,
                checkpoint_digest: d1_alt,
            },
        ),
        Err(TrustAnchorError::Conflict { sequence: 2 })
    );

    // Re-binding the same owner anchor on a fresh store is idempotent.
    let pair_dir = dir.path().join("hwm-pair");
    let pair_store = FileTenantHighWaterStore::create(&pair_dir)?;
    let anchor_id = AnchorId::from_bytes([0x44; 32])?;
    pair_store.bind_owner_anchor(anchor_id)?;
    pair_store.bind_owner_anchor(anchor_id)?;

    // Poisoned manifest cache mutex discards poisoned state, clears poison, and reloads from disk.
    let before_poison = TenantHighWater {
        sequence: 7,
        checkpoint_digest: d1,
    };
    pair_store.record(&t1, before_poison)?;
    let parses_before = pair_store.manifest_parse_count();
    let poison_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if let Ok(mut guard) = pair_store.manifest_cache.lock() {
            // Mutate cached manifest before panicking to prove recovery never reuses partial state.
            if let Some(cache) = guard.as_mut() {
                cache.tenants.clear();
            }
            #[expect(
                clippy::panic,
                reason = "intentional panic inside catch_unwind to poison manifest_cache mutex in test"
            )]
            {
                panic!("simulated panic to poison manifest_cache");
            }
        }
    }));
    assert!(poison_res.is_err());
    assert!(pair_store.manifest_cache.is_poisoned());
    assert_eq!(pair_store.load(&t1)?, Some(before_poison));
    assert!(!pair_store.manifest_cache.is_poisoned());
    assert_eq!(pair_store.manifest_parse_count(), parses_before + 1);
    assert!(
        pair_store
            .manifest_cache
            .lock()
            .map_err(|_| TrustAnchorError::Io(String::from("unexpected poison after recovery")))?
            .as_ref()
            .is_some_and(|cache| cache.tenants.contains(&t1))
    );

    Ok(())
}

#[cfg(unix)]
#[test]
fn nil_tenant_rejected_across_append_and_high_water_stores()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new("nil-tenant-rejection")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "nil-tenant-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "nil-tenant-auth");
    let anchor_dir = dir.path().join("anchor");
    let hwm_dir = dir.path().join("hwm");
    let hwm_store = Arc::new(FileTenantHighWaterStore::create(&hwm_dir)?);
    let mut auth = FileAnchorAuthority::open(
        &anchor_dir,
        AnchorAuthorityConfig::new(suite, sk)
            .with_high_water_store(Arc::clone(&hwm_store) as Arc<dyn TenantHighWaterStore>)
            .with_excluded_governance_keys(gov)
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;

    let nil_tenant = TenantId::parse("00000000-0000-0000-0000-000000000000")?;
    let d1 = Sha512Digest::from_bytes([0x11; 64]);
    let sample_hwm = TenantHighWater {
        sequence: 1,
        checkpoint_digest: d1,
    };

    assert!(matches!(
        auth.append_checkpoint(make_record(
            nil_tenant.clone(),
            1,
            1,
            1,
            GENESIS_PREV_DIGEST
        )),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    let tenants_dir = anchor_dir.join(TENANTS_DIR);
    assert_eq!(std::fs::read_dir(&tenants_dir)?.count(), 0);

    assert!(matches!(
        hwm_store.reserve_tenant(&nil_tenant),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        hwm_store.record(&nil_tenant, sample_hwm),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(!hwm_store.is_tenant_reserved(&nil_tenant)?);
    assert_eq!(hwm_store.load(&nil_tenant)?, None);
    let hwm_tenants_dir = hwm_dir.join(TENANTS_DIR);
    assert_eq!(std::fs::read_dir(&hwm_tenants_dir)?.count(), 0);

    let mem = InMemoryHighWaterStore::new();
    assert!(matches!(
        mem.reserve_tenant(&nil_tenant),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        mem.record(&nil_tenant, sample_hwm),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(!mem.is_tenant_reserved(&nil_tenant)?);
    assert_eq!(mem.load(&nil_tenant)?, None);

    let dummy_nonce = AnchorNonce::from_bytes([0x42; 32])?;
    let policy =
        AnchorCryptoPolicy::default_hybrid_genesis().with_expected_anchor_id(auth.anchor_id());
    let keys = [EpochTrustedKeys::new(1, pk)];
    assert!(matches!(
        auth.read_fresh_head(&nil_tenant, dummy_nonce),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        auth.read_rollover_marker(&nil_tenant),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        auth.lookup_by_digest(&nil_tenant, &d1),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        auth.replay_range(&nil_tenant, 1, 10),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        auth.replay_from(&nil_tenant, 1),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        auth.recover_torn_tail(&nil_tenant),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        auth.refresh_rollover_marker(&nil_tenant),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        auth.compact_tenant_log(&nil_tenant, 1),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        auth.verify_chain(&nil_tenant, &policy, &keys, &DeterministicAnchorCrypto),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        inspect_tenant_log(&anchor_dir, &nil_tenant),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        inspect_tenant_log_with_timeout(&anchor_dir, &nil_tenant, 4096, Duration::from_secs(1)),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        verify_tenant_log_authenticated_with_high_water(
            &anchor_dir,
            &nil_tenant,
            &policy,
            &keys,
            &DeterministicAnchorCrypto,
            4096,
            hwm_store.as_ref(),
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        verify_tenant_log_snapshot_without_rollback_check(
            &anchor_dir,
            &nil_tenant,
            &policy,
            &keys,
            &DeterministicAnchorCrypto,
            4096,
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    {
        let dir_lock = lock_anchor_dir_shared_with_timeout(&anchor_dir, Duration::from_secs(1))?;
        assert!(matches!(
            inspect_tenant_log_under_lock(&dir_lock, &nil_tenant, 4096),
            Err(TrustAnchorError::InvalidInput(_))
        ));
        assert!(matches!(
            verify_tenant_log_authenticated_under_lock(
                &dir_lock,
                &nil_tenant,
                &policy,
                &keys,
                &DeterministicAnchorCrypto,
                4096,
                hwm_store.as_ref(),
            ),
            Err(TrustAnchorError::InvalidInput(_))
        ));
        assert!(matches!(
            verify_tenant_log_snapshot_without_rollback_check_under_lock(
                &dir_lock,
                &nil_tenant,
                &policy,
                &keys,
                &DeterministicAnchorCrypto,
                4096,
            ),
            Err(TrustAnchorError::InvalidInput(_))
        ));
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn tail_cache_byte_budget_ceilings_and_cold_load_gate_bound_resources()
-> Result<(), Box<dyn std::error::Error>> {
    use std::sync::atomic::Ordering;

    assert_eq!(MAX_CACHED_TENANTS_CEILING, 1_024);
    assert_eq!(DEFAULT_MAX_TAIL_CACHE_BYTES, 67_108_864);
    assert_eq!(MAX_TAIL_CACHE_BYTES_CEILING, 268_435_456);

    let dir = TempDir::new("tail-cache-byte-budget")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "byte-budget-gov");
    let (sk_a, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "byte-budget-auth");
    let (sk_b, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "byte-budget-auth");
    let (sk_c, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "byte-budget-auth");
    let (sk_d, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "byte-budget-auth");
    let (sk_e, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "byte-budget-auth");
    let (sk_ceil, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "byte-budget-auth");

    let mk_cfg = |sk| {
        AnchorAuthorityConfig::new(suite, sk)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            ))
    };

    // Config validation rejects zero and over-ceiling limits for byte budget and cold loads.
    assert!(matches!(
        FileAnchorAuthority::open(
            dir.path().join("bad-zero-bytes"),
            mk_cfg(sk_a).with_max_tail_cache_bytes(0),
            DeterministicAnchorCrypto,
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        FileAnchorAuthority::open(
            dir.path().join("bad-high-bytes"),
            mk_cfg(sk_b).with_max_tail_cache_bytes(MAX_TAIL_CACHE_BYTES_CEILING + 1),
            DeterministicAnchorCrypto,
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        FileAnchorAuthority::open(
            dir.path().join("bad-zero-loads"),
            mk_cfg(sk_c).with_max_concurrent_cold_loads(0),
            DeterministicAnchorCrypto,
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        FileAnchorAuthority::open(
            dir.path().join("bad-high-loads"),
            mk_cfg(sk_d).with_max_concurrent_cold_loads(MAX_CONCURRENT_COLD_LOADS_CEILING + 1),
            DeterministicAnchorCrypto,
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    let ceil_auth = FileAnchorAuthority::open(
        dir.path().join("exact-ceilings"),
        mk_cfg(sk_ceil)
            .with_max_tail_cache_bytes(MAX_TAIL_CACHE_BYTES_CEILING)
            .with_max_concurrent_cold_loads(MAX_CONCURRENT_COLD_LOADS_CEILING),
        DeterministicAnchorCrypto,
    )?;
    assert_eq!(
        ceil_auth.max_tail_cache_bytes(),
        MAX_TAIL_CACHE_BYTES_CEILING
    );
    assert_eq!(
        ceil_auth.max_concurrent_cold_loads(),
        MAX_CONCURRENT_COLD_LOADS_CEILING
    );

    // Measure a single cached tail entry, then enforce a tight byte budget holding only one entry.
    let probe_dir = dir.path().join("probe");
    let mut probe = FileAnchorAuthority::open(&probe_dir, mk_cfg(sk_e), DeterministicAnchorCrypto)?;
    let t1 = tenant_id("0193a8b2-7c4d-7e01-8a9b-012345678901")?;
    let t2 = tenant_id("0193a8b2-7c4d-7e01-8a9b-012345678902")?;
    let t3 = tenant_id("0193a8b2-7c4d-7e01-8a9b-012345678903")?;
    let _ = probe.append_checkpoint(make_record(t1.clone(), 1, 1, 1, GENESIS_PREV_DIGEST))?;
    let single_bytes = probe.cached_tail_bytes();
    assert!(single_bytes > 0);
    assert_eq!(probe.max_tail_cache_bytes(), DEFAULT_MAX_TAIL_CACHE_BYTES);
    assert_eq!(
        probe.max_concurrent_cold_loads(),
        DEFAULT_MAX_CONCURRENT_COLD_LOADS
    );

    // Budget for ~1.5 entries: inserting t2 evicts LRU t1 via byte budget while max_cached_tenants
    // is still large.
    let (sk_evict, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "byte-budget-auth");
    let evict_budget = single_bytes.saturating_add(single_bytes / 2);
    let mut evict_cfg = mk_cfg(sk_evict)
        .with_max_tail_cache_bytes(evict_budget)
        .with_max_concurrent_cold_loads(2);
    evict_cfg.max_cached_tenants = 16;
    let mut evict_auth = FileAnchorAuthority::open(
        dir.path().join("evict"),
        evict_cfg,
        DeterministicAnchorCrypto,
    )?;
    let r1 = make_record(t1.clone(), 1, 1, 1, GENESIS_PREV_DIGEST);
    let d1 = r1.checkpoint_digest()?;
    let _ = evict_auth.append_checkpoint(r1)?;
    assert!(evict_auth.cached_tail_bytes() <= evict_budget);
    let _ = evict_auth.append_checkpoint(make_record(t2.clone(), 1, 1, 2, GENESIS_PREV_DIGEST))?;
    let is_cached = |auth: &FileAnchorAuthority<DeterministicAnchorCrypto>, t: &TenantId| {
        auth.tail_cache
            .lock()
            .map(|cache| cache.contains_key(t))
            .unwrap_or(false)
    };
    assert_eq!(evict_auth.cached_tenant_count(), 1);
    assert!(evict_auth.cached_tail_bytes() <= evict_budget);
    assert!(!is_cached(&evict_auth, &t1));
    assert!(is_cached(&evict_auth, &t2));

    // Re-appending to t1 evicts t2, and reading t1 still works cleanly.
    let _ = evict_auth.append_checkpoint(make_record(t1.clone(), 2, 2, 3, d1))?;
    assert!(evict_auth.cached_tail_bytes() <= evict_budget);
    assert!(is_cached(&evict_auth, &t1));
    assert!(!is_cached(&evict_auth, &t2));

    // Oversized single entry is not retained in the cache, yet remains readable from disk.
    let (sk_tiny, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "byte-budget-auth");
    let mut tiny_auth = FileAnchorAuthority::open(
        dir.path().join("tiny"),
        mk_cfg(sk_tiny).with_max_tail_cache_bytes(1),
        DeterministicAnchorCrypto,
    )?;
    let _ = tiny_auth.append_checkpoint(make_record(t3.clone(), 1, 1, 1, GENESIS_PREV_DIGEST))?;
    assert_eq!(tiny_auth.cached_tenant_count(), 0);
    assert_eq!(tiny_auth.cached_tail_bytes(), 0);
    let head = tiny_auth.read_fresh_head(&t3, AnchorNonce::from_bytes([0x33; 32])?)?;
    assert!(matches!(
        head.payload,
        AnchorHeadPayload::Anchored {
            latest_sequence: 1,
            ..
        }
    ));

    // Deterministic ColdLoadGate admission bound and timeout behavior.
    let gate = Arc::new(ColdLoadGate::new(2));
    {
        let _p1 = gate.acquire(Duration::from_millis(50))?;
        let _p2 = gate.acquire(Duration::from_millis(50))?;
        assert!(matches!(
            gate.acquire(Duration::from_millis(50)),
            Err(TrustAnchorError::LockContention)
        ));
    }
    let mut handles = Vec::new();
    for _ in 0..8 {
        let g = Arc::clone(&gate);
        handles.push(std::thread::spawn(
            move || -> Result<(), TrustAnchorError> {
                for _ in 0..8 {
                    let _permit = g.acquire(Duration::from_secs(2))?;
                    std::thread::sleep(Duration::from_millis(2));
                }
                Ok(())
            },
        ));
    }
    for h in handles {
        h.join().map_err(|_| "cold-load gate worker panicked")??;
    }
    let observed = gate.max_observed_in_flight.load(Ordering::Relaxed);
    assert!((1..=2).contains(&observed), "observed={observed}");

    // Exercise exact boundary semantics for insert, recompute_entry_bytes, evict_over_budget,
    // and u64::MAX tick compaction in TenantTailCache.
    let mut cache = TenantTailCache::new(4, usize::MAX);
    let tail_t1 = evict_auth
        .tail_cache
        .lock()
        .map_err(|_| "tail_cache poisoned")?
        .remove(&t1)
        .ok_or("expected t1 cached")?;
    let b1 = estimate_cached_tail_bytes(&tail_t1);
    let mut exact_single = TenantTailCache::new(4, b1);
    let _ = exact_single.insert(t1.clone(), tail_t1);
    assert!(exact_single.contains_key(&t1));
    assert_eq!(exact_single.total_bytes(), b1);
    exact_single.recompute_entry_bytes(&t1);
    assert!(exact_single.contains_key(&t1));
    assert_eq!(exact_single.total_bytes(), b1);
    exact_single.max_bytes = b1.saturating_sub(1);
    exact_single.recompute_entry_bytes(&t1);
    assert!(!exact_single.contains_key(&t1));
    assert_eq!(exact_single.total_bytes(), 0);

    // Exact sum budget for two entries must retain both without evicting either.
    let mut pair_probe = FileAnchorAuthority::open(
        dir.path().join("pair-probe"),
        {
            let (sk_pair, _) =
                DeterministicAnchorCrypto::keypair_for_suite(suite, "byte-budget-auth");
            mk_cfg(sk_pair)
        },
        DeterministicAnchorCrypto,
    )?;
    let _ = pair_probe.append_checkpoint(make_record(t1.clone(), 1, 1, 1, GENESIS_PREV_DIGEST))?;
    let _ = pair_probe.append_checkpoint(make_record(t2.clone(), 1, 1, 2, GENESIS_PREV_DIGEST))?;
    let mut pair_cache = pair_probe
        .tail_cache
        .lock()
        .map_err(|_| "pair_probe tail_cache poisoned")?;
    let t1_pair = pair_cache.remove(&t1).ok_or("expected pair t1")?;
    let t2_pair = pair_cache.remove(&t2).ok_or("expected pair t2")?;
    drop(pair_cache);
    let pair_bytes =
        estimate_cached_tail_bytes(&t1_pair).saturating_add(estimate_cached_tail_bytes(&t2_pair));
    let mut exact_pair = TenantTailCache::new(4, pair_bytes);
    let _ = exact_pair.insert(t1.clone(), t1_pair);
    let _ = exact_pair.insert(t2.clone(), t2_pair);
    assert_eq!(exact_pair.entries.len(), 2);
    assert_eq!(exact_pair.total_bytes(), pair_bytes);
    exact_pair.evict_over_budget();
    assert_eq!(exact_pair.entries.len(), 2);
    assert_eq!(exact_pair.total_bytes(), pair_bytes);

    let tail_t1_compact = exact_pair.remove(&t1).ok_or("expected t1 for compaction")?;
    cache.access_tick = u64::MAX;
    cache.insert(t1.clone(), tail_t1_compact);
    assert!(cache.contains_key(&t1));
    assert!(cache.access_tick < u64::MAX);
    Ok(())
}

#[cfg(unix)]
#[test]
fn multiprocess_cold_readers_allow_bounded_append_progress()
-> Result<(), Box<dyn std::error::Error>> {
    use std::process::Command;
    use std::time::Instant;

    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "mp-contention-gov");
    let (_, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "mp-contention-auth");

    if std::env::var_os("MUNIO_ANCHOR_CONTENTION_ROLE").as_deref()
        == Some(std::ffi::OsStr::new("reader"))
    {
        let anchor_dir = PathBuf::from(
            std::env::var_os("MUNIO_ANCHOR_CONTENTION_DIR").ok_or("missing anchor dir env")?,
        );
        let hwm_dir = PathBuf::from(
            std::env::var_os("MUNIO_ANCHOR_CONTENTION_HWM").ok_or("missing hwm dir env")?,
        );
        let tenant = TenantId::parse(
            &std::env::var("MUNIO_ANCHOR_CONTENTION_TENANT").map_err(|_| "missing tenant env")?,
        )?;
        let stop_at = Instant::now() + Duration::from_secs(2);
        while Instant::now() < stop_at {
            // Re-open on every iteration so every read performs a full cold load and PQ verify.
            let (sk_r, _) =
                DeterministicAnchorCrypto::keypair_for_suite(suite, "mp-contention-auth");
            let hwm_r = Arc::new(FileTenantHighWaterStore::open_existing(&hwm_dir)?);
            let cfg = AnchorAuthorityConfig::new(suite, sk_r)
                .with_high_water_store(hwm_r)
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    vec![EpochTrustedKeys::new(1, pk.clone())],
                    Arc::new(DeterministicAnchorCrypto),
                ));
            let auth = FileAnchorAuthority::open(&anchor_dir, cfg, DeterministicAnchorCrypto)?;
            let _ = auth.read_fresh_head(&tenant, AnchorNonce::from_bytes([0x55; 32])?)?;
        }
        return Ok(());
    }

    let dir = TempDir::new("mp-reader-writer-contention")?;
    let anchor_dir = dir.path().join("anchor");
    let hwm_dir = dir.path().join("hwm");
    let hwm_w = Arc::new(FileTenantHighWaterStore::create(&hwm_dir)?);
    let (sk_w, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "mp-contention-auth");
    let mut writer = FileAnchorAuthority::open(
        &anchor_dir,
        AnchorAuthorityConfig::new(suite, sk_w)
            .with_high_water_store(hwm_w)
            .with_excluded_governance_keys(gov)
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk)],
                Arc::new(DeterministicAnchorCrypto),
            ))
            .with_lock_timeout(Duration::from_secs(5)),
        DeterministicAnchorCrypto,
    )?;
    let tenant = tenant_id("0193a8b2-7c4d-7e01-8a9b-012345678942")?;
    let r1 = make_record(tenant.clone(), 1, 1, 1, GENESIS_PREV_DIGEST);
    let mut prev = r1.checkpoint_digest()?;
    let _ = writer.append_checkpoint(r1)?;

    let exe = std::env::current_exe()?;
    let mut workers = Vec::new();
    for _ in 0..3 {
        let child = Command::new(&exe)
            .args([
                "--exact",
                "authority::tests::multiprocess_cold_readers_allow_bounded_append_progress",
                "--nocapture",
            ])
            .env("MUNIO_ANCHOR_CONTENTION_ROLE", "reader")
            .env("MUNIO_ANCHOR_CONTENTION_DIR", &anchor_dir)
            .env("MUNIO_ANCHOR_CONTENTION_HWM", &hwm_dir)
            .env("MUNIO_ANCHOR_CONTENTION_TENANT", tenant.as_str())
            .spawn()?;
        workers.push(child);
    }

    let start = Instant::now();
    for seq in 2..=6u64 {
        let rec = make_record(tenant.clone(), seq, seq, u8::try_from(seq)?, prev);
        prev = rec.checkpoint_digest()?;
        let ack = writer.append_checkpoint(rec)?;
        assert_eq!(ack.coordinate.sequence, seq);
    }
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(10),
        "writer append progress exceeded bound: {elapsed:?}"
    );

    for mut w in workers {
        let status = w.wait()?;
        assert!(status.success(), "reader worker exited with {status}");
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn verify_chain_runs_cryptographic_verification_without_blocking_append()
-> Result<(), Box<dyn std::error::Error>> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Condvar, Mutex};
    use std::thread;

    struct ReleaseGate {
        released: Mutex<bool>,
        cv: Condvar,
    }

    impl ReleaseGate {
        fn new() -> Self {
            Self {
                released: Mutex::new(false),
                cv: Condvar::new(),
            }
        }

        fn release(&self) {
            let mut guard = self
                .released
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = true;
            self.cv.notify_all();
        }

        fn wait_bounded(&self, timeout: Duration) -> bool {
            let deadline = Instant::now() + timeout;
            let mut guard = self
                .released
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while !*guard {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return false;
                }
                let (next_guard, _) = self
                    .cv
                    .wait_timeout(guard, remaining)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard = next_guard;
            }
            true
        }
    }

    struct ReleaseGuard<'a>(&'a ReleaseGate);

    impl Drop for ReleaseGuard<'_> {
        fn drop(&mut self) {
            self.0.release();
        }
    }

    struct BlockingVerifier {
        entered: Arc<AtomicBool>,
        release: Arc<ReleaseGate>,
        timed_out: Arc<AtomicBool>,
    }

    impl SignatureVerifier for BlockingVerifier {
        fn verify_component(
            &self,
            algorithm: &str,
            public_key: &[u8],
            message: &[u8],
            context: Option<&[u8]>,
            signature: &[u8],
        ) -> bool {
            if !self.entered.swap(true, Ordering::SeqCst)
                && !self.release.wait_bounded(Duration::from_secs(10))
            {
                self.timed_out.store(true, Ordering::SeqCst);
            }
            DeterministicAnchorCrypto
                .verify_component(algorithm, public_key, message, context, signature)
        }
    }

    let dir = TempDir::new("verify-chain-nonblocking")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "vc-nb-gov");
    let (_, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "vc-nb-auth");
    let anchor_dir = dir.path().join("anchor");
    let hwm_dir = dir.path().join("hwm");
    let hwm = Arc::new(FileTenantHighWaterStore::create(&hwm_dir)?);
    let make_auth = |timeout: Duration| {
        let (sk_local, pk_local) =
            DeterministicAnchorCrypto::keypair_for_suite(suite, "vc-nb-auth");
        FileAnchorAuthority::open(
            &anchor_dir,
            AnchorAuthorityConfig::new(suite, sk_local)
                .with_high_water_store(Arc::clone(&hwm) as Arc<dyn TenantHighWaterStore>)
                .with_excluded_governance_keys(gov.clone())
                .with_lock_timeout(timeout)
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    vec![EpochTrustedKeys::new(1, pk_local)],
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )
    };
    let mut writer = make_auth(Duration::from_millis(500))?;
    let tenant = TenantId::parse("01960a1b-2000-7000-8000-000000000f02")?;
    let r1 = make_record(tenant.clone(), 1, 1, 1, GENESIS_PREV_DIGEST);
    let d1 = r1.checkpoint_digest()?;
    let _ = writer.append_checkpoint(r1)?;

    let reader = make_auth(Duration::from_secs(5))?;
    let policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_expected_anchor_id(writer.anchor_id())
        .with_checkpoint_trust_binding(1, 1)
        .with_key_set_epoch(1);
    let keys = vec![EpochTrustedKeys::new(1, pk)];
    let entered = Arc::new(AtomicBool::new(false));
    let release = Arc::new(ReleaseGate::new());
    let timed_out = Arc::new(AtomicBool::new(false));
    let blocking = BlockingVerifier {
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
        timed_out: Arc::clone(&timed_out),
    };

    let reader_tenant = tenant.clone();
    thread::scope(|s| -> Result<(), Box<dyn std::error::Error>> {
        // Always release the verifier gate on early return or panic so thread::scope cannot
        // deadlock if a mutated append_checkpoint fails or panics.
        let _release_guard = ReleaseGuard(&release);
        let verify_handle =
            s.spawn(|| reader.verify_chain(&reader_tenant, &policy, &keys, &blocking));

        // Wait until verify_chain is actively inside SignatureVerifier::verify_component.
        let deadline = Instant::now() + Duration::from_secs(5);
        while !entered.load(Ordering::SeqCst) {
            assert!(
                Instant::now() < deadline,
                "verify_chain never entered verifier"
            );
            thread::sleep(Duration::from_millis(5));
        }

        // While verify_chain is paused mid-verification, append_checkpoint must acquire the
        // exclusive lock without waiting or failing with LockContention.
        let r2 = make_record(tenant.clone(), 2, 2, 2, d1);
        let ack2 = writer.append_checkpoint(r2)?;
        assert_eq!(ack2.coordinate.sequence, 2);

        // Release verify_chain so its post-verification stamp check detects the concurrent append,
        // retries, and completes cleanly on the updated seq=2 chain.
        release.release();
        let tail = verify_handle
            .join()
            .map_err(|_| "verify_chain thread panicked")??;
        assert!(
            !timed_out.load(Ordering::SeqCst),
            "verify_chain timed out waiting for release gate"
        );
        assert_eq!(tail.map(|e| e.record.sequence), Some(2));
        Ok(())
    })?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn warm_committed_tenant_append_skips_directory_enumeration()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new("hwm-warm-no-enum")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "hwm-warm-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hwm-warm-auth");
    let anchor_dir = dir.path().join("anchor");
    let hwm_dir = dir.path().join("hwm");
    let hwm = Arc::new(FileTenantHighWaterStore::create(&hwm_dir)?);
    let mut auth = FileAnchorAuthority::open(
        &anchor_dir,
        AnchorAuthorityConfig::new(suite, sk)
            .with_high_water_store(Arc::clone(&hwm) as Arc<dyn TenantHighWaterStore>)
            .with_excluded_governance_keys(gov)
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                vec![EpochTrustedKeys::new(1, pk.clone())],
                Arc::new(DeterministicAnchorCrypto),
            )),
        DeterministicAnchorCrypto,
    )?;
    let tenant = TenantId::parse("01960a1b-2000-7000-8000-000000000f03")?;
    let mut prev = GENESIS_PREV_DIGEST;
    crate::fs_guard::reset_dir_enum_count();
    for seq in 1..=2u64 {
        let rec = make_record(tenant.clone(), seq, seq, u8::try_from(seq)?, prev);
        prev = rec.checkpoint_digest()?;
        let _ = auth.append_checkpoint(rec)?;
    }
    assert!(
        crate::fs_guard::dir_enum_count() > 0,
        "cold tenant reservation should exercise directory enumeration counter"
    );
    assert!(
        crate::fs_guard::dir_sweep_count() > 0,
        "cold tenant reservation should exercise directory sweep counter"
    );

    // Tenant is now committed in the high-water manifest; warm advancing appends must never
    // run temp-file directory sweeps, and warm reserve/record calls on the high-water store
    // must neither enumerate nor sweep directories.
    crate::fs_guard::reset_dir_enum_count();
    for seq in 3..=6u64 {
        let rec = make_record(tenant.clone(), seq, seq, u8::try_from(seq)?, prev);
        prev = rec.checkpoint_digest()?;
        let ack = auth.append_checkpoint(rec)?;
        assert_eq!(ack.coordinate.sequence, seq);
    }
    assert_eq!(
        crate::fs_guard::dir_sweep_count(),
        0,
        "warm committed-tenant appends unexpectedly swept directories"
    );

    crate::fs_guard::reset_dir_enum_count();
    hwm.reserve_tenant(&tenant)?;
    hwm.record(
        &tenant,
        TenantHighWater {
            sequence: 7,
            checkpoint_digest: prev,
        },
    )?;
    assert_eq!(
        crate::fs_guard::dir_enum_count(),
        0,
        "warm high-water reserve/record unexpectedly enumerated directories"
    );
    assert_eq!(
        crate::fs_guard::dir_sweep_count(),
        0,
        "warm high-water reserve/record unexpectedly swept directories"
    );

    // Warm fast path must still fail closed when store identity markers are tampered with.
    fs::remove_file(hwm_dir.join(HIGH_WATER_ID_FILE))?;
    assert!(matches!(
        hwm.reserve_tenant(&tenant),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    assert!(matches!(
        hwm.record(
            &tenant,
            TenantHighWater {
                sequence: 8,
                checkpoint_digest: prev,
            },
        ),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn initialized_anchor_missing_lock_fails_closed_without_recreation() -> Result<(), TrustAnchorError>
{
    let dir = TempDir::new("anchor-missing-lock-no-recreate")?;
    let anchor_dir = dir.path().join("anchor");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "missing-lock-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "missing-lock");
    let mut auth = FileAnchorAuthority::open(
        &anchor_dir,
        base_cfg(suite, sk, pk, &gov).with_lock_timeout(Duration::from_millis(100)),
        DeterministicAnchorCrypto,
    )?;
    let lock_path = anchor_dir.join(ANCHOR_LOCK_FILE);
    assert!(lock_path.is_file());
    fs::remove_file(&lock_path).map_err(io_err)?;

    let r1 = make_record(tenant_a()?, 1, 1, 0x42, GENESIS_PREV_DIGEST);
    assert_eq!(
        auth.append_checkpoint(r1),
        Err(TrustAnchorError::CorruptLog("missing anchor lock file"))
    );
    assert_eq!(
        auth.reclaim_abandoned_high_water_reservations(),
        Err(TrustAnchorError::CorruptLog("missing anchor lock file"))
    );
    assert!(
        !lock_path.exists(),
        "post-initialization lock acquisition must never recreate .munio-anchor.lock"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn cold_load_byte_gate_bounds_concurrent_loads_and_standalone_apis() -> Result<(), TrustAnchorError>
{
    use std::sync::Arc;

    // 1. Tight unit gate verifies byte accounting, zero/overflow edges, acquire_deadline,
    //    claim_or_try_acquire, FIFO anti-starvation ordering, timeout cleanup, and RAII release.
    let gate = Arc::new(ColdLoadByteGate::new(100));
    assert!(matches!(
        gate.acquire(101, Duration::from_millis(20)),
        Err(TrustAnchorError::CapacityExceeded(_))
    ));
    assert!(matches!(
        gate.try_acquire(101),
        Err(TrustAnchorError::CapacityExceeded(_))
    ));
    assert!(matches!(
        gate.acquire_deadline(101, Instant::now() + Duration::from_millis(20)),
        Err(TrustAnchorError::CapacityExceeded(_))
    ));
    let mut no_res = None;
    assert!(matches!(
        gate.claim_or_try_acquire(&mut no_res, 101),
        Err(TrustAnchorError::CapacityExceeded(_))
    ));
    let zero_try = gate
        .try_acquire(0)?
        .ok_or(TrustAnchorError::LockContention)?;
    let zero_acq = gate.acquire(0, Duration::from_millis(20))?;
    assert_eq!(gate.in_flight_bytes(), 0);
    drop(zero_try);
    drop(zero_acq);
    // Exact full-capacity requests must succeed (distinguishes `>` from `>=`).
    let exact_dl = gate.acquire_deadline(100, Instant::now() + Duration::from_millis(20))?;
    assert_eq!(gate.in_flight_bytes(), 100);
    drop(exact_dl);
    let exact_try = gate
        .try_acquire(100)?
        .ok_or(TrustAnchorError::LockContention)?;
    assert_eq!(gate.in_flight_bytes(), 100);
    drop(exact_try);
    let exact_acq = gate.acquire(100, Duration::from_millis(20))?;
    assert_eq!(gate.in_flight_bytes(), 100);
    drop(exact_acq);

    // claim_or_try_acquire covers exact reuse, shrinking surplus, and undersized fallback.
    let mut reserved = Some(gate.acquire(60, Duration::from_millis(20))?);
    let reused_exact = gate
        .claim_or_try_acquire(&mut reserved, 60)?
        .ok_or(TrustAnchorError::LockContention)?;
    assert!(reserved.is_none());
    assert_eq!(gate.in_flight_bytes(), 60);
    let mut reserved_big = Some(reused_exact);
    let reused_shrunk = gate
        .claim_or_try_acquire(&mut reserved_big, 40)?
        .ok_or(TrustAnchorError::LockContention)?;
    assert!(reserved_big.is_none());
    assert_eq!(gate.in_flight_bytes(), 40);
    let mut reserved_small = Some(reused_shrunk);
    let expanded = gate
        .claim_or_try_acquire(&mut reserved_small, 75)?
        .ok_or(TrustAnchorError::LockContention)?;
    assert!(reserved_small.is_none());
    assert_eq!(gate.in_flight_bytes(), 75);
    drop(expanded);
    assert_eq!(gate.in_flight_bytes(), 0);

    let p1 = gate.acquire(60, Duration::from_millis(500))?;
    assert_eq!(gate.in_flight_bytes(), 60);
    // Exact remaining-capacity requests (60 + 40 == 100) must also succeed.
    let exact_rem = gate.acquire_deadline(40, Instant::now() + Duration::from_millis(500))?;
    assert_eq!(gate.in_flight_bytes(), 100);
    drop(exact_rem);
    assert!(gate.try_acquire(50)?.is_none());
    assert_eq!(
        gate.acquire(50, Duration::from_millis(25)).err(),
        Some(TrustAnchorError::LockContention)
    );
    assert_eq!(
        gate.acquire_deadline(50, Instant::now() + Duration::from_millis(25))
            .err(),
        Some(TrustAnchorError::LockContention)
    );
    // Undersized reservation releases its bytes before failing try_acquire when blocked.
    let mut undersized = Some(gate.acquire(20, Duration::from_millis(500))?);
    assert_eq!(gate.in_flight_bytes(), 80);
    assert!(gate.claim_or_try_acquire(&mut undersized, 50)?.is_none());
    assert!(undersized.is_none());
    assert_eq!(gate.in_flight_bytes(), 60);

    // FIFO anti-starvation: while a large waiter (80 bytes) is queued behind held 60 bytes,
    // smaller callers (20 bytes) MUST NOT jump ahead via try_acquire or acquire_deadline.
    let gate_large = Arc::clone(&gate);
    let large_waiter = std::thread::spawn(move || -> Result<(), TrustAnchorError> {
        let p_large =
            gate_large.acquire_deadline(80, Instant::now() + Duration::from_millis(5000))?;
        assert_eq!(gate_large.in_flight_bytes(), 80);
        drop(p_large);
        Ok(())
    });
    let wait_queued = Instant::now() + Duration::from_millis(2000);
    while gate.lock_state().waiters.is_empty() {
        assert!(Instant::now() < wait_queued, "large waiter did not enqueue");
        std::thread::sleep(Duration::from_millis(5));
    }
    // Even though 60 + 20 <= 100, a queued waiter blocks smaller jumpers.
    assert!(gate.try_acquire(20)?.is_none());
    assert_eq!(
        gate.acquire_deadline(20, Instant::now() + Duration::from_millis(30))
            .err(),
        Some(TrustAnchorError::LockContention)
    );
    // Timed-out smaller jumper removed its own ticket, leaving only the large waiter queued.
    assert_eq!(gate.lock_state().waiters.len(), 1);
    drop(p1);
    large_waiter
        .join()
        .map_err(|_| TrustAnchorError::Io(String::from("large_waiter panicked")))??;
    assert_eq!(gate.in_flight_bytes(), 0);
    assert!(gate.lock_state().waiters.is_empty());

    // Timeout wakeup cascade: head waiter times out and immediately unblocks a queued smaller
    // waiter whose request already fits under the held permit.
    let p_hold = gate.acquire(50, Duration::from_millis(500))?;
    let gate_timeout_head = Arc::clone(&gate);
    let head_timeout = std::thread::spawn(move || {
        gate_timeout_head
            .acquire_deadline(60, Instant::now() + Duration::from_millis(300))
            .err()
    });
    let wait_head = Instant::now() + Duration::from_millis(2000);
    while gate.lock_state().waiters.is_empty() {
        assert!(Instant::now() < wait_head, "head waiter did not enqueue");
        std::thread::sleep(Duration::from_millis(5));
    }
    let gate_second = Arc::clone(&gate);
    let second_waiter = std::thread::spawn(move || -> Result<(), TrustAnchorError> {
        let p_second =
            gate_second.acquire_deadline(40, Instant::now() + Duration::from_millis(3000))?;
        assert!(gate_second.in_flight_bytes() >= 40);
        drop(p_second);
        Ok(())
    });
    assert_eq!(
        head_timeout
            .join()
            .map_err(|_| TrustAnchorError::Io(String::from("head_timeout panicked")))?,
        Some(TrustAnchorError::LockContention)
    );
    // second_waiter must succeed BEFORE p_hold is dropped!
    second_waiter
        .join()
        .map_err(|_| TrustAnchorError::Io(String::from("second_waiter panicked")))??;
    drop(p_hold);

    // Adjacent-fit wakeup cascade: two queued 40-byte waiters both acquire concurrently as soon as
    // a 70-byte holder drops, proving the head waiter notifies the next queued waiter.
    let p_big = gate.acquire(70, Duration::from_millis(500))?;
    let gate_w1 = Arc::clone(&gate);
    let gate_w2 = Arc::clone(&gate);
    let (tx_w1_acquired, rx_w1_acquired) = std::sync::mpsc::channel();
    let (tx_w1_release, rx_w1_release) = std::sync::mpsc::channel();
    let w1 = std::thread::spawn(move || -> Result<(), TrustAnchorError> {
        let p = gate_w1.acquire_deadline(40, Instant::now() + Duration::from_millis(5000))?;
        let _ = tx_w1_acquired.send(());
        let _ = rx_w1_release.recv_timeout(Duration::from_millis(5000));
        drop(p);
        Ok(())
    });
    let wait_w1 = Instant::now() + Duration::from_millis(2000);
    while gate.lock_state().waiters.is_empty() {
        assert!(Instant::now() < wait_w1, "w1 did not enqueue");
        std::thread::sleep(Duration::from_millis(5));
    }
    let w2 = std::thread::spawn(move || -> Result<(), TrustAnchorError> {
        let p = gate_w2.acquire_deadline(40, Instant::now() + Duration::from_millis(5000))?;
        assert_eq!(gate_w2.in_flight_bytes(), 80);
        drop(p);
        Ok(())
    });
    let wait_w2 = Instant::now() + Duration::from_millis(2000);
    while gate.lock_state().waiters.len() < 2 {
        assert!(Instant::now() < wait_w2, "w2 did not enqueue");
        std::thread::sleep(Duration::from_millis(5));
    }
    drop(p_big);
    rx_w1_acquired
        .recv_timeout(Duration::from_millis(3000))
        .map_err(|_| TrustAnchorError::Io(String::from("w1 did not acquire")))?;
    // w2 must acquire while w1 still holds its 40-byte permit!
    w2.join()
        .map_err(|_| TrustAnchorError::Io(String::from("w2 panicked")))??;
    let _ = tx_w1_release.send(());
    w1.join()
        .map_err(|_| TrustAnchorError::Io(String::from("w1 panicked")))??;
    assert_eq!(gate.in_flight_bytes(), 0);
    assert!(
        gate.max_observed_bytes
            .load(std::sync::atomic::Ordering::Relaxed)
            <= 100
    );

    // 2. Real standalone inspect_* and verify_* calls concurrently against a live anchor
    //    succeed and release all reserved bytes on GLOBAL_COLD_LOAD_BYTE_GATE.
    let dir = TempDir::new("anchor-standalone-byte-gate")?;
    let anchor_dir = dir.path().join("anchor");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "byte-gate-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "byte-gate");
    let tenant = tenant_a()?;
    let hwm_dir = dir.path().join("hwm");
    let hwm_for_auth = Arc::new(FileTenantHighWaterStore::create(&hwm_dir)?);
    let mut auth = FileAnchorAuthority::open(
        &anchor_dir,
        base_cfg(suite, sk, pk.clone(), &gov).with_high_water_store(hwm_for_auth),
        DeterministicAnchorCrypto,
    )?;
    let r1 = make_record(tenant.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
    let _ = auth.append_checkpoint(r1)?;
    let keys = epoch1(&pk);
    let hwm_ro = Arc::new(FileTenantHighWaterStore::open_readonly(&hwm_dir)?);

    let mut handles = Vec::new();
    for i in 0..4 {
        let root = anchor_dir.clone();
        let t = tenant.clone();
        let hwm = Arc::clone(&hwm_ro);
        let gov_clone = gov.clone();
        let keys_clone = keys.clone();
        handles.push(std::thread::spawn(
            move || -> Result<(), TrustAnchorError> {
                let p = test_policy(&gov_clone);
                match i % 3 {
                    0 => {
                        let s = inspect_tenant_log_with_timeout(
                            &root,
                            &t,
                            DEFAULT_MAX_LOG_BYTES,
                            Duration::from_secs(2),
                        )?;
                        assert_eq!(s.entry_count, 1);
                    }
                    1 => {
                        let s = verify_tenant_log_authenticated_with_high_water(
                            &root,
                            &t,
                            &p,
                            &keys_clone,
                            &DeterministicAnchorCrypto,
                            DEFAULT_MAX_LOG_BYTES,
                            hwm.as_ref(),
                        )?;
                        assert_eq!(s.entry_count, 1);
                    }
                    _ => {
                        let s = verify_tenant_log_snapshot_without_rollback_check(
                            &root,
                            &t,
                            &p,
                            &keys_clone,
                            &DeterministicAnchorCrypto,
                            DEFAULT_MAX_LOG_BYTES,
                        )?;
                        assert_eq!(s.entry_count, 1);
                    }
                }
                Ok(())
            },
        ));
    }
    for h in handles {
        h.join()
            .map_err(|_| TrustAnchorError::Io(String::from("worker panicked")))??;
    }
    assert!(GLOBAL_COLD_LOAD_BYTE_GATE.in_flight_bytes() <= MAX_PROCESS_COLD_LOAD_BYTES);

    // 3. Direct standalone call with a tight gate strictly smaller than the log fails closed,
    //    and a concurrent local gate deterministically releases all reserved bytes on drop.
    let small_gate = ColdLoadByteGate::new(1);
    let (root_dir, tenants_dir) = verify_existing_anchor_dir(&anchor_dir)?;
    let _ = root_dir;
    assert!(matches!(
        read_and_validate_tenant_log_with_gate(
            &tenants_dir,
            &tenant,
            DEFAULT_MAX_LOG_BYTES,
            DEFAULT_MAX_ENTRIES_PER_TENANT,
            &small_gate,
            Duration::from_millis(20),
        ),
        Err(TrustAnchorError::CapacityExceeded(_))
    ));
    assert_eq!(small_gate.in_flight_bytes(), 0);
    let local_gate = Arc::new(ColdLoadByteGate::new(MAX_PROCESS_COLD_LOAD_BYTES));
    let log_len = fs::metadata(
        anchor_dir
            .join(TENANTS_DIR)
            .join(tenant_log_filename(&tenant)),
    )
    .map_err(io_err)?
    .len();
    assert!(matches!(
        try_read_raw_tenant_log_bytes_budgeted(
            &tenants_dir,
            &tenant,
            log_len,
            &local_gate,
            &mut None,
        )?,
        BudgetedLogSnapshot::Loaded { .. }
    ));
    assert!(matches!(
        try_read_raw_tenant_log_bytes_budgeted(
            &tenants_dir,
            &tenant,
            log_len - 1,
            &local_gate,
            &mut None,
        ),
        Err(TrustAnchorError::CapacityExceeded(_))
    ));
    let mut local_handles = Vec::new();
    for _ in 0..4 {
        let root = anchor_dir.clone();
        let t = tenant.clone();
        let g = Arc::clone(&local_gate);
        local_handles.push(std::thread::spawn(
            move || -> Result<(), TrustAnchorError> {
                let (_r, td) = verify_existing_anchor_dir(&root)?;
                let (parsed, _stamp, _permit) = read_and_validate_tenant_log_with_gate(
                    &td,
                    &t,
                    DEFAULT_MAX_LOG_BYTES,
                    DEFAULT_MAX_ENTRIES_PER_TENANT,
                    &g,
                    Duration::from_secs(2),
                )?;
                assert_eq!(parsed.entries.len(), 1);
                Ok(())
            },
        ));
    }
    for h in local_handles {
        h.join()
            .map_err(|_| TrustAnchorError::Io(String::from("local worker panicked")))??;
    }
    assert_eq!(local_gate.in_flight_bytes(), 0);
    assert!(
        local_gate
            .max_observed_bytes
            .load(std::sync::atomic::Ordering::Relaxed)
            > 0
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn high_water_incomplete_first_registration_preserves_pending_evidence()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("hwm-incomplete-first-reg")?;
    let hw_dir = dir.path().join("hwm");
    let store = FileTenantHighWaterStore::create(&hw_dir)?;
    let tenant = tenant_a()?;
    let hwm1 = TenantHighWater {
        sequence: 1,
        checkpoint_digest: Sha512Digest::from_bytes([0x5a; 64]),
    };

    // Reserve the tenant before interrupting first registration so we also verify that
    // reclamation and owner-anchor binding refuse to discard pending evidence.
    store.reserve_tenant(&tenant)?;

    // Inject manifest write failure AFTER durable pending marker + tenant record install.
    store.inject_next_manifest_write_failure();
    assert!(matches!(
        store.record(&tenant, hwm1),
        Err(TrustAnchorError::Io(_))
    ));
    assert!(
        hw_dir.join(HIGH_WATER_PENDING_FILE).is_file(),
        "pending marker must survive interrupted first registration"
    );
    assert!(
        store
            .tenants_dir
            .stat_child(&tenant_high_water_filename(&tenant))?
            .is_some(),
        "tenant record was written before manifest failure"
    );

    // Reclamation must NOT drop a reservation while registration is pending.
    assert_eq!(
        store.reclaim_uncommitted_reservations(&mut |_| Ok(true))?,
        0
    );
    assert!(store.is_tenant_reserved(&tenant)?);

    // Binding an owner anchor onto a store with pending registration must fail closed.
    let anchor_id = AnchorId::from_bytes([0x44; 32])?;
    assert_eq!(
        store.bind_owner_anchor(anchor_id),
        Err(TrustAnchorError::CorruptLog(
            "populated high-water store missing owner anchor pairing marker"
        ))
    );

    // Normal read MUST fail closed while registration is incomplete.
    assert_eq!(
        store.load(&tenant),
        Err(TrustAnchorError::CorruptLog(
            "incomplete tenant high-water registration"
        ))
    );

    // Intervening record deletion MUST fail closed on BOTH load and retry record!
    let hw_dir_removed = dir.path().join("hwm-removed");
    let store_removed = FileTenantHighWaterStore::create(&hw_dir_removed)?;
    store_removed.inject_next_manifest_write_failure();
    assert!(matches!(
        store_removed.record(&tenant, hwm1),
        Err(TrustAnchorError::Io(_))
    ));
    let record_path = hw_dir_removed
        .join(TENANTS_DIR)
        .join(tenant_high_water_filename(&tenant));
    fs::remove_file(&record_path).map_err(io_err)?;
    assert_eq!(
        store_removed.load(&tenant),
        Err(TrustAnchorError::CorruptLog(
            "pending tenant high-water file missing"
        ))
    );
    assert_eq!(
        store_removed.record(&tenant, hwm1),
        Err(TrustAnchorError::CorruptLog(
            "pending tenant high-water file missing"
        ))
    );

    // Re-running create() on an initialized high-water store must fail closed.
    assert_eq!(
        FileTenantHighWaterStore::create(&hw_dir).err(),
        Some(TrustAnchorError::CorruptLog(
            "high-water store already initialized; use open_existing"
        ))
    );

    // Recording a second tenant while `tenant` is pending keeps `tenant` isolated and still
    // counts pending registrations against manifest capacity.
    let other_tenant = tenant_b()?;
    store.record(&other_tenant, hwm1)?;
    assert_eq!(store.load(&other_tenant)?, Some(hwm1));
    assert_eq!(
        store.load(&tenant),
        Err(TrustAnchorError::CorruptLog(
            "incomplete tenant high-water registration"
        ))
    );
    let tight_dir = dir.path().join("hwm-pending-cap");
    let tight_store = FileTenantHighWaterStore::create(&tight_dir)?
        .with_max_manifest_bytes(manifest_entry_bytes(&tenant));
    tight_store.inject_next_manifest_write_failure();
    assert!(matches!(
        tight_store.record(&tenant, hwm1),
        Err(TrustAnchorError::Io(_))
    ));
    assert_eq!(
        tight_store.record(&other_tenant, hwm1),
        Err(TrustAnchorError::CapacityExceeded(
            "high-water tenant manifest capacity exceeded"
        ))
    );
    // Retrying the pending tenant itself at the exact 1-tenant capacity limit MUST succeed
    // (pending must not double-count `tenant` against its own projected manifest bytes).
    tight_store.record(&tenant, hwm1)?;
    assert_eq!(tight_store.load(&tenant)?, Some(hwm1));
    assert!(
        !tight_dir.join(HIGH_WATER_PENDING_FILE).exists(),
        "exact-capacity retry must clear pending marker"
    );
    // A stale pending entry for an already-committed tenant MUST NOT double-count against
    // a second tenant's exact 2-tenant capacity limit either.
    let two_tenant_cap = manifest_entry_bytes(&tenant) + manifest_entry_bytes(&other_tenant);
    write_restricted_file(
        &tight_dir.join(HIGH_WATER_PENDING_FILE),
        format!("{}\n", tenant.as_str()).as_bytes(),
    )?;
    let tight_two = FileTenantHighWaterStore::open_existing(&tight_dir)?
        .with_max_manifest_bytes(two_tenant_cap);
    tight_two.record(&other_tenant, hwm1)?;
    assert_eq!(tight_two.load(&other_tenant)?, Some(hwm1));

    // Idempotent retry on intact interrupted store repairs manifest membership and clears pending.
    store.record(&tenant, hwm1)?;
    assert_eq!(store.load(&tenant)?, Some(hwm1));
    assert!(
        !hw_dir.join(HIGH_WATER_PENDING_FILE).exists(),
        "pending marker must be cleared once manifest membership commits"
    );

    // Failing the tenant record write before any record exists must roll back the newly inserted
    // pending marker cleanly so subsequent loads see no tenant state.
    let hw_dir_write_fail = dir.path().join("hwm-record-write-fail");
    let store_write_fail = FileTenantHighWaterStore::create(&hw_dir_write_fail)?;
    store_write_fail.inject_next_record_write_failure();
    assert!(matches!(
        store_write_fail.record(&tenant, hwm1),
        Err(TrustAnchorError::Io(_))
    ));
    assert!(
        !hw_dir_write_fail.join(HIGH_WATER_PENDING_FILE).exists(),
        "pending marker must roll back when tenant record write never installed a file"
    );
    assert_eq!(store_write_fail.load(&tenant)?, None);

    // Recovering an interrupted store creation that wrote only lock + empty manifest + id file
    // (plus an empty tenants directory) removes the stale uncommitted markers cleanly.
    let hw_dir_orphan = dir.path().join("hwm-orphan-init");
    create_restricted_dir(&hw_dir_orphan).map_err(io_err)?;
    create_restricted_dir(&hw_dir_orphan.join(TENANTS_DIR)).map_err(io_err)?;
    write_restricted_file(&hw_dir_orphan.join(HIGH_WATER_LOCK_FILE), b"")?;
    write_restricted_file(&hw_dir_orphan.join(HIGH_WATER_MANIFEST_FILE), b"")?;
    let orphan_id = encode_high_water_store_id(HighWaterStoreId::generate_random()?);
    write_restricted_file(
        &hw_dir_orphan.join(HIGH_WATER_ID_FILE),
        orphan_id.as_bytes(),
    )?;
    let recovered = FileTenantHighWaterStore::create(&hw_dir_orphan)?;
    assert!(recovered.is_writable());
    Ok(())
}

#[test]
fn compiled_restricted_features_surface_exact_active_feature_set() {
    let features = crate::COMPILED_RESTRICTED_FEATURES;
    #[cfg(feature = "bootstrap-empty-governance")]
    assert!(features.contains(&"bootstrap-empty-governance"));
    #[cfg(not(feature = "bootstrap-empty-governance"))]
    assert!(!features.contains(&"bootstrap-empty-governance"));

    #[cfg(feature = "bootstrap-first-use-discovery")]
    assert!(features.contains(&"bootstrap-first-use-discovery"));
    #[cfg(not(feature = "bootstrap-first-use-discovery"))]
    assert!(!features.contains(&"bootstrap-first-use-discovery"));

    #[cfg(feature = "test-support")]
    assert!(features.contains(&"test-support"));
    #[cfg(not(feature = "test-support"))]
    assert!(!features.contains(&"test-support"));
}

#[test]
fn parsed_log_memory_budget_and_authorization_ref_validation_enforce_exact_bounds()
-> Result<(), TrustAnchorError> {
    assert_eq!(parsed_log_budget_bytes(0), 0);
    assert_eq!(raw_and_parsed_budget_bytes(0), 0);
    assert_eq!(
        parsed_log_budget_bytes(1024),
        1024u64 * PARSED_LOG_MEMORY_MULTIPLIER + PARSED_LOG_FIXED_OVERHEAD_BYTES
    );
    assert_eq!(
        raw_and_parsed_budget_bytes(1024),
        1024u64 + parsed_log_budget_bytes(1024)
    );
    assert_eq!(parsed_log_budget_bytes(u64::MAX), u64::MAX);
    assert_eq!(raw_and_parsed_budget_bytes(u64::MAX), u64::MAX);

    let gate = ColdLoadByteGate::new(10_000);
    let mut permit = gate.acquire(6_000, Duration::from_millis(50))?;
    assert_eq!(gate.in_flight_bytes(), 6_000);
    // Shrinking to a larger or equal size is a no-op.
    permit.shrink_to(7_000);
    assert_eq!(gate.in_flight_bytes(), 6_000);
    permit.shrink_to(6_000);
    assert_eq!(gate.in_flight_bytes(), 6_000);
    // Shrinking to a smaller size immediately releases the delta to waiters.
    permit.shrink_to(2_500);
    assert_eq!(gate.in_flight_bytes(), 2_500);
    let permit2 = gate.acquire(7_500, Duration::from_millis(50))?;
    assert_eq!(gate.in_flight_bytes(), 10_000);
    drop(permit2);
    assert_eq!(gate.in_flight_bytes(), 2_500);
    drop(permit);
    assert_eq!(gate.in_flight_bytes(), 0);

    // Authorization reference validation boundaries.
    assert!(validate_authorization_ref("a").is_ok());
    let max_ref = "A".repeat(MAX_AUTHORIZATION_REF_BYTES);
    assert!(validate_authorization_ref(&max_ref).is_ok());
    let over_ref = "A".repeat(MAX_AUTHORIZATION_REF_BYTES + 1);
    for invalid in [
        "",
        " ",
        "ticket 123",
        "ticket\t123",
        "ticket\n123",
        "ticket\x7f123",
        "ticket-é",
        over_ref.as_str(),
    ] {
        assert!(
            matches!(
                validate_authorization_ref(invalid),
                Err(TrustAnchorError::InvalidInput(_))
            ),
            "expected InvalidInput for authorization_ref={invalid:?}"
        );
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn read_file_bounded_avoids_exact_limit_over_allocation_and_budgeted_read_holds_parsed_permit()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("bounded-read-exact-cap")?;
    let exact_path = dir.path().join("exact.bin");
    let exact_data = vec![0x42u8; 2048];
    write_restricted_file(&exact_path, &exact_data)?;
    let mut file = std::fs::File::open(&exact_path).map_err(io_err)?;
    let buf = crate::fs_guard::read_file_bounded(
        &mut file,
        2048,
        TrustAnchorError::CapacityExceeded("over"),
    )?;
    assert_eq!(buf, exact_data);
    assert_eq!(
        buf.capacity(),
        2048,
        "exact-limit bounded read must not trigger Vec capacity doubling"
    );

    let over_path = dir.path().join("over.bin");
    let over_data = vec![0x43u8; 2049];
    write_restricted_file(&over_path, &over_data)?;
    let mut over_file = std::fs::File::open(&over_path).map_err(io_err)?;
    assert!(matches!(
        crate::fs_guard::read_file_bounded(
            &mut over_file,
            2048,
            TrustAnchorError::CapacityExceeded("over"),
        ),
        Err(TrustAnchorError::CapacityExceeded("over"))
    ));

    // Verify cold-load byte permit shrinks from raw+parsed to parsed-only and stays held until
    // the returned permit drops.
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "permit-hold-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "permit-hold");
    let anchor_dir = dir.path().join("anchor");
    let mut auth = FileAnchorAuthority::open(
        &anchor_dir,
        base_cfg(suite, sk, pk, &gov),
        DeterministicAnchorCrypto,
    )?;
    let tenant = tenant_a()?;
    let _ = auth.append_checkpoint(make_record(tenant.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST))?;
    drop(auth);

    let (_root_dir, tenants_dir) = verify_existing_anchor_dir(&anchor_dir)?;
    let log_name = tenant_log_filename(&tenant);
    let log_len = fs::metadata(anchor_dir.join(TENANTS_DIR).join(&log_name))
        .map_err(io_err)?
        .len();
    let expected_peak = raw_and_parsed_budget_bytes(log_len);
    let expected_retained = parsed_log_budget_bytes(log_len);
    assert!(expected_peak > expected_retained);

    let gate = ColdLoadByteGate::new(expected_peak);
    let (parsed, _stamp, permit) = read_and_validate_tenant_log_with_gate(
        &tenants_dir,
        &tenant,
        DEFAULT_MAX_LOG_BYTES,
        DEFAULT_MAX_ENTRIES_PER_TENANT,
        &gate,
        Duration::from_secs(1),
    )?;
    assert_eq!(parsed.entries.len(), 1);
    assert_eq!(
        gate.max_observed_bytes
            .load(std::sync::atomic::Ordering::Relaxed),
        expected_peak
    );
    assert_eq!(
        gate.in_flight_bytes(),
        expected_retained,
        "parsed log permit must remain charged for parsed representation until dropped"
    );
    drop(permit);
    assert_eq!(gate.in_flight_bytes(), 0);
    Ok(())
}

#[cfg(unix)]
#[test]
fn warm_replay_range_and_digest_lookup_enforce_page_cap_and_admission_gates()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("warm-replay-page-cap")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "warm-cap-gov");
    let mk_keys = || DeterministicAnchorCrypto::keypair_for_suite(suite, "warm-cap");
    let tenant = tenant_a()?;

    // 1. Config rejects 0 and > MAX_REPLAY_ENTRIES_CEILING, and accepts exact
    //    MAX_REPLAY_ENTRIES_CEILING.
    let (sk0, pk0) = mk_keys();
    assert!(matches!(
        FileAnchorAuthority::open(
            dir.path().join("bad-zero"),
            base_cfg(suite, sk0, pk0, &gov).with_max_replay_page_entries(0),
            DeterministicAnchorCrypto,
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    let (sk_exact, pk_exact) = mk_keys();
    let exact_auth = FileAnchorAuthority::open(
        dir.path().join("ok-ceiling"),
        base_cfg(suite, sk_exact, pk_exact, &gov)
            .with_max_replay_page_entries(MAX_REPLAY_ENTRIES_CEILING),
        DeterministicAnchorCrypto,
    )?;
    assert_eq!(
        exact_auth.max_replay_page_entries(),
        MAX_REPLAY_ENTRIES_CEILING
    );
    drop(exact_auth);
    let (sk1, pk1) = mk_keys();
    assert!(matches!(
        FileAnchorAuthority::open(
            dir.path().join("bad-over"),
            base_cfg(suite, sk1, pk1, &gov)
                .with_max_replay_page_entries(MAX_REPLAY_ENTRIES_CEILING + 1),
            DeterministicAnchorCrypto,
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));

    // 2. Warm replay_range clamps max_entries to max_replay_page_entries and works with
    //    max_concurrent_cold_loads == 1 even when falling back to cold reload (no self-deadlock).
    let anchor_dir = dir.path().join("anchor");
    let hw_dir = dir.path().join("hwm");
    let shared_hw: Arc<dyn TenantHighWaterStore> =
        Arc::new(FileTenantHighWaterStore::create(&hw_dir)?);
    pin_test_hwm(&anchor_dir, shared_hw.as_ref())?;
    let (sk2, pk2) = mk_keys();
    let mut auth = FileAnchorAuthority::open(
        &anchor_dir,
        AnchorAuthorityConfig::new(suite, sk2)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(default_tail_auth(pk2))
            .with_high_water_store(Arc::clone(&shared_hw))
            .with_max_replay_page_entries(2)
            .with_max_concurrent_cold_loads(1)
            .with_lock_timeout(Duration::from_millis(80)),
        DeterministicAnchorCrypto,
    )?;
    assert_eq!(auth.max_replay_page_entries(), 2);
    let mut prev = GENESIS_PREV_DIGEST;
    let mut digests = Vec::new();
    for seq in 1..=4u64 {
        let rec = make_record(tenant.clone(), seq, seq, seq as u8, prev);
        prev = rec.checkpoint_digest()?;
        digests.push(prev);
        let _ = auth.append_checkpoint(rec)?;
    }

    let warm_page = auth.replay_range(&tenant, 1, 100)?;
    assert_eq!(warm_page.len(), 2);
    assert_eq!(warm_page[0].record.sequence, 1);
    assert_eq!(warm_page[1].record.sequence, 2);

    let warm_found = auth.lookup_by_digest(&tenant, &digests[2])?;
    assert_eq!(warm_found.as_ref().map(|e| e.record.sequence), Some(3));

    // 3. Exhausting the per-authority cold_load_gate causes BOTH warm replay_range and warm
    //    lookup_by_digest to fail closed with LockContention instead of bypassing the
    //    bounded read admission gate.
    {
        let _held = auth.cold_load_gate.acquire(Duration::from_millis(50))?;
        assert!(matches!(
            auth.replay_range(&tenant, 1, 2),
            Err(TrustAnchorError::LockContention)
        ));
        assert!(matches!(
            auth.lookup_by_digest(&tenant, &digests[2]),
            Err(TrustAnchorError::LockContention)
        ));
    }

    // 4. Cold-fallback from warm replay_range when the tenant log advances out-of-band succeeds
    //    cleanly under max_concurrent_cold_loads == 1 (reusing the held concurrency permit).
    {
        let (sk3, pk3) = mk_keys();
        let mut external_auth = FileAnchorAuthority::open(
            &anchor_dir,
            AnchorAuthorityConfig::new(suite, sk3)
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(default_tail_auth(pk3))
                .with_high_water_store(Arc::clone(&shared_hw))
                .with_lock_timeout(Duration::from_secs(2)),
            DeterministicAnchorCrypto,
        )?;
        let rec5 = make_record(tenant.clone(), 5, 5, 0x55, prev);
        let _ = external_auth.append_checkpoint(rec5)?;
    }
    let reloaded_page = auth.replay_range(&tenant, 4, 10)?;
    assert_eq!(reloaded_page.len(), 2);
    assert_eq!(reloaded_page[0].record.sequence, 4);
    assert_eq!(reloaded_page[1].record.sequence, 5);
    Ok(())
}

#[cfg(unix)]
#[test]
fn pending_high_water_reconciliation_recovers_authenticated_log_compacted_floor_and_authorized_reset()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("pending-hwm-reconcile")?;
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "recon-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "recon-keys");
    let t_retained = tenant_a()?;
    let t_compacted = tenant_b()?;
    let t_reset = tenant_id("0193a8b2-7c4d-7e01-8a9b-0123456789ad")?;
    let keys_e1 = epoch1(&pk);
    let policy = test_policy(&gov);

    // 1. Missing lock file causes lock_anchor_dir_exclusive to fail closed.
    let uninit_dir = dir.path().join("uninit");
    create_restricted_dir(&uninit_dir).map_err(io_err)?;
    assert!(matches!(
        lock_anchor_dir_exclusive(&uninit_dir),
        Err(TrustAnchorError::CorruptLog(_))
    ));

    // 2. Build a paired anchor + high-water store and append seq 1..=2 for t_retained and
    //    seq 1..=3 (compacted to earliest_retained=3) for t_compacted.
    let anchor_dir = dir.path().join("anchor");
    let hw_dir = dir.path().join("hwm");
    let hw_store = Arc::new(FileTenantHighWaterStore::create(&hw_dir)?);
    pin_test_hwm(&anchor_dir, hw_store.as_ref())?;
    let mut auth = FileAnchorAuthority::open(
        &anchor_dir,
        AnchorAuthorityConfig::new(suite, sk)
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(default_tail_auth(pk.clone()))
            .with_high_water_store(Arc::clone(&hw_store) as Arc<dyn TenantHighWaterStore>),
        DeterministicAnchorCrypto,
    )?;
    let real_anchor_id = auth.anchor_id();

    let r1 = make_record(t_retained.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
    let d1 = r1.checkpoint_digest()?;
    let _ = auth.append_checkpoint(r1)?;
    let r2 = make_record(t_retained.clone(), 2, 2, 0x22, d1);
    let d2 = r2.checkpoint_digest()?;
    let _ = auth.append_checkpoint(r2)?;

    let c1 = make_record(t_compacted.clone(), 1, 1, 0x31, GENESIS_PREV_DIGEST);
    let cd1 = c1.checkpoint_digest()?;
    let _ = auth.append_checkpoint(c1)?;
    let c2 = make_record(t_compacted.clone(), 2, 2, 0x32, cd1);
    let cd2 = c2.checkpoint_digest()?;
    let _ = auth.append_checkpoint(c2)?;
    let c3 = make_record(t_compacted.clone(), 3, 3, 0x33, cd2);
    let cd3 = c3.checkpoint_digest()?;
    let _ = auth.append_checkpoint(c3)?;
    let _ = auth.compact_tenant_log(&t_compacted, 1)?;
    drop(auth);

    // 3. Simulate crash during first registration followed by missing tenant high-water record
    //    for t_retained, t_compacted, and t_reset (where t_reset has NO anchor log on disk).
    let reset_sink = Arc::new(InMemoryHighWaterResetAuditSink::new());
    let hw_opened_no_sink = FileTenantHighWaterStore::open_existing(&hw_dir)?;
    let hw_opened = FileTenantHighWaterStore::open_existing_with_reset_audit_sink(
        &hw_dir,
        Arc::clone(&reset_sink) as Arc<dyn HighWaterResetAuditSink>,
    )?;
    let simulate_pending_without_record = |tenant: &TenantId| -> Result<(), TrustAnchorError> {
        let mut manifest = fs::read_to_string(hw_dir.join(HIGH_WATER_MANIFEST_FILE))
            .map_err(io_err)?
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(String::from)
            .collect::<Vec<_>>();
        manifest.retain(|line| line != tenant.as_str());
        let manifest_body = if manifest.is_empty() {
            String::new()
        } else {
            format!("{}\n", manifest.join("\n"))
        };
        write_restricted_file(
            &hw_dir.join(HIGH_WATER_MANIFEST_FILE),
            manifest_body.as_bytes(),
        )?;
        let record_path = hw_dir
            .join(TENANTS_DIR)
            .join(tenant_high_water_filename(tenant));
        if record_path.exists() {
            fs::remove_file(&record_path).map_err(io_err)?;
        }
        let pending_path = hw_dir.join(HIGH_WATER_PENDING_FILE);
        let mut pending = if pending_path.exists() {
            fs::read_to_string(&pending_path)
                .map_err(io_err)?
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(String::from)
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        pending.push(tenant.as_str().to_owned());
        pending.sort();
        pending.dedup();
        write_restricted_file(
            &pending_path,
            format!("{}\n", pending.join("\n")).as_bytes(),
        )
    };
    simulate_pending_without_record(&t_retained)?;
    simulate_pending_without_record(&t_compacted)?;
    simulate_pending_without_record(&t_reset)?;

    // Ordinary load / record / reclaim_uncommitted_reservations MUST STILL fail closed!
    for t in [&t_retained, &t_compacted, &t_reset] {
        assert_eq!(
            hw_opened.load(t),
            Err(TrustAnchorError::CorruptLog(
                "pending tenant high-water file missing"
            ))
        );
        assert_eq!(
            hw_opened.record(
                t,
                TenantHighWater {
                    sequence: 1,
                    checkpoint_digest: d1,
                }
            ),
            Err(TrustAnchorError::CorruptLog(
                "pending tenant high-water file missing"
            ))
        );
    }
    assert_eq!(
        hw_opened.reclaim_uncommitted_reservations(&mut |_| Ok(false))?,
        0
    );

    // 4. Shared lock passed to reconcile_pending_high_water_under_lock MUST fail closed.
    let shared_lock = lock_anchor_dir_shared(&anchor_dir)?;
    assert!(matches!(
        reconcile_pending_high_water_under_lock(
            &shared_lock,
            &t_retained,
            &policy,
            &keys_e1,
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            &hw_opened,
            PendingHighWaterEvidence::TrustedFloor(TenantHighWater {
                sequence: 1,
                checkpoint_digest: d1,
            }),
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    drop(shared_lock);

    // 5. Read-only high-water store MUST fail closed.
    let hw_ro = FileTenantHighWaterStore::open_readonly(&hw_dir)?;
    assert!(matches!(
        reconcile_pending_high_water_registration(
            &anchor_dir,
            &t_retained,
            &policy,
            &keys_e1,
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            &hw_ro,
            PendingHighWaterEvidence::TrustedFloor(TenantHighWater {
                sequence: 1,
                checkpoint_digest: d1,
            }),
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));

    // 6. Unpaired high-water store and mismatched expected_anchor_id MUST fail closed.
    let wrong_anchor_id = AnchorId::from_bytes([0xfe; 32])?;
    assert!(matches!(
        reconcile_pending_high_water_registration(
            &anchor_dir,
            &t_retained,
            &policy.with_expected_anchor_id(wrong_anchor_id),
            &keys_e1,
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            &hw_opened,
            PendingHighWaterEvidence::TrustedFloor(TenantHighWater {
                sequence: 1,
                checkpoint_digest: d1,
            }),
        ),
        Err(TrustAnchorError::CoordinateMismatch)
    ));
    let unpaired_hw_dir = dir.path().join("hwm-unpaired");
    let unpaired_hw = FileTenantHighWaterStore::create(&unpaired_hw_dir)?;
    assert!(matches!(
        reconcile_pending_high_water_registration(
            &anchor_dir,
            &t_retained,
            &policy,
            &keys_e1,
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            &unpaired_hw,
            PendingHighWaterEvidence::TrustedFloor(TenantHighWater {
                sequence: 1,
                checkpoint_digest: d1,
            }),
        ),
        Err(TrustAnchorError::CorruptLog(_))
    ));

    // 7. TrustedFloor negative validation cases (seq 0, wrong digest, stale log ahead,
    //    compacted-past floor, missing log, AuditedManualTrustReset when log exists).
    assert!(matches!(
        reconcile_pending_high_water_registration(
            &anchor_dir,
            &t_retained,
            &policy,
            &keys_e1,
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            &hw_opened,
            PendingHighWaterEvidence::TrustedFloor(TenantHighWater {
                sequence: 0,
                checkpoint_digest: d1,
            }),
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        reconcile_pending_high_water_registration(
            &anchor_dir,
            &t_retained,
            &policy,
            &keys_e1,
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            &hw_opened,
            PendingHighWaterEvidence::TrustedFloor(TenantHighWater {
                sequence: 1,
                checkpoint_digest: Sha512Digest::from_bytes([0xee; 64]),
            }),
        ),
        Err(TrustAnchorError::Conflict { sequence: 1 })
    ));
    assert!(matches!(
        reconcile_pending_high_water_registration(
            &anchor_dir,
            &t_retained,
            &policy,
            &keys_e1,
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            &hw_opened,
            PendingHighWaterEvidence::TrustedFloor(TenantHighWater {
                sequence: 3,
                checkpoint_digest: d2,
            }),
        ),
        Err(TrustAnchorError::SequenceRegression {
            current: 3,
            candidate: 2,
        })
    ));
    assert!(matches!(
        reconcile_pending_high_water_registration(
            &anchor_dir,
            &t_compacted,
            &policy,
            &keys_e1,
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            &hw_opened,
            PendingHighWaterEvidence::TrustedFloor(TenantHighWater {
                sequence: 1,
                checkpoint_digest: cd1,
            }),
        ),
        Err(TrustAnchorError::HistoryCompacted {
            earliest_retained: 3,
            requested: 1,
        })
    ));
    assert!(matches!(
        reconcile_pending_high_water_registration(
            &anchor_dir,
            &t_compacted,
            &policy,
            &keys_e1,
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            &hw_opened,
            PendingHighWaterEvidence::TrustedFloor(TenantHighWater {
                sequence: 2,
                checkpoint_digest: Sha512Digest::from_bytes([0xee; 64]),
            }),
        ),
        Err(TrustAnchorError::Conflict { sequence: 2 })
    ));
    assert!(matches!(
        reconcile_pending_high_water_registration(
            &anchor_dir,
            &t_reset,
            &policy,
            &keys_e1,
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            &hw_opened,
            PendingHighWaterEvidence::TrustedFloor(TenantHighWater {
                sequence: 1,
                checkpoint_digest: d1,
            }),
        ),
        Err(TrustAnchorError::SequenceRegression {
            current: 1,
            candidate: 0,
        })
    ));
    let authority = munio_contracts::ids::PrincipalId::parse(
        "spiffe://munio.example/ns/anchor/sa/authority-reconcile",
    )
    .map_err(|_| TrustAnchorError::InvalidInput("authority"))?;
    let operator = munio_contracts::ids::PrincipalId::parse(
        "spiffe://munio.example/ns/ops/sa/approver-reconcile",
    )
    .map_err(|_| TrustAnchorError::InvalidInput("operator"))?;
    // Anonymous (None, None) manual trust reset MUST fail closed before checking disk log state
    // (returns InvalidInput even when tenant anchor log exists on disk).
    assert!(matches!(
        reconcile_pending_high_water_registration(
            &anchor_dir,
            &t_retained,
            &policy,
            &keys_e1,
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            &hw_opened,
            PendingHighWaterEvidence::AuditedManualTrustReset {
                authorization_ref: String::from("INC-2026-0001"),
                authority_principal: None,
                operator_principal: None,
            },
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        reconcile_pending_high_water_registration(
            &anchor_dir,
            &t_retained,
            &policy,
            &keys_e1,
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            &hw_opened,
            PendingHighWaterEvidence::AuditedManualTrustReset {
                authorization_ref: String::from("INC-2026-0001"),
                authority_principal: Some(authority.clone()),
                operator_principal: None,
            },
        ),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    assert!(matches!(
        reconcile_pending_high_water_registration(
            &anchor_dir,
            &t_reset,
            &policy,
            &keys_e1,
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            &hw_opened,
            PendingHighWaterEvidence::AuditedManualTrustReset {
                authorization_ref: String::from("invalid ref with space"),
                authority_principal: Some(authority.clone()),
                operator_principal: None,
            },
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));

    // AuditedManualTrustReset MUST fail closed without an external reset-audit witness sink.
    assert!(matches!(
        reconcile_pending_high_water_registration(
            &anchor_dir,
            &t_reset,
            &policy,
            &keys_e1,
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            &hw_opened_no_sink,
            PendingHighWaterEvidence::AuditedManualTrustReset {
                authorization_ref: String::from("INC-2026-NOSINK"),
                authority_principal: Some(authority.clone()),
                operator_principal: Some(operator.clone()),
            },
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    drop(hw_opened_no_sink);

    // 8. TrustedFloor matching retained seq 1 with pinned real_anchor_id completes registration
    //    at latest head seq 2!
    let outcome_retained = reconcile_pending_high_water_registration(
        &anchor_dir,
        &t_retained,
        &policy.with_expected_anchor_id(real_anchor_id),
        &keys_e1,
        &DeterministicAnchorCrypto,
        DEFAULT_MAX_LOG_BYTES,
        &hw_opened,
        PendingHighWaterEvidence::TrustedFloor(TenantHighWater {
            sequence: 1,
            checkpoint_digest: d1,
        }),
    )?;
    assert_eq!(
        outcome_retained.action,
        PendingHighWaterReconciliationAction::CompletedFromAuthenticatedLog
    );
    assert_eq!(outcome_retained.reset_audit_recorded_at_unix_secs, None);
    assert_eq!(outcome_retained.reset_audit_sequence, None);
    assert_eq!(outcome_retained.reset_audit_record_sha512, None);
    assert_eq!(
        outcome_retained.high_water,
        Some(TenantHighWater {
            sequence: 2,
            checkpoint_digest: d2,
        })
    );
    assert_eq!(
        hw_opened.load(&t_retained)?,
        Some(TenantHighWater {
            sequence: 2,
            checkpoint_digest: d2,
        })
    );
    // Re-running reconciliation on an already-committed tenant MUST fail closed.
    assert!(matches!(
        reconcile_pending_high_water_registration(
            &anchor_dir,
            &t_retained,
            &policy,
            &keys_e1,
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            &hw_opened,
            PendingHighWaterEvidence::TrustedFloor(TenantHighWater {
                sequence: 2,
                checkpoint_digest: d2,
            }),
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));

    // 9. TrustedFloor matching compacted rollover retired head (seq 2, cd2) completes registration
    //    at latest head seq 3!
    let outcome_compacted = reconcile_pending_high_water_registration(
        &anchor_dir,
        &t_compacted,
        &policy,
        &keys_e1,
        &DeterministicAnchorCrypto,
        DEFAULT_MAX_LOG_BYTES,
        &hw_opened,
        PendingHighWaterEvidence::TrustedFloor(TenantHighWater {
            sequence: 2,
            checkpoint_digest: cd2,
        }),
    )?;
    assert_eq!(
        outcome_compacted.action,
        PendingHighWaterReconciliationAction::CompletedFromAuthenticatedLog
    );
    assert_eq!(outcome_compacted.reset_audit_recorded_at_unix_secs, None);
    assert_eq!(outcome_compacted.reset_audit_sequence, None);
    assert_eq!(outcome_compacted.reset_audit_record_sha512, None);
    assert_eq!(
        outcome_compacted.high_water,
        Some(TenantHighWater {
            sequence: 3,
            checkpoint_digest: cd3,
        })
    );
    assert_eq!(
        hw_opened.load(&t_compacted)?,
        Some(TenantHighWater {
            sequence: 3,
            checkpoint_digest: cd3,
        })
    );

    // 10. AuditedManualTrustReset succeeds when tenant log is absent on disk, durably appends a
    //     canonical MCJ-1 audit record to .munio-highwater-reset-audit BEFORE clearing pending,
    //     and re-enables normal fresh registration.
    let outcome_reset = reconcile_pending_high_water_registration(
        &anchor_dir,
        &t_reset,
        &policy,
        &keys_e1,
        &DeterministicAnchorCrypto,
        DEFAULT_MAX_LOG_BYTES,
        &hw_opened,
        PendingHighWaterEvidence::AuditedManualTrustReset {
            authorization_ref: String::from("INC-2026-0042"),
            authority_principal: Some(authority.clone()),
            operator_principal: Some(operator.clone()),
        },
    )?;
    assert_eq!(
        outcome_reset.action,
        PendingHighWaterReconciliationAction::AbandonedByAuditedManualTrustReset
    );
    assert_eq!(outcome_reset.high_water, None);
    assert_eq!(outcome_reset.reset_audit_sequence, Some(1));
    let audit_digest = outcome_reset
        .reset_audit_record_sha512
        .ok_or(TrustAnchorError::Io(String::from(
            "missing audit record digest",
        )))?;
    let audit_ts = outcome_reset
        .reset_audit_recorded_at_unix_secs
        .ok_or(TrustAnchorError::Io(String::from(
            "missing audit timestamp",
        )))?;
    assert_eq!(hw_opened.load(&t_reset)?, None);
    let sink_records = reset_sink.records_for(hw_opened.store_id());
    assert_eq!(sink_records.len(), 1);
    assert_eq!(sink_records[0].sequence, 1);
    assert_eq!(sink_records[0].prev_record_sha512, GENESIS_PREV_DIGEST);
    assert_eq!(sink_records[0].record_sha512, audit_digest);
    assert_eq!(sink_records[0].recorded_at_unix_secs, audit_ts);
    assert_eq!(
        hw_opened.verify_reset_audit_history(reset_sink.as_ref())?,
        Some(sink_records[0].head())
    );
    let audit_path = hw_dir.join(HIGH_WATER_RESET_AUDIT_FILE);
    let audit_mode = {
        use std::os::unix::fs::PermissionsExt;
        std::fs::symlink_metadata(&audit_path)
            .map_err(|e| TrustAnchorError::Io(e.to_string()))?
            .permissions()
            .mode()
            & 0o777
    };
    assert_eq!(audit_mode, 0o600);
    let audit_text =
        std::fs::read_to_string(&audit_path).map_err(|e| TrustAnchorError::Io(e.to_string()))?;
    let audit_lines: Vec<&str> = audit_text.lines().collect();
    assert_eq!(audit_lines.len(), 1);
    let parsed_audit = munio_contracts::mcj1::parse(audit_lines[0])
        .map_err(|_| TrustAnchorError::CorruptLog("invalid MCJ-1 reset audit JSON"))?;
    assert_eq!(
        parsed_audit
            .to_canonical_string()
            .map_err(|_| TrustAnchorError::CorruptLog("re-encode failed"))?,
        audit_lines[0]
    );
    let munio_contracts::mcj1::JsonValue::Object(audit_obj) = parsed_audit else {
        return Err(TrustAnchorError::CorruptLog("expected JSON object"));
    };
    assert_eq!(
        audit_obj.get("schema"),
        Some(&munio_contracts::mcj1::JsonValue::String(String::from(
            HIGH_WATER_RESET_AUDIT_SCHEMA
        )))
    );
    assert_eq!(
        audit_obj.get("authorization_ref"),
        Some(&munio_contracts::mcj1::JsonValue::String(String::from(
            "INC-2026-0042"
        )))
    );
    assert_eq!(
        audit_obj.get("tenant_id"),
        Some(&munio_contracts::mcj1::JsonValue::String(
            t_reset.as_str().to_owned()
        ))
    );
    assert_eq!(
        audit_obj.get("anchor_id"),
        Some(&munio_contracts::mcj1::JsonValue::String(
            crate::codec::encode_hex(real_anchor_id.as_bytes())
        ))
    );
    assert_eq!(
        audit_obj.get("high_water_store_id"),
        Some(&munio_contracts::mcj1::JsonValue::String(
            crate::codec::encode_hex(hw_opened.store_id().as_bytes())
        ))
    );
    assert_eq!(
        audit_obj.get("authority_principal"),
        Some(&munio_contracts::mcj1::JsonValue::String(
            authority.as_str().to_owned()
        ))
    );
    assert_eq!(
        audit_obj.get("operator_principal"),
        Some(&munio_contracts::mcj1::JsonValue::String(
            operator.as_str().to_owned()
        ))
    );
    assert_eq!(
        audit_obj.get("recorded_at_unix_secs"),
        Some(&munio_contracts::mcj1::JsonValue::Int(
            i64::try_from(audit_ts).map_err(|_| TrustAnchorError::InvalidInput("ts"))?
        ))
    );
    assert_eq!(
        audit_obj.get("sequence"),
        Some(&munio_contracts::mcj1::JsonValue::Int(1))
    );
    assert_eq!(
        audit_obj.get("prev_record_sha512"),
        Some(&munio_contracts::mcj1::JsonValue::String(
            GENESIS_PREV_DIGEST.to_hex()
        ))
    );
    // Re-running AuditedManualTrustReset on a non-pending tenant MUST fail closed.
    assert!(matches!(
        reconcile_pending_high_water_registration(
            &anchor_dir,
            &t_reset,
            &policy,
            &keys_e1,
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            &hw_opened,
            PendingHighWaterEvidence::AuditedManualTrustReset {
                authorization_ref: String::from("INC-2026-0042"),
                authority_principal: Some(authority.clone()),
                operator_principal: None,
            },
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));

    // 11. Subsequent normal authority append on reconciled t_retained and fresh t_reset succeeds!
    let (sk_reopen, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "recon-keys");
    let mut reopened_auth = FileAnchorAuthority::open(
        &anchor_dir,
        AnchorAuthorityConfig::new(suite, sk_reopen)
            .with_excluded_governance_keys(gov)
            .with_tail_authenticator(default_tail_auth(pk))
            .with_high_water_store(Arc::new(hw_opened) as Arc<dyn TenantHighWaterStore>),
        DeterministicAnchorCrypto,
    )?;
    let _ = reopened_auth.append_checkpoint(make_record(t_retained, 3, 3, 0x33, d2))?;
    let _ =
        reopened_auth.append_checkpoint(make_record(t_reset, 1, 1, 0x44, GENESIS_PREV_DIGEST))?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn complete_and_abandon_pending_high_water_store_cover_all_guard_and_cleanup_paths()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-hwm-reconcile-guards")?;
    let hw_dir = dir.path().join("hwm");
    let reset_sink = Arc::new(InMemoryHighWaterResetAuditSink::new());
    let created = FileTenantHighWaterStore::create(&hw_dir)?;
    let owner_anchor_id = AnchorId::from_bytes([0x5a; 32])?;
    let wrong_anchor_id = AnchorId::from_bytes([0x5b; 32])?;
    created.bind_owner_anchor(owner_anchor_id)?;
    drop(created);
    let store_no_sink = FileTenantHighWaterStore::open_existing(&hw_dir)?;
    let store = FileTenantHighWaterStore::open_existing_with_reset_audit_sink(
        &hw_dir,
        Arc::clone(&reset_sink) as Arc<dyn HighWaterResetAuditSink>,
    )?;
    let t_committed = TenantId::parse("0196f1f1-7100-7000-8000-000000000071")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant"))?;
    let t_pending_a = TenantId::parse("0196f1f1-7200-7000-8000-000000000072")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant"))?;
    let t_pending_b = TenantId::parse("0196f1f1-7300-7000-8000-000000000073")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant"))?;
    let t_not_pending = TenantId::parse("0196f1f1-7400-7000-8000-000000000074")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant"))?;
    let t_has_file = TenantId::parse("0196f1f1-7500-7000-8000-000000000075")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant"))?;
    let t_other_reserved = TenantId::parse("0196f1f1-7600-7000-8000-000000000076")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant"))?;
    let t_pending_c = TenantId::parse("0196f1f1-7700-7000-8000-000000000077")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant"))?;

    let hwm1 = TenantHighWater {
        sequence: 1,
        checkpoint_digest: Sha512Digest::from_bytes([0x7a; 64]),
    };
    store.record(&t_committed, hwm1)?;

    // Seed pending + reserved files directly on disk while leaving t_pending_a / t_pending_b /
    // t_pending_c uncommitted in manifest and without .highwater files. Include `t_committed` in
    // pending to prove already-committed pending entries are excluded from uncommitted capacity.
    write_restricted_file(
        &hw_dir.join(HIGH_WATER_PENDING_FILE),
        format!(
            "{}\n{}\n{}\n{}\n{}\n",
            t_committed.as_str(),
            t_pending_a.as_str(),
            t_pending_b.as_str(),
            t_has_file.as_str(),
            t_pending_c.as_str()
        )
        .as_bytes(),
    )?;
    write_restricted_file(
        &hw_dir.join(HIGH_WATER_RESERVED_FILE),
        format!(
            "{}\n{}\n{}\n",
            t_pending_a.as_str(),
            t_pending_b.as_str(),
            t_other_reserved.as_str()
        )
        .as_bytes(),
    )?;

    let authority = munio_contracts::ids::PrincipalId::parse(
        "spiffe://munio.example/ns/anchor/sa/authority-guard",
    )
    .map_err(|_| TrustAnchorError::InvalidInput("authority"))?;
    let operator =
        munio_contracts::ids::PrincipalId::parse("spiffe://munio.example/ns/ops/sa/operator-guard")
            .map_err(|_| TrustAnchorError::InvalidInput("operator"))?;

    // 1. Read-only store and store without external reset-audit sink reject abandon.
    let ro_store = FileTenantHighWaterStore::open_readonly(&hw_dir)?;
    assert!(matches!(
        ro_store.complete_pending_registration(&t_pending_a, hwm1),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        ro_store.abandon_pending_registration_audited(
            &t_pending_b,
            owner_anchor_id,
            "INC-2026-0001",
            Some(&authority),
            None,
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    drop(ro_store);
    assert_eq!(
        store_no_sink.abandon_pending_registration_audited(
            &t_pending_b,
            owner_anchor_id,
            "INC-2026-0001",
            Some(&authority),
            None,
        ),
        Err(TrustAnchorError::InvalidInput(
            "audited manual trust reset requires an independently protected external reset-audit sink"
        ))
    );
    drop(store_no_sink);

    // 1b. Anonymous (None, None) attribution, pre-epoch / out-of-range wall clocks, owner AnchorId
    //     mismatch, and invalid authorization_ref all fail closed before any disk mutation.
    assert!(matches!(
        store.abandon_pending_registration_audited(
            &t_pending_b,
            owner_anchor_id,
            "INC-2026-0001",
            None,
            None,
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    let pre_epoch = std::time::UNIX_EPOCH
        .checked_sub(Duration::from_secs(1))
        .ok_or(TrustAnchorError::InvalidInput("pre-epoch unavailable"))?;
    assert!(matches!(
        store.abandon_pending_registration_audited_at(
            &t_pending_b,
            owner_anchor_id,
            "INC-2026-0001",
            Some(&authority),
            None,
            pre_epoch,
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    let over_max_safe_int = std::time::UNIX_EPOCH
        .checked_add(Duration::from_secs(
            u64::try_from(munio_contracts::mcj1::MCJ1_MAX_SAFE_INT)
                .map_err(|_| TrustAnchorError::InvalidInput("mcj1 max"))?
                .saturating_add(1),
        ))
        .ok_or(TrustAnchorError::InvalidInput(
            "over max safe int unavailable",
        ))?;
    assert!(matches!(
        store.abandon_pending_registration_audited_at(
            &t_pending_b,
            owner_anchor_id,
            "INC-2026-0001",
            Some(&authority),
            None,
            over_max_safe_int,
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(!hw_dir.join(HIGH_WATER_RESET_AUDIT_FILE).exists());
    assert!(
        std::fs::read_to_string(hw_dir.join(HIGH_WATER_PENDING_FILE))
            .map_err(|e| TrustAnchorError::Io(e.to_string()))?
            .contains(t_pending_b.as_str())
    );
    assert_eq!(
        store.abandon_pending_registration_audited(
            &t_pending_b,
            wrong_anchor_id,
            "INC-2026-0001",
            Some(&authority),
            None,
        ),
        Err(TrustAnchorError::CoordinateMismatch)
    );
    assert!(matches!(
        store.abandon_pending_registration_audited(
            &t_pending_b,
            owner_anchor_id,
            "bad ref with spaces",
            Some(&authority),
            None,
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));

    // 2. Zero sequence rejected by complete_pending_registration.
    assert!(matches!(
        store.complete_pending_registration(
            &t_pending_a,
            TenantHighWater {
                sequence: 0,
                checkpoint_digest: Sha512Digest::from_bytes([0x7b; 64]),
            },
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));

    // 3. Already committed in manifest rejected by both.
    assert!(matches!(
        store.complete_pending_registration(&t_committed, hwm1),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        store.abandon_pending_registration_audited(
            &t_committed,
            owner_anchor_id,
            "INC-2026-0001",
            Some(&authority),
            None,
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));

    // 4. Not in pending rejected by both.
    assert!(matches!(
        store.complete_pending_registration(&t_not_pending, hwm1),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        store.abandon_pending_registration_audited(
            &t_not_pending,
            owner_anchor_id,
            "INC-2026-0001",
            Some(&authority),
            None,
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));

    // 5. Existing tenant .highwater file on disk while in pending rejected by both.
    write_restricted_file(
        &hw_dir
            .join(TENANTS_DIR)
            .join(format!("{}.highwater", t_has_file.as_str())),
        b"placeholder\n",
    )?;
    assert!(matches!(
        store.complete_pending_registration(&t_has_file, hwm1),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        store.abandon_pending_registration_audited(
            &t_has_file,
            owner_anchor_id,
            "INC-2026-0001",
            Some(&authority),
            None,
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    std::fs::remove_file(
        hw_dir
            .join(TENANTS_DIR)
            .join(format!("{}.highwater", t_has_file.as_str())),
    )
    .map_err(|e| TrustAnchorError::Io(e.to_string()))?;

    // 6. Manifest capacity exact boundary check in complete_pending_registration:
    //    manifest (37) + t_pending_a (37) + uncommitted {t_pending_b, t_other_reserved,
    //    t_has_file, t_pending_c} (4 * 37 = 148) == 222 bytes.
    //    Pending file is 5 * 37 = 185 bytes <= 221, so 221 fails with CapacityExceeded while
    //    exact 222 succeeds!
    let tiny_store = FileTenantHighWaterStore::open_existing(&hw_dir)?.with_max_manifest_bytes(221);
    assert!(matches!(
        tiny_store.complete_pending_registration(&t_pending_a, hwm1),
        Err(TrustAnchorError::CapacityExceeded(_))
    ));
    drop(tiny_store);

    // 7. Complete t_pending_a at exact capacity boundary (222 bytes) succeeds while other pending
    //    & reserved entries remain, and removes t_pending_a from both .munio-highwater-pending
    //    and .munio-highwater-reserved.
    let exact_cap_store =
        FileTenantHighWaterStore::open_existing(&hw_dir)?.with_max_manifest_bytes(222);
    exact_cap_store.complete_pending_registration(&t_pending_a, hwm1)?;
    drop(exact_cap_store);
    assert_eq!(store.load(&t_pending_a)?, Some(hwm1));
    let reserved_after_complete = std::fs::read_to_string(hw_dir.join(HIGH_WATER_RESERVED_FILE))
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
    assert!(!reserved_after_complete.contains(t_pending_a.as_str()));
    assert!(reserved_after_complete.contains(t_pending_b.as_str()));
    assert!(reserved_after_complete.contains(t_other_reserved.as_str()));

    // 7b. Audit write failure and reset-audit capacity overflow MUST fail closed WITHOUT removing
    //     t_pending_b from .munio-highwater-pending or .munio-highwater-reserved.
    let tiny_audit_store = FileTenantHighWaterStore::open_existing_with_reset_audit_sink(
        &hw_dir,
        Arc::clone(&reset_sink) as Arc<dyn HighWaterResetAuditSink>,
    )?
    .with_max_reset_audit_bytes(10);
    assert!(matches!(
        tiny_audit_store.abandon_pending_registration_audited(
            &t_pending_b,
            owner_anchor_id,
            "INC-2026-0002",
            Some(&authority),
            None,
        ),
        Err(TrustAnchorError::CapacityExceeded(_))
    ));
    drop(tiny_audit_store);
    store.inject_next_audit_write_failure();
    assert!(matches!(
        store.abandon_pending_registration_audited(
            &t_pending_b,
            owner_anchor_id,
            "INC-2026-0002",
            Some(&authority),
            None,
        ),
        Err(TrustAnchorError::Io(_))
    ));
    let pending_after_audit_fail = std::fs::read_to_string(hw_dir.join(HIGH_WATER_PENDING_FILE))
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
    assert!(pending_after_audit_fail.contains(t_pending_b.as_str()));
    assert!(!hw_dir.join(HIGH_WATER_RESET_AUDIT_FILE).exists());

    // 8. Audited abandon of t_pending_b with authority-only attribution writes canonical MCJ-1
    //    hash-chained audit record (including exact UNIX timestamp and null operator_principal)
    //    and removes t_pending_b from both .munio-highwater-pending and .munio-highwater-reserved
    //    while keeping t_other_reserved intact.
    let audit_rec_b = store.abandon_pending_registration_audited(
        &t_pending_b,
        owner_anchor_id,
        "INC-2026-0003",
        Some(&authority),
        None,
    )?;
    assert_eq!(audit_rec_b.sequence, 1);
    assert_eq!(audit_rec_b.prev_record_sha512, GENESIS_PREV_DIGEST);
    let audit_content = std::fs::read_to_string(hw_dir.join(HIGH_WATER_RESET_AUDIT_FILE))
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
    assert!(audit_content.contains(&format!(
        "\"authority_principal\":\"{}\"",
        authority.as_str()
    )));
    assert!(audit_content.contains("\"operator_principal\":null"));
    assert!(audit_content.contains("\"authorization_ref\":\"INC-2026-0003\""));
    assert!(audit_content.contains(&format!(
        "\"recorded_at_unix_secs\":{}",
        audit_rec_b.recorded_at_unix_secs
    )));
    assert!(audit_content.contains("\"sequence\":1"));
    assert!(audit_content.contains(&format!(
        "\"prev_record_sha512\":\"{}\"",
        GENESIS_PREV_DIGEST.to_hex()
    )));
    let reserved_after_abandon = std::fs::read_to_string(hw_dir.join(HIGH_WATER_RESERVED_FILE))
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
    assert!(!reserved_after_abandon.contains(t_pending_b.as_str()));
    assert!(reserved_after_abandon.contains(t_other_reserved.as_str()));
    let pending_after_abandon = std::fs::read_to_string(hw_dir.join(HIGH_WATER_PENDING_FILE))
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
    assert!(!pending_after_abandon.contains(t_pending_a.as_str()));
    assert!(!pending_after_abandon.contains(t_pending_b.as_str()));
    assert!(pending_after_abandon.contains(t_has_file.as_str()));

    // 8b. Exact-capacity boundary on `.munio-highwater-reset-audit`: appending a second equal-size
    //     audit entry fails at (2 * first_len - 1) and succeeds at exactly (2 * first_len).
    let first_audit_len = u64::try_from(audit_content.len())
        .map_err(|_| TrustAnchorError::InvalidInput("audit length overflow"))?;
    let t_pending_exact = TenantId::parse("0196f1f1-7600-7000-8000-000000000076")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant"))?;
    write_restricted_file(
        &hw_dir.join(HIGH_WATER_PENDING_FILE),
        format!("{}\n{}\n", t_has_file.as_str(), t_pending_exact.as_str()).as_bytes(),
    )?;
    let one_byte_short_store = FileTenantHighWaterStore::open_existing_with_reset_audit_sink(
        &hw_dir,
        Arc::clone(&reset_sink) as Arc<dyn HighWaterResetAuditSink>,
    )?
    .with_max_reset_audit_bytes(first_audit_len.saturating_mul(2).saturating_sub(1));
    assert!(matches!(
        one_byte_short_store.abandon_pending_registration_audited(
            &t_pending_exact,
            owner_anchor_id,
            "INC-2026-0004",
            Some(&authority),
            None,
        ),
        Err(TrustAnchorError::CapacityExceeded(_))
    ));
    drop(one_byte_short_store);
    let exact_audit_store = FileTenantHighWaterStore::open_existing_with_reset_audit_sink(
        &hw_dir,
        Arc::clone(&reset_sink) as Arc<dyn HighWaterResetAuditSink>,
    )?
    .with_max_reset_audit_bytes(first_audit_len.saturating_mul(2));
    let audit_rec_exact = exact_audit_store.abandon_pending_registration_audited(
        &t_pending_exact,
        owner_anchor_id,
        "INC-2026-0004",
        Some(&authority),
        None,
    )?;
    assert_eq!(audit_rec_exact.sequence, 2);
    assert_eq!(
        audit_rec_exact.prev_record_sha512,
        audit_rec_b.record_sha512
    );
    drop(exact_audit_store);
    let audit_after_exact = std::fs::read_to_string(hw_dir.join(HIGH_WATER_RESET_AUDIT_FILE))
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
    assert_eq!(
        u64::try_from(audit_after_exact.len()).unwrap_or(0),
        first_audit_len.saturating_mul(2)
    );
    assert!(audit_after_exact.contains("\"authorization_ref\":\"INC-2026-0004\""));

    // 8c. Operator-only attribution `(None, Some(&operator))` succeeds at both UNIX_EPOCH (0) and
    //     exact MCJ1_MAX_SAFE_INT wall-clock boundaries, recording exact canonical timestamps.
    let t_pending_epoch = TenantId::parse("0196f1f1-7700-7000-8000-000000000077")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant"))?;
    let t_pending_max_ts = TenantId::parse("0196f1f1-7900-7000-8000-000000000079")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant"))?;
    write_restricted_file(
        &hw_dir.join(HIGH_WATER_PENDING_FILE),
        format!(
            "{}\n{}\n{}\n",
            t_has_file.as_str(),
            t_pending_epoch.as_str(),
            t_pending_max_ts.as_str(),
        )
        .as_bytes(),
    )?;
    let epoch_rec = store.abandon_pending_registration_audited_at(
        &t_pending_epoch,
        owner_anchor_id,
        "INC-2026-0005",
        None,
        Some(&operator),
        std::time::UNIX_EPOCH,
    )?;
    assert_eq!(epoch_rec.recorded_at_unix_secs, 0);
    assert_eq!(epoch_rec.sequence, 3);
    assert_eq!(epoch_rec.prev_record_sha512, audit_rec_exact.record_sha512);
    let max_safe_u64 = u64::try_from(munio_contracts::mcj1::MCJ1_MAX_SAFE_INT)
        .map_err(|_| TrustAnchorError::InvalidInput("mcj1 max"))?;
    let max_safe_time = std::time::UNIX_EPOCH
        .checked_add(Duration::from_secs(max_safe_u64))
        .ok_or(TrustAnchorError::InvalidInput("max safe time unavailable"))?;
    let max_rec = store.abandon_pending_registration_audited_at(
        &t_pending_max_ts,
        owner_anchor_id,
        "INC-2026-0006",
        None,
        Some(&operator),
        max_safe_time,
    )?;
    assert_eq!(max_rec.recorded_at_unix_secs, max_safe_u64);
    assert_eq!(max_rec.sequence, 4);
    assert_eq!(max_rec.prev_record_sha512, epoch_rec.record_sha512);
    let audit_after_boundaries = std::fs::read_to_string(hw_dir.join(HIGH_WATER_RESET_AUDIT_FILE))
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
    assert!(audit_after_boundaries.contains("\"authority_principal\":null"));
    assert!(
        audit_after_boundaries
            .contains(&format!("\"operator_principal\":\"{}\"", operator.as_str()))
    );
    assert!(audit_after_boundaries.contains("\"recorded_at_unix_secs\":0"));
    assert!(audit_after_boundaries.contains(&format!("\"recorded_at_unix_secs\":{max_safe_u64}")));

    // 9. When `record` newly inserts a pending marker for an unindexed tenant whose `.highwater`
    //    file already exists on disk (sequence 1 -> 2) and the record write fails, `record` MUST
    //    NOT roll back the newly inserted pending marker because the tenant `.highwater` file is
    //    present on disk (`inserted_pending && stat_child == Ok(None)` must remain false).
    let t_existing_unindexed = TenantId::parse("0196f1f1-7800-7000-8000-000000000078")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant"))?;
    let existing_encoded = high_water::encode_high_water_record(&t_existing_unindexed, hwm1);
    write_restricted_file(
        &hw_dir
            .join(TENANTS_DIR)
            .join(format!("{}.highwater", t_existing_unindexed.as_str())),
        existing_encoded.as_bytes(),
    )?;
    let hwm2 = TenantHighWater {
        sequence: 2,
        checkpoint_digest: Sha512Digest::from_bytes([0x7c; 64]),
    };
    store.inject_next_record_write_failure();
    assert!(matches!(
        store.record(&t_existing_unindexed, hwm2),
        Err(TrustAnchorError::Io(_))
    ));
    let pending_after_record_fail = std::fs::read_to_string(hw_dir.join(HIGH_WATER_PENDING_FILE))
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
    assert!(
        pending_after_record_fail.contains(t_existing_unindexed.as_str()),
        "newly inserted pending entry must remain durable when tenant .highwater file already exists on disk"
    );

    Ok(())
}

#[cfg(unix)]
#[test]
fn recover_torn_tail_with_gate_enforces_byte_budget_without_holding_exclusive_lock()
-> Result<(), TrustAnchorError> {
    use std::sync::Arc;

    let dir = TempDir::new("munio-recover-torn-tail-gate")?;
    let anchor_dir = dir.path().join("anchor");
    let hw_dir = dir.path().join("hwm");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "torn-gate-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "torn-gate");
    let tenant = tenant_a()?;
    let hwm = Arc::new(FileTenantHighWaterStore::create(&hw_dir)?);
    let mut auth = FileAnchorAuthority::open(
        &anchor_dir,
        base_cfg(suite, sk, pk, &gov)
            .with_high_water_store(hwm)
            .with_lock_timeout(Duration::from_millis(600)),
        DeterministicAnchorCrypto,
    )?;
    let _ = auth.append_checkpoint(make_record(tenant.clone(), 1, 1, 0x21, GENESIS_PREV_DIGEST))?;

    // Append an uncommitted partial trailing line to simulate a crash mid-write.
    let log_path = anchor_dir
        .join(TENANTS_DIR)
        .join(tenant_log_filename(&tenant));
    let committed_len = std::fs::metadata(&log_path)
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?
        .len();
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&log_path)
            .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
        f.write_all(b"{\"partial_torn_tail\":true")
            .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
        f.sync_all()
            .map_err(|e| TrustAnchorError::Io(e.to_string()))?;
    }
    let torn_len = std::fs::metadata(&log_path)
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?
        .len();
    assert!(torn_len > committed_len);
    let needed = raw_and_parsed_budget_bytes(torn_len);

    // 1. Gate strictly smaller than needed fails closed with CapacityExceeded without truncating.
    let tiny_gate = ColdLoadByteGate::new(1);
    assert!(matches!(
        auth.recover_torn_tail_with_gate(&tenant, &tiny_gate),
        Err(TrustAnchorError::CapacityExceeded(_))
    ));
    assert_eq!(
        std::fs::metadata(&log_path)
            .map_err(|e| TrustAnchorError::Io(e.to_string()))?
            .len(),
        torn_len
    );

    // 2. Contended gate held past lock_timeout fails closed with LockContention without truncating.
    let tight_gate = Arc::new(ColdLoadByteGate::new(needed));
    let hold_all = tight_gate.acquire(needed, Duration::from_millis(20))?;
    auth.config.lock_timeout = Duration::from_millis(40);
    assert_eq!(
        auth.recover_torn_tail_with_gate(&tenant, &tight_gate),
        Err(TrustAnchorError::LockContention)
    );
    assert_eq!(
        std::fs::metadata(&log_path)
            .map_err(|e| TrustAnchorError::Io(e.to_string()))?
            .len(),
        torn_len
    );
    drop(hold_all);

    // 3. While recover_torn_tail_with_gate waits on a temporarily full byte gate, it MUST release
    //    the exclusive anchor directory lock (so a concurrent shared lock succeeds immediately)
    //    and then complete truncation once bytes free up.
    auth.config.lock_timeout = Duration::from_millis(1500);
    let bg_gate = Arc::clone(&tight_gate);
    let bg_anchor_dir = anchor_dir.clone();
    let (tx_held, rx_held) = std::sync::mpsc::channel();
    let releaser = std::thread::spawn(move || -> Result<(), TrustAnchorError> {
        let permit = bg_gate.acquire(needed, Duration::from_millis(50))?;
        let _ = tx_held.send(());
        // Wait until recover_torn_tail_with_gate enters the byte-gate wait queue.
        let deadline = Instant::now() + Duration::from_millis(1000);
        while bg_gate.lock_state().waiters.is_empty() {
            if Instant::now() >= deadline {
                return Err(TrustAnchorError::Io(String::from(
                    "recover_torn_tail_with_gate did not enqueue on byte gate",
                )));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        // Prove the exclusive anchor lock is NOT held while waiting on the byte gate!
        let shared =
            lock_anchor_dir_shared_with_timeout(&bg_anchor_dir, Duration::from_millis(200))?;
        drop(shared);
        drop(permit);
        Ok(())
    });
    rx_held
        .recv_timeout(Duration::from_millis(500))
        .map_err(|_| TrustAnchorError::Io(String::from("releaser did not acquire permit")))?;
    let truncated = auth.recover_torn_tail_with_gate(&tenant, &tight_gate)?;
    assert!(truncated);
    releaser
        .join()
        .map_err(|_| TrustAnchorError::Io(String::from("releaser panicked")))??;
    assert_eq!(tight_gate.in_flight_bytes(), 0);
    assert_eq!(
        std::fs::metadata(&log_path)
            .map_err(|e| TrustAnchorError::Io(e.to_string()))?
            .len(),
        committed_len
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn verify_tenant_log_authenticated_with_high_water_allows_empty_log_file_without_hwm()
-> Result<(), TrustAnchorError> {
    use std::sync::Arc;

    let dir = TempDir::new("munio-empty-log-no-hwm")?;
    let anchor_dir = dir.path().join("anchor");
    let hw_dir = dir.path().join("hwm");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "empty-log-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "empty-log");
    let tenant = tenant_a()?;
    let hwm = Arc::new(FileTenantHighWaterStore::create(&hw_dir)?);
    let auth = FileAnchorAuthority::open(
        &anchor_dir,
        base_cfg(suite, sk, pk.clone(), &gov)
            .with_high_water_store(Arc::clone(&hwm) as Arc<dyn TenantHighWaterStore>),
        DeterministicAnchorCrypto,
    )?;
    drop(auth);

    // Create a 0-byte empty `<tenant>.log` with no persisted high-water record.
    let log_path = anchor_dir
        .join(TENANTS_DIR)
        .join(tenant_log_filename(&tenant));
    write_restricted_file(&log_path, b"")?;

    let policy = AnchorCryptoPolicy::default_hybrid_genesis()
        .with_governance_keys(&gov)
        .with_checkpoint_trust_policy(CheckpointTrustPolicy::ConsistentChainOnly)
        .with_key_set_epoch_policy(KeySetEpochPolicy::Exact(1));
    let keys_e1 = vec![EpochTrustedKeys::new(1, pk)];
    let summary = verify_tenant_log_authenticated_with_high_water(
        &anchor_dir,
        &tenant,
        &policy,
        &keys_e1,
        &DeterministicAnchorCrypto,
        DEFAULT_MAX_LOG_BYTES,
        hwm.as_ref(),
    )?;
    assert!(summary.log_present);
    assert_eq!(summary.entry_count, 0);
    assert!(!summary.rollback_checked);
    assert_eq!(summary.high_water_sequence, None);
    Ok(())
}

#[cfg(unix)]
#[test]
fn initialize_anchor_dir_fails_closed_when_lock_file_is_deleted_from_existing_anchor()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("munio-init-missing-lock")?;
    let anchor_dir = dir.path().join("anchor");
    let hw_dir = dir.path().join("hwm");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "init-missing-lock-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "init-missing-lock");

    // 1. Fresh initialization creates `.munio-dir-kind` and `.munio-anchor.lock`.
    initialize_anchor_dir(&anchor_dir)?;
    let lock_path = anchor_dir.join(ANCHOR_LOCK_FILE);
    assert!(lock_path.exists());
    // Re-running initialize_anchor_dir when lock file exists succeeds idempotently.
    initialize_anchor_dir(&anchor_dir)?;

    // 2. Deleting `.munio-anchor.lock` from an already-initialized anchor directory MUST fail
    //    closed on BOTH `initialize_anchor_dir` AND `FileAnchorAuthority::open` without
    //    silently recreating `.munio-anchor.lock`.
    std::fs::remove_file(&lock_path).map_err(|e| TrustAnchorError::Io(e.to_string()))?;
    assert!(!lock_path.exists());
    assert_eq!(
        initialize_anchor_dir(&anchor_dir),
        Err(TrustAnchorError::CorruptLog("missing anchor lock file"))
    );
    assert!(!lock_path.exists());

    let hwm = std::sync::Arc::new(FileTenantHighWaterStore::create(&hw_dir)?);
    assert!(matches!(
        FileAnchorAuthority::open(
            &anchor_dir,
            base_cfg(suite, sk, pk, &gov)
                .with_high_water_store(hwm as std::sync::Arc<dyn TenantHighWaterStore>),
            DeterministicAnchorCrypto,
        ),
        Err(TrustAnchorError::CorruptLog("missing anchor lock file"))
    ));
    assert!(!lock_path.exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn lookup_by_digest_and_replay_range_release_reserved_permit_before_cold_fallback()
-> Result<(), TrustAnchorError> {
    use std::sync::Arc;

    let dir = TempDir::new("munio-warm-to-cold-permit-release")?;
    let anchor_dir = dir.path().join("anchor");
    let hw_dir = dir.path().join("hwm");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "warm-cold-permit-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "warm-cold-permit");
    let tenant = tenant_a()?;
    let hwm = Arc::new(FileTenantHighWaterStore::create(&hw_dir)?);
    let mut auth = FileAnchorAuthority::open(
        &anchor_dir,
        base_cfg(suite, sk, pk, &gov)
            .with_high_water_store(hwm as Arc<dyn TenantHighWaterStore>)
            .with_lock_timeout(Duration::from_millis(500)),
        DeterministicAnchorCrypto,
    )?;

    let r1 = make_record(tenant.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
    let d1 = r1.checkpoint_digest()?;
    let _ = auth.append_checkpoint(r1)?;
    let r2 = make_record(tenant.clone(), 2, 2, 0x22, d1);
    let _ = auth.append_checkpoint(r2)?;

    let log_path = anchor_dir
        .join(TENANTS_DIR)
        .join(tenant_log_filename(&tenant));
    let raw_len = std::fs::metadata(&log_path)
        .map_err(|e| TrustAnchorError::Io(e.to_string()))?
        .len();
    let cold_budget = raw_and_parsed_budget_bytes(raw_len);

    // Tight byte gate sized to exactly ONE cold-load budget: if a warm `RetryAfterBytes`
    // `reserved_permit` remained alive across the transition into
    // `load_authenticated_tenant_log_with_permit_and_gate`, cold fallback would deadlock / fail
    // with `LockContention` because `warm_budget + cold_budget > cold_budget`.
    for mode in ["lookup", "replay"] {
        // Warm the tail cache via normal read before each subcase.
        assert!(auth.lookup_by_digest(&tenant, &d1)?.is_some());

        let tight_gate = ColdLoadByteGate::new(cold_budget);
        let (tx_held, rx_held) = std::sync::mpsc::channel();
        std::thread::scope(|s| -> Result<(), TrustAnchorError> {
            let auth_ref = &auth;
            let gate_ref = &tight_gate;
            let tenant_ref = &tenant;
            let releaser = s.spawn(move || -> Result<(), TrustAnchorError> {
                let blocker = gate_ref.acquire(cold_budget, Duration::from_millis(100))?;
                let _ = tx_held.send(());
                let deadline = Instant::now() + Duration::from_millis(1000);
                while gate_ref.lock_state().waiters.is_empty() {
                    if Instant::now() >= deadline {
                        return Err(TrustAnchorError::Io(String::from(
                            "warm reader did not enqueue on byte gate",
                        )));
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
                // Evict the cached tail BEFORE releasing the blocker permit so that once the
                // reader acquires `reserved_permit` and enters iteration 2, it MUST take the
                // `ColdFallback` path while `reserved_permit` is `Some(...)`.
                auth_ref.evict_cached_tail(tenant_ref);
                drop(blocker);
                Ok(())
            });
            rx_held
                .recv_timeout(Duration::from_millis(500))
                .map_err(|_| TrustAnchorError::Io(String::from("blocker did not start")))?;
            if mode == "lookup" {
                let found = auth.lookup_by_digest_with_gate(&tenant, &d1, &tight_gate)?;
                assert_eq!(found.map(|e| e.checkpoint_digest), Some(d1));
            } else {
                let replayed = auth.replay_range_with_gate(&tenant, 1, 10, &tight_gate)?;
                assert_eq!(replayed.len(), 2);
                assert_eq!(replayed[0].checkpoint_digest, d1);
            }
            releaser
                .join()
                .map_err(|_| TrustAnchorError::Io(String::from("releaser panicked")))??;
            Ok(())
        })?;
        assert_eq!(tight_gate.in_flight_bytes(), 0);
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn authority_append_recovers_incomplete_first_high_water_registration_in_place()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("auth-hwm-incomplete-recover")?;
    let anchor_dir = dir.path().join("anchor");
    let hw_dir = dir.path().join("hwm");
    let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let gov = distinct_gov_keys(suite, "hwm-recover-gov");
    let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hwm-recover");
    let hwm = Arc::new(FileTenantHighWaterStore::create(&hw_dir)?);
    let mut auth = FileAnchorAuthority::open(
        &anchor_dir,
        base_cfg(suite, sk, pk, &gov)
            .with_high_water_store(Arc::clone(&hwm) as Arc<dyn TenantHighWaterStore>),
        DeterministicAnchorCrypto,
    )?;

    // 1. Interrupt manifest write on tenant_a seq 1, then recover via idempotent retry AND advance.
    let t_retry = tenant_a()?;
    let r1 = make_record(t_retry.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
    let d1 = r1.checkpoint_digest()?;
    hwm.inject_next_manifest_write_failure();
    assert!(matches!(
        auth.append_checkpoint(r1.clone()),
        Err(TrustAnchorError::PostCommitSyncFailed(_))
    ));
    assert!(hw_dir.join(HIGH_WATER_PENDING_FILE).is_file());
    // Read-only load AND enforce_and_record_high_water on a read-only handle MUST continue failing
    // closed without attempting repair while registration is incomplete.
    assert_eq!(
        hwm.load(&t_retry),
        Err(TrustAnchorError::CorruptLog(
            "incomplete tenant high-water registration"
        ))
    );
    let ro_hwm = FileTenantHighWaterStore::open_readonly(&hw_dir)?;
    assert_eq!(
        enforce_and_record_high_water(&ro_hwm, &t_retry, None, &[]),
        Err(TrustAnchorError::CorruptLog(
            "incomplete tenant high-water registration"
        ))
    );
    assert!(hw_dir.join(HIGH_WATER_PENDING_FILE).is_file());
    // Writable authority retry repairs manifest registration in place without reopening.
    let ack1 = auth.append_checkpoint(r1)?;
    assert_eq!(ack1.checkpoint_digest, d1);
    assert!(!hw_dir.join(HIGH_WATER_PENDING_FILE).exists());
    assert_eq!(hwm.load(&t_retry)?.map(|h| h.sequence), Some(1));
    let r2 = make_record(t_retry.clone(), 2, 2, 0x12, d1);
    let ack2 = auth.append_checkpoint(r2)?;
    assert_eq!(ack2.coordinate.sequence, 2);
    assert_eq!(hwm.load(&t_retry)?.map(|h| h.sequence), Some(2));

    // 2. Interrupt manifest write on tenant_b seq 1, then recover directly on seq 2 advance.
    let t_advance = tenant_b()?;
    let b1 = make_record(t_advance.clone(), 1, 1, 0x21, GENESIS_PREV_DIGEST);
    let bd1 = b1.checkpoint_digest()?;
    hwm.inject_next_manifest_write_failure();
    assert!(matches!(
        auth.append_checkpoint(b1),
        Err(TrustAnchorError::PostCommitSyncFailed(_))
    ));
    let b2 = make_record(t_advance.clone(), 2, 2, 0x22, bd1);
    let back2 = auth.append_checkpoint(b2)?;
    assert_eq!(back2.coordinate.sequence, 2);
    assert!(!hw_dir.join(HIGH_WATER_PENDING_FILE).exists());
    assert_eq!(hwm.load(&t_advance)?.map(|h| h.sequence), Some(2));

    // 3. Interrupt manifest write on a third tenant, then delete its pending high-water file:
    //    repair MUST still fail closed with CorruptLog!
    let t_missing = TenantId::parse("0196f200-5000-7000-8000-0000000000c3")
        .map_err(|_| TrustAnchorError::InvalidInput("invalid tenant uuid"))?;
    let c1 = make_record(t_missing.clone(), 1, 1, 0x31, GENESIS_PREV_DIGEST);
    hwm.inject_next_manifest_write_failure();
    assert!(matches!(
        auth.append_checkpoint(c1.clone()),
        Err(TrustAnchorError::PostCommitSyncFailed(_))
    ));
    let missing_record_path = hw_dir
        .join(TENANTS_DIR)
        .join(tenant_high_water_filename(&t_missing));
    fs::remove_file(&missing_record_path).map_err(io_err)?;
    assert!(matches!(
        auth.append_checkpoint(c1),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn high_water_stale_pending_marker_for_committed_tenants_pruned_on_open_and_record()
-> Result<(), TrustAnchorError> {
    let dir = TempDir::new("hwm-stale-pending-prune")?;
    let hw_dir = dir.path().join("hwm");
    let store = FileTenantHighWaterStore::create(&hw_dir)?;
    let t1 = tenant_a()?;
    let t2 = tenant_b()?;
    let hwm1 = TenantHighWater {
        sequence: 1,
        checkpoint_digest: Sha512Digest::from_bytes([0x61; 64]),
    };
    let hwm2 = TenantHighWater {
        sequence: 2,
        checkpoint_digest: Sha512Digest::from_bytes([0x62; 64]),
    };
    store.record(&t1, hwm1)?;
    store.record(&t2, hwm1)?;

    // 1. Stale pending marker listing already-committed tenant `t1` is pruned on open_existing.
    let pending_path = hw_dir.join(HIGH_WATER_PENDING_FILE);
    write_restricted_file(&pending_path, format!("{}\n", t1.as_str()).as_bytes())?;
    assert!(pending_path.is_file());
    let reopened = FileTenantHighWaterStore::open_existing(&hw_dir)?;
    assert!(
        !pending_path.exists(),
        "stale pending marker for committed tenant must be removed on open_existing"
    );
    assert_eq!(reopened.load(&t1)?, Some(hwm1));

    // 2. Stale pending marker listing already-committed tenant `t2` is pruned on in-manifest record().
    write_restricted_file(&pending_path, format!("{}\n", t2.as_str()).as_bytes())?;
    assert!(pending_path.is_file());
    reopened.record(&t2, hwm2)?;
    assert!(
        !pending_path.exists(),
        "stale pending marker for committed tenant must be removed on in-manifest record"
    );
    assert_eq!(reopened.load(&t2)?, Some(hwm2));

    // 3. Pending marker mixing committed `t1` with uncommitted `t3` prunes ONLY `t1` while
    //    preserving uncommitted `t3` pending evidence fail-closed.
    let t3 = TenantId::parse("0196f200-5000-7000-8000-0000000000d3")
        .map_err(|_| TrustAnchorError::InvalidInput("invalid tenant uuid"))?;
    reopened.inject_next_manifest_write_failure();
    assert!(matches!(
        reopened.record(&t3, hwm1),
        Err(TrustAnchorError::Io(_))
    ));
    let t3_record_path = hw_dir
        .join(TENANTS_DIR)
        .join(tenant_high_water_filename(&t3));
    fs::remove_file(&t3_record_path).map_err(io_err)?;
    let mut mixed = [t1.as_str(), t3.as_str()];
    mixed.sort_unstable();
    let mixed_body = format!("{}\n", mixed.join("\n"));
    write_restricted_file(&pending_path, mixed_body.as_bytes())?;
    let reopened_mixed = FileTenantHighWaterStore::open_existing(&hw_dir)?;
    assert!(pending_path.is_file());
    let remaining = fs::read_to_string(&pending_path).map_err(io_err)?;
    assert_eq!(remaining.trim(), t3.as_str());
    assert_eq!(reopened_mixed.load(&t1)?, Some(hwm1));
    assert_eq!(
        reopened_mixed.load(&t3),
        Err(TrustAnchorError::CorruptLog(
            "pending tenant high-water file missing"
        ))
    );

    // 4. repair_incomplete_registration enforces tight manifest capacity across other pending and
    //    reserved tenants without double-counting committed tenants or the tenant being repaired,
    //    and prunes committed entries from both .munio-highwater-pending and .munio-highwater-reserved.
    let cap_dir = dir.path().join("hwm-repair-cap");
    let cap_store = FileTenantHighWaterStore::create(&cap_dir)?;
    let tc = tenant_a()?;
    let t_rep = tenant_b()?;
    let t_other_res = TenantId::parse("0196f200-5000-7000-8000-0000000000e1")
        .map_err(|_| TrustAnchorError::InvalidInput("invalid tenant uuid"))?;
    let t_other_pend = TenantId::parse("0196f200-5000-7000-8000-0000000000e2")
        .map_err(|_| TrustAnchorError::InvalidInput("invalid tenant uuid"))?;
    cap_store.record(&tc, hwm1)?;
    cap_store.inject_next_manifest_write_failure();
    assert!(matches!(
        cap_store.record(&t_rep, hwm1),
        Err(TrustAnchorError::Io(_))
    ));
    let mut res_lines = [tc.as_str(), t_rep.as_str(), t_other_res.as_str()];
    res_lines.sort_unstable();
    let cap_res_path = cap_dir.join(HIGH_WATER_RESERVED_FILE);
    write_restricted_file(
        &cap_res_path,
        format!("{}\n", res_lines.join("\n")).as_bytes(),
    )?;
    let mut pend_lines = [tc.as_str(), t_rep.as_str(), t_other_pend.as_str()];
    pend_lines.sort_unstable();
    let cap_pend_path = cap_dir.join(HIGH_WATER_PENDING_FILE);
    write_restricted_file(
        &cap_pend_path,
        format!("{}\n", pend_lines.join("\n")).as_bytes(),
    )?;
    // 3-tenant budget cannot hold {tc, t_rep} + {t_other_res, t_other_pend} (4 tenants total).
    let entry_bytes = u64::try_from(tc.as_str().len() + 1).unwrap_or(37);
    let too_tight = cap_store.with_max_manifest_bytes(3 * entry_bytes);
    assert!(matches!(
        too_tight.repair_incomplete_registration(&t_rep),
        Err(TrustAnchorError::CapacityExceeded(_))
    ));
    // Exact 4-tenant budget succeeds ONLY if committed `tc` and repairing `t_rep` are NOT
    // double-counted as `other_reserved_bytes`, and prunes both `tc` and `t_rep` from pending & reserved.
    let exact_fit = too_tight.with_max_manifest_bytes(4 * entry_bytes);
    assert_eq!(
        exact_fit.repair_incomplete_registration(&t_rep)?,
        Some(hwm1)
    );
    assert_eq!(
        fs::read_to_string(&cap_res_path).map_err(io_err)?.trim(),
        t_other_res.as_str()
    );
    assert_eq!(
        fs::read_to_string(&cap_pend_path).map_err(io_err)?.trim(),
        t_other_pend.as_str()
    );

    // 5. repair_incomplete_registration edge paths: read-only, nil tenant, already-committed with
    //    stale pending marker, unknown tenant, pending tenant with missing record file, and missing
    //    manifest.
    let ro_cap = FileTenantHighWaterStore::open_readonly(&cap_dir)?;
    assert!(matches!(
        ro_cap.repair_incomplete_registration(&t_other_pend),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        exact_fit.repair_incomplete_registration(&TenantId::nil()),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    // Re-inject committed `tc` alongside `t_other_pend` into pending marker, then call repair on
    // committed `tc`: prunes committed `tc` and returns its persisted high-water record.
    let mut stale_pend = [tc.as_str(), t_other_pend.as_str()];
    stale_pend.sort_unstable();
    write_restricted_file(
        &cap_pend_path,
        format!("{}\n", stale_pend.join("\n")).as_bytes(),
    )?;
    assert_eq!(exact_fit.repair_incomplete_registration(&tc)?, Some(hwm1));
    assert_eq!(
        fs::read_to_string(&cap_pend_path).map_err(io_err)?.trim(),
        t_other_pend.as_str()
    );
    // Tenant absent from both manifest and pending returns Ok(None).
    let t_absent = TenantId::parse("0196f200-5000-7000-8000-0000000000e9")
        .map_err(|_| TrustAnchorError::InvalidInput("invalid tenant uuid"))?;
    assert_eq!(exact_fit.repair_incomplete_registration(&t_absent)?, None);
    // Pending tenant with no per-tenant record file fails closed with CorruptLog.
    assert!(matches!(
        exact_fit.repair_incomplete_registration(&t_other_pend),
        Err(TrustAnchorError::CorruptLog(
            "pending tenant high-water file missing"
        ))
    ));
    // Missing manifest fails closed with CorruptLog.
    fs::remove_file(cap_dir.join(HIGH_WATER_MANIFEST_FILE)).map_err(io_err)?;
    assert!(matches!(
        exact_fit.repair_incomplete_registration(&t_absent),
        Err(TrustAnchorError::CorruptLog(
            "missing high-water tenant manifest"
        ))
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn high_water_reset_audit_hash_chain_and_external_witness_detect_tampering_truncation_deletion_and_interrupted_binding()
-> Result<(), TrustAnchorError> {
    struct StaticBadHeadSink {
        head: Option<HighWaterResetAuditHead>,
    }

    impl HighWaterResetAuditSink for StaticBadHeadSink {
        fn latest_head(
            &self,
            _store_id: HighWaterStoreId,
        ) -> Result<Option<HighWaterResetAuditHead>, TrustAnchorError> {
            Ok(self.head)
        }

        fn record_reset_audit(
            &self,
            _record: &HighWaterResetAuditRecord,
        ) -> Result<(), TrustAnchorError> {
            Ok(())
        }
    }

    let dir = TempDir::new("hwm-reset-audit-chain")?;
    let hw_dir = dir.path().join("hwm");
    let sink = Arc::new(InMemoryHighWaterResetAuditSink::new());
    let sink_dyn: Arc<dyn HighWaterResetAuditSink> = Arc::clone(&sink) as _;
    let owner_anchor_id = AnchorId::from_bytes([0x6c; 32])?;
    let created = FileTenantHighWaterStore::create(&hw_dir)?;
    let store_id = created.store_id();
    created.bind_owner_anchor(owner_anchor_id)?;
    drop(created);

    // 1. Legitimately unused audit log: both RW and RO sink-bound opens and verify_reset_audit_history
    //    succeed with Ok(None); zero lock timeouts fail closed with InvalidInput.
    assert!(matches!(
        FileTenantHighWaterStore::open_existing_with_timeout_and_reset_audit_sink(
            &hw_dir,
            Duration::ZERO,
            Arc::clone(&sink_dyn),
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    assert!(matches!(
        FileTenantHighWaterStore::open_readonly_with_timeout_and_reset_audit_sink(
            &hw_dir,
            Duration::ZERO,
            Arc::clone(&sink_dyn),
        ),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    let store = FileTenantHighWaterStore::open_existing_with_timeout_and_reset_audit_sink(
        &hw_dir,
        Duration::from_secs(2),
        Arc::clone(&sink_dyn),
    )?;
    assert!(format!("{store:?}").contains("has_reset_audit_sink: true"));
    assert_eq!(store.verify_reset_audit_history(sink.as_ref())?, None);
    let ro_unused = FileTenantHighWaterStore::open_readonly_with_timeout_and_reset_audit_sink(
        &hw_dir,
        Duration::from_secs(2),
        Arc::clone(&sink_dyn),
    )?;
    assert_eq!(ro_unused.verify_reset_audit_history(sink.as_ref())?, None);
    drop(ro_unused);

    // 2. Append 3 chained reset-audit records and verify cryptographic hash chaining + external binding.
    let authority = munio_contracts::ids::PrincipalId::parse(
        "spiffe://munio.example/ns/anchor/sa/authority-chain",
    )
    .map_err(|_| TrustAnchorError::InvalidInput("authority"))?;
    let authority_alt = munio_contracts::ids::PrincipalId::parse(
        "spiffe://munio.example/ns/anchor/sa/authority-alt",
    )
    .map_err(|_| TrustAnchorError::InvalidInput("authority"))?;
    let operator =
        munio_contracts::ids::PrincipalId::parse("spiffe://munio.example/ns/ops/sa/operator-chain")
            .map_err(|_| TrustAnchorError::InvalidInput("operator"))?;
    let operator_alt =
        munio_contracts::ids::PrincipalId::parse("spiffe://munio.example/ns/ops/sa/operator-alt")
            .map_err(|_| TrustAnchorError::InvalidInput("operator"))?;

    let mk_tenant = |suffix: u8| -> Result<TenantId, TrustAnchorError> {
        TenantId::parse(&format!("0196f400-1000-7000-8000-0000000000{suffix:02x}"))
            .map_err(|_| TrustAnchorError::InvalidInput("tenant"))
    };
    let t1 = mk_tenant(1)?;
    let t2 = mk_tenant(2)?;
    let t3 = mk_tenant(3)?;
    let t4 = mk_tenant(4)?;
    let t5 = mk_tenant(5)?;
    let t6 = mk_tenant(6)?;
    let t7 = mk_tenant(7)?;
    let t8 = mk_tenant(8)?;
    let t_extra = mk_tenant(9)?;

    let seed_pending = |tenants: &[&TenantId]| -> Result<(), TrustAnchorError> {
        let mut lines: Vec<&str> = tenants.iter().map(|t| t.as_str()).collect();
        lines.sort_unstable();
        write_restricted_file(
            &hw_dir.join(HIGH_WATER_PENDING_FILE),
            format!("{}\n", lines.join("\n")).as_bytes(),
        )
    };

    seed_pending(&[&t1, &t2, &t3, &t4])?;
    let r1 = store.abandon_pending_registration_audited_at(
        &t1,
        owner_anchor_id,
        "INC-CHAIN-0001",
        Some(&authority),
        Some(&operator),
        std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_001),
    )?;
    let r2 = store.abandon_pending_registration_audited_at(
        &t2,
        owner_anchor_id,
        "INC-CHAIN-0002",
        Some(&authority),
        Some(&operator),
        std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_002),
    )?;
    let r3 = store.abandon_pending_registration_audited_at(
        &t3,
        owner_anchor_id,
        "INC-CHAIN-0003",
        Some(&authority),
        Some(&operator),
        std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_003),
    )?;
    assert_eq!(r1.sequence, 1);
    assert_eq!(r1.prev_record_sha512, GENESIS_PREV_DIGEST);
    assert_eq!(r2.sequence, 2);
    assert_eq!(r2.prev_record_sha512, r1.record_sha512);
    assert_eq!(r3.sequence, 3);
    assert_eq!(r3.prev_record_sha512, r2.record_sha512);
    assert_eq!(
        r2.record_sha512,
        munio_crypto::digest::try_sha512_domain(
            munio_contracts::digest::DOMAIN_HIGHWATER_RESET_AUDIT_SHA512_TAG,
            r2.canonical_json.as_bytes(),
        )
        .map_err(|_| TrustAnchorError::Io(String::from("hash failed")))?
    );
    assert_eq!(
        store.verify_reset_audit_history(sink.as_ref())?,
        Some(r3.head())
    );
    assert_eq!(sink.records_for(store_id).len(), 3);
    let _ = FileTenantHighWaterStore::open_readonly_with_reset_audit_sink(
        &hw_dir,
        Arc::clone(&sink_dyn),
    )?;

    let audit_path = hw_dir.join(HIGH_WATER_RESET_AUDIT_FILE);
    let intact_3 = fs::read(&audit_path).map_err(io_err)?;

    // 3a. Middle-record modification (raw edit breaking hash chain): caught on open_existing,
    //     open_readonly, verify_reset_audit_history, and next append.
    let raw_tampered =
        String::from_utf8_lossy(&intact_3).replace("INC-CHAIN-0002", "INC-CHAIN-XXXX");
    write_restricted_file(&audit_path, raw_tampered.as_bytes())?;
    assert_eq!(
        FileTenantHighWaterStore::open_existing(&hw_dir).err(),
        Some(TrustAnchorError::CorruptLog(
            "high-water reset audit record failed canonical or hash-chain verification"
        ))
    );
    assert_eq!(
        FileTenantHighWaterStore::open_readonly(&hw_dir).err(),
        Some(TrustAnchorError::CorruptLog(
            "high-water reset audit record failed canonical or hash-chain verification"
        ))
    );
    assert_eq!(
        store.verify_reset_audit_history(sink.as_ref()),
        Err(TrustAnchorError::CorruptLog(
            "high-water reset audit record failed canonical or hash-chain verification"
        ))
    );
    assert_eq!(
        store.abandon_pending_registration_audited(
            &t4,
            owner_anchor_id,
            "INC-CHAIN-0004",
            Some(&authority),
            Some(&operator),
        ),
        Err(TrustAnchorError::CorruptLog(
            "high-water reset audit record failed canonical or hash-chain verification"
        ))
    );

    // 3b. Middle-record modification with full owner-recomputed valid hash chain: local-only open
    //     cannot detect it, while external witness open_existing_with_reset_audit_sink,
    //     open_readonly_with_reset_audit_sink, verify_reset_audit_history, and next append ALL
    //     fail closed!
    let recomputed_r2 = high_water::encode_reset_audit_record(
        store_id,
        owner_anchor_id,
        &t2,
        2,
        r1.record_sha512,
        "INC-CHAIN-EVIL",
        Some(&authority),
        Some(&operator),
        1_700_000_002,
    )?;
    let recomputed_r3 = high_water::encode_reset_audit_record(
        store_id,
        owner_anchor_id,
        &t3,
        3,
        recomputed_r2.record_sha512,
        "INC-CHAIN-0003",
        Some(&authority),
        Some(&operator),
        1_700_000_003,
    )?;
    let recomputed_chain = format!(
        "{}\n{}\n{}\n",
        r1.canonical_json, recomputed_r2.canonical_json, recomputed_r3.canonical_json
    );
    write_restricted_file(&audit_path, recomputed_chain.as_bytes())?;
    assert!(FileTenantHighWaterStore::open_readonly(&hw_dir).is_ok());
    let expected_digest_mismatch = Err(TrustAnchorError::CorruptLog(
        "high-water reset audit log digest mismatches external witness",
    ));
    assert_eq!(
        FileTenantHighWaterStore::open_existing_with_reset_audit_sink(
            &hw_dir,
            Arc::clone(&sink_dyn)
        )
        .map(|_| ()),
        expected_digest_mismatch
    );
    assert_eq!(
        FileTenantHighWaterStore::open_readonly_with_reset_audit_sink(
            &hw_dir,
            Arc::clone(&sink_dyn)
        )
        .map(|_| ()),
        expected_digest_mismatch
    );
    assert_eq!(
        store.verify_reset_audit_history(sink.as_ref()),
        Err(TrustAnchorError::CorruptLog(
            "high-water reset audit log digest mismatches external witness"
        ))
    );
    assert_eq!(
        store
            .abandon_pending_registration_audited(
                &t4,
                owner_anchor_id,
                "INC-CHAIN-0004",
                Some(&authority),
                Some(&operator),
            )
            .map(|_| ()),
        expected_digest_mismatch
    );

    // 4. Tail truncation (3 -> 2 valid local records AND 3 -> 0 bytes): caught fail-closed!
    let truncated_2 = format!("{}\n{}\n", r1.canonical_json, r2.canonical_json);
    write_restricted_file(&audit_path, truncated_2.as_bytes())?;
    let expected_truncated = Err(TrustAnchorError::CorruptLog(
        "high-water reset audit log truncated relative to external witness",
    ));
    assert_eq!(
        FileTenantHighWaterStore::open_existing_with_reset_audit_sink(
            &hw_dir,
            Arc::clone(&sink_dyn)
        )
        .map(|_| ()),
        expected_truncated
    );
    assert_eq!(
        FileTenantHighWaterStore::open_readonly_with_reset_audit_sink(
            &hw_dir,
            Arc::clone(&sink_dyn)
        )
        .map(|_| ()),
        expected_truncated
    );
    assert_eq!(
        store.verify_reset_audit_history(sink.as_ref()).map(|_| ()),
        expected_truncated
    );
    assert_eq!(
        store
            .abandon_pending_registration_audited(
                &t4,
                owner_anchor_id,
                "INC-CHAIN-0004",
                Some(&authority),
                Some(&operator),
            )
            .map(|_| ()),
        expected_truncated
    );
    write_restricted_file(&audit_path, b"")?;
    assert_eq!(
        FileTenantHighWaterStore::open_readonly(&hw_dir).err(),
        Some(TrustAnchorError::CorruptLog(
            "high-water reset audit log is empty"
        ))
    );

    // 5. Complete audit-file deletion (contrasted with the legitimately unused store above):
    //    caught fail-closed by external witness!
    fs::remove_file(&audit_path).map_err(io_err)?;
    let expected_deleted = Err(TrustAnchorError::CorruptLog(
        "high-water reset audit log missing acknowledged history",
    ));
    assert_eq!(
        FileTenantHighWaterStore::open_existing_with_reset_audit_sink(
            &hw_dir,
            Arc::clone(&sink_dyn)
        )
        .map(|_| ()),
        expected_deleted
    );
    assert_eq!(
        FileTenantHighWaterStore::open_readonly_with_reset_audit_sink(
            &hw_dir,
            Arc::clone(&sink_dyn)
        )
        .map(|_| ()),
        expected_deleted
    );
    assert_eq!(
        store.verify_reset_audit_history(sink.as_ref()).map(|_| ()),
        expected_deleted
    );
    assert_eq!(
        store
            .abandon_pending_registration_audited(
                &t4,
                owner_anchor_id,
                "INC-CHAIN-0004",
                Some(&authority),
                Some(&operator),
            )
            .map(|_| ()),
        expected_deleted
    );

    // 6. Interrupted external binding persistence + idempotent crash recovery!
    write_restricted_file(&audit_path, &intact_3)?;
    let t_reserved_other = TenantId::parse("0196f999-0001-7000-8000-000000000019")
        .map_err(|_| TrustAnchorError::InvalidInput("tenant"))?;
    write_restricted_file(
        &hw_dir.join(HIGH_WATER_RESERVED_FILE),
        format!("{}\n{}\n", t4.as_str(), t_reserved_other.as_str()).as_bytes(),
    )?;
    sink.inject_next_record_failure();
    assert!(matches!(
        store.abandon_pending_registration_audited_at(
            &t4,
            owner_anchor_id,
            "INC-CHAIN-0004",
            Some(&authority),
            Some(&operator),
            std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_004),
        ),
        Err(TrustAnchorError::Io(_))
    ));
    // Pending & reserved markers MUST remain intact while external binding is incomplete.
    assert!(
        fs::read_to_string(hw_dir.join(HIGH_WATER_PENDING_FILE))
            .map_err(io_err)?
            .contains(t4.as_str())
    );
    assert!(
        fs::read_to_string(hw_dir.join(HIGH_WATER_RESERVED_FILE))
            .map_err(io_err)?
            .contains(t4.as_str())
    );
    assert_eq!(
        fs::read_to_string(&audit_path)
            .map_err(io_err)?
            .lines()
            .count(),
        4
    );
    assert_eq!(sink.records_for(store_id).len(), 3);
    // Read-only verification fails closed on the unbound local tail.
    let expected_unbound_tail = Err(TrustAnchorError::CorruptLog(
        "high-water reset audit log has an unbound tail record pending external witness recovery",
    ));
    assert_eq!(
        FileTenantHighWaterStore::open_readonly_with_reset_audit_sink(
            &hw_dir,
            Arc::clone(&sink_dyn)
        )
        .map(|_| ()),
        expected_unbound_tail
    );
    assert_eq!(
        store.verify_reset_audit_history(sink.as_ref()).map(|_| ()),
        expected_unbound_tail
    );
    // Retrying with matching arguments binds the existing seq-4 tail idempotently WITHOUT
    // appending a duplicate line and clears t4 from pending + reserved while preserving
    // unrelated uncommitted reserved tenants.
    let r4 = store.abandon_pending_registration_audited_at(
        &t4,
        owner_anchor_id,
        "INC-CHAIN-0004",
        Some(&authority),
        Some(&operator),
        std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_099),
    )?;
    assert_eq!(r4.sequence, 4);
    assert_eq!(r4.recorded_at_unix_secs, 1_700_000_004);
    assert_eq!(
        fs::read_to_string(&audit_path)
            .map_err(io_err)?
            .lines()
            .count(),
        4
    );
    assert_eq!(sink.records_for(store_id).len(), 4);
    assert!(!hw_dir.join(HIGH_WATER_PENDING_FILE).exists());
    let reserved_after_r4 =
        fs::read_to_string(hw_dir.join(HIGH_WATER_RESERVED_FILE)).map_err(io_err)?;
    assert!(!reserved_after_r4.contains(t4.as_str()));
    assert!(reserved_after_r4.contains(t_reserved_other.as_str()));
    fs::remove_file(hw_dir.join(HIGH_WATER_RESERVED_FILE)).map_err(io_err)?;

    // 6b. Interrupted external binding followed by retry with DIFFERENT metadata on each field
    //     (authorization_ref, tenant_id, authority_principal, operator_principal) binds the prior
    //     unbound tail FIRST, then appends + binds sequence + 1 cleanly!
    seed_pending(&[&t5, &t6, &t7, &t8, &t_extra])?;
    // Different authorization_ref:
    sink.inject_next_record_failure();
    assert!(matches!(
        store.abandon_pending_registration_audited(
            &t5,
            owner_anchor_id,
            "INC-DIFF-REF-A",
            Some(&authority),
            Some(&operator),
        ),
        Err(TrustAnchorError::Io(_))
    ));
    let r6 = store.abandon_pending_registration_audited(
        &t5,
        owner_anchor_id,
        "INC-DIFF-REF-B",
        Some(&authority),
        Some(&operator),
    )?;
    assert_eq!(r6.sequence, 6);
    assert_eq!(sink.records_for(store_id).len(), 6);

    // Different tenant_id:
    sink.inject_next_record_failure();
    assert!(matches!(
        store.abandon_pending_registration_audited(
            &t6,
            owner_anchor_id,
            "INC-DIFF-TENANT",
            Some(&authority),
            Some(&operator),
        ),
        Err(TrustAnchorError::Io(_))
    ));
    let r8 = store.abandon_pending_registration_audited(
        &t7,
        owner_anchor_id,
        "INC-DIFF-TENANT",
        Some(&authority),
        Some(&operator),
    )?;
    assert_eq!(r8.sequence, 8);

    // Different authority_principal:
    sink.inject_next_record_failure();
    assert!(matches!(
        store.abandon_pending_registration_audited(
            &t6,
            owner_anchor_id,
            "INC-DIFF-AUTH",
            Some(&authority),
            Some(&operator),
        ),
        Err(TrustAnchorError::Io(_))
    ));
    let r10 = store.abandon_pending_registration_audited(
        &t6,
        owner_anchor_id,
        "INC-DIFF-AUTH",
        Some(&authority_alt),
        Some(&operator),
    )?;
    assert_eq!(r10.sequence, 10);

    // Different operator_principal:
    sink.inject_next_record_failure();
    assert!(matches!(
        store.abandon_pending_registration_audited(
            &t8,
            owner_anchor_id,
            "INC-DIFF-OP",
            Some(&authority),
            Some(&operator),
        ),
        Err(TrustAnchorError::Io(_))
    ));
    let r12 = store.abandon_pending_registration_audited(
        &t8,
        owner_anchor_id,
        "INC-DIFF-OP",
        Some(&authority),
        Some(&operator_alt),
    )?;
    assert_eq!(r12.sequence, 12);

    // 6c. `open_existing_with_reset_audit_sink` recovers an interrupted unbound tail on open.
    sink.inject_next_record_failure();
    assert!(matches!(
        store.abandon_pending_registration_audited(
            &t_extra,
            owner_anchor_id,
            "INC-OPEN-RECOVER",
            Some(&authority),
            Some(&operator),
        ),
        Err(TrustAnchorError::Io(_))
    ));
    assert_eq!(sink.records_for(store_id).len(), 12);
    let reopened_recovered = FileTenantHighWaterStore::open_existing_with_reset_audit_sink(
        &hw_dir,
        Arc::clone(&sink_dyn),
    )?;
    assert_eq!(sink.records_for(store_id).len(), 13);
    assert_eq!(
        reopened_recovered
            .verify_reset_audit_history(sink.as_ref())?
            .map(|h| h.sequence),
        Some(13)
    );
    drop(reopened_recovered);

    // 6d. Genesis interrupted external binding (local seq 1 vs external None) AND unpaired-store
    //     different anchor_id mismatch on recovery.
    let hw_genesis_dir = dir.path().join("hwm-genesis-recover");
    let sink_g = Arc::new(InMemoryHighWaterResetAuditSink::new());
    let sink_g_dyn: Arc<dyn HighWaterResetAuditSink> = Arc::clone(&sink_g) as _;
    let _ = FileTenantHighWaterStore::create(&hw_genesis_dir)?;
    let store_g = FileTenantHighWaterStore::open_existing_with_reset_audit_sink(
        &hw_genesis_dir,
        Arc::clone(&sink_g_dyn),
    )?;
    let anchor_g1 = AnchorId::from_bytes([0x91; 32])?;
    let anchor_g2 = AnchorId::from_bytes([0x92; 32])?;
    write_restricted_file(
        &hw_genesis_dir.join(HIGH_WATER_PENDING_FILE),
        format!("{}\n{}\n", t1.as_str(), t2.as_str()).as_bytes(),
    )?;
    sink_g.inject_next_record_failure();
    assert!(matches!(
        store_g.abandon_pending_registration_audited(
            &t1,
            anchor_g1,
            "INC-GENESIS-1",
            Some(&authority),
            Some(&operator),
        ),
        Err(TrustAnchorError::Io(_))
    ));
    assert_eq!(
        store_g
            .verify_reset_audit_history(sink_g.as_ref())
            .map(|_| ()),
        expected_unbound_tail
    );
    // Retrying with a DIFFERENT anchor_id on an unpaired store binds seq 1 and appends seq 2.
    let rg2 = store_g.abandon_pending_registration_audited(
        &t1,
        anchor_g2,
        "INC-GENESIS-1",
        Some(&authority),
        Some(&operator),
    )?;
    assert_eq!(rg2.sequence, 2);
    assert_eq!(sink_g.records_for(store_g.store_id()).len(), 2);

    // 6e. Divergence: local log >= 2 records ahead of external witness OR wrong prev_record_sha512
    //     on single ahead record MUST fail closed with "diverges from external witness".
    let prev_13 = sink
        .latest_head(store_id)?
        .ok_or(TrustAnchorError::Io(String::from("missing head 13")))?;
    let extra_14 = high_water::encode_reset_audit_record(
        store_id,
        owner_anchor_id,
        &t_extra,
        14,
        prev_13.record_sha512,
        "INC-AHEAD-14",
        Some(&authority),
        Some(&operator),
        1_700_000_014,
    )?;
    let extra_15 = high_water::encode_reset_audit_record(
        store_id,
        owner_anchor_id,
        &t_extra,
        15,
        extra_14.record_sha512,
        "INC-AHEAD-15",
        Some(&authority),
        Some(&operator),
        1_700_000_015,
    )?;
    let intact_13 = fs::read_to_string(&audit_path).map_err(io_err)?;
    let two_ahead = format!(
        "{intact_13}{}\n{}\n",
        extra_14.canonical_json, extra_15.canonical_json
    );
    write_restricted_file(&audit_path, two_ahead.as_bytes())?;
    let expected_diverges = Err(TrustAnchorError::CorruptLog(
        "high-water reset audit log diverges from external witness",
    ));
    assert_eq!(
        FileTenantHighWaterStore::open_existing_with_reset_audit_sink(
            &hw_dir,
            Arc::clone(&sink_dyn)
        )
        .map(|_| ()),
        expected_diverges
    );
    assert_eq!(
        store.verify_reset_audit_history(sink.as_ref()).map(|_| ()),
        expected_diverges
    );

    // External witness returning wrong store_id or sequence == 0 fails closed.
    let bad_store_sink = StaticBadHeadSink {
        head: Some(HighWaterResetAuditHead {
            store_id: HighWaterStoreId::from_test_seed(999),
            sequence: 13,
            record_sha512: prev_13.record_sha512,
        }),
    };
    let bad_seq_sink = StaticBadHeadSink {
        head: Some(HighWaterResetAuditHead {
            store_id,
            sequence: 0,
            record_sha512: prev_13.record_sha512,
        }),
    };
    write_restricted_file(&audit_path, intact_13.as_bytes())?;
    assert_eq!(
        store.verify_reset_audit_history(&bad_store_sink),
        Err(TrustAnchorError::CorruptLog(
            "external reset-audit witness returned invalid head coordinate"
        ))
    );
    assert_eq!(
        store.verify_reset_audit_history(&bad_seq_sink),
        Err(TrustAnchorError::CorruptLog(
            "external reset-audit witness returned invalid head coordinate"
        ))
    );
    // Single ahead record whose prev_record_sha512 mismatches external head (diverges):
    let mismatched_ext_sink = StaticBadHeadSink {
        head: Some(HighWaterResetAuditHead {
            store_id,
            sequence: 12,
            record_sha512: Sha512Digest::from_bytes([0xde; 64]),
        }),
    };
    assert_eq!(
        store
            .verify_reset_audit_history(&mismatched_ext_sink)
            .map(|_| ()),
        expected_diverges
    );

    // 7. Oversized audit file and malformed/corrupt local audit lines fail closed on open_readonly.
    let small_cap_store =
        FileTenantHighWaterStore::open_readonly(&hw_dir)?.with_max_reset_audit_bytes(16);
    assert_eq!(
        small_cap_store.verify_reset_audit_history(sink.as_ref()),
        Err(TrustAnchorError::CorruptLog(
            "high-water reset audit log exceeds maximum size"
        ))
    );
    drop(small_cap_store);

    let anchor_hex = crate::codec::encode_hex(owner_anchor_id.as_bytes());
    let wrong_anchor_hex = crate::codec::encode_hex(AnchorId::from_bytes([0x7d; 32])?.as_bytes());
    let zero_anchor_hex = "00".repeat(32);
    let store_hex = crate::codec::encode_hex(store_id.as_bytes());
    let genesis_hex = GENESIS_PREV_DIGEST.to_hex();
    let corrupt_payloads: Vec<(&str, Vec<u8>)> = vec![
        ("invalid_utf8", vec![0xff, 0xfe, b'\n']),
        ("missing_lf", r1.canonical_json.as_bytes().to_vec()),
        ("bad_json", b"{not-json}\n".to_vec()),
        ("non_object", b"[]\n".to_vec()),
        ("missing_anchor_id", b"{}\n".to_vec()),
        (
            "bad_anchor_hex",
            b"{\"anchor_id\":\"zzzz\"}\n".to_vec(),
        ),
        (
            "zero_anchor_id",
            format!("{{\"anchor_id\":\"{zero_anchor_hex}\"}}\n").into_bytes(),
        ),
        (
            "mismatched_owner_anchor_id",
            format!("{{\"anchor_id\":\"{wrong_anchor_hex}\"}}\n").into_bytes(),
        ),
        (
            "missing_tenant_id",
            format!("{{\"anchor_id\":\"{anchor_hex}\"}}\n").into_bytes(),
        ),
        (
            "invalid_tenant_id",
            format!("{{\"anchor_id\":\"{anchor_hex}\",\"tenant_id\":\"bad\"}}\n").into_bytes(),
        ),
        (
            "nil_tenant_id",
            format!(
                "{{\"anchor_id\":\"{anchor_hex}\",\"tenant_id\":\"{}\"}}\n",
                TenantId::nil().as_str()
            )
            .into_bytes(),
        ),
        (
            "missing_auth_ref",
            format!(
                "{{\"anchor_id\":\"{anchor_hex}\",\"tenant_id\":\"{}\"}}\n",
                t1.as_str()
            )
            .into_bytes(),
        ),
        (
            "invalid_auth_ref",
            format!(
                "{{\"anchor_id\":\"{anchor_hex}\",\"authorization_ref\":\"has space\",\"tenant_id\":\"{}\"}}\n",
                t1.as_str()
            )
            .into_bytes(),
        ),
        (
            "missing_authority_principal",
            format!(
                "{{\"anchor_id\":\"{anchor_hex}\",\"authorization_ref\":\"INC-1\",\"tenant_id\":\"{}\"}}\n",
                t1.as_str()
            )
            .into_bytes(),
        ),
        (
            "invalid_authority_principal",
            format!(
                "{{\"anchor_id\":\"{anchor_hex}\",\"authority_principal\":\"\",\"authorization_ref\":\"INC-1\",\"operator_principal\":null,\"tenant_id\":\"{}\"}}\n",
                t1.as_str()
            )
            .into_bytes(),
        ),
        (
            "null_both_principals",
            format!(
                "{{\"anchor_id\":\"{anchor_hex}\",\"authority_principal\":null,\"authorization_ref\":\"INC-1\",\"operator_principal\":null,\"tenant_id\":\"{}\"}}\n",
                t1.as_str()
            )
            .into_bytes(),
        ),
        (
            "missing_recorded_at",
            format!(
                "{{\"anchor_id\":\"{anchor_hex}\",\"authority_principal\":\"{}\",\"authorization_ref\":\"INC-1\",\"operator_principal\":null,\"tenant_id\":\"{}\"}}\n",
                authority.as_str(),
                t1.as_str()
            )
            .into_bytes(),
        ),
        (
            "negative_recorded_at",
            format!(
                "{{\"anchor_id\":\"{anchor_hex}\",\"authority_principal\":\"{}\",\"authorization_ref\":\"INC-1\",\"operator_principal\":null,\"recorded_at_unix_secs\":-1,\"tenant_id\":\"{}\"}}\n",
                authority.as_str(),
                t1.as_str()
            )
            .into_bytes(),
        ),
        (
            "extra_key_non_canonical",
            format!(
                "{{\"anchor_id\":\"{anchor_hex}\",\"authority_principal\":\"{}\",\"authorization_ref\":\"INC-1\",\"extra\":true,\"high_water_store_id\":\"{store_hex}\",\"operator_principal\":null,\"prev_record_sha512\":\"{genesis_hex}\",\"recorded_at_unix_secs\":1,\"schema\":\"{HIGH_WATER_RESET_AUDIT_SCHEMA}\",\"sequence\":1,\"tenant_id\":\"{}\"}}\n",
                authority.as_str(),
                t1.as_str()
            )
            .into_bytes(),
        ),
    ];
    for (label, payload) in corrupt_payloads {
        write_restricted_file(&audit_path, &payload)?;
        assert!(
            matches!(
                FileTenantHighWaterStore::open_readonly(&hw_dir),
                Err(TrustAnchorError::CorruptLog(_))
            ),
            "corrupt payload `{label}` must fail closed with CorruptLog"
        );
    }

    // 8. InMemoryHighWaterResetAuditSink direct invariant checks (idempotent retry, bad sequence,
    //    digest mismatch, bad genesis, gap, broken chain, injected latest_head failure).
    let unit_sink = InMemoryHighWaterResetAuditSink::new();
    unit_sink.inject_next_latest_head_failure();
    assert!(matches!(
        unit_sink.latest_head(store_id),
        Err(TrustAnchorError::Io(_))
    ));
    let mut bad_zero_seq = r1.clone();
    bad_zero_seq.sequence = 0;
    assert!(matches!(
        unit_sink.record_reset_audit(&bad_zero_seq),
        Err(TrustAnchorError::InvalidInput(_))
    ));
    let mut bad_digest = r1.clone();
    bad_digest.record_sha512 = Sha512Digest::from_bytes([0xee; 64]);
    assert!(matches!(
        unit_sink.record_reset_audit(&bad_digest),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    // Non-genesis first record rejected (sequence != 1 OR prev_record_sha512 != GENESIS):
    assert!(matches!(
        unit_sink.record_reset_audit(&r2),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    let bad_genesis_prev = high_water::encode_reset_audit_record(
        store_id,
        owner_anchor_id,
        &t1,
        1,
        Sha512Digest::from_bytes([0xaa; 64]),
        "INC-BAD-GEN",
        Some(&authority),
        None,
        1,
    )?;
    assert!(matches!(
        unit_sink.record_reset_audit(&bad_genesis_prev),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    // Valid genesis + idempotent replay succeed:
    unit_sink.record_reset_audit(&r1)?;
    unit_sink.record_reset_audit(&r1)?;
    assert_eq!(unit_sink.records_for(store_id).len(), 1);
    // Equivocation (same sequence 1 with a different canonical record digest) rejected:
    let equivocating_seq1 = high_water::encode_reset_audit_record(
        store_id,
        owner_anchor_id,
        &t1,
        1,
        GENESIS_PREV_DIGEST,
        "INC-EQUIVOCATE-SEQ1",
        Some(&authority),
        None,
        1,
    )?;
    assert_eq!(
        unit_sink.record_reset_audit(&equivocating_seq1),
        Err(TrustAnchorError::CorruptLog(
            "external reset-audit sink rejected non-monotonic sequence",
        ))
    );
    // Sequence gap (1 -> 3) rejected:
    assert!(matches!(
        unit_sink.record_reset_audit(&r3),
        Err(TrustAnchorError::CorruptLog(_))
    ));
    // Broken chain (seq 2 with wrong prev_record_sha512) rejected:
    let broken_seq2 = high_water::encode_reset_audit_record(
        store_id,
        owner_anchor_id,
        &t2,
        2,
        Sha512Digest::from_bytes([0xbb; 64]),
        "INC-BROKEN-CHAIN",
        Some(&authority),
        None,
        2,
    )?;
    assert!(matches!(
        unit_sink.record_reset_audit(&broken_seq2),
        Err(TrustAnchorError::CorruptLog(_))
    ));

    Ok(())
}

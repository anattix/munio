use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ports::{AnchorAckRecord, AnchorCheckpointError, MAX_ADMITTED_FLOOR_EPOCH};
use munio_kernel::KernelError;

use super::wal::checkpoint_from_pending;
use super::*;
use crate::staging::atomic_write_raw_unchecked;
use crate::staging::{append_line_and_sync, fault_injection, list_generation_files};
use crate::{DurableReceiptJournal, LocalStagingStore, SharedDirLock};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let base = std::env::var_os("MUNIO_TEST_TMPDIR")
        .filter(|v| !v.is_empty())
        .map_or_else(std::env::temp_dir, PathBuf::from);
    let dir = base.join(format!("munio-store-local-{label}-{pid}-{seq}"));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn sample_tenant(suffix: &str) -> Result<TenantId, LocalStoreError> {
    TenantId::parse(&format!("11111111-2222-3333-4444-5555555555{suffix}"))
        .map_err(|_| LocalStoreError::InvalidInput("test tenant"))
}

fn digest(byte: u8) -> Sha512Digest {
    Sha512Digest::from_bytes([byte; 64])
}

fn asserted_anchor(cp: &FloorCheckpoint) -> Result<AssertedAnchorCheckpoint, LocalStoreError> {
    AssertedAnchorCheckpoint::asserted_verified(cp.clone()).map_err(|_| {
        LocalStoreError::InvalidInput(
            "asserted anchor epoch must be in 1..=MAX_ADMITTED_FLOOR_EPOCH",
        )
    })
}

fn make_pending_and_ack(
    tenant: &TenantId,
    seq: u64,
    byte: u8,
) -> (PendingAdvance, AnchorAckState, FloorCheckpoint) {
    let d = digest(byte);
    let pending = PendingAdvance {
        tenant_id: tenant.clone(),
        trust_root_id: 1,
        role_id: 1,
        sequence: seq,
        checkpoint_digest: d,
    };
    let ack = AnchorAckState::asserted_verified(AnchorAckRecord::asserted_verified(
        tenant.clone(),
        1,
        1,
        seq,
        d,
    ));
    let cp = FloorCheckpoint {
        tenant_id: tenant.clone(),
        epoch: seq,
        state_digest: d,
    };
    (pending, ack, cp)
}

#[test]
fn anchored_commits_enforce_monotonicity_pending_intent_and_fail_closed_unanchored_advance()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("floor-monotonic");
    let tenant = sample_tenant("01")?;
    let mut store = LocalFloorStore::open(&dir)?;
    assert_eq!(store.root(), dir.as_path());
    assert_eq!(store.current_floor(&tenant)?, None);
    assert!(store.read_journal()?.is_empty());
    assert!(store.recover_pending()?.is_empty());

    let (p1, ack1, cp1) = make_pending_and_ack(&tenant, 1, 0x11);

    // Commit without durable pending intent fails closed with PendingIntentRequired.
    assert!(matches!(
        store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?)),
        Err(LocalStoreError::PendingIntentRequired)
    ));
    assert_eq!(store.current_floor(&tenant)?, None);

    // Record pending intent idempotently and reject conflicting digest for same sequence.
    store.record_pending_intent(&p1)?;
    store.record_pending_intent(&p1)?;
    assert_eq!(store.recover_pending()?, vec![p1.clone()]);
    let conflict_pending = PendingAdvance {
        checkpoint_digest: digest(0x99),
        ..p1.clone()
    };
    assert!(matches!(
        store.record_pending_intent(&conflict_pending),
        Err(LocalStoreError::InvalidInput(_))
    ));

    // Commit epoch 1 and verify pending intent is compacted cleanly.
    store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?))?;
    assert_eq!(store.current_floor(&tenant)?, Some(cp1.clone()));
    assert!(store.recover_pending()?.is_empty());
    assert!(!dir.join(COMMIT_WAL_FILE).exists());

    // Equal-epoch replay and downgrade are rejected fail-closed at `record_pending_intent`
    // (tenant-wide monotonic epoch rule), and non-contiguous epoch jumps are rejected on commit.
    assert!(matches!(
        store.record_pending_intent(&p1),
        Err(LocalStoreError::Kernel(KernelError::TrustFloorDowngrade {
            current: 1,
            candidate: 1
        }))
    ));
    let (p0, ack0, cp0) = make_pending_and_ack(&tenant, 0, 0x00);
    assert!(matches!(
        store.record_pending_intent(&p0),
        Err(LocalStoreError::Kernel(KernelError::TrustFloorDowngrade {
            current: 1,
            candidate: 0
        }))
    ));
    // Even if a stale intent was recorded prior to a floor advance, `commit_anchored_advance`
    // still enforces kernel monotonicity fail-closed.
    append_line_and_sync(&dir.join(PENDING_JOURNAL_FILE), &encode_pending(&p0))?;
    assert!(matches!(
        store.commit_anchored_advance(&p0, &ack0, cp0, None),
        Err(LocalStoreError::Kernel(KernelError::TrustFloorDowngrade {
            current: 1,
            candidate: 0
        }))
    ));
    fs::write(dir.join(PENDING_JOURNAL_FILE), "")?;
    let (p3, ack3, cp3) = make_pending_and_ack(&tenant, 3, 0x33);
    store.record_pending_intent(&p3)?;
    assert!(matches!(
        store.commit_anchored_advance(&p3, &ack3, cp3, None),
        Err(LocalStoreError::Kernel(
            KernelError::EpochJumpNotPermitted {
                expected: 2,
                candidate: 3
            }
        ))
    ));

    let (p2, ack2, cp2) = make_pending_and_ack(&tenant, 2, 0x22);
    store.record_pending_intent(&p2)?;
    store.commit_anchored_advance(&p2, &ack2, cp2.clone(), Some(&asserted_anchor(&cp2)?))?;

    let reopened = LocalFloorStore::open(&dir)?;
    assert_eq!(reopened.current_floor(&tenant)?, Some(cp2.clone()));
    assert_eq!(reopened.read_journal()?, vec![cp1, cp2]);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn anchored_two_phase_commit_validates_ack_and_pending_coordinates() -> Result<(), LocalStoreError>
{
    let dir = temp_dir("anchored-commit");
    let tenant = sample_tenant("02")?;
    let mut store = LocalFloorStore::open(&dir)?;

    let (pending, ack, cp1) = make_pending_and_ack(&tenant, 1, 0xAA);
    store.record_pending_intent(&pending)?;
    assert_eq!(store.current_floor(&tenant)?, None);

    assert!(matches!(
        store.commit_anchored_advance(&pending, &AnchorAckState::absent(), cp1.clone(), None),
        Err(LocalStoreError::AnchorNotCommitted(AdvanceOutcome::Pending))
    ));
    assert!(matches!(
        store.commit_anchored_advance(&pending, &AnchorAckState::uncertain(), cp1.clone(), None),
        Err(LocalStoreError::AnchorNotCommitted(AdvanceOutcome::Unknown))
    ));
    let conflict_ack = AnchorAckState::asserted_verified(AnchorAckRecord::asserted_verified(
        tenant.clone(),
        1,
        1,
        1,
        digest(0xBB),
    ));
    assert!(matches!(
        store.commit_anchored_advance(&pending, &conflict_ack, cp1.clone(), None),
        Err(LocalStoreError::AnchorNotCommitted(
            AdvanceOutcome::Conflict
        ))
    ));
    let mismatch_ack = AnchorAckState::asserted_verified(AnchorAckRecord::asserted_verified(
        tenant.clone(),
        1,
        2,
        1,
        digest(0xAA),
    ));
    assert!(matches!(
        store.commit_anchored_advance(&pending, &mismatch_ack, cp1.clone(), None),
        Err(LocalStoreError::AnchorNotCommitted(
            AdvanceOutcome::Mismatch
        ))
    ));
    let ahead_anchor = FloorCheckpoint {
        tenant_id: tenant.clone(),
        epoch: 2,
        state_digest: digest(0xCC),
    };
    assert!(matches!(
        store.commit_anchored_advance(
            &pending,
            &ack,
            cp1.clone(),
            Some(&asserted_anchor(&ahead_anchor)?)
        ),
        Err(LocalStoreError::Kernel(KernelError::AnchorEpochAhead {
            anchor: 2,
            candidate: 1
        }))
    ));
    let other_tenant = sample_tenant("99")?;
    for mismatched in [
        FloorCheckpoint {
            tenant_id: other_tenant,
            epoch: 1,
            state_digest: digest(0xAA),
        },
        FloorCheckpoint {
            tenant_id: tenant.clone(),
            epoch: 2,
            state_digest: digest(0xAA),
        },
        FloorCheckpoint {
            tenant_id: tenant.clone(),
            epoch: 1,
            state_digest: digest(0xBB),
        },
    ] {
        assert!(matches!(
            store.commit_anchored_advance(&pending, &ack, mismatched, None),
            Err(LocalStoreError::InvalidInput(_))
        ));
    }
    assert_eq!(store.current_floor(&tenant)?, None);

    store.commit_anchored_advance(&pending, &ack, cp1.clone(), Some(&asserted_anchor(&cp1)?))?;
    assert_eq!(store.current_floor(&tenant)?, Some(cp1));
    assert!(store.recover_pending()?.is_empty());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

fn wal_entry(pending: &PendingAdvance, anchor: Option<&FloorCheckpoint>) -> CommitWalEntry {
    CommitWalEntry {
        pending: pending.clone(),
        anchor: anchor.cloned(),
    }
}

#[test]
fn wal_recovery_reconciles_all_mid_commit_crash_points_and_torn_journal_tail()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("wal-recovery");
    let tenant = sample_tenant("0c")?;
    let mut store = LocalFloorStore::open(&dir)?;

    // Crash point 1: `commit.wal` persisted before active floor or journal written.
    let (p1, _, cp1) = make_pending_and_ack(&tenant, 1, 0x11);
    store.record_pending_intent(&p1)?;
    fs::write(dir.join(COMMIT_WAL_FILE), encode_wal(&wal_entry(&p1, None)))?;
    let reopened1 = LocalFloorStore::open(&dir)?;
    assert_eq!(reopened1.current_floor(&tenant)?, Some(cp1.clone()));
    assert_eq!(reopened1.read_journal()?, vec![cp1.clone()]);
    assert!(reopened1.recover_pending()?.is_empty());
    assert!(!dir.join(COMMIT_WAL_FILE).exists());

    // Crash point 2: active floor updated to epoch 2, crash BEFORE `floors.journal` append.
    let (p2, _, cp2) = make_pending_and_ack(&tenant, 2, 0x22);
    store.record_pending_intent(&p2)?;
    fs::write(dir.join(COMMIT_WAL_FILE), encode_wal(&wal_entry(&p2, None)))?;
    fs::write(
        dir.join("floors").join(floor_file_name(&tenant)),
        encode_checkpoint(&cp2),
    )?;
    // Reading floor or reopening completes journal append and compacts pending idempotently.
    assert_eq!(store.current_floor(&tenant)?, Some(cp2.clone()));
    assert_eq!(store.read_journal()?, vec![cp1.clone(), cp2.clone()]);
    assert!(store.recover_pending()?.is_empty());
    assert!(!dir.join(COMMIT_WAL_FILE).exists());

    // Crash point 3: floor AND journal updated for epoch 3, crash BEFORE pending compaction/WAL delete.
    let (p3, _, cp3) = make_pending_and_ack(&tenant, 3, 0x33);
    store.record_pending_intent(&p3)?;
    fs::write(dir.join(COMMIT_WAL_FILE), encode_wal(&wal_entry(&p3, None)))?;
    fs::write(
        dir.join("floors").join(floor_file_name(&tenant)),
        encode_checkpoint(&cp3),
    )?;
    append_line_and_sync(&dir.join(FLOORS_JOURNAL_FILE), &encode_checkpoint(&cp3))?;
    let reopened3 = LocalFloorStore::open(&dir)?;
    assert_eq!(reopened3.current_floor(&tenant)?, Some(cp3.clone()));
    // Must NOT duplicate cp3 in `floors.journal`.
    assert_eq!(
        reopened3.read_journal()?,
        vec![cp1.clone(), cp2.clone(), cp3.clone()]
    );
    assert!(reopened3.recover_pending()?.is_empty());

    // Crash point 4: epoch 4 active floor written, `floors.journal` has a torn partial line
    // appended before crash -> open fails closed with `TornJournalTail`; explicit repair
    // quarantines torn bytes and replays `commit.wal` cleanly.
    let (p4, _, cp4) = make_pending_and_ack(&tenant, 4, 0x44);
    store.record_pending_intent(&p4)?;
    fs::write(dir.join(COMMIT_WAL_FILE), encode_wal(&wal_entry(&p4, None)))?;
    fs::write(
        dir.join("floors").join(floor_file_name(&tenant)),
        encode_checkpoint(&cp4),
    )?;
    let partial_tail = "v1|11111111-2222-3333-4444-55555555550c|4|truncated";
    append_line_and_sync(&dir.join(FLOORS_JOURNAL_FILE), partial_tail)?;
    assert!(matches!(
        LocalFloorStore::open(&dir),
        Err(LocalStoreError::TornJournalTail(_))
    ));
    let repair = LocalFloorStore::repair_torn_journal_tail(&dir)?;
    assert_eq!(
        repair,
        FloorJournalRepair {
            floors_torn_bytes: Some(partial_tail.as_bytes().to_vec()),
            pending_torn_bytes: None,
        }
    );
    // Repairing again when clean is a no-op returning None for both journals.
    assert_eq!(
        LocalFloorStore::repair_torn_journal_tail(&dir)?,
        FloorJournalRepair {
            floors_torn_bytes: None,
            pending_torn_bytes: None,
        }
    );

    let reopened4 = LocalFloorStore::open(&dir)?;
    assert_eq!(reopened4.current_floor(&tenant)?, Some(cp4.clone()));
    assert_eq!(reopened4.read_journal()?, vec![cp1, cp2, cp3, cp4]);
    assert!(reopened4.recover_pending()?.is_empty());

    // Verify torn tail quarantine artifact was preserved on disk.
    let mut found_quarantine = false;
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_string_lossy().starts_with("floors.journal.torn.") {
            assert_eq!(fs::read(entry.path())?, partial_tail.as_bytes());
            found_quarantine = true;
        }
    }
    assert!(found_quarantine);

    // Torn `pending.journal` tail is also quarantined and recovered without losing committed state.
    let torn_pending = "pending-v1|11111111-2222-3333-4444-55555555550c|1|1|5|partial";
    append_line_and_sync(&dir.join(PENDING_JOURNAL_FILE), torn_pending)?;
    assert!(matches!(
        LocalFloorStore::open(&dir),
        Err(LocalStoreError::TornJournalTail(_))
    ));
    let repair_pending = LocalFloorStore::repair_torn_journal_tail(&dir)?;
    assert_eq!(
        repair_pending,
        FloorJournalRepair {
            floors_torn_bytes: None,
            pending_torn_bytes: Some(torn_pending.as_bytes().to_vec()),
        }
    );
    assert!(LocalFloorStore::open(&dir)?.recover_pending()?.is_empty());

    // Legacy `wal-v1` records are rejected fail-closed as corrupted WAL records, and a
    // tampered anchorless `wal-v2|...|none` skipping an epoch (4 -> 6) fails closed via
    // kernel monotonicity.
    let (p6, _, _) = make_pending_and_ack(&tenant, 6, 0x66);
    let legacy_v1 = format!(
        "wal-v1|{}|{}|{}|{}|{}\n",
        p6.tenant_id.as_str(),
        p6.trust_root_id,
        p6.role_id,
        p6.sequence,
        p6.checkpoint_digest.to_hex()
    );
    fs::write(dir.join(COMMIT_WAL_FILE), legacy_v1)?;
    assert!(matches!(
        LocalFloorStore::open(&dir),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    fs::write(dir.join(COMMIT_WAL_FILE), encode_wal(&wal_entry(&p6, None)))?;
    assert!(matches!(
        LocalFloorStore::open(&dir),
        Err(LocalStoreError::Kernel(
            KernelError::EpochJumpNotPermitted {
                expected: 5,
                candidate: 6
            }
        ))
    ));
    fs::remove_file(dir.join(COMMIT_WAL_FILE))?;

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn anchored_recovery_and_advance_from_absent_or_lagging_floor_and_wal_replay()
-> Result<(), LocalStoreError> {
    let tenant = sample_tenant("0d")?;
    let (p1, ack1, cp1) = make_pending_and_ack(&tenant, 1, 0x11);
    let (_, _, cp4) = make_pending_and_ack(&tenant, 4, 0x44);
    let (p5, ack5, cp5) = make_pending_and_ack(&tenant, 5, 0x55);

    // Scenarios: (label, seed_epoch_1, anchor_checkpoint, expected_journal)
    let scenarios: [(&str, bool, &FloorCheckpoint); 4] = [
        ("absent-exact-anchor", false, &cp5),
        ("absent-anchor-successor", false, &cp4),
        ("lagging-exact-anchor", true, &cp5),
        ("lagging-anchor-successor", true, &cp4),
    ];

    for (label, seed_first, anchor) in scenarios {
        // 1. Live `commit_anchored_advance` path.
        let dir = temp_dir(&format!("live-{label}"));
        let mut store = LocalFloorStore::open(&dir)?;
        let mut expected_journal = Vec::new();
        if seed_first {
            store.record_pending_intent(&p1)?;
            store.commit_anchored_advance(
                &p1,
                &ack1,
                cp1.clone(),
                Some(&asserted_anchor(&cp1)?),
            )?;
            expected_journal.push(cp1.clone());
        }
        store.record_pending_intent(&p5)?;
        store.commit_anchored_advance(&p5, &ack5, cp5.clone(), Some(&asserted_anchor(anchor)?))?;
        expected_journal.push(cp5.clone());

        assert_eq!(store.current_floor(&tenant)?, Some(cp5.clone()));
        assert_eq!(store.read_journal()?, expected_journal);
        assert!(store.recover_pending()?.is_empty());
        assert!(!dir.join(COMMIT_WAL_FILE).exists());
        let reopened = LocalFloorStore::open(&dir)?;
        assert_eq!(reopened.current_floor(&tenant)?, Some(cp5.clone()));
        assert_eq!(reopened.read_journal()?, expected_journal);
        let _ = fs::remove_dir_all(&dir);

        // 2. Crash immediately after durable `commit.wal` write (before active floor update).
        let crash_dir = temp_dir(&format!("crash-{label}"));
        let mut crash_store = LocalFloorStore::open(&crash_dir)?;
        if seed_first {
            crash_store.record_pending_intent(&p1)?;
            crash_store.commit_anchored_advance(
                &p1,
                &ack1,
                cp1.clone(),
                Some(&asserted_anchor(&cp1)?),
            )?;
        }
        crash_store.record_pending_intent(&p5)?;
        fs::write(
            crash_dir.join(COMMIT_WAL_FILE),
            encode_wal(&wal_entry(&p5, Some(anchor))),
        )?;
        drop(crash_store);

        let recovered = LocalFloorStore::open(&crash_dir)?;
        assert_eq!(recovered.current_floor(&tenant)?, Some(cp5.clone()));
        assert_eq!(recovered.read_journal()?, expected_journal);
        assert!(recovered.recover_pending()?.is_empty());
        assert!(!crash_dir.join(COMMIT_WAL_FILE).exists());
        // Reopening again after recovery stays clean and consistent.
        let reopened_after = LocalFloorStore::open(&crash_dir)?;
        assert_eq!(reopened_after.current_floor(&tenant)?, Some(cp5.clone()));
        assert_eq!(reopened_after.read_journal()?, expected_journal);
        let _ = fs::remove_dir_all(&crash_dir);
    }

    Ok(())
}

#[test]
fn commit_anchored_advance_and_wal_replay_match_kernel_decision_grid() -> Result<(), LocalStoreError>
{
    let tenant = sample_tenant("0e")?;
    let other_tenant = sample_tenant("0f")?;
    let current_options: [Option<u64>; 4] = [None, Some(1), Some(2), Some(5)];
    // (anchor_epoch, same_digest_as_candidate, same_tenant_as_candidate)
    let anchor_options: [Option<(u64, bool, bool)>; 7] = [
        None,
        Some((1, true, true)),
        Some((4, true, true)),
        Some((5, true, true)),
        Some((5, false, true)),
        Some((6, true, true)),
        Some((5, true, false)),
    ];
    let candidate_epochs: [u64; 7] = [0, 1, 2, 3, 5, 6, 7];

    for current_opt in current_options {
        for anchor_opt in anchor_options {
            for candidate_epoch in candidate_epochs {
                let current_cp = current_opt.map(|e| FloorCheckpoint {
                    tenant_id: tenant.clone(),
                    epoch: e,
                    state_digest: digest(0x10 + (e as u8)),
                });
                let (pending, ack, candidate_cp) =
                    make_pending_and_ack(&tenant, candidate_epoch, 0x80 + (candidate_epoch as u8));
                let anchor_cp =
                    anchor_opt.map(|(a_epoch, same_digest, same_tenant)| FloorCheckpoint {
                        tenant_id: if same_tenant {
                            tenant.clone()
                        } else {
                            other_tenant.clone()
                        },
                        epoch: a_epoch,
                        state_digest: if same_digest {
                            candidate_cp.state_digest
                        } else {
                            digest(0xFE)
                        },
                    });

                let expected =
                    evaluate_trust_floor(current_cp.as_ref(), anchor_cp.as_ref(), &candidate_cp);

                // 1. Live commit agreement with `evaluate_trust_floor`.
                let dir = temp_dir("grid-live");
                let mut store = LocalFloorStore::open(&dir)?;
                if let Some(ref cur) = current_cp {
                    fs::write(
                        dir.join("floors").join(floor_file_name(&tenant)),
                        encode_checkpoint(cur),
                    )?;
                    fs::write(dir.join(FLOORS_JOURNAL_FILE), encode_checkpoint(cur))?;
                }
                if pending.sequence <= current_cp.as_ref().map_or(0, |cur| cur.epoch) {
                    assert!(matches!(
                        store.record_pending_intent(&pending),
                        Err(LocalStoreError::Kernel(
                            KernelError::TrustFloorDowngrade { .. }
                        ))
                    ));
                    // Seed pending directly to verify `commit_anchored_advance` also matches
                    // the kernel decision grid if an older or zero pending intent exists.
                    fs::write(dir.join(PENDING_JOURNAL_FILE), encode_pending(&pending))?;
                } else {
                    store.record_pending_intent(&pending)?;
                }
                let asserted_anchor_opt = anchor_cp.as_ref().map(asserted_anchor).transpose()?;
                let live_res = store.commit_anchored_advance(
                    &pending,
                    &ack,
                    candidate_cp.clone(),
                    asserted_anchor_opt.as_ref(),
                );
                match (&expected, &live_res) {
                    (Ok(_), Ok(())) => {
                        assert_eq!(store.current_floor(&tenant)?, Some(candidate_cp.clone()));
                        assert!(store.recover_pending()?.is_empty());
                        assert!(!dir.join(COMMIT_WAL_FILE).exists());
                    }
                    (Err(exp_err), Err(LocalStoreError::Kernel(act_err))) => {
                        assert_eq!(act_err, exp_err);
                        assert!(!dir.join(COMMIT_WAL_FILE).exists());
                        assert_eq!(store.current_floor(&tenant)?, current_cp);
                    }
                    _ => {
                        return Err(LocalStoreError::InvalidInput(
                            "live commit diverged from kernel trust floor decision",
                        ));
                    }
                }
                let _ = fs::remove_dir_all(&dir);

                // 2. WAL-only restart recovery agreement with `evaluate_trust_floor`.
                let wal_dir = temp_dir("grid-wal");
                let mut wal_store = LocalFloorStore::open(&wal_dir)?;
                if let Some(ref cur) = current_cp {
                    fs::write(
                        wal_dir.join("floors").join(floor_file_name(&tenant)),
                        encode_checkpoint(cur),
                    )?;
                    fs::write(wal_dir.join(FLOORS_JOURNAL_FILE), encode_checkpoint(cur))?;
                }
                if pending.sequence == 0
                    || current_cp
                        .as_ref()
                        .is_some_and(|cur| pending.sequence <= cur.epoch)
                {
                    fs::write(wal_dir.join(PENDING_JOURNAL_FILE), encode_pending(&pending))?;
                } else {
                    wal_store.record_pending_intent(&pending)?;
                }
                fs::write(
                    wal_dir.join(COMMIT_WAL_FILE),
                    encode_wal(&wal_entry(&pending, anchor_cp.as_ref())),
                )?;
                drop(wal_store);

                let replay_res = LocalFloorStore::open(&wal_dir);
                match (&expected, &replay_res) {
                    (Ok(_), Ok(reopened)) => {
                        assert_eq!(reopened.current_floor(&tenant)?, Some(candidate_cp.clone()));
                        assert!(reopened.recover_pending()?.is_empty());
                        assert!(!wal_dir.join(COMMIT_WAL_FILE).exists());
                        assert_eq!(reopened.read_journal()?.last(), Some(&candidate_cp));
                    }
                    (Err(exp_err), Err(LocalStoreError::Kernel(act_err))) => {
                        assert_eq!(act_err, exp_err);
                    }
                    _ => {
                        return Err(LocalStoreError::InvalidInput(
                            "WAL replay diverged from kernel trust floor decision",
                        ));
                    }
                }
                let _ = fs::remove_dir_all(&wal_dir);
            }
        }
    }
    Ok(())
}

#[test]
fn detects_corrupted_records_store_kind_mismatches_and_reclaims_orphan_tmps()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("floor-corrupt");
    let tenant_a = sample_tenant("0a")?;
    let tenant_b = sample_tenant("0b")?;
    let mut store = LocalFloorStore::open(&dir)?;

    // Opening another store kind on the same directory fails closed with StoreKindMismatch.
    assert!(matches!(
        DurableReceiptJournal::open(&dir),
        Err(LocalStoreError::StoreKindMismatch {
            expected: "munio-receipt-journal-v1",
            ..
        })
    ));
    assert!(matches!(
        LocalStagingStore::open(&dir),
        Err(LocalStoreError::StoreKindMismatch {
            expected: "munio-staging-store-v1",
            ..
        })
    ));

    // Only Munio-pattern orphan `.tmp.<confined>.<pid>.<seq>` regular files are reclaimed;
    // unrelated `.tmp.*` files in root are preserved, and unrelated `.tmp.*` files in
    // `floors/` fail closed instead of being silently ignored.
    fs::write(dir.join(".tmp.orphan.42.1"), b"junk")?;
    fs::write(dir.join(".tmp.unrelated"), b"keep")?;
    fs::write(dir.join("floors").join(".tmp.floor.42.2"), b"junk")?;
    let _ = LocalFloorStore::open(&dir)?;
    assert!(!dir.join(".tmp.orphan.42.1").exists());
    assert!(dir.join(".tmp.unrelated").exists());
    assert!(!dir.join("floors").join(".tmp.floor.42.2").exists());
    fs::remove_file(dir.join(".tmp.unrelated"))?;
    fs::write(dir.join("floors").join(".tmp.unrelated"), b"stray")?;
    assert!(matches!(
        LocalFloorStore::open(&dir),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    fs::remove_file(dir.join("floors").join(".tmp.unrelated"))?;

    // Tenant mismatch inside per-tenant floor file is rejected.
    let bad_owner = FloorCheckpoint {
        tenant_id: tenant_b,
        epoch: 1,
        state_digest: digest(0x44),
    };
    let path_a = dir.join("floors").join(floor_file_name(&tenant_a));
    fs::write(&path_a, encode_checkpoint(&bad_owner))?;
    assert!(matches!(
        store.current_floor(&tenant_a),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    fs::remove_file(&path_a)?;

    // Malformed checkpoint and pending/WAL encodings are rejected.
    for bad in [
        "v2|11111111-2222-3333-4444-55555555550a|1|00\n",
        "v1|not-a-uuid|1|00\n",
        "v1|11111111-2222-3333-4444-55555555550a|notanint|00\n",
        "v1|11111111-2222-3333-4444-55555555550a|1|nothex\n",
        "v1|11111111-2222-3333-4444-55555555550a|1|00|extra\n",
        "v1|11111111-2222-3333-4444-55555555550a\n",
    ] {
        assert!(matches!(
            decode_checkpoint(bad),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
    }
    for bad_pending in [
        "pending-v2|11111111-2222-3333-4444-55555555550a|1|1|1|00\n",
        "pending-v1|bad|1|1|1|00\n",
        "pending-v1|11111111-2222-3333-4444-55555555550a|bad|1|1|00\n",
        "pending-v1|11111111-2222-3333-4444-55555555550a|1|bad|1|00\n",
        "pending-v1|11111111-2222-3333-4444-55555555550a|1|1|bad|00\n",
        "pending-v1|11111111-2222-3333-4444-55555555550a|1|1|1|badhex\n",
        "pending-v1|11111111-2222-3333-4444-55555555550a|1|1|1|00|extra\n",
    ] {
        assert!(matches!(
            decode_pending(bad_pending),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
    }
    let valid_hex = digest(0x11).to_hex();
    for bad_wal in [
        String::from("wal-v1|no-newline"),
        String::from("\n"),
        format!("wal-v1|11111111-2222-3333-4444-55555555550a|1|1|1|{valid_hex}\n"),
        format!("wal-v1|11111111-2222-3333-4444-55555555550a|1|1|1|{valid_hex}|extra\n"),
        format!("wal-v3|11111111-2222-3333-4444-55555555550a|1|1|1|{valid_hex}|none\n"),
        format!("wal-v2|11111111-2222-3333-4444-55555555550a|1|1|1|{valid_hex}\n"),
        format!("wal-v2|11111111-2222-3333-4444-55555555550a|1|1|1|{valid_hex}|bogus\n"),
        format!("wal-v2|11111111-2222-3333-4444-55555555550a|1|1|1|{valid_hex}|none|extra\n"),
        format!(
            "wal-v2|11111111-2222-3333-4444-55555555550a|1|1|1|{valid_hex}|anchor|11111111-2222-3333-4444-55555555550a|1\n"
        ),
        format!(
            "wal-v2|11111111-2222-3333-4444-55555555550a|1|1|1|{valid_hex}|anchor|11111111-2222-3333-4444-55555555550a|1|{valid_hex}|extra\n"
        ),
        format!(
            "wal-v2|11111111-2222-3333-4444-55555555550a|1|1|1|{valid_hex}|none\nwal-v2|11111111-2222-3333-4444-55555555550a|1|1|1|{valid_hex}|none\n"
        ),
    ] {
        assert!(matches!(
            decode_wal(&bad_wal),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
    }

    // Blank line in journal is CorruptedRecord; unterminated trailing line is TornJournalTail.
    fs::write(dir.join(FLOORS_JOURNAL_FILE), "\n")?;
    assert!(matches!(
        store.read_journal(),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    let unterminated = format!("v1|{}|1|{}", tenant_a.as_str(), digest(0x44).to_hex());
    fs::write(dir.join(FLOORS_JOURNAL_FILE), &unterminated)?;
    assert!(matches!(
        store.read_journal(),
        Err(LocalStoreError::TornJournalTail(_))
    ));
    fs::write(dir.join(FLOORS_JOURNAL_FILE), "")?;
    assert!(store.read_journal()?.is_empty());

    // Pending journal blank line / torn tail fail closed.
    fs::write(dir.join(PENDING_JOURNAL_FILE), "\n")?;
    assert!(matches!(
        store.recover_pending(),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    fs::write(dir.join(PENDING_JOURNAL_FILE), "pending-v1|partial")?;
    assert!(matches!(
        store.recover_pending(),
        Err(LocalStoreError::TornJournalTail(_))
    ));
    fs::write(dir.join(PENDING_JOURNAL_FILE), "")?;

    // Divergent active floor vs commit.wal fails closed on recovery.
    let (p_wal, _, _) = make_pending_and_ack(&tenant_a, 1, 0x11);
    let divergent = FloorCheckpoint {
        tenant_id: tenant_a.clone(),
        epoch: 1,
        state_digest: digest(0xEE),
    };
    fs::write(&path_a, encode_checkpoint(&divergent))?;
    fs::write(dir.join(FLOORS_JOURNAL_FILE), encode_checkpoint(&divergent))?;
    fs::write(
        dir.join(COMMIT_WAL_FILE),
        encode_wal(&wal_entry(&p_wal, None)),
    )?;
    assert!(matches!(
        LocalFloorStore::open(&dir),
        Err(LocalStoreError::Kernel(_))
    ));
    fs::remove_file(dir.join(COMMIT_WAL_FILE))?;
    fs::remove_file(&path_a)?;
    fs::write(dir.join(FLOORS_JOURNAL_FILE), "")?;

    // Divergent journal entry vs commit.wal fails closed on recovery before mutating active floor.
    fs::write(dir.join(FLOORS_JOURNAL_FILE), encode_checkpoint(&divergent))?;
    fs::write(
        dir.join(COMMIT_WAL_FILE),
        encode_wal(&wal_entry(&p_wal, None)),
    )?;
    assert!(matches!(
        LocalFloorStore::open(&dir),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    fs::remove_file(dir.join(COMMIT_WAL_FILE))?;
    assert!(!path_a.exists());
    fs::write(dir.join(FLOORS_JOURNAL_FILE), "")?;

    // Unterminated floor file fails closed.
    let encoded_a = encode_checkpoint(&divergent);
    fs::write(&path_a, encoded_a.strip_suffix('\n').unwrap_or(&encoded_a))?;
    assert!(matches!(
        store.current_floor(&tenant_a),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    fs::remove_file(&path_a)?;

    // Non-regular journal target fails preflight before mutating active floor.
    let (p_a, ack_a, cp_a) = make_pending_and_ack(&tenant_a, 1, 0x66);
    store.record_pending_intent(&p_a)?;
    let journal_dir = dir.join(FLOORS_JOURNAL_FILE);
    let _ = fs::remove_file(&journal_dir);
    fs::create_dir_all(&journal_dir)?;
    assert!(matches!(
        store.commit_anchored_advance(&p_a, &ack_a, cp_a, None),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        store.current_floor(&tenant_a),
        Err(LocalStoreError::InvalidInput(_))
    ));
    fs::remove_dir(&journal_dir)?;
    assert_eq!(store.current_floor(&tenant_a)?, None);

    // Lock contention is surfaced cleanly.
    let _held = ExclusiveDirLock::acquire(&dir)?;
    assert!(matches!(
        store.record_pending_intent(&p_a),
        Err(LocalStoreError::LockContended)
    ));
    assert!(matches!(
        store.current_floor(&tenant_a),
        Err(LocalStoreError::LockContended)
    ));

    drop(_held);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
#[ignore = "subprocess helper"]
fn os_lock_holder_helper_for_subprocess_crash_recovery() -> Result<(), LocalStoreError> {
    let lock_dir = std::env::var("MUNIO_TEST_LOCK_HOLDER_DIR")
        .map_err(|_| LocalStoreError::InvalidInput("missing lock holder dir env"))?;
    let _guard = ExclusiveDirLock::acquire(Path::new(&lock_dir))?;
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(b"LOCKED\n")?;
    stdout.flush()?;
    // Hold lock until parent terminates this child abruptly (simulating SIGKILL / crash).
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    Ok(())
}

#[test]
fn os_exclusive_lock_releases_automatically_after_abrupt_process_termination()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("lock-crash-recovery");
    let profraw_dir = temp_dir("lock-crash-recovery-profraw");
    crate::staging::test_create_dir_all_owner_only(&dir)?;
    crate::staging::test_create_dir_all_owner_only(&profraw_dir)?;

    let exe = std::env::current_exe()?;
    let mut cmd = Command::new(exe);
    cmd.args([
        "--ignored",
        "--exact",
        "floor_store::tests::os_lock_holder_helper_for_subprocess_crash_recovery",
        "--nocapture",
    ])
    .env("MUNIO_TEST_LOCK_HOLDER_DIR", &dir)
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());
    // Isolate abruptly-killed child LLVM coverage files outside `CARGO_LLVM_COV_TARGET_DIR` so
    // `SIGKILL` cannot leave a truncated `.profraw` artifact in the workspace coverage directory.
    if std::env::var_os("LLVM_PROFILE_FILE").is_some() {
        cmd.env(
            "LLVM_PROFILE_FILE",
            profraw_dir.join("killed-child-%p.profraw"),
        );
    }
    let mut child = cmd.spawn()?;

    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(LocalStoreError::InvalidInput("missing child stdout"));
    };
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            let _ = child.kill();
            let _ = child.wait();
            return Err(LocalStoreError::InvalidInput(
                "child exited before acquiring lock",
            ));
        }
        if line.trim() == "LOCKED" {
            break;
        }
    }

    // While child holds the OS lock, parent acquisition MUST fail with LockContended.
    assert!(matches!(
        ExclusiveDirLock::acquire(&dir),
        Err(LocalStoreError::LockContended)
    ));

    // Abruptly kill the child (Drop never runs); OS kernel releases the lock immediately.
    child.kill()?;
    let _ = child.wait()?;

    let reacquired = ExclusiveDirLock::acquire(&dir)?;
    drop(reacquired);
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&profraw_dir);
    Ok(())
}

#[test]
#[ignore = "subprocess helper"]
fn torn_quarantine_collision_helper_for_fresh_process() -> Result<(), LocalStoreError> {
    let store_dir = std::env::var("MUNIO_TEST_QUARANTINE_COLLISION_DIR")
        .map_err(|_| LocalStoreError::InvalidInput("missing quarantine collision dir env"))?;
    let dir = Path::new(&store_dir);
    let pid = std::process::id();
    let sentinel_path = dir.join(format!("floors.journal.torn.{pid}.0"));
    fs::write(&sentinel_path, b"prior-quarantine-sentinel")?;
    let repair = LocalFloorStore::repair_torn_journal_tail(dir)?;
    assert_eq!(
        repair.floors_torn_bytes.as_deref(),
        Some(b"v1|partial-tail-bytes".as_slice())
    );
    assert_eq!(fs::read(&sentinel_path)?, b"prior-quarantine-sentinel");
    let next_path = dir.join(format!("floors.journal.torn.{pid}.1"));
    assert_eq!(fs::read(&next_path)?, b"v1|partial-tail-bytes");
    Ok(())
}

#[test]
fn public_repair_preserves_existing_quarantine_file_on_pid_seq_collision()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("public-quarantine-collision");
    let _store = LocalFloorStore::open(&dir)?;
    append_line_and_sync(&dir.join(FLOORS_JOURNAL_FILE), "v1|partial-tail-bytes")?;

    let exe = std::env::current_exe()?;
    let status = Command::new(exe)
        .args([
            "--ignored",
            "--exact",
            "floor_store::tests::torn_quarantine_collision_helper_for_fresh_process",
        ])
        .env("MUNIO_TEST_QUARANTINE_COLLISION_DIR", &dir)
        .status()?;
    assert!(status.success());

    let reopened = LocalFloorStore::open(&dir)?;
    assert!(reopened.read_journal()?.is_empty());
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn fault_injection_durability_barriers_for_pending_intents_and_wal_recovery()
-> Result<(), LocalStoreError> {
    let _guard = fault_injection::arm();
    let dir = temp_dir("floor-fault-durability");
    let tenant = sample_tenant("f1")?;
    let mut store = LocalFloorStore::open(&dir)?;
    let (p1, ack1, cp1) = make_pending_and_ack(&tenant, 1, 0x11);
    let (p2, _, _) = make_pending_and_ack(&tenant, 2, 0x22);

    // 1. File-sync failure on `record_pending_intent`: bytes are visible on disk, but
    //    same-handle retry MUST NOT treat visible bytes as durable until file + dir sync pass.
    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        store.record_pending_intent(&p1),
        Err(LocalStoreError::AppendSyncUncertain {
            stage: "file_sync",
            ..
        })
    ));
    assert!(dir.join(PENDING_JOURNAL_FILE).exists());

    // Same-handle retry with a directory-sync failure still fails closed.
    fault_injection::fail_next_dir_syncs(1);
    assert!(matches!(
        store.record_pending_intent(&p1),
        Err(LocalStoreError::PostRenameSyncUncertain { .. })
    ));

    // Same-handle retry once I/O recovers performs a validated atomic rewrite + file & dir sync.
    fault_injection::reset_counts();
    store.record_pending_intent(&p1)?;
    assert!(fault_injection::file_sync_successes() >= 1);
    assert!(fault_injection::dir_sync_successes() >= 1);

    // 2. Reopen handle after file-sync failure on `p2`: fresh handle has unverified durability
    //    and MUST establish file + dir sync before acknowledging `p2`.
    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        store.record_pending_intent(&p2),
        Err(LocalStoreError::AppendSyncUncertain {
            stage: "file_sync",
            ..
        })
    ));
    let mut reopened = LocalFloorStore::open(&dir)?;
    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        reopened.record_pending_intent(&p2),
        Err(LocalStoreError::Io(_))
    ));
    fault_injection::reset_counts();
    reopened.record_pending_intent(&p2)?;
    assert!(fault_injection::file_sync_successes() >= 1);
    assert!(fault_injection::dir_sync_successes() >= 1);

    // Verified duplicate on the same handle takes the fast path without rewriting or syncing.
    fault_injection::reset_counts();
    reopened.record_pending_intent(&p2)?;
    assert_eq!(fault_injection::file_sync_successes(), 0);

    // External atomic replacement of `pending.journal` (same length, new inode) preserves
    // idempotent duplicate handling on all platforms: on Unix `(dev, ino)` handle durability is
    // invalidated (forcing a durable rewrite on duplicate hit), whereas on non-Unix targets
    // without pure-std inode identity, identical bytes retain the verified content fingerprint
    // without rewriting or syncing.
    let pending_bytes = fs::read(dir.join(PENDING_JOURNAL_FILE))?;
    let swap_path = dir.join(".swap-pending");
    fs::write(&swap_path, &pending_bytes)?;
    fs::rename(&swap_path, dir.join(PENDING_JOURNAL_FILE))?;
    fault_injection::reset_counts();
    reopened.record_pending_intent(&p2)?;
    #[cfg(unix)]
    assert!(fault_injection::file_sync_successes() >= 1);
    #[cfg(not(unix))]
    assert_eq!(fault_injection::file_sync_successes(), 0);

    // External append to `pending.journal` (same inode, larger length) invalidates handle
    // durability and forces a durable rewrite on duplicate hit for `p2`.
    let (p3_ext, _, _) = make_pending_and_ack(&tenant, 3, 0x33);
    let mut pending_file = fs::OpenOptions::new()
        .append(true)
        .open(dir.join(PENDING_JOURNAL_FILE))?;
    use std::io::Write;
    pending_file.write_all(encode_pending(&p3_ext).as_bytes())?;
    drop(pending_file);
    fault_injection::reset_counts();
    reopened.record_pending_intent(&p2)?;
    assert!(fault_injection::file_sync_successes() >= 1);

    // Failed new append clears prior durability verification so `recover_pending` and
    // duplicate `record_pending_intent` both fail closed on ongoing sync errors and re-sync
    // durably once I/O recovers instead of trusting stale cached durability.
    let (p4_fail, _, _) = make_pending_and_ack(&tenant, 4, 0x44);
    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        reopened.record_pending_intent(&p4_fail),
        Err(LocalStoreError::AppendSyncUncertain {
            stage: "file_sync",
            ..
        })
    ));
    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        reopened.recover_pending(),
        Err(LocalStoreError::Io(_))
    ));
    fault_injection::fail_next_dir_syncs(1);
    assert!(matches!(
        reopened.recover_pending(),
        Err(LocalStoreError::PostRenameSyncUncertain { .. })
    ));
    fault_injection::reset_counts();
    let recovered_intents = reopened.recover_pending()?;
    assert_eq!(recovered_intents.len(), 4);
    assert!(fault_injection::file_sync_successes() >= 1);
    assert!(fault_injection::dir_sync_successes() >= 1);

    // Once verified durable on this handle, subsequent `recover_pending` takes the fast path.
    fault_injection::reset_counts();
    assert_eq!(reopened.recover_pending()?.len(), 4);
    assert_eq!(fault_injection::file_sync_successes(), 0);

    // Another failed append invalidates durability again before a duplicate `record_pending_intent`.
    let (p5_fail, _, _) = make_pending_and_ack(&tenant, 5, 0x55);
    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        reopened.record_pending_intent(&p5_fail),
        Err(LocalStoreError::AppendSyncUncertain {
            stage: "file_sync",
            ..
        })
    ));
    fault_injection::reset_counts();
    reopened.record_pending_intent(&p2)?;
    assert!(fault_injection::file_sync_successes() >= 1);

    // Remove `p3_ext` and `p4_fail` so `pending.journal` returns to `[p1, p2]` for WAL test.
    fs::write(
        dir.join(PENDING_JOURNAL_FILE),
        format!("{}{}", encode_pending(&p1), encode_pending(&p2)),
    )?;

    // 3. WAL recovery when active floor AND `floors.journal` bytes ALREADY match on disk:
    //    must unconditionally sync active floor, `floors/`, `floors.journal`, and compacted
    //    `pending.journal`, keeping `commit.wal` on any file-sync or directory-sync error.
    fs::write(
        dir.join("floors").join(floor_file_name(&tenant)),
        encode_checkpoint(&cp1),
    )?;
    fs::write(dir.join(FLOORS_JOURNAL_FILE), encode_checkpoint(&cp1))?;
    fs::write(
        dir.join(COMMIT_WAL_FILE),
        encode_wal(&wal_entry(&p1, Some(&cp1))),
    )?;

    // Fail file sync during WAL replay (active floor rewrite) -> WAL must stay on disk.
    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        LocalFloorStore::open(&dir),
        Err(LocalStoreError::Io(_))
    ));
    assert!(dir.join(COMMIT_WAL_FILE).exists());

    // Fail directory sync during WAL replay -> WAL must stay on disk.
    fault_injection::fail_next_dir_syncs(1);
    assert!(matches!(
        LocalFloorStore::open(&dir),
        Err(LocalStoreError::Io(_))
    ));
    assert!(dir.join(COMMIT_WAL_FILE).exists());

    // Succeeding replay performs file syncs (floor + floors.journal + pending.journal) and
    // directory syncs (`floors/`, `floors.journal` dir, `pending.journal` dir, WAL unlink dir).
    fault_injection::reset_counts();
    let recovered = LocalFloorStore::open(&dir)?;
    assert!(fault_injection::file_sync_successes() >= 3);
    assert!(fault_injection::dir_sync_successes() >= 4);
    assert!(!dir.join(COMMIT_WAL_FILE).exists());
    assert_eq!(recovered.current_floor(&tenant)?, Some(cp1.clone()));
    assert_eq!(recovered.read_journal()?, vec![cp1.clone()]);
    // `p1` was compacted while `p2` (sequence 2 > epoch 1) remains pending.
    assert_eq!(recovered.recover_pending()?, vec![p2]);

    // Ensure normal commit on a clean store also still works cleanly.
    let mut clean = LocalFloorStore::open(&dir)?;
    assert!(matches!(
        clean.commit_anchored_advance(&p1, &ack1, checkpoint_from_pending(&p1), None),
        Err(LocalStoreError::PendingIntentRequired)
    ));

    // Direct WAL replay when `pending.journal` does not exist must not materialize an empty
    // `pending.journal` file.
    let no_pending_dir = temp_dir("wal-replay-no-pending");
    let _init = LocalFloorStore::open(&no_pending_dir)?;
    fs::write(
        no_pending_dir.join(COMMIT_WAL_FILE),
        encode_wal(&wal_entry(&p1, Some(&cp1))),
    )?;
    let replayed = LocalFloorStore::open(&no_pending_dir)?;
    assert_eq!(replayed.current_floor(&tenant)?, Some(cp1));
    assert!(!no_pending_dir.join(PENDING_JOURNAL_FILE).exists());
    let _ = fs::remove_dir_all(&no_pending_dir);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn tenant_wide_sequences_interleave_across_roles_and_reject_stale_or_conflicting_intents()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("tenant-wide-roles");
    let tenant = sample_tenant("f3")?;
    let mut store = LocalFloorStore::open(&dir)?;

    let make_role = |trust_root_id: u64, role_id: u64, seq: u64, byte: u8| {
        let d = digest(byte);
        let pending = PendingAdvance {
            tenant_id: tenant.clone(),
            trust_root_id,
            role_id,
            sequence: seq,
            checkpoint_digest: d,
        };
        let ack = AnchorAckState::asserted_verified(AnchorAckRecord::asserted_verified(
            tenant.clone(),
            trust_root_id,
            role_id,
            seq,
            d,
        ));
        let cp = FloorCheckpoint {
            tenant_id: tenant.clone(),
            epoch: seq,
            state_digest: d,
        };
        (pending, ack, cp)
    };

    // Interleave commits from role 1 (seq 1), role 2 (seq 2), role 1 (seq 3).
    let (r1_s1, a1_s1, cp1) = make_role(1, 1, 1, 0x11);
    store.record_pending_intent(&r1_s1)?;
    store.commit_anchored_advance(&r1_s1, &a1_s1, cp1.clone(), Some(&asserted_anchor(&cp1)?))?;

    // Role 2 cannot record sequence <= current tenant floor (1).
    let (r2_stale, _, _) = make_role(1, 2, 1, 0x12);
    assert!(matches!(
        store.record_pending_intent(&r2_stale),
        Err(LocalStoreError::Kernel(KernelError::TrustFloorDowngrade {
            current: 1,
            candidate: 1
        }))
    ));

    let (r2_s2, a2_s2, cp2) = make_role(1, 2, 2, 0x22);
    store.record_pending_intent(&r2_s2)?;
    // Role 1 cannot record a conflicting intent at the same tenant sequence (2).
    let (r1_conflict_s2, _, _) = make_role(1, 1, 2, 0x22);
    assert!(matches!(
        store.record_pending_intent(&r1_conflict_s2),
        Err(LocalStoreError::InvalidInput(_))
    ));
    store.commit_anchored_advance(&r2_s2, &a2_s2, cp2.clone(), Some(&asserted_anchor(&cp2)?))?;

    let (r1_s3, a1_s3, cp3) = make_role(2, 1, 3, 0x33);
    store.record_pending_intent(&r1_s3)?;
    store.commit_anchored_advance(&r1_s3, &a1_s3, cp3.clone(), Some(&asserted_anchor(&cp3)?))?;

    assert_eq!(store.current_floor(&tenant)?, Some(cp3.clone()));
    assert_eq!(store.read_journal()?, vec![cp1, cp2, cp3]);
    assert!(store.recover_pending()?.is_empty());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn floor_journal_compaction_and_pending_purge_recover_at_capacity() -> Result<(), LocalStoreError> {
    let dir = temp_dir("floor-compaction-cap");
    let tenant = sample_tenant("f4")?;
    let (p1, ack1, cp1) = make_pending_and_ack(&tenant, 1, 0x11);
    let (p2, ack2, cp2) = make_pending_and_ack(&tenant, 2, 0x22);
    let (p3, ack3, cp3) = make_pending_and_ack(&tenant, 3, 0x33);

    // Size `max_bytes` to hold exactly 2 floor journal records (and 3 pending lines).
    let floor_line_len = encode_checkpoint(&cp1).len() as u64;
    let pending_line_len = encode_pending(&p1).len() as u64;
    let max_bytes = (floor_line_len * 2).max(pending_line_len * 2);
    let mut store = LocalFloorStore::open_with_max_bytes(&dir, max_bytes)?;

    // Compaction on an empty store is a clean no-op.
    assert_eq!(
        store.compact_floor_journal()?,
        FloorJournalCompaction {
            archived_generation: None,
            previous_entries: 0,
            retained_entries: 0,
        }
    );

    store.record_pending_intent(&p1)?;
    store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?))?;
    store.record_pending_intent(&p2)?;
    store.commit_anchored_advance(&p2, &ack2, cp2.clone(), Some(&asserted_anchor(&cp2)?))?;

    // `floors.journal` is now at exact capacity (2 lines with 1 reclaimable historical line);
    // committing epoch 3 automatically compacts `floors.journal` into `floors.journal.gen.00000001`
    // (archiving `[cp1, cp2]`, retaining `[cp2]`) and commits `cp3` cleanly.
    store.record_pending_intent(&p3)?;
    store.commit_anchored_advance(&p3, &ack3, cp3.clone(), Some(&asserted_anchor(&cp3)?))?;
    let archived = fs::read_to_string(dir.join("floors.journal.gen.00000001"))?;
    assert_eq!(
        parse_floor_journal_lines(&archived)?,
        vec![cp1, cp2.clone()]
    );
    assert_eq!(store.current_floor(&tenant)?, Some(cp3.clone()));
    assert_eq!(store.read_journal()?, vec![cp2, cp3.clone()]);

    // Explicit `compact_floor_journal()` archives `[cp2, cp3]` into gen 2 and retains `[cp3]`.
    let compaction = store.compact_floor_journal()?;
    assert_eq!(
        compaction,
        FloorJournalCompaction {
            archived_generation: Some(String::from("floors.journal.gen.00000002")),
            previous_entries: 2,
            retained_entries: 1,
        }
    );
    assert_eq!(store.read_journal()?, vec![cp3]);

    // Pending journal superseded purge: fill pending capacity with abandoned seq 4 + seq 5,
    // commit seq 5 (with external anchor at 5), and verify BOTH seq 4 and seq 5 are purged so
    // new intents at seq 6 can be recorded without exhausting capacity.
    let (p4_abandoned, _, _) = make_pending_and_ack(&tenant, 4, 0x44);
    let (p5, ack5, cp5) = make_pending_and_ack(&tenant, 5, 0x55);
    let (p6, _, _) = make_pending_and_ack(&tenant, 6, 0x66);
    store.record_pending_intent(&p4_abandoned)?;
    store.record_pending_intent(&p5)?;
    assert!(matches!(
        store.record_pending_intent(&p6),
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    store.commit_anchored_advance(&p5, &ack5, cp5.clone(), Some(&asserted_anchor(&cp5)?))?;
    assert!(store.recover_pending()?.is_empty());
    // Capacity reclaimed in `pending.journal`: recording seq 6 now succeeds.
    store.record_pending_intent(&p6)?;
    assert_eq!(store.recover_pending()?, vec![p6]);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn commit_anchored_advance_freshness_policy_for_some_and_none_anchor() -> Result<(), LocalStoreError>
{
    let dir = temp_dir("anchor-freshness-policy");
    let tenant = sample_tenant("f5")?;
    let mut store = LocalFloorStore::open(&dir)?;

    let (p1, ack1, cp1) = make_pending_and_ack(&tenant, 1, 0x11);
    store.record_pending_intent(&p1)?;

    // With `anchor: Some(ahead)`, a stale verified ack is rejected with `AnchorEpochAhead`.
    let newer_external_anchor = FloorCheckpoint {
        tenant_id: tenant.clone(),
        epoch: 4,
        state_digest: digest(0x44),
    };
    assert!(matches!(
        store.commit_anchored_advance(
            &p1,
            &ack1,
            cp1.clone(),
            Some(&asserted_anchor(&newer_external_anchor)?)
        ),
        Err(LocalStoreError::Kernel(KernelError::AnchorEpochAhead {
            anchor: 4,
            candidate: 1
        }))
    ));
    // With `anchor: Some(mismatched_digest)`, a verified ack is rejected with `AnchorDigestMismatch`.
    let mismatched_anchor = FloorCheckpoint {
        tenant_id: tenant.clone(),
        epoch: 1,
        state_digest: digest(0xFF),
    };
    assert!(matches!(
        store.commit_anchored_advance(
            &p1,
            &ack1,
            cp1.clone(),
            Some(&asserted_anchor(&mismatched_anchor)?)
        ),
        Err(LocalStoreError::Kernel(KernelError::AnchorDigestMismatch))
    ));
    // With `anchor: None`, external latest-checkpoint comparison is omitted, while verified
    // `ack` validation and local monotonic succession remain strictly enforced.
    assert!(matches!(
        store.commit_anchored_advance(&p1, &AnchorAckState::absent(), cp1.clone(), None),
        Err(LocalStoreError::AnchorNotCommitted(AdvanceOutcome::Pending))
    ));
    store.commit_anchored_advance(&p1, &ack1, cp1.clone(), None)?;
    assert_eq!(store.current_floor(&tenant)?, Some(cp1));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn repair_corrupt_wal_quarantines_undecodable_wal_only_when_state_consistent()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("repair-corrupt-wal");
    let tenant = sample_tenant("f6")?;
    let mut store = LocalFloorStore::open(&dir)?;
    let (p1, ack1, cp1) = make_pending_and_ack(&tenant, 1, 0x11);
    store.record_pending_intent(&p1)?;
    store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?))?;
    let (p2, ack2, cp2) = make_pending_and_ack(&tenant, 2, 0x22);
    store.record_pending_intent(&p2)?;
    store.commit_anchored_advance(&p2, &ack2, cp2.clone(), Some(&asserted_anchor(&cp2)?))?;

    // Fresh store with absent `floors/` directory: corrupt WAL quarantines cleanly.
    let fresh_dir = temp_dir("repair-corrupt-wal-fresh");
    let _fresh = LocalFloorStore::open(&fresh_dir)?;
    fs::remove_dir(fresh_dir.join("floors"))?;
    assert!(!fresh_dir.join("floors").exists());
    fs::write(fresh_dir.join(COMMIT_WAL_FILE), b"bad-wal-bytes")?;
    assert_eq!(
        LocalFloorStore::repair_corrupt_wal(&fresh_dir)?.as_deref(),
        Some(b"bad-wal-bytes".as_slice())
    );
    let _ = fs::remove_dir_all(&fresh_dir);

    // No WAL -> returns Ok(None).
    assert_eq!(LocalFloorStore::repair_corrupt_wal(&dir)?, None);

    // Decodable WAL -> fails closed with InvalidInput and leaves WAL intact.
    let (p3, _, cp3) = make_pending_and_ack(&tenant, 3, 0x33);
    let valid_wal = encode_wal(&wal_entry(&p3, Some(&cp3)));
    fs::write(dir.join(COMMIT_WAL_FILE), &valid_wal)?;
    assert!(matches!(
        LocalFloorStore::repair_corrupt_wal(&dir),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(dir.join(COMMIT_WAL_FILE).exists());

    // Undecodable WAL with inconsistent active floor vs `floors.journal` fails closed without
    // removing `commit.wal`.
    let corrupt_wal = b"wal-v2|corrupted-truncated-bytes";
    fs::write(dir.join(COMMIT_WAL_FILE), corrupt_wal)?;
    fs::write(
        dir.join("floors").join(floor_file_name(&tenant)),
        encode_checkpoint(&cp3),
    )?;
    assert!(matches!(
        LocalFloorStore::repair_corrupt_wal(&dir),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    assert!(dir.join(COMMIT_WAL_FILE).exists());

    // Restore active floor to `cp2` (epoch 2). Conflicting duplicate of historical epoch 1 in
    // `floors.journal` (below active epoch 2) fails closed without removing WAL.
    fs::write(
        dir.join("floors").join(floor_file_name(&tenant)),
        encode_checkpoint(&cp2),
    )?;
    let cp1_conflict = FloorCheckpoint {
        tenant_id: tenant.clone(),
        epoch: 1,
        state_digest: digest(0xFE),
    };
    let orig_journal = fs::read_to_string(dir.join(FLOORS_JOURNAL_FILE))?;
    fs::write(
        dir.join(FLOORS_JOURNAL_FILE),
        format!(
            "{}{}{}",
            encode_checkpoint(&cp1),
            encode_checkpoint(&cp1_conflict),
            encode_checkpoint(&cp2),
        ),
    )?;
    assert!(matches!(
        LocalFloorStore::repair_corrupt_wal(&dir),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    assert!(dir.join(COMMIT_WAL_FILE).exists());

    // Non-monotonic epoch regression (`[cp1, cp2, cp1]`) also fails closed without removing WAL.
    fs::write(
        dir.join(FLOORS_JOURNAL_FILE),
        format!("{orig_journal}{}", encode_checkpoint(&cp1)),
    )?;
    assert!(matches!(
        LocalFloorStore::repair_corrupt_wal(&dir),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    assert!(dir.join(COMMIT_WAL_FILE).exists());

    // Idempotent duplicate of identical historical epoch (`[cp1, cp1, cp2]`) is consistent and
    // allows quarantine.
    fs::write(
        dir.join(FLOORS_JOURNAL_FILE),
        format!(
            "{}{}{}",
            encode_checkpoint(&cp1),
            encode_checkpoint(&cp1),
            encode_checkpoint(&cp2),
        ),
    )?;
    assert!(matches!(
        LocalFloorStore::open(&dir),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    let quarantined = LocalFloorStore::repair_corrupt_wal(&dir)?;
    assert_eq!(quarantined.as_deref(), Some(corrupt_wal.as_slice()));
    assert!(!dir.join(COMMIT_WAL_FILE).exists());
    // Restore canonical `[cp1, cp2]` journal for final assertion.
    fs::write(dir.join(FLOORS_JOURNAL_FILE), &orig_journal)?;

    // Verify quarantine evidence file exists and matches exact corrupt bytes.
    let mut found = false;
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with("commit.wal.corrupt.")
        {
            assert_eq!(fs::read(entry.path())?, corrupt_wal);
            found = true;
        }
    }
    assert!(found);

    let reopened = LocalFloorStore::open(&dir)?;
    assert_eq!(reopened.current_floor(&tenant)?, Some(cp2.clone()));
    assert_eq!(reopened.read_journal()?, vec![cp1, cp2]);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn floor_and_journal_cross_check_blocks_rollback_deletion_and_tampering()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("floor-journal-cross-check");
    let tenant_a = sample_tenant("a1")?;
    let tenant_b = sample_tenant("b2")?;
    let mut store = LocalFloorStore::open(&dir)?;

    let (p1, ack1, cp1) = make_pending_and_ack(&tenant_a, 1, 0x11);
    store.record_pending_intent(&p1)?;
    store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?))?;
    let (p2, ack2, cp2) = make_pending_and_ack(&tenant_a, 2, 0x22);
    store.record_pending_intent(&p2)?;
    store.commit_anchored_advance(&p2, &ack2, cp2.clone(), Some(&asserted_anchor(&cp2)?))?;

    let floor_a_path = dir.join("floors").join(floor_file_name(&tenant_a));
    let (p3, ack3, cp3) = make_pending_and_ack(&tenant_a, 3, 0x33);
    let (p1_replay, _, _) = make_pending_and_ack(&tenant_a, 1, 0x99);

    // 1. Deleting `floors/<tenant>.floor` while `floors.journal` records epoch 2 MUST fail
    //    closed everywhere instead of resetting the floor to `None`.
    fs::remove_file(&floor_a_path)?;
    assert!(matches!(
        LocalFloorStore::open(&dir),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    assert!(matches!(
        store.current_floor(&tenant_a),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    assert!(matches!(
        store.read_journal(),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    assert!(matches!(
        store.record_pending_intent(&p1_replay),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    assert!(matches!(
        store.record_pending_intent(&p3),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    assert!(matches!(
        store.commit_anchored_advance(&p3, &ack3, cp3.clone(), Some(&asserted_anchor(&cp3)?)),
        Err(LocalStoreError::CorruptedRecord(_))
    ));

    // 2. Rewinding `floors/<tenant>.floor` back to epoch 1 while `floors.journal` records
    //    epoch 2 MUST fail closed everywhere with the rollback diagnostic.
    fs::write(&floor_a_path, encode_checkpoint(&cp1))?;
    assert!(matches!(
        LocalFloorStore::open(&dir),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    assert!(matches!(
        store.current_floor(&tenant_a),
        Err(LocalStoreError::CorruptedRecord(
            "floor journal epoch exceeds active floor file"
        ))
    ));
    assert!(matches!(
        store.read_journal(),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    assert!(matches!(
        store.record_pending_intent(&p2),
        Err(LocalStoreError::CorruptedRecord(
            "floor journal epoch exceeds active floor file"
        ))
    ));

    // 3. Tampering `floors/<tenant>.floor` digest at epoch 2 MUST fail closed everywhere with
    //    the digest-divergence diagnostic.
    let cp2_tampered = FloorCheckpoint {
        tenant_id: tenant_a.clone(),
        epoch: 2,
        state_digest: digest(0xFE),
    };
    fs::write(&floor_a_path, encode_checkpoint(&cp2_tampered))?;
    assert!(matches!(
        LocalFloorStore::open(&dir),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    assert!(matches!(
        store.current_floor(&tenant_a),
        Err(LocalStoreError::CorruptedRecord(
            "floor journal digest diverges from active floor file"
        ))
    ));
    assert!(matches!(
        store.read_journal(),
        Err(LocalStoreError::CorruptedRecord(_))
    ));

    // 3b. Advancing `floors/<tenant>.floor` ahead of `floors.journal` (epoch 3 vs journal
    //     epoch 2) MUST fail closed with the active-ahead diagnostic.
    fs::write(&floor_a_path, encode_checkpoint(&cp3))?;
    assert!(matches!(
        store.current_floor(&tenant_a),
        Err(LocalStoreError::CorruptedRecord(
            "active floor file does not match latest floor journal entry"
        ))
    ));

    // Restore `floors/<tenant_a>.floor` to canonical `cp2`.
    fs::write(&floor_a_path, encode_checkpoint(&cp2))?;

    // 4. Planting an orphan `floors/<tenant_b>.floor` missing from `floors.journal` MUST fail
    //    closed on `open`, `current_floor`, and `read_journal`.
    let (_, _, cp_b1) = make_pending_and_ack(&tenant_b, 1, 0xB1);
    let floor_b_path = dir.join("floors").join(floor_file_name(&tenant_b));
    fs::write(&floor_b_path, encode_checkpoint(&cp_b1))?;
    assert!(matches!(
        LocalFloorStore::open(&dir),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    assert!(matches!(
        store.current_floor(&tenant_b),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    assert!(matches!(
        store.read_journal(),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    fs::remove_file(&floor_b_path)?;

    // 5. Non-monotonic `floors.journal` (`[cp1, cp2, cp1]`) fails closed on `open`,
    //    `current_floor`, and `read_journal`.
    let orig_journal = fs::read_to_string(dir.join(FLOORS_JOURNAL_FILE))?;
    fs::write(
        dir.join(FLOORS_JOURNAL_FILE),
        format!("{orig_journal}{}", encode_checkpoint(&cp1)),
    )?;
    assert!(matches!(
        LocalFloorStore::open(&dir),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    assert!(matches!(
        store.current_floor(&tenant_a),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    assert!(matches!(
        store.read_journal(),
        Err(LocalStoreError::CorruptedRecord(_))
    ));

    // 5b. Duplicate equal-epoch journal entry with identical digest is accepted idempotently,
    //     while a duplicate equal-epoch entry with a conflicting digest fails closed.
    fs::write(
        dir.join(FLOORS_JOURNAL_FILE),
        format!("{orig_journal}{}", encode_checkpoint(&cp2)),
    )?;
    assert_eq!(store.current_floor(&tenant_a)?, Some(cp2.clone()));

    fs::write(
        dir.join(FLOORS_JOURNAL_FILE),
        format!("{orig_journal}{}", encode_checkpoint(&cp2_tampered)),
    )?;
    assert!(matches!(
        store.current_floor(&tenant_a),
        Err(LocalStoreError::CorruptedRecord(
            "conflicting floor journal entries for same tenant epoch"
        ))
    ));

    // Restore canonical journal and verify normal operation and epoch 3 advance succeed.
    fs::write(dir.join(FLOORS_JOURNAL_FILE), &orig_journal)?;
    let mut reopened = LocalFloorStore::open(&dir)?;
    assert_eq!(reopened.current_floor(&tenant_a)?, Some(cp2.clone()));
    assert_eq!(reopened.read_journal()?, vec![cp1, cp2]);
    reopened.record_pending_intent(&p3)?;
    reopened.commit_anchored_advance(&p3, &ack3, cp3.clone(), Some(&asserted_anchor(&cp3)?))?;
    assert_eq!(reopened.current_floor(&tenant_a)?, Some(cp3));

    // 6. A failed subsequent pending write invalidates cached durability so `recover_pending`
    //    must re-establish durability on disk rather than relying on the stale verified cache.
    let line_len = encode_pending(&p3).len() as u64;
    let bound_dir = temp_dir("pending-invalidate-on-err");
    let mut bounded = LocalFloorStore::open_with_max_bytes(&bound_dir, line_len + 8)?;
    let (pb1, _, _) = make_pending_and_ack(&tenant_b, 1, 0xA1);
    let (pb2, _, _) = make_pending_and_ack(&tenant_b, 2, 0xA2);
    bounded.record_pending_intent(&pb1)?;
    // Second append exceeds `max_bytes` AFTER `invalidate_pending_durability()` runs.
    assert!(matches!(
        bounded.record_pending_intent(&pb2),
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    {
        let _guard = crate::staging::fault_injection::arm();
        crate::staging::fault_injection::fail_next_dir_syncs(1);
        assert!(matches!(
            bounded.recover_pending(),
            Err(LocalStoreError::PostRenameSyncUncertain { .. })
        ));
    }
    assert_eq!(bounded.recover_pending()?, vec![pb1]);

    let _ = fs::remove_dir_all(&bound_dir);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn pending_queries_preserve_bytes_and_inode_and_recover_fresh_inode_on_eio()
-> Result<(), LocalStoreError> {
    let _guard = fault_injection::arm();
    let dir = temp_dir("pending-evidence-preserve");
    let tenant = sample_tenant("e7")?;
    let _init = LocalFloorStore::open(&dir)?;
    let (p1, _, _) = make_pending_and_ack(&tenant, 1, 0x11);
    let (p2, _, _) = make_pending_and_ack(&tenant, 2, 0x22);

    let raw_pending = format!(
        "{}{}{}",
        encode_pending(&p1),
        encode_pending(&p1),
        encode_pending(&p2)
    );
    let pending_path = dir.join(PENDING_JOURNAL_FILE);
    fs::write(&pending_path, raw_pending.as_bytes())?;

    #[cfg(unix)]
    let id_before = {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::symlink_metadata(&pending_path)?;
        (meta.dev(), meta.ino())
    };

    // Fresh handle `recover_pending` conservatively establishes fresh-inode durability while
    // preserving exact raw bytes (including duplicate lines) verbatim; subsequent queries and
    // duplicate `record_pending_intent` on the verified handle keep that fresh inode with zero
    // extra syncs.
    let mut fresh = LocalFloorStore::open(&dir)?;
    fault_injection::reset_counts();
    let recovered = fresh.recover_pending()?;
    assert_eq!(recovered.len(), 3);
    assert!(fault_injection::file_sync_successes() >= 1);
    assert!(fault_injection::dir_sync_successes() >= 1);
    assert_eq!(fs::read(&pending_path)?, raw_pending.as_bytes());
    #[cfg(unix)]
    let id_after_verify = {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::symlink_metadata(&pending_path)?;
        let id = (meta.dev(), meta.ino());
        assert_ne!(id, id_before);
        id
    };
    fault_injection::reset_counts();
    assert_eq!(fresh.recover_pending()?.len(), 3);
    fresh.record_pending_intent(&p1)?;
    assert_eq!(fault_injection::file_sync_successes(), 0);
    assert_eq!(fault_injection::dir_sync_successes(), 0);
    assert_eq!(fs::read(&pending_path)?, raw_pending.as_bytes());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::symlink_metadata(&pending_path)?;
        assert_eq!((meta.dev(), meta.ino()), id_after_verify);
    }
    drop(fresh);

    // File-sync EIO on a fresh handle fails closed without marking durable; retry succeeds via
    // a fresh inode while preserving exact raw bytes (including duplicate lines) verbatim.
    let eio_handle = LocalFloorStore::open(&dir)?;
    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        eio_handle.recover_pending(),
        Err(LocalStoreError::Io(_))
    ));
    assert_eq!(eio_handle.recover_pending()?.len(), 3);
    assert_eq!(fs::read(&pending_path)?, raw_pending.as_bytes());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::symlink_metadata(&pending_path)?;
        assert_ne!((meta.dev(), meta.ino()), id_after_verify);
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn floor_store_decoders_reject_non_canonical_line_endings_and_integers()
-> Result<(), LocalStoreError> {
    let tenant = sample_tenant("f4")?;
    let digest = Sha512Digest::from_bytes([0x66; 64]).to_hex();

    // Canonical boundary integers (`"0"` and `"10"`) succeed.
    let cp0 = decode_checkpoint(&format!("v1|{}|0|{digest}\n", tenant.as_str()))?;
    assert_eq!(cp0.epoch, 0);
    let cp10 = decode_checkpoint(&format!("v1|{}|10|{digest}\n", tenant.as_str()))?;
    assert_eq!(cp10.epoch, 10);
    let p0 = decode_pending(&format!("pending-v1|{}|0|10|0|{digest}\n", tenant.as_str()))?;
    assert_eq!((p0.trust_root_id, p0.role_id, p0.sequence), (0, 10, 0));

    // Non-canonical integers (`+1`, `-1`, `00`, `01`, `001`) fail closed across floor, pending,
    // and WAL decoders.
    for bad_int in ["+1", "-1", "00", "01", "001", ""] {
        assert!(matches!(
            decode_checkpoint(&format!("v1|{}|{bad_int}|{digest}\n", tenant.as_str())),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            decode_pending(&format!(
                "pending-v1|{}|{bad_int}|1|1|{digest}\n",
                tenant.as_str()
            )),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            decode_pending(&format!(
                "pending-v1|{}|1|{bad_int}|1|{digest}\n",
                tenant.as_str()
            )),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            decode_pending(&format!(
                "pending-v1|{}|1|1|{bad_int}|{digest}\n",
                tenant.as_str()
            )),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            decode_wal(&format!(
                "wal-v2|{}|1|1|2|{digest}|anchor|{}|{bad_int}|{digest}\n",
                tenant.as_str(),
                tenant.as_str()
            )),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
    }

    // CRLF (`\r\n`) endings fail closed across all decoders and journal parsers.
    let crlf_cp = format!("v1|{}|1|{digest}\r\n", tenant.as_str());
    assert!(matches!(
        decode_checkpoint(&crlf_cp),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    assert!(matches!(
        parse_floor_journal_lines(&crlf_cp),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    let crlf_pending = format!("pending-v1|{}|1|1|1|{digest}\r\n", tenant.as_str());
    assert!(matches!(
        decode_pending(&crlf_pending),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    assert!(matches!(
        parse_pending_journal_lines(&crlf_pending),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    let crlf_wal = format!("wal-v2|{}|1|1|1|{digest}|none\r\n", tenant.as_str());
    assert!(matches!(
        decode_wal(&crlf_wal),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    let valid_none_wal = format!("wal-v2|{}|1|1|1|{digest}|none\n", tenant.as_str());
    for bad_wal in [
        String::new(),
        format!("{valid_none_wal}{valid_none_wal}"),
        String::from("wal-v2\n"),
        format!("wal-v1|{}|1|1|1|{digest}|none\n", tenant.as_str()),
        format!("wal-v2|{}|1|1|1|{digest}|other\n", tenant.as_str()),
        format!("wal-v2|{}|1|1|1|{digest}|nonx\n", tenant.as_str()),
        format!("wal-v2|{}|1|1|1|{digest}|anchor\n", tenant.as_str()),
        format!(
            "wal-v2|{}|1|1|1|{digest}|anchox|{}|1|{digest}\n",
            tenant.as_str(),
            tenant.as_str()
        ),
        format!(
            "wal-v2|{}|1|1|1|{digest}|none|{}|1|{digest}\n",
            tenant.as_str(),
            tenant.as_str()
        ),
        format!(
            "wal-v2|{}|1|1|1|{digest}|anchor|{}|1|{digest}|extra\n",
            tenant.as_str(),
            tenant.as_str()
        ),
    ] {
        assert!(matches!(
            decode_wal(&bad_wal),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
    }

    // Active `.floor` file rejects CRLF, multi-line content within `MAX_FLOOR_RECORD_BYTES`,
    // and oversized files exceeding `MAX_FLOOR_RECORD_BYTES`.
    let dir = temp_dir("floor-non-canonical");
    let _init = LocalFloorStore::open(&dir)?;
    let floor_path = dir.join("floors").join(floor_file_name(&tenant));
    let good_line = encode_checkpoint(&cp10);
    fs::write(&floor_path, crlf_cp.as_bytes())?;
    assert!(matches!(
        LocalFloorStore::open(&dir),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    fs::write(&floor_path, format!("{good_line}x\n").as_bytes())?;
    assert!(matches!(
        LocalFloorStore::open(&dir),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    fs::write(&floor_path, format!("{good_line}{good_line}").as_bytes())?;
    assert!(matches!(
        LocalFloorStore::open(&dir),
        Err(LocalStoreError::InvalidInput(
            "file exceeds maximum permitted size"
        ))
    ));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn failed_pending_append_recovery_survives_intervening_successful_append_and_preserves_raw_bytes()
-> Result<(), LocalStoreError> {
    let _guard = fault_injection::arm();
    let dir = temp_dir("pending-sticky-fresh-inode");
    let tenant = sample_tenant("e8")?;
    let (p0, _, _) = make_pending_and_ack(&tenant, 1, 0x10);
    let (p_a, _, _) = make_pending_and_ack(&tenant, 2, 0x20);
    let (p_b, _, _) = make_pending_and_ack(&tenant, 3, 0x30);
    let (p_c, _, _) = make_pending_and_ack(&tenant, 4, 0x40);
    let (p_d, _, _) = make_pending_and_ack(&tenant, 5, 0x50);
    let (p_e, _, _) = make_pending_and_ack(&tenant, 6, 0x60);

    let mut store = LocalFloorStore::open(&dir)?;
    let pending_path = dir.join(PENDING_JOURNAL_FILE);
    let seed_raw = format!("{}{}", encode_pending(&p0), encode_pending(&p0));
    fs::write(&pending_path, seed_raw.as_bytes())?;
    assert_eq!(store.recover_pending()?.len(), 2);

    #[cfg(unix)]
    let inode_before_a = {
        use std::os::unix::fs::MetadataExt;
        let m = fs::symlink_metadata(&pending_path)?;
        (m.dev(), m.ino())
    };

    // 1. Pending append A writes bytes to the existing inode and fails at `sync_file`.
    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        store.record_pending_intent(&p_a),
        Err(LocalStoreError::AppendSyncUncertain {
            stage: "file_sync",
            ..
        })
    ));

    // 2. Intervening successful append B MUST rewrite the validated raw prefix (including
    //    redundant `p0` lines and `p_a`) plus `p_b` onto a fresh inode BEFORE acknowledging B.
    fault_injection::reset_counts();
    store.record_pending_intent(&p_b)?;
    assert!(fault_injection::file_sync_successes() >= 1);
    assert!(fault_injection::dir_sync_successes() >= 1);
    let expected_after_b = format!("{seed_raw}{}{}", encode_pending(&p_a), encode_pending(&p_b));
    assert_eq!(fs::read(&pending_path)?, expected_after_b.as_bytes());
    #[cfg(unix)]
    let inode_after_b = {
        use std::os::unix::fs::MetadataExt;
        let m = fs::symlink_metadata(&pending_path)?;
        let id = (m.dev(), m.ino());
        assert_ne!(id, inode_before_a);
        id
    };

    // Retrying A now observes the already-recovered fresh durable inode.
    store.record_pending_intent(&p_a)?;
    assert_eq!(fs::read(&pending_path)?, expected_after_b.as_bytes());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = fs::symlink_metadata(&pending_path)?;
        assert_eq!((m.dev(), m.ino()), inode_after_b);
    }

    // 3. Subsequent normal append C after recovery appends in place on the healthy fresh inode.
    store.record_pending_intent(&p_c)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = fs::symlink_metadata(&pending_path)?;
        assert_eq!((m.dev(), m.ino()), inode_after_b);
    }

    // 4. Failed D followed by failed E keeps the fresh-inode requirement sticky so retrying D
    //    replaces the inode.
    fault_injection::fail_next_file_syncs(2);
    assert!(matches!(
        store.record_pending_intent(&p_d),
        Err(LocalStoreError::AppendSyncUncertain {
            stage: "file_sync",
            ..
        })
    ));
    assert!(matches!(
        store.record_pending_intent(&p_e),
        Err(LocalStoreError::Io(_))
    ));
    store.record_pending_intent(&p_d)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = fs::symlink_metadata(&pending_path)?;
        assert_ne!((m.dev(), m.ino()), inode_after_b);
    }
    let recovered = store.recover_pending()?;
    assert!(recovered.contains(&p_d));
    assert!(!recovered.contains(&p_e));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn pending_intent_per_tenant_quota_isolates_tenants_and_withdraw_archives_evidence()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("pending-quota-withdraw");
    // Zero capacity bounds fail closed.
    assert!(matches!(
        LocalFloorStore::open_with_limits(&dir, 0, 2),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        LocalFloorStore::open_with_limits(&dir, MAX_STAGED_FILE_BYTES, 0),
        Err(LocalStoreError::InvalidInput(_))
    ));

    let mut store = LocalFloorStore::open_with_limits(&dir, MAX_STAGED_FILE_BYTES, 2)?;
    let tenant_a = sample_tenant("a1")?;
    let tenant_b = sample_tenant("b1")?;

    // Withdrawing when `pending.journal` does not yet exist is a clean no-op.
    assert_eq!(
        store.withdraw_pending_intent(&tenant_a, 1)?,
        PendingIntentWithdrawal {
            archived_generation: None,
            removed_entries: 0,
            remaining_entries: 0,
        }
    );

    let (a1, a1_ack, a1_cp) = make_pending_and_ack(&tenant_a, 1, 0xA1);
    let (a2, _, _) = make_pending_and_ack(&tenant_a, 2, 0xA2);
    let (a3, _, _) = make_pending_and_ack(&tenant_a, 3, 0xA3);
    let (b1, _, _) = make_pending_and_ack(&tenant_b, 1, 0xB1);

    // Seed a redundant duplicate line for `a1` so we verify both distinct-sequence counting
    // and verbatim archive preservation on withdrawal.
    store.record_pending_intent(&a1)?;
    let pending_path = dir.join(PENDING_JOURNAL_FILE);
    let dup_raw = format!("{}{}", encode_pending(&a1), encode_pending(&a1));
    fs::write(&pending_path, dup_raw.as_bytes())?;

    // Tenant A fills its 2-intent quota (`a1`, `a2`); exact retry still succeeds, 3rd distinct
    // sequence fails closed with `CapacityExceeded`, while Tenant B remains completely
    // unaffected.
    store.record_pending_intent(&a2)?;
    store.record_pending_intent(&a1)?;
    assert!(matches!(
        store.record_pending_intent(&a3),
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    store.record_pending_intent(&b1)?;

    // Withdrawing a non-matching `(tenant_a, 99)` or `(tenant_b, 2)` leaves state untouched
    // and creates no archive.
    assert_eq!(
        store.withdraw_pending_intent(&tenant_a, 99)?,
        PendingIntentWithdrawal {
            archived_generation: None,
            removed_entries: 0,
            remaining_entries: 4,
        }
    );
    assert_eq!(
        store.withdraw_pending_intent(&tenant_b, 2)?,
        PendingIntentWithdrawal {
            archived_generation: None,
            removed_entries: 0,
            remaining_entries: 4,
        }
    );

    let pre_withdraw_raw = fs::read(&pending_path)?;
    // Withdraw abandoned `(tenant_a, 1)` (removing both redundant lines while preserving
    // `(tenant_a, 2)` and `(tenant_b, 1)`).
    let withdrawal = store.withdraw_pending_intent(&tenant_a, 1)?;
    assert_eq!(
        withdrawal,
        PendingIntentWithdrawal {
            archived_generation: Some(String::from("pending.journal.gen.00000001")),
            removed_entries: 2,
            remaining_entries: 2,
        }
    );
    assert_eq!(
        fs::read(dir.join("pending.journal.gen.00000001"))?,
        pre_withdraw_raw
    );
    let remaining = store.recover_pending()?;
    assert_eq!(remaining, vec![a2.clone(), b1.clone()]);

    // Withdrawn intent cannot be committed without re-recording it, and freeing the slot
    // allows tenant A to record `a3`.
    assert!(matches!(
        store.commit_anchored_advance(&a1, &a1_ack, a1_cp, None),
        Err(LocalStoreError::PendingIntentRequired)
    ));
    store.record_pending_intent(&a3)?;
    assert!(store.recover_pending()?.contains(&a3));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn pending_sync_failure_recovery_enforces_fresh_inode_across_reopen_clone_and_second_handle()
-> Result<(), LocalStoreError> {
    let _guard = fault_injection::arm();
    let dir = temp_dir("pending-cross-handle-recovery");
    let tenant = sample_tenant("e6")?;
    let (p0, _, _) = make_pending_and_ack(&tenant, 1, 0x10);
    let (p1, _, _) = make_pending_and_ack(&tenant, 2, 0x20);
    let (p2, _, _) = make_pending_and_ack(&tenant, 3, 0x30);
    let (p3, _, _) = make_pending_and_ack(&tenant, 4, 0x40);
    let (p4, _, _) = make_pending_and_ack(&tenant, 5, 0x50);
    let (p5, _, _) = make_pending_and_ack(&tenant, 6, 0x60);
    let (p6, _, _) = make_pending_and_ack(&tenant, 7, 0x70);
    let (p7, _, _) = make_pending_and_ack(&tenant, 8, 0x80);

    let pending_path = dir.join(PENDING_JOURNAL_FILE);
    let mut primary = LocalFloorStore::open(&dir)?;
    let seed_raw = format!("{}{}", encode_pending(&p0), encode_pending(&p0));
    fs::write(&pending_path, seed_raw.as_bytes())?;
    assert_eq!(primary.recover_pending()?.len(), 2);

    // Helper closure to snapshot `(dev, ino)` on Unix.
    #[cfg(unix)]
    let inode_of = |path: &Path| -> Result<(u64, u64), LocalStoreError> {
        use std::os::unix::fs::MetadataExt;
        let m = fs::symlink_metadata(path)?;
        Ok((m.dev(), m.ino()))
    };

    // 1. Drop and reopen after failed in-place append -> `recover_pending` replaces inode
    //    and preserves raw duplicate-bearing bytes verbatim.
    #[cfg(unix)]
    let ino1 = inode_of(&pending_path)?;
    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        primary.record_pending_intent(&p1),
        Err(LocalStoreError::AppendSyncUncertain {
            stage: "file_sync",
            ..
        })
    ));
    let expected1 = format!("{seed_raw}{}", encode_pending(&p1));
    drop(primary);
    let mut reopened = LocalFloorStore::open(&dir)?;
    assert_eq!(reopened.recover_pending()?.len(), 3);
    assert_eq!(fs::read(&pending_path)?, expected1.as_bytes());
    #[cfg(unix)]
    let ino2 = {
        let id = inode_of(&pending_path)?;
        assert_ne!(id, ino1);
        id
    };

    // 2. Clone created BEFORE failure and clone created AFTER failure both enforce fresh inode:
    //    pre-cloned handle recovers via duplicate `record_pending_intent`; post-cloned handle
    //    recovers via new `record_pending_intent`.
    let mut clone_before = reopened.clone();
    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        reopened.record_pending_intent(&p2),
        Err(LocalStoreError::AppendSyncUncertain {
            stage: "file_sync",
            ..
        })
    ));
    let expected2 = format!("{expected1}{}", encode_pending(&p2));
    let mut clone_after = reopened.clone();
    clone_before.record_pending_intent(&p2)?;
    assert_eq!(fs::read(&pending_path)?, expected2.as_bytes());
    #[cfg(unix)]
    let ino3 = {
        let id = inode_of(&pending_path)?;
        assert_ne!(id, ino2);
        id
    };

    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        clone_before.record_pending_intent(&p3),
        Err(LocalStoreError::AppendSyncUncertain {
            stage: "file_sync",
            ..
        })
    ));
    let expected3 = format!("{expected2}{}{}", encode_pending(&p3), encode_pending(&p4));
    clone_after.record_pending_intent(&p4)?;
    assert_eq!(fs::read(&pending_path)?, expected3.as_bytes());
    #[cfg(unix)]
    assert_ne!(inode_of(&pending_path)?, ino3);

    // 3. Pre-existing second handle (both unverified and pre-verified) observes another
    //    writer's failed in-place append (length growth `L1 -> L2` on the same inode) and
    //    recovers onto a fresh durable inode with raw bytes preserved verbatim.
    let dir2 = temp_dir("pending-pre-existing-handle");
    let mut h_writer = LocalFloorStore::open(&dir2)?;
    let h_reader_unverified = LocalFloorStore::open(&dir2)?;
    let p_path2 = dir2.join(PENDING_JOURNAL_FILE);
    h_writer.record_pending_intent(&p5)?;
    #[cfg(unix)]
    let ino_a = inode_of(&p_path2)?;
    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        h_writer.record_pending_intent(&p6),
        Err(LocalStoreError::AppendSyncUncertain {
            stage: "file_sync",
            ..
        })
    ));
    let expected_dir2 = format!("{}{}", encode_pending(&p5), encode_pending(&p6));
    assert_eq!(h_reader_unverified.recover_pending()?.len(), 2);
    assert_eq!(fs::read(&p_path2)?, expected_dir2.as_bytes());
    #[cfg(unix)]
    let ino_b = {
        let id = inode_of(&p_path2)?;
        assert_ne!(id, ino_a);
        id
    };
    // `h_reader_unverified` is now verified at `(ino_b, expected_dir2.len())`. Simulate an
    // in-place append of `p7` on `ino_b` whose fsync failed (leaving `ino_b` longer without
    // replacing the inode): `h_reader_unverified` must detect `len` mismatch and rewrite onto
    // a fresh durable inode `ino_c != ino_b`.
    let mut raw_append = fs::OpenOptions::new().append(true).open(&p_path2)?;
    raw_append.write_all(encode_pending(&p7).as_bytes())?;
    drop(raw_append);
    let expected_dir2_after_p7 = format!("{expected_dir2}{}", encode_pending(&p7));
    assert_eq!(h_reader_unverified.recover_pending()?.len(), 3);
    assert_eq!(fs::read(&p_path2)?, expected_dir2_after_p7.as_bytes());
    #[cfg(unix)]
    let ino_c = {
        let id = inode_of(&p_path2)?;
        assert_ne!(id, ino_b);
        id
    };
    // Subsequent new append through `h_writer` (whose cached durability was invalidated) also
    // enforces a fresh inode on the first unverified write.
    let (p8, _, _) = make_pending_and_ack(&tenant, 9, 0x90);
    let expected_dir2_after_p8 = format!("{expected_dir2_after_p7}{}", encode_pending(&p8));
    h_writer.record_pending_intent(&p8)?;
    assert_eq!(fs::read(&p_path2)?, expected_dir2_after_p8.as_bytes());
    #[cfg(unix)]
    assert_ne!(inode_of(&p_path2)?, ino_c);

    // 4. Cross-handle deletion of `pending.journal` while `h_writer` still holds cached
    //    durability metadata treats `NotFound` as unverified (`Ok(false)`) rather than an I/O
    //    error so the next `record_pending_intent` cleanly recreates the file.
    let (p9, _, _) = make_pending_and_ack(&tenant, 10, 0xA0);
    fs::remove_file(&p_path2)?;
    assert!(!h_writer.is_pending_durably_verified()?);
    h_writer.record_pending_intent(&p9)?;
    assert_eq!(h_writer.recover_pending()?, vec![p9]);

    let _ = fs::remove_dir_all(&dir2);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn repair_requires_existing_initialized_floor_store_and_atomic_generation_archive()
-> Result<(), LocalStoreError> {
    let _guard = fault_injection::arm();
    let missing = temp_dir("repair-missing-root");
    assert!(!missing.exists());
    assert!(matches!(
        LocalFloorStore::repair_torn_journal_tail(&missing),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(matches!(
        LocalFloorStore::repair_corrupt_wal(&missing),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(!missing.exists());

    // Existing empty directory must fail closed with StoreNotFound without creating `.munio.lock`
    // or `.munio-store-kind`.
    let empty = temp_dir("repair-empty-root");
    crate::staging::test_create_dir_all_owner_only(&empty)?;
    assert!(matches!(
        LocalFloorStore::repair_torn_journal_tail(&empty),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(matches!(
        LocalFloorStore::repair_corrupt_wal(&empty),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(!empty.join(".munio.lock").exists());
    assert!(!empty.join(crate::staging::STORE_KIND_FILE).exists());

    // Non-directory path (regular file) fails closed with InvalidInput.
    let file_path = empty.join("not-a-dir");
    fs::write(&file_path, b"x")?;
    assert!(matches!(
        LocalFloorStore::repair_torn_journal_tail(&file_path),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        LocalFloorStore::repair_corrupt_wal(&file_path),
        Err(LocalStoreError::InvalidInput(_))
    ));

    // Symlink root must be rejected without following.
    #[cfg(unix)]
    {
        let target_dir = temp_dir("repair-symlink-target");
        let _store = LocalFloorStore::open(&target_dir)?;
        let symlink_root = empty.join("symlink-root");
        std::os::unix::fs::symlink(&target_dir, &symlink_root)?;
        assert!(matches!(
            LocalFloorStore::repair_torn_journal_tail(&symlink_root),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            LocalFloorStore::repair_corrupt_wal(&symlink_root),
            Err(LocalStoreError::InvalidInput(_))
        ));
        let _ = fs::remove_dir_all(&target_dir);
    }

    // Failed `sync_file` during `compact_floor_journal` generation archival must not leave a
    // truncated `.gen.00000001` archive or orphaned temp file behind.
    let compact_dir = temp_dir("atomic-gen-archive");
    let tenant = sample_tenant("f9")?;
    let mut store = LocalFloorStore::open(&compact_dir)?;
    let (p1, ack1, cp1) = make_pending_and_ack(&tenant, 1, 0x11);
    store.record_pending_intent(&p1)?;
    store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?))?;
    let (p2, ack2, cp2) = make_pending_and_ack(&tenant, 2, 0x22);
    store.record_pending_intent(&p2)?;
    store.commit_anchored_advance(&p2, &ack2, cp2.clone(), Some(&asserted_anchor(&cp2)?))?;

    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        store.compact_floor_journal(),
        Err(LocalStoreError::Io(_))
    ));
    assert!(!compact_dir.join("floors.journal.gen.00000001").exists());
    for entry in fs::read_dir(&compact_dir)? {
        let name = entry?.file_name();
        let s = name.to_string_lossy();
        assert!(!s.starts_with(".tmp."), "leaked temp file {s}");
    }
    // Retry without fault publishes generation 1 cleanly.
    let compaction = store.compact_floor_journal()?;
    assert_eq!(
        compaction.archived_generation.as_deref(),
        Some("floors.journal.gen.00000001")
    );
    assert!(compact_dir.join("floors.journal.gen.00000001").exists());

    let _ = fs::remove_dir_all(&compact_dir);
    let _ = fs::remove_dir_all(&empty);
    Ok(())
}

#[test]
fn unchanged_floor_reads_use_shared_lock_and_bounded_io() -> Result<(), LocalStoreError> {
    let dir = temp_dir("floor-bounded-reads");
    let tenant = sample_tenant("81")?;
    let mut store = LocalFloorStore::open(&dir)?;

    // Commit 40 advances (~7 KiB in `floors.journal`, > 1 verification chunk).
    let mut latest = None;
    for epoch in 1..=40u64 {
        let (pending, ack, cp) = make_pending_and_ack(&tenant, epoch, (epoch & 0xff) as u8);
        store.record_pending_intent(&pending)?;
        store.commit_anchored_advance(&pending, &ack, cp.clone(), Some(&asserted_anchor(&cp)?))?;
        latest = Some(cp);
    }
    let journal_len = fs::metadata(dir.join(FLOORS_JOURNAL_FILE))?.len();
    #[cfg(unix)]
    assert!(journal_len > crate::staging::VERIFICATION_CHUNK_BYTES);
    #[cfg(not(unix))]
    assert!(journal_len > 4096);

    // Concurrent reader lock (`SharedDirLock`) does NOT block `current_floor`, `read_journal`,
    // or `journal_status` when no `commit.wal` is pending.
    let shared = SharedDirLock::acquire(&dir)?;
    assert_eq!(store.current_floor(&tenant)?, latest);
    #[cfg(unix)]
    assert!(
        store.last_floor_sync_bytes_read()? <= crate::staging::VERIFICATION_CHUNK_BYTES,
        "unchanged current_floor read {} bytes > 4096",
        store.last_floor_sync_bytes_read()?
    );
    #[cfg(not(unix))]
    assert!(store.last_floor_sync_bytes_read()? <= journal_len);
    assert_eq!(store.read_journal()?.len(), 40);
    let status = store.journal_status()?;
    assert_eq!(status.active_bytes, journal_len);
    drop(shared);

    // External append from a second handle triggers incremental sync on the first handle.
    let mut peer = LocalFloorStore::open(&dir)?;
    let (p41, ack41, cp41) = make_pending_and_ack(&tenant, 41, 0x41);
    peer.record_pending_intent(&p41)?;
    peer.commit_anchored_advance(&p41, &ack41, cp41.clone(), Some(&asserted_anchor(&cp41)?))?;
    assert_eq!(store.current_floor(&tenant)?, Some(cp41.clone()));
    assert_eq!(store.current_floor(&tenant)?, Some(cp41));
    #[cfg(unix)]
    assert!(store.last_floor_sync_bytes_read()? <= crate::staging::VERIFICATION_CHUNK_BYTES);

    // In-place corruption in `floors.journal` is detected by rolling chunk verification.
    let mut raw = fs::read(dir.join(FLOORS_JOURNAL_FILE))?;
    raw[5000] = b'!';
    fs::write(dir.join(FLOORS_JOURNAL_FILE), &raw)?;
    #[cfg(unix)]
    let chunks = usize::try_from(journal_len.div_ceil(crate::staging::VERIFICATION_CHUNK_BYTES))
        .unwrap_or(8);
    #[cfg(not(unix))]
    let chunks = 1usize;
    let mut detected = false;
    for _ in 0..=chunks {
        if matches!(
            store.current_floor(&tenant),
            Err(LocalStoreError::CorruptedRecord(_))
        ) {
            detected = true;
            break;
        }
    }
    assert!(
        detected,
        "rolling chunk verification must detect in-place floor journal corruption"
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn floor_reserved_tenant_capacity_isolates_many_tenants_on_pending_intents()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("floor-reserved-tenants");
    let probe_tenant = sample_tenant("01")?;
    let worst_pending = PendingAdvance {
        tenant_id: probe_tenant.clone(),
        trust_root_id: u64::MAX,
        role_id: u64::MAX,
        sequence: u64::MAX,
        checkpoint_digest: Sha512Digest::from_bytes([0xab; 64]),
    };
    assert_eq!(
        encode_pending(&worst_pending).len() as u64,
        MAX_PENDING_RECORD_BYTES
    );
    let worst_floor = FloorCheckpoint {
        tenant_id: probe_tenant,
        epoch: u64::MAX,
        state_digest: Sha512Digest::from_bytes([0xcd; 64]),
    };
    assert_eq!(
        encode_checkpoint(&worst_floor).len() as u64,
        MAX_FLOOR_RECORD_BYTES
    );

    // Invalid or oversubscribed tenant limits fail closed at open time.
    assert!(matches!(
        LocalFloorStore::open_with_tenant_limits(&dir, 0, 2, 2),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        LocalFloorStore::open_with_tenant_limits(&dir, 4096, 2, 0),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        LocalFloorStore::open_with_tenant_limits(&dir, MAX_PENDING_RECORD_BYTES * 4 - 1, 2, 2,),
        Err(LocalStoreError::InvalidInput(_))
    ));

    // Reserve capacity for 4 tenants x 3 worst-case pending intents each.
    let reserved_bytes = MAX_PENDING_RECORD_BYTES * 4 * 3;
    let mut store = LocalFloorStore::open_with_tenant_limits(&dir, reserved_bytes, 3, 4)?;
    let tenants: Vec<TenantId> = (1..=5u8)
        .map(|i| sample_tenant(&format!("{i:02x}")))
        .collect::<Result<_, _>>()?;
    // Seed 20-digit base floors for the 4 admitted tenants so subsequent `+1..=+3` intents
    // exercise exact worst-case 240-byte records within `MAX_ANCHORED_EPOCH_ADVANCE`.
    let base_20_digit_epoch: u64 = 10_000_000_000_000_000_000;
    let mut seeded_journal = String::new();
    for (t_idx, t) in tenants[..4].iter().enumerate() {
        let base_cp = FloorCheckpoint {
            tenant_id: t.clone(),
            epoch: base_20_digit_epoch,
            state_digest: Sha512Digest::from_bytes([(t_idx as u8) + 0xA0; 64]),
        };
        let encoded = encode_checkpoint(&base_cp);
        assert_eq!(encoded.len() as u64, MAX_FLOOR_RECORD_BYTES);
        fs::write(dir.join("floors").join(floor_file_name(t)), &encoded)?;
        seeded_journal.push_str(&encoded);
    }
    fs::write(dir.join(FLOORS_JOURNAL_FILE), &seeded_journal)?;

    // Tenants 0..3 fill 100% of their pending quota with worst-case 240-byte committable intents.
    for (t_idx, t) in tenants[..3].iter().enumerate() {
        for seq in 1..=3u64 {
            let p = PendingAdvance {
                tenant_id: t.clone(),
                trust_root_id: u64::MAX,
                role_id: u64::MAX,
                sequence: base_20_digit_epoch + seq,
                checkpoint_digest: Sha512Digest::from_bytes([(t_idx as u8) + 1; 64]),
            };
            assert_eq!(encode_pending(&p).len() as u64, MAX_PENDING_RECORD_BYTES);
            store.record_pending_intent(&p)?;
        }
    }

    // Over-ceiling `u64::MAX` and `MAX_ADMITTED_FLOOR_EPOCH + 1` sequences are rejected at
    // intake so tenants cannot burn quota on uncommittable intents.
    for bad_seq in [MAX_ADMITTED_FLOOR_EPOCH + 1, u64::MAX] {
        let uncommittable = PendingAdvance {
            tenant_id: tenants[3].clone(),
            trust_root_id: u64::MAX,
            role_id: u64::MAX,
            sequence: bad_seq,
            checkpoint_digest: Sha512Digest::from_bytes([0x44; 64]),
        };
        assert!(matches!(
            store.record_pending_intent(&uncommittable),
            Err(LocalStoreError::InvalidInput(_))
        ));
    }

    // Tenant 3 (4th admitted slot) STILL gets all 3 worst-case pending intents cleanly.
    for seq in 1..=3u64 {
        let p = PendingAdvance {
            tenant_id: tenants[3].clone(),
            trust_root_id: u64::MAX,
            role_id: u64::MAX,
            sequence: base_20_digit_epoch + seq,
            checkpoint_digest: Sha512Digest::from_bytes([0x44; 64]),
        };
        assert_eq!(encode_pending(&p).len() as u64, MAX_PENDING_RECORD_BYTES);
        store.record_pending_intent(&p)?;
    }

    // Tenant 4 (5th tenant beyond `max_tenants = 4`) is rejected fail-closed.
    let (extra, _, _) = make_pending_and_ack(&tenants[4], 1, 0x55);
    assert!(matches!(
        store.record_pending_intent(&extra),
        Err(LocalStoreError::CapacityExceeded(_))
    ));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn quarantine_unrelated_floor_entries_recovers_dot_files_while_failing_closed_on_ambiguous()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("floor-unrelated-quarantine");
    let tenant = sample_tenant("91")?;
    let mut store = LocalFloorStore::open(&dir)?;
    let (p1, ack1, cp1) = make_pending_and_ack(&tenant, 1, 0x11);
    store.record_pending_intent(&p1)?;
    store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?))?;
    drop(store);

    // Plant macOS `.DS_Store` inside `floors/`: normal open & read MUST fail closed.
    let ds_store = dir.join("floors").join(".DS_Store");
    fs::write(&ds_store, b"finder-metadata-bytes")?;
    assert!(matches!(
        LocalFloorStore::open(&dir),
        Err(LocalStoreError::CorruptedRecord(_))
    ));

    // Explicit quarantine moves `.DS_Store` out to root quarantine without losing committed floor.
    let report = LocalFloorStore::quarantine_unrelated_floor_entries(&dir)?;
    assert_eq!(report.quarantined_names, vec![String::from(".DS_Store")]);
    assert!(!ds_store.exists());
    let quarantined_files: Vec<_> = fs::read_dir(&dir)?
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("floors.unrelated.quarantine.")
        })
        .collect();
    assert_eq!(quarantined_files.len(), 1);
    assert_eq!(
        fs::read(quarantined_files[0].path())?,
        b"finder-metadata-bytes"
    );

    // Reopen succeeds cleanly and committed floor is intact.
    let reopened = LocalFloorStore::open(&dir)?;
    assert_eq!(reopened.current_floor(&tenant)?, Some(cp1));
    drop(reopened);

    // Quarantine on clean `floors/` is a clean no-op.
    let noop = LocalFloorStore::quarantine_unrelated_floor_entries(&dir)?;
    assert!(noop.quarantined_names.is_empty());

    // Floor-like, staging-like, non-dot, and directory entries MUST fail closed without
    // mutating `floors/` even if a valid `.DS_Store` is present alongside them.
    for (label, file_name, is_dir) in [
        ("floor-like", ".hidden.floor", false),
        ("tmp-like", ".tmp.foreign", false),
        ("munio-like", ".munio-extra", false),
        ("plain-non-dot", "stray.txt", false),
        ("dot-dir", ".hidden-dir", true),
    ] {
        fs::write(&ds_store, b"keep-me-until-all-valid")?;
        let bad = dir.join("floors").join(file_name);
        if is_dir {
            fs::create_dir(&bad)?;
        } else {
            fs::write(&bad, b"bad")?;
        }
        assert!(
            matches!(
                LocalFloorStore::quarantine_unrelated_floor_entries(&dir),
                Err(LocalStoreError::CorruptedRecord(_))
            ),
            "expected fail-closed for {label}"
        );
        assert!(
            ds_store.exists(),
            "all-or-nothing quarantine must not move .DS_Store when {label} fails validation"
        );
        if is_dir {
            fs::remove_dir(&bad)?;
        } else {
            fs::remove_file(&bad)?;
        }
        fs::remove_file(&ds_store)?;
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn floor_journal_status_and_proactive_compact_if_needed_prevent_hard_stop()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("floor-high-water-compact");
    let t1 = sample_tenant("a1")?;
    let t2 = sample_tenant("a2")?;
    let (p1, ack1, cp1) = make_pending_and_ack(&t1, 1, 0x11);
    let floor_line_len = encode_checkpoint(&cp1).len() as u64;
    // Budget for 5 floor lines (~950 bytes); 80% high-water = 4 lines.
    let max_bytes = floor_line_len * 5;
    let mut store = LocalFloorStore::open_with_max_bytes(&dir, max_bytes)?;

    // Empty store: below high-water, compact_if_needed is None.
    let s0 = store.journal_status()?;
    assert_eq!(s0.active_bytes, 0);
    assert_eq!(s0.high_water_bytes, (max_bytes * 80) / 100);
    assert_eq!(s0.tenant_count, 0);
    assert!(!s0.compaction_recommended);
    assert!(!s0.retained_exceeds_high_water);
    assert_eq!(store.compact_if_needed()?, None);

    // Commit 3 advances for t1 (60% utilization): still below 80% high-water.
    store.record_pending_intent(&p1)?;
    store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?))?;
    for epoch in 2..=3u64 {
        let (p, ack, cp) = make_pending_and_ack(&t1, epoch, epoch as u8);
        store.record_pending_intent(&p)?;
        store.commit_anchored_advance(&p, &ack, cp.clone(), Some(&asserted_anchor(&cp)?))?;
    }
    let s3 = store.journal_status()?;
    assert_eq!(s3.active_bytes, floor_line_len * 3);
    assert_eq!(s3.retained_bytes, floor_line_len);
    assert_eq!(s3.reclaimable_bytes, floor_line_len * 2);
    assert!(!s3.compaction_recommended);
    assert_eq!(store.compact_if_needed()?, None);

    // Commit 4th advance (80% utilization >= high-water): early warning triggers!
    let (p4, ack4, cp4) = make_pending_and_ack(&t1, 4, 0x44);
    store.record_pending_intent(&p4)?;
    store.commit_anchored_advance(&p4, &ack4, cp4.clone(), Some(&asserted_anchor(&cp4)?))?;
    let s4 = store.journal_status()?;
    assert!(s4.compaction_recommended);
    assert!(!s4.retained_exceeds_high_water);
    assert_eq!(s4.reclaimable_bytes, floor_line_len * 3);

    // `compact_if_needed` archives generation 1 and reclaims historical entries cleanly.
    let compacted = store.compact_if_needed()?;
    assert_eq!(
        compacted,
        Some(FloorJournalCompaction {
            archived_generation: Some(String::from("floors.journal.gen.00000001")),
            previous_entries: 4,
            retained_entries: 1,
        })
    );
    assert_eq!(store.current_floor(&t1)?, Some(cp4));
    let s_after = store.journal_status()?;
    assert_eq!(s_after.active_bytes, floor_line_len);
    assert_eq!(s_after.reclaimable_bytes, 0);
    assert!(!s_after.compaction_recommended);
    assert_eq!(store.compact_if_needed()?, None);

    // When retained latest checkpoints themselves reach high-water (zero reclaimable bytes),
    // `retained_exceeds_high_water` is `true` while `compaction_recommended` stays `false` so
    // `compact_if_needed` does not churn empty archives.
    let tight_dir = temp_dir("floor-retained-high-water");
    let tight_max = (MAX_PENDING_RECORD_BYTES * 2)
        .max(MAX_FLOOR_RECORD_BYTES * 3)
        .max(floor_line_len * 2);
    let mut tight = LocalFloorStore::open_with_tenant_limits(&tight_dir, tight_max, 1, 2)?;
    let (ta_p, ta_ack, ta_cp) = make_pending_and_ack(&t1, 1, 0x01);
    let (tb_p, tb_ack, tb_cp) = make_pending_and_ack(&t2, 1, 0x02);
    tight.record_pending_intent(&ta_p)?;
    tight.commit_anchored_advance(
        &ta_p,
        &ta_ack,
        ta_cp.clone(),
        Some(&asserted_anchor(&ta_cp)?),
    )?;
    tight.record_pending_intent(&tb_p)?;
    tight.commit_anchored_advance(
        &tb_p,
        &tb_ack,
        tb_cp.clone(),
        Some(&asserted_anchor(&tb_cp)?),
    )?;
    // Reopen with tight max_bytes = floor_line_len * 2 (2 retained tenants = 100% >= 80%).
    let mut tight_reopened =
        LocalFloorStore::open_with_max_bytes_and_tenants(&tight_dir, floor_line_len * 2, 2)?;
    let st = tight_reopened.journal_status()?;
    assert_eq!(st.tenant_count, 2);
    assert_eq!(st.high_water_bytes, ((floor_line_len * 2) * 80) / 100);
    assert_eq!(st.reclaimable_bytes, 0);
    assert!(st.retained_exceeds_high_water);
    assert!(!st.compaction_recommended);
    assert_eq!(tight_reopened.compact_if_needed()?, None);
    // Explicit compaction when already compacted to latest checkpoints is a no-op without
    // churning redundant generation archives.
    let exact_compact = tight_reopened.compact_floor_journal()?;
    assert_eq!(exact_compact.archived_generation, None);
    assert_eq!(exact_compact.retained_entries, 2);
    assert!(list_generation_files(&tight_dir, FLOORS_JOURNAL_FILE)?.is_empty());

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&tight_dir);
    Ok(())
}

#[test]
fn floor_store_boundaries_cache_modes_and_quarantine_edges() -> Result<(), LocalStoreError> {
    // 1. Direct edge cases for `is_quarantinable_unrelated_dot_entry`.
    assert!(is_quarantinable_unrelated_dot_entry(".DS_Store"));
    assert!(is_quarantinable_unrelated_dot_entry("._appledouble"));
    assert!(!is_quarantinable_unrelated_dot_entry("."));
    assert!(!is_quarantinable_unrelated_dot_entry(".."));
    assert!(!is_quarantinable_unrelated_dot_entry("plain"));
    assert!(!is_quarantinable_unrelated_dot_entry(".a/b"));
    assert!(!is_quarantinable_unrelated_dot_entry(".a\\b"));
    assert!(!is_quarantinable_unrelated_dot_entry(".a\0b"));
    assert!(!is_quarantinable_unrelated_dot_entry(".hidden.floor"));
    assert!(!is_quarantinable_unrelated_dot_entry(".tmp.foreign"));
    assert!(!is_quarantinable_unrelated_dot_entry(".munio-store-kind"));

    // 2. Exact math and fail-closed rejection for `derive_max_floor_tenants`.
    assert_eq!(derive_max_floor_tenants(2_400, 2)?, 5);
    assert_eq!(
        derive_max_floor_tenants(MAX_PENDING_RECORD_BYTES * 2, 2)?,
        1
    );
    assert!(matches!(
        derive_max_floor_tenants(MAX_FLOOR_RECORD_BYTES * 2 - 1, 1),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert_eq!(derive_max_floor_tenants(MAX_FLOOR_RECORD_BYTES * 2, 1)?, 1);
    assert_eq!(
        derive_max_floor_tenants(MAX_FLOOR_RECORD_BYTES * 3 - 1, 1)?,
        1
    );
    assert_eq!(derive_max_floor_tenants(MAX_FLOOR_RECORD_BYTES * 3, 1)?, 2);
    assert!(matches!(
        derive_max_floor_tenants(0, 2),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        derive_max_floor_tenants(1_900, 0),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        derive_max_floor_tenants(MAX_PENDING_RECORD_BYTES * 2 - 1, 2),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        derive_max_floor_tenants(MAX_STAGED_FILE_BYTES, usize::MAX),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        LocalFloorStore::open_with_limits(
            temp_dir("floor-undersized-limits"),
            MAX_PENDING_RECORD_BYTES * 2 - 1,
            2
        ),
        Err(LocalStoreError::InvalidInput(_))
    ));

    // 3. Individual zero bounds and exact capacity boundary on `open_with_tenant_limits`.
    let dir = temp_dir("floor-boundaries-and-cache");
    let req = MAX_PENDING_RECORD_BYTES * 2 * 2;
    assert!(matches!(
        LocalFloorStore::open_with_tenant_limits(&dir, 0, 2, 2),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        LocalFloorStore::open_with_tenant_limits(&dir, req, 0, 2),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        LocalFloorStore::open_with_tenant_limits(&dir, req, 2, 0),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        LocalFloorStore::open_with_tenant_limits(&dir, req - 1, 2, 2),
        Err(LocalStoreError::InvalidInput(_))
    ));
    let mut store = LocalFloorStore::open_with_tenant_limits(&dir, req, 2, 2)?;
    let reader = LocalFloorStore::open_with_tenant_limits(&dir, req, 2, 2)?;

    let t1 = sample_tenant("c1")?;
    let t2 = sample_tenant("c2")?;
    let t3 = sample_tenant("c3")?;

    // 4. Cache invalidation & exact sync mode transitions on Unix.
    // Empty store -> external commit via `store` -> `reader` (whose `synced_len == 0`) MUST
    // perform a full reload (never incremental from empty).
    let (p1, ack1, cp1) = make_pending_and_ack(&t1, 1, 0x11);
    store.record_pending_intent(&p1)?;
    store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?))?;
    assert_eq!(reader.current_floor(&t1)?, Some(cp1.clone()));
    let (noop0, inc0, full0) = reader.floor_sync_stats()?;
    assert_eq!((noop0, inc0, full0), (0, 0, 1));

    // Unchanged read uses Fast Path 1 (noop sync).
    assert_eq!(reader.current_floor(&t1)?, Some(cp1.clone()));
    #[cfg(unix)]
    assert_eq!(reader.floor_sync_stats()?, (1, 0, 1));

    // Explicit `invalidate_floor_cache` clears cached state so the next read reloads fully.
    reader.invalidate_floor_cache()?;
    assert_eq!(reader.lock_floor_cache()?.synced_len, 0);
    assert!(reader.lock_floor_cache()?.latest_by_tenant.is_empty());
    assert_eq!(reader.current_floor(&t1)?, Some(cp1.clone()));
    #[cfg(unix)]
    assert_eq!(reader.floor_sync_stats()?, (1, 0, 2));

    // Second handle appends epoch 2 on the same inode -> `reader` uses Fast Path 2
    // (incremental sync).
    let (p2, ack2, cp2) = make_pending_and_ack(&t1, 2, 0x22);
    store.record_pending_intent(&p2)?;
    store.commit_anchored_advance(&p2, &ack2, cp2.clone(), Some(&asserted_anchor(&cp2)?))?;
    assert_eq!(reader.current_floor(&t1)?, Some(cp2.clone()));
    #[cfg(unix)]
    assert_eq!(reader.floor_sync_stats()?, (1, 1, 2));

    // External inode replacement at larger length (rewrite journal to a new inode with a
    // fresh extra entry via staging + rename) MUST fall back to full reload (never
    // incremental across different inodes).
    let (p3, ack3, cp3) = make_pending_and_ack(&t1, 3, 0x33);
    store.record_pending_intent(&p3)?;
    store.commit_anchored_advance(&p3, &ack3, cp3.clone(), Some(&asserted_anchor(&cp3)?))?;
    let journal_bytes = fs::read(dir.join(FLOORS_JOURNAL_FILE))?;
    let _ = atomic_write_raw_unchecked(&dir, FLOORS_JOURNAL_FILE, &journal_bytes, req)?;
    assert_eq!(reader.current_floor(&t1)?, Some(cp3.clone()));
    #[cfg(unix)]
    assert_eq!(reader.floor_sync_stats()?, (1, 1, 3));

    // External same-length rewrite on a new inode (stamp changes, length equal) MUST fall
    // back to full reload (neither noop nor incremental).
    let _ = atomic_write_raw_unchecked(&dir, FLOORS_JOURNAL_FILE, &journal_bytes, req)?;
    assert_eq!(reader.current_floor(&t1)?, Some(cp3.clone()));
    #[cfg(unix)]
    assert_eq!(reader.floor_sync_stats()?, (1, 1, 4));

    // External same-length in-place rewrite on the SAME inode (mtime changes, `(dev, ino)`
    // and `file_len` stay equal) MUST ALSO fall back to full reload rather than entering
    // Fast Path 2 (`incremental_syncs` stays `1`, `full_reloads` increments to `5`).
    {
        let f = fs::OpenOptions::new()
            .write(true)
            .open(dir.join(FLOORS_JOURNAL_FILE))?;
        f.set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(10))?;
        f.sync_all()?;
    }
    assert_eq!(reader.current_floor(&t1)?, Some(cp3.clone()));
    #[cfg(unix)]
    assert_eq!(reader.floor_sync_stats()?, (1, 1, 5));

    // External same-inode prefix mutation + append MUST reject prefix hash mismatch and fall
    // back to full reload (catching the corrupted prefix).
    {
        let mut tampered = journal_bytes.clone();
        let first_digest_pos = tampered
            .iter()
            .rposition(|&b| b == b'|')
            .unwrap_or(0)
            .saturating_sub(1);
        // Corrupt an early byte in line 1's version tag and append a valid-looking extra line.
        tampered[0] = b'X';
        let _ = first_digest_pos;
        tampered.extend_from_slice(encode_checkpoint(&cp3).as_bytes());
        let mut f = fs::OpenOptions::new()
            .write(true)
            .open(dir.join(FLOORS_JOURNAL_FILE))?;
        std::io::Write::write_all(&mut f, &tampered)?;
        f.sync_all()?;
    }
    assert!(matches!(
        reader.current_floor(&t1),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    // Restore clean journal bytes.
    let _ = atomic_write_raw_unchecked(&dir, FLOORS_JOURNAL_FILE, &journal_bytes, req)?;
    assert_eq!(reader.current_floor(&t1)?, Some(cp3.clone()));

    // Exact `file_len == max_bytes` succeeds in `sync_cached_journal_latest_for_tenant_locked`
    // while `file_len == max_bytes + 1` returns `CapacityExceeded`.
    let exact_len = journal_bytes.len() as u64;
    let exact_store = LocalFloorStore::open_with_max_bytes(&dir, exact_len)?;
    assert_eq!(exact_store.current_floor(&t1)?, Some(cp3.clone()));
    {
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(dir.join(FLOORS_JOURNAL_FILE))?;
        std::io::Write::write_all(&mut f, b"\n")?;
        f.sync_all()?;
    }
    assert!(matches!(
        exact_store.current_floor(&t1),
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    let _ = atomic_write_raw_unchecked(&dir, FLOORS_JOURNAL_FILE, &journal_bytes, req)?;

    // 5. Admitted-tenant cap & per-tenant reserved pending byte boundary under `max_tenants = 2`.
    let (t2_p1, _t2_ack1, _t2_cp1) = make_pending_and_ack(&t2, 1, 0x41);
    store.record_pending_intent(&t2_p1)?;
    // `t1` is already admitted, so it can still record a new pending intent while `t3` fails.
    let (t1_p4, _, _) = make_pending_and_ack(&t1, 4, 0x44);
    store.record_pending_intent(&t1_p4)?;
    let (t3_p1, _, _) = make_pending_and_ack(&t3, 1, 0x45);
    assert!(matches!(
        store.record_pending_intent(&t3_p1),
        Err(LocalStoreError::CapacityExceeded(_))
    ));

    // Test exact per-tenant pending byte reservation (`per_tenant_pending_bytes = max_bytes / 2`)
    // using valid duplicate lines for `t2` (so `t2` has only 1 distinct sequence < `max_pending`).
    let dup_dir = temp_dir("floor-pending-byte-boundary");
    let (d_p1, _, _) = make_pending_and_ack(&t2, 1, 0x51);
    let (d_p2, _, _) = make_pending_and_ack(&t2, 2, 0x52);
    let line1 = encode_pending(&d_p1);
    let line2 = encode_pending(&d_p2);
    // `per_tenant_pending_bytes` = `line1.len() * 3 + line2.len()` (exact fit for 3 dups + line2),
    // large enough to satisfy `open_with_tenant_limits(..., 2, 2)`.
    let exact_per_tenant = (line1.len() as u64) * 3 + (line2.len() as u64);
    let dup_max_bytes = exact_per_tenant * 2;
    let mut dup_store = LocalFloorStore::open_with_tenant_limits(&dup_dir, dup_max_bytes, 2, 2)?;
    // Write 3 valid duplicate copies of `d_p1` (still only 1 distinct sequence for `t2`).
    let mut seeded = String::new();
    for _ in 0..3 {
        seeded.push_str(&line1);
    }
    let _ = atomic_write_raw_unchecked(
        &dup_dir,
        PENDING_JOURNAL_FILE,
        seeded.as_bytes(),
        dup_max_bytes,
    )?;
    // Exact boundary `tenant_pending_bytes + line2.len() == exact_per_tenant` SUCCEEDS.
    dup_store.record_pending_intent(&d_p2)?;

    // Now with 1 byte tighter budget (`exact_per_tenant - 1` per tenant -> `dup_max_bytes - 2`),
    // adding `d_p2` exceeds `per_tenant_pending_bytes` by 1 byte and FAILS with `CapacityExceeded`.
    let dup_dir_tight = temp_dir("floor-pending-byte-over");
    let tight_total = (exact_per_tenant - 1) * 2;
    let mut dup_store_tight =
        LocalFloorStore::open_with_tenant_limits(&dup_dir_tight, tight_total, 2, 2)?;
    let _ = atomic_write_raw_unchecked(
        &dup_dir_tight,
        PENDING_JOURNAL_FILE,
        seeded.as_bytes(),
        tight_total,
    )?;
    assert!(matches!(
        dup_store_tight.record_pending_intent(&d_p2),
        Err(LocalStoreError::CapacityExceeded(_))
    ));

    // 6. `quarantine_unrelated_floor_entries`: missing `floors/` returns `Ok(empty)`, while a
    // non-directory `floors` path fails closed with `Err(InvalidInput)`.
    let q_dir = temp_dir("floor-quarantine-missing-and-err");
    let _ = LocalFloorStore::open(&q_dir)?;
    fs::remove_dir(q_dir.join("floors"))?;
    let q_empty = LocalFloorStore::quarantine_unrelated_floor_entries(&q_dir)?;
    assert!(q_empty.quarantined_names.is_empty());
    fs::write(q_dir.join("floors"), b"not-a-dir")?;
    assert!(matches!(
        LocalFloorStore::quarantine_unrelated_floor_entries(&q_dir),
        Err(LocalStoreError::InvalidInput(_))
    ));

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&dup_dir);
    let _ = fs::remove_dir_all(&dup_dir_tight);
    let _ = fs::remove_dir_all(&q_dir);
    Ok(())
}

#[test]
fn multi_tenant_auto_compaction_prevents_noisy_neighbor_floor_stall_and_respects_zero_reclaim()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("floor-multitenant-autocompact");
    let t_noisy = sample_tenant("c1")?;
    let t_sibling = sample_tenant("c2")?;
    let (p_ref, _, cp_ref) = make_pending_and_ack(&t_noisy, 1, 0x01);
    let floor_line_len = encode_checkpoint(&cp_ref).len() as u64;
    let pending_line_len = encode_pending(&p_ref).len() as u64;
    // Room for 4 floor lines and 2 admitted tenants (1 pending each).
    let max_bytes = (floor_line_len * 4)
        .max(pending_line_len * 2)
        .max(MAX_PENDING_RECORD_BYTES * 2);
    let mut store = LocalFloorStore::open_with_tenant_limits(&dir, max_bytes, 1, 2)?;
    assert_eq!(store.max_tenants(), 2);

    // Tenant A advances repeatedly until `floors.journal` has zero spare room for another line.
    let line_capacity = usize::try_from(max_bytes / floor_line_len).unwrap_or(4);
    for epoch in 1..=(line_capacity as u64) {
        let (p, ack, cp) = make_pending_and_ack(&t_noisy, epoch, epoch as u8);
        store.record_pending_intent(&p)?;
        store.commit_anchored_advance(&p, &ack, cp.clone(), Some(&asserted_anchor(&cp)?))?;
    }
    assert!(
        store.journal_status()?.active_bytes + floor_line_len > max_bytes,
        "floors.journal must be full before sibling commit"
    );
    assert!(!dir.join("floors.journal.gen.00000001").exists());

    // Sibling tenant B commits cleanly without stalling: `commit_anchored_advance` compacts
    // `floors.journal` automatically under the exclusive lock and archives Tenant A's history.
    let (pb, ackb, cpb) = make_pending_and_ack(&t_sibling, 1, 0xB1);
    store.record_pending_intent(&pb)?;
    store.commit_anchored_advance(&pb, &ackb, cpb.clone(), Some(&asserted_anchor(&cpb)?))?;
    assert!(dir.join("floors.journal.gen.00000001").exists());
    assert_eq!(store.current_floor(&t_sibling)?, Some(cpb.clone()));
    assert_eq!(
        store.current_floor(&t_noisy)?.map(|c| c.epoch),
        Some(line_capacity as u64)
    );
    assert_eq!(store.read_journal()?.len(), 2);

    // When `reclaimable_bytes == 0` (retained latest checkpoints fill `max_bytes` completely,
    // even when stored in reverse tenant order so compaction would otherwise reorder and
    // create an archive), `commit_anchored_advance` fails closed with `CapacityExceeded`
    // WITHOUT creating a spurious generation archive or rewriting `floors.journal`.
    let tight_dir = temp_dir("floor-zero-reclaim-cap");
    let tight_open_max = (MAX_PENDING_RECORD_BYTES * 2).max(MAX_FLOOR_RECORD_BYTES * 3);
    let mut tight = LocalFloorStore::open_with_tenant_limits(&tight_dir, tight_open_max, 1, 2)?;
    let (pa1, acka1, cpa1) = make_pending_and_ack(&t_noisy, 1, 0x11);
    let (pb1, ackb1, cpb1) = make_pending_and_ack(&t_sibling, 1, 0x22);
    // Commit the lexicographically larger tenant (`t_sibling`) first so `floors.journal`
    // differs in line order from canonical sorted compaction output while having
    // `reclaimable_bytes == 0`.
    tight.record_pending_intent(&pb1)?;
    tight.commit_anchored_advance(&pb1, &ackb1, cpb1.clone(), Some(&asserted_anchor(&cpb1)?))?;
    tight.record_pending_intent(&pa1)?;
    tight.commit_anchored_advance(&pa1, &acka1, cpa1.clone(), Some(&asserted_anchor(&cpa1)?))?;
    let journal_before_tight_fail = fs::read(tight_dir.join(FLOORS_JOURNAL_FILE))?;
    // Record a pending intent for epoch 2 under larger budget, then reopen with
    // `max_bytes == floor_line_len * 2` (exact size of the 2 retained checkpoints, 0 reclaimable).
    let (pa2, acka2, cpa2) = make_pending_and_ack(&t_noisy, 2, 0x33);
    tight.record_pending_intent(&pa2)?;
    // Reopening a 2-tenant store with `max_tenants = 1` fails closed immediately.
    assert!(matches!(
        LocalFloorStore::open_with_tenant_limits(&tight_dir, MAX_FLOOR_RECORD_BYTES * 2, 1, 1),
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    let mut tight_reopened =
        LocalFloorStore::open_with_max_bytes_and_tenants(&tight_dir, floor_line_len * 2, 2)?;
    assert_eq!(tight_reopened.journal_status()?.reclaimable_bytes, 0);
    assert!(matches!(
        tight_reopened.commit_anchored_advance(
            &pa2,
            &acka2,
            cpa2.clone(),
            Some(&asserted_anchor(&cpa2)?)
        ),
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    assert!(list_generation_files(&tight_dir, FLOORS_JOURNAL_FILE)?.is_empty());
    assert_eq!(
        fs::read(tight_dir.join(FLOORS_JOURNAL_FILE))?,
        journal_before_tight_fail
    );

    // Default `LocalFloorStore::open` exposes `max_tenants() == 1_024`.
    let def_dir = temp_dir("floor-default-max-tenants");
    let def_store = LocalFloorStore::open(&def_dir)?;
    assert_eq!(def_store.max_tenants(), 1_024);

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&tight_dir);
    let _ = fs::remove_dir_all(&def_dir);
    Ok(())
}

#[test]
fn open_floor_store_handle_fails_closed_when_root_disappears_or_is_swapped()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("floor-root-swap");
    let t = sample_tenant("c3")?;
    let mut store = LocalFloorStore::open(&dir)?;
    let (p1, ack1, cp1) = make_pending_and_ack(&t, 1, 0x11);
    store.record_pending_intent(&p1)?;
    store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?))?;
    let (p2, ack2, cp2) = make_pending_and_ack(&t, 2, 0x22);

    // Tamper `.munio-store-kind` in place -> StoreKindMismatch across reads and writes.
    fs::write(dir.join(".munio-store-kind"), "munio-receipt-journal-v1\n")?;
    assert!(matches!(
        store.current_floor(&t),
        Err(LocalStoreError::StoreKindMismatch {
            expected: "munio-floor-store-v1",
            ..
        })
    ));
    assert!(matches!(
        store.read_journal(),
        Err(LocalStoreError::StoreKindMismatch {
            expected: "munio-floor-store-v1",
            ..
        })
    ));
    assert!(matches!(
        store.journal_status(),
        Err(LocalStoreError::StoreKindMismatch {
            expected: "munio-floor-store-v1",
            ..
        })
    ));
    assert!(matches!(
        store.record_pending_intent(&p2),
        Err(LocalStoreError::StoreKindMismatch {
            expected: "munio-floor-store-v1",
            ..
        })
    ));
    assert!(matches!(
        store.withdraw_pending_intent(&t, 2),
        Err(LocalStoreError::StoreKindMismatch {
            expected: "munio-floor-store-v1",
            ..
        })
    ));
    assert!(matches!(
        store.recover_pending(),
        Err(LocalStoreError::StoreKindMismatch {
            expected: "munio-floor-store-v1",
            ..
        })
    ));
    assert!(matches!(
        store.compact_floor_journal(),
        Err(LocalStoreError::StoreKindMismatch {
            expected: "munio-floor-store-v1",
            ..
        })
    ));
    assert!(matches!(
        store.compact_if_needed(),
        Err(LocalStoreError::StoreKindMismatch {
            expected: "munio-floor-store-v1",
            ..
        })
    ));
    assert!(matches!(
        store.commit_anchored_advance(&p2, &ack2, cp2.clone(), Some(&asserted_anchor(&cp2)?)),
        Err(LocalStoreError::StoreKindMismatch {
            expected: "munio-floor-store-v1",
            ..
        })
    ));

    // Remove root directory -> StoreNotFound without recreating `dir`.
    fs::remove_dir_all(&dir)?;
    assert!(matches!(
        store.current_floor(&t),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(matches!(
        store.read_journal(),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(matches!(
        store.journal_status(),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(matches!(
        store.record_pending_intent(&p2),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(matches!(
        store.commit_anchored_advance(&p2, &ack2, cp2.clone(), Some(&asserted_anchor(&cp2)?)),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(!dir.exists());

    // Replace with empty dir -> StoreNotFound without dropping `.munio.lock`.
    crate::staging::test_create_dir_all_owner_only(&dir)?;
    assert!(matches!(
        store.current_floor(&t),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(matches!(
        store.record_pending_intent(&p2),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(!dir.join(".munio.lock").exists());

    // Replace with a freshly opened floor store at the same path -> stale handle (and its
    // clone) MUST fail closed on Unix due to root `(dev, ino)` mismatch.
    #[cfg(unix)]
    {
        let _fresh = LocalFloorStore::open(&dir)?;
        let cloned = store.clone();
        assert!(matches!(
            store.current_floor(&t),
            Err(LocalStoreError::StoreNotFound)
        ));
        assert!(matches!(
            cloned.current_floor(&t),
            Err(LocalStoreError::StoreNotFound)
        ));
        assert!(matches!(
            store.record_pending_intent(&p2),
            Err(LocalStoreError::StoreNotFound)
        ));
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn post_commit_cache_refresh_errors_propagate_and_compaction_warms_cache()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("floor-cache-refresh-err");
    let t = sample_tenant("c4")?;
    let mut store = LocalFloorStore::open(&dir)?;
    let (p1, ack1, cp1) = make_pending_and_ack(&t, 1, 0x11);
    let (p2, ack2, cp2) = make_pending_and_ack(&t, 2, 0x22);

    // 1. Injected post-append cache refresh error propagates from `commit_anchored_advance`
    //    while leaving `commit.wal` intact for idempotent recovery on the next call.
    store.record_pending_intent(&p1)?;
    {
        let _fault = fault_injection::arm();
        fault_injection::fail_next_floor_cache_refreshes(1);
        assert!(matches!(
            store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?)),
            Err(LocalStoreError::Io(_))
        ));
    }
    assert!(dir.join(COMMIT_WAL_FILE).exists());
    assert_eq!(store.current_floor(&t)?, Some(cp1));
    assert!(!dir.join(COMMIT_WAL_FILE).exists());

    // 2. Normal advance + `compact_floor_journal` warms the cache so the very next
    //    `current_floor()` takes the Unix noop fast path without a full reload.
    store.record_pending_intent(&p2)?;
    store.commit_anchored_advance(&p2, &ack2, cp2.clone(), Some(&asserted_anchor(&cp2)?))?;
    let (_, _, full_before) = store.floor_sync_stats()?;
    let _ = store.compact_floor_journal()?;
    assert_eq!(store.current_floor(&t)?, Some(cp2.clone()));
    #[cfg(unix)]
    {
        let (noops_after, _, full_after) = store.floor_sync_stats()?;
        assert!(noops_after >= 1);
        assert_eq!(full_after, full_before);
    }
    #[cfg(not(unix))]
    let _ = full_before;

    // 3. Injected post-compaction cache refresh error propagates from `compact_floor_journal`
    //    while leaving compacted state durable on disk.
    let (p3, ack3, cp3) = make_pending_and_ack(&t, 3, 0x33);
    store.record_pending_intent(&p3)?;
    store.commit_anchored_advance(&p3, &ack3, cp3.clone(), Some(&asserted_anchor(&cp3)?))?;
    {
        let _fault = fault_injection::arm();
        fault_injection::fail_next_floor_cache_refreshes(1);
        assert!(matches!(
            store.compact_floor_journal(),
            Err(LocalStoreError::Io(_))
        ));
    }
    assert_eq!(store.current_floor(&t)?, Some(cp3));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn floor_journal_duplicate_and_divergence_diagnostics_are_exact() -> Result<(), LocalStoreError> {
    let dir = temp_dir("floor-dup-and-divergence");
    let t = sample_tenant("c5")?;
    let mut store = LocalFloorStore::open(&dir)?;
    let (p1, ack1, cp1) = make_pending_and_ack(&t, 1, 0x11);
    let (p2, _, cp2) = make_pending_and_ack(&t, 2, 0x22);
    let (p3, _, _) = make_pending_and_ack(&t, 3, 0x33);
    store.record_pending_intent(&p1)?;
    store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?))?;

    let floor_path = dir.join("floors").join(floor_file_name(&t));
    let journal_path = dir.join(FLOORS_JOURNAL_FILE);
    let line1 = encode_checkpoint(&cp1);
    let line2 = encode_checkpoint(&cp2);

    // 1. Exact duplicate valid line in `floors.journal` is accepted idempotently by
    //    `latest_journal_entry_for_tenant` (`record_pending_intent`) and `current_floor`.
    fs::write(&journal_path, format!("{line1}{line1}"))?;
    assert_eq!(store.current_floor(&t)?, Some(cp1.clone()));
    store.record_pending_intent(&p2)?;

    // 2. Conflicting digest at the same epoch fails closed with the exact diagnostic.
    let cp1_conflict = FloorCheckpoint {
        tenant_id: t.clone(),
        epoch: 1,
        state_digest: digest(0x99),
    };
    let line1_conflict = encode_checkpoint(&cp1_conflict);
    fs::write(&journal_path, format!("{line1}{line1_conflict}"))?;
    assert!(matches!(
        store.record_pending_intent(&p3),
        Err(LocalStoreError::CorruptedRecord(
            "conflicting floor journal entries for same tenant epoch"
        ))
    ));

    // 3. All three active-vs-journal divergence branches return their exact diagnostics on
    //    BOTH `read_verified_floor_unlocked` (`record_pending_intent`) AND
    //    `read_verified_floor_cached_locked` (`current_floor`).
    // (a) journal epoch > active epoch
    fs::write(&floor_path, &line1)?;
    fs::write(&journal_path, format!("{line1}{line2}"))?;
    assert!(matches!(
        store.record_pending_intent(&p3),
        Err(LocalStoreError::CorruptedRecord(
            "floor journal epoch exceeds active floor file"
        ))
    ));
    assert!(matches!(
        store.current_floor(&t),
        Err(LocalStoreError::CorruptedRecord(
            "floor journal epoch exceeds active floor file"
        ))
    ));

    // (b) journal epoch == active epoch with divergent digest
    fs::write(&floor_path, &line1_conflict)?;
    fs::write(&journal_path, &line1)?;
    assert!(matches!(
        store.record_pending_intent(&p3),
        Err(LocalStoreError::CorruptedRecord(
            "floor journal digest diverges from active floor file"
        ))
    ));
    assert!(matches!(
        store.current_floor(&t),
        Err(LocalStoreError::CorruptedRecord(
            "floor journal digest diverges from active floor file"
        ))
    ));

    // (c) journal epoch < active epoch
    fs::write(&floor_path, &line2)?;
    fs::write(&journal_path, &line1)?;
    assert!(matches!(
        store.record_pending_intent(&p3),
        Err(LocalStoreError::CorruptedRecord(
            "active floor file does not match latest floor journal entry"
        ))
    ));
    assert!(matches!(
        store.current_floor(&t),
        Err(LocalStoreError::CorruptedRecord(
            "active floor file does not match latest floor journal entry"
        ))
    ));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[cfg(unix)]
#[test]
fn floors_subdir_confinement_rejects_symlinks_and_protects_outside_files()
-> Result<(), LocalStoreError> {
    use std::os::unix::fs::symlink;

    let t = sample_tenant("83")?;
    let external = temp_dir("floors-symlink-outside");
    fs::create_dir_all(&external)?;
    let ext_tmp = external.join(".tmp.sentinel.42.1");
    let ext_dot = external.join(".DS_Store");
    let ext_floor = external.join(floor_file_name(&t));
    fs::write(&ext_tmp, b"outside-tmp-sentinel")?;
    fs::write(&ext_dot, b"outside-dot-sentinel")?;
    fs::write(&ext_floor, b"outside-floor-sentinel")?;

    // 1. Pre-existing symlinked store root fails closed on open without touching target.
    let symlink_root = temp_dir("floor-symlink-root");
    symlink(&external, &symlink_root)?;
    assert!(matches!(
        LocalFloorStore::open(&symlink_root),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert_eq!(fs::read(&ext_tmp)?, b"outside-tmp-sentinel");
    let _ = fs::remove_file(&symlink_root);

    // 2. Pre-existing `root/floors -> external` fails closed on `open` BEFORE any orphan
    //    reclamation or floor writes, leaving every outside file untouched.
    let dir_pre = temp_dir("floors-symlink-pre-open");
    crate::staging::test_create_dir_all_owner_only(&dir_pre)?;
    symlink(&external, dir_pre.join("floors"))?;
    assert!(matches!(
        LocalFloorStore::open(&dir_pre),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert_eq!(fs::read(&ext_tmp)?, b"outside-tmp-sentinel");
    assert_eq!(fs::read(&ext_dot)?, b"outside-dot-sentinel");
    assert_eq!(fs::read(&ext_floor)?, b"outside-floor-sentinel");
    let _ = fs::remove_dir_all(&dir_pre);

    // 3. Live handle + clone + all static repair paths fail closed if `floors/` is swapped
    //    with a symlink to `external`, leaving all outside files untouched.
    let dir = temp_dir("floors-symlink-live");
    let mut store = LocalFloorStore::open(&dir)?;
    let cloned = store.clone();
    let (p1, ack1, cp1) = make_pending_and_ack(&t, 1, 0x41);
    store.record_pending_intent(&p1)?;
    store.commit_anchored_advance(&p1, &ack1, cp1, None)?;
    let (p2, ack2, cp2) = make_pending_and_ack(&t, 2, 0x42);
    store.record_pending_intent(&p2)?;
    let (p3, _, _) = make_pending_and_ack(&t, 3, 0x43);

    fs::remove_dir_all(dir.join("floors"))?;
    symlink(&external, dir.join("floors"))?;

    assert!(matches!(
        store.current_floor(&t),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        cloned.current_floor(&t),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        store.read_journal(),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        store.journal_status(),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        store.record_pending_intent(&p3),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        store.withdraw_pending_intent(&t, 2),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        store.recover_pending(),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        store.commit_anchored_advance(&p2, &ack2, cp2, None),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        store.compact_floor_journal(),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        store.compact_if_needed(),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        LocalFloorStore::repair_torn_journal_tail(&dir),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        LocalFloorStore::quarantine_unrelated_floor_entries(&dir),
        Err(LocalStoreError::InvalidInput(_))
    ));
    fs::write(dir.join(COMMIT_WAL_FILE), b"corrupt-wal-bytes")?;
    assert!(matches!(
        LocalFloorStore::repair_corrupt_wal(&dir),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert_eq!(fs::read(&ext_tmp)?, b"outside-tmp-sentinel");
    assert_eq!(fs::read(&ext_dot)?, b"outside-dot-sentinel");
    assert_eq!(fs::read(&ext_floor)?, b"outside-floor-sentinel");

    // 4. Replacing `floors/` with a freshly created real directory (even if Linux/Unix would
    //    otherwise recycle inodes) fails closed with `StoreNotFound` because `LocalFloorStore`
    //    pins `floors_id`.
    fs::remove_file(dir.join("floors"))?;
    fs::create_dir(dir.join("floors"))?;
    assert!(matches!(
        store.current_floor(&t),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(matches!(
        cloned.read_journal(),
        Err(LocalStoreError::StoreNotFound)
    ));

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&external);
    Ok(())
}

#[test]
fn floor_repair_with_limits_recovers_oversized_journals_and_rejects_invalid_bounds()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("floor-repair-with-limits");
    let t = sample_tenant("d2")?;

    // Invalid bounds are rejected across all three `*_with_limits` repair entry points.
    assert!(matches!(
        LocalFloorStore::repair_torn_journal_tail_with_limits(&dir, 0, 1, 1),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        LocalFloorStore::repair_corrupt_wal_with_limits(&dir, 1024, 10, 10),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        LocalFloorStore::quarantine_unrelated_floor_entries_with_limits(&dir, 1024, 0, 1),
        Err(LocalStoreError::InvalidInput(_))
    ));

    // Failed open on a populated foreign directory leaves NO `.munio.lock` behind.
    let foreign = temp_dir("floor-foreign-no-lock");
    crate::staging::test_create_dir_all_owner_only(&foreign)?;
    fs::write(foreign.join("existing.txt"), b"hello")?;
    assert!(matches!(
        LocalFloorStore::open(&foreign),
        Err(LocalStoreError::InvalidInput(
            "cannot initialize store in a non-empty directory"
        ))
    ));
    assert!(!foreign.join(".munio.lock").exists());
    let _ = fs::remove_dir_all(&foreign);

    // Configure a store whose `max_bytes` exceeds `MAX_STAGED_FILE_BYTES` (16 MiB + 1 MiB)
    // and construct a >16 MiB `pending.journal` with a torn trailing line plus a pending WAL.
    let large_max_bytes = MAX_STAGED_FILE_BYTES + (1024 * 1024);
    let max_pending = 200;
    let max_tenants = 4;
    let mut store =
        LocalFloorStore::open_with_tenant_limits(&dir, large_max_bytes, max_pending, max_tenants)?;
    let (pending_1, ack_1, cp_1) = make_pending_and_ack(&t, 1, 0x31);
    store.record_pending_intent(&pending_1)?;
    store.commit_anchored_advance(
        &pending_1,
        &ack_1,
        cp_1.clone(),
        Some(&asserted_anchor(&cp_1)?),
    )?;
    drop(store);

    // Fill `pending.journal` just past `MAX_STAGED_FILE_BYTES` with valid duplicate pending
    // lines for sequence 2, plus a torn trailing fragment.
    let (pending_2, _ack_2, cp_2) = make_pending_and_ack(&t, 2, 0x32);
    let pending_line = encode_pending(&pending_2);
    let repeat_count =
        (usize::try_from(MAX_STAGED_FILE_BYTES).unwrap_or(0) / pending_line.len()) + 2;
    let mut oversized_pending = String::with_capacity(pending_line.len() * repeat_count + 32);
    for _ in 0..repeat_count {
        oversized_pending.push_str(&pending_line);
    }
    let torn_fragment = b"pending-v1|torn-tail";
    let mut raw_pending = oversized_pending.into_bytes();
    raw_pending.extend_from_slice(torn_fragment);
    assert!((raw_pending.len() as u64) > MAX_STAGED_FILE_BYTES);
    assert!((raw_pending.len() as u64) < large_max_bytes);
    fs::write(dir.join(PENDING_JOURNAL_FILE), &raw_pending)?;

    // Also stage a valid `commit.wal` for sequence 2 so WAL replay runs during repair under
    // the configured oversized limits.
    let wal = CommitWalEntry {
        pending: pending_2,
        anchor: Some(cp_2.clone()),
    };
    fs::write(dir.join(COMMIT_WAL_FILE), encode_wal(&wal))?;

    // Default `repair_torn_journal_tail` (16 MiB cap) rejects the >16 MiB journal cleanly.
    assert!(matches!(
        LocalFloorStore::repair_torn_journal_tail(&dir),
        Err(LocalStoreError::InvalidInput(_))
    ));

    // `repair_torn_journal_tail_with_limits` with the configured bounds repairs the torn tail
    // AND replays `commit.wal` cleanly!
    let repaired = LocalFloorStore::repair_torn_journal_tail_with_limits(
        &dir,
        large_max_bytes,
        max_pending,
        max_tenants,
    )?;
    assert_eq!(repaired.floors_torn_bytes, None);
    assert_eq!(repaired.pending_torn_bytes, Some(torn_fragment.to_vec()));
    assert!(!dir.join(COMMIT_WAL_FILE).exists());

    // `repair_corrupt_wal_with_limits` also handles stores with >16 MiB `pending.journal`.
    fs::write(
        dir.join(PENDING_JOURNAL_FILE),
        &raw_pending[..raw_pending.len() - torn_fragment.len()],
    )?;
    fs::write(dir.join(COMMIT_WAL_FILE), b"not-a-valid-wal\n")?;
    assert!(matches!(
        LocalFloorStore::repair_corrupt_wal(&dir),
        Err(LocalStoreError::InvalidInput(_))
    ));
    let quarantined_wal = LocalFloorStore::repair_corrupt_wal_with_limits(
        &dir,
        large_max_bytes,
        max_pending,
        max_tenants,
    )?;
    assert_eq!(
        quarantined_wal.as_deref(),
        Some(b"not-a-valid-wal\n".as_slice())
    );
    assert!(!dir.join(COMMIT_WAL_FILE).exists());

    // `quarantine_unrelated_floor_entries_with_limits` respects explicit `max_bytes`.
    let small_clutter = vec![b'x'; 2048];
    fs::write(dir.join("floors").join(".DS_Store"), &small_clutter)?;
    assert!(matches!(
        LocalFloorStore::quarantine_unrelated_floor_entries_with_limits(&dir, 1024, 1, 1),
        Err(LocalStoreError::InvalidInput(_))
    ));
    let q = LocalFloorStore::quarantine_unrelated_floor_entries_with_limits(
        &dir,
        large_max_bytes,
        max_pending,
        max_tenants,
    )?;
    assert_eq!(q.quarantined_names, vec![String::from(".DS_Store")]);

    // Reopen with configured limits and verify epoch 2 was durably committed.
    let reopened =
        LocalFloorStore::open_with_tenant_limits(&dir, large_max_bytes, max_pending, max_tenants)?;
    assert_eq!(reopened.current_floor(&t)?, Some(cp_2));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn repair_corrupt_wal_compacts_superseded_pending_intents_to_preserve_quota()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("floor-corrupt-wal-pending-compact");
    let t1 = sample_tenant("e1")?;
    let t2 = sample_tenant("e2")?;
    let max_bytes = MAX_PENDING_RECORD_BYTES * 4;
    let mut store = LocalFloorStore::open_with_tenant_limits(&dir, max_bytes, 1, 2)?;

    let (p1, ack1, cp1) = make_pending_and_ack(&t1, 1, 0x11);
    store.record_pending_intent(&p1)?;
    store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?))?;

    // Record an unresolved future intent for t2 (must be retained across repair).
    let (p2_t2, _, _) = make_pending_and_ack(&t2, 2, 0x22);
    store.record_pending_intent(&p2_t2)?;

    // Simulate crash after active floor + floors.journal committed t1@1 but before pending.journal
    // purged t1@1, paired with a corrupted commit.wal.
    let stale_pending = format!("{}{}", encode_pending(&p1), encode_pending(&p2_t2));
    fs::write(dir.join(PENDING_JOURNAL_FILE), stale_pending.as_bytes())?;
    fs::write(dir.join(COMMIT_WAL_FILE), b"corrupt-wal-payload\n")?;

    let quarantined = LocalFloorStore::repair_corrupt_wal_with_limits(&dir, max_bytes, 1, 2)?;
    assert_eq!(
        quarantined.as_deref(),
        Some(b"corrupt-wal-payload\n".as_slice())
    );

    let mut reopened = LocalFloorStore::open_with_tenant_limits(&dir, max_bytes, 1, 2)?;
    assert_eq!(reopened.recover_pending()?, vec![p2_t2]);
    // With superseded t1@1 compacted out of pending.journal, t1 can record sequence 2 despite
    // max_pending_intents_per_tenant = 1.
    let (p2_t1, _, _) = make_pending_and_ack(&t1, 2, 0x33);
    reopened.record_pending_intent(&p2_t1)?;

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn floor_and_pending_generation_archives_enforce_retention_cap_and_prune()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("floor-archive-retention-and-prune");
    let t = sample_tenant("e3")?;
    let mut store = LocalFloorStore::open(&dir)?;

    let (p1, ack1, cp1) = make_pending_and_ack(&t, 1, 0x01);
    store.record_pending_intent(&p1)?;
    store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?))?;
    let (p2, ack2, cp2) = make_pending_and_ack(&t, 2, 0x02);
    store.record_pending_intent(&p2)?;
    store.commit_anchored_advance(&p2, &ack2, cp2.clone(), Some(&asserted_anchor(&cp2)?))?;

    // First compaction archives generation 1; immediate repeat compaction is a no-op with zero
    // extra archives.
    let first = store.compact_floor_journal()?;
    assert_eq!(
        first.archived_generation.as_deref(),
        Some("floors.journal.gen.00000001")
    );
    let repeat = store.compact_floor_journal()?;
    assert_eq!(repeat.archived_generation, None);
    assert_eq!(list_generation_files(&dir, FLOORS_JOURNAL_FILE)?.len(), 1);

    // Populate remaining generation archive slots up to DEFAULT_MAX_FLOOR_GENERATION_ARCHIVES
    // so the cap is hit cleanly.
    for gen_idx in 2..=DEFAULT_MAX_FLOOR_GENERATION_ARCHIVES {
        fs::write(
            dir.join(format!("floors.journal.gen.{gen_idx:08}")),
            encode_checkpoint(&cp1).as_bytes(),
        )?;
    }
    let (p3, ack3, cp3) = make_pending_and_ack(&t, 3, 0x03);
    store.record_pending_intent(&p3)?;
    store.commit_anchored_advance(&p3, &ack3, cp3.clone(), Some(&asserted_anchor(&cp3)?))?;
    assert!(matches!(
        store.compact_floor_journal(),
        Err(LocalStoreError::CapacityExceeded(_))
    ));

    // Pruning oldest archives retains the newest 2 and restores compaction headroom.
    assert_eq!(store.prune_floor_generation_archives(2)?, 62);
    assert_eq!(store.prune_floor_generation_archives(2)?, 0);
    let remaining_floor_gens = list_generation_files(&dir, FLOORS_JOURNAL_FILE)?;
    assert_eq!(
        remaining_floor_gens,
        vec![
            String::from("floors.journal.gen.00000063"),
            String::from("floors.journal.gen.00000064"),
        ]
    );
    let post_prune = store.compact_floor_journal()?;
    assert_eq!(
        post_prune.archived_generation.as_deref(),
        Some("floors.journal.gen.00000065")
    );

    // Pending generation archive cap rotates oldest archive automatically so withdrawal
    // cannot stall at the retention cap, while explicit pruning also works.
    let (p4, _, _) = make_pending_and_ack(&t, 4, 0x04);
    store.record_pending_intent(&p4)?;
    for gen_idx in 1..=DEFAULT_MAX_PENDING_GENERATION_ARCHIVES {
        fs::write(
            dir.join(format!("pending.journal.gen.{gen_idx:08}")),
            encode_pending(&p4).as_bytes(),
        )?;
    }
    let status_at_pending_cap = store.journal_status()?;
    assert_eq!(
        status_at_pending_cap.pending_archive_count,
        DEFAULT_MAX_PENDING_GENERATION_ARCHIVES
    );
    assert_eq!(status_at_pending_cap.pending_archive_headroom, 0);
    let withdrawn_at_cap = store.withdraw_pending_intent(&t, 4)?;
    assert_eq!(
        withdrawn_at_cap.archived_generation.as_deref(),
        Some("pending.journal.gen.00000065")
    );
    assert_eq!(withdrawn_at_cap.removed_entries, 1);
    let pending_gens_after_auto_rotate = list_generation_files(&dir, PENDING_JOURNAL_FILE)?;
    assert_eq!(
        pending_gens_after_auto_rotate.len(),
        DEFAULT_MAX_PENDING_GENERATION_ARCHIVES
    );
    assert!(!dir.join("pending.journal.gen.00000001").exists());
    assert!(dir.join("pending.journal.gen.00000002").exists());
    assert!(dir.join("pending.journal.gen.00000065").exists());

    assert_eq!(store.prune_pending_generation_archives(1)?, 63);
    assert_eq!(store.prune_pending_generation_archives(5)?, 0);
    assert_eq!(
        list_generation_files(&dir, PENDING_JOURNAL_FILE)?,
        vec![String::from("pending.journal.gen.00000065")]
    );
    let (p5, _, _) = make_pending_and_ack(&t, 5, 0x05);
    store.record_pending_intent(&p5)?;
    let withdrawn = store.withdraw_pending_intent(&t, 5)?;
    assert_eq!(
        withdrawn.archived_generation.as_deref(),
        Some("pending.journal.gen.00000066")
    );
    assert_eq!(withdrawn.removed_entries, 1);
    let status_after = store.journal_status()?;
    assert_eq!(status_after.pending_archive_count, 2);
    assert_eq!(
        status_after.pending_archive_headroom,
        DEFAULT_MAX_PENDING_GENERATION_ARCHIVES - 2
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn floor_store_commits_recovers_and_repairs_wal_at_minimum_max_bytes_bound()
-> Result<(), LocalStoreError> {
    // `validate_floor_tenant_limits` permits `max_bytes == MAX_FLOOR_RECORD_BYTES * 2` (`380`),
    // which is smaller than a `Some(anchor)` `wal-v2` record (`430` bytes max). Verify commit,
    // reopen WAL recovery, and corrupt-WAL quarantine all succeed with dedicated
    // `MAX_COMMIT_WAL_RECORD_BYTES` headroom.
    let dir = temp_dir("floor-min-max-bytes-wal");
    let t = sample_tenant("e4")?;
    let mut store =
        LocalFloorStore::open_with_tenant_limits(&dir, MAX_FLOOR_RECORD_BYTES * 2, 1, 1)?;

    let base_epoch: u64 = 10_000_000_000_000_000_000;
    let base_cp = FloorCheckpoint {
        tenant_id: t.clone(),
        epoch: base_epoch,
        state_digest: digest(0xA0),
    };
    let encoded_base = encode_checkpoint(&base_cp);
    assert_eq!(encoded_base.len() as u64, MAX_FLOOR_RECORD_BYTES);
    fs::write(dir.join("floors").join(floor_file_name(&t)), &encoded_base)?;
    fs::write(dir.join(FLOORS_JOURNAL_FILE), &encoded_base)?;

    let max_epoch = base_epoch + 1;
    let max_pending = PendingAdvance {
        tenant_id: t.clone(),
        trust_root_id: u64::MAX,
        role_id: u64::MAX,
        sequence: max_epoch,
        checkpoint_digest: digest(0xA1),
    };
    let max_cp = FloorCheckpoint {
        tenant_id: t.clone(),
        epoch: max_epoch,
        state_digest: digest(0xA1),
    };
    let max_ack = AnchorAckState::asserted_verified(AnchorAckRecord::asserted_verified(
        t.clone(),
        u64::MAX,
        u64::MAX,
        max_epoch,
        digest(0xA1),
    ));
    let encoded_max_wal = encode_wal(&CommitWalEntry {
        pending: max_pending.clone(),
        anchor: Some(max_cp.clone()),
    });
    assert_eq!(encoded_max_wal.len() as u64, MAX_COMMIT_WAL_RECORD_BYTES);
    assert!(encoded_max_wal.len() as u64 > MAX_FLOOR_RECORD_BYTES * 2);

    store.record_pending_intent(&max_pending)?;
    store.commit_anchored_advance(
        &max_pending,
        &max_ack,
        max_cp.clone(),
        Some(&asserted_anchor(&max_cp)?),
    )?;
    assert_eq!(store.current_floor(&t)?, Some(max_cp.clone()));
    assert!(!dir.join(COMMIT_WAL_FILE).exists());
    drop(store);

    // Stage a 430-byte `commit.wal` on a fresh minimum-bound store and verify `open` recovers
    // it idempotently.
    let rec_dir = temp_dir("floor-min-max-bytes-wal-recover");
    let mut rec_store =
        LocalFloorStore::open_with_tenant_limits(&rec_dir, MAX_FLOOR_RECORD_BYTES * 2, 1, 1)?;
    fs::write(
        rec_dir.join("floors").join(floor_file_name(&t)),
        &encoded_base,
    )?;
    fs::write(rec_dir.join(FLOORS_JOURNAL_FILE), &encoded_base)?;
    rec_store.record_pending_intent(&max_pending)?;
    drop(rec_store);
    fs::write(rec_dir.join(COMMIT_WAL_FILE), encoded_max_wal.as_bytes())?;
    let recovered =
        LocalFloorStore::open_with_tenant_limits(&rec_dir, MAX_FLOOR_RECORD_BYTES * 2, 1, 1)?;
    assert_eq!(recovered.current_floor(&t)?, Some(max_cp));
    assert!(!rec_dir.join(COMMIT_WAL_FILE).exists());
    drop(recovered);

    // Verify `repair_corrupt_wal_with_limits` quarantines corrupt WALs larger than
    // `MAX_FLOOR_RECORD_BYTES * 2` at `max_bytes == 380`, AND larger than `MAX_COMMIT_WAL_BYTES`
    // when `max_bytes > MAX_COMMIT_WAL_BYTES`.
    let medium_corrupt = vec![b'x'; 512];
    fs::write(rec_dir.join(COMMIT_WAL_FILE), &medium_corrupt)?;
    assert_eq!(
        LocalFloorStore::repair_corrupt_wal_with_limits(
            &rec_dir,
            MAX_FLOOR_RECORD_BYTES * 2,
            1,
            1,
        )?
        .as_deref(),
        Some(medium_corrupt.as_slice())
    );
    assert!(!rec_dir.join(COMMIT_WAL_FILE).exists());

    let large_corrupt = vec![b'y'; 5_000];
    fs::write(rec_dir.join(COMMIT_WAL_FILE), &large_corrupt)?;
    assert_eq!(
        LocalFloorStore::repair_corrupt_wal_with_limits(&rec_dir, 8_192, 1, 1)?.as_deref(),
        Some(large_corrupt.as_slice())
    );
    assert!(!rec_dir.join(COMMIT_WAL_FILE).exists());

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&rec_dir);
    Ok(())
}

#[test]
fn floor_store_fails_closed_when_internal_mutex_is_poisoned() -> Result<(), LocalStoreError> {
    let dir = temp_dir("floor-mutex-poison");
    let t = sample_tenant("e5")?;
    let mut store = LocalFloorStore::open(&dir)?;
    let (p1, ack1, cp1) = make_pending_and_ack(&t, 1, 0x11);
    store.record_pending_intent(&p1)?;
    store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?))?;

    // Poison `floor_cache` mutex and verify reads/mutations fail closed with `PoisonedState`.
    let poison_cache = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = store.floor_cache.lock();
        #[expect(
            clippy::panic,
            reason = "test intentionally poisons a mutex to verify fail-closed recovery"
        )]
        {
            panic!("simulated panic while holding floor_cache mutex");
        }
    }));
    assert!(poison_cache.is_err());
    assert!(matches!(
        store.current_floor(&t),
        Err(LocalStoreError::PoisonedState(_))
    ));
    assert!(matches!(
        store.invalidate_floor_cache(),
        Err(LocalStoreError::PoisonedState(_))
    ));

    // Poison `pending_durability` mutex on a fresh handle and verify pending paths fail closed.
    let mut store2 = LocalFloorStore::open(&dir)?;
    let (p2, _, _) = make_pending_and_ack(&t, 2, 0x22);
    store2.record_pending_intent(&p2)?;
    let poison_pending = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = store2.pending_durability.lock();
        #[expect(
            clippy::panic,
            reason = "test intentionally poisons a mutex to verify fail-closed recovery"
        )]
        {
            panic!("simulated panic while holding pending_durability mutex");
        }
    }));
    assert!(poison_pending.is_err());
    assert!(matches!(
        store2.recover_pending(),
        Err(LocalStoreError::PoisonedState(_))
    ));
    assert!(matches!(
        store2.record_pending_intent(&p2),
        Err(LocalStoreError::PoisonedState(_))
    ));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn floor_auto_compaction_and_pending_withdrawal_rotate_archives_at_cap_and_report_headroom()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("floor-auto-rotate-archives");
    let t_noisy = sample_tenant("e6")?;
    let t_sibling = sample_tenant("e7")?;
    let (sample_p, _, sample_cp) = make_pending_and_ack(&t_noisy, 1, 0x01);
    let floor_line_len = encode_checkpoint(&sample_cp).len() as u64;
    let _ = sample_p;
    // Budget fits 2 tenants' pending intents and 3 worst-case floor journal lines (2 retained + 1 spare).
    let max_bytes = (MAX_PENDING_RECORD_BYTES * 2).max(MAX_FLOOR_RECORD_BYTES * 3);
    let _ = floor_line_len;
    let store = LocalFloorStore::open_with_tenant_limits(&dir, max_bytes, 1, 2)?;
    assert_eq!(
        store.max_floor_generation_archives(),
        DEFAULT_MAX_FLOOR_GENERATION_ARCHIVES
    );
    assert_eq!(
        store.max_pending_generation_archives(),
        DEFAULT_MAX_PENDING_GENERATION_ARCHIVES
    );
    assert!(matches!(
        store.clone().with_archive_limits(0, 2),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        store.clone().with_archive_limits(2, 0),
        Err(LocalStoreError::InvalidInput(_))
    ));
    let mut store = store.with_archive_limits(2, 2)?;
    assert_eq!(store.max_floor_generation_archives(), 2);
    assert_eq!(store.max_pending_generation_archives(), 2);
    let cloned = store.clone();
    assert_eq!(cloned.max_floor_generation_archives(), 2);
    assert_eq!(cloned.max_pending_generation_archives(), 2);

    let st0 = store.journal_status()?;
    assert_eq!(st0.floor_archive_count, 0);
    assert_eq!(st0.floor_archive_headroom, 2);
    assert_eq!(st0.pending_archive_count, 0);
    assert_eq!(st0.pending_archive_headroom, 2);

    // Noisy tenant drives multiple compactions until floor archive cap (2) is reached.
    let mut epoch = 1u64;
    for _ in 0..8 {
        let (p, ack, cp) = make_pending_and_ack(&t_noisy, epoch, (epoch as u8).wrapping_add(1));
        store.record_pending_intent(&p)?;
        store.commit_anchored_advance(&p, &ack, cp.clone(), Some(&asserted_anchor(&cp)?))?;
        epoch += 1;
    }
    let archives_before_sibling = list_generation_files(&dir, FLOORS_JOURNAL_FILE)?;
    assert_eq!(archives_before_sibling.len(), 2);
    let st_cap = store.journal_status()?;
    assert_eq!(st_cap.floor_archive_count, 2);
    assert_eq!(st_cap.floor_archive_headroom, 0);

    // Explicit manual compaction still fails closed at cap when reclaimable bytes exist.
    let (p_extra, ack_extra, cp_extra) = make_pending_and_ack(&t_noisy, epoch, 0x33);
    store.record_pending_intent(&p_extra)?;
    store.commit_anchored_advance(
        &p_extra,
        &ack_extra,
        cp_extra.clone(),
        Some(&asserted_anchor(&cp_extra)?),
    )?;
    epoch += 1;
    if store.journal_status()?.reclaimable_bytes == 0 {
        let (p_fill, ack_fill, cp_fill) = make_pending_and_ack(&t_noisy, epoch, 0x34);
        store.record_pending_intent(&p_fill)?;
        store.commit_anchored_advance(
            &p_fill,
            &ack_fill,
            cp_fill.clone(),
            Some(&asserted_anchor(&cp_fill)?),
        )?;
        epoch += 1;
    }
    assert!(matches!(
        store.compact_floor_journal(),
        Err(LocalStoreError::CapacityExceeded(_))
    ));

    // Fill `floors.journal` completely to force automatic safety-net compaction during sibling
    // commit while archive count is already at the cap of 2.
    while store.journal_status()?.active_bytes + floor_line_len <= max_bytes {
        let (p, ack, cp) = make_pending_and_ack(&t_noisy, epoch, (epoch as u8).wrapping_add(9));
        store.record_pending_intent(&p)?;
        store.commit_anchored_advance(&p, &ack, cp.clone(), Some(&asserted_anchor(&cp)?))?;
        epoch += 1;
    }
    let archives_pre_sibling = list_generation_files(&dir, FLOORS_JOURNAL_FILE)?;
    assert_eq!(archives_pre_sibling.len(), 2);
    let oldest_pre_sibling = archives_pre_sibling[0].clone();
    let newest_pre_sibling = archives_pre_sibling[1].clone();

    // Sibling tenant commits cleanly; auto-compaction rotates out only the oldest archive so
    // total retained archives stay bounded at 2.
    let (ps, acks, cps) = make_pending_and_ack(&t_sibling, 1, 0x77);
    store.record_pending_intent(&ps)?;
    store.commit_anchored_advance(&ps, &acks, cps.clone(), Some(&asserted_anchor(&cps)?))?;
    assert_eq!(store.current_floor(&t_sibling)?, Some(cps));
    let archives_post_sibling = list_generation_files(&dir, FLOORS_JOURNAL_FILE)?;
    assert_eq!(archives_post_sibling.len(), 2);
    assert!(!dir.join(&oldest_pre_sibling).exists());
    assert_eq!(archives_post_sibling[0], newest_pre_sibling);
    assert_ne!(archives_post_sibling[1], newest_pre_sibling);

    // Pending withdrawals at cap (2) also rotate oldest pending archive automatically without
    // stalling sibling cleanup.
    for seq in 2..=5u64 {
        let (pw, _, _) = make_pending_and_ack(&t_sibling, seq, (seq as u8) + 0x80);
        store.record_pending_intent(&pw)?;
        let wd = store.withdraw_pending_intent(&t_sibling, seq)?;
        assert_eq!(wd.removed_entries, 1);
        assert!(wd.archived_generation.is_some());
    }
    let pending_archives = list_generation_files(&dir, PENDING_JOURNAL_FILE)?;
    assert_eq!(
        pending_archives,
        vec![
            String::from("pending.journal.gen.00000003"),
            String::from("pending.journal.gen.00000004"),
        ]
    );
    let st_final = store.journal_status()?;
    assert_eq!(st_final.pending_archive_count, 2);
    assert_eq!(st_final.pending_archive_headroom, 0);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn floor_store_reopen_rejects_existing_admitted_tenants_exceeding_max_tenants()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("floor-reopen-max-tenants");
    let t1 = sample_tenant("e8")?;
    let t2 = sample_tenant("e9")?;
    let t3 = sample_tenant("ea")?;
    let mut store = LocalFloorStore::open(&dir)?;

    let (p1, ack1, cp1) = make_pending_and_ack(&t1, 1, 0x11);
    store.record_pending_intent(&p1)?;
    store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?))?;
    let (p2, _, _) = make_pending_and_ack(&t2, 1, 0x22);
    store.record_pending_intent(&p2)?;
    drop(store);

    // Two admitted tenants (one active, one pending-only): `max_tenants == 2` succeeds,
    // `max_tenants == 1` fails closed on reopen.
    let reopened_ok =
        LocalFloorStore::open_with_tenant_limits(&dir, MAX_FLOOR_RECORD_BYTES * 3, 1, 2)?;
    assert_eq!(reopened_ok.max_tenants(), 2);
    drop(reopened_ok);

    assert!(matches!(
        LocalFloorStore::open_with_tenant_limits(&dir, MAX_FLOOR_RECORD_BYTES * 3, 1, 1),
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    assert!(matches!(
        LocalFloorStore::open_with_limits(&dir, MAX_FLOOR_RECORD_BYTES * 2, 1),
        Err(LocalStoreError::CapacityExceeded(_))
    ));

    // Add a third pending-only tenant and confirm `max_tenants == 2` now fails closed too.
    let mut store = LocalFloorStore::open(&dir)?;
    let (p3, _, _) = make_pending_and_ack(&t3, 1, 0x33);
    store.record_pending_intent(&p3)?;
    drop(store);
    assert!(matches!(
        LocalFloorStore::open_with_tenant_limits(&dir, MAX_FLOOR_RECORD_BYTES * 3, 1, 2),
        Err(LocalStoreError::CapacityExceeded(_))
    ));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[cfg(unix)]
#[test]
fn floor_journal_cache_mismatch_clears_stale_stamp_on_failed_reload() -> Result<(), LocalStoreError>
{
    let dir = temp_dir("floor-cache-clear-on-mismatch");
    let t = sample_tenant("eb")?;
    let mut store = LocalFloorStore::open(&dir)?;
    // Grow `floors.journal` beyond 2 rolling 4 KiB chunks (> 8 KiB) so chunk 0 and chunk 1
    // are distinct rolling verification windows.
    for epoch in 1..=60u64 {
        let (p, ack, cp) = make_pending_and_ack(&t, epoch, (epoch as u8).wrapping_add(1));
        store.record_pending_intent(&p)?;
        store.commit_anchored_advance(&p, &ack, cp.clone(), Some(&asserted_anchor(&cp)?))?;
    }
    let journal_path = dir.join(FLOORS_JOURNAL_FILE);
    let original = fs::read(&journal_path)?;
    assert!(original.len() > 8_192);

    // Prime cache and reset rolling cursor to chunk 0.
    assert_eq!(store.current_floor(&t)?.map(|c| c.epoch), Some(60));
    // Overwrite bytes in chunk 0 in-place with invalid syntax while keeping file length
    // identical, then pin the cached FileStamp to the mutated metadata so a stale stamp
    // would falsely hit the fast path on the next read if `cache.clear()` were skipped.
    let mut tampered = original.clone();
    tampered[0..4].copy_from_slice(b"XXXX");
    {
        use std::io::Write;
        let mut f = fs::OpenOptions::new().write(true).open(&journal_path)?;
        f.write_all(&tampered)?;
        f.sync_all()?;
    }
    let new_meta = fs::symlink_metadata(&journal_path)?;
    {
        let mut cache = store.lock_floor_cache()?;
        cache.synced_stamp = Some(FileStamp::from_meta(&new_meta));
        cache.digest = ChunkedPrefixDigest::try_from_bytes(&original)?;
    }

    // First read detects chunk-0 mismatch, clears cache, reloads, and fails closed.
    assert!(matches!(
        store.current_floor(&t),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    // Second read MUST ALSO fail closed (never advance rolling cursor to clean chunk 1 and
    // serve stale cached data).
    assert!(matches!(
        store.current_floor(&t),
        Err(LocalStoreError::CorruptedRecord(_))
    ));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn floor_journal_capacity_reserves_snapshot_plus_next_advance_and_bounds_floor_files()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("floor-snapshot-plus-one-and-file-bound");
    let t1 = sample_tenant("e1")?;
    let t2 = sample_tenant("e2")?;

    // 1. `max_bytes` below `(max_tenants + 1) * MAX_FLOOR_RECORD_BYTES` fails closed on both
    //    `open_with_tenant_limits` and `open_with_limits`, even when `max_bytes` fits
    //    `max_tenants * MAX_PENDING_RECORD_BYTES` (240 < 380).
    assert!(matches!(
        LocalFloorStore::open_with_tenant_limits(&dir, MAX_PENDING_RECORD_BYTES, 1, 1),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        LocalFloorStore::open_with_tenant_limits(&dir, MAX_FLOOR_RECORD_BYTES * 2 - 1, 1, 1),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        LocalFloorStore::open_with_tenant_limits(&dir, MAX_FLOOR_RECORD_BYTES * 3 - 1, 1, 2),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        LocalFloorStore::open_with_limits(&dir, MAX_FLOOR_RECORD_BYTES * 2 - 1, 1),
        Err(LocalStoreError::InvalidInput(_))
    ));

    // 2. Exact boundary `2 * MAX_FLOOR_RECORD_BYTES` (`380`) for `max_tenants = 1, max_pending = 1`
    //    allows advancing worst-case 190-byte floor records through two successive advances
    //    (triggering automatic compaction on the second advance) without stalling.
    let mut store =
        LocalFloorStore::open_with_tenant_limits(&dir, MAX_FLOOR_RECORD_BYTES * 2, 1, 1)?;
    let base_epoch: u64 = 10_000_000_000_000_000_000;
    let base_cp = FloorCheckpoint {
        tenant_id: t1.clone(),
        epoch: base_epoch,
        state_digest: digest(0xAA),
    };
    let encoded_base = encode_checkpoint(&base_cp);
    assert_eq!(encoded_base.len() as u64, MAX_FLOOR_RECORD_BYTES);
    fs::write(dir.join("floors").join(floor_file_name(&t1)), &encoded_base)?;
    fs::write(dir.join(FLOORS_JOURNAL_FILE), &encoded_base)?;
    for epoch in [base_epoch + 1, base_epoch + 2] {
        let (pending, ack, cp) = make_pending_and_ack(&t1, epoch, 0xAB);
        assert_eq!(encode_checkpoint(&cp).len() as u64, MAX_FLOOR_RECORD_BYTES);
        store.record_pending_intent(&pending)?;
        store.commit_anchored_advance(&pending, &ack, cp.clone(), Some(&asserted_anchor(&cp)?))?;
    }
    assert_eq!(
        store.current_floor(&t1)?.map(|c| c.epoch),
        Some(base_epoch + 2)
    );
    assert!(dir.join("floors.journal.gen.00000001").exists());
    drop(store);

    // 3. Oversized `.floor` file (> MAX_FLOOR_RECORD_BYTES) fails closed even when smaller
    //    than `self.max_bytes`.
    let oversize_dir = temp_dir("floor-oversized-file-bound");
    let mut oversize_store = LocalFloorStore::open(&oversize_dir)?;
    let (p1, ack1, cp1) = make_pending_and_ack(&t2, 1, 0x22);
    oversize_store.record_pending_intent(&p1)?;
    oversize_store.commit_anchored_advance(
        &p1,
        &ack1,
        cp1.clone(),
        Some(&asserted_anchor(&cp1)?),
    )?;
    let floor_path = oversize_dir.join("floors").join(floor_file_name(&t2));
    fs::write(
        &floor_path,
        vec![b'a'; (MAX_FLOOR_RECORD_BYTES as usize) + 64],
    )?;
    assert!(matches!(
        oversize_store.current_floor(&t2),
        Err(LocalStoreError::InvalidInput(
            "file exceeds maximum permitted size"
        ))
    ));
    assert!(matches!(
        LocalFloorStore::open(&oversize_dir),
        Err(LocalStoreError::InvalidInput(
            "file exceeds maximum permitted size"
        ))
    ));

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&oversize_dir);
    Ok(())
}

#[test]
fn floor_store_rejects_reopen_and_peer_writes_when_existing_pending_exceeds_quota()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("floor-reopen-over-pending-quota");
    let t1 = sample_tenant("f1")?;
    let t2 = sample_tenant("f2")?;
    let t3 = sample_tenant("f3")?;

    let mut wide =
        LocalFloorStore::open_with_tenant_limits(&dir, MAX_PENDING_RECORD_BYTES * 6, 3, 2)?;
    let mut narrow =
        LocalFloorStore::open_with_tenant_limits(&dir, MAX_PENDING_RECORD_BYTES * 6, 1, 2)?;

    let (p1, _, _) = make_pending_and_ack(&t1, 1, 0x01);
    let (p2, _, _) = make_pending_and_ack(&t1, 2, 0x02);
    wide.record_pending_intent(&p1)?;
    wide.record_pending_intent(&p2)?;

    // Reopening with `max_pending_intents_per_tenant = 1` fails closed immediately because `t1`
    // already holds 2 pending intents.
    assert!(matches!(
        LocalFloorStore::open_with_tenant_limits(&dir, MAX_PENDING_RECORD_BYTES * 6, 1, 2),
        Err(LocalStoreError::CapacityExceeded(_))
    ));
    assert!(matches!(
        LocalFloorStore::open_with_limits(&dir, MAX_PENDING_RECORD_BYTES * 6, 1),
        Err(LocalStoreError::CapacityExceeded(_))
    ));

    // Peer handle opened earlier with tighter `max_pending_intents_per_tenant = 1` also fails
    // closed on new pending writes for sibling tenant `t2` once `t1` exceeds quota, while
    // idempotent replay of an existing pending intent still succeeds.
    narrow.record_pending_intent(&p1)?;
    let (p_t2, _, _) = make_pending_and_ack(&t2, 1, 0x10);
    assert!(matches!(
        narrow.record_pending_intent(&p_t2),
        Err(LocalStoreError::CapacityExceeded(_))
    ));

    // Similarly, if a wider peer handle admits `t2` and `t3` (3 admitted tenants total)
    // beyond `narrow_tenants.max_tenants = 2`, `narrow_tenants` fails closed on new writes
    // even for an already-admitted tenant.
    let mut wide3 =
        LocalFloorStore::open_with_tenant_limits(&dir, MAX_PENDING_RECORD_BYTES * 9, 3, 3)?;
    wide3.record_pending_intent(&p_t2)?;
    let (p_t3, _, _) = make_pending_and_ack(&t3, 1, 0x20);
    wide3.record_pending_intent(&p_t3)?;
    let mut narrow_tenants =
        LocalFloorStore::open_with_tenant_limits(&dir, MAX_PENDING_RECORD_BYTES * 9, 3, 3)?;
    narrow_tenants.max_tenants = 2;
    let (p1_3, _, _) = make_pending_and_ack(&t1, 3, 0x03);
    assert!(matches!(
        narrow_tenants.record_pending_intent(&p1_3),
        Err(LocalStoreError::CapacityExceeded(_))
    ));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn asserted_anchor_and_epoch_step_bounds_fail_closed_across_intake_commit_and_wal()
-> Result<(), LocalStoreError> {
    let tenant = sample_tenant("f4")?;

    // 1. `AssertedAnchorCheckpoint::asserted_verified` enforces `1..=MAX_ADMITTED_FLOOR_EPOCH`.
    for bad_epoch in [0u64, MAX_ADMITTED_FLOOR_EPOCH + 1, u64::MAX] {
        let bad_cp = FloorCheckpoint {
            tenant_id: tenant.clone(),
            epoch: bad_epoch,
            state_digest: digest(0x01),
        };
        assert_eq!(
            AssertedAnchorCheckpoint::asserted_verified(bad_cp),
            Err(AnchorCheckpointError::InvalidEpoch)
        );
    }
    for ok_epoch in [1u64, MAX_ADMITTED_FLOOR_EPOCH] {
        let ok_cp = FloorCheckpoint {
            tenant_id: tenant.clone(),
            epoch: ok_epoch,
            state_digest: digest(0x02),
        };
        let asserted = asserted_anchor(&ok_cp)?;
        assert_eq!(asserted.checkpoint(), &ok_cp);
    }

    // 2. Zero-sequence pending intents fail closed before consuming a 1-slot tenant quota.
    let dir = temp_dir("floor-bounds-intake");
    let mut store =
        LocalFloorStore::open_with_tenant_limits(&dir, MAX_FLOOR_RECORD_BYTES * 8, 1, 1)?;
    let (p_zero, _, _) = make_pending_and_ack(&tenant, 0, 0x00);
    assert!(matches!(
        store.record_pending_intent(&p_zero),
        Err(LocalStoreError::Kernel(KernelError::TrustFloorDowngrade {
            current: 0,
            candidate: 0,
        }))
    ));
    assert!(store.recover_pending()?.is_empty());
    // Over-delta above empty floor (`0 + MAX_ANCHORED_EPOCH_ADVANCE + 1`) fails closed.
    let (p_over_delta_empty, _, cp_over_delta_empty) =
        make_pending_and_ack(&tenant, MAX_ANCHORED_EPOCH_ADVANCE + 1, 0x03);
    assert!(matches!(
        store.record_pending_intent(&p_over_delta_empty),
        Err(LocalStoreError::InvalidInput(_))
    ));
    // Exact delta boundary above empty floor (`MAX_ANCHORED_EPOCH_ADVANCE`) succeeds and commits.
    let (p_exact_delta_empty, ack_exact_empty, cp_exact_empty) =
        make_pending_and_ack(&tenant, MAX_ANCHORED_EPOCH_ADVANCE, 0x04);
    store.record_pending_intent(&p_exact_delta_empty)?;
    store.commit_anchored_advance(
        &p_exact_delta_empty,
        &ack_exact_empty,
        cp_exact_empty.clone(),
        Some(&asserted_anchor(&cp_exact_empty)?),
    )?;
    assert_eq!(store.current_floor(&tenant)?, Some(cp_exact_empty.clone()));

    // 3. Relative step boundary above a non-zero active floor (`current = 5`).
    let rel_dir = temp_dir("floor-bounds-relative");
    let mut rel_store = LocalFloorStore::open(&rel_dir)?;
    let (p5, ack5, cp5) = make_pending_and_ack(&tenant, 5, 0x05);
    rel_store.record_pending_intent(&p5)?;
    rel_store.commit_anchored_advance(&p5, &ack5, cp5.clone(), Some(&asserted_anchor(&cp5)?))?;
    let (p_over_rel, ack_over_rel, cp_over_rel) =
        make_pending_and_ack(&tenant, 5 + MAX_ANCHORED_EPOCH_ADVANCE + 1, 0x06);
    assert!(matches!(
        rel_store.record_pending_intent(&p_over_rel),
        Err(LocalStoreError::InvalidInput(_))
    ));
    // Even if seeded directly in `pending.journal` with a matching external anchor,
    // `commit_anchored_advance` rejects over-step via `validate_anchored_epoch_ceiling_and_step`.
    fs::write(
        rel_dir.join(PENDING_JOURNAL_FILE),
        encode_pending(&p_over_rel),
    )?;
    assert!(matches!(
        rel_store.commit_anchored_advance(
            &p_over_rel,
            &ack_over_rel,
            cp_over_rel.clone(),
            Some(&asserted_anchor(&cp_over_rel)?),
        ),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(!rel_dir.join(COMMIT_WAL_FILE).exists());
    fs::write(rel_dir.join(PENDING_JOURNAL_FILE), "")?;
    // Exact boundary `5 + MAX_ANCHORED_EPOCH_ADVANCE` is accepted and commits cleanly.
    let (p_ok_rel, ack_ok_rel, cp_ok_rel) =
        make_pending_and_ack(&tenant, 5 + MAX_ANCHORED_EPOCH_ADVANCE, 0x07);
    rel_store.record_pending_intent(&p_ok_rel)?;
    rel_store.commit_anchored_advance(
        &p_ok_rel,
        &ack_ok_rel,
        cp_ok_rel.clone(),
        Some(&asserted_anchor(&cp_ok_rel)?),
    )?;
    assert_eq!(rel_store.current_floor(&tenant)?, Some(cp_ok_rel));

    // 4. Ceiling check (`MAX_ADMITTED_FLOOR_EPOCH` accepted, `MAX_ADMITTED_FLOOR_EPOCH + 1`
    //    rejected even on a contiguous `+1` step where `evaluate_trust_floor` admits it).
    let ceil_dir = temp_dir("floor-bounds-ceiling");
    let mut ceil_store = LocalFloorStore::open(&ceil_dir)?;
    let near_ceil = FloorCheckpoint {
        tenant_id: tenant.clone(),
        epoch: MAX_ADMITTED_FLOOR_EPOCH - 1,
        state_digest: digest(0x08),
    };
    let encoded_near = encode_checkpoint(&near_ceil);
    fs::write(
        ceil_dir.join("floors").join(floor_file_name(&tenant)),
        &encoded_near,
    )?;
    fs::write(ceil_dir.join(FLOORS_JOURNAL_FILE), &encoded_near)?;
    let (p_at_ceil, ack_at_ceil, cp_at_ceil) =
        make_pending_and_ack(&tenant, MAX_ADMITTED_FLOOR_EPOCH, 0x0A);
    ceil_store.record_pending_intent(&p_at_ceil)?;
    ceil_store.commit_anchored_advance(
        &p_at_ceil,
        &ack_at_ceil,
        cp_at_ceil.clone(),
        Some(&asserted_anchor(&cp_at_ceil)?),
    )?;
    assert_eq!(ceil_store.current_floor(&tenant)?, Some(cp_at_ceil.clone()));
    let (p_over_ceil, ack_over_ceil, cp_over_ceil) =
        make_pending_and_ack(&tenant, MAX_ADMITTED_FLOOR_EPOCH + 1, 0x09);
    assert!(matches!(
        ceil_store.record_pending_intent(&p_over_ceil),
        Err(LocalStoreError::InvalidInput(_))
    ));
    fs::write(
        ceil_dir.join(PENDING_JOURNAL_FILE),
        encode_pending(&p_over_ceil),
    )?;
    assert!(matches!(
        ceil_store.commit_anchored_advance(&p_over_ceil, &ack_over_ceil, cp_over_ceil, None),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(!ceil_dir.join(COMMIT_WAL_FILE).exists());

    // 5. Crafted `commit.wal` replay rejects invalid anchor epochs, over-step, and over-ceiling,
    //    while accepting exact boundary `MAX_ANCHORED_EPOCH_ADVANCE`.
    for bad_anchor_epoch in [0u64, MAX_ADMITTED_FLOOR_EPOCH + 1] {
        let wal_dir = temp_dir("floor-wal-bad-anchor");
        let mut s = LocalFloorStore::open(&wal_dir)?;
        let (p1, _, _) = make_pending_and_ack(&tenant, 1, 0x11);
        s.record_pending_intent(&p1)?;
        let bad_anchor = FloorCheckpoint {
            tenant_id: tenant.clone(),
            epoch: bad_anchor_epoch,
            state_digest: digest(0x11),
        };
        fs::write(
            wal_dir.join(COMMIT_WAL_FILE),
            encode_wal(&wal_entry(&p1, Some(&bad_anchor))),
        )?;
        drop(s);
        assert!(matches!(
            LocalFloorStore::open(&wal_dir),
            Err(LocalStoreError::InvalidInput(_))
        ));
        let _ = fs::remove_dir_all(&wal_dir);
    }

    // Over-delta WAL (`0 -> MAX_ANCHORED_EPOCH_ADVANCE + 1`, with matching anchor) fails closed.
    let wal_delta_dir = temp_dir("floor-wal-over-delta");
    let wal_delta_store = LocalFloorStore::open(&wal_delta_dir)?;
    drop(wal_delta_store);
    fs::write(
        wal_delta_dir.join(COMMIT_WAL_FILE),
        encode_wal(&wal_entry(&p_over_delta_empty, Some(&cp_over_delta_empty))),
    )?;
    assert!(matches!(
        LocalFloorStore::open(&wal_delta_dir),
        Err(LocalStoreError::InvalidInput(_))
    ));

    // Over-ceiling WAL (`MAX_ADMITTED_FLOOR_EPOCH -> MAX_ADMITTED_FLOOR_EPOCH + 1`) fails.
    let wal_ceil_dir = temp_dir("floor-wal-over-ceil");
    let wal_ceil_store = LocalFloorStore::open(&wal_ceil_dir)?;
    drop(wal_ceil_store);
    let encoded_at_ceil = encode_checkpoint(&cp_at_ceil);
    fs::write(
        wal_ceil_dir.join("floors").join(floor_file_name(&tenant)),
        &encoded_at_ceil,
    )?;
    fs::write(wal_ceil_dir.join(FLOORS_JOURNAL_FILE), &encoded_at_ceil)?;
    fs::write(
        wal_ceil_dir.join(COMMIT_WAL_FILE),
        encode_wal(&wal_entry(&p_over_ceil, None)),
    )?;
    assert!(matches!(
        LocalFloorStore::open(&wal_ceil_dir),
        Err(LocalStoreError::InvalidInput(_))
    ));

    // Exact boundary WAL (`0 -> MAX_ANCHORED_EPOCH_ADVANCE`, with matching anchor) replays cleanly.
    let wal_ok_dir = temp_dir("floor-wal-exact-delta");
    let mut wal_ok_store = LocalFloorStore::open(&wal_ok_dir)?;
    wal_ok_store.record_pending_intent(&p_exact_delta_empty)?;
    fs::write(
        wal_ok_dir.join(COMMIT_WAL_FILE),
        encode_wal(&wal_entry(&p_exact_delta_empty, Some(&cp_exact_empty))),
    )?;
    drop(wal_ok_store);
    let reopened_ok = LocalFloorStore::open(&wal_ok_dir)?;
    assert_eq!(
        reopened_ok.current_floor(&tenant)?.map(|c| c.epoch),
        Some(MAX_ANCHORED_EPOCH_ADVANCE)
    );

    for d in [
        dir,
        rel_dir,
        ceil_dir,
        wal_delta_dir,
        wal_ceil_dir,
        wal_ok_dir,
    ] {
        let _ = fs::remove_dir_all(&d);
    }
    Ok(())
}

#[test]
fn commit_anchored_advance_reestablishes_unverified_pending_before_publishing_wal()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("floor-unverified-pending-commit");
    let tenant = sample_tenant("f5")?;
    let mut handle_a = LocalFloorStore::open(&dir)?;
    let (p1, ack1, cp1) = make_pending_and_ack(&tenant, 1, 0x51);

    // Fail the file sync inside `record_pending_intent` so `p1` bytes become visible in
    // `pending.journal` without a durable witness.
    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        handle_a.record_pending_intent(&p1),
        Err(LocalStoreError::AppendSyncUncertain {
            stage: "file_sync",
            ..
        })
    ));
    assert!(dir.join(PENDING_JOURNAL_FILE).exists());
    drop(handle_a);

    // Reopen with a fresh handle whose pending durability cache is unverified. Inject a file
    // sync failure on the `ensure_pending_durable_locked` rewrite: `commit_anchored_advance`
    // MUST fail closed BEFORE publishing `commit.wal`.
    let mut handle_b = LocalFloorStore::open(&dir)?;
    let verified = asserted_anchor(&cp1)?;
    fault_injection::fail_next_file_syncs(1);
    assert!(matches!(
        handle_b.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&verified)),
        Err(LocalStoreError::Io(_))
    ));
    assert!(!dir.join(COMMIT_WAL_FILE).exists());
    assert_eq!(handle_b.current_floor(&tenant)?, None);

    // Retry without fault injection succeeds durably.
    handle_b.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&verified))?;
    assert_eq!(handle_b.current_floor(&tenant)?, Some(cp1));
    assert!(!dir.join(COMMIT_WAL_FILE).exists());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn floor_and_pending_generation_numbers_remain_monotonic_across_cap_one_and_full_prune()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("floor-gen-monotonic-meta");
    let tenant = sample_tenant("f6")?;
    // 2 * MAX_FLOOR_RECORD_BYTES = 380 bytes: 2 small entries (171 * 2 = 342) fit, every
    // subsequent advance triggers automatic compaction.
    let mut store =
        LocalFloorStore::open_with_tenant_limits(&dir, MAX_FLOOR_RECORD_BYTES * 2, 1, 1)?
            .with_archive_limits(1, 1)?;

    // Seed 2 epochs so journal is near full, then 3 advances trigger 3 automatic compactions
    // under `max_floor_generation_archives = 1`.
    for epoch in 1..=2u64 {
        let (p, ack, cp) = make_pending_and_ack(&tenant, epoch, epoch as u8);
        store.record_pending_intent(&p)?;
        store.commit_anchored_advance(&p, &ack, cp.clone(), Some(&asserted_anchor(&cp)?))?;
    }
    assert!(!dir.join(FLOORS_GENERATIONS_META_FILE).exists());

    for (idx, epoch) in (3..=5u64).enumerate() {
        let expected_gen = (idx as u64) + 1;
        let (p, ack, cp) = make_pending_and_ack(&tenant, epoch, epoch as u8);
        store.record_pending_intent(&p)?;
        store.commit_anchored_advance(&p, &ack, cp.clone(), Some(&asserted_anchor(&cp)?))?;
        let archives = list_generation_files(&dir, FLOORS_JOURNAL_FILE)?;
        assert_eq!(
            archives,
            vec![format!("floors.journal.gen.{expected_gen:08}")]
        );
        assert_eq!(
            fs::read_to_string(dir.join(FLOORS_GENERATIONS_META_FILE))?,
            format!("gen-meta-v1|{expected_gen}\n")
        );
    }

    // Explicitly prune ALL floor archives (`retain_latest = 0`) and reopen: next compaction
    // MUST allocate generation 00000004 (never reusing 00000001).
    assert_eq!(store.prune_floor_generation_archives(0)?, 1);
    assert!(list_generation_files(&dir, FLOORS_JOURNAL_FILE)?.is_empty());
    drop(store);

    let mut store =
        LocalFloorStore::open_with_tenant_limits(&dir, MAX_FLOOR_RECORD_BYTES * 2, 1, 1)?
            .with_archive_limits(1, 1)?;
    let (p6, ack6, cp6) = make_pending_and_ack(&tenant, 6, 0x06);
    store.record_pending_intent(&p6)?;
    store.commit_anchored_advance(&p6, &ack6, cp6.clone(), Some(&asserted_anchor(&cp6)?))?;
    assert_eq!(
        list_generation_files(&dir, FLOORS_JOURNAL_FILE)?,
        vec!["floors.journal.gen.00000004".to_string()]
    );
    assert_eq!(
        fs::read_to_string(dir.join(FLOORS_GENERATIONS_META_FILE))?,
        "gen-meta-v1|4\n"
    );

    // Legacy upgrade path: remove `floors.generations.meta` while `00000004` exists on disk,
    // then call `prune_floor_generation_archives(0)` -> meta MUST be persisted at 4 before
    // unlinking, so next compaction allocates 00000005.
    fs::remove_file(dir.join(FLOORS_GENERATIONS_META_FILE))?;
    assert_eq!(store.prune_floor_generation_archives(0)?, 1);
    assert_eq!(
        fs::read_to_string(dir.join(FLOORS_GENERATIONS_META_FILE))?,
        "gen-meta-v1|4\n"
    );
    drop(store);

    let mut store =
        LocalFloorStore::open_with_tenant_limits(&dir, MAX_FLOOR_RECORD_BYTES * 2, 1, 1)?
            .with_archive_limits(1, 1)?;
    let (p7, ack7, cp7) = make_pending_and_ack(&tenant, 7, 0x07);
    store.record_pending_intent(&p7)?;
    store.commit_anchored_advance(&p7, &ack7, cp7.clone(), Some(&asserted_anchor(&cp7)?))?;
    assert_eq!(
        list_generation_files(&dir, FLOORS_JOURNAL_FILE)?,
        vec!["floors.journal.gen.00000005".to_string()]
    );

    // High-water non-regression during prune: if meta is ahead of remaining on-disk archives
    // (`9 > 5`), pruning `retain_latest = 0` must preserve `9` and next explicit compaction
    // allocates `10`.
    fs::write(dir.join(FLOORS_GENERATIONS_META_FILE), "gen-meta-v1|9\n")?;
    assert_eq!(store.prune_floor_generation_archives(0)?, 1);
    assert_eq!(
        fs::read_to_string(dir.join(FLOORS_GENERATIONS_META_FILE))?,
        "gen-meta-v1|9\n"
    );
    let comp10 = store.compact_floor_journal()?;
    assert_eq!(
        comp10.archived_generation.as_deref(),
        Some("floors.journal.gen.00000010")
    );
    assert_eq!(
        fs::read_to_string(dir.join(FLOORS_GENERATIONS_META_FILE))?,
        "gen-meta-v1|10\n"
    );

    // Pending withdrawal under `max_pending_generation_archives = 1` stays monotonic across
    // automatic rotation AND explicit `prune_pending_generation_archives(0)` + reopen.
    for (idx, seq) in (20..=22u64).enumerate() {
        let expected_gen = (idx as u64) + 1;
        let (p, _, _) = make_pending_and_ack(&tenant, seq, 0x20);
        store.record_pending_intent(&p)?;
        let wd = store.withdraw_pending_intent(&tenant, seq)?;
        assert_eq!(
            wd.archived_generation.as_deref(),
            Some(format!("pending.journal.gen.{expected_gen:08}").as_str())
        );
        assert_eq!(
            fs::read_to_string(dir.join(PENDING_GENERATIONS_META_FILE))?,
            format!("gen-meta-v1|{expected_gen}\n")
        );
    }
    assert_eq!(store.prune_pending_generation_archives(0)?, 1);
    assert!(list_generation_files(&dir, PENDING_JOURNAL_FILE)?.is_empty());
    drop(store);

    let mut store =
        LocalFloorStore::open_with_tenant_limits(&dir, MAX_FLOOR_RECORD_BYTES * 2, 1, 1)?
            .with_archive_limits(1, 1)?;
    let (p23, _, _) = make_pending_and_ack(&tenant, 23, 0x23);
    store.record_pending_intent(&p23)?;
    let wd4 = store.withdraw_pending_intent(&tenant, 23)?;
    assert_eq!(
        wd4.archived_generation.as_deref(),
        Some("pending.journal.gen.00000004")
    );
    drop(store);

    // Cross-store isolation: directories containing `floors.generations.meta` or
    // `pending.generations.meta` cannot be opened as a receipt journal or staging store.
    for meta_name in [FLOORS_GENERATIONS_META_FILE, PENDING_GENERATIONS_META_FILE] {
        let foreign_dir = temp_dir("foreign-gen-meta");
        crate::staging::test_create_dir_all_owner_only(&foreign_dir)?;
        fs::write(foreign_dir.join(meta_name), "gen-meta-v1|1\n")?;
        assert!(matches!(
            DurableReceiptJournal::open(&foreign_dir),
            Err(LocalStoreError::StoreKindMismatch { .. })
        ));
        assert!(matches!(
            LocalStagingStore::open(&foreign_dir),
            Err(LocalStoreError::StoreKindMismatch { .. })
        ));
        let _ = fs::remove_dir_all(&foreign_dir);
    }

    // Corrupt generations metadata files fail closed on `LocalFloorStore::open`.
    let corrupt_payloads: &[&[u8]] = &[
        b"",
        b"gen-meta-v1|1\ngen-meta-v1|2\n",
        b"gen-meta-v1\n",
        b"gen-meta-v1|1|extra\n",
        b"gen-meta-v2|1\n",
        b"gen-meta-v1|abc\n",
        b"gen-meta-v1|01\n",
        b"gen-meta-v1|0\n",
        b"gen-meta-v1|1\r\n",
        &[0xff, 0xfe, b'\n'],
    ];
    for meta_name in [FLOORS_GENERATIONS_META_FILE, PENDING_GENERATIONS_META_FILE] {
        let saved = fs::read(dir.join(meta_name))?;
        for bad in corrupt_payloads {
            fs::write(dir.join(meta_name), bad)?;
            assert!(matches!(
                LocalFloorStore::open_with_tenant_limits(&dir, MAX_FLOOR_RECORD_BYTES * 2, 1, 1),
                Err(LocalStoreError::CorruptedRecord(_))
            ));
        }
        let oversized = vec![b'a'; (MAX_FLOOR_GENERATIONS_META_BYTES as usize) + 1];
        fs::write(dir.join(meta_name), &oversized)?;
        assert!(matches!(
            LocalFloorStore::open_with_tenant_limits(&dir, MAX_FLOOR_RECORD_BYTES * 2, 1, 1),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        fs::write(dir.join(meta_name), &saved)?;
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn floor_persisted_decoders_property_roundtrip_and_no_panic() -> Result<(), String> {
    let config = munio_test_support::PropRunConfig::from_env(0x464c_4f4f_5250_524f, 0x21)
        .map_err(|err| err.to_string())?;
    config.announce("floor_persisted_decoders_property_roundtrip_and_no_panic");
    let mut rng = config.rng();

    for iter in 0..config.iterations {
        let mut digest_bytes = [0_u8; 64];
        for chunk in digest_bytes.as_chunks_mut::<8>().0 {
            chunk.copy_from_slice(&rng.next_u64().to_le_bytes());
        }
        let digest = Sha512Digest::from_bytes(digest_bytes);
        let tenant = TenantId::parse(&format!(
            "11111111-2222-3333-4444-{:012x}",
            rng.next_u64() & 0xffff_ffff_ffff
        ))
        .map_err(|err| format!("tenant parse failed: {err}"))?;
        let epoch = rng.next_u64();

        let cp = FloorCheckpoint {
            tenant_id: tenant.clone(),
            epoch,
            state_digest: digest,
        };
        let encoded_cp = encode_checkpoint(&cp);
        assert_eq!(
            decode_checkpoint(&encoded_cp).map_err(|err| err.to_string())?,
            cp
        );

        let pending = PendingAdvance {
            tenant_id: tenant,
            trust_root_id: rng.next_u64(),
            role_id: rng.next_u64(),
            sequence: rng.next_u64(),
            checkpoint_digest: digest,
        };
        let encoded_pending = encode_pending(&pending);
        assert_eq!(
            decode_pending(&encoded_pending).map_err(|err| err.to_string())?,
            pending
        );

        let wal = CommitWalEntry {
            pending,
            anchor: if rng.next_bool() { Some(cp) } else { None },
        };
        let encoded_wal = encode_wal(&wal);
        assert_eq!(
            decode_wal(&encoded_wal).map_err(|err| err.to_string())?,
            wal
        );

        let gen_num = (rng.next_u64() % u64::MAX).saturating_add(1);
        let encoded_meta = encode_floor_generations_meta(gen_num);
        assert_eq!(
            decode_floor_generations_meta(&encoded_meta).map_err(|err| err.to_string())?,
            gen_num
        );

        // Mutated and arbitrary strings must never panic; any admitted decode must round-trip.
        let mut raw = match iter % 4 {
            0 => encoded_cp.into_bytes(),
            1 => encoded_pending.into_bytes(),
            2 => encoded_wal.into_bytes(),
            _ => encoded_meta.into_bytes(),
        };
        if !raw.is_empty() {
            let flips = 1 + rng.next_usize(4);
            for _ in 0..flips {
                let pos = rng.next_usize(raw.len());
                raw[pos] = rng.next_u8();
            }
        }
        let text = String::from_utf8_lossy(&raw);
        if let Ok(decoded) = decode_checkpoint(&text) {
            assert_eq!(
                decode_checkpoint(&encode_checkpoint(&decoded)).map_err(|err| err.to_string())?,
                decoded
            );
        }
        if let Ok(decoded) = decode_pending(&text) {
            assert_eq!(
                decode_pending(&encode_pending(&decoded)).map_err(|err| err.to_string())?,
                decoded
            );
        }
        if let Ok(decoded) = decode_wal(&text) {
            assert_eq!(
                decode_wal(&encode_wal(&decoded)).map_err(|err| err.to_string())?,
                decoded
            );
        }
        if let Ok(decoded) = decode_floor_generations_meta(&text) {
            assert!(decoded > 0);
            assert_eq!(
                decode_floor_generations_meta(&encode_floor_generations_meta(decoded))
                    .map_err(|err| err.to_string())?,
                decoded
            );
        }
    }
    Ok(())
}

#[test]
fn read_journal_recovers_pending_wal_and_rejects_malformed_floor_filename()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("read-journal-wal-upgrade");
    let t = sample_tenant("9a")?;
    let mut store = LocalFloorStore::open(&dir)?;
    let (p1, _ack1, cp1) = make_pending_and_ack(&t, 1, 0x7a);
    store.record_pending_intent(&p1)?;

    // Simulate a crash immediately after commit.wal became durable before active floor publication.
    let wal_entry = CommitWalEntry {
        pending: p1,
        anchor: Some(cp1.clone()),
    };
    let wal_bytes = encode_wal(&wal_entry);
    atomic_write_raw_unchecked(
        &dir,
        COMMIT_WAL_FILE,
        wal_bytes.as_bytes(),
        MAX_COMMIT_WAL_BYTES,
    )?;
    assert!(dir.join(COMMIT_WAL_FILE).exists());

    // `read_journal` must detect commit.wal, upgrade to the exclusive lock, replay it, and return
    // the recovered checkpoint.
    let recovered = store.read_journal()?;
    assert_eq!(recovered, vec![cp1.clone()]);
    assert!(!dir.join(COMMIT_WAL_FILE).exists());
    assert_eq!(store.current_floor(&t)?, Some(cp1));

    // Malformed `.floor` filenames in `floors/` must fail closed with `CorruptedRecord`.
    fs::write(dir.join("floors").join("not-a-uuid.floor"), b"corrupt\n")?;
    assert!(matches!(
        store.read_journal(),
        Err(LocalStoreError::CorruptedRecord(_))
    ));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn floor_store_reopen_bounds_active_floor_scan_at_max_tenants() -> Result<(), LocalStoreError> {
    let dir = temp_dir("floor-active-scan-bound");
    let t1 = sample_tenant("ec")?;
    let t2 = sample_tenant("ed")?;
    let mut store = LocalFloorStore::open(&dir)?;

    for (tenant, byte) in [(&t1, 0x41), (&t2, 0x42)] {
        let (p, ack, cp) = make_pending_and_ack(tenant, 1, byte);
        store.record_pending_intent(&p)?;
        store.commit_anchored_advance(&p, &ack, cp.clone(), Some(&asserted_anchor(&cp)?))?;
    }
    drop(store);

    // Two active floor files: `max_tenants == 2` succeeds, `max_tenants == 1` fails closed during
    // the streaming floor scan before accumulating a second entry.
    let ok = LocalFloorStore::open_with_tenant_limits(&dir, MAX_FLOOR_RECORD_BYTES * 3, 1, 2)?;
    assert_eq!(ok.max_tenants(), 2);
    drop(ok);

    assert!(matches!(
        LocalFloorStore::open_with_tenant_limits(&dir, MAX_FLOOR_RECORD_BYTES * 3, 1, 1),
        Err(LocalStoreError::CapacityExceeded(
            "existing admitted tenants exceed configured max_tenants limit"
        ))
    ));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn floor_quarantine_enforces_candidate_cap() -> Result<(), LocalStoreError> {
    let dir = temp_dir("floor-quarantine-candidate-cap");
    let t = sample_tenant("ee")?;
    let mut store = LocalFloorStore::open(&dir)?;
    let (p, ack, cp) = make_pending_and_ack(&t, 1, 0x55);
    store.record_pending_intent(&p)?;
    store.commit_anchored_advance(&p, &ack, cp.clone(), Some(&asserted_anchor(&cp)?))?;
    drop(store);

    let floors_dir = dir.join("floors");
    fs::write(floors_dir.join(".ds-a"), b"a")?;
    fs::write(floors_dir.join(".ds-b"), b"b")?;

    // Valid active `.floor` files do not consume the candidate cap, while unrelated dot entries do.
    assert!(matches!(
        LocalFloorStore::quarantine_unrelated_floor_entries_with_candidate_cap(
            &dir,
            MAX_FLOOR_RECORD_BYTES * 3,
            1,
            2,
            1,
        ),
        Err(LocalStoreError::CapacityExceeded(
            "local store directory entry limit exceeded"
        ))
    ));
    assert!(floors_dir.join(".ds-a").exists());
    assert!(floors_dir.join(".ds-b").exists());

    let quarantined = LocalFloorStore::quarantine_unrelated_floor_entries_with_candidate_cap(
        &dir,
        MAX_FLOOR_RECORD_BYTES * 3,
        1,
        2,
        2,
    )?;
    assert_eq!(
        quarantined.quarantined_names,
        vec![".ds-a".to_owned(), ".ds-b".to_owned()]
    );

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn floor_store_supports_configured_max_tenants_past_directory_entry_cap()
-> Result<(), LocalStoreError> {
    const MAX_BYTES: u64 = 16_777_216;
    const SEEDED_TENANTS: usize = 32_768;
    const MAX_TENANTS: usize = 32_769;

    let dir = temp_dir("floor-past-entry-cap");
    let store = LocalFloorStore::open_with_tenant_limits(&dir, MAX_BYTES, 1, MAX_TENANTS)?;
    drop(store);

    let floors_dir = dir.join("floors");
    fs::create_dir_all(&floors_dir)?;
    let mut journal_bytes = String::with_capacity(SEEDED_TENANTS * 176);
    let mut first_tenant = None;
    for idx in 0..SEEDED_TENANTS {
        let tenant = TenantId::parse(&format!("00000000-0000-4000-8000-{idx:012x}"))
            .map_err(|_| LocalStoreError::InvalidInput("seeded tenant"))?;
        if first_tenant.is_none() {
            first_tenant = Some(tenant.clone());
        }
        let cp = FloorCheckpoint {
            tenant_id: tenant,
            epoch: 1,
            state_digest: digest(0x11),
        };
        let encoded = encode_checkpoint(&cp);
        fs::write(floors_dir.join(floor_file_name(&cp.tenant_id)), &encoded)?;
        journal_bytes.push_str(&encoded);
    }
    fs::write(dir.join(FLOORS_JOURNAL_FILE), journal_bytes.as_bytes())?;
    let pid = std::process::id();
    fs::write(
        floors_dir.join(format!(".tmp.orphan.{pid}.1")),
        b"orphan-temp",
    )?;
    fs::write(
        floors_dir.join(format!(".tmp.orphan.{pid}.2")),
        b"orphan-temp",
    )?;

    let mut store = LocalFloorStore::open_with_tenant_limits(&dir, MAX_BYTES, 1, MAX_TENANTS)?;
    let tenant_new = TenantId::parse(&format!("00000000-0000-4000-8000-{SEEDED_TENANTS:012x}"))
        .map_err(|_| LocalStoreError::InvalidInput("new tenant"))?;
    let (p_new, ack_new, cp_new) = make_pending_and_ack(&tenant_new, 1, 0x22);
    store.record_pending_intent(&p_new)?;
    store.commit_anchored_advance(
        &p_new,
        &ack_new,
        cp_new.clone(),
        Some(&asserted_anchor(&cp_new)?),
    )?;

    // All store operations must keep working past the 32,768 directory entry cap.
    let journal = store.read_journal()?;
    assert_eq!(journal.len(), MAX_TENANTS);

    let existing = first_tenant.ok_or(LocalStoreError::InvalidInput("missing first tenant"))?;
    let (p_existing, ack_existing, cp_existing) = make_pending_and_ack(&existing, 2, 0x33);
    store.record_pending_intent(&p_existing)?;
    store.commit_anchored_advance(
        &p_existing,
        &ack_existing,
        cp_existing.clone(),
        Some(&asserted_anchor(&cp_existing)?),
    )?;

    let compacted = store.compact_floor_journal()?;
    assert_eq!(compacted.retained_entries, MAX_TENANTS);
    drop(store);

    let mut reopened = LocalFloorStore::open_with_tenant_limits(&dir, MAX_BYTES, 1, MAX_TENANTS)?;
    assert_eq!(reopened.read_journal()?.len(), MAX_TENANTS);

    let tenant_over = TenantId::parse(&format!("00000000-0000-4000-8000-{MAX_TENANTS:012x}"))
        .map_err(|_| LocalStoreError::InvalidInput("overflow tenant"))?;
    let (p_over, _, _) = make_pending_and_ack(&tenant_over, 1, 0x44);
    assert!(matches!(
        reopened.record_pending_intent(&p_over),
        Err(LocalStoreError::CapacityExceeded(
            "maximum admitted tenant capacity reached"
        ))
    ));
    drop(reopened);

    fs::write(floors_dir.join(".ds-noise"), b"noise")?;
    let quarantined = LocalFloorStore::quarantine_unrelated_floor_entries_with_limits(
        &dir,
        MAX_BYTES,
        1,
        MAX_TENANTS,
    )?;
    assert_eq!(quarantined.quarantined_names, vec![".ds-noise".to_owned()]);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn withdraw_exact_pending_intent_enforces_exact_match_and_archives_prior_journal()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("floor-withdraw-exact-pending");
    let mut store = LocalFloorStore::open(&dir)?;
    let t = sample_tenant("01")?;
    let (p1, ack1, cp1) = make_pending_and_ack(&t, 1, 0x41);

    // Absent pending journal -> no removal and no archived generation.
    assert_eq!(
        store.withdraw_exact_pending_intent(&p1)?,
        PendingIntentWithdrawal {
            archived_generation: None,
            removed_entries: 0,
            remaining_entries: 0,
        }
    );

    store.record_pending_intent(&p1)?;

    // Different sequence -> no removal and original intent remains untouched.
    let (p_other_seq, _, _) = make_pending_and_ack(&t, 2, 0x41);
    assert_eq!(
        store.withdraw_exact_pending_intent(&p_other_seq)?,
        PendingIntentWithdrawal {
            archived_generation: None,
            removed_entries: 0,
            remaining_entries: 1,
        }
    );
    assert_eq!(store.recover_pending()?.len(), 1);

    // Same (tenant_id, sequence) with different digest -> fails closed with InvalidInput
    // and preserves the existing pending intent intact.
    let (p_conflict_digest, _, _) = make_pending_and_ack(&t, 1, 0x99);
    assert!(matches!(
        store.withdraw_exact_pending_intent(&p_conflict_digest),
        Err(LocalStoreError::InvalidInput(
            "conflicting pending advance intent occupies tenant sequence"
        ))
    ));
    assert_eq!(store.recover_pending()?, vec![p1.clone()]);

    // Exact match removes the intent, archives the prior pending journal, and allows
    // recording and committing a corrected intent at the same sequence directly via
    // `AssertedAnchorCheckpoint`.
    let withdrawal = store.withdraw_exact_pending_intent(&p1)?;
    assert_eq!(
        withdrawal.archived_generation.as_deref(),
        Some("pending.journal.gen.00000001")
    );
    assert_eq!(withdrawal.removed_entries, 1);
    assert_eq!(withdrawal.remaining_entries, 0);
    assert!(store.recover_pending()?.is_empty());

    store.record_pending_intent(&p1)?;
    let asserted = AssertedAnchorCheckpoint::asserted_verified(cp1.clone())
        .map_err(|_| LocalStoreError::InvalidInput("valid checkpoint"))?;
    assert_eq!(asserted.checkpoint(), &cp1);
    assert!(AnchoredFloorStore::withdraw_pending_intent(
        &mut store, &p1
    )?);
    assert!(!AnchoredFloorStore::withdraw_pending_intent(
        &mut store, &p1
    )?);
    AnchoredFloorStore::record_pending_intent(&mut store, &p1)?;
    AnchoredFloorStore::commit_anchored_advance(
        &mut store,
        &p1,
        &ack1,
        cp1.clone(),
        Some(&asserted),
    )?;
    assert_eq!(store.current_floor(&t)?, Some(cp1));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn open_existing_fails_closed_with_zero_writes_on_missing_empty_wiped_and_wrong_kind()
-> Result<(), LocalStoreError> {
    // 1. Missing directory -> StoreNotFound, directory is NOT created.
    let missing = temp_dir("floor-open-existing-missing");
    assert!(!missing.exists());
    assert!(matches!(
        LocalFloorStore::open_existing(&missing),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(!missing.exists());

    // 2. Empty/wiped existing directory -> StoreNotFound, zero files created.
    let empty = temp_dir("floor-open-existing-empty");
    crate::staging::test_create_dir_all_owner_only(&empty)?;
    assert!(matches!(
        LocalFloorStore::open_existing(&empty),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert_eq!(fs::read_dir(&empty)?.count(), 0);
    let _ = fs::remove_dir_all(&empty);

    // 3. Parent traversal (`..`) -> InvalidInput.
    let traversal = missing.join("..").join("escaped");
    assert!(matches!(
        LocalFloorStore::open_existing(&traversal),
        Err(LocalStoreError::InvalidInput(_))
    ));

    // 4. Wrong store kind (LocalStagingStore & DurableReceiptJournal) -> StoreKindMismatch.
    let staging_dir = temp_dir("floor-open-existing-staging");
    let _staging = LocalStagingStore::open(&staging_dir)?;
    assert!(matches!(
        LocalFloorStore::open_existing(&staging_dir),
        Err(LocalStoreError::StoreKindMismatch {
            expected: crate::staging::FLOOR_STORE_KIND,
            ..
        })
    ));
    let _ = fs::remove_dir_all(&staging_dir);

    let receipt_dir = temp_dir("floor-open-existing-receipt");
    let _receipt = DurableReceiptJournal::open(&receipt_dir)?;
    assert!(matches!(
        LocalFloorStore::open_existing(&receipt_dir),
        Err(LocalStoreError::StoreKindMismatch {
            expected: crate::staging::FLOOR_STORE_KIND,
            ..
        })
    ));
    let _ = fs::remove_dir_all(&receipt_dir);

    // 5. Forbidden layout entry without store-kind marker -> StoreKindMismatch, no `.munio.lock`.
    let foreign_dir = temp_dir("floor-open-existing-foreign");
    crate::staging::test_create_dir_all_owner_only(&foreign_dir)?;
    fs::write(foreign_dir.join("receipts.journal"), b"")?;
    assert!(matches!(
        LocalFloorStore::open_existing(&foreign_dir),
        Err(LocalStoreError::StoreKindMismatch {
            expected: crate::staging::FLOOR_STORE_KIND,
            ..
        })
    ));
    assert!(!foreign_dir.join(".munio.lock").exists());
    let _ = fs::remove_dir_all(&foreign_dir);

    // 6. Missing `floors/` subdirectory inside initialized root -> StoreNotFound, `floors/` NOT created.
    let no_floors = temp_dir("floor-open-existing-no-floors");
    let _init = LocalFloorStore::open(&no_floors)?;
    fs::remove_dir_all(no_floors.join("floors"))?;
    assert!(matches!(
        LocalFloorStore::open_existing(&no_floors),
        Err(LocalStoreError::StoreNotFound)
    ));
    assert!(!no_floors.join("floors").exists());
    let _ = fs::remove_dir_all(&no_floors);

    // 7. Missing `.munio.lock` inside initialized root -> CorruptedRecord, `.munio.lock` NOT recreated.
    let no_lock = temp_dir("floor-open-existing-no-lock");
    let _init2 = LocalFloorStore::open(&no_lock)?;
    fs::remove_file(no_lock.join(".munio.lock"))?;
    assert!(matches!(
        LocalFloorStore::open_existing(&no_lock),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    assert!(!no_lock.join(".munio.lock").exists());
    let _ = fs::remove_dir_all(&no_lock);

    Ok(())
}

#[test]
fn open_existing_reads_committed_state_preserves_orphans_and_forbids_mutations()
-> Result<(), LocalStoreError> {
    let dir = temp_dir("floor-open-existing-valid");
    let tenant = sample_tenant("71")?;
    let (p1, ack1, cp1) = make_pending_and_ack(&tenant, 1, 0x71);
    {
        let mut rw = LocalFloorStore::open(&dir)?;
        assert!(!rw.is_read_only());
        rw.record_pending_intent(&p1)?;
        rw.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?))?;
    }

    // Plant a valid orphan temp file in root and floors/; `open_existing` MUST NOT delete either.
    let root_orphan = dir.join(".tmp.floors.journal.1234.1");
    let floor_orphan = dir.join("floors").join(".tmp.orphan.1234.2");
    fs::write(&root_orphan, b"orphan-root")?;
    fs::write(&floor_orphan, b"orphan-floor")?;

    // Two concurrent read-only handles succeed simultaneously (shared lock).
    let mut ro1 = LocalFloorStore::open_existing(&dir)?;
    let ro2 = LocalFloorStore::open_existing_with_limits(
        &dir,
        MAX_STAGED_FILE_BYTES,
        DEFAULT_MAX_PENDING_INTENTS_PER_TENANT,
    )?;
    let ro3 = LocalFloorStore::open_existing_with_tenant_limits(
        &dir,
        MAX_STAGED_FILE_BYTES,
        DEFAULT_MAX_PENDING_INTENTS_PER_TENANT,
        4,
    )?;
    assert!(ro1.is_read_only());
    assert!(ro1.clone().is_read_only());
    assert_eq!(ro3.max_tenants(), 4);
    assert_eq!(ro1.current_floor(&tenant)?, Some(cp1.clone()));
    assert_eq!(ro2.current_floor(&tenant)?, Some(cp1.clone()));
    assert_eq!(ro1.read_journal()?, vec![cp1.clone()]);
    assert_eq!(ro1.journal_status()?.tenant_count, 1);
    assert!(root_orphan.exists());
    assert!(floor_orphan.exists());

    // Every mutating operation fails closed with PermissionDenied on an `open_existing` handle.
    let (p2, ack2, cp2) = make_pending_and_ack(&tenant, 2, 0x72);
    assert!(matches!(
        ro1.record_pending_intent(&p2),
        Err(LocalStoreError::PermissionDenied(_))
    ));
    assert!(matches!(
        ro1.withdraw_pending_intent(&tenant, 2),
        Err(LocalStoreError::PermissionDenied(_))
    ));
    assert!(matches!(
        ro1.withdraw_exact_pending_intent(&p2),
        Err(LocalStoreError::PermissionDenied(_))
    ));
    assert!(matches!(
        ro1.commit_anchored_advance(&p2, &ack2, cp2.clone(), None),
        Err(LocalStoreError::PermissionDenied(_))
    ));
    assert!(matches!(
        ro1.compact_floor_journal(),
        Err(LocalStoreError::PermissionDenied(_))
    ));
    assert!(matches!(
        ro1.compact_if_needed(),
        Err(LocalStoreError::PermissionDenied(_))
    ));
    assert!(matches!(
        ro1.prune_floor_generation_archives(1),
        Err(LocalStoreError::PermissionDenied(_))
    ));
    assert!(matches!(
        ro1.recover_pending(),
        Err(LocalStoreError::PermissionDenied(_))
    ));

    // Invalid bounds fail closed before touching disk.
    assert!(matches!(
        LocalFloorStore::open_existing_with_limits(&dir, 0, 1),
        Err(LocalStoreError::InvalidInput(_))
    ));
    assert!(matches!(
        LocalFloorStore::open_existing_with_tenant_limits(&dir, MAX_STAGED_FILE_BYTES, 1, 0),
        Err(LocalStoreError::InvalidInput(_))
    ));

    // Exclusive lock contention surfaces LockContended on `open_existing`.
    let exclusive = crate::ExclusiveDirLock::acquire(&dir)?;
    assert!(matches!(
        LocalFloorStore::open_existing(&dir),
        Err(LocalStoreError::LockContended)
    ));
    drop(exclusive);

    // Unrecovered `commit.wal` fails closed WITHOUT mutating disk on both `open_existing` and
    // subsequent read calls on an already-opened read-only handle.
    let wal_entry = CommitWalEntry {
        pending: p2,
        anchor: None,
    };
    let wal_bytes = encode_wal(&wal_entry);
    atomic_write_raw_unchecked(
        &dir,
        COMMIT_WAL_FILE,
        wal_bytes.as_bytes(),
        MAX_COMMIT_WAL_BYTES,
    )?;
    assert!(matches!(
        LocalFloorStore::open_existing(&dir),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    assert!(matches!(
        ro1.current_floor(&tenant),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    assert!(matches!(
        ro1.read_journal(),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    assert!(matches!(
        ro1.journal_status(),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    // Verify `commit.wal` and active floor were NOT mutated by any read-only call.
    assert!(dir.join(COMMIT_WAL_FILE).exists());
    assert_eq!(
        fs::read_to_string(dir.join("floors").join(floor_file_name(&tenant)))?,
        encode_checkpoint(&cp1)
    );

    // Remove WAL and corrupt journal tail -> TornJournalTail without modifying journal.
    fs::remove_file(dir.join(COMMIT_WAL_FILE))?;
    let mut journal_bytes = fs::read(dir.join(FLOORS_JOURNAL_FILE))?;
    journal_bytes.extend_from_slice(b"v1|partial-unterminated");
    atomic_write_raw_unchecked(
        &dir,
        FLOORS_JOURNAL_FILE,
        &journal_bytes,
        MAX_STAGED_FILE_BYTES,
    )?;
    assert!(matches!(
        LocalFloorStore::open_existing(&dir),
        Err(LocalStoreError::TornJournalTail(_))
    ));
    assert_eq!(fs::read(dir.join(FLOORS_JOURNAL_FILE))?, journal_bytes);

    // Removing `.munio.lock` after open causes subsequent read-only calls to fail closed
    // without recreating `.munio.lock`.
    fs::remove_file(dir.join(".munio.lock"))?;
    assert!(matches!(
        ro1.current_floor(&tenant),
        Err(LocalStoreError::CorruptedRecord(_))
    ));
    assert!(!dir.join(".munio.lock").exists());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[cfg(unix)]
#[test]
fn open_existing_rejects_symlinked_root_and_floors_subdir() -> Result<(), LocalStoreError> {
    use std::os::unix::fs::symlink;

    let real = temp_dir("floor-open-existing-sym-real");
    let _init = LocalFloorStore::open(&real)?;
    let link_root = temp_dir("floor-open-existing-sym-link");
    symlink(&real, &link_root)?;
    assert!(matches!(
        LocalFloorStore::open_existing(&link_root),
        Err(LocalStoreError::InvalidInput(_))
    ));

    // Replace `.munio.lock` with a symlink -> fails closed with InvalidInput.
    let decoy_lock = temp_dir("floor-open-existing-sym-lock-target");
    crate::staging::test_create_dir_all_owner_only(&decoy_lock)?;
    let decoy_file = decoy_lock.join("decoy");
    fs::write(&decoy_file, b"")?;
    fs::remove_file(real.join(".munio.lock"))?;
    symlink(&decoy_file, real.join(".munio.lock"))?;
    assert!(matches!(
        LocalFloorStore::open_existing(&real),
        Err(LocalStoreError::InvalidInput(_))
    ));
    fs::remove_file(real.join(".munio.lock"))?;
    let _reinit = LocalFloorStore::open(&real)?;

    // Replace `floors/` with a symlink -> fails closed with InvalidInput.
    let target_floors = temp_dir("floor-open-existing-sym-floors-target");
    crate::staging::test_create_dir_all_owner_only(&target_floors)?;
    fs::remove_dir_all(real.join("floors"))?;
    symlink(&target_floors, real.join("floors"))?;
    assert!(matches!(
        LocalFloorStore::open_existing(&real),
        Err(LocalStoreError::InvalidInput(_))
    ));

    let _ = fs::remove_file(&link_root);
    let _ = fs::remove_dir_all(&decoy_lock);
    let _ = fs::remove_dir_all(&target_floors);
    let _ = fs::remove_dir_all(&real);
    Ok(())
}

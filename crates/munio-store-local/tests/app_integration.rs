//! Integration tests exercising `munio-app` trust-floor and durable-receipt orchestration
//! directly against production `munio-store-local` filesystem stores.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use munio_app::error::AppError;
use munio_app::trust::{
    advance_trust_floor_anchor_first, commit_verified_floor_advance, prepare_pending_floor_advance,
    record_idempotent_receipt,
};
use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::{MunioExitCode, TenantId};
use munio_contracts::ports::{FloorCheckpoint, MonotonicFloorStore, ReceiptId, ReceiptRecord};
use munio_kernel::trust::{
    AdvanceOutcome, AnchorAckRecord, AnchorAckState, AuthenticatedFreshnessAnchor, PendingAdvance,
};
use munio_store_local::{DurableReceiptJournal, LocalFloorStore};

type TestResult = Result<(), Box<dyn std::error::Error>>;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct HermeticTempDir {
    path: PathBuf,
}

impl HermeticTempDir {
    fn new(prefix: &str) -> Result<Self, std::io::Error> {
        let base = std::env::var_os("MUNIO_TEST_TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let pid = std::process::id();
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = base.join(format!("{prefix}-{pid}-{seq}"));
        create_owner_only_dir(&path)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for HermeticTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[cfg(unix)]
fn create_owner_only_dir(path: &Path) -> Result<(), std::io::Error> {
    use std::os::unix::fs::DirBuilderExt as _;
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder.create(path)
}

#[cfg(not(unix))]
fn create_owner_only_dir(path: &Path) -> Result<(), std::io::Error> {
    fs::create_dir_all(path)
}

#[derive(Debug, Clone)]
struct StubAnchorError(&'static str);

impl fmt::Display for StubAnchorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

enum AnchorReply {
    MatchExact,
    OverrideAck(AnchorAckState),
    CommitThenUncertain,
}

struct StubAuthenticatedAnchor {
    latest: BTreeMap<TenantId, FloorCheckpoint>,
    reply: AnchorReply,
}

impl StubAuthenticatedAnchor {
    fn new(reply: AnchorReply) -> Self {
        Self {
            latest: BTreeMap::new(),
            reply,
        }
    }
}

impl AuthenticatedFreshnessAnchor for StubAuthenticatedAnchor {
    type Error = StubAnchorError;

    fn latest_anchor(&self, tenant_id: &TenantId) -> Result<Option<FloorCheckpoint>, Self::Error> {
        Ok(self.latest.get(tenant_id).cloned())
    }

    fn acknowledge_pending(
        &mut self,
        pending: &PendingAdvance,
    ) -> Result<AnchorAckState, Self::Error> {
        match &self.reply {
            AnchorReply::MatchExact => {
                let cp = FloorCheckpoint {
                    tenant_id: pending.tenant_id.clone(),
                    epoch: pending.sequence,
                    state_digest: pending.checkpoint_digest,
                };
                self.latest.insert(pending.tenant_id.clone(), cp);
                Ok(AnchorAckState::AssertedVerified(AnchorAckRecord {
                    tenant_id: pending.tenant_id.clone(),
                    trust_root_id: pending.trust_root_id,
                    role_id: pending.role_id,
                    sequence: pending.sequence,
                    checkpoint_digest: pending.checkpoint_digest,
                }))
            }
            AnchorReply::OverrideAck(state) => Ok(state.clone()),
            AnchorReply::CommitThenUncertain => {
                let cp = FloorCheckpoint {
                    tenant_id: pending.tenant_id.clone(),
                    epoch: pending.sequence,
                    state_digest: pending.checkpoint_digest,
                };
                self.latest.insert(pending.tenant_id.clone(), cp);
                Ok(AnchorAckState::Uncertain)
            }
        }
    }
}

fn tenant(id: &str) -> Result<TenantId, Box<dyn std::error::Error>> {
    Ok(TenantId::parse(id)?)
}

#[test]
fn local_floor_store_requires_pending_intent_and_persists_verified_commit() -> TestResult {
    let dir = HermeticTempDir::new("munio-store-app-prepare-commit")?;
    let store_dir = dir.path().join("floors");
    let mut store = LocalFloorStore::open(&store_dir)?;
    let t = tenant("91919191-9191-4919-8919-919191919101")?;
    let d1 = Sha512Digest::from_bytes([0x11; 64]);

    let pending = PendingAdvance {
        tenant_id: t.clone(),
        trust_root_id: 7,
        role_id: 3,
        sequence: 1,
        checkpoint_digest: d1,
    };
    let candidate = FloorCheckpoint {
        tenant_id: t.clone(),
        epoch: 1,
        state_digest: d1,
    };
    let ack = AnchorAckState::AssertedVerified(AnchorAckRecord {
        tenant_id: t.clone(),
        trust_root_id: 7,
        role_id: 3,
        sequence: 1,
        checkpoint_digest: d1,
    });

    // 1. Committing without recording pending intent first fails closed inside LocalFloorStore.
    let Err(missing_pending) =
        commit_verified_floor_advance(&mut store, None, &pending, candidate.clone(), &ack)
    else {
        return Err(
            "expected LocalFloorStore to reject commit without durable pending intent".into(),
        );
    };
    assert_eq!(missing_pending.code(), "floor_store_commit_failed");
    assert_eq!(store.current_floor(&t)?, None);

    // 2. Prepare pending intent durably, then commit with the verified ack.
    prepare_pending_floor_advance(&mut store, None, &pending, &candidate)?;
    let report =
        commit_verified_floor_advance(&mut store, None, &pending, candidate.clone(), &ack)?;
    assert_eq!(report.previous_epoch, 0);
    assert_eq!(report.committed_epoch, 1);
    assert_eq!(report.outcome, AdvanceOutcome::Committed);
    assert_eq!(store.current_floor(&t)?, Some(candidate.clone()));
    drop(store);

    // 3. Reopen from disk and confirm the committed floor survived restart.
    let reopened = LocalFloorStore::open(&store_dir)?;
    assert_eq!(reopened.current_floor(&t)?, Some(candidate));
    Ok(())
}

#[test]
fn local_floor_store_anchor_first_rejects_mismatches_and_recovers_after_uncertain_ack() -> TestResult
{
    let dir = HermeticTempDir::new("munio-store-app-anchor-first")?;
    let store_dir = dir.path().join("floors");
    let mut store = LocalFloorStore::open(&store_dir)?;
    let t = tenant("91919191-9191-4919-8919-919191919102")?;
    let other_t = tenant("91919191-9191-4919-8919-919191919199")?;
    let d1 = Sha512Digest::from_bytes([0x21; 64]);
    let d1_conflict = Sha512Digest::from_bytes([0x22; 64]);
    let d2 = Sha512Digest::from_bytes([0x23; 64]);

    let p1 = PendingAdvance {
        tenant_id: t.clone(),
        trust_root_id: 9,
        role_id: 4,
        sequence: 1,
        checkpoint_digest: d1,
    };
    let c1 = FloorCheckpoint {
        tenant_id: t.clone(),
        epoch: 1,
        state_digest: d1,
    };

    // 1. Mismatched trust_root_id, role_id, tenant_id, or sequence fails closed without committing.
    for bad_ack in [
        AnchorAckRecord {
            tenant_id: t.clone(),
            trust_root_id: 99,
            role_id: 4,
            sequence: 1,
            checkpoint_digest: d1,
        },
        AnchorAckRecord {
            tenant_id: t.clone(),
            trust_root_id: 9,
            role_id: 44,
            sequence: 1,
            checkpoint_digest: d1,
        },
        AnchorAckRecord {
            tenant_id: other_t,
            trust_root_id: 9,
            role_id: 4,
            sequence: 1,
            checkpoint_digest: d1,
        },
        AnchorAckRecord {
            tenant_id: t.clone(),
            trust_root_id: 9,
            role_id: 4,
            sequence: 2,
            checkpoint_digest: d1,
        },
    ] {
        let mut bad_anchor = StubAuthenticatedAnchor::new(AnchorReply::OverrideAck(
            AnchorAckState::AssertedVerified(bad_ack),
        ));
        let Err(err) =
            advance_trust_floor_anchor_first(&mut store, &mut bad_anchor, &p1, c1.clone())
        else {
            return Err("expected coordinate mismatch to fail closed".into());
        };
        assert_eq!(err.code(), "anchor_commit_mismatch");
        assert_eq!(err.exit_code(), MunioExitCode::PolicyRefused);
        assert_eq!(store.current_floor(&t)?, None);
    }

    // 2. Conflicting digest maps to AppError::Conflict without committing locally.
    let mut conflict_anchor = StubAuthenticatedAnchor::new(AnchorReply::OverrideAck(
        AnchorAckState::AssertedVerified(AnchorAckRecord {
            tenant_id: t.clone(),
            trust_root_id: 9,
            role_id: 4,
            sequence: 1,
            checkpoint_digest: d1_conflict,
        }),
    ));
    let Err(conflict_err) =
        advance_trust_floor_anchor_first(&mut store, &mut conflict_anchor, &p1, c1.clone())
    else {
        return Err("expected conflicting digest to return AppError::Conflict".into());
    };
    assert!(matches!(conflict_err, AppError::Conflict { .. }));
    assert_eq!(conflict_err.exit_code(), MunioExitCode::Conflict);
    assert_eq!(store.current_floor(&t)?, None);

    // 3. Interrupted commit: pending intent persists before anchor call; anchor commits then
    //    returns Uncertain -> local store remains uncommitted while pending intent is durable.
    let mut uncertain_anchor = StubAuthenticatedAnchor::new(AnchorReply::CommitThenUncertain);
    let Err(uncertain_err) =
        advance_trust_floor_anchor_first(&mut store, &mut uncertain_anchor, &p1, c1.clone())
    else {
        return Err("expected uncertain anchor outcome to refuse local commit".into());
    };
    assert_eq!(uncertain_err.code(), "anchor_commit_unknown");
    assert_eq!(store.current_floor(&t)?, None);
    drop(store);

    // 4. Crash/reopen recovery: pending intent survived restart on disk; once caller obtains the
    //    verified ack on retry, commit_verified_floor_advance commits cleanly without re-preparing.
    let mut recovered = LocalFloorStore::open(&store_dir)?;
    let recovered_ack = AnchorAckState::AssertedVerified(AnchorAckRecord {
        tenant_id: t.clone(),
        trust_root_id: 9,
        role_id: 4,
        sequence: 1,
        checkpoint_digest: d1,
    });
    let r1 =
        commit_verified_floor_advance(&mut recovered, Some(&c1), &p1, c1.clone(), &recovered_ack)?;
    assert_eq!(r1.committed_epoch, 1);
    assert_eq!(recovered.current_floor(&t)?, Some(c1.clone()));

    // 5. Normal successor advance to epoch 2 succeeds end-to-end through anchor-first path.
    let mut healthy_anchor = StubAuthenticatedAnchor::new(AnchorReply::MatchExact);
    healthy_anchor.latest.insert(t.clone(), c1);
    let p2 = PendingAdvance {
        tenant_id: t.clone(),
        trust_root_id: 9,
        role_id: 4,
        sequence: 2,
        checkpoint_digest: d2,
    };
    let c2 = FloorCheckpoint {
        tenant_id: t.clone(),
        epoch: 2,
        state_digest: d2,
    };
    let r2 =
        advance_trust_floor_anchor_first(&mut recovered, &mut healthy_anchor, &p2, c2.clone())?;
    assert_eq!(r2.previous_epoch, 1);
    assert_eq!(r2.committed_epoch, 2);
    assert_eq!(recovered.current_floor(&t)?, Some(c2));
    Ok(())
}

#[test]
fn durable_receipt_journal_preserves_replay_and_conflict_exit_code_through_app() -> TestResult {
    let dir = HermeticTempDir::new("munio-store-app-receipts")?;
    let journal_dir = dir.path().join("receipts");
    let mut journal = DurableReceiptJournal::open(&journal_dir)?;
    let t = tenant("91919191-9191-4919-8919-919191919103")?;

    let rcpt_id = ReceiptId::parse("rcpt-local-1")?;
    let first = ReceiptRecord::new(
        rcpt_id.clone(),
        t.clone(),
        1,
        Sha512Digest::from_bytes([0x55; 64]),
    );

    assert!(record_idempotent_receipt(&mut journal, first.clone())?);
    assert!(!record_idempotent_receipt(&mut journal, first.clone())?);
    drop(journal);

    // Reopen and test conflicting payload for the same (tenant_id, receipt_id).
    let mut reopened = DurableReceiptJournal::open(&journal_dir)?;
    assert!(!record_idempotent_receipt(&mut reopened, first)?);
    let conflicting = ReceiptRecord::new(rcpt_id, t, 1, Sha512Digest::from_bytes([0x66; 64]));
    let Err(err) = record_idempotent_receipt(&mut reopened, conflicting) else {
        return Err("expected conflicting receipt payload to return AppError::Conflict".into());
    };
    assert!(matches!(err, AppError::Conflict { .. }));
    assert_eq!(err.code(), "receipt_payload_conflict");
    assert_eq!(err.exit_code(), MunioExitCode::Conflict);
    Ok(())
}

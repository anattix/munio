//! Atomic, fsynced local monotonic trust-floor store.
//!
//! Enforces `munio_kernel::trust::evaluate_trust_floor` and
//! `munio_kernel::trust::commit_advance` before persisting any checkpoint. Each per-tenant
//! floor file is written through `write -> sync_all -> rename -> sync_dir` under an exclusive
//! directory lock, and every committed transition is appended to an audit journal.

use std::fs;
use std::path::{Path, PathBuf};

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::TenantId;
use munio_contracts::ports::{FloorCheckpoint, MonotonicFloorStore};
use munio_kernel::trust::{
    AdvanceOutcome, AnchorAckState, PendingAdvance, commit_advance, evaluate_trust_floor,
};

use crate::LocalStoreError;
use crate::staging::{
    ExclusiveDirLock, MAX_STAGED_FILE_BYTES, append_line_and_sync, atomic_write_and_sync,
    preflight_append_target, read_regular_utf8_bounded,
};

const FLOOR_RECORD_VERSION: &str = "v1";
const PENDING_RECORD_VERSION: &str = "pending-v1";

fn encode_checkpoint(cp: &FloorCheckpoint) -> String {
    format!(
        "{FLOOR_RECORD_VERSION}|{}|{}|{}\n",
        cp.tenant_id.as_str(),
        cp.epoch,
        cp.state_digest.to_hex()
    )
}

fn decode_checkpoint(line: &str) -> Result<FloorCheckpoint, LocalStoreError> {
    let trimmed = line.strip_suffix('\n').unwrap_or(line);
    let mut parts = trimmed.split('|');
    let version = parts
        .next()
        .ok_or(LocalStoreError::CorruptedRecord("missing version field"))?;
    if version != FLOOR_RECORD_VERSION {
        return Err(LocalStoreError::CorruptedRecord(
            "unexpected floor record version",
        ));
    }
    let tenant_raw = parts
        .next()
        .ok_or(LocalStoreError::CorruptedRecord("missing tenant_id field"))?;
    let epoch_raw = parts
        .next()
        .ok_or(LocalStoreError::CorruptedRecord("missing epoch field"))?;
    let digest_raw = parts
        .next()
        .ok_or(LocalStoreError::CorruptedRecord("missing digest field"))?;
    if parts.next().is_some() {
        return Err(LocalStoreError::CorruptedRecord(
            "trailing fields in floor record",
        ));
    }
    let tenant_id = TenantId::parse(tenant_raw)
        .map_err(|_| LocalStoreError::CorruptedRecord("invalid tenant_id"))?;
    let epoch = epoch_raw
        .parse::<u64>()
        .map_err(|_| LocalStoreError::CorruptedRecord("invalid epoch integer"))?;
    let state_digest = Sha512Digest::from_hex(digest_raw)
        .map_err(|_| LocalStoreError::CorruptedRecord("invalid sha512 digest"))?;
    Ok(FloorCheckpoint {
        tenant_id,
        epoch,
        state_digest,
    })
}

fn encode_pending(pending: &PendingAdvance) -> String {
    format!(
        "{PENDING_RECORD_VERSION}|{}|{}|{}|{}|{}\n",
        pending.tenant_id,
        pending.trust_root_id,
        pending.role_id,
        pending.sequence,
        pending.checkpoint_digest.to_hex()
    )
}

fn floor_file_name(tenant_id: &TenantId) -> String {
    format!("{}.floor", tenant_id.as_str())
}

/// Local filesystem implementation of [`MonotonicFloorStore`].
#[derive(Debug, Clone)]
pub struct LocalFloorStore {
    root: PathBuf,
}

impl LocalFloorStore {
    /// Open or initialize a local floor store rooted at `root`.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::Io`] if the store directory layout cannot be created.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, LocalStoreError> {
        let root = root.into();
        fs::create_dir_all(root.join("floors"))?;
        Ok(Self { root })
    }

    /// Return the root directory of this floor store.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn floors_dir(&self) -> PathBuf {
        self.root.join("floors")
    }

    fn journal_path(&self) -> PathBuf {
        self.root.join("floors.journal")
    }

    fn pending_journal_path(&self) -> PathBuf {
        self.root.join("pending.journal")
    }

    fn read_floor_unlocked(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Option<FloorCheckpoint>, LocalStoreError> {
        let path = self.floors_dir().join(floor_file_name(tenant_id));
        let Some(raw) = read_regular_utf8_bounded(&path, MAX_STAGED_FILE_BYTES)? else {
            return Ok(None);
        };
        if !raw.ends_with('\n') {
            return Err(LocalStoreError::CorruptedRecord(
                "unterminated floor record",
            ));
        }
        let checkpoint = decode_checkpoint(&raw)?;
        if checkpoint.tenant_id != *tenant_id {
            return Err(LocalStoreError::CorruptedRecord(
                "floor file tenant_id does not match requested tenant",
            ));
        }
        Ok(Some(checkpoint))
    }

    /// Durably record an unacknowledged pending advance intent without modifying the active floor.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::LockContended`] if another writer holds the store lock, or
    /// [`LocalStoreError::Io`] on filesystem failure.
    pub fn record_pending_intent(
        &mut self,
        pending: &PendingAdvance,
    ) -> Result<(), LocalStoreError> {
        let _lock = ExclusiveDirLock::acquire(&self.root)?;
        let line = encode_pending(pending);
        append_line_and_sync(&self.pending_journal_path(), &line)
    }

    /// Execute an anchor-first two-phase floor commit.
    ///
    /// Commits `next` to disk if and only if:
    /// 1. `munio_kernel::trust::commit_advance(pending, ack)` yields [`AdvanceOutcome::Committed`].
    /// 2. `munio_kernel::trust::evaluate_trust_floor(current, anchor, &next)` admits the advance.
    ///
    /// If `commit_advance` returns [`AdvanceOutcome::Pending`] or [`AdvanceOutcome::Unknown`],
    /// returns `Err(LocalStoreError::AnchorNotCommitted(outcome))` without mutating the floor.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::AnchorNotCommitted`], [`LocalStoreError::Kernel`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::LockContended`], or
    /// [`LocalStoreError::Io`].
    pub fn commit_anchored_advance(
        &mut self,
        pending: &PendingAdvance,
        ack: &AnchorAckState,
        next: FloorCheckpoint,
        anchor: Option<&FloorCheckpoint>,
    ) -> Result<(), LocalStoreError> {
        if next.tenant_id != pending.tenant_id
            || next.epoch != pending.sequence
            || next.state_digest != pending.checkpoint_digest
        {
            return Err(LocalStoreError::InvalidInput(
                "candidate checkpoint does not match pending advance",
            ));
        }
        let outcome = commit_advance(pending, ack);
        if outcome != AdvanceOutcome::Committed {
            return Err(LocalStoreError::AnchorNotCommitted(outcome));
        }
        let _lock = ExclusiveDirLock::acquire(&self.root)?;
        let current = self.read_floor_unlocked(&next.tenant_id)?;
        let _ = evaluate_trust_floor(current.as_ref(), anchor, &next)?;
        let encoded = encode_checkpoint(&next);
        let _ = preflight_append_target(
            &self.journal_path(),
            encoded.len() as u64,
            MAX_STAGED_FILE_BYTES,
        )?;
        let file_name = floor_file_name(&next.tenant_id);
        let _ = atomic_write_and_sync(&self.floors_dir(), &file_name, encoded.as_bytes())?;
        append_line_and_sync(&self.journal_path(), &encoded)?;
        Ok(())
    }

    /// Read and validate all committed floor transitions from the append-only journal.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::CorruptedRecord`] if any journal line is malformed or
    /// unterminated, [`LocalStoreError::InvalidInput`] if the journal is non-regular or exceeds
    /// the size bound, or [`LocalStoreError::Io`] on read failure.
    pub fn read_journal(&self) -> Result<Vec<FloorCheckpoint>, LocalStoreError> {
        let Some(raw) = read_regular_utf8_bounded(&self.journal_path(), MAX_STAGED_FILE_BYTES)?
        else {
            return Ok(Vec::new());
        };
        if !raw.is_empty() && !raw.ends_with('\n') {
            return Err(LocalStoreError::CorruptedRecord(
                "unterminated trailing line in floor journal",
            ));
        }
        let mut out = Vec::new();
        for line in raw.lines() {
            if line.is_empty() {
                return Err(LocalStoreError::CorruptedRecord(
                    "blank line in floor journal",
                ));
            }
            out.push(decode_checkpoint(line)?);
        }
        Ok(out)
    }
}

impl MonotonicFloorStore for LocalFloorStore {
    type Error = LocalStoreError;

    fn current_floor(&self, tenant_id: &TenantId) -> Result<Option<FloorCheckpoint>, Self::Error> {
        self.read_floor_unlocked(tenant_id)
    }

    fn compare_and_advance(&mut self, next: FloorCheckpoint) -> Result<(), Self::Error> {
        let _lock = ExclusiveDirLock::acquire(&self.root)?;
        let current = self.read_floor_unlocked(&next.tenant_id)?;
        let _ = evaluate_trust_floor(current.as_ref(), None, &next)?;
        let encoded = encode_checkpoint(&next);
        let _ = preflight_append_target(
            &self.journal_path(),
            encoded.len() as u64,
            MAX_STAGED_FILE_BYTES,
        )?;
        let file_name = floor_file_name(&next.tenant_id);
        let _ = atomic_write_and_sync(&self.floors_dir(), &file_name, encoded.as_bytes())?;
        append_line_and_sync(&self.journal_path(), &encoded)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use munio_kernel::KernelError;
    use munio_kernel::trust::AnchorAckRecord;

    use super::*;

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

    #[test]
    fn floor_compare_and_advance_enforces_monotonicity_and_persists_across_reopen()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("floor-monotonic");
        let tenant = sample_tenant("01")?;
        let mut store = LocalFloorStore::open(&dir)?;
        assert_eq!(store.root(), dir.as_path());
        assert_eq!(store.current_floor(&tenant)?, None);
        assert!(store.read_journal()?.is_empty());

        let cp1 = FloorCheckpoint {
            tenant_id: tenant.clone(),
            epoch: 1,
            state_digest: digest(0x11),
        };
        store.compare_and_advance(cp1.clone())?;
        assert_eq!(store.current_floor(&tenant)?, Some(cp1.clone()));

        // Downgrade and equal-epoch replay are rejected by the kernel.
        assert!(matches!(
            store.compare_and_advance(cp1.clone()),
            Err(LocalStoreError::Kernel(KernelError::TrustFloorDowngrade {
                current: 1,
                candidate: 1
            }))
        ));
        assert!(matches!(
            store.compare_and_advance(FloorCheckpoint {
                tenant_id: tenant.clone(),
                epoch: 0,
                state_digest: digest(0x00),
            }),
            Err(LocalStoreError::Kernel(KernelError::TrustFloorDowngrade {
                current: 1,
                candidate: 0
            }))
        ));
        // Non-contiguous epoch jump is rejected.
        assert!(matches!(
            store.compare_and_advance(FloorCheckpoint {
                tenant_id: tenant.clone(),
                epoch: 3,
                state_digest: digest(0x33),
            }),
            Err(LocalStoreError::Kernel(
                KernelError::EpochJumpNotPermitted {
                    expected: 2,
                    candidate: 3
                }
            ))
        ));

        let cp2 = FloorCheckpoint {
            tenant_id: tenant.clone(),
            epoch: 2,
            state_digest: digest(0x22),
        };
        store.compare_and_advance(cp2.clone())?;

        // Reopen from disk and verify durable floor + append-only journal.
        let reopened = LocalFloorStore::open(&dir)?;
        assert_eq!(reopened.current_floor(&tenant)?, Some(cp2.clone()));
        assert_eq!(reopened.read_journal()?, vec![cp1, cp2]);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn anchored_two_phase_commit_requires_verified_matching_ack_and_records_pending_intent()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("anchored-commit");
        let tenant = sample_tenant("02")?;
        let mut store = LocalFloorStore::open(&dir)?;

        let pending = PendingAdvance {
            tenant_id: tenant.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            checkpoint_digest: digest(0xAA),
        };
        store.record_pending_intent(&pending)?;
        // Recording a pending intent never mutates the active floor.
        assert_eq!(store.current_floor(&tenant)?, None);

        let cp1 = FloorCheckpoint {
            tenant_id: tenant.clone(),
            epoch: 1,
            state_digest: digest(0xAA),
        };

        // Absent or uncertain ack leaves the floor untouched.
        assert!(matches!(
            store.commit_anchored_advance(&pending, &AnchorAckState::Absent, cp1.clone(), None),
            Err(LocalStoreError::AnchorNotCommitted(AdvanceOutcome::Pending))
        ));
        assert!(matches!(
            store.commit_anchored_advance(&pending, &AnchorAckState::Uncertain, cp1.clone(), None),
            Err(LocalStoreError::AnchorNotCommitted(AdvanceOutcome::Unknown))
        ));
        assert_eq!(store.current_floor(&tenant)?, None);

        // Asserted-verified ack with conflicting digest or mismatched coordinates leaves the
        // floor untouched.
        let conflict_ack = AnchorAckState::AssertedVerified(AnchorAckRecord {
            tenant_id: tenant.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            checkpoint_digest: digest(0xBB),
        });
        assert!(matches!(
            store.commit_anchored_advance(&pending, &conflict_ack, cp1.clone(), None),
            Err(LocalStoreError::AnchorNotCommitted(
                AdvanceOutcome::Conflict
            ))
        ));
        let mismatch_ack = AnchorAckState::AssertedVerified(AnchorAckRecord {
            tenant_id: tenant.clone(),
            trust_root_id: 1,
            role_id: 2,
            sequence: 1,
            checkpoint_digest: digest(0xAA),
        });
        assert!(matches!(
            store.commit_anchored_advance(&pending, &mismatch_ack, cp1.clone(), None),
            Err(LocalStoreError::AnchorNotCommitted(
                AdvanceOutcome::Mismatch
            ))
        ));
        assert_eq!(store.current_floor(&tenant)?, None);

        // Asserted-verified matching ack commits atomically, while any mismatch between candidate
        // checkpoint and pending advance is rejected fail-closed.
        let ack = AnchorAckState::AssertedVerified(AnchorAckRecord {
            tenant_id: tenant.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            checkpoint_digest: digest(0xAA),
        });
        let ahead_anchor = FloorCheckpoint {
            tenant_id: tenant.clone(),
            epoch: 2,
            state_digest: digest(0xCC),
        };
        assert!(matches!(
            store.commit_anchored_advance(&pending, &ack, cp1.clone(), Some(&ahead_anchor)),
            Err(LocalStoreError::Kernel(KernelError::AnchorEpochAhead {
                anchor: 2,
                candidate: 1
            }))
        ));
        assert_eq!(store.current_floor(&tenant)?, None);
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

        store.commit_anchored_advance(&pending, &ack, cp1.clone(), Some(&cp1))?;
        assert_eq!(store.current_floor(&tenant)?, Some(cp1));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn detects_corrupted_floor_files_tenant_mismatch_and_corrupted_journal()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("floor-corrupt");
        let tenant_a = sample_tenant("0a")?;
        let tenant_b = sample_tenant("0b")?;
        let mut store = LocalFloorStore::open(&dir)?;

        // Write tenant_b's valid record into tenant_a's file -> tenant mismatch detected.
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

        // Malformed records rejected by decode_checkpoint.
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

        // Blank line and unterminated trailing line in journal are rejected.
        fs::write(dir.join("floors.journal"), "\n")?;
        assert!(matches!(
            store.read_journal(),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        let unterminated = format!("v1|{}|1|{}", tenant_a.as_str(), digest(0x44).to_hex());
        fs::write(dir.join("floors.journal"), unterminated)?;
        assert!(matches!(
            store.read_journal(),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        // Empty journal file returns an empty history cleanly.
        fs::write(dir.join("floors.journal"), "")?;
        assert!(store.read_journal()?.is_empty());

        // Unterminated floor file is rejected fail-closed.
        let valid_owner = FloorCheckpoint {
            tenant_id: tenant_a.clone(),
            epoch: 1,
            state_digest: digest(0x44),
        };
        let encoded_a = encode_checkpoint(&valid_owner);
        fs::write(&path_a, encoded_a.strip_suffix('\n').unwrap_or(&encoded_a))?;
        assert!(matches!(
            store.current_floor(&tenant_a),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        fs::remove_file(&path_a)?;

        // Non-regular journal target fails preflight before mutating the active floor file.
        let journal_dir = dir.join("floors.journal");
        let _ = fs::remove_file(&journal_dir);
        fs::create_dir_all(&journal_dir)?;
        assert!(matches!(
            store.compare_and_advance(FloorCheckpoint {
                tenant_id: tenant_a.clone(),
                epoch: 1,
                state_digest: digest(0x66),
            }),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert_eq!(store.current_floor(&tenant_a)?, None);
        let pending_a = PendingAdvance {
            tenant_id: tenant_a.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            checkpoint_digest: digest(0x66),
        };
        let ack_a = AnchorAckState::AssertedVerified(AnchorAckRecord {
            tenant_id: tenant_a.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            checkpoint_digest: digest(0x66),
        });
        assert!(matches!(
            store.commit_anchored_advance(
                &pending_a,
                &ack_a,
                FloorCheckpoint {
                    tenant_id: tenant_a.clone(),
                    epoch: 1,
                    state_digest: digest(0x66),
                },
                None
            ),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert_eq!(store.current_floor(&tenant_a)?, None);
        fs::remove_dir(&journal_dir)?;

        // Lock contention is surfaced cleanly.
        let _held = ExclusiveDirLock::acquire(&dir)?;
        assert!(matches!(
            store.compare_and_advance(FloorCheckpoint {
                tenant_id: tenant_a,
                epoch: 1,
                state_digest: digest(0x55),
            }),
            Err(LocalStoreError::LockContended)
        ));
        drop(_held);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}

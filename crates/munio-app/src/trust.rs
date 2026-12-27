//! Storage-neutral trust-floor advancement, restore admission, floor reconciliation, and durable
//! receipt orchestration over `munio-contracts::ports` and `munio-kernel::trust`.

use std::fmt::Display;

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::{MunioExitCode, TenantId};
use munio_contracts::ports::{
    DurableReceiptStore, FloorCheckpoint, MonotonicFloorStore, ReceiptRecord, ReceiptStoreError,
    ReceiptStoreErrorKind,
};
use munio_kernel::trust::{
    AdvanceOutcome, AnchorAckState, AnchorRead, AnchoredFloorStore, AuthenticatedFreshnessAnchor,
    FloorAdmission, FloorReceiptObservation, FloorVector, PendingAdvance, ReconcileOutcome,
    RestoreAnchorRead, RestoreDecision, RestoredFloorObservation, commit_advance,
    evaluate_trust_floor, reconcile, restore_admission,
};

use crate::error::AppError;

/// Summary of an anchor-first monotonic trust-floor advancement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorAdvanceReport {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Previously committed local floor epoch (`0` if uninitialized).
    pub previous_epoch: u64,
    /// Newly committed monotonic floor epoch.
    pub committed_epoch: u64,
    /// Canonical SHA-512 state digest committed at `committed_epoch`.
    pub state_digest: Sha512Digest,
    /// Verified two-phase commit outcome (`AdvanceOutcome::Committed`).
    pub outcome: AdvanceOutcome,
}

/// Summary of an epoch-fenced restore admission evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreCheckReport {
    /// Expected tenant identifier evaluated for restore.
    pub tenant_id: TenantId,
    /// Local durable floor epoch (`0` if uninitialized).
    pub local_epoch: u64,
    /// Candidate backup epoch.
    pub backup_epoch: u64,
    /// Candidate backup checkpoint SHA-512 digest.
    pub backup_digest: Sha512Digest,
    /// Pure restore admission decision from `munio-kernel`.
    pub decision: RestoreDecision,
    /// `true` whenever authoritative restore is refused and recovery or replay is required.
    pub recovery_required: bool,
    /// Canonical CLI exit code (`Ok` only for `RestoreDecision::Admit`, `PolicyRefused`
    /// otherwise).
    pub exit_code: MunioExitCode,
}

impl RestoreCheckReport {
    /// Canonical wire string describing [`Self::decision`].
    #[must_use]
    pub const fn decision_str(&self) -> &'static str {
        match self.decision {
            RestoreDecision::Admit => "admit",
            RestoreDecision::DigestMismatch => "digest_mismatch",
            RestoreDecision::ReplayRequired => "replay_required",
            RestoreDecision::AheadOfAnchor => "ahead_of_anchor",
            RestoreDecision::Refused => "refused",
        }
    }
}

fn validate_pending_matches_candidate(
    pending: &PendingAdvance,
    candidate: &FloorCheckpoint,
) -> Result<(), AppError> {
    if pending.tenant_id != candidate.tenant_id
        || pending.sequence != candidate.epoch
        || pending.checkpoint_digest != candidate.state_digest
    {
        return Err(AppError::validation(
            "pending_candidate_mismatch",
            "pending advance intent does not match candidate floor checkpoint",
        ));
    }
    Ok(())
}

/// Evaluate `commit_advance` and fail closed on any non-`Committed` outcome, preserving
/// [`AppError::Conflict`] for anchor digest equivocation.
fn confirm_anchor_commit(
    pending: &PendingAdvance,
    ack: &AnchorAckState,
) -> Result<AdvanceOutcome, AppError> {
    match commit_advance(pending, ack) {
        AdvanceOutcome::Committed => Ok(AdvanceOutcome::Committed),
        AdvanceOutcome::Conflict => Err(AppError::conflict(
            "anchor_digest_conflict",
            "anchor acknowledged a conflicting checkpoint digest for the pending floor coordinate",
        )),
        AdvanceOutcome::Mismatch => Err(AppError::policy_refused(
            "anchor_commit_mismatch",
            "anchor acknowledgement coordinate did not match the pending floor advance",
        )),
        AdvanceOutcome::Pending => Err(AppError::policy_refused(
            "anchor_commit_pending",
            "anchor acknowledgement is absent; local floor commit refused",
        )),
        AdvanceOutcome::Unknown => Err(AppError::policy_refused(
            "anchor_commit_unknown",
            "anchor acknowledgement state is uncertain; retry idempotently before local commit",
        )),
    }
}

fn extract_accepted_epoch(admission: FloorAdmission) -> Result<u64, AppError> {
    match admission {
        FloorAdmission::Accepted { new_epoch } => Ok(new_epoch),
        _ => Err(AppError::policy_refused(
            "floor_admission_unrecognized",
            "unrecognized trust-floor admission variant",
        )),
    }
}

/// Prepare and durably persist a pending trust-floor advance intent in `store` prior to contacting
/// an independent freshness anchor.
///
/// Enforces exact agreement between `pending` and `candidate` and verifies pure monotonicity and
/// successor admission via [`evaluate_trust_floor`] before calling
/// [`AnchoredFloorStore::record_pending_intent`]. Callers using the caller-supplied
/// [`commit_verified_floor_advance`] path invoke this function before anchor submission so an
/// interruption after anchor acknowledgement still has a durable local intent for crash recovery.
///
/// # Errors
///
/// Returns [`AppError::Validation`] if `pending` and `candidate` disagree,
/// [`AppError::Conflict`] or [`AppError::PolicyRefused`] if [`evaluate_trust_floor`] rejects the
/// transition, or [`AppError::Storage`] on store read/write failure.
pub fn prepare_pending_floor_advance<S>(
    store: &mut S,
    latest_anchor: Option<&FloorCheckpoint>,
    pending: &PendingAdvance,
    candidate: &FloorCheckpoint,
) -> Result<(), AppError>
where
    S: AnchoredFloorStore,
    S::Error: Display,
{
    validate_pending_matches_candidate(pending, candidate)?;
    let current = store
        .current_floor(&candidate.tenant_id)
        .map_err(|err| AppError::storage("floor_store_read_failed", err.to_string()))?;
    let _admission = evaluate_trust_floor(current.as_ref(), latest_anchor, candidate)
        .map_err(|err| AppError::from_kernel_error(&err))?;
    store
        .record_pending_intent(pending)
        .map_err(|err| AppError::storage("floor_store_pending_failed", err.to_string()))
}

/// Commit a candidate trust floor locally after [`prepare_pending_floor_advance`] has durably
/// recorded `pending` and an upstream cryptographic verification boundary has produced a verified
/// [`AnchorAckState`] for `pending`.
///
/// Enforces:
/// 1. Exact agreement between `pending` and `candidate`,
/// 2. Pure monotonicity and successor verification via [`evaluate_trust_floor`],
/// 3. Exact two-phase commit confirmation against the caller-supplied `verified_ack`, and
/// 4. Durable anchored local commit via [`AnchoredFloorStore::commit_anchored_advance`].
///
/// # Errors
///
/// Returns [`AppError::Validation`] if `pending` and `candidate` disagree,
/// [`AppError::Conflict`] on anchor digest conflict, [`AppError::PolicyRefused`] on monotonicity
/// or acknowledgement refusal, or [`AppError::Storage`] on missing pending intent or store
/// read/write failure.
pub fn commit_verified_floor_advance<S>(
    store: &mut S,
    latest_anchor: Option<&FloorCheckpoint>,
    pending: &PendingAdvance,
    candidate: FloorCheckpoint,
    verified_ack: &AnchorAckState,
) -> Result<FloorAdvanceReport, AppError>
where
    S: AnchoredFloorStore,
    S::Error: Display,
{
    validate_pending_matches_candidate(pending, &candidate)?;

    let current = store
        .current_floor(&candidate.tenant_id)
        .map_err(|err| AppError::storage("floor_store_read_failed", err.to_string()))?;

    let admission = evaluate_trust_floor(current.as_ref(), latest_anchor, &candidate)
        .map_err(|err| AppError::from_kernel_error(&err))?;
    let outcome = confirm_anchor_commit(pending, verified_ack)?;

    let previous_epoch = current.map_or(0, |cp| cp.epoch);
    let committed_epoch = extract_accepted_epoch(admission)?;
    let tenant_id = candidate.tenant_id.clone();
    let state_digest = candidate.state_digest;

    store
        .commit_anchored_advance(pending, verified_ack, candidate, latest_anchor)
        .map_err(|err| AppError::storage("floor_store_commit_failed", err.to_string()))?;

    Ok(FloorAdvanceReport {
        tenant_id,
        previous_epoch,
        committed_epoch,
        state_digest,
        outcome,
    })
}

/// Advance a tenant's monotonic trust floor strictly anchor-first over storage-neutral ports.
///
/// Enforces:
/// 1. Exact agreement between `pending` and `candidate` (`tenant_id`, `sequence == epoch`,
///    `checkpoint_digest == state_digest`),
/// 2. Pure monotonicity and successor verification via [`evaluate_trust_floor`],
/// 3. Durable local pending-intent recording (`AnchoredFloorStore::record_pending_intent`)
///    **before** contacting the independent freshness anchor so interruptions after anchor
///    acknowledgement recover idempotently,
/// 4. Independent full-coordinate anchor acknowledgement
///    (`AuthenticatedFreshnessAnchor::acknowledge_pending`) returning an independently
///    authenticated [`AnchorAckState`] whose `(tenant_id, trust_root_id, role_id, sequence,
///    checkpoint_digest)` fields are passed verbatim into [`commit_advance`] without echoing
///    fields from `pending`, and
/// 5. Durable anchored local commit via [`AnchoredFloorStore::commit_anchored_advance`].
///
/// # Security
///
/// Callers must wire an authenticated [`AuthenticatedFreshnessAnchor`] adapter whose
/// `acknowledge_pending` and `latest_anchor` methods verify anchor cryptographic authenticity,
/// freshness, and bound `(trust_root_id, role_id)` coordinates.
///
/// # Errors
///
/// Returns [`AppError::Validation`] if `pending` and `candidate` disagree,
/// [`AppError::Conflict`] on anchor digest conflict, [`AppError::PolicyRefused`] if monotonicity
/// or acknowledgement coordinate/state checks fail, or [`AppError::Storage`] if the store or
/// anchor port returns an error.
pub fn advance_trust_floor_anchor_first<S, A>(
    store: &mut S,
    anchor: &mut A,
    pending: &PendingAdvance,
    candidate: FloorCheckpoint,
) -> Result<FloorAdvanceReport, AppError>
where
    S: AnchoredFloorStore,
    S::Error: Display,
    A: AuthenticatedFreshnessAnchor,
    A::Error: Display,
{
    validate_pending_matches_candidate(pending, &candidate)?;

    let current = store
        .current_floor(&candidate.tenant_id)
        .map_err(|err| AppError::storage("floor_store_read_failed", err.to_string()))?;
    let latest_anchor = anchor
        .latest_anchor(&candidate.tenant_id)
        .map_err(|err| AppError::storage("anchor_read_failed", err.to_string()))?;

    let admission = evaluate_trust_floor(current.as_ref(), latest_anchor.as_ref(), &candidate)
        .map_err(|err| AppError::from_kernel_error(&err))?;

    // Durable pending intent MUST be persisted before submitting to the external anchor so a
    // crash after anchor acknowledgement retains a recoverable local intent.
    store
        .record_pending_intent(pending)
        .map_err(|err| AppError::storage("floor_store_pending_failed", err.to_string()))?;

    // Anchor acknowledgement MUST precede local floor commit and preserve independently
    // authenticated coordinates verbatim.
    let ack = anchor
        .acknowledge_pending(pending)
        .map_err(|err| AppError::storage("anchor_acknowledge_failed", err.to_string()))?;
    let outcome = confirm_anchor_commit(pending, &ack)?;

    let previous_epoch = current.map_or(0, |cp| cp.epoch);
    let committed_epoch = extract_accepted_epoch(admission)?;
    let tenant_id = candidate.tenant_id.clone();
    let state_digest = candidate.state_digest;

    store
        .commit_anchored_advance(pending, &ack, candidate, latest_anchor.as_ref())
        .map_err(|err| AppError::storage("floor_store_commit_failed", err.to_string()))?;

    Ok(FloorAdvanceReport {
        tenant_id,
        previous_epoch,
        committed_epoch,
        state_digest,
        outcome,
    })
}

/// Evaluate restore admission for `(backup_tenant, backup_epoch, backup_digest)` against the
/// locally persisted trust floor in `store` and an independent `anchor_read`.
///
/// # Errors
///
/// Returns [`AppError::Storage`] if reading `store` fails. Policy refusals (`Refused`,
/// `AheadOfAnchor`, `DigestMismatch`, `ReplayRequired`) are returned inside [`RestoreCheckReport`]
/// with `recovery_required = true` and `exit_code = MunioExitCode::PolicyRefused`.
pub fn check_restore_admission<S>(
    store: &S,
    expected_tenant: &TenantId,
    backup_tenant: &TenantId,
    backup_epoch: u64,
    backup_digest: &Sha512Digest,
    anchor_read: &RestoreAnchorRead,
) -> Result<RestoreCheckReport, AppError>
where
    S: MonotonicFloorStore,
    S::Error: Display,
{
    let local_epoch = store
        .current_floor(expected_tenant)
        .map_err(|err| AppError::storage("floor_store_read_failed", err.to_string()))?
        .map_or(0, |cp| cp.epoch);

    let decision = restore_admission(
        expected_tenant,
        backup_tenant,
        backup_epoch,
        backup_digest,
        local_epoch,
        anchor_read,
    );
    let recovery_required = decision != RestoreDecision::Admit;
    let exit_code = if recovery_required {
        MunioExitCode::PolicyRefused
    } else {
        MunioExitCode::Ok
    };

    Ok(RestoreCheckReport {
        tenant_id: expected_tenant.clone(),
        local_epoch,
        backup_epoch,
        backup_digest: *backup_digest,
        decision,
        recovery_required,
        exit_code,
    })
}

/// Reconcile restored monotonic floor vectors against a fresh anchor read and verified endpoint
/// receipts.
///
/// # Errors
///
/// Returns [`AppError::PolicyRefused`] (`recovery_required`) whenever reconciliation fails closed.
pub fn reconcile_restored_floors(
    expected_tenant: &TenantId,
    restored: &RestoredFloorObservation,
    anchor: &AnchorRead,
    receipts: &[FloorReceiptObservation],
    max_receipt_advance: u64,
) -> Result<FloorVector, AppError> {
    match reconcile(
        expected_tenant,
        restored,
        anchor,
        receipts,
        max_receipt_advance,
    ) {
        ReconcileOutcome::Reconciled(floors) => Ok(floors),
        ReconcileOutcome::RecoveryRequired => Err(AppError::policy_refused(
            "recovery_required",
            "restored floor reconciliation failed closed; explicit recovery required",
        )),
    }
}

/// Durably record a tenant-scoped execution or import receipt with idempotent replay
/// deduplication.
///
/// Returns `Ok(true)` when newly appended and `Ok(false)` on identical replay.
///
/// # Errors
///
/// Returns [`AppError::Conflict`] (`receipt_payload_conflict`, exit code `Conflict`) when an
/// existing receipt for `(tenant_id, receipt_id)` has a conflicting `floor_epoch` or
/// `payload_digest`, or [`AppError::Storage`] (`receipt_store_append_failed`, exit code
/// `GeneralError`) on any other storage adapter failure.
pub fn record_idempotent_receipt<R>(store: &mut R, receipt: ReceiptRecord) -> Result<bool, AppError>
where
    R: DurableReceiptStore,
    R::Error: Display,
{
    store
        .append_idempotent(receipt)
        .map_err(|err| match err.kind() {
            ReceiptStoreErrorKind::Conflict => {
                AppError::conflict("receipt_payload_conflict", err.to_string())
            }
            ReceiptStoreErrorKind::Storage => {
                AppError::storage("receipt_store_append_failed", err.to_string())
            }
        })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fmt;

    use munio_contracts::ports::ReceiptId;
    use munio_kernel::trust::{AnchorAckRecord, AnchoredCheckpoint, AssertedReplayChain};

    use super::*;

    #[derive(Default)]
    struct MemFloorStore {
        floors: BTreeMap<TenantId, FloorCheckpoint>,
        pending: Vec<PendingAdvance>,
        fail_read: bool,
        fail_pending: bool,
        fail_write: bool,
    }

    impl MonotonicFloorStore for MemFloorStore {
        type Error = &'static str;

        fn current_floor(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<FloorCheckpoint>, Self::Error> {
            if self.fail_read {
                return Err("read error");
            }
            Ok(self.floors.get(tenant_id).cloned())
        }

        fn compare_and_advance(&mut self, _next: FloorCheckpoint) -> Result<(), Self::Error> {
            Err("unanchored compare_and_advance disabled")
        }
    }

    impl AnchoredFloorStore for MemFloorStore {
        fn record_pending_intent(&mut self, pending: &PendingAdvance) -> Result<(), Self::Error> {
            if self.fail_pending {
                return Err("pending write error");
            }
            if !self.pending.iter().any(|existing| existing == pending) {
                self.pending.push(pending.clone());
            }
            Ok(())
        }

        fn commit_anchored_advance(
            &mut self,
            pending: &PendingAdvance,
            ack: &AnchorAckState,
            next: FloorCheckpoint,
            latest_anchor: Option<&FloorCheckpoint>,
        ) -> Result<(), Self::Error> {
            if self.fail_write {
                return Err("write error");
            }
            if !self.pending.iter().any(|existing| existing == pending) {
                return Err("pending intent required");
            }
            if commit_advance(pending, ack) != AdvanceOutcome::Committed {
                return Err("anchor not committed");
            }
            let current = self.floors.get(&next.tenant_id);
            if evaluate_trust_floor(current, latest_anchor, &next).is_err() {
                return Err("kernel floor check refused");
            }
            self.floors.insert(next.tenant_id.clone(), next.clone());
            self.pending
                .retain(|p| !(p.tenant_id == next.tenant_id && p.sequence <= next.epoch));
            Ok(())
        }
    }

    #[derive(Default)]
    struct MemAnchor {
        floors: BTreeMap<TenantId, FloorCheckpoint>,
        fail_read: bool,
        fail_ack: bool,
        override_ack: Option<AnchorAckState>,
        override_root_id: Option<u64>,
        override_role_id: Option<u64>,
        override_tenant_id: Option<TenantId>,
        override_sequence: Option<u64>,
        override_digest: Option<Sha512Digest>,
    }

    impl AuthenticatedFreshnessAnchor for MemAnchor {
        type Error = &'static str;

        fn latest_anchor(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<FloorCheckpoint>, Self::Error> {
            if self.fail_read {
                return Err("anchor read error");
            }
            Ok(self.floors.get(tenant_id).cloned())
        }

        fn acknowledge_pending(
            &mut self,
            pending: &PendingAdvance,
        ) -> Result<AnchorAckState, Self::Error> {
            if self.fail_ack {
                return Err("anchor ack error");
            }
            if let Some(state) = self.override_ack.clone() {
                return Ok(state);
            }
            let record = AnchorAckRecord {
                tenant_id: self
                    .override_tenant_id
                    .clone()
                    .unwrap_or_else(|| pending.tenant_id.clone()),
                trust_root_id: self.override_root_id.unwrap_or(pending.trust_root_id),
                role_id: self.override_role_id.unwrap_or(pending.role_id),
                sequence: self.override_sequence.unwrap_or(pending.sequence),
                checkpoint_digest: self.override_digest.unwrap_or(pending.checkpoint_digest),
            };
            self.floors.insert(
                record.tenant_id.clone(),
                FloorCheckpoint {
                    tenant_id: record.tenant_id.clone(),
                    epoch: record.sequence,
                    state_digest: record.checkpoint_digest,
                },
            );
            Ok(AnchorAckState::AssertedVerified(record))
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum MemReceiptError {
        Conflict,
        Storage,
    }

    impl fmt::Display for MemReceiptError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::Conflict => f.write_str("conflicting duplicate receipt"),
                Self::Storage => f.write_str("receipt journal io error"),
            }
        }
    }

    impl std::error::Error for MemReceiptError {}

    impl ReceiptStoreError for MemReceiptError {
        fn kind(&self) -> ReceiptStoreErrorKind {
            match self {
                Self::Conflict => ReceiptStoreErrorKind::Conflict,
                Self::Storage => ReceiptStoreErrorKind::Storage,
            }
        }
    }

    #[derive(Default)]
    struct MemReceiptStore {
        records: BTreeMap<(TenantId, ReceiptId), ReceiptRecord>,
        fail_storage: bool,
    }

    impl DurableReceiptStore for MemReceiptStore {
        type Error = MemReceiptError;

        fn append_idempotent(&mut self, receipt: ReceiptRecord) -> Result<bool, Self::Error> {
            if self.fail_storage {
                return Err(MemReceiptError::Storage);
            }
            let key = (receipt.tenant_id.clone(), receipt.receipt_id.clone());
            if let Some(existing) = self.records.get(&key) {
                if existing == &receipt {
                    return Ok(false);
                }
                return Err(MemReceiptError::Conflict);
            }
            self.records.insert(key, receipt);
            Ok(true)
        }

        fn contains(
            &self,
            tenant_id: &TenantId,
            receipt_id: &ReceiptId,
        ) -> Result<bool, Self::Error> {
            Ok(self
                .records
                .contains_key(&(tenant_id.clone(), receipt_id.clone())))
        }

        fn list_receipts(&self, tenant_id: &TenantId) -> Result<Vec<ReceiptRecord>, Self::Error> {
            Ok(self
                .records
                .values()
                .filter(|r| &r.tenant_id == tenant_id)
                .cloned()
                .collect())
        }
    }

    fn tenant(suffix: &str) -> Result<TenantId, Box<dyn std::error::Error>> {
        Ok(TenantId::parse(&format!(
            "0193a8b2-7c4d-7e01-8a9b-{suffix}"
        ))?)
    }

    #[test]
    fn anchor_first_advance_enforces_pending_and_full_coordinate_auth()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant("0123456789ab")?;
        let other_tid = tenant("fedcba987654")?;
        let digest1 = Sha512Digest::from_bytes([0x11; 64]);
        let digest2 = Sha512Digest::from_bytes([0x22; 64]);
        let mut store = MemFloorStore::default();
        let mut anchor = MemAnchor::default();

        let cp1 = FloorCheckpoint {
            tenant_id: tid.clone(),
            epoch: 1,
            state_digest: digest1,
        };
        let pending1 = PendingAdvance {
            tenant_id: tid.clone(),
            trust_root_id: 7,
            role_id: 3,
            sequence: 1,
            checkpoint_digest: digest1,
        };

        // Pending/candidate mismatch rejected before any I/O across tenant, sequence, and digest.
        for bad_pending in [
            PendingAdvance {
                tenant_id: other_tid.clone(),
                ..pending1.clone()
            },
            PendingAdvance {
                sequence: 2,
                ..pending1.clone()
            },
            PendingAdvance {
                checkpoint_digest: digest2,
                ..pending1.clone()
            },
        ] {
            let Err(mismatch_err) = advance_trust_floor_anchor_first(
                &mut store,
                &mut anchor,
                &bad_pending,
                cp1.clone(),
            ) else {
                return Err("expected pending/candidate mismatch error".into());
            };
            assert_eq!(mismatch_err.code(), "pending_candidate_mismatch");
        }

        // Durable pending-intent persistence failure aborts before contacting anchor.
        store.fail_pending = true;
        let Err(pending_write_err) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending1, cp1.clone())
        else {
            return Err("expected pending intent write failure".into());
        };
        assert_eq!(pending_write_err.code(), "floor_store_pending_failed");
        assert!(anchor.floors.is_empty());
        store.fail_pending = false;

        // Anchor failure records pending intent but MUST leave committed local floor untouched.
        anchor.fail_ack = true;
        let Err(ack_err) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending1, cp1.clone())
        else {
            return Err("expected anchor acknowledge failure".into());
        };
        assert_eq!(ack_err.code(), "anchor_acknowledge_failed");
        assert!(store.floors.is_empty());
        assert_eq!(store.pending, vec![pending1.clone()]);
        anchor.fail_ack = false;

        // Absent acknowledgement fails closed as pending.
        anchor.override_ack = Some(AnchorAckState::Absent);
        let Err(pending_err) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending1, cp1.clone())
        else {
            return Err("expected absent ack refusal".into());
        };
        assert_eq!(pending_err.code(), "anchor_commit_pending");
        assert_eq!(pending_err.exit_code(), MunioExitCode::PolicyRefused);
        assert!(store.floors.is_empty());

        // Uncertain acknowledgement fails closed as unknown.
        anchor.override_ack = Some(AnchorAckState::Uncertain);
        let Err(unknown_err) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending1, cp1.clone())
        else {
            return Err("expected uncertain ack refusal".into());
        };
        assert_eq!(unknown_err.code(), "anchor_commit_unknown");
        assert_eq!(unknown_err.exit_code(), MunioExitCode::PolicyRefused);
        assert!(store.floors.is_empty());
        anchor = MemAnchor::default();

        // Conflicting digest in anchor acknowledgement fails closed with Conflict before local commit.
        anchor.override_digest = Some(digest2);
        let Err(conflict_err) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending1, cp1.clone())
        else {
            return Err("expected anchor digest conflict refusal".into());
        };
        assert_eq!(conflict_err.code(), "anchor_digest_conflict");
        assert_eq!(conflict_err.exit_code(), MunioExitCode::Conflict);
        assert!(store.floors.is_empty());
        anchor = MemAnchor::default();

        // Independent trust_root_id mismatch fails closed before local commit.
        anchor.override_root_id = Some(99);
        let Err(root_err) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending1, cp1.clone())
        else {
            return Err("expected trust_root_id mismatch refusal".into());
        };
        assert_eq!(root_err.code(), "anchor_commit_mismatch");
        assert_eq!(root_err.exit_code(), MunioExitCode::PolicyRefused);
        assert!(store.floors.is_empty());
        anchor = MemAnchor::default();

        // Independent role_id mismatch fails closed before local commit.
        anchor.override_role_id = Some(42);
        let Err(role_err) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending1, cp1.clone())
        else {
            return Err("expected role_id mismatch refusal".into());
        };
        assert_eq!(role_err.code(), "anchor_commit_mismatch");
        assert_eq!(role_err.exit_code(), MunioExitCode::PolicyRefused);
        assert!(store.floors.is_empty());
        anchor = MemAnchor::default();

        // Independent tenant_id and sequence mismatches fail closed before local commit.
        anchor.override_tenant_id = Some(other_tid);
        let Err(tenant_err) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending1, cp1.clone())
        else {
            return Err("expected tenant_id mismatch refusal".into());
        };
        assert_eq!(tenant_err.code(), "anchor_commit_mismatch");
        assert!(store.floors.is_empty());
        anchor = MemAnchor::default();

        anchor.override_sequence = Some(9);
        let Err(seq_err) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending1, cp1.clone())
        else {
            return Err("expected sequence mismatch refusal".into());
        };
        assert_eq!(seq_err.code(), "anchor_commit_mismatch");
        assert!(store.floors.is_empty());
        anchor = MemAnchor::default();

        // Happy path commits epoch 1 anchor-first then locally and clears pending intent.
        let r1 = advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending1, cp1.clone())?;
        assert_eq!(r1.previous_epoch, 0);
        assert_eq!(r1.committed_epoch, 1);
        assert_eq!(r1.outcome, AdvanceOutcome::Committed);
        assert_eq!(store.floors.get(&tid), Some(&cp1));
        assert_eq!(anchor.floors.get(&tid), Some(&cp1));
        assert!(store.pending.is_empty());

        // Downgrade (replaying epoch 1) fails closed.
        let Err(downgrade) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending1, cp1)
        else {
            return Err("expected downgrade refusal".into());
        };
        assert_eq!(downgrade.exit_code(), MunioExitCode::PolicyRefused);

        // Interrupted-commit recovery: epoch 2 acknowledged on anchor, local commit fails once,
        // then retry succeeds with identical pending intent and anchor recovery admission.
        let cp2 = FloorCheckpoint {
            tenant_id: tid.clone(),
            epoch: 2,
            state_digest: digest2,
        };
        let pending2 = PendingAdvance {
            tenant_id: tid.clone(),
            trust_root_id: 7,
            role_id: 3,
            sequence: 2,
            checkpoint_digest: digest2,
        };
        store.fail_write = true;
        let Err(commit_err) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending2, cp2.clone())
        else {
            return Err("expected simulated interrupted local commit failure".into());
        };
        assert_eq!(commit_err.code(), "floor_store_commit_failed");
        assert_eq!(anchor.floors.get(&tid), Some(&cp2));
        assert_eq!(store.pending, vec![pending2.clone()]);

        store.fail_write = false;
        let r2 = advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending2, cp2.clone())?;
        assert_eq!(r2.previous_epoch, 1);
        assert_eq!(r2.committed_epoch, 2);
        assert_eq!(store.floors.get(&tid), Some(&cp2));
        assert!(store.pending.is_empty());

        // Read error branches on store and anchor.
        store.fail_read = true;
        let Err(store_read_err) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending2, cp2.clone())
        else {
            return Err("expected floor store read failure".into());
        };
        assert_eq!(store_read_err.code(), "floor_store_read_failed");
        store.fail_read = false;

        anchor.fail_read = true;
        let Err(anchor_read_err) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending2, cp2)
        else {
            return Err("expected anchor read failure".into());
        };
        assert_eq!(anchor_read_err.code(), "anchor_read_failed");
        Ok(())
    }

    #[test]
    fn prepare_and_commit_verified_floor_advance_enforce_pending_and_ack_checks()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant("0123456789ab")?;
        let digest1 = Sha512Digest::from_bytes([0x31; 64]);
        let digest2 = Sha512Digest::from_bytes([0x32; 64]);
        let mut store = MemFloorStore::default();
        let cp1 = FloorCheckpoint {
            tenant_id: tid.clone(),
            epoch: 1,
            state_digest: digest1,
        };
        let pending1 = PendingAdvance {
            tenant_id: tid.clone(),
            trust_root_id: 7,
            role_id: 3,
            sequence: 1,
            checkpoint_digest: digest1,
        };

        // Attempting commit without preparing pending intent fails closed.
        let verified_ack1 = AnchorAckState::AssertedVerified(AnchorAckRecord {
            tenant_id: tid.clone(),
            trust_root_id: 7,
            role_id: 3,
            sequence: 1,
            checkpoint_digest: digest1,
        });
        let Err(missing_pending) =
            commit_verified_floor_advance(&mut store, None, &pending1, cp1.clone(), &verified_ack1)
        else {
            return Err("expected missing pending intent failure".into());
        };
        assert_eq!(missing_pending.code(), "floor_store_commit_failed");

        // Prepare error paths.
        store.fail_read = true;
        let Err(prep_read_err) = prepare_pending_floor_advance(&mut store, None, &pending1, &cp1)
        else {
            return Err("expected prepare store read error".into());
        };
        assert_eq!(prep_read_err.code(), "floor_store_read_failed");
        store.fail_read = false;

        store.fail_pending = true;
        let Err(prep_write_err) = prepare_pending_floor_advance(&mut store, None, &pending1, &cp1)
        else {
            return Err("expected prepare pending write error".into());
        };
        assert_eq!(prep_write_err.code(), "floor_store_pending_failed");
        store.fail_pending = false;

        // Prepare valid pending intent, then reject uncertain ack before succeeding with verified ack.
        prepare_pending_floor_advance(&mut store, None, &pending1, &cp1)?;
        let Err(unknown_err) = commit_verified_floor_advance(
            &mut store,
            None,
            &pending1,
            cp1.clone(),
            &AnchorAckState::Uncertain,
        ) else {
            return Err("expected uncertain ack refusal".into());
        };
        assert_eq!(unknown_err.code(), "anchor_commit_unknown");
        assert_eq!(unknown_err.exit_code(), MunioExitCode::PolicyRefused);
        assert!(store.floors.is_empty());

        let committed = commit_verified_floor_advance(
            &mut store,
            None,
            &pending1,
            cp1.clone(),
            &verified_ack1,
        )?;
        assert_eq!(committed.previous_epoch, 0);
        assert_eq!(committed.committed_epoch, 1);
        assert_eq!(committed.outcome, AdvanceOutcome::Committed);
        assert_eq!(store.floors.get(&tid), Some(&cp1));

        // Mismatched trust_root_id and role_id in verified ack fail closed even when epoch/digest match.
        let cp2 = FloorCheckpoint {
            tenant_id: tid.clone(),
            epoch: 2,
            state_digest: digest2,
        };
        let pending2 = PendingAdvance {
            tenant_id: tid.clone(),
            trust_root_id: 7,
            role_id: 3,
            sequence: 2,
            checkpoint_digest: digest2,
        };
        prepare_pending_floor_advance(&mut store, Some(&cp1), &pending2, &cp2)?;

        for bad_ack in [
            AnchorAckState::AssertedVerified(AnchorAckRecord {
                tenant_id: tid.clone(),
                trust_root_id: 99,
                role_id: 3,
                sequence: 2,
                checkpoint_digest: digest2,
            }),
            AnchorAckState::AssertedVerified(AnchorAckRecord {
                tenant_id: tid.clone(),
                trust_root_id: 7,
                role_id: 88,
                sequence: 2,
                checkpoint_digest: digest2,
            }),
        ] {
            let Err(coord_err) = commit_verified_floor_advance(
                &mut store,
                Some(&cp1),
                &pending2,
                cp2.clone(),
                &bad_ack,
            ) else {
                return Err("expected wrong coordinate ack mismatch".into());
            };
            assert_eq!(coord_err.code(), "anchor_commit_mismatch");
        }

        // Store read/write errors propagate cleanly.
        let valid_ack2 = AnchorAckState::AssertedVerified(AnchorAckRecord {
            tenant_id: tid,
            trust_root_id: 7,
            role_id: 3,
            sequence: 2,
            checkpoint_digest: digest2,
        });
        store.fail_read = true;
        let Err(read_err) = commit_verified_floor_advance(
            &mut store,
            Some(&cp1),
            &pending2,
            cp2.clone(),
            &valid_ack2,
        ) else {
            return Err("expected store read failure".into());
        };
        assert_eq!(read_err.code(), "floor_store_read_failed");
        store.fail_read = false;

        store.fail_write = true;
        let Err(write_err) =
            commit_verified_floor_advance(&mut store, Some(&cp1), &pending2, cp2, &valid_ack2)
        else {
            return Err("expected store write failure".into());
        };
        assert_eq!(write_err.code(), "floor_store_commit_failed");
        Ok(())
    }

    #[test]
    fn restore_check_reconcile_and_idempotent_receipts_enforce_fail_closed_semantics()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant("0123456789ab")?;
        let digest = Sha512Digest::from_bytes([0x44; 64]);
        let other_digest = Sha512Digest::from_bytes([0x55; 64]);
        let mut store = MemFloorStore::default();
        store.floors.insert(
            tid.clone(),
            FloorCheckpoint {
                tenant_id: tid.clone(),
                epoch: 2,
                state_digest: digest,
            },
        );

        let admit = check_restore_admission(
            &store,
            &tid,
            &tid,
            2,
            &digest,
            &RestoreAnchorRead::AssertedFreshVerified {
                tenant_id: tid.clone(),
                anchor_epoch: 2,
                anchor_digest: digest,
                replay_chain: AssertedReplayChain::Incomplete,
            },
        )?;
        assert_eq!(admit.decision, RestoreDecision::Admit);
        assert_eq!(admit.decision_str(), "admit");
        assert!(!admit.recovery_required);
        assert_eq!(admit.exit_code, MunioExitCode::Ok);

        let missing =
            check_restore_admission(&store, &tid, &tid, 2, &digest, &RestoreAnchorRead::Missing)?;
        assert_eq!(missing.decision, RestoreDecision::Refused);
        assert_eq!(missing.decision_str(), "refused");
        assert!(missing.recovery_required);
        assert_eq!(missing.exit_code, MunioExitCode::PolicyRefused);

        let mismatch = check_restore_admission(
            &store,
            &tid,
            &tid,
            2,
            &other_digest,
            &RestoreAnchorRead::AssertedFreshVerified {
                tenant_id: tid.clone(),
                anchor_epoch: 2,
                anchor_digest: digest,
                replay_chain: AssertedReplayChain::Incomplete,
            },
        )?;
        assert_eq!(mismatch.decision, RestoreDecision::DigestMismatch);
        assert_eq!(mismatch.decision_str(), "digest_mismatch");

        let replay = check_restore_admission(
            &store,
            &tid,
            &tid,
            1,
            &other_digest,
            &RestoreAnchorRead::AssertedFreshVerified {
                tenant_id: tid.clone(),
                anchor_epoch: 2,
                anchor_digest: digest,
                replay_chain: AssertedReplayChain::AssertedComplete {
                    origin: AnchoredCheckpoint {
                        epoch: 1,
                        digest: other_digest,
                    },
                },
            },
        )?;
        assert_eq!(replay.decision, RestoreDecision::ReplayRequired);
        assert_eq!(replay.decision_str(), "replay_required");

        let ahead = check_restore_admission(
            &store,
            &tid,
            &tid,
            5,
            &digest,
            &RestoreAnchorRead::AssertedFreshVerified {
                tenant_id: tid.clone(),
                anchor_epoch: 2,
                anchor_digest: digest,
                replay_chain: AssertedReplayChain::Incomplete,
            },
        )?;
        assert_eq!(ahead.decision, RestoreDecision::AheadOfAnchor);
        assert_eq!(ahead.decision_str(), "ahead_of_anchor");

        store.fail_read = true;
        let Err(read_err) =
            check_restore_admission(&store, &tid, &tid, 2, &digest, &RestoreAnchorRead::Missing)
        else {
            return Err("expected floor store read error during restore check".into());
        };
        assert_eq!(read_err.code(), "floor_store_read_failed");
        store.fail_read = false;

        let base = FloorVector {
            trust_floor: 2,
            revocation_epoch: 2,
            profile_epoch: 1,
            recovery_generation: 1,
        };
        let reconciled = reconcile_restored_floors(
            &tid,
            &RestoredFloorObservation::AssertedVerified {
                tenant_id: tid.clone(),
                floors: base,
            },
            &AnchorRead::AssertedFreshVerified {
                tenant_id: tid.clone(),
                floors: base,
            },
            &[],
            10,
        )?;
        assert_eq!(reconciled.recovery_generation, 2);

        let Err(rec_err) = reconcile_restored_floors(
            &tid,
            &RestoredFloorObservation::Unverified,
            &AnchorRead::Missing,
            &[],
            10,
        ) else {
            return Err("expected recovery required error".into());
        };
        assert_eq!(rec_err.code(), "recovery_required");
        assert_eq!(rec_err.exit_code(), MunioExitCode::PolicyRefused);

        let mut receipts = MemReceiptStore::default();
        let rcpt_id = ReceiptId::parse("rcpt-1")?;
        assert!(!receipts.contains(&tid, &rcpt_id)?);
        let rcpt = ReceiptRecord::new(rcpt_id.clone(), tid.clone(), 2, digest);
        assert!(record_idempotent_receipt(&mut receipts, rcpt.clone())?);
        assert!(receipts.contains(&tid, &rcpt_id)?);
        assert_eq!(receipts.list_receipts(&tid)?.len(), 1);
        assert!(!record_idempotent_receipt(&mut receipts, rcpt)?);

        // Conflicting duplicate payload maps to AppError::Conflict (`MunioExitCode::Conflict`).
        let conflict = ReceiptRecord::new(rcpt_id.clone(), tid.clone(), 2, other_digest);
        let Err(conflict_err) = record_idempotent_receipt(&mut receipts, conflict) else {
            return Err("expected conflicting receipt error".into());
        };
        assert_eq!(conflict_err.code(), "receipt_payload_conflict");
        assert_eq!(conflict_err.exit_code(), MunioExitCode::Conflict);

        // Storage adapter errors map to AppError::Storage (`MunioExitCode::GeneralError`).
        receipts.fail_storage = true;
        let Err(storage_err) = record_idempotent_receipt(
            &mut receipts,
            ReceiptRecord::new(rcpt_id, tid.clone(), 2, digest),
        ) else {
            return Err("expected receipt storage error".into());
        };
        assert_eq!(storage_err.code(), "receipt_store_append_failed");
        assert_eq!(storage_err.exit_code(), MunioExitCode::GeneralError);

        assert!(
            store
                .compare_and_advance(FloorCheckpoint {
                    tenant_id: tid,
                    epoch: 1,
                    state_digest: digest,
                })
                .is_err()
        );
        Ok(())
    }
}

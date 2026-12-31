//! Storage-neutral trust-floor advancement, restore admission, floor reconciliation, and durable
//! receipt orchestration over `munio-contracts::ports` and `munio-kernel::trust`.

use std::fmt::Display;

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::{MunioExitCode, TenantId};
use munio_contracts::ports::{
    AnchorAckState, AnchoredFloorStore, AssertedAnchorCheckpoint, AssertedReconcileAnchorRead,
    AssertedRestoreAnchorRead, DurableReceiptStore, FloorCheckpoint, FloorReader, FreshnessAnchor,
    FreshnessAnchorError, FreshnessAnchorErrorKind, MAX_ADMITTED_FLOOR_EPOCH, PendingAdvance,
    ReceiptRecord, ReceiptStoreError, ReceiptStoreErrorKind,
};
use munio_kernel::trust::{
    AdvanceOutcome, AnchorRead, AnchoredCheckpoint, AssertedReplayChain, FloorAdmission,
    FloorReceiptObservation, FloorVector, ReconcileOutcome, RestoreAnchorRead, RestoreDecision,
    RestoredFloorObservation, commit_advance, evaluate_trust_floor, reconcile, restore_admission,
};

use crate::error::AppError;

/// Summary of an anchor-first monotonic trust-floor advancement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorAdvanceReport {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Previously committed local floor epoch (`0` if uninitialized; equals `committed_epoch`
    /// when recovering an already-committed durable transition).
    pub previous_epoch: u64,
    /// Newly committed (or idempotently recovered) monotonic floor epoch.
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
/// [`AppError::Conflict`] for anchor digest equivocation and [`AppError::Storage`] for uncertain
/// or absent acknowledgements.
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
        AdvanceOutcome::Pending => Err(AppError::storage(
            "anchor_commit_pending",
            "anchor acknowledgement is absent; local floor commit refused until idempotent retry confirms acknowledgement",
        )),
        AdvanceOutcome::Unknown => Err(AppError::storage(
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

fn report_anchor_rejection_with_cleanup<S>(
    store: &mut S,
    pending: &PendingAdvance,
    primary_is_conflict: bool,
    primary_code: &'static str,
    primary_detail: String,
) -> AppError
where
    S: AnchoredFloorStore,
    S::Error: Display,
{
    match store.withdraw_pending_intent(pending) {
        // `Ok(false)` is a documented idempotent no-match result (for example when concurrent
        // recovery already removed the intent), not an invariant violation.
        Ok(_removed) => {
            if primary_is_conflict {
                AppError::conflict(primary_code, primary_detail)
            } else {
                AppError::policy_refused(primary_code, primary_detail)
            }
        }
        Err(withdraw_err) => {
            let combined = format!(
                "{primary_detail}; failed to withdraw rejected pending intent: {withdraw_err}"
            );
            if primary_is_conflict {
                AppError::conflict("anchor_digest_conflict_pending_withdraw_failed", combined)
            } else {
                AppError::policy_refused(
                    "anchor_acknowledge_refused_pending_withdraw_failed",
                    combined,
                )
            }
        }
    }
}

fn recover_already_committed_floor<A>(
    anchor: &mut A,
    pending: &PendingAdvance,
    candidate: FloorCheckpoint,
    latest_anchor: Option<&AssertedAnchorCheckpoint>,
) -> Result<FloorAdvanceReport, AppError>
where
    A: FreshnessAnchor,
    A::Error: Display,
{
    let Some(anchor_cp) = latest_anchor.map(AssertedAnchorCheckpoint::checkpoint) else {
        return Err(AppError::policy_refused(
            "anchor_recovery_missing",
            "cannot recover already-committed local floor without a fresh anchor checkpoint",
        ));
    };
    if anchor_cp.tenant_id != candidate.tenant_id {
        return Err(AppError::policy_refused(
            "anchor_recovery_tenant_mismatch",
            "fresh anchor checkpoint tenant does not match already-committed local floor",
        ));
    }
    if anchor_cp.epoch < candidate.epoch {
        return Err(AppError::policy_refused(
            "anchor_recovery_behind_local",
            "fresh anchor checkpoint epoch is behind already-committed local floor",
        ));
    }
    if anchor_cp.epoch > candidate.epoch {
        return Err(AppError::policy_refused(
            "anchor_recovery_ahead_of_local",
            "fresh anchor checkpoint epoch is ahead of already-committed local floor; recovery is superseded",
        ));
    }
    if anchor_cp.state_digest != candidate.state_digest {
        return Err(AppError::conflict(
            "anchor_recovery_digest_conflict",
            "fresh anchor checkpoint digest disagrees with already-committed local floor",
        ));
    }

    let ack = match anchor.acknowledge_pending(pending) {
        Ok(ack) => ack,
        Err(err) => match err.kind() {
            FreshnessAnchorErrorKind::Conflict => {
                return Err(AppError::conflict(
                    "anchor_digest_conflict",
                    err.to_string(),
                ));
            }
            FreshnessAnchorErrorKind::ConfirmedRefusal => {
                return Err(AppError::policy_refused(
                    "anchor_acknowledge_refused",
                    err.to_string(),
                ));
            }
            FreshnessAnchorErrorKind::Uncertain => {
                return Err(AppError::storage(
                    "anchor_acknowledge_failed",
                    err.to_string(),
                ));
            }
        },
    };
    let outcome = confirm_anchor_commit(pending, &ack)?;

    Ok(FloorAdvanceReport {
        tenant_id: candidate.tenant_id,
        previous_epoch: candidate.epoch,
        committed_epoch: candidate.epoch,
        state_digest: candidate.state_digest,
        outcome,
    })
}

/// Advance a tenant's monotonic trust floor strictly anchor-first over storage-neutral ports.
///
/// This is the sole application-layer floor-commit entry point (covering both normal successor
/// advances and idempotent retry after an interrupted commit or uncertain anchor outcome).
///
/// Enforces:
/// 1. Exact agreement between `pending` and `candidate` (`tenant_id`, `sequence == epoch`,
///    `checkpoint_digest == state_digest`),
/// 2. Pure monotonicity and successor verification via [`evaluate_trust_floor`] against the
///    authenticated [`AssertedAnchorCheckpoint`] returned by [`FreshnessAnchor::latest_anchor`],
/// 3. Durable local pending-intent recording (`AnchoredFloorStore::record_pending_intent`)
///    **before** contacting the independent freshness anchor so interruptions after anchor
///    acknowledgement retain a recoverable local intent,
/// 4. Independent full-coordinate anchor acknowledgement
///    (`FreshnessAnchor::acknowledge_pending`) returning an independently authenticated
///    [`AnchorAckState`] whose `(tenant_id, trust_root_id, role_id, sequence, checkpoint_digest)`
///    fields are validated verbatim by [`commit_advance`],
/// 5. Safe pending-intent cleanup: if the anchor returns a confirmed pre-commit refusal
///    ([`FreshnessAnchorErrorKind::ConfirmedRefusal`]) or digest conflict
///    ([`FreshnessAnchorErrorKind::Conflict`] or [`AdvanceOutcome::Conflict`]), the exact matching
///    `pending` intent is withdrawn via [`AnchoredFloorStore::withdraw_pending_intent`] so the
///    tenant's sequence slot is not permanently wedged; on any uncertain or ambiguous outcome
///    ([`FreshnessAnchorErrorKind::Uncertain`], [`AdvanceOutcome::Unknown`],
///    [`AdvanceOutcome::Pending`], [`AdvanceOutcome::Mismatch`]), the durable pending intent is
///    strictly preserved for idempotent recovery, and
/// 6. Durable anchored local commit via [`AnchoredFloorStore::commit_anchored_advance`], passing
///    through the authenticated [`AssertedAnchorCheckpoint`] returned earlier without promoting raw
///    checkpoints, and
/// 7. Post-commit read-back verification via [`FloorReader::current_floor`] confirming
///    that the local store now observes the committed tenant and at least `committed_epoch` (with
///    exact `state_digest` equality when at `committed_epoch`, admitting a higher same-tenant
///    epoch from a subsequent legitimate monotonic advance).
///
/// # Security
///
/// Callers must wire an authenticated [`FreshnessAnchor`] adapter whose `acknowledge_pending` and
/// `latest_anchor` methods cryptographically verify anchor signatures, freshness, and bound
/// `(trust_root_id, role_id)` coordinates.
///
/// # Errors
///
/// Returns [`AppError::Validation`] if `pending` and `candidate` disagree,
/// [`AppError::Conflict`] on anchor digest conflict (including recovery digest disagreement),
/// [`AppError::PolicyRefused`] if monotonicity, anchor pre-commit policy refusal, or
/// acknowledgement coordinate checks fail, or [`AppError::Storage`] if the store fails or the
/// anchor returns an uncertain, absent, or transport error
/// ([`FreshnessAnchorErrorKind::Uncertain`], [`AdvanceOutcome::Unknown`],
/// [`AdvanceOutcome::Pending`]).
pub fn advance_trust_floor_anchor_first<S, A>(
    store: &mut S,
    anchor: &mut A,
    pending: &PendingAdvance,
    candidate: FloorCheckpoint,
) -> Result<FloorAdvanceReport, AppError>
where
    S: AnchoredFloorStore,
    S::Error: Display,
    A: FreshnessAnchor,
    A::Error: Display,
{
    validate_pending_matches_candidate(pending, &candidate)?;

    let current = store
        .current_floor(&candidate.tenant_id)
        .map_err(|err| AppError::storage("floor_store_read_failed", err.to_string()))?;
    let latest_anchor = anchor
        .latest_anchor(&candidate.tenant_id)
        .map_err(|err| AppError::storage("anchor_read_failed", err.to_string()))?;

    // Idempotent recovery branch when an interrupted commit already became durable locally:
    // verify fresh anchor state and full acknowledgement coordinates before returning recovered
    // success, while keeping strict successor admission for every new advance.
    if candidate.epoch >= 1
        && candidate.epoch <= MAX_ADMITTED_FLOOR_EPOCH
        && current.as_ref() == Some(&candidate)
    {
        return recover_already_committed_floor(anchor, pending, candidate, latest_anchor.as_ref());
    }

    let admission = evaluate_trust_floor(
        current.as_ref(),
        latest_anchor
            .as_ref()
            .map(AssertedAnchorCheckpoint::checkpoint),
        &candidate,
    )
    .map_err(|err| AppError::from_kernel_error(&err))?;
    let committed_epoch = extract_accepted_epoch(admission)?;

    // Durable pending intent MUST be persisted before submitting to the external anchor so a
    // crash after anchor acknowledgement retains a recoverable local intent.
    store
        .record_pending_intent(pending)
        .map_err(|err| AppError::storage("floor_store_pending_failed", err.to_string()))?;

    // Anchor acknowledgement MUST precede local floor commit and preserve independently
    // authenticated coordinates verbatim. Withdraw the exact pending intent ONLY on confirmed
    // refusal or conflict; preserve it on every uncertain/ambiguous outcome.
    let ack = match anchor.acknowledge_pending(pending) {
        Ok(ack) => ack,
        Err(err) => match err.kind() {
            FreshnessAnchorErrorKind::Conflict => {
                return Err(report_anchor_rejection_with_cleanup(
                    store,
                    pending,
                    true,
                    "anchor_digest_conflict",
                    err.to_string(),
                ));
            }
            FreshnessAnchorErrorKind::ConfirmedRefusal => {
                return Err(report_anchor_rejection_with_cleanup(
                    store,
                    pending,
                    false,
                    "anchor_acknowledge_refused",
                    err.to_string(),
                ));
            }
            FreshnessAnchorErrorKind::Uncertain => {
                return Err(AppError::storage(
                    "anchor_acknowledge_failed",
                    err.to_string(),
                ));
            }
        },
    };
    let outcome = match confirm_anchor_commit(pending, &ack) {
        Ok(committed) => committed,
        Err(AppError::Conflict { code, detail }) => {
            return Err(report_anchor_rejection_with_cleanup(
                store, pending, true, code, detail,
            ));
        }
        Err(err) => return Err(err),
    };

    let previous_epoch = current.map_or(0, |cp| cp.epoch);
    let tenant_id = candidate.tenant_id.clone();
    let state_digest = candidate.state_digest;

    store
        .commit_anchored_advance(pending, &ack, candidate, latest_anchor.as_ref())
        .map_err(|err| AppError::storage("floor_store_commit_failed", err.to_string()))?;

    let persisted = store
        .current_floor(&tenant_id)
        .map_err(|err| AppError::storage("floor_store_readback_failed", err.to_string()))?;
    let Some(readback) = persisted else {
        return Err(AppError::storage(
            "floor_store_readback_missing",
            "local floor store reported commit success but read-back returned no checkpoint",
        ));
    };
    if readback.tenant_id != tenant_id {
        return Err(AppError::storage(
            "floor_store_readback_tenant_mismatch",
            "local floor store read-back tenant disagrees with committed checkpoint",
        ));
    }
    if readback.epoch < committed_epoch {
        return Err(AppError::storage(
            "floor_store_readback_stale",
            "local floor store read-back epoch is behind committed checkpoint",
        ));
    }
    if readback.epoch == committed_epoch && readback.state_digest != state_digest {
        return Err(AppError::storage(
            "floor_store_readback_digest_mismatch",
            "local floor store read-back digest disagrees with committed checkpoint",
        ));
    }

    Ok(FloorAdvanceReport {
        tenant_id,
        previous_epoch,
        committed_epoch,
        state_digest,
        outcome,
    })
}

fn to_kernel_restore_anchor_read(anchor_read: &AssertedRestoreAnchorRead) -> RestoreAnchorRead {
    if let Some(obs) = anchor_read.asserted_observation() {
        let replay_chain = obs
            .replay_origin()
            .map_or(AssertedReplayChain::Incomplete, |origin| {
                AssertedReplayChain::AssertedComplete {
                    origin: AnchoredCheckpoint {
                        epoch: origin.epoch,
                        digest: origin.digest,
                    },
                }
            });
        RestoreAnchorRead::AssertedFreshVerified {
            tenant_id: obs.tenant_id().clone(),
            anchor_epoch: obs.anchor_epoch(),
            anchor_digest: obs.anchor_digest(),
            replay_chain,
        }
    } else if anchor_read.is_stale() {
        RestoreAnchorRead::Stale
    } else if anchor_read.is_missing() {
        RestoreAnchorRead::Missing
    } else {
        RestoreAnchorRead::Unverifiable
    }
}

fn to_kernel_anchor_read(anchor: &AssertedReconcileAnchorRead) -> AnchorRead {
    if let Some(obs) = anchor.asserted_observation() {
        let floors = obs.floors();
        AnchorRead::AssertedFreshVerified {
            tenant_id: obs.tenant_id().clone(),
            floors: FloorVector {
                trust_floor: floors.trust_floor,
                revocation_epoch: floors.revocation_epoch,
                profile_epoch: floors.profile_epoch,
                recovery_generation: floors.recovery_generation,
            },
        }
    } else if anchor.is_stale() {
        AnchorRead::Stale
    } else if anchor.is_missing() {
        AnchorRead::Missing
    } else {
        AnchorRead::Unverifiable
    }
}

/// Evaluate restore admission for `(backup_tenant, backup_epoch, backup_digest)` against the
/// locally persisted trust floor in `store` and an authenticated [`AssertedRestoreAnchorRead`].
///
/// Raw kernel [`RestoreAnchorRead`] values are rejected at compile time so callers outside the
/// authenticated freshness-anchor boundary cannot supply forged verified anchor observations:
///
/// ```compile_fail
/// use munio_app::trust::check_restore_admission;
/// use munio_contracts::digest::Sha512Digest;
/// use munio_contracts::ids::TenantId;
/// use munio_contracts::ports::FloorReader;
/// use munio_kernel::trust::{AssertedReplayChain, RestoreAnchorRead};
///
/// fn raw_anchor_rejected<S: FloorReader>(
///     store: &S,
///     tid: &TenantId,
///     digest: &Sha512Digest,
/// ) where
///     S::Error: std::fmt::Display,
/// {
///     let raw = RestoreAnchorRead::AssertedFreshVerified {
///         tenant_id: tid.clone(),
///         anchor_epoch: 1,
///         anchor_digest: *digest,
///         replay_chain: AssertedReplayChain::Incomplete,
///     };
///     let _ = check_restore_admission(store, tid, tid, 1, digest, &raw);
/// }
/// ```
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
    anchor_read: &AssertedRestoreAnchorRead,
) -> Result<RestoreCheckReport, AppError>
where
    S: FloorReader,
    S::Error: Display,
{
    let local_epoch = store
        .current_floor(expected_tenant)
        .map_err(|err| AppError::storage("floor_store_read_failed", err.to_string()))?
        .map_or(0, |cp| cp.epoch);

    let kernel_anchor_read = to_kernel_restore_anchor_read(anchor_read);
    let decision = restore_admission(
        expected_tenant,
        backup_tenant,
        backup_epoch,
        backup_digest,
        local_epoch,
        &kernel_anchor_read,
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

/// Reconcile restored monotonic floor vectors against an authenticated
/// [`AssertedReconcileAnchorRead`] and verified endpoint receipts.
///
/// Raw kernel [`AnchorRead`] values are rejected at compile time so callers outside the
/// authenticated freshness-anchor boundary cannot supply forged verified anchor observations:
///
/// ```compile_fail
/// use munio_app::trust::reconcile_restored_floors;
/// use munio_contracts::ids::TenantId;
/// use munio_kernel::trust::{AnchorRead, FloorVector, RestoredFloorObservation};
///
/// fn raw_anchor_rejected(tid: &TenantId, restored: &RestoredFloorObservation, floors: FloorVector) {
///     let raw = AnchorRead::AssertedFreshVerified {
///         tenant_id: tid.clone(),
///         floors,
///     };
///     let _ = reconcile_restored_floors(tid, restored, &raw, &[], 10);
/// }
/// ```
///
/// # Errors
///
/// Returns [`AppError::PolicyRefused`] (`recovery_required`) whenever reconciliation fails closed.
pub fn reconcile_restored_floors(
    expected_tenant: &TenantId,
    restored: &RestoredFloorObservation,
    anchor: &AssertedReconcileAnchorRead,
    receipts: &[FloorReceiptObservation],
    max_receipt_advance: u64,
) -> Result<FloorVector, AppError> {
    let kernel_anchor = to_kernel_anchor_read(anchor);
    match reconcile(
        expected_tenant,
        restored,
        &kernel_anchor,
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

    use munio_contracts::ports::{
        AnchorAckRecord, AnchoredFloorSnapshot, AnchoredReplayOrigin, ReceiptId,
    };

    use super::*;

    #[derive(Default)]
    struct MemFloorStore {
        floors: BTreeMap<TenantId, FloorCheckpoint>,
        pending: Vec<PendingAdvance>,
        fail_read: bool,
        fail_pending: bool,
        fail_withdraw: bool,
        fail_write: bool,
    }

    impl FloorReader for MemFloorStore {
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
    }

    impl AnchoredFloorStore for MemFloorStore {
        fn record_pending_intent(&mut self, pending: &PendingAdvance) -> Result<(), Self::Error> {
            if self.fail_pending {
                return Err("pending write error");
            }
            if self.pending.iter().any(|existing| {
                existing.tenant_id == pending.tenant_id
                    && existing.sequence == pending.sequence
                    && existing != pending
            }) {
                return Err("conflicting pending advance intent");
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
            if self.fail_withdraw {
                return Err("withdraw error");
            }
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
            if evaluate_trust_floor(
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

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum MemAnchorError {
        Conflict,
        ConfirmedRefusal,
        Uncertain,
    }

    impl fmt::Display for MemAnchorError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                Self::Conflict => f.write_str("anchor digest conflict"),
                Self::ConfirmedRefusal => f.write_str("anchor confirmed refusal"),
                Self::Uncertain => f.write_str("anchor outcome uncertain"),
            }
        }
    }

    impl FreshnessAnchorError for MemAnchorError {
        fn kind(&self) -> FreshnessAnchorErrorKind {
            match self {
                Self::Conflict => FreshnessAnchorErrorKind::Conflict,
                Self::ConfirmedRefusal => FreshnessAnchorErrorKind::ConfirmedRefusal,
                Self::Uncertain => FreshnessAnchorErrorKind::Uncertain,
            }
        }
    }

    #[derive(Default)]
    struct MemAnchor {
        floors: BTreeMap<TenantId, FloorCheckpoint>,
        fail_read: bool,
        fail_ack_err: Option<MemAnchorError>,
        override_ack: Option<AnchorAckState>,
        override_root_id: Option<u64>,
        override_role_id: Option<u64>,
        override_tenant_id: Option<TenantId>,
        override_sequence: Option<u64>,
        override_digest: Option<Sha512Digest>,
    }

    impl FreshnessAnchor for MemAnchor {
        type Error = MemAnchorError;

        fn latest_anchor(
            &self,
            tenant_id: &TenantId,
        ) -> Result<Option<AssertedAnchorCheckpoint>, Self::Error> {
            if self.fail_read {
                return Err(MemAnchorError::Uncertain);
            }
            self.floors
                .get(tenant_id)
                .cloned()
                .map(|cp| {
                    AssertedAnchorCheckpoint::asserted_verified(cp)
                        .map_err(|_| MemAnchorError::ConfirmedRefusal)
                })
                .transpose()
        }

        fn acknowledge_pending(
            &mut self,
            pending: &PendingAdvance,
        ) -> Result<AnchorAckState, Self::Error> {
            if let Some(err) = self.fail_ack_err {
                return Err(err);
            }
            if let Some(state) = self.override_ack.clone() {
                return Ok(state);
            }
            let record = AnchorAckRecord::asserted_verified(
                self.override_tenant_id
                    .clone()
                    .unwrap_or_else(|| pending.tenant_id.clone()),
                self.override_root_id.unwrap_or(pending.trust_root_id),
                self.override_role_id.unwrap_or(pending.role_id),
                self.override_sequence.unwrap_or(pending.sequence),
                self.override_digest.unwrap_or(pending.checkpoint_digest),
            );
            self.floors.insert(
                record.tenant_id().clone(),
                FloorCheckpoint {
                    tenant_id: record.tenant_id().clone(),
                    epoch: record.sequence(),
                    state_digest: record.checkpoint_digest(),
                },
            );
            Ok(AnchorAckState::asserted_verified(record))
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

        // Uncertain anchor error records pending intent, preserves it for recovery, and leaves
        // committed local floor untouched.
        anchor.fail_ack_err = Some(MemAnchorError::Uncertain);
        let Err(ack_err) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending1, cp1.clone())
        else {
            return Err("expected anchor acknowledge failure".into());
        };
        assert_eq!(ack_err.code(), "anchor_acknowledge_failed");
        assert_eq!(ack_err.exit_code(), MunioExitCode::GeneralError);
        assert!(store.floors.is_empty());
        assert_eq!(store.pending, vec![pending1.clone()]);
        anchor.fail_ack_err = None;

        // Confirmed refusal from anchor withdraws the exact pending intent so a corrected intent
        // at the same sequence is not permanently wedged.
        anchor.fail_ack_err = Some(MemAnchorError::ConfirmedRefusal);
        let Err(refused_err) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending1, cp1.clone())
        else {
            return Err("expected confirmed refusal error".into());
        };
        assert_eq!(refused_err.code(), "anchor_acknowledge_refused");
        assert_eq!(refused_err.exit_code(), MunioExitCode::PolicyRefused);
        assert!(store.floors.is_empty());
        assert!(store.pending.is_empty());

        // Withdrawal failure during confirmed refusal preserves PolicyRefused classification
        // alongside the explicit cleanup-failure code and both diagnostic details.
        store.fail_withdraw = true;
        let Err(withdraw_err) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending1, cp1.clone())
        else {
            return Err("expected withdraw failure to fail closed".into());
        };
        assert!(matches!(withdraw_err, AppError::PolicyRefused { .. }));
        assert_eq!(
            withdraw_err.code(),
            "anchor_acknowledge_refused_pending_withdraw_failed"
        );
        assert_eq!(withdraw_err.exit_code(), MunioExitCode::PolicyRefused);
        let refusal_msg = withdraw_err.to_string();
        assert!(refusal_msg.contains("anchor confirmed refusal"));
        assert!(refusal_msg.contains("withdraw error"));
        store.fail_withdraw = false;
        anchor.fail_ack_err = None;

        // Adapter-level Conflict error withdraws the exact pending intent and returns Conflict.
        anchor.fail_ack_err = Some(MemAnchorError::Conflict);
        let Err(adapter_conflict_err) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending1, cp1.clone())
        else {
            return Err("expected adapter-level conflict error".into());
        };
        assert_eq!(adapter_conflict_err.code(), "anchor_digest_conflict");
        assert_eq!(adapter_conflict_err.exit_code(), MunioExitCode::Conflict);
        assert!(store.floors.is_empty());
        assert!(store.pending.is_empty());

        // Withdrawal failure during adapter-level Conflict preserves Conflict classification
        // alongside the explicit cleanup-failure code and both diagnostic details.
        store.fail_withdraw = true;
        let Err(conflict_withdraw_err) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending1, cp1.clone())
        else {
            return Err("expected conflict withdraw failure to fail closed".into());
        };
        assert!(matches!(conflict_withdraw_err, AppError::Conflict { .. }));
        assert_eq!(
            conflict_withdraw_err.code(),
            "anchor_digest_conflict_pending_withdraw_failed"
        );
        assert_eq!(conflict_withdraw_err.exit_code(), MunioExitCode::Conflict);
        let conflict_msg = conflict_withdraw_err.to_string();
        assert!(conflict_msg.contains("anchor digest conflict"));
        assert!(conflict_msg.contains("withdraw error"));
        store.fail_withdraw = false;
        anchor.fail_ack_err = None;

        // Absent acknowledgement fails closed as Storage (`GeneralError`) AND preserves pending.
        anchor.override_ack = Some(AnchorAckState::absent());
        let Err(pending_err) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending1, cp1.clone())
        else {
            return Err("expected absent ack error".into());
        };
        assert!(matches!(pending_err, AppError::Storage { .. }));
        assert_eq!(pending_err.code(), "anchor_commit_pending");
        assert_eq!(pending_err.exit_code(), MunioExitCode::GeneralError);
        assert!(store.floors.is_empty());
        assert_eq!(store.pending, vec![pending1.clone()]);

        // Uncertain acknowledgement fails closed as Storage (`GeneralError`) AND preserves pending.
        anchor.override_ack = Some(AnchorAckState::uncertain());
        let Err(unknown_err) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending1, cp1.clone())
        else {
            return Err("expected uncertain ack error".into());
        };
        assert!(matches!(unknown_err, AppError::Storage { .. }));
        assert_eq!(unknown_err.code(), "anchor_commit_unknown");
        assert_eq!(unknown_err.exit_code(), MunioExitCode::GeneralError);
        assert!(store.floors.is_empty());
        assert_eq!(store.pending, vec![pending1.clone()]);
        anchor = MemAnchor::default();

        // Conflicting digest in anchor acknowledgement withdraws pending intent and fails closed
        // with Conflict before local commit; withdrawal failure still preserves Conflict.
        anchor.override_digest = Some(digest2);
        let Err(conflict_err) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending1, cp1.clone())
        else {
            return Err("expected anchor digest conflict refusal".into());
        };
        assert_eq!(conflict_err.code(), "anchor_digest_conflict");
        assert_eq!(conflict_err.exit_code(), MunioExitCode::Conflict);
        assert!(store.floors.is_empty());
        assert!(store.pending.is_empty());

        anchor = MemAnchor::default();
        anchor.override_digest = Some(digest2);
        store.fail_withdraw = true;
        let Err(ack_conflict_withdraw_err) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending1, cp1.clone())
        else {
            return Err("expected ack conflict withdraw failure to fail closed".into());
        };
        assert!(matches!(
            ack_conflict_withdraw_err,
            AppError::Conflict { .. }
        ));
        assert_eq!(
            ack_conflict_withdraw_err.code(),
            "anchor_digest_conflict_pending_withdraw_failed"
        );
        assert_eq!(
            ack_conflict_withdraw_err.exit_code(),
            MunioExitCode::Conflict
        );
        assert!(
            ack_conflict_withdraw_err
                .to_string()
                .contains("withdraw error")
        );
        store.fail_withdraw = false;
        anchor = MemAnchor::default();

        // Independent trust_root_id mismatch fails closed before local commit and preserves pending.
        anchor.override_root_id = Some(99);
        let Err(root_err) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending1, cp1.clone())
        else {
            return Err("expected trust_root_id mismatch refusal".into());
        };
        assert_eq!(root_err.code(), "anchor_commit_mismatch");
        assert_eq!(root_err.exit_code(), MunioExitCode::PolicyRefused);
        assert!(store.floors.is_empty());
        assert_eq!(store.pending, vec![pending1.clone()]);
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

        // Idempotent recovery of the identical already-committed (tenant, epoch, digest) succeeds
        // once fresh anchor state and full acknowledgement coordinates are verified.
        let recovered_r1 =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending1, cp1.clone())?;
        assert_eq!(recovered_r1.previous_epoch, 1);
        assert_eq!(recovered_r1.committed_epoch, 1);
        assert_eq!(recovered_r1.state_digest, digest1);
        assert_eq!(recovered_r1.outcome, AdvanceOutcome::Committed);

        // Replaying the same epoch with a DIFFERENT digest still fails closed as a downgrade.
        let bad_replay_cp1 = FloorCheckpoint {
            tenant_id: tid.clone(),
            epoch: 1,
            state_digest: digest2,
        };
        let bad_replay_pending1 = PendingAdvance {
            tenant_id: tid.clone(),
            trust_root_id: 7,
            role_id: 3,
            sequence: 1,
            checkpoint_digest: digest2,
        };
        let Err(same_epoch_diff_digest) = advance_trust_floor_anchor_first(
            &mut store,
            &mut anchor,
            &bad_replay_pending1,
            bad_replay_cp1,
        ) else {
            return Err("expected same-epoch different-digest replay refusal".into());
        };
        assert_eq!(
            same_epoch_diff_digest.exit_code(),
            MunioExitCode::PolicyRefused
        );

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

        // Strict downgrade (replaying epoch 1 after epoch 2 is committed) fails closed.
        let Err(downgrade) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending1, cp1)
        else {
            return Err("expected strict downgrade refusal".into());
        };
        assert_eq!(downgrade.exit_code(), MunioExitCode::PolicyRefused);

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
    fn confirmed_refusal_withdraws_pending_and_allows_corrected_retry_at_same_sequence()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant("0123456789ab")?;
        let d_wrong = Sha512Digest::from_bytes([0x31; 64]);
        let d_fixed = Sha512Digest::from_bytes([0x32; 64]);
        let mut store = MemFloorStore::default();
        let mut anchor = MemAnchor {
            fail_ack_err: Some(MemAnchorError::ConfirmedRefusal),
            ..MemAnchor::default()
        };

        let pending_bad = PendingAdvance {
            tenant_id: tid.clone(),
            trust_root_id: 99,
            role_id: 3,
            sequence: 1,
            checkpoint_digest: d_wrong,
        };
        let cp_bad = FloorCheckpoint {
            tenant_id: tid.clone(),
            epoch: 1,
            state_digest: d_wrong,
        };

        let Err(err) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending_bad, cp_bad)
        else {
            return Err("expected confirmed refusal from anchor".into());
        };
        assert_eq!(err.code(), "anchor_acknowledge_refused");
        assert!(store.pending.is_empty());

        // Corrected intent at the same sequence 1 now records and commits cleanly.
        anchor.fail_ack_err = None;
        let pending_ok = PendingAdvance {
            tenant_id: tid.clone(),
            trust_root_id: 7,
            role_id: 3,
            sequence: 1,
            checkpoint_digest: d_fixed,
        };
        let cp_ok = FloorCheckpoint {
            tenant_id: tid.clone(),
            epoch: 1,
            state_digest: d_fixed,
        };
        let report =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending_ok, cp_ok.clone())?;
        assert_eq!(report.committed_epoch, 1);
        assert_eq!(store.floors.get(&tid), Some(&cp_ok));
        assert!(store.pending.is_empty());
        Ok(())
    }

    #[test]
    fn already_committed_floor_recovery_verifies_anchor_state_and_coordinates()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant("0123456789ab")?;
        let other_tid = tenant("fedcba987654")?;
        let d1 = Sha512Digest::from_bytes([0x41; 64]);
        let d2 = Sha512Digest::from_bytes([0x42; 64]);
        let cp2 = FloorCheckpoint {
            tenant_id: tid.clone(),
            epoch: 2,
            state_digest: d2,
        };
        let pending2 = PendingAdvance {
            tenant_id: tid.clone(),
            trust_root_id: 7,
            role_id: 3,
            sequence: 2,
            checkpoint_digest: d2,
        };
        let mut store = MemFloorStore::default();
        store.floors.insert(tid.clone(), cp2.clone());

        // 1. Missing fresh anchor refuses recovery.
        let mut anchor = MemAnchor::default();
        let Err(missing) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending2, cp2.clone())
        else {
            return Err("expected missing anchor refusal".into());
        };
        assert_eq!(missing.code(), "anchor_recovery_missing");
        assert_eq!(missing.exit_code(), MunioExitCode::PolicyRefused);

        // 2. Anchor behind local floor refuses recovery.
        anchor.floors.insert(
            tid.clone(),
            FloorCheckpoint {
                tenant_id: tid.clone(),
                epoch: 1,
                state_digest: d1,
            },
        );
        let Err(behind) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending2, cp2.clone())
        else {
            return Err("expected behind-local anchor refusal".into());
        };
        assert_eq!(behind.code(), "anchor_recovery_behind_local");
        assert_eq!(behind.exit_code(), MunioExitCode::PolicyRefused);

        // 3. Anchor at same epoch with conflicting digest reports Conflict.
        anchor.floors.insert(
            tid.clone(),
            FloorCheckpoint {
                tenant_id: tid.clone(),
                epoch: 2,
                state_digest: d1,
            },
        );
        let Err(digest_mismatch) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending2, cp2.clone())
        else {
            return Err("expected digest conflict error".into());
        };
        assert!(matches!(digest_mismatch, AppError::Conflict { .. }));
        assert_eq!(digest_mismatch.code(), "anchor_recovery_digest_conflict");
        assert_eq!(digest_mismatch.exit_code(), MunioExitCode::Conflict);

        // 4. Anchor returning a foreign tenant checkpoint refuses recovery.
        struct WrongTenantAnchor {
            foreign_tenant: TenantId,
            digest: Sha512Digest,
        }
        impl FreshnessAnchor for WrongTenantAnchor {
            type Error = MemAnchorError;
            fn latest_anchor(
                &self,
                _tenant_id: &TenantId,
            ) -> Result<Option<AssertedAnchorCheckpoint>, Self::Error> {
                Ok(Some(
                    AssertedAnchorCheckpoint::asserted_verified(FloorCheckpoint {
                        tenant_id: self.foreign_tenant.clone(),
                        epoch: 2,
                        state_digest: self.digest,
                    })
                    .map_err(|_| MemAnchorError::ConfirmedRefusal)?,
                ))
            }
            fn acknowledge_pending(
                &mut self,
                _pending: &PendingAdvance,
            ) -> Result<AnchorAckState, Self::Error> {
                Err(MemAnchorError::Uncertain)
            }
        }
        let mut wrong_tenant_anchor = WrongTenantAnchor {
            foreign_tenant: other_tid,
            digest: d2,
        };
        let Err(tenant_mismatch) = advance_trust_floor_anchor_first(
            &mut store,
            &mut wrong_tenant_anchor,
            &pending2,
            cp2.clone(),
        ) else {
            return Err("expected foreign tenant anchor refusal".into());
        };
        assert_eq!(tenant_mismatch.code(), "anchor_recovery_tenant_mismatch");
        assert_eq!(tenant_mismatch.exit_code(), MunioExitCode::PolicyRefused);

        // 5. Anchor matching at epoch 2 still fails closed on ack errors or coordinate mismatch.
        anchor.floors.insert(tid.clone(), cp2.clone());
        anchor.fail_ack_err = Some(MemAnchorError::Conflict);
        let Err(ack_conflict) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending2, cp2.clone())
        else {
            return Err("expected recovery ack conflict".into());
        };
        assert_eq!(ack_conflict.code(), "anchor_digest_conflict");
        assert_eq!(ack_conflict.exit_code(), MunioExitCode::Conflict);

        anchor.fail_ack_err = Some(MemAnchorError::ConfirmedRefusal);
        let Err(ack_refused) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending2, cp2.clone())
        else {
            return Err("expected recovery ack refusal".into());
        };
        assert_eq!(ack_refused.code(), "anchor_acknowledge_refused");
        assert_eq!(ack_refused.exit_code(), MunioExitCode::PolicyRefused);

        anchor.fail_ack_err = Some(MemAnchorError::Uncertain);
        let Err(ack_uncertain) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending2, cp2.clone())
        else {
            return Err("expected recovery ack uncertain".into());
        };
        assert_eq!(ack_uncertain.code(), "anchor_acknowledge_failed");
        assert_eq!(ack_uncertain.exit_code(), MunioExitCode::GeneralError);
        anchor.fail_ack_err = None;

        anchor.override_role_id = Some(99);
        let Err(coord_mismatch) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending2, cp2.clone())
        else {
            return Err("expected recovery coordinate mismatch refusal".into());
        };
        assert_eq!(coord_mismatch.code(), "anchor_commit_mismatch");
        assert_eq!(coord_mismatch.exit_code(), MunioExitCode::PolicyRefused);
        anchor.override_role_id = None;

        // 6a. Anchor ahead of local floor (epoch 3 > 2) fails closed because recovery is
        //     superseded (and real anchor clients reject sequence regression at `epoch < latest`).
        anchor.floors.insert(
            tid.clone(),
            FloorCheckpoint {
                tenant_id: tid.clone(),
                epoch: 3,
                state_digest: d1,
            },
        );
        let Err(ahead_recovery) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending2, cp2.clone())
        else {
            return Err("expected anchor ahead of local recovery refusal".into());
        };
        assert_eq!(ahead_recovery.code(), "anchor_recovery_ahead_of_local");
        assert_eq!(ahead_recovery.exit_code(), MunioExitCode::PolicyRefused);

        // 6b. Anchor matching exact already-committed epoch (2) and digest succeeds when ack
        //     verifies exact pending coordinates.
        anchor.floors.insert(tid.clone(), cp2.clone());
        let recovered =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending2, cp2.clone())?;
        assert_eq!(recovered.previous_epoch, 2);
        assert_eq!(recovered.committed_epoch, 2);
        assert_eq!(recovered.state_digest, d2);
        assert_eq!(recovered.outcome, AdvanceOutcome::Committed);
        assert!(store.pending.is_empty());

        // 7. Out-of-range epochs (0 and MAX_ADMITTED_FLOOR_EPOCH + 1) never take the recovery
        //    shortcut even if the store holds a matching synthetic checkpoint.
        for bad_epoch in [0u64, MAX_ADMITTED_FLOOR_EPOCH + 1] {
            let bad_cp = FloorCheckpoint {
                tenant_id: tid.clone(),
                epoch: bad_epoch,
                state_digest: d2,
            };
            let bad_pending = PendingAdvance {
                tenant_id: tid.clone(),
                trust_root_id: 7,
                role_id: 3,
                sequence: bad_epoch,
                checkpoint_digest: d2,
            };
            store.floors.insert(tid.clone(), bad_cp.clone());
            let Err(err) =
                advance_trust_floor_anchor_first(&mut store, &mut anchor, &bad_pending, bad_cp)
            else {
                return Err("expected out-of-range epoch refusal".into());
            };
            assert_eq!(err.exit_code(), MunioExitCode::PolicyRefused);
        }

        // 8. Documented idempotent absence (`Ok(false)` from withdraw_pending_intent) preserves
        //    the primary refusal/conflict diagnosis cleanly.
        struct AbsentWithdrawStore(MemFloorStore);
        impl FloorReader for AbsentWithdrawStore {
            type Error = &'static str;
            fn current_floor(
                &self,
                tenant_id: &TenantId,
            ) -> Result<Option<FloorCheckpoint>, Self::Error> {
                self.0.current_floor(tenant_id)
            }
        }
        impl AnchoredFloorStore for AbsentWithdrawStore {
            fn record_pending_intent(
                &mut self,
                pending: &PendingAdvance,
            ) -> Result<(), Self::Error> {
                self.0.record_pending_intent(pending)
            }
            fn withdraw_pending_intent(
                &mut self,
                pending: &PendingAdvance,
            ) -> Result<bool, Self::Error> {
                let _ = self.0.withdraw_pending_intent(pending)?;
                Ok(false)
            }
            fn commit_anchored_advance(
                &mut self,
                pending: &PendingAdvance,
                ack: &AnchorAckState,
                next: FloorCheckpoint,
                latest_anchor: Option<&AssertedAnchorCheckpoint>,
            ) -> Result<(), Self::Error> {
                self.0
                    .commit_anchored_advance(pending, ack, next, latest_anchor)
            }
        }
        let mut absent_store = AbsentWithdrawStore(MemFloorStore::default());
        let mut ref_anchor = MemAnchor {
            fail_ack_err: Some(MemAnchorError::ConfirmedRefusal),
            ..MemAnchor::default()
        };
        let p1 = PendingAdvance {
            tenant_id: tid.clone(),
            trust_root_id: 7,
            role_id: 3,
            sequence: 1,
            checkpoint_digest: d1,
        };
        let c1 = FloorCheckpoint {
            tenant_id: tid,
            epoch: 1,
            state_digest: d1,
        };
        let Err(absent_err) =
            advance_trust_floor_anchor_first(&mut absent_store, &mut ref_anchor, &p1, c1)
        else {
            return Err("expected confirmed refusal with idempotent absent withdraw".into());
        };
        assert_eq!(absent_err.code(), "anchor_acknowledge_refused");
        assert_eq!(absent_err.exit_code(), MunioExitCode::PolicyRefused);
        Ok(())
    }

    #[test]
    fn asserted_anchor_read_conversions_preserve_all_variants_and_fields()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant("0123456789ab")?;
        let digest = Sha512Digest::from_bytes([0x44; 64]);
        let origin_digest = Sha512Digest::from_bytes([0x55; 64]);

        let cp = AssertedAnchorCheckpoint::asserted_verified(FloorCheckpoint {
            tenant_id: tid.clone(),
            epoch: 5,
            state_digest: digest,
        })?;
        assert_eq!(
            to_kernel_restore_anchor_read(&AssertedRestoreAnchorRead::asserted_verified(
                cp.clone(),
                None,
            )),
            RestoreAnchorRead::AssertedFreshVerified {
                tenant_id: tid.clone(),
                anchor_epoch: 5,
                anchor_digest: digest,
                replay_chain: AssertedReplayChain::Incomplete,
            }
        );
        assert_eq!(
            to_kernel_restore_anchor_read(&AssertedRestoreAnchorRead::asserted_verified(
                cp,
                Some(AnchoredReplayOrigin {
                    epoch: 3,
                    digest: origin_digest,
                }),
            )),
            RestoreAnchorRead::AssertedFreshVerified {
                tenant_id: tid.clone(),
                anchor_epoch: 5,
                anchor_digest: digest,
                replay_chain: AssertedReplayChain::AssertedComplete {
                    origin: AnchoredCheckpoint {
                        epoch: 3,
                        digest: origin_digest,
                    },
                },
            }
        );
        assert_eq!(
            to_kernel_restore_anchor_read(&AssertedRestoreAnchorRead::stale()),
            RestoreAnchorRead::Stale
        );
        assert_eq!(
            to_kernel_restore_anchor_read(&AssertedRestoreAnchorRead::missing()),
            RestoreAnchorRead::Missing
        );
        assert_eq!(
            to_kernel_restore_anchor_read(&AssertedRestoreAnchorRead::unverifiable()),
            RestoreAnchorRead::Unverifiable
        );

        let snap = AnchoredFloorSnapshot {
            trust_floor: 7,
            revocation_epoch: 8,
            profile_epoch: 9,
            recovery_generation: 10,
        };
        assert_eq!(
            to_kernel_anchor_read(&AssertedReconcileAnchorRead::asserted_verified(
                tid.clone(),
                snap,
            )),
            AnchorRead::AssertedFreshVerified {
                tenant_id: tid,
                floors: FloorVector {
                    trust_floor: 7,
                    revocation_epoch: 8,
                    profile_epoch: 9,
                    recovery_generation: 10,
                },
            }
        );
        assert_eq!(
            to_kernel_anchor_read(&AssertedReconcileAnchorRead::stale()),
            AnchorRead::Stale
        );
        assert_eq!(
            to_kernel_anchor_read(&AssertedReconcileAnchorRead::missing()),
            AnchorRead::Missing
        );
        assert_eq!(
            to_kernel_anchor_read(&AssertedReconcileAnchorRead::unverifiable()),
            AnchorRead::Unverifiable
        );
        Ok(())
    }

    #[test]
    fn restore_check_reconcile_and_idempotent_receipts_enforce_fail_closed_semantics()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant("0123456789ab")?;
        let other_tid = tenant("fedcba987654")?;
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

        let anchor_cp2 = AssertedAnchorCheckpoint::asserted_verified(FloorCheckpoint {
            tenant_id: tid.clone(),
            epoch: 2,
            state_digest: digest,
        })?;
        let verified_no_replay =
            AssertedRestoreAnchorRead::asserted_verified(anchor_cp2.clone(), None);

        let admit = check_restore_admission(&store, &tid, &tid, 2, &digest, &verified_no_replay)?;
        assert_eq!(admit.decision, RestoreDecision::Admit);
        assert_eq!(admit.decision_str(), "admit");
        assert!(!admit.recovery_required);
        assert_eq!(admit.exit_code, MunioExitCode::Ok);

        for non_admitting in [
            AssertedRestoreAnchorRead::missing(),
            AssertedRestoreAnchorRead::stale(),
            AssertedRestoreAnchorRead::unverifiable(),
        ] {
            let refused = check_restore_admission(&store, &tid, &tid, 2, &digest, &non_admitting)?;
            assert_eq!(refused.decision, RestoreDecision::Refused);
            assert_eq!(refused.decision_str(), "refused");
            assert!(refused.recovery_required);
            assert_eq!(refused.exit_code, MunioExitCode::PolicyRefused);
        }

        // Cross-tenant backup or foreign-tenant anchor observation fails closed.
        let wrong_backup_tenant =
            check_restore_admission(&store, &tid, &other_tid, 2, &digest, &verified_no_replay)?;
        assert_eq!(wrong_backup_tenant.decision, RestoreDecision::Refused);
        assert!(wrong_backup_tenant.recovery_required);

        let foreign_anchor = AssertedRestoreAnchorRead::asserted_verified(
            AssertedAnchorCheckpoint::asserted_verified(FloorCheckpoint {
                tenant_id: other_tid.clone(),
                epoch: 2,
                state_digest: digest,
            })?,
            None,
        );
        let wrong_anchor_tenant =
            check_restore_admission(&store, &tid, &tid, 2, &digest, &foreign_anchor)?;
        assert_eq!(wrong_anchor_tenant.decision, RestoreDecision::Refused);
        assert!(wrong_anchor_tenant.recovery_required);

        // Local durable floor strictly above anchor epoch fails closed as AheadOfAnchor
        // (refusing silent rollback even when backup matches the stale anchor).
        let mut higher_local_store = MemFloorStore::default();
        higher_local_store.floors.insert(
            tid.clone(),
            FloorCheckpoint {
                tenant_id: tid.clone(),
                epoch: 4,
                state_digest: other_digest,
            },
        );
        let local_higher = check_restore_admission(
            &higher_local_store,
            &tid,
            &tid,
            2,
            &digest,
            &verified_no_replay,
        )?;
        assert_eq!(local_higher.local_epoch, 4);
        assert_eq!(local_higher.decision, RestoreDecision::AheadOfAnchor);
        assert!(local_higher.recovery_required);
        assert_eq!(local_higher.exit_code, MunioExitCode::PolicyRefused);

        // Backup behind anchor without complete replay evidence fails closed as Refused.
        let anchor_cp4 = AssertedAnchorCheckpoint::asserted_verified(FloorCheckpoint {
            tenant_id: tid.clone(),
            epoch: 4,
            state_digest: other_digest,
        })?;
        let verified_anchor4_no_replay =
            AssertedRestoreAnchorRead::asserted_verified(anchor_cp4, None);
        let behind_without_replay = check_restore_admission(
            &higher_local_store,
            &tid,
            &tid,
            2,
            &digest,
            &verified_anchor4_no_replay,
        )?;
        assert_eq!(behind_without_replay.decision, RestoreDecision::Refused);
        assert!(behind_without_replay.recovery_required);
        assert_eq!(
            behind_without_replay.exit_code,
            MunioExitCode::PolicyRefused
        );

        let mismatch =
            check_restore_admission(&store, &tid, &tid, 2, &other_digest, &verified_no_replay)?;
        assert_eq!(mismatch.decision, RestoreDecision::DigestMismatch);
        assert_eq!(mismatch.decision_str(), "digest_mismatch");

        let verified_with_replay = AssertedRestoreAnchorRead::asserted_verified(
            anchor_cp2,
            Some(AnchoredReplayOrigin {
                epoch: 1,
                digest: other_digest,
            }),
        );
        let replay =
            check_restore_admission(&store, &tid, &tid, 1, &other_digest, &verified_with_replay)?;
        assert_eq!(replay.decision, RestoreDecision::ReplayRequired);
        assert_eq!(replay.decision_str(), "replay_required");

        let ahead = check_restore_admission(&store, &tid, &tid, 5, &digest, &verified_no_replay)?;
        assert_eq!(ahead.decision, RestoreDecision::AheadOfAnchor);
        assert_eq!(ahead.decision_str(), "ahead_of_anchor");

        store.fail_read = true;
        let Err(read_err) = check_restore_admission(
            &store,
            &tid,
            &tid,
            2,
            &digest,
            &AssertedRestoreAnchorRead::missing(),
        ) else {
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
        let base_snap = AnchoredFloorSnapshot {
            trust_floor: base.trust_floor,
            revocation_epoch: base.revocation_epoch,
            profile_epoch: base.profile_epoch,
            recovery_generation: base.recovery_generation,
        };
        let verified_reconcile_anchor =
            AssertedReconcileAnchorRead::asserted_verified(tid.clone(), base_snap);
        let reconciled = reconcile_restored_floors(
            &tid,
            &RestoredFloorObservation::AssertedVerified {
                tenant_id: tid.clone(),
                floors: base,
            },
            &verified_reconcile_anchor,
            &[],
            10,
        )?;
        assert_eq!(reconciled.recovery_generation, 2);

        // Verified receipts advance monotonic floors within `max_receipt_advance`, and receipts
        // exceeding `max_receipt_advance` fail closed with `recovery_required`.
        let receipt_within = FloorReceiptObservation::AssertedVerified {
            tenant_id: tid.clone(),
            floors: FloorVector {
                trust_floor: 5,
                revocation_epoch: 4,
                profile_epoch: 2,
                recovery_generation: 1,
            },
        };
        let reconciled_with_receipt = reconcile_restored_floors(
            &tid,
            &RestoredFloorObservation::AssertedVerified {
                tenant_id: tid.clone(),
                floors: base,
            },
            &verified_reconcile_anchor,
            &[receipt_within],
            10,
        )?;
        assert_eq!(reconciled_with_receipt.trust_floor, 5);
        assert_eq!(reconciled_with_receipt.revocation_epoch, 4);
        assert_eq!(reconciled_with_receipt.profile_epoch, 2);
        assert_eq!(reconciled_with_receipt.recovery_generation, 2);

        let receipt_excess = FloorReceiptObservation::AssertedVerified {
            tenant_id: tid.clone(),
            floors: FloorVector {
                trust_floor: 20,
                revocation_epoch: 2,
                profile_epoch: 1,
                recovery_generation: 1,
            },
        };
        let Err(excess_err) = reconcile_restored_floors(
            &tid,
            &RestoredFloorObservation::AssertedVerified {
                tenant_id: tid.clone(),
                floors: base,
            },
            &verified_reconcile_anchor,
            &[receipt_excess],
            10,
        ) else {
            return Err("expected recovery required error for excessive receipt advance".into());
        };
        assert_eq!(excess_err.code(), "recovery_required");
        assert_eq!(excess_err.exit_code(), MunioExitCode::PolicyRefused);

        // Missing, stale, unverifiable, and foreign-tenant anchor observations all fail closed.
        for bad_anchor in [
            AssertedReconcileAnchorRead::missing(),
            AssertedReconcileAnchorRead::stale(),
            AssertedReconcileAnchorRead::unverifiable(),
            AssertedReconcileAnchorRead::asserted_verified(other_tid, base_snap),
        ] {
            let Err(rec_err) = reconcile_restored_floors(
                &tid,
                &RestoredFloorObservation::AssertedVerified {
                    tenant_id: tid.clone(),
                    floors: base,
                },
                &bad_anchor,
                &[],
                10,
            ) else {
                return Err("expected recovery required error for bad reconcile anchor".into());
            };
            assert_eq!(rec_err.code(), "recovery_required");
            assert_eq!(rec_err.exit_code(), MunioExitCode::PolicyRefused);
        }

        let Err(rec_err) = reconcile_restored_floors(
            &tid,
            &RestoredFloorObservation::Unverified,
            &AssertedReconcileAnchorRead::missing(),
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
        let _ = store.current_floor(&tid)?;
        Ok(())
    }

    #[test]
    fn advance_trust_floor_verifies_post_commit_readback_and_admits_concurrent_advance()
    -> Result<(), Box<dyn std::error::Error>> {
        #[derive(Clone)]
        enum ReadbackMode {
            ReadError,
            Missing,
            WrongTenant(TenantId),
            SilentDrop,
            WrongDigest(Sha512Digest),
            ConcurrentAdvance(FloorCheckpoint),
        }

        struct ReadbackFaultStore {
            inner: MemFloorStore,
            mode: ReadbackMode,
            commit_called: bool,
        }

        impl FloorReader for ReadbackFaultStore {
            type Error = &'static str;

            fn current_floor(
                &self,
                tenant_id: &TenantId,
            ) -> Result<Option<FloorCheckpoint>, Self::Error> {
                if !self.commit_called {
                    return self.inner.current_floor(tenant_id);
                }
                match &self.mode {
                    ReadbackMode::ReadError => Err("simulated readback io error"),
                    ReadbackMode::Missing => Ok(None),
                    ReadbackMode::WrongTenant(other) => {
                        let mut cp = self
                            .inner
                            .current_floor(tenant_id)?
                            .ok_or("missing committed floor")?;
                        cp.tenant_id = other.clone();
                        Ok(Some(cp))
                    }
                    ReadbackMode::SilentDrop => Ok(Some(FloorCheckpoint {
                        tenant_id: tenant_id.clone(),
                        epoch: 0,
                        state_digest: Sha512Digest::from_bytes([0x00; 64]),
                    })),
                    ReadbackMode::WrongDigest(bad) => {
                        let mut cp = self
                            .inner
                            .current_floor(tenant_id)?
                            .ok_or("missing committed floor")?;
                        cp.state_digest = *bad;
                        Ok(Some(cp))
                    }
                    ReadbackMode::ConcurrentAdvance(newer) => Ok(Some(newer.clone())),
                }
            }
        }

        impl AnchoredFloorStore for ReadbackFaultStore {
            fn record_pending_intent(
                &mut self,
                pending: &PendingAdvance,
            ) -> Result<(), Self::Error> {
                self.inner.record_pending_intent(pending)
            }

            fn withdraw_pending_intent(
                &mut self,
                pending: &PendingAdvance,
            ) -> Result<bool, Self::Error> {
                self.inner.withdraw_pending_intent(pending)
            }

            fn commit_anchored_advance(
                &mut self,
                pending: &PendingAdvance,
                ack: &AnchorAckState,
                next: FloorCheckpoint,
                latest_anchor: Option<&AssertedAnchorCheckpoint>,
            ) -> Result<(), Self::Error> {
                self.commit_called = true;
                if matches!(self.mode, ReadbackMode::SilentDrop) {
                    return Ok(());
                }
                self.inner
                    .commit_anchored_advance(pending, ack, next, latest_anchor)
            }
        }

        let tid = tenant("555555555555")?;
        let other_tid = tenant("666666666666")?;
        let d1 = Sha512Digest::from_bytes([0x31; 64]);
        let d_bad = Sha512Digest::from_bytes([0x32; 64]);
        let d_newer = Sha512Digest::from_bytes([0x33; 64]);
        let p1 = PendingAdvance {
            tenant_id: tid.clone(),
            trust_root_id: 7,
            role_id: 3,
            sequence: 1,
            checkpoint_digest: d1,
        };
        let cp1 = FloorCheckpoint {
            tenant_id: tid.clone(),
            epoch: 1,
            state_digest: d1,
        };

        for (mode, expected_code) in [
            (ReadbackMode::ReadError, "floor_store_readback_failed"),
            (ReadbackMode::Missing, "floor_store_readback_missing"),
            (
                ReadbackMode::WrongTenant(other_tid),
                "floor_store_readback_tenant_mismatch",
            ),
            (ReadbackMode::SilentDrop, "floor_store_readback_stale"),
            (
                ReadbackMode::WrongDigest(d_bad),
                "floor_store_readback_digest_mismatch",
            ),
        ] {
            let mut store = ReadbackFaultStore {
                inner: MemFloorStore::default(),
                mode,
                commit_called: false,
            };
            let mut anchor = MemAnchor::default();
            let Err(err) =
                advance_trust_floor_anchor_first(&mut store, &mut anchor, &p1, cp1.clone())
            else {
                return Err(format!("expected readback error {expected_code}").into());
            };
            assert_eq!(err.code(), expected_code);
            assert_eq!(err.exit_code(), MunioExitCode::GeneralError);
        }

        // A concurrent monotonic advance to a higher same-tenant epoch observed during read-back
        // is admitted even though its state_digest differs from epoch 1.
        let mut concurrent_store = ReadbackFaultStore {
            inner: MemFloorStore::default(),
            mode: ReadbackMode::ConcurrentAdvance(FloorCheckpoint {
                tenant_id: tid.clone(),
                epoch: 2,
                state_digest: d_newer,
            }),
            commit_called: false,
        };
        let mut anchor = MemAnchor::default();
        let report =
            advance_trust_floor_anchor_first(&mut concurrent_store, &mut anchor, &p1, cp1)?;
        assert_eq!(report.tenant_id, tid);
        assert_eq!(report.previous_epoch, 0);
        assert_eq!(report.committed_epoch, 1);
        assert_eq!(report.state_digest, d1);
        assert_eq!(report.outcome, AdvanceOutcome::Committed);
        Ok(())
    }

    #[test]
    fn post_append_uncertain_ack_maps_to_storage_preserves_pending_and_recovers_on_retry()
    -> Result<(), Box<dyn std::error::Error>> {
        // Mirrors a verified freshness-anchor transport client that converts a post-append
        // transport timeout into `Ok(AnchorAckState::uncertain())` after the remote anchor has
        // already persisted the checkpoint.
        struct PostAppendTimeoutAnchor {
            inner: MemAnchor,
            timeout_once: bool,
        }

        impl FreshnessAnchor for PostAppendTimeoutAnchor {
            type Error = MemAnchorError;

            fn latest_anchor(
                &self,
                tenant_id: &TenantId,
            ) -> Result<Option<AssertedAnchorCheckpoint>, Self::Error> {
                self.inner.latest_anchor(tenant_id)
            }

            fn acknowledge_pending(
                &mut self,
                pending: &PendingAdvance,
            ) -> Result<AnchorAckState, Self::Error> {
                let verified_ack = self.inner.acknowledge_pending(pending)?;
                if self.timeout_once {
                    self.timeout_once = false;
                    return Ok(AnchorAckState::uncertain());
                }
                Ok(verified_ack)
            }
        }

        let tid = tenant("777777777777")?;
        let d1 = Sha512Digest::from_bytes([0x61; 64]);
        let pending1 = PendingAdvance {
            tenant_id: tid.clone(),
            trust_root_id: 7,
            role_id: 3,
            sequence: 1,
            checkpoint_digest: d1,
        };
        let cp1 = FloorCheckpoint {
            tenant_id: tid.clone(),
            epoch: 1,
            state_digest: d1,
        };

        let mut store = MemFloorStore::default();
        let mut anchor = PostAppendTimeoutAnchor {
            inner: MemAnchor::default(),
            timeout_once: true,
        };

        // First attempt: anchor persisted epoch 1 but response timed out -> Storage (exit code 1)
        // with local floor uncommitted and pending intent strictly retained for retry.
        let Err(uncertain_err) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending1, cp1.clone())
        else {
            return Err("expected uncertain outcome error on post-append timeout".into());
        };
        assert!(matches!(uncertain_err, AppError::Storage { .. }));
        assert_eq!(uncertain_err.code(), "anchor_commit_unknown");
        assert_eq!(uncertain_err.exit_code(), MunioExitCode::GeneralError);
        assert!(store.floors.is_empty());
        assert_eq!(store.pending, vec![pending1.clone()]);
        assert_eq!(anchor.inner.floors.get(&tid), Some(&cp1));

        // Second attempt: idempotent retry observes the verified acknowledgement and commits
        // locally, clearing the pending intent.
        let committed =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending1, cp1.clone())?;
        assert_eq!(committed.previous_epoch, 0);
        assert_eq!(committed.committed_epoch, 1);
        assert_eq!(committed.state_digest, d1);
        assert_eq!(committed.outcome, AdvanceOutcome::Committed);
        assert_eq!(store.floors.get(&tid), Some(&cp1));
        assert!(store.pending.is_empty());

        // Already-committed recovery hitting uncertain or absent acknowledgement also reports
        // `AppError::Storage` (`GeneralError`) consistently.
        anchor.inner.override_ack = Some(AnchorAckState::uncertain());
        let Err(rec_unknown) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending1, cp1.clone())
        else {
            return Err("expected uncertain ack error during already-committed recovery".into());
        };
        assert!(matches!(rec_unknown, AppError::Storage { .. }));
        assert_eq!(rec_unknown.code(), "anchor_commit_unknown");
        assert_eq!(rec_unknown.exit_code(), MunioExitCode::GeneralError);

        anchor.inner.override_ack = Some(AnchorAckState::absent());
        let Err(rec_pending) =
            advance_trust_floor_anchor_first(&mut store, &mut anchor, &pending1, cp1)
        else {
            return Err("expected absent ack error during already-committed recovery".into());
        };
        assert!(matches!(rec_pending, AppError::Storage { .. }));
        assert_eq!(rec_pending.code(), "anchor_commit_pending");
        assert_eq!(rec_pending.exit_code(), MunioExitCode::GeneralError);
        Ok(())
    }
}

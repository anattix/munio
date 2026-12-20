//! Tenant-isolated, per-user-bounded in-memory repository for Self-Service Portal requests.

use alloc::borrow::ToOwned;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::{PrincipalId, TenantId};

use crate::crypto::{
    AuthenticatedCaller, AuthenticatedMaintenanceCaller, AuthorizedSelfServiceSigner,
    SelfServiceCryptoContext, SelfServiceSignerPurpose, TrustedNow, lookup_authorized_signer,
};
use crate::error::SelfServiceError;
use crate::model::{
    ApprovalPolicy, Assignment, CatalogItem, ExecutionContext, ExecutionRunnerRoute,
    PortalRequestState, RecoveryClass, SessionContext,
};
use crate::request::{
    ApprovalSubmission, DenialSubmission, ExecutionActionAuthority, ExecutionDispatchPermit,
    PortalRequest, PortalRequestView, RequestActionAuthority, VerifiedCompletionEvidence,
};

/// Default maximum number of portal requests retained per user within a tenant.
pub const MAX_REQUESTS_PER_USER: usize = 256;

/// Default maximum number of portal requests retained per tenant in [`PortalRequestRepository`].
pub const MAX_REQUESTS_PER_TENANT: usize = 4_096;

/// Default maximum total number of portal requests retained across all tenants in
/// [`PortalRequestRepository`].
pub const MAX_TOTAL_REQUESTS: usize = 16_384;

/// Default and maximum number of distinct tenants simultaneously tracked (holding active requests
/// and/or retained retired-request tombstones) in [`PortalRequestRepository`].
pub const MAX_TRACKED_TENANTS: usize = 64;

/// Default and maximum number of active (unexpired) pruned terminal request-identifier tombstones
/// reserved per user within a tenant in [`PortalRequestRepository`].
///
/// Bounding each user's combined active requests and unexpired retired tombstones prevents a
/// single user's submit-cancel-prune churn from exhausting the tenant's retired tombstone budget
/// and starving sibling users within the same tenant.
pub const MAX_RETIRED_REQUEST_IDS_PER_USER: usize = 512;

/// Default and maximum number of active (unexpired) pruned terminal request-identifier tombstones
/// reserved per tracked tenant in [`PortalRequestRepository`] to prevent post-prune re-insertion
/// or replay while the original request's replay window remains open.
///
/// Each admitted tenant reserves its full `max_retired_per_tenant` budget within
/// `max_total_retired_request_ids` so churn in one tenant can never prevent another admitted
/// tenant from pruning.
pub const MAX_RETIRED_REQUEST_IDS_PER_TENANT: usize = 4_096;

/// Default and maximum total number of retired terminal request-identifier tombstones retained
/// across all tracked tenants in [`PortalRequestRepository`]
/// (`MAX_TRACKED_TENANTS * MAX_RETIRED_REQUEST_IDS_PER_TENANT`).
pub const MAX_TOTAL_RETIRED_REQUEST_IDS: usize =
    MAX_TRACKED_TENANTS * MAX_RETIRED_REQUEST_IDS_PER_TENANT;

/// Configurable capacity limits enforced by [`PortalRequestRepository`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepositoryLimits {
    /// Maximum active and retained requests per `(tenant_id, user_id)` pair.
    pub max_requests_per_user: usize,
    /// Maximum active and retained requests per tenant.
    pub max_requests_per_tenant: usize,
    /// Maximum total active and retained requests across all tenants.
    pub max_total_requests: usize,
    /// Maximum distinct tenants simultaneously tracked (active requests and/or retained
    /// retired-request tombstones) across the repository.
    pub max_tracked_tenants: usize,
    /// Maximum combined active requests and unexpired retired-request tombstones per
    /// `(tenant_id, user_id)` pair (`max_requests_per_user..=max_retired_per_tenant`).
    pub max_retired_per_user: usize,
    /// Reserved per-tenant ceiling for combined active requests and retained retired-request
    /// tombstones (`max_requests_per_tenant..=MAX_RETIRED_REQUEST_IDS_PER_TENANT`).
    pub max_retired_per_tenant: usize,
    /// Repository-wide ceiling for retained retired-request tombstones across all tracked
    /// tenants. Must be at least `max_tracked_tenants * max_retired_per_tenant` so every admitted
    /// tenant retains its full reserved per-tenant pruning budget.
    pub max_total_retired_request_ids: usize,
}

impl Default for RepositoryLimits {
    fn default() -> Self {
        Self {
            max_requests_per_user: MAX_REQUESTS_PER_USER,
            max_requests_per_tenant: MAX_REQUESTS_PER_TENANT,
            max_total_requests: MAX_TOTAL_REQUESTS,
            max_tracked_tenants: MAX_TRACKED_TENANTS,
            max_retired_per_user: MAX_RETIRED_REQUEST_IDS_PER_USER,
            max_retired_per_tenant: MAX_RETIRED_REQUEST_IDS_PER_TENANT,
            max_total_retired_request_ids: MAX_TOTAL_RETIRED_REQUEST_IDS,
        }
    }
}

impl RepositoryLimits {
    /// Validate that all repository capacity ceilings are positive, ordered, within global upper
    /// bounds, and reserve each admitted tenant's full per-tenant tombstone budget within
    /// `max_total_retired_request_ids`.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] if any limit is zero, exceeds its global upper
    /// bound, or fails cross-field reservation invariants.
    pub const fn validate(self) -> Result<(), SelfServiceError> {
        if self.max_requests_per_user == 0
            || self.max_requests_per_user > self.max_requests_per_tenant
        {
            return Err(SelfServiceError::InvalidField {
                field: "repository_limits.max_requests_per_user",
            });
        }
        if self.max_requests_per_tenant > self.max_total_requests {
            return Err(SelfServiceError::InvalidField {
                field: "repository_limits.max_requests_per_tenant",
            });
        }
        if self.max_total_requests > MAX_TOTAL_REQUESTS {
            return Err(SelfServiceError::InvalidField {
                field: "repository_limits.max_total_requests",
            });
        }
        if self.max_tracked_tenants == 0 || self.max_tracked_tenants > MAX_TRACKED_TENANTS {
            return Err(SelfServiceError::InvalidField {
                field: "repository_limits.max_tracked_tenants",
            });
        }
        if self.max_retired_per_tenant == 0
            || self.max_retired_per_tenant > MAX_RETIRED_REQUEST_IDS_PER_TENANT
            || self.max_retired_per_tenant < self.max_requests_per_tenant
        {
            return Err(SelfServiceError::InvalidField {
                field: "repository_limits.max_retired_per_tenant",
            });
        }
        if self.max_retired_per_user == 0
            || self.max_retired_per_user > MAX_RETIRED_REQUEST_IDS_PER_USER
            || self.max_retired_per_user < self.max_requests_per_user
            || self.max_retired_per_user > self.max_retired_per_tenant
        {
            return Err(SelfServiceError::InvalidField {
                field: "repository_limits.max_retired_per_user",
            });
        }
        if self.max_total_retired_request_ids == 0
            || self.max_total_retired_request_ids > MAX_TOTAL_RETIRED_REQUEST_IDS
        {
            return Err(SelfServiceError::InvalidField {
                field: "repository_limits.max_total_retired_request_ids",
            });
        }
        let Some(reserved_total) = self
            .max_tracked_tenants
            .checked_mul(self.max_retired_per_tenant)
        else {
            return Err(SelfServiceError::InvalidField {
                field: "repository_limits.max_total_retired_request_ids",
            });
        };
        if reserved_total > self.max_total_retired_request_ids {
            return Err(SelfServiceError::InvalidField {
                field: "repository_limits.max_total_retired_request_ids",
            });
        }
        Ok(())
    }
}

/// Authority scope authorizing trusted-time reclamation of expired retired-request tombstones via
/// [`PortalRequestRepository::reclaim_expired_tombstones`].
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum TombstoneReclamationAuthority<'a> {
    /// Repository-wide maintenance identity authenticated through a trusted
    /// [`crate::crypto::RepositoryMaintenanceAuthenticator`]. Reclaims expired tombstones across
    /// all tracked tenants while leaving active requests and unexpired tombstones untouched.
    RepositoryMaintenance(AuthenticatedMaintenanceCaller<'a>),
    /// Independent per-tenant authorization: `caller` must be uniquely enrolled as
    /// [`SelfServiceSignerPurpose::ExecutionDispatchAuthority`] in `authorized_signers` for every
    /// tenant listed in `tenants`. Authorization is verified atomically across all listed tenants
    /// before any reclamation or clock-floor update occurs.
    TenantDispatch {
        /// Authenticated caller principal.
        caller: AuthenticatedCaller<'a>,
        /// Non-empty list of tenants whose expired tombstones are targeted for reclamation.
        tenants: &'a [TenantId],
        /// Authorized signer roster covering every tenant in `tenants`.
        authorized_signers: &'a [AuthorizedSelfServiceSigner<'a>],
    },
}

/// Summary of expired tombstones and vacated tenant tombstone partitions reclaimed by
/// [`PortalRequestRepository::reclaim_expired_tombstones`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReclaimedTombstonesReport {
    /// Number of expired retired-request tombstones removed.
    pub reclaimed_tombstones: usize,
    /// Number of tenant retired-tombstone partitions that became empty and were removed.
    pub reclaimed_retired_partitions: usize,
}

/// Minimal pending-approval summary surfaced to an authorized independent tenant approver.
///
/// Intentionally omits requester principal, device identifier, and session identifier so approval
/// queue listings do not leak unnecessary user/session metadata prior to detailed review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingApprovalSummary {
    /// Stable portal request identifier.
    pub request_id: String,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Requested catalog item identifier.
    pub item_id: String,
    /// Bound catalog item revision.
    pub item_revision: u64,
    /// Bound entitlement revision.
    pub entitlement_revision: u64,
    /// Bound execution context.
    pub context: ExecutionContext,
    /// Bound endpoint runner route.
    pub runner_route: ExecutionRunnerRoute,
    /// Declared recovery class.
    pub recovery_class: RecoveryClass,
    /// Whether installation requires an endpoint restart.
    pub requires_restart: bool,
    /// Number of verified independent approvals currently recorded.
    pub approvals_recorded: usize,
    /// Number of distinct independent approvals required.
    pub approvals_required: usize,
    /// UTC creation timestamp in seconds.
    pub created_at_secs: i64,
    /// Exclusive UTC request expiration timestamp in seconds.
    pub expires_at_secs: i64,
}

/// Immutable audit receipt emitted when a terminal [`PortalRequest`] is pruned from
/// [`PortalRequestRepository`] to reclaim user/tenant capacity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrunedRequestReceipt {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Pruned portal request identifier.
    pub request_id: String,
    /// Requesting user principal.
    pub user_id: PrincipalId,
    /// Target catalog item identifier.
    pub item_id: String,
    /// Terminal lifecycle state at pruning time.
    pub terminal_state: PortalRequestState,
    /// UTC timestamp in seconds of the final request state transition.
    pub updated_at_secs: i64,
    /// Final canonical MCJ-1 SHA-256 digest of the pruned request.
    pub final_digest: Sha256Digest,
}

/// Per-request failure isolated during a tenant batch recovery sweep
/// ([`PortalRequestRepository::expire_overdue`] or
/// [`PortalRequestRepository::reconcile_abandoned_execution`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchRecoveryFailure {
    /// Request identifier that failed to transition.
    pub request_id: String,
    /// Error returned while attempting to transition `request_id`.
    pub error: SelfServiceError,
}

/// Outcome of a tenant batch recovery sweep ([`PortalRequestRepository::expire_overdue`] or
/// [`PortalRequestRepository::reconcile_abandoned_execution`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BatchRecoveryReport {
    /// Deterministically sorted request identifiers that transitioned cleanly.
    pub transitioned_request_ids: Vec<String>,
    /// Deterministically sorted per-request failures isolated so one malformed or
    /// non-recoverable request cannot block recovery of unrelated requests in the same tenant.
    pub failures: Vec<BatchRecoveryFailure>,
}

/// Scoped transactional handle passed to [`PortalRequestRepository::update_request`].
///
/// Exposes read-only inspection via [`PortalRequestTxn::request`] and only the authorized
/// [`PortalRequest`] lifecycle transition methods so callers cannot replace a staged record via
/// `*slot = ...`, substitute an unrelated request sharing `(tenant_id, request_id, user_id)`, or
/// roll back approvals, transition history, cancellation state, or consumed dispatch permits.
///
/// Opacity is enforced by diagnostic-checked compile-fail tests in `tests/privacy_compile_fail.rs`.
#[derive(Debug)]
pub struct PortalRequestTxn<'a> {
    staged: &'a mut PortalRequest,
    clock_floor_secs: Option<i64>,
    max_observed_now_secs: Option<i64>,
}

impl PortalRequestTxn<'_> {
    fn check_trusted_now(&self, now: TrustedNow) -> Result<(), SelfServiceError> {
        let floor = self.max_observed_now_secs.or(self.clock_floor_secs);
        if floor.is_some_and(|prev| now.secs() < prev) {
            return Err(SelfServiceError::InvalidField {
                field: "repository.clock_rollback",
            });
        }
        Ok(())
    }

    fn record_trusted_now(&mut self, now: TrustedNow) {
        self.max_observed_now_secs = Some(
            self.max_observed_now_secs
                .map_or(now.secs(), |prev| prev.max(now.secs())),
        );
    }

    /// Borrow the staged [`PortalRequest`] read-only.
    #[must_use]
    pub const fn request(&self) -> &PortalRequest {
        self.staged
    }

    /// Advance a newly submitted request from `Requested` to `Approved` or `AwaitingApproval`.
    ///
    /// Delegates to [`PortalRequest::route_approval`].
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] (`repository.clock_rollback`) if `now` rolls
    /// back below the repository's trusted monotonic clock floor, or any error produced by
    /// [`PortalRequest::route_approval`].
    pub fn route_approval(
        &mut self,
        dispatch_authority: AuthenticatedCaller<'_>,
        now: TrustedNow,
        authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
    ) -> Result<PortalRequestState, SelfServiceError> {
        self.check_trusted_now(now)?;
        let state = self
            .staged
            .route_approval(dispatch_authority, now, authorized_signers)?;
        self.record_trusted_now(now);
        Ok(state)
    }

    /// Re-verify recorded independent approvals and prune any revoked approvers.
    ///
    /// Delegates to [`PortalRequest::prune_revoked_approvals`].
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] (`repository.clock_rollback`) if `now` rolls
    /// back below the repository's trusted monotonic clock floor, or any error produced by
    /// [`PortalRequest::prune_revoked_approvals`].
    pub fn prune_revoked_approvals(
        &mut self,
        dispatch_authority: AuthenticatedCaller<'_>,
        now: TrustedNow,
        crypto: &SelfServiceCryptoContext<'_>,
        authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
    ) -> Result<Vec<PrincipalId>, SelfServiceError> {
        self.check_trusted_now(now)?;
        let pruned = self.staged.prune_revoked_approvals(
            dispatch_authority,
            now,
            crypto,
            authorized_signers,
        )?;
        self.record_trusted_now(now);
        Ok(pruned)
    }

    /// Verify and record an independent tenant approval attestation.
    ///
    /// Delegates to [`PortalRequest::record_approval`].
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] (`repository.clock_rollback`) if `now` rolls
    /// back below the repository's trusted monotonic clock floor, or any error produced by
    /// [`PortalRequest::record_approval`].
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors PortalRequest::record_approval explicit verification inputs"
    )]
    pub fn record_approval(
        &mut self,
        submission: ApprovalSubmission,
        session: &SessionContext,
        item: &CatalogItem,
        assignments: &[Assignment],
        now: TrustedNow,
        crypto: &SelfServiceCryptoContext<'_>,
        authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
    ) -> Result<PortalRequestState, SelfServiceError> {
        self.check_trusted_now(now)?;
        let state = self.staged.record_approval(
            submission,
            session,
            item,
            assignments,
            now,
            crypto,
            authorized_signers,
        )?;
        self.record_trusted_now(now);
        Ok(state)
    }

    /// Schedule an approved request for deferred execution.
    ///
    /// Delegates to [`PortalRequest::schedule`].
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] (`repository.clock_rollback`) if `now` rolls
    /// back below the repository's trusted monotonic clock floor, or any error produced by
    /// [`PortalRequest::schedule`].
    pub fn schedule(
        &mut self,
        authority: RequestActionAuthority<'_>,
        scheduled_for_secs: i64,
        now: TrustedNow,
    ) -> Result<(), SelfServiceError> {
        self.check_trusted_now(now)?;
        self.staged.schedule(authority, scheduled_for_secs, now)?;
        self.record_trusted_now(now);
        Ok(())
    }

    /// Re-verify live entitlement and approvals, enter `Downloading`, and issue a dispatch permit.
    ///
    /// Delegates to [`PortalRequest::begin_download`].
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] (`repository.clock_rollback`) if `now` rolls
    /// back below the repository's trusted monotonic clock floor, or any error produced by
    /// [`PortalRequest::begin_download`].
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors PortalRequest::begin_download explicit verification inputs"
    )]
    pub fn begin_download(
        &mut self,
        dispatch_authority: AuthenticatedCaller<'_>,
        session: &SessionContext,
        item: &CatalogItem,
        assignments: &[Assignment],
        now: TrustedNow,
        permit_ttl_secs: i64,
        crypto: &SelfServiceCryptoContext<'_>,
        authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
    ) -> Result<ExecutionDispatchPermit, SelfServiceError> {
        self.check_trusted_now(now)?;
        let permit = self.staged.begin_download(
            dispatch_authority,
            session,
            item,
            assignments,
            now,
            permit_ttl_secs,
            crypto,
            authorized_signers,
        )?;
        self.record_trusted_now(now);
        Ok(permit)
    }

    /// Verify and consume an active dispatch permit and enter `Installing`.
    ///
    /// Delegates to [`PortalRequest::begin_install`].
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] (`repository.clock_rollback`) if `now` rolls
    /// back below the repository's trusted monotonic clock floor, or any error produced by
    /// [`PortalRequest::begin_install`].
    pub fn begin_install(
        &mut self,
        runner: AuthenticatedCaller<'_>,
        permit: &ExecutionDispatchPermit,
        downloaded_digest: Sha256Digest,
        now: TrustedNow,
        authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
    ) -> Result<(), SelfServiceError> {
        self.check_trusted_now(now)?;
        self.staged
            .begin_install(runner, permit, downloaded_digest, now, authorized_signers)?;
        self.record_trusted_now(now);
        Ok(())
    }

    /// Transition an installing or uncertain request into `RestartRequired`.
    ///
    /// Delegates to [`PortalRequest::mark_restart_required`].
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] (`repository.clock_rollback`) if `now` rolls
    /// back below the repository's trusted monotonic clock floor, or any error produced by
    /// [`PortalRequest::mark_restart_required`].
    pub fn mark_restart_required(
        &mut self,
        authority: ExecutionActionAuthority<'_>,
        now: TrustedNow,
    ) -> Result<(), SelfServiceError> {
        self.check_trusted_now(now)?;
        self.staged.mark_restart_required(authority, now)?;
        self.record_trusted_now(now);
        Ok(())
    }

    /// Complete installation after verified post-install/post-restart inspection evidence,
    /// re-verifying the completion co-signature against the live `ExecutionCompletionReporter`
    /// trusted keys in `authorized_signers` and active cryptographic policy `crypto`.
    ///
    /// Delegates to [`PortalRequest::complete`].
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] (`repository.clock_rollback`) if `now` rolls
    /// back below the repository's trusted monotonic clock floor, or any error produced by
    /// [`PortalRequest::complete`].
    pub fn complete(
        &mut self,
        evidence: &VerifiedCompletionEvidence,
        now: TrustedNow,
        crypto: &SelfServiceCryptoContext<'_>,
        authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
    ) -> Result<(), SelfServiceError> {
        self.check_trusted_now(now)?;
        self.staged
            .complete(evidence, now, crypto, authorized_signers)?;
        self.record_trusted_now(now);
        Ok(())
    }

    /// Mark an in-flight or uncertain execution as `Failed`.
    ///
    /// Any optional `reported_failure_digest` is recorded as an
    /// [`crate::request::TransitionEvidence::AuthorizedFailureReport`] (authenticated by
    /// `authority` rather than signed endpoint verification).
    ///
    /// Delegates to [`PortalRequest::fail`].
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] (`repository.clock_rollback`) if `now` rolls
    /// back below the repository's trusted monotonic clock floor, or any error produced by
    /// [`PortalRequest::fail`].
    pub fn fail(
        &mut self,
        authority: ExecutionActionAuthority<'_>,
        reported_failure_digest: Option<Sha256Digest>,
        now: TrustedNow,
    ) -> Result<(), SelfServiceError> {
        self.check_trusted_now(now)?;
        self.staged.fail(authority, reported_failure_digest, now)?;
        self.record_trusted_now(now);
        Ok(())
    }

    /// Transition an in-flight execution to `Unknown` when endpoint reporting is interrupted.
    ///
    /// Delegates to [`PortalRequest::mark_unknown`].
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] (`repository.clock_rollback`) if `now` rolls
    /// back below the repository's trusted monotonic clock floor, or any error produced by
    /// [`PortalRequest::mark_unknown`].
    pub fn mark_unknown(
        &mut self,
        dispatch_authority: AuthenticatedCaller<'_>,
        now: TrustedNow,
        authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
    ) -> Result<(), SelfServiceError> {
        self.check_trusted_now(now)?;
        self.staged
            .mark_unknown(dispatch_authority, now, authorized_signers)?;
        self.record_trusted_now(now);
        Ok(())
    }

    /// Cancel a pre-install request and revoke any active dispatch permit.
    ///
    /// Delegates to [`PortalRequest::cancel`].
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] (`repository.clock_rollback`) if `now` rolls
    /// back below the repository's trusted monotonic clock floor, or any error produced by
    /// [`PortalRequest::cancel`].
    pub fn cancel(
        &mut self,
        authority: RequestActionAuthority<'_>,
        now: TrustedNow,
    ) -> Result<(), SelfServiceError> {
        self.check_trusted_now(now)?;
        self.staged.cancel(authority, now)?;
        self.record_trusted_now(now);
        Ok(())
    }

    /// Deny a pre-execution request with a cryptographically verified independent denial.
    ///
    /// Delegates to [`PortalRequest::deny`].
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] (`repository.clock_rollback`) if `now` rolls
    /// back below the repository's trusted monotonic clock floor, or any error produced by
    /// [`PortalRequest::deny`].
    pub fn deny(
        &mut self,
        submission: DenialSubmission,
        now: TrustedNow,
        crypto: &SelfServiceCryptoContext<'_>,
        authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
    ) -> Result<(), SelfServiceError> {
        self.check_trusted_now(now)?;
        self.staged
            .deny(submission, now, crypto, authorized_signers)?;
        self.record_trusted_now(now);
        Ok(())
    }

    /// Expire an overdue pre-execution or `Downloading` request.
    ///
    /// Delegates to [`PortalRequest::expire`].
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] (`repository.clock_rollback`) if `now` rolls
    /// back below the repository's trusted monotonic clock floor, or any error produced by
    /// [`PortalRequest::expire`].
    pub fn expire(
        &mut self,
        dispatch_authority: AuthenticatedCaller<'_>,
        now: TrustedNow,
        authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
    ) -> Result<(), SelfServiceError> {
        self.check_trusted_now(now)?;
        self.staged
            .expire(dispatch_authority, now, authorized_signers)?;
        self.record_trusted_now(now);
        Ok(())
    }
}

/// Defense-in-depth commit validator ensuring a staged [`PortalRequest`] never changes immutable
/// request bindings or regresses monotonic lifecycle, approval, permit, or restart invariants.
fn validate_staged_commit(
    existing: &PortalRequest,
    staged: &PortalRequest,
    tenant_id: &TenantId,
    request_id: &str,
) -> Result<(), SelfServiceError> {
    if staged.tenant_id() != tenant_id {
        return Err(SelfServiceError::TenantMismatch);
    }
    if staged.request_id() != request_id
        || staged.user_id() != existing.user_id()
        || staged.immutable_binding_digest()? != existing.immutable_binding_digest()?
    {
        return Err(SelfServiceError::OwnershipInvariantViolation);
    }
    if existing.state().is_terminal() && staged != existing {
        return Err(SelfServiceError::OwnershipInvariantViolation);
    }
    if staged.updated_at_secs() < existing.updated_at_secs()
        || !staged.transitions().starts_with(existing.transitions())
        || !staged
            .approval_pruning_events()
            .starts_with(existing.approval_pruning_events())
        || staged.approval_pruning_seq() < existing.approval_pruning_seq()
        || staged.approval_pruning_overflow_count() < existing.approval_pruning_overflow_count()
        || (staged.approval_pruning_seq() == existing.approval_pruning_seq()
            && !staged.approvals().starts_with(existing.approvals()))
        || (existing.restart_required_effective() && !staged.restart_required_effective())
        || staged.restart_unknown_cycles() < existing.restart_unknown_cycles()
        || staged.permit_generation() < existing.permit_generation()
    {
        return Err(SelfServiceError::OwnershipInvariantViolation);
    }
    if let Some(consumed) = existing.consumed_permit_generation()
        && (staged.consumed_permit_generation() != Some(consumed)
            || staged.active_permit_generation().is_some())
    {
        return Err(SelfServiceError::OwnershipInvariantViolation);
    }
    Ok(())
}

/// Per-request retired tombstone tracking owning user and replay-protection expiry horizon.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RetiredRequestEntry {
    user_id: PrincipalId,
    retire_until_secs: i64,
}

/// Bounded, tenant-isolated repository for managing [`PortalRequest`] records.
///
/// Requests are partitioned strictly by `(TenantId, request_id)`, admitted exclusively as freshly
/// submitted, unexpired [`PortalRequestState::Requested`] records via
/// [`PortalRequestRepository::insert`] (reserving both per-user and per-tenant retired-tombstone
/// capacity up front), mutated exclusively through transactional
/// [`PortalRequestRepository::update_request`], and tombstoned upon terminal pruning via
/// [`PortalRequestRepository::prune_terminal_before`] so cross-tenant replacement, ownership
/// tampering, stale-clone re-insertion, single-user tombstone starvation, and post-prune
/// duplicate-ID replay fail closed without mutating stored state.
#[derive(Debug, Clone)]
pub struct PortalRequestRepository {
    by_tenant: BTreeMap<TenantId, BTreeMap<String, PortalRequest>>,
    total_count: usize,
    retired_by_tenant: BTreeMap<TenantId, BTreeMap<String, RetiredRequestEntry>>,
    total_retired_count: usize,
    last_trusted_now_secs: Option<i64>,
    limits: RepositoryLimits,
}

impl Default for PortalRequestRepository {
    fn default() -> Self {
        Self::new()
    }
}

impl PortalRequestRepository {
    /// Create an empty portal request repository with default capacity limits.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            by_tenant: BTreeMap::new(),
            total_count: 0,
            retired_by_tenant: BTreeMap::new(),
            total_retired_count: 0,
            last_trusted_now_secs: None,
            limits: RepositoryLimits {
                max_requests_per_user: MAX_REQUESTS_PER_USER,
                max_requests_per_tenant: MAX_REQUESTS_PER_TENANT,
                max_total_requests: MAX_TOTAL_REQUESTS,
                max_tracked_tenants: MAX_TRACKED_TENANTS,
                max_retired_per_user: MAX_RETIRED_REQUEST_IDS_PER_USER,
                max_retired_per_tenant: MAX_RETIRED_REQUEST_IDS_PER_TENANT,
                max_total_retired_request_ids: MAX_TOTAL_RETIRED_REQUEST_IDS,
            },
        }
    }

    /// Create an empty portal request repository enforcing explicit validated `limits`.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] if `limits` are zero, exceed upper bounds, or
    /// fail cross-field reservation invariants.
    pub fn with_limits(limits: RepositoryLimits) -> Result<Self, SelfServiceError> {
        limits.validate()?;
        Ok(Self {
            by_tenant: BTreeMap::new(),
            total_count: 0,
            retired_by_tenant: BTreeMap::new(),
            total_retired_count: 0,
            last_trusted_now_secs: None,
            limits,
        })
    }

    /// Return the configured capacity limits.
    #[must_use]
    pub const fn limits(&self) -> RepositoryLimits {
        self.limits
    }

    /// Return the total number of stored requests across all tenants.
    #[must_use]
    pub const fn total_len(&self) -> usize {
        self.total_count
    }

    /// Return the total number of pruned request-identifier tombstones retained across all
    /// tenants.
    #[must_use]
    pub const fn total_retired_len(&self) -> usize {
        self.total_retired_count
    }

    /// Return the number of distinct tenants currently tracked by the repository (holding at least
    /// one active request or retained retired-request tombstone).
    #[must_use]
    pub fn tracked_tenant_len(&self) -> usize {
        let mut count = self.by_tenant.len();
        for tenant_id in self.retired_by_tenant.keys() {
            if !self.by_tenant.contains_key(tenant_id) {
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// Return the total retired-request tombstone slots currently reserved across all tracked
    /// tenants (`tracked_tenant_len() * limits().max_retired_per_tenant`).
    #[must_use]
    pub fn reserved_retired_capacity(&self) -> usize {
        self.tracked_tenant_len()
            .saturating_mul(self.limits.max_retired_per_tenant)
    }

    /// Return the highest trusted wall-clock timestamp observed by repository lifecycle, pruning,
    /// or tombstone reclamation operations.
    #[must_use]
    pub const fn last_trusted_now_secs(&self) -> Option<i64> {
        self.last_trusted_now_secs
    }

    /// Return the number of pruned request-identifier tombstones retained within `tenant_id`.
    #[must_use]
    pub fn tenant_retired_len(&self, tenant_id: &TenantId) -> usize {
        self.retired_by_tenant
            .get(tenant_id)
            .map_or(0, BTreeMap::len)
    }

    /// Return the number of pruned request-identifier tombstones retained for `(tenant_id, user_id)`.
    #[must_use]
    pub fn user_retired_len(&self, tenant_id: &TenantId, user_id: &PrincipalId) -> usize {
        self.retired_by_tenant.get(tenant_id).map_or(0, |retired| {
            retired
                .values()
                .filter(|entry| &entry.user_id == user_id)
                .count()
        })
    }

    /// Return the number of stored requests within `tenant_id`.
    #[must_use]
    pub fn tenant_len(&self, tenant_id: &TenantId) -> usize {
        self.by_tenant.get(tenant_id).map_or(0, BTreeMap::len)
    }

    /// Return the number of stored requests belonging to `(tenant_id, user_id)`.
    #[must_use]
    pub fn user_len(&self, tenant_id: &TenantId, user_id: &PrincipalId) -> usize {
        self.by_tenant.get(tenant_id).map_or(0, |partition| {
            partition
                .values()
                .filter(|request| request.user_id() == user_id)
                .count()
        })
    }

    fn check_trusted_now_not_rolled_back(&self, now: TrustedNow) -> Result<i64, SelfServiceError> {
        let now_secs = now.secs();
        if self
            .last_trusted_now_secs
            .is_some_and(|prev| now_secs < prev)
        {
            return Err(SelfServiceError::InvalidField {
                field: "repository.clock_rollback",
            });
        }
        Ok(now_secs)
    }

    fn reclaim_expired_for_tenant(&mut self, tenant_id: &TenantId, now_secs: i64) -> (usize, bool) {
        let Some(retired) = self.retired_by_tenant.get_mut(tenant_id) else {
            return (0, false);
        };
        let before = retired.len();
        retired.retain(|_, entry| entry.retire_until_secs > now_secs);
        let reclaimed = before.saturating_sub(retired.len());
        self.total_retired_count = self.total_retired_count.saturating_sub(reclaimed);
        if retired.is_empty() {
            let _ = self.retired_by_tenant.remove(tenant_id);
            (reclaimed, true)
        } else {
            (reclaimed, false)
        }
    }

    /// Insert a freshly submitted, unexpired [`PortalRequest`] into its owning tenant partition at
    /// trusted wall clock `now`.
    ///
    /// Enforces monotonic trusted-clock non-regression, fresh initial submission invariants
    /// (blocking insertion of mutated, in-flight, or cloned requests), non-future creation time
    /// (`request.created_at_secs() <= now.secs()`), strict request liveness
    /// (`now.secs() < request.expires_at_secs()`), rejection of active and unexpired retired
    /// request identifiers, tracked-tenant admission bounds (reserving each admitted tenant's
    /// per-tenant tombstone budget within `max_total_retired_request_ids`), per-user and
    /// per-tenant combined active+unexpired-tombstone reservation (`max_retired_per_user` and
    /// `max_retired_per_tenant` so one user's churn cannot exhaust the tenant tombstone budget and
    /// every admitted request can later be pruned without blocking), and global, per-tenant, and
    /// per-user active request capacity limits atomically before any mutation.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] if `now` rolls back below the repository's
    /// trusted monotonic clock floor, `request` is not in the untouched initial state produced by
    /// [`PortalRequest::submit`], or `request.created_at_secs() > now.secs()`,
    /// [`SelfServiceError::DeadlinePassed`] if `now.secs() >= request.expires_at_secs()`,
    /// [`SelfServiceError::DuplicateRequestId`] if `request_id` already exists or is covered by a
    /// retained tombstone that has not yet expired at `now`, or
    /// [`SelfServiceError::CapacityExceeded`] if tracked-tenant, per-user, per-tenant, combined
    /// retired-tombstone reservation, or global capacity limits would be exceeded.
    pub fn insert(
        &mut self,
        request: PortalRequest,
        now: TrustedNow,
    ) -> Result<(), SelfServiceError> {
        let now_secs = self.check_trusted_now_not_rolled_back(now)?;
        if !request.is_fresh_submission() {
            return Err(SelfServiceError::InvalidField {
                field: "repository.request_not_fresh",
            });
        }
        if request.created_at_secs() > now_secs {
            return Err(SelfServiceError::InvalidField {
                field: "request.created_at_secs",
            });
        }
        if now_secs >= request.expires_at_secs() {
            return Err(SelfServiceError::DeadlinePassed);
        }
        let tenant_id = request.tenant_id().clone();
        let request_id = request.request_id().to_owned();
        let mut reclaim_expired_tombstone = false;
        if let Some(entry) = self
            .retired_by_tenant
            .get(&tenant_id)
            .and_then(|retired| retired.get(&request_id))
        {
            // `request.created_at_secs() <= now_secs` is already enforced above, so
            // `request.created_at_secs() < entry.retire_until_secs` covers both an active
            // tombstone horizon (`now_secs < entry.retire_until_secs`) and any backdated
            // request created before the retired horizon elapsed.
            if request.created_at_secs() < entry.retire_until_secs {
                return Err(SelfServiceError::DuplicateRequestId { request_id });
            }
            reclaim_expired_tombstone = true;
        }
        let tenant_is_tracked = self.by_tenant.contains_key(&tenant_id)
            || self.retired_by_tenant.contains_key(&tenant_id);
        if !tenant_is_tracked && self.tracked_tenant_len() >= self.limits.max_tracked_tenants {
            return Err(SelfServiceError::CapacityExceeded {
                resource: "repository.tracked_tenants",
                limit: self.limits.max_tracked_tenants,
            });
        }
        if self.total_count >= self.limits.max_total_requests {
            return Err(SelfServiceError::CapacityExceeded {
                resource: "repository.total_requests",
                limit: self.limits.max_total_requests,
            });
        }
        let next_total =
            self.total_count
                .checked_add(1)
                .ok_or(SelfServiceError::CapacityExceeded {
                    resource: "repository.total_requests",
                    limit: self.limits.max_total_requests,
                })?;

        let (tenant_active, user_active) = if let Some(partition) = self.by_tenant.get(&tenant_id) {
            if partition.contains_key(&request_id) {
                return Err(SelfServiceError::DuplicateRequestId { request_id });
            }
            if partition.len() >= self.limits.max_requests_per_tenant {
                return Err(SelfServiceError::CapacityExceeded {
                    resource: "repository.tenant_requests",
                    limit: self.limits.max_requests_per_tenant,
                });
            }
            let user_requests = partition
                .values()
                .filter(|existing| existing.user_id() == request.user_id())
                .count();
            if user_requests >= self.limits.max_requests_per_user {
                return Err(SelfServiceError::CapacityExceeded {
                    resource: "repository.user_requests",
                    limit: self.limits.max_requests_per_user,
                });
            }
            (partition.len(), user_requests)
        } else {
            (0, 0)
        };

        let (unexpired_tenant_retired, unexpired_user_retired) = self
            .retired_by_tenant
            .get(&tenant_id)
            .map_or((0, 0), |retired| {
                let mut tenant_count: usize = 0;
                let mut user_count: usize = 0;
                for entry in retired.values() {
                    if entry.retire_until_secs > now_secs {
                        tenant_count = tenant_count.saturating_add(1);
                        if &entry.user_id == request.user_id() {
                            user_count = user_count.saturating_add(1);
                        }
                    }
                }
                (tenant_count, user_count)
            });
        if user_active.saturating_add(unexpired_user_retired) >= self.limits.max_retired_per_user {
            return Err(SelfServiceError::CapacityExceeded {
                resource: "repository.user_retired_request_ids",
                limit: self.limits.max_retired_per_user,
            });
        }
        if tenant_active.saturating_add(unexpired_tenant_retired)
            >= self.limits.max_retired_per_tenant
        {
            return Err(SelfServiceError::CapacityExceeded {
                resource: "repository.tenant_retired_request_ids",
                limit: self.limits.max_retired_per_tenant,
            });
        }

        if reclaim_expired_tombstone
            && let Some(retired) = self.retired_by_tenant.get_mut(&tenant_id)
            && retired.remove(&request_id).is_some()
        {
            self.total_retired_count = self.total_retired_count.saturating_sub(1);
            if retired.is_empty() {
                let _ = self.retired_by_tenant.remove(&tenant_id);
            }
        }

        let partition = self.by_tenant.entry(tenant_id).or_default();
        let _ = partition.insert(request_id, request);
        self.total_count = next_total;
        self.last_trusted_now_secs = Some(now_secs);
        Ok(())
    }

    /// Retrieve an immutable reference to a request within `tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::NotFound`] if the request does not exist in `tenant_id`, or
    /// [`SelfServiceError::OwnershipInvariantViolation`] if partition keys disagree with embedded
    /// ownership metadata.
    pub fn get(
        &self,
        tenant_id: &TenantId,
        request_id: &str,
    ) -> Result<&PortalRequest, SelfServiceError> {
        let request = self
            .by_tenant
            .get(tenant_id)
            .and_then(|partition| partition.get(request_id))
            .ok_or(SelfServiceError::NotFound)?;
        if request.tenant_id() != tenant_id || request.request_id() != request_id {
            return Err(SelfServiceError::OwnershipInvariantViolation);
        }
        Ok(request)
    }

    /// Transactionally update a request within `tenant_id` on a staged copy through a scoped
    /// [`PortalRequestTxn`], re-verifying immutable bindings and monotonic lifecycle invariants
    /// before committing.
    ///
    /// Callers receive [`PortalRequestTxn`] rather than `&mut PortalRequest`, preventing
    /// whole-value replacement (`*slot = ...`) or state rollback. If `update` returns an error or
    /// violates any ownership or monotonicity invariant, repository state remains unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::NotFound`] if the request does not exist in `tenant_id`,
    /// [`SelfServiceError::TenantMismatch`] if the staged request moved to another tenant,
    /// [`SelfServiceError::OwnershipInvariantViolation`] if immutable bindings or monotonic
    /// lifecycle invariants fail, or any error returned by `update`.
    pub fn update_request<T, F>(
        &mut self,
        tenant_id: &TenantId,
        request_id: &str,
        update: F,
    ) -> Result<T, SelfServiceError>
    where
        F: FnOnce(&mut PortalRequestTxn<'_>) -> Result<T, SelfServiceError>,
    {
        let existing = self.get(tenant_id, request_id)?;
        let mut staged = existing.clone();

        let (output, observed_now_secs) = {
            let mut txn = PortalRequestTxn {
                staged: &mut staged,
                clock_floor_secs: self.last_trusted_now_secs,
                max_observed_now_secs: None,
            };
            let output = update(&mut txn)?;
            (output, txn.max_observed_now_secs)
        };

        validate_staged_commit(existing, &staged, tenant_id, request_id)?;

        let slot = self
            .by_tenant
            .get_mut(tenant_id)
            .and_then(|partition| partition.get_mut(request_id))
            .ok_or(SelfServiceError::NotFound)?;
        *slot = staged;
        if let Some(observed_now) = observed_now_secs {
            self.last_trusted_now_secs = Some(
                self.last_trusted_now_secs
                    .map_or(observed_now, |prev| prev.max(observed_now)),
            );
        }
        Ok(output)
    }

    /// List read-only status views of requests belonging strictly to
    /// `(session.tenant_id, session.user_id)`.
    ///
    /// Results are ordered deterministically by `(created_at_secs, request_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError`] if `session` fails validation or partition ownership
    /// invariants are violated.
    pub fn list_for_user(
        &self,
        session: &SessionContext,
    ) -> Result<Vec<PortalRequestView>, SelfServiceError> {
        session.validate()?;
        let mut views = Vec::new();
        if let Some(partition) = self.by_tenant.get(&session.tenant_id) {
            for (stored_id, request) in partition {
                if request.tenant_id() != &session.tenant_id || request.request_id() != stored_id {
                    return Err(SelfServiceError::OwnershipInvariantViolation);
                }
                if request.user_id() == &session.user_id {
                    views.push(request.view());
                }
            }
        }
        views.sort_by(|left, right| {
            left.created_at_secs
                .cmp(&right.created_at_secs)
                .then_with(|| left.request_id.cmp(&right.request_id))
        });
        Ok(views)
    }

    /// List minimal pending approval summaries within `tenant_id` for an authorized independent
    /// tenant `approver`.
    ///
    /// Verifies that `approver` is uniquely enrolled in `authorized_signers` for
    /// [`SelfServiceSignerPurpose::IndependentTenantApprover`], excludes requests submitted by
    /// `approver` or already approved by `approver`, and omits requester/device/session metadata
    /// from the queue summary. Ordered deterministically by `(created_at_secs, request_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::UnauthorizedSigner`] if `approver` is not an authorized
    /// independent tenant approver for `tenant_id`, or
    /// [`SelfServiceError::OwnershipInvariantViolation`] if partition ownership invariants fail.
    pub fn list_pending_approvals(
        &self,
        tenant_id: &TenantId,
        approver: AuthenticatedCaller<'_>,
        authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
    ) -> Result<Vec<PendingApprovalSummary>, SelfServiceError> {
        let approver_id = approver.principal();
        let _ = lookup_authorized_signer(
            tenant_id,
            approver_id,
            SelfServiceSignerPurpose::IndependentTenantApprover,
            authorized_signers,
        )?;

        let mut summaries = Vec::new();
        if let Some(partition) = self.by_tenant.get(tenant_id) {
            for (stored_id, request) in partition {
                if request.tenant_id() != tenant_id || request.request_id() != stored_id {
                    return Err(SelfServiceError::OwnershipInvariantViolation);
                }
                let already_approved = request
                    .approvals()
                    .iter()
                    .any(|entry| entry.approver() == approver_id);
                if request.state() == PortalRequestState::AwaitingApproval
                    && request.user_id() != approver_id
                    && !already_approved
                {
                    let approvals_required = match request.approval_policy() {
                        ApprovalPolicy::AutoApproved => 0,
                        ApprovalPolicy::IndependentQuorum { required_approvers } => {
                            required_approvers
                        }
                    };
                    summaries.push(PendingApprovalSummary {
                        request_id: request.request_id().to_owned(),
                        tenant_id: request.tenant_id().clone(),
                        item_id: request.item_id().to_owned(),
                        item_revision: request.item_revision(),
                        entitlement_revision: request.entitlement_revision(),
                        context: request.context(),
                        runner_route: request.runner_route(),
                        recovery_class: request.recovery_class(),
                        requires_restart: request.requires_restart(),
                        approvals_recorded: request.approvals().len(),
                        approvals_required,
                        created_at_secs: request.created_at_secs(),
                        expires_at_secs: request.expires_at_secs(),
                    });
                }
            }
        }
        summaries.sort_by(|left, right| {
            left.created_at_secs
                .cmp(&right.created_at_secs)
                .then_with(|| left.request_id.cmp(&right.request_id))
        });
        Ok(summaries)
    }

    /// Expire all overdue pre-execution and `Downloading` requests in `tenant_id` at trusted wall
    /// clock `now`.
    ///
    /// A request is eligible for expiration when in `Requested`, `AwaitingApproval`, `Approved`,
    /// or `Scheduled` with `now.secs() >= expires_at_secs`, or when in `Downloading` with
    /// `now.secs() >= min(active_permit_expires_at_secs, expires_at_secs)`. Requests already in
    /// `Installing`, `RestartRequired`, or `Unknown` are left untouched for completion or
    /// [`Self::reconcile_abandoned_execution`].
    ///
    /// Verifies that `dispatch_authority` is uniquely enrolled in `authorized_signers` for
    /// [`SelfServiceSignerPurpose::ExecutionDispatchAuthority`] within `tenant_id`, rejects
    /// trusted-clock rollback before any mutation, and checks partition ownership invariants
    /// across the entire tenant partition fail-closed before committing any transition.
    ///
    /// Per-request transition errors (such as a timestamp regression on an individual record) are
    /// isolated in [`BatchRecoveryReport::failures`] so one non-recoverable request cannot block
    /// expiration and subsequent quota pruning of healthy requests in the same tenant.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::UnauthorizedSigner`] if `dispatch_authority` is unauthorized,
    /// [`SelfServiceError::InvalidField`] (`repository.clock_rollback`) if `now` rolls back below
    /// the last observed trusted timestamp, or [`SelfServiceError::OwnershipInvariantViolation`]
    /// if partition ownership invariants fail.
    pub fn expire_overdue(
        &mut self,
        tenant_id: &TenantId,
        dispatch_authority: AuthenticatedCaller<'_>,
        now: TrustedNow,
        authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
    ) -> Result<BatchRecoveryReport, SelfServiceError> {
        let _ = lookup_authorized_signer(
            tenant_id,
            dispatch_authority.principal(),
            SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            authorized_signers,
        )?;
        let now_secs = self.check_trusted_now_not_rolled_back(now)?;
        let Some(partition) = self.by_tenant.get(tenant_id) else {
            self.last_trusted_now_secs = Some(now_secs);
            return Ok(BatchRecoveryReport::default());
        };
        for (stored_id, request) in partition {
            if request.tenant_id() != tenant_id || request.request_id() != stored_id {
                return Err(SelfServiceError::OwnershipInvariantViolation);
            }
        }
        let mut staged_updates = Vec::new();
        let mut failures = Vec::new();
        for (stored_id, request) in partition {
            let expirable = matches!(
                request.state(),
                PortalRequestState::Requested
                    | PortalRequestState::AwaitingApproval
                    | PortalRequestState::Approved
                    | PortalRequestState::Scheduled
                    | PortalRequestState::Downloading
            );
            if expirable && now_secs >= request.effective_expire_at_secs() {
                let mut staged = request.clone();
                match staged
                    .expire(dispatch_authority, now, authorized_signers)
                    .and_then(|()| validate_staged_commit(request, &staged, tenant_id, stored_id))
                {
                    Ok(()) => staged_updates.push((stored_id.clone(), staged)),
                    Err(error) => failures.push(BatchRecoveryFailure {
                        request_id: stored_id.clone(),
                        error,
                    }),
                }
            }
        }
        let mut transitioned_request_ids = Vec::with_capacity(staged_updates.len());
        if let Some(partition_mut) = self.by_tenant.get_mut(tenant_id) {
            for (request_id, staged) in staged_updates {
                transitioned_request_ids.push(request_id.clone());
                let _ = partition_mut.insert(request_id, staged);
            }
        }
        self.last_trusted_now_secs = Some(now_secs);
        Ok(BatchRecoveryReport {
            transitioned_request_ids,
            failures,
        })
    }

    /// Reconcile stale in-flight or uncertain execution requests in `tenant_id` (`Downloading`,
    /// `Installing`, `RestartRequired`, or `Unknown` with `updated_at_secs <= stale_before_secs`)
    /// into [`PortalRequestState::Failed`] at trusted wall clock `now` so abandoned executions
    /// cannot permanently pin per-user, per-tenant, or global retained-request quotas and can
    /// subsequently be reclaimed via [`PortalRequestRepository::prune_terminal_before`].
    ///
    /// Verifies that `dispatch_authority` is uniquely enrolled in `authorized_signers` for
    /// [`SelfServiceSignerPurpose::ExecutionDispatchAuthority`] within `tenant_id`, rejects
    /// trusted-clock rollback before any mutation, and checks partition ownership invariants
    /// across the entire tenant partition fail-closed before committing any transition.
    /// Per-request transition errors are isolated in [`BatchRecoveryReport::failures`] so one
    /// non-recoverable request cannot block recovery of healthy stale requests in the same tenant.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::UnauthorizedSigner`] if `dispatch_authority` is unauthorized,
    /// [`SelfServiceError::InvalidField`] if `now` rolls back below the last observed trusted
    /// timestamp or `stale_before_secs > now.secs()`, or
    /// [`SelfServiceError::OwnershipInvariantViolation`] if partition ownership invariants fail.
    pub fn reconcile_abandoned_execution(
        &mut self,
        tenant_id: &TenantId,
        dispatch_authority: AuthenticatedCaller<'_>,
        stale_before_secs: i64,
        now: TrustedNow,
        authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
    ) -> Result<BatchRecoveryReport, SelfServiceError> {
        let _ = lookup_authorized_signer(
            tenant_id,
            dispatch_authority.principal(),
            SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            authorized_signers,
        )?;
        let now_secs = self.check_trusted_now_not_rolled_back(now)?;
        if stale_before_secs > now_secs {
            return Err(SelfServiceError::InvalidField {
                field: "repository.stale_before_secs",
            });
        }
        let Some(partition) = self.by_tenant.get(tenant_id) else {
            self.last_trusted_now_secs = Some(now_secs);
            return Ok(BatchRecoveryReport::default());
        };
        for (stored_id, request) in partition {
            if request.tenant_id() != tenant_id || request.request_id() != stored_id {
                return Err(SelfServiceError::OwnershipInvariantViolation);
            }
        }
        let authority = ExecutionActionAuthority::DispatchAuthority {
            caller: dispatch_authority,
            authorized_signers,
        };
        let mut staged_updates = Vec::new();
        let mut failures = Vec::new();
        for (stored_id, request) in partition {
            let in_flight = matches!(
                request.state(),
                PortalRequestState::Downloading
                    | PortalRequestState::Installing
                    | PortalRequestState::RestartRequired
                    | PortalRequestState::Unknown
            );
            if in_flight && request.updated_at_secs() <= stale_before_secs {
                let mut staged = request.clone();
                match staged
                    .fail(authority, None, now)
                    .and_then(|()| validate_staged_commit(request, &staged, tenant_id, stored_id))
                {
                    Ok(()) => staged_updates.push((stored_id.clone(), staged)),
                    Err(error) => failures.push(BatchRecoveryFailure {
                        request_id: stored_id.clone(),
                        error,
                    }),
                }
            }
        }
        let mut transitioned_request_ids = Vec::with_capacity(staged_updates.len());
        if let Some(partition_mut) = self.by_tenant.get_mut(tenant_id) {
            for (request_id, staged) in staged_updates {
                transitioned_request_ids.push(request_id.clone());
                let _ = partition_mut.insert(request_id, staged);
            }
        }
        self.last_trusted_now_secs = Some(now_secs);
        Ok(BatchRecoveryReport {
            transitioned_request_ids,
            failures,
        })
    }

    /// Prune terminal requests in `tenant_id` whose final update occurred at or before
    /// `updated_before_secs`, evaluated against trusted current wall-clock time `now`, reclaiming
    /// per-user, per-tenant, and global request capacity while returning immutable
    /// [`PrunedRequestReceipt`] audit records.
    ///
    /// Separates the caller-supplied pruning cutoff (`updated_before_secs`) from trusted current
    /// time (`now`): rejects clock rollback (`now.secs() < last_trusted_now_secs`) and future
    /// cutoffs (`updated_before_secs > now.secs()`), and reclaims expired per-tenant tombstones
    /// strictly when `retire_until_secs <= now.secs()` using the shared trusted-time expiry logic.
    ///
    /// Capacity ceilings (`max_retired_per_tenant` and `max_total_retired_request_ids`) and
    /// ownership invariants are validated atomically before any mutation: on error, active
    /// requests, retained tombstones, and the trusted clock floor remain unchanged. When more
    /// eligible terminal requests exist than the tenant's remaining tombstone budget, prunes
    /// deterministically in `(updated_at_secs, request_id)` order up to remaining capacity.
    ///
    /// Verifies that `dispatch_authority` is uniquely enrolled in `authorized_signers` for
    /// [`SelfServiceSignerPurpose::ExecutionDispatchAuthority`] within `tenant_id` before
    /// inspecting or mutating the tenant partition. Non-terminal requests are never pruned.
    /// Receipts are ordered deterministically by `(updated_at_secs, request_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::UnauthorizedSigner`] if `dispatch_authority` is unauthorized,
    /// [`SelfServiceError::InvalidField`] if `now` rolls back below the last observed trusted
    /// timestamp or `updated_before_secs > now.secs()`,
    /// [`SelfServiceError::OwnershipInvariantViolation`] if partition ownership invariants fail,
    /// [`SelfServiceError::CapacityExceeded`] if eligible terminal requests exist while
    /// `tenant_id` (or repository-wide retired capacity) has zero remaining unexpired tombstone
    /// slots, or [`SelfServiceError`] if canonical digest calculation fails for any selected
    /// record; on error, repository state is completely unchanged.
    pub fn prune_terminal_before(
        &mut self,
        tenant_id: &TenantId,
        dispatch_authority: AuthenticatedCaller<'_>,
        updated_before_secs: i64,
        now: TrustedNow,
        authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
    ) -> Result<Vec<PrunedRequestReceipt>, SelfServiceError> {
        let _ = lookup_authorized_signer(
            tenant_id,
            dispatch_authority.principal(),
            SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            authorized_signers,
        )?;
        let now_secs = self.check_trusted_now_not_rolled_back(now)?;
        if updated_before_secs > now_secs {
            return Err(SelfServiceError::InvalidField {
                field: "repository.prune_cutoff_in_future",
            });
        }

        if let Some(partition) = self.by_tenant.get(tenant_id) {
            for (request_id, request) in partition {
                if request.tenant_id() != tenant_id || request.request_id() != request_id {
                    return Err(SelfServiceError::OwnershipInvariantViolation);
                }
            }
        }

        let (existing_tenant_retired, expired_tenant_retired, mut surviving_user_retired) = self
            .retired_by_tenant
            .get(tenant_id)
            .map_or((0, 0, BTreeMap::new()), |map| {
                let mut expired: usize = 0;
                let mut per_user: BTreeMap<PrincipalId, usize> = BTreeMap::new();
                for entry in map.values() {
                    if entry.retire_until_secs <= now_secs {
                        expired = expired.saturating_add(1);
                    } else {
                        let count = per_user.entry(entry.user_id.clone()).or_insert(0);
                        *count = count.saturating_add(1);
                    }
                }
                (map.len(), expired, per_user)
            });
        let surviving_tenant_retired =
            existing_tenant_retired.saturating_sub(expired_tenant_retired);

        let mut raw_candidates: Vec<(i64, String, PrincipalId, i64)> = Vec::new();
        if let Some(partition) = self.by_tenant.get(tenant_id) {
            for (request_id, request) in partition {
                if request.state().is_terminal() && request.updated_at_secs() <= updated_before_secs
                {
                    let retire_until_secs =
                        request.expires_at_secs().max(request.updated_at_secs());
                    raw_candidates.push((
                        request.updated_at_secs(),
                        request_id.clone(),
                        request.user_id().clone(),
                        retire_until_secs,
                    ));
                }
            }
        }

        if raw_candidates.is_empty() {
            let _ = self.reclaim_expired_for_tenant(tenant_id, now_secs);
            self.last_trusted_now_secs = Some(now_secs);
            return Ok(Vec::new());
        }

        raw_candidates
            .sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));

        let mut candidates: Vec<(i64, String, PrincipalId, i64)> =
            Vec::with_capacity(raw_candidates.len());
        for candidate in raw_candidates {
            let user_count = surviving_user_retired
                .entry(candidate.2.clone())
                .or_insert(0);
            if *user_count < self.limits.max_retired_per_user {
                *user_count = user_count.saturating_add(1);
                candidates.push(candidate);
            }
        }
        if candidates.is_empty() {
            return Err(SelfServiceError::CapacityExceeded {
                resource: "repository.user_retired_request_ids",
                limit: self.limits.max_retired_per_user,
            });
        }

        let remaining_tenant_capacity = self
            .limits
            .max_retired_per_tenant
            .saturating_sub(surviving_tenant_retired);
        if remaining_tenant_capacity == 0 {
            return Err(SelfServiceError::CapacityExceeded {
                resource: "repository.tenant_retired_request_ids",
                limit: self.limits.max_retired_per_tenant,
            });
        }

        let total_retired_after_reclaim = self
            .total_retired_count
            .saturating_sub(expired_tenant_retired);
        let remaining_global_capacity = self
            .limits
            .max_total_retired_request_ids
            .saturating_sub(total_retired_after_reclaim);
        if remaining_global_capacity == 0 {
            return Err(SelfServiceError::CapacityExceeded {
                resource: "repository.total_retired_request_ids",
                limit: self.limits.max_total_retired_request_ids,
            });
        }
        candidates.truncate(remaining_tenant_capacity.min(remaining_global_capacity));

        if self
            .retired_by_tenant
            .get(tenant_id)
            .is_some_and(|retired| {
                candidates
                    .iter()
                    .any(|(_, id, _, _)| retired.contains_key(id.as_str()))
            })
        {
            return Err(SelfServiceError::OwnershipInvariantViolation);
        }

        let Some(partition) = self.by_tenant.get(tenant_id) else {
            return Err(SelfServiceError::OwnershipInvariantViolation);
        };
        let mut receipts = Vec::with_capacity(candidates.len());
        for (_, request_id, _, _) in &candidates {
            let request = partition
                .get(request_id)
                .ok_or(SelfServiceError::OwnershipInvariantViolation)?;
            let final_digest = request.canonical_digest()?;
            receipts.push(PrunedRequestReceipt {
                tenant_id: request.tenant_id().clone(),
                request_id: request.request_id().to_owned(),
                user_id: request.user_id().clone(),
                item_id: request.item_id().to_owned(),
                terminal_state: request.state(),
                updated_at_secs: request.updated_at_secs(),
                final_digest,
            });
        }

        let pruned_count = candidates.len();
        let next_total = self
            .total_count
            .checked_sub(pruned_count)
            .ok_or(SelfServiceError::OwnershipInvariantViolation)?;
        let next_total_retired = total_retired_after_reclaim
            .checked_add(pruned_count)
            .ok_or(SelfServiceError::CapacityExceeded {
                resource: "repository.total_retired_request_ids",
                limit: self.limits.max_total_retired_request_ids,
            })?;

        let _ = self.reclaim_expired_for_tenant(tenant_id, now_secs);
        if let Some(partition_mut) = self.by_tenant.get_mut(tenant_id) {
            for (_, request_id, _, _) in &candidates {
                let _ = partition_mut.remove(request_id);
            }
            if partition_mut.is_empty() {
                let _ = self.by_tenant.remove(tenant_id);
            }
        }
        let retired_map = self.retired_by_tenant.entry(tenant_id.clone()).or_default();
        for (_, request_id, user_id, retire_until_secs) in candidates {
            let _ = retired_map.insert(
                request_id,
                RetiredRequestEntry {
                    user_id,
                    retire_until_secs,
                },
            );
        }
        self.total_count = next_total;
        self.total_retired_count = next_total_retired;
        self.last_trusted_now_secs = Some(now_secs);

        Ok(receipts)
    }

    /// Reclaim expired retired-request tombstones (`retire_until_secs <= now.secs()`) across one
    /// or more tenants using trusted monotonic wall-clock time `now`.
    ///
    /// Shares the exact expiry predicate with [`Self::prune_terminal_before`], keeps all unexpired
    /// tombstones and all active requests completely intact, removes vacated tenant tombstone
    /// partitions to free tracked-tenant capacity, and rejects clock rollback atomically before
    /// any state mutation.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::UnauthorizedSigner`] if per-tenant dispatch authorization fails
    /// for any requested tenant, [`SelfServiceError::InvalidField`] if `tenants` is empty or `now`
    /// rolls back below the last observed trusted timestamp; on error, repository state is
    /// completely unchanged.
    pub fn reclaim_expired_tombstones(
        &mut self,
        authority: TombstoneReclamationAuthority<'_>,
        now: TrustedNow,
    ) -> Result<ReclaimedTombstonesReport, SelfServiceError> {
        let target_tenants: Vec<TenantId> = match authority {
            TombstoneReclamationAuthority::RepositoryMaintenance(_caller) => {
                self.retired_by_tenant.keys().cloned().collect()
            }
            TombstoneReclamationAuthority::TenantDispatch {
                caller,
                tenants,
                authorized_signers,
            } => {
                if tenants.is_empty() {
                    return Err(SelfServiceError::InvalidField {
                        field: "reclaim.tenants",
                    });
                }
                let mut unique = BTreeSet::new();
                for tenant_id in tenants {
                    let _ = lookup_authorized_signer(
                        tenant_id,
                        caller.principal(),
                        SelfServiceSignerPurpose::ExecutionDispatchAuthority,
                        authorized_signers,
                    )?;
                    let _ = unique.insert(tenant_id.clone());
                }
                unique.into_iter().collect()
            }
        };

        let now_secs = self.check_trusted_now_not_rolled_back(now)?;
        let mut reclaimed_tombstones: usize = 0;
        let mut reclaimed_retired_partitions: usize = 0;
        for tenant_id in &target_tenants {
            let (removed, partition_vacated) = self.reclaim_expired_for_tenant(tenant_id, now_secs);
            reclaimed_tombstones = reclaimed_tombstones.saturating_add(removed);
            if partition_vacated {
                reclaimed_retired_partitions = reclaimed_retired_partitions.saturating_add(1);
            }
        }
        self.last_trusted_now_secs = Some(now_secs);
        Ok(ReclaimedTombstonesReport {
            reclaimed_tombstones,
            reclaimed_retired_partitions,
        })
    }
}

#[cfg(test)]
mod tests {
    use alloc::borrow::ToOwned;
    use alloc::boxed::Box;
    use alloc::format;
    use alloc::vec;
    use std::collections::BTreeSet;

    use munio_contracts::digest::Sha256Digest;
    use munio_crypto::verify::TrustedComponentKey;

    use crate::model::{
        Assignment, AssignmentIntent, CatalogItem, HostClass, ScheduleWindow, TargetKind,
    };

    use super::*;

    type UnitResult = Result<(), Box<dyn std::error::Error>>;

    struct RepoUnitClock(i64);

    impl crate::crypto::TrustedTimeSource for RepoUnitClock {
        fn now_secs(&self) -> Result<i64, SelfServiceError> {
            Ok(self.0)
        }
    }

    fn repo_now(secs: i64) -> Result<TrustedNow, SelfServiceError> {
        TrustedNow::sample(&RepoUnitClock(secs))
    }

    fn build_request(
        tenant_id: TenantId,
        user_id: PrincipalId,
        request_id: &str,
    ) -> Result<PortalRequest, Box<dyn std::error::Error>> {
        let session = SessionContext {
            tenant_id: tenant_id.clone(),
            user_id: user_id.clone(),
            device_id: "dev-unit".to_owned(),
            session_id: "sess-unit".to_owned(),
            host_class: HostClass::SingleUserWorkstation,
            user_groups: BTreeSet::new(),
            dynamic_tags: BTreeSet::new(),
            directory_authenticated: true,
            claims_directory_local_admin: false,
        };
        let mut supported_contexts = BTreeSet::new();
        let _ = supported_contexts.insert(ExecutionContext::User);
        let mut supported_host_classes = BTreeSet::new();
        let _ = supported_host_classes.insert(HostClass::SingleUserWorkstation);
        let item = CatalogItem {
            tenant_id: tenant_id.clone(),
            item_id: "app-unit".to_owned(),
            revision: 1,
            title: "Unit App".to_owned(),
            content_digest: Sha256Digest::from_bytes([0x44; 32]),
            supported_contexts,
            supported_host_classes,
            requires_restart: false,
            requires_directory_auth: false,
            recovery_class: RecoveryClass::TestedReversal,
            active: true,
        };
        let asgn = Assignment {
            assignment_id: "asgn-unit".to_owned(),
            tenant_id,
            item_id: "app-unit".to_owned(),
            target: TargetKind::User(user_id),
            intent: AssignmentIntent::Available,
            context: ExecutionContext::User,
            approval_policy: ApprovalPolicy::IndependentQuorum {
                required_approvers: 1,
            },
            schedule: ScheduleWindow::default(),
            precedence: 10,
            entitlement_revision: 1,
            active: true,
        };
        Ok(PortalRequest::submit(
            request_id.to_owned(),
            &session,
            &item,
            &[asgn],
            repo_now(1_000)?,
            600,
        )?)
    }

    #[test]
    fn defense_in_depth_detects_corrupted_partition_ownership() -> UnitResult {
        let tenant_a = TenantId::from_bytes([0x11; 16]);
        let tenant_b = TenantId::from_bytes([0x22; 16]);
        let alice = PrincipalId::parse("alice")?;
        let approver = PrincipalId::parse("approver-1")?;
        let dispatcher = PrincipalId::parse("svc-dispatch")?;
        let keys = [TrustedComponentKey {
            algorithm: "ed25519".to_owned(),
            key_id: "k1".to_owned(),
            public_key: vec![0xAA; 32],
        }];
        let signers = [
            AuthorizedSelfServiceSigner {
                tenant_id: &tenant_a,
                principal_id: &approver,
                purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
                device_id: None,
                trusted_keys: &keys,
            },
            AuthorizedSelfServiceSigner {
                tenant_id: &tenant_a,
                principal_id: &dispatcher,
                purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
                device_id: None,
                trusted_keys: &keys,
            },
        ];
        let session_a = SessionContext {
            tenant_id: tenant_a.clone(),
            user_id: alice.clone(),
            device_id: "dev-unit".to_owned(),
            session_id: "sess-unit".to_owned(),
            host_class: HostClass::SingleUserWorkstation,
            user_groups: BTreeSet::new(),
            dynamic_tags: BTreeSet::new(),
            directory_authenticated: true,
            claims_directory_local_admin: false,
        };

        // Case 1: tenant mismatch inside tenant_a's partition (request_id matches).
        let req_foreign_tenant = build_request(tenant_b, alice.clone(), "req-corrupt")?;
        let mut repo_bad_tenant = PortalRequestRepository::new();
        let _ = repo_bad_tenant
            .by_tenant
            .entry(tenant_a.clone())
            .or_default()
            .insert("req-corrupt".to_owned(), req_foreign_tenant);
        repo_bad_tenant.total_count = 1;
        assert_eq!(
            repo_bad_tenant.get(&tenant_a, "req-corrupt"),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );
        assert_eq!(
            repo_bad_tenant.list_for_user(&session_a),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );
        struct UnitTransportAuth;
        impl crate::crypto::TransportAuthenticator for UnitTransportAuth {
            type Proof = PrincipalId;
            fn authenticate<'a>(
                &self,
                proof: &'a Self::Proof,
            ) -> Result<&'a PrincipalId, SelfServiceError> {
                Ok(proof)
            }
        }
        let approver_caller = AuthenticatedCaller::authenticate(&UnitTransportAuth, &approver)?;
        let dispatcher_caller = AuthenticatedCaller::authenticate(&UnitTransportAuth, &dispatcher)?;
        let now_2000 = repo_now(2_000)?;
        assert_eq!(
            repo_bad_tenant.list_pending_approvals(&tenant_a, approver_caller, &signers),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );
        assert_eq!(
            repo_bad_tenant.expire_overdue(&tenant_a, dispatcher_caller, now_2000, &signers),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );
        assert_eq!(
            repo_bad_tenant.reconcile_abandoned_execution(
                &tenant_a,
                dispatcher_caller,
                1_500,
                now_2000,
                &signers,
            ),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );
        assert_eq!(
            repo_bad_tenant.prune_terminal_before(
                &tenant_a,
                dispatcher_caller,
                2_000,
                now_2000,
                &signers,
            ),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );

        // Case 2: request_id mismatch inside tenant_a's partition (tenant_id matches).
        let req_wrong_id = build_request(tenant_a.clone(), alice, "req-actual-id")?;
        let mut repo_bad_id = PortalRequestRepository::new();
        let _ = repo_bad_id
            .by_tenant
            .entry(tenant_a.clone())
            .or_default()
            .insert("req-stored-key".to_owned(), req_wrong_id);
        repo_bad_id.total_count = 1;
        assert_eq!(
            repo_bad_id.get(&tenant_a, "req-stored-key"),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );
        assert_eq!(
            repo_bad_id.list_for_user(&session_a),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );
        assert_eq!(
            repo_bad_id.list_pending_approvals(&tenant_a, approver_caller, &signers),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );
        assert_eq!(
            repo_bad_id.expire_overdue(&tenant_a, dispatcher_caller, now_2000, &signers),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );
        assert_eq!(
            repo_bad_id.reconcile_abandoned_execution(
                &tenant_a,
                dispatcher_caller,
                1_500,
                now_2000,
                &signers,
            ),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );
        assert_eq!(
            repo_bad_id.prune_terminal_before(
                &tenant_a,
                dispatcher_caller,
                2_000,
                now_2000,
                &signers,
            ),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );

        Ok(())
    }

    #[test]
    fn validate_staged_commit_rejects_rebinding_and_monotonicity_rollbacks() -> UnitResult {
        use munio_crypto::digest::{try_sha256, try_sha512};
        use munio_crypto::registry::{CryptoProfile, SignatureDomain, SignatureSuite};
        use munio_crypto::roles::SignatureVerifier;
        use munio_crypto::verify::{CoSignatureEnvelope, ComponentSignature};

        use crate::request::{ApprovalAuthority, encode_approval_attestation_payload};

        struct AcceptAllVerifier;

        impl SignatureVerifier for AcceptAllVerifier {
            fn verify_component(
                &self,
                _algorithm: &str,
                _public_key: &[u8],
                _message: &[u8],
                _context: Option<&[u8]>,
                _signature: &[u8],
            ) -> bool {
                true
            }
        }

        let tenant_a = TenantId::from_bytes([0x31; 16]);
        let tenant_b = TenantId::from_bytes([0x32; 16]);
        let alice = PrincipalId::parse("alice")?;
        let bob = PrincipalId::parse("bob")?;
        let approver1 = PrincipalId::parse("approver-1")?;
        let approver2 = PrincipalId::parse("approver-2")?;
        let dispatcher = PrincipalId::parse("svc-dispatch")?;
        let runner = PrincipalId::parse("svc-runner")?;

        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let keys: Vec<TrustedComponentKey> = suite
            .component_algorithms()
            .iter()
            .enumerate()
            .map(|(idx, alg)| TrustedComponentKey {
                algorithm: (*alg).to_owned(),
                key_id: format!("k-{idx}"),
                public_key: vec![0xA0_u8.wrapping_add(u8::try_from(idx).unwrap_or(0)); 32],
            })
            .collect();
        let signers = [
            AuthorizedSelfServiceSigner {
                tenant_id: &tenant_a,
                principal_id: &approver1,
                purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
                device_id: None,
                trusted_keys: &keys,
            },
            AuthorizedSelfServiceSigner {
                tenant_id: &tenant_a,
                principal_id: &approver2,
                purpose: SelfServiceSignerPurpose::IndependentTenantApprover,
                device_id: None,
                trusted_keys: &keys,
            },
            AuthorizedSelfServiceSigner {
                tenant_id: &tenant_a,
                principal_id: &dispatcher,
                purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
                device_id: None,
                trusted_keys: &keys,
            },
            AuthorizedSelfServiceSigner {
                tenant_id: &tenant_a,
                principal_id: &runner,
                purpose: SelfServiceSignerPurpose::ExecutionCompletionReporter,
                device_id: Some("dev-unit"),
                trusted_keys: &keys,
            },
        ];
        let verifier = AcceptAllVerifier;
        let crypto = SelfServiceCryptoContext {
            profile: CryptoProfile::HybridDefenseInDepth,
            expected_suite: suite,
            profile_epoch: 0,
            selection: None,
            exception: None,
            expected_trust_root: None,
            observed_assurance_label: None,
            verifier: &verifier,
        };

        let make_envelope = |domain: SignatureDomain,
                             payload: Vec<u8>|
         -> Result<CoSignatureEnvelope, Box<dyn std::error::Error>> {
            Ok(CoSignatureEnvelope {
                domain,
                suite,
                subject_sha256: try_sha256(&payload)?,
                subject_sha512: try_sha512(&payload)?,
                canonical_subject: payload,
                components: keys
                    .iter()
                    .map(|key| ComponentSignature {
                        algorithm: key.algorithm.clone(),
                        key_id: key.key_id.clone(),
                        signature: vec![0x55; 64],
                    })
                    .collect(),
            })
        };

        let make_session = |tenant: TenantId, user: PrincipalId, dev: &str| SessionContext {
            tenant_id: tenant,
            user_id: user,
            device_id: dev.to_owned(),
            session_id: "sess-unit".to_owned(),
            host_class: HostClass::SingleUserWorkstation,
            user_groups: BTreeSet::new(),
            dynamic_tags: BTreeSet::new(),
            directory_authenticated: true,
            claims_directory_local_admin: false,
        };
        let mut supported_contexts = BTreeSet::new();
        let _ = supported_contexts.insert(ExecutionContext::User);
        let mut supported_host_classes = BTreeSet::new();
        let _ = supported_host_classes.insert(HostClass::SingleUserWorkstation);
        let make_item = |tenant: TenantId, item_id: &str| CatalogItem {
            tenant_id: tenant,
            item_id: item_id.to_owned(),
            revision: 1,
            title: "Unit App".to_owned(),
            content_digest: Sha256Digest::from_bytes([0x44; 32]),
            supported_contexts: supported_contexts.clone(),
            supported_host_classes: supported_host_classes.clone(),
            requires_restart: false,
            requires_directory_auth: false,
            recovery_class: RecoveryClass::TestedReversal,
            active: true,
        };
        let make_asgn =
            |tenant: TenantId, user: PrincipalId, item_id: &str, req_approvers: usize| Assignment {
                assignment_id: "asgn-unit".to_owned(),
                tenant_id: tenant,
                item_id: item_id.to_owned(),
                target: TargetKind::User(user),
                intent: AssignmentIntent::Available,
                context: ExecutionContext::User,
                approval_policy: ApprovalPolicy::IndependentQuorum {
                    required_approvers: req_approvers,
                },
                schedule: ScheduleWindow::default(),
                precedence: 10,
                entitlement_revision: 1,
                active: true,
            };

        let sess_a = make_session(tenant_a.clone(), alice.clone(), "dev-unit");
        let item_a = make_item(tenant_a.clone(), "app-unit");
        let asgn_a = make_asgn(tenant_a.clone(), alice.clone(), "app-unit", 2);

        let base = PortalRequest::submit(
            "req-1".to_owned(),
            &sess_a,
            &item_a,
            std::slice::from_ref(&asgn_a),
            repo_now(1_000)?,
            600,
        )?;
        // No-op commit succeeds.
        validate_staged_commit(&base, &base, &tenant_a, "req-1")?;

        // 1. Cross-tenant swap fails with TenantMismatch.
        let other_tenant = build_request(tenant_b, alice.clone(), "req-1")?;
        assert_eq!(
            validate_staged_commit(&base, &other_tenant, &tenant_a, "req-1"),
            Err(SelfServiceError::TenantMismatch)
        );

        // 2. Request-ID swap and user-ID swap fail with OwnershipInvariantViolation.
        let other_id = build_request(tenant_a.clone(), alice.clone(), "req-2")?;
        assert_eq!(
            validate_staged_commit(&base, &other_id, &tenant_a, "req-1"),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );
        let other_user = build_request(tenant_a.clone(), bob, "req-1")?;
        assert_eq!(
            validate_staged_commit(&base, &other_user, &tenant_a, "req-1"),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );

        // 3. Same (tenant_id, request_id, user_id) rebinding to another device or item fails.
        let rebound_dev_session = make_session(tenant_a.clone(), alice.clone(), "dev-other");
        let rebound_dev = PortalRequest::submit(
            "req-1".to_owned(),
            &rebound_dev_session,
            &item_a,
            std::slice::from_ref(&asgn_a),
            repo_now(1_000)?,
            600,
        )?;
        assert_eq!(
            validate_staged_commit(&base, &rebound_dev, &tenant_a, "req-1"),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );

        let rebound_item = make_item(tenant_a.clone(), "app-other");
        let rebound_asgn = make_asgn(tenant_a.clone(), alice.clone(), "app-other", 2);
        let rebound_catalog = PortalRequest::submit(
            "req-1".to_owned(),
            &sess_a,
            &rebound_item,
            std::slice::from_ref(&rebound_asgn),
            repo_now(1_000)?,
            600,
        )?;
        assert_eq!(
            validate_staged_commit(&base, &rebound_catalog, &tenant_a, "req-1"),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );

        // 4. Stale rollback after routing, sub-quorum approval, pruning, cancellation, and permit
        //    consumption all fail closed.
        struct UnitTransportAuth;
        impl crate::crypto::TransportAuthenticator for UnitTransportAuth {
            type Proof = PrincipalId;
            fn authenticate<'a>(
                &self,
                proof: &'a Self::Proof,
            ) -> Result<&'a PrincipalId, SelfServiceError> {
                Ok(proof)
            }
        }
        let dispatch_caller = AuthenticatedCaller::authenticate(&UnitTransportAuth, &dispatcher)?;
        let runner_caller = AuthenticatedCaller::authenticate(&UnitTransportAuth, &runner)?;

        let mut awaiting = base.clone();
        let _ = awaiting.route_approval(dispatch_caller, repo_now(1_010)?, &signers)?;
        // Rolling back awaiting -> base regresses updated_at_secs and transitions prefix.
        assert_eq!(
            validate_staged_commit(&awaiting, &base, &tenant_a, "req-1"),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );

        // Sub-quorum approval (state remains AwaitingApproval, approvals grows 0 -> 1).
        let binding = awaiting.immutable_binding_digest()?;
        let ev1 = Sha256Digest::from_bytes([0x51; 32]);
        let payload1 = encode_approval_attestation_payload(
            &tenant_a,
            "req-1",
            "app-unit",
            1,
            1,
            binding,
            &approver1,
            ApprovalAuthority::IndependentTenantApprover,
            1_010,
            ev1,
        )?;
        let mut with_one_approval = awaiting.clone();
        let _ = with_one_approval.record_approval(
            ApprovalSubmission {
                tenant_id: tenant_a.clone(),
                request_id: "req-1".to_owned(),
                item_id: "app-unit".to_owned(),
                item_revision: 1,
                entitlement_revision: 1,
                request_binding_digest: binding,
                approver: approver1.clone(),
                authority: ApprovalAuthority::IndependentTenantApprover,
                approved_at_secs: 1_010,
                evidence_digest: ev1,
                signature_envelope: make_envelope(
                    SelfServiceSignerPurpose::IndependentTenantApprover.signature_domain(),
                    payload1,
                )?,
            },
            &sess_a,
            &item_a,
            std::slice::from_ref(&asgn_a),
            repo_now(1_010)?,
            &crypto,
            &signers,
        )?;
        // Same timestamp (1_010), same transitions prefix, but dropping approvals fails.
        assert_eq!(
            validate_staged_commit(&with_one_approval, &awaiting, &tenant_a, "req-1"),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );

        // Pruning revoked approval advances approval_pruning_events; rolling back to pre-prune fails.
        let signers_without_approver1 = &signers[1..];
        let mut after_prune = with_one_approval.clone();
        let pruned = after_prune.prune_revoked_approvals(
            dispatch_caller,
            repo_now(1_010)?,
            &crypto,
            signers_without_approver1,
        )?;
        assert_eq!(pruned, vec![approver1.clone()]);
        validate_staged_commit(&with_one_approval, &after_prune, &tenant_a, "req-1")?;
        assert_eq!(
            validate_staged_commit(&after_prune, &with_one_approval, &tenant_a, "req-1"),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );
        // Isolated approval_pruning_seq and approval_pruning_overflow_count regression checks.
        let mut seq_advanced = after_prune.clone();
        seq_advanced.test_set_approval_pruning_seq(2);
        validate_staged_commit(&after_prune, &seq_advanced, &tenant_a, "req-1")?;
        assert_eq!(
            validate_staged_commit(&seq_advanced, &after_prune, &tenant_a, "req-1"),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );
        let mut overflow_advanced = after_prune.clone();
        overflow_advanced.test_set_approval_pruning_overflow_count(1);
        validate_staged_commit(&after_prune, &overflow_advanced, &tenant_a, "req-1")?;
        assert_eq!(
            validate_staged_commit(&overflow_advanced, &after_prune, &tenant_a, "req-1"),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );

        // Terminal state cannot be replaced by any distinct staged copy, even with newer timestamp.
        let mut canceled = awaiting.clone();
        canceled.cancel(
            RequestActionAuthority::DispatchAuthority {
                caller: dispatch_caller,
                authorized_signers: &signers,
            },
            repo_now(1_020)?,
        )?;
        let mut expired = awaiting.clone();
        expired.expire(dispatch_caller, repo_now(1_600)?, &signers)?;
        assert_eq!(
            validate_staged_commit(&canceled, &expired, &tenant_a, "req-1"),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );
        validate_staged_commit(&canceled, &canceled, &tenant_a, "req-1")?;

        // Advance through full execution (quorum -> download -> install -> restart) and verify
        // rolling back restart latch, permit generation, or consumed permit fails.
        let mut approved = with_one_approval.clone();
        let ev2 = Sha256Digest::from_bytes([0x52; 32]);
        let payload2 = encode_approval_attestation_payload(
            &tenant_a,
            "req-1",
            "app-unit",
            1,
            1,
            binding,
            &approver2,
            ApprovalAuthority::IndependentTenantApprover,
            1_015,
            ev2,
        )?;
        let _ = approved.record_approval(
            ApprovalSubmission {
                tenant_id: tenant_a.clone(),
                request_id: "req-1".to_owned(),
                item_id: "app-unit".to_owned(),
                item_revision: 1,
                entitlement_revision: 1,
                request_binding_digest: binding,
                approver: approver2.clone(),
                authority: ApprovalAuthority::IndependentTenantApprover,
                approved_at_secs: 1_015,
                evidence_digest: ev2,
                signature_envelope: make_envelope(
                    SelfServiceSignerPurpose::IndependentTenantApprover.signature_domain(),
                    payload2,
                )?,
            },
            &sess_a,
            &item_a,
            std::slice::from_ref(&asgn_a),
            repo_now(1_015)?,
            &crypto,
            &signers,
        )?;
        let mut downloading = approved.clone();
        let permit = downloading.begin_download(
            dispatch_caller,
            &sess_a,
            &item_a,
            std::slice::from_ref(&asgn_a),
            repo_now(1_020)?,
            120,
            &crypto,
            &signers,
        )?;
        let mut installing = downloading.clone();
        installing.begin_install(
            runner_caller,
            &permit,
            item_a.content_digest,
            repo_now(1_025)?,
            &signers,
        )?;
        // Rolling back Installing -> Downloading fails (consumed permit / active permit / transitions).
        assert_eq!(
            validate_staged_commit(&installing, &downloading, &tenant_a, "req-1"),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );
        let mut restart_req = installing.clone();
        restart_req.mark_restart_required(
            ExecutionActionAuthority::DispatchAuthority {
                caller: dispatch_caller,
                authorized_signers: &signers,
            },
            repo_now(1_030)?,
        )?;
        // Rolling back RestartRequired -> Installing fails (restart latch + transitions).
        assert_eq!(
            validate_staged_commit(&restart_req, &installing, &tenant_a, "req-1"),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );
        // Valid forward transitions pass validate_staged_commit.
        validate_staged_commit(&installing, &restart_req, &tenant_a, "req-1")?;

        // 5. Isolated single-field defense-in-depth invariant checks (each clause tested alone).
        // Request-ID mismatch against lookup key while `existing == staged`.
        assert_eq!(
            validate_staged_commit(&base, &base, &tenant_a, "req-other"),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );

        // Monotonic updated_at_secs alone (transitions unchanged) and transitions prefix alone
        // (updated_at_secs unchanged).
        let mut stale_timestamp_only = awaiting.clone();
        stale_timestamp_only.test_set_updated_at_secs(awaiting.updated_at_secs() - 1);
        assert_eq!(
            validate_staged_commit(&awaiting, &stale_timestamp_only, &tenant_a, "req-1"),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );
        let mut truncated_transitions_only = awaiting.clone();
        truncated_transitions_only.test_pop_transition();
        assert_eq!(
            validate_staged_commit(&awaiting, &truncated_transitions_only, &tenant_a, "req-1"),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );

        // Monotonic restart_unknown_cycles: advancing 0 -> 1 via Unknown -> RestartRequired
        // succeeds, while regressing 1 -> 0 alone fails.
        let mut cycled_restart = restart_req.clone();
        cycled_restart.mark_unknown(dispatch_caller, repo_now(1_035)?, &signers)?;
        cycled_restart.mark_restart_required(
            ExecutionActionAuthority::DispatchAuthority {
                caller: dispatch_caller,
                authorized_signers: &signers,
            },
            repo_now(1_040)?,
        )?;
        assert_eq!(restart_req.restart_unknown_cycles(), 0);
        assert_eq!(cycled_restart.restart_unknown_cycles(), 1);
        validate_staged_commit(&restart_req, &cycled_restart, &tenant_a, "req-1")?;
        let mut regressed_unknown_cycles = cycled_restart.clone();
        regressed_unknown_cycles.test_set_restart_unknown_cycles(0);
        assert_eq!(
            validate_staged_commit(
                &cycled_restart,
                &regressed_unknown_cycles,
                &tenant_a,
                "req-1"
            ),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );

        // Monotonic permit_generation: direct getter checks (0, 1, 2) and isolated regression.
        assert_eq!(base.permit_generation(), 0);
        assert_eq!(downloading.permit_generation(), 1);
        let mut gen_two = downloading.clone();
        gen_two.test_set_permit_generation(2);
        assert_eq!(gen_two.permit_generation(), 2);
        validate_staged_commit(&downloading, &gen_two, &tenant_a, "req-1")?;
        let mut regressed_permit_gen = gen_two.clone();
        regressed_permit_gen.test_set_permit_generation(1);
        assert_eq!(
            validate_staged_commit(&gen_two, &regressed_permit_gen, &tenant_a, "req-1"),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );

        // Consumed permit immutability: mutating consumed_permit_generation alone OR re-activating
        // active_permit_generation alone both fail closed.
        let mut altered_consumed_only = installing.clone();
        altered_consumed_only.test_set_consumed_permit_generation(Some(2));
        assert_eq!(
            validate_staged_commit(&installing, &altered_consumed_only, &tenant_a, "req-1"),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );
        let mut reactivated_permit_only = installing.clone();
        reactivated_permit_only.test_set_active_permit_generation(Some(2));
        assert_eq!(
            validate_staged_commit(&installing, &reactivated_permit_only, &tenant_a, "req-1"),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );

        Ok(())
    }

    #[test]
    fn retired_limits_and_overlap_invariants_enforced_at_exact_boundaries() -> UnitResult {
        let tenant_a = TenantId::from_bytes([0x61; 16]);
        let tenant_b = TenantId::from_bytes([0x62; 16]);
        let alice = PrincipalId::parse("alice")?;
        let dispatcher = PrincipalId::parse("svc-dispatch")?;
        let keys = [TrustedComponentKey {
            algorithm: "ed25519".to_owned(),
            key_id: "k-ret".to_owned(),
            public_key: vec![0xBB; 32],
        }];
        let signers = [
            AuthorizedSelfServiceSigner {
                tenant_id: &tenant_a,
                principal_id: &dispatcher,
                purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
                device_id: None,
                trusted_keys: &keys,
            },
            AuthorizedSelfServiceSigner {
                tenant_id: &tenant_b,
                principal_id: &dispatcher,
                purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
                device_id: None,
                trusted_keys: &keys,
            },
        ];
        struct UnitTransportAuth;
        impl crate::crypto::TransportAuthenticator for UnitTransportAuth {
            type Proof = PrincipalId;
            fn authenticate<'a>(
                &self,
                proof: &'a Self::Proof,
            ) -> Result<&'a PrincipalId, SelfServiceError> {
                Ok(proof)
            }
        }
        let dispatch_caller = AuthenticatedCaller::authenticate(&UnitTransportAuth, &dispatcher)?;

        // Invalid tracked-tenant and retired-limit configurations fail closed.
        let base = RepositoryLimits::default();
        assert_eq!(
            PortalRequestRepository::with_limits(RepositoryLimits {
                max_tracked_tenants: 0,
                ..base
            })
            .err(),
            Some(SelfServiceError::InvalidField {
                field: "repository_limits.max_tracked_tenants",
            })
        );
        assert_eq!(
            PortalRequestRepository::with_limits(RepositoryLimits {
                max_tracked_tenants: MAX_TRACKED_TENANTS + 1,
                ..base
            })
            .err(),
            Some(SelfServiceError::InvalidField {
                field: "repository_limits.max_tracked_tenants",
            })
        );
        assert_eq!(
            PortalRequestRepository::with_limits(RepositoryLimits {
                max_retired_per_user: 0,
                ..base
            })
            .err(),
            Some(SelfServiceError::InvalidField {
                field: "repository_limits.max_retired_per_user",
            })
        );
        assert_eq!(
            PortalRequestRepository::with_limits(RepositoryLimits {
                max_retired_per_user: MAX_RETIRED_REQUEST_IDS_PER_USER + 1,
                ..base
            })
            .err(),
            Some(SelfServiceError::InvalidField {
                field: "repository_limits.max_retired_per_user",
            })
        );
        assert_eq!(
            PortalRequestRepository::with_limits(RepositoryLimits {
                max_requests_per_user: 4,
                max_retired_per_user: 3,
                ..base
            })
            .err(),
            Some(SelfServiceError::InvalidField {
                field: "repository_limits.max_retired_per_user",
            })
        );
        assert_eq!(
            PortalRequestRepository::with_limits(RepositoryLimits {
                max_requests_per_user: 2,
                max_requests_per_tenant: 2,
                max_retired_per_tenant: 3,
                max_retired_per_user: 4,
                ..base
            })
            .err(),
            Some(SelfServiceError::InvalidField {
                field: "repository_limits.max_retired_per_user",
            })
        );
        assert_eq!(
            PortalRequestRepository::with_limits(RepositoryLimits {
                max_retired_per_tenant: 0,
                ..base
            })
            .err(),
            Some(SelfServiceError::InvalidField {
                field: "repository_limits.max_retired_per_tenant",
            })
        );
        assert_eq!(
            PortalRequestRepository::with_limits(RepositoryLimits {
                max_retired_per_tenant: MAX_RETIRED_REQUEST_IDS_PER_TENANT + 1,
                ..base
            })
            .err(),
            Some(SelfServiceError::InvalidField {
                field: "repository_limits.max_retired_per_tenant",
            })
        );
        assert_eq!(
            PortalRequestRepository::with_limits(RepositoryLimits {
                max_requests_per_user: 4,
                max_requests_per_tenant: 6,
                max_retired_per_user: 4,
                max_retired_per_tenant: 5,
                ..base
            })
            .err(),
            Some(SelfServiceError::InvalidField {
                field: "repository_limits.max_retired_per_tenant",
            })
        );
        assert_eq!(
            PortalRequestRepository::with_limits(RepositoryLimits {
                max_total_retired_request_ids: 0,
                ..base
            })
            .err(),
            Some(SelfServiceError::InvalidField {
                field: "repository_limits.max_total_retired_request_ids",
            })
        );
        assert_eq!(
            PortalRequestRepository::with_limits(RepositoryLimits {
                max_total_retired_request_ids: MAX_TOTAL_RETIRED_REQUEST_IDS + 1,
                ..base
            })
            .err(),
            Some(SelfServiceError::InvalidField {
                field: "repository_limits.max_total_retired_request_ids",
            })
        );
        // Under-provisioned global ceiling relative to max_tracked_tenants * max_retired_per_tenant
        // fails closed so admitted tenants never compete for reserved pruning budgets.
        assert_eq!(
            PortalRequestRepository::with_limits(RepositoryLimits {
                max_requests_per_user: 2,
                max_requests_per_tenant: 2,
                max_tracked_tenants: 3,
                max_retired_per_user: 2,
                max_retired_per_tenant: 2,
                max_total_retired_request_ids: 5,
                ..base
            })
            .err(),
            Some(SelfServiceError::InvalidField {
                field: "repository_limits.max_total_retired_request_ids",
            })
        );
        let max_repo = PortalRequestRepository::with_limits(base)?;
        assert_eq!(max_repo.limits(), base);
        assert_eq!(max_repo.total_retired_len(), 0);
        assert_eq!(max_repo.tenant_retired_len(&tenant_a), 0);
        assert_eq!(max_repo.user_retired_len(&tenant_a, &alice), 0);
        assert_eq!(max_repo.tracked_tenant_len(), 0);
        assert_eq!(max_repo.reserved_retired_capacity(), 0);
        assert_eq!(max_repo.last_trusted_now_secs(), None);

        // Populate 2 retired IDs in tenant_a and 1 in tenant_b (total = 3), plus an active
        // request in tenant_a, verifying tracked_tenant_len counts the union without double-counting.
        let mut repo = PortalRequestRepository::with_limits(RepositoryLimits {
            max_requests_per_user: 3,
            max_requests_per_tenant: 3,
            max_total_requests: 8,
            max_tracked_tenants: 2,
            max_retired_per_user: 3,
            max_retired_per_tenant: 3,
            max_total_retired_request_ids: 6,
        })?;
        let now_1010 = repo_now(1_010)?;
        for (tenant, req_id) in [
            (&tenant_a, "req-ret-a1"),
            (&tenant_a, "req-ret-a2"),
            (&tenant_b, "req-ret-b1"),
        ] {
            let req = build_request(tenant.clone(), alice.clone(), req_id)?;
            repo.insert(req, now_1010)?;
            repo.update_request(tenant, req_id, |txn| {
                txn.cancel(
                    RequestActionAuthority::DispatchAuthority {
                        caller: dispatch_caller,
                        authorized_signers: &signers,
                    },
                    now_1010,
                )
            })?;
        }
        assert_eq!(repo.tracked_tenant_len(), 2);
        assert_eq!(repo.reserved_retired_capacity(), 6);
        let pruned_a =
            repo.prune_terminal_before(&tenant_a, dispatch_caller, 1_010, now_1010, &signers)?;
        assert_eq!(pruned_a.len(), 2);
        let pruned_b =
            repo.prune_terminal_before(&tenant_b, dispatch_caller, 1_010, now_1010, &signers)?;
        assert_eq!(pruned_b.len(), 1);
        assert_eq!(repo.total_retired_len(), 3);
        assert_eq!(repo.tenant_retired_len(&tenant_a), 2);
        assert_eq!(repo.user_retired_len(&tenant_a, &alice), 2);
        assert_eq!(repo.tenant_retired_len(&tenant_b), 1);
        assert_eq!(repo.tracked_tenant_len(), 2);
        assert_eq!(repo.reserved_retired_capacity(), 6);
        assert_eq!(repo.last_trusted_now_secs(), Some(1_010));

        // Active request in already-tracked tenant_a keeps tracked_tenant_len at 2 (union, no
        // double-counting).
        let active_a = build_request(tenant_a.clone(), alice.clone(), "req-ret-a3")?;
        repo.insert(active_a, now_1010)?;
        assert_eq!(repo.tracked_tenant_len(), 2);

        // Corrupted global retired count reaching max_total_retired_request_ids fails closed
        // atomically on prune, and remaining_global_capacity < remaining_tenant_capacity truncates
        // deterministically without exceeding the global ceiling.
        let now_1020 = repo_now(1_020)?;
        let mut global_cap_zero = repo.clone();
        global_cap_zero.update_request(&tenant_a, "req-ret-a3", |txn| {
            txn.cancel(
                RequestActionAuthority::DispatchAuthority {
                    caller: dispatch_caller,
                    authorized_signers: &signers,
                },
                now_1020,
            )
        })?;
        global_cap_zero.total_retired_count = global_cap_zero.limits.max_total_retired_request_ids;
        assert_eq!(
            global_cap_zero.prune_terminal_before(
                &tenant_a,
                dispatch_caller,
                1_020,
                now_1020,
                &signers,
            ),
            Err(SelfServiceError::CapacityExceeded {
                resource: "repository.total_retired_request_ids",
                limit: 6,
            })
        );
        assert_eq!(global_cap_zero.total_len(), 1);
        assert_eq!(global_cap_zero.last_trusted_now_secs(), Some(1_020));

        let mut global_cap_trunc = repo.clone();
        global_cap_trunc.limits.max_retired_per_user = 4;
        global_cap_trunc.limits.max_retired_per_tenant = 4;
        let active_a4 = build_request(tenant_a.clone(), alice.clone(), "req-ret-a4")?;
        global_cap_trunc.insert(active_a4, now_1020)?;
        for id in ["req-ret-a3", "req-ret-a4"] {
            global_cap_trunc.update_request(&tenant_a, id, |txn| {
                txn.cancel(
                    RequestActionAuthority::DispatchAuthority {
                        caller: dispatch_caller,
                        authorized_signers: &signers,
                    },
                    now_1020,
                )
            })?;
        }
        // tenant has 2 retired (remaining_tenant = 2), global has 5 retired (remaining_global = 1)
        global_cap_trunc.total_retired_count = 5;
        let pruned_trunc = global_cap_trunc.prune_terminal_before(
            &tenant_a,
            dispatch_caller,
            1_020,
            now_1020,
            &signers,
        )?;
        assert_eq!(pruned_trunc.len(), 1);
        assert_eq!(pruned_trunc[0].request_id, "req-ret-a3");
        assert_eq!(global_cap_trunc.total_retired_len(), 6);
        assert_eq!(global_cap_trunc.total_len(), 1);

        // Corrupted overlap between active partition and retired_by_tenant fails closed on prune
        // without mutating active or retired counts or clock floor.
        let mut user_cap_zero = repo.clone();
        user_cap_zero.update_request(&tenant_a, "req-ret-a3", |txn| {
            txn.cancel(
                RequestActionAuthority::DispatchAuthority {
                    caller: dispatch_caller,
                    authorized_signers: &signers,
                },
                now_1020,
            )
        })?;
        user_cap_zero.limits.max_retired_per_user = 2;
        assert_eq!(
            user_cap_zero.prune_terminal_before(
                &tenant_a,
                dispatch_caller,
                1_020,
                now_1020,
                &signers,
            ),
            Err(SelfServiceError::CapacityExceeded {
                resource: "repository.user_retired_request_ids",
                limit: 2,
            })
        );
        assert_eq!(user_cap_zero.total_len(), 1);

        let mut tenant_cap_zero = repo.clone();
        tenant_cap_zero.update_request(&tenant_a, "req-ret-a3", |txn| {
            txn.cancel(
                RequestActionAuthority::DispatchAuthority {
                    caller: dispatch_caller,
                    authorized_signers: &signers,
                },
                now_1020,
            )
        })?;
        tenant_cap_zero.limits.max_retired_per_tenant = 2;
        assert_eq!(
            tenant_cap_zero.prune_terminal_before(
                &tenant_a,
                dispatch_caller,
                1_020,
                now_1020,
                &signers,
            ),
            Err(SelfServiceError::CapacityExceeded {
                resource: "repository.tenant_retired_request_ids",
                limit: 2,
            })
        );
        assert_eq!(tenant_cap_zero.total_len(), 1);

        let mut user_cap_trunc = repo.clone();
        user_cap_trunc.limits.max_retired_per_user = 4;
        user_cap_trunc.limits.max_retired_per_tenant = 4;
        let active_a4_u = build_request(tenant_a.clone(), alice.clone(), "req-ret-a4")?;
        user_cap_trunc.insert(active_a4_u, now_1020)?;
        for id in ["req-ret-a3", "req-ret-a4"] {
            user_cap_trunc.update_request(&tenant_a, id, |txn| {
                txn.cancel(
                    RequestActionAuthority::DispatchAuthority {
                        caller: dispatch_caller,
                        authorized_signers: &signers,
                    },
                    now_1020,
                )
            })?;
        }
        user_cap_trunc.limits.max_retired_per_user = 3;
        let pruned_user_trunc = user_cap_trunc.prune_terminal_before(
            &tenant_a,
            dispatch_caller,
            1_020,
            now_1020,
            &signers,
        )?;
        assert_eq!(pruned_user_trunc.len(), 1);
        assert_eq!(pruned_user_trunc[0].request_id, "req-ret-a3");
        assert_eq!(user_cap_trunc.user_retired_len(&tenant_a, &alice), 3);
        assert_eq!(user_cap_trunc.tenant_len(&tenant_a), 1);

        let mut corrupted = repo;
        let overlap_req = build_request(tenant_a.clone(), alice, "req-ret-a1")?;
        let _ = corrupted
            .by_tenant
            .entry(tenant_a.clone())
            .or_default()
            .insert("req-ret-a1".to_owned(), overlap_req);
        corrupted.total_count = 2;
        corrupted.update_request(&tenant_a, "req-ret-a1", |txn| {
            txn.cancel(
                RequestActionAuthority::DispatchAuthority {
                    caller: dispatch_caller,
                    authorized_signers: &signers,
                },
                now_1020,
            )
        })?;
        assert_eq!(
            corrupted.prune_terminal_before(&tenant_a, dispatch_caller, 1_020, now_1020, &signers,),
            Err(SelfServiceError::OwnershipInvariantViolation)
        );
        assert_eq!(corrupted.total_len(), 2);
        assert_eq!(corrupted.total_retired_len(), 3);
        assert_eq!(corrupted.last_trusted_now_secs(), Some(1_020));

        Ok(())
    }

    #[test]
    fn retired_tombstone_reinsertion_boundaries_enforced() -> UnitResult {
        let tenant_a = TenantId::from_bytes([0x63; 16]);
        let alice = PrincipalId::parse("alice")?;
        let dispatcher = PrincipalId::parse("svc-dispatch")?;
        let keys = [TrustedComponentKey {
            algorithm: "ed25519".to_owned(),
            key_id: "k-reinsert".to_owned(),
            public_key: vec![0xCC; 32],
        }];
        let signers = [AuthorizedSelfServiceSigner {
            tenant_id: &tenant_a,
            principal_id: &dispatcher,
            purpose: SelfServiceSignerPurpose::ExecutionDispatchAuthority,
            device_id: None,
            trusted_keys: &keys,
        }];
        struct UnitTransportAuth;
        impl crate::crypto::TransportAuthenticator for UnitTransportAuth {
            type Proof = PrincipalId;
            fn authenticate<'a>(
                &self,
                proof: &'a Self::Proof,
            ) -> Result<&'a PrincipalId, SelfServiceError> {
                Ok(proof)
            }
        }
        let dispatch_caller = AuthenticatedCaller::authenticate(&UnitTransportAuth, &dispatcher)?;

        let make_timed_request =
            |created_at: i64, ttl_secs: i64| -> Result<PortalRequest, SelfServiceError> {
                let mut supported_contexts = BTreeSet::new();
                let _ = supported_contexts.insert(ExecutionContext::User);
                let mut supported_host_classes = BTreeSet::new();
                let _ = supported_host_classes.insert(HostClass::SingleUserWorkstation);
                let session = SessionContext {
                    tenant_id: tenant_a.clone(),
                    user_id: alice.clone(),
                    device_id: "device-reuse".to_owned(),
                    session_id: "sess-reuse".to_owned(),
                    host_class: HostClass::SingleUserWorkstation,
                    user_groups: BTreeSet::new(),
                    dynamic_tags: BTreeSet::new(),
                    directory_authenticated: true,
                    claims_directory_local_admin: false,
                };
                let item = CatalogItem {
                    tenant_id: tenant_a.clone(),
                    item_id: "app-reuse".to_owned(),
                    revision: 1,
                    title: "Reuse App".to_owned(),
                    content_digest: Sha256Digest::from_bytes([0x55; 32]),
                    supported_contexts,
                    supported_host_classes,
                    requires_restart: false,
                    requires_directory_auth: false,
                    recovery_class: RecoveryClass::TestedReversal,
                    active: true,
                };
                let asgn = Assignment {
                    assignment_id: "asgn-reuse".to_owned(),
                    tenant_id: tenant_a.clone(),
                    item_id: "app-reuse".to_owned(),
                    target: TargetKind::User(alice.clone()),
                    intent: AssignmentIntent::Available,
                    context: ExecutionContext::User,
                    approval_policy: ApprovalPolicy::AutoApproved,
                    schedule: ScheduleWindow::default(),
                    precedence: 10,
                    entitlement_revision: 1,
                    active: true,
                };
                PortalRequest::submit(
                    "req-reuse".to_owned(),
                    &session,
                    &item,
                    &[asgn],
                    repo_now(created_at)?,
                    ttl_secs,
                )
            };

        let mut repo = PortalRequestRepository::new();
        // Original request: created at 1_000, ttl 600 => expires_at = 1_600.
        repo.insert(make_timed_request(1_000, 600)?, repo_now(1_000)?)?;
        repo.update_request(&tenant_a, "req-reuse", |txn| {
            txn.cancel(
                RequestActionAuthority::DispatchAuthority {
                    caller: dispatch_caller,
                    authorized_signers: &signers,
                },
                repo_now(1_020)?,
            )
        })?;
        let pruned = repo.prune_terminal_before(
            &tenant_a,
            dispatch_caller,
            1_020,
            repo_now(1_020)?,
            &signers,
        )?;
        assert_eq!(pruned.len(), 1);
        assert_eq!(pruned[0].request_id, "req-reuse");

        // Active tombstone at now = 1_599 fails closed.
        assert_eq!(
            repo.insert(make_timed_request(1_599, 600)?, repo_now(1_599)?),
            Err(SelfServiceError::DuplicateRequestId {
                request_id: "req-reuse".to_owned(),
            })
        );
        // Elapsed tombstone at now = 1_600 still rejects backdated created_at = 1_599 < 1_600.
        assert_eq!(
            repo.insert(make_timed_request(1_599, 600)?, repo_now(1_600)?),
            Err(SelfServiceError::DuplicateRequestId {
                request_id: "req-reuse".to_owned(),
            })
        );
        // Exact boundary now = 1_600 with created_at = 1_600 reclaims tombstone and succeeds.
        repo.insert(make_timed_request(1_600, 600)?, repo_now(1_600)?)?;
        assert_eq!(repo.tenant_retired_len(&tenant_a), 0);

        // Retire again (expires_at = 2_200), then re-insert strictly after horizon at now = 2_250.
        repo.update_request(&tenant_a, "req-reuse", |txn| {
            txn.cancel(
                RequestActionAuthority::DispatchAuthority {
                    caller: dispatch_caller,
                    authorized_signers: &signers,
                },
                repo_now(1_610)?,
            )
        })?;
        let pruned_second = repo.prune_terminal_before(
            &tenant_a,
            dispatch_caller,
            1_610,
            repo_now(1_610)?,
            &signers,
        )?;
        assert_eq!(pruned_second.len(), 1);
        assert_eq!(pruned_second[0].request_id, "req-reuse");
        repo.insert(make_timed_request(2_250, 600)?, repo_now(2_250)?)?;
        assert_eq!(repo.tenant_retired_len(&tenant_a), 0);
        assert_eq!(repo.tenant_len(&tenant_a), 1);

        Ok(())
    }
}

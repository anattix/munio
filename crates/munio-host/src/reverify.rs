//! Independent work-item re-verification boundary and sealed [`VerifiedHostStep`] capability
//! token.
//!
//! The privileged host-adapter boundary (planned for the future `muniod host-adapter` daemon
//! entry point, not yet shipped in this workspace) NEVER trusts the unprivileged worker's claim
//! that a `WorkItem` was verified. Before any OS backend step executes, [`WorkItemStepReverifier`]
//! independently obtains an unforgeable [`VerifiedWorkItem`] (constructible only by
//! [`munio_execution::work_item::verify_work_item`]), verifies every tenant, operation, step,
//! target, plan-digest, lease, executor, and [`ActionKind`]-to-[`TypedHostAction`] binding,
//! enforces fresh authoritative clock bounds, and mints a sealed [`VerifiedHostStep`] capability
//! token.

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::TenantId;
use munio_contracts::plan::ActionKind;
use munio_execution::error::ExecutionError;
use munio_execution::host_ipc::{
    AuthorizedHostStepRequest, HostIpcClockProvider, HostIpcClockSample, HostIpcMonotonicClock,
    HostStepRequest, PeerIdentity, TypedHostAction, compute_host_step_commitment,
};
use munio_execution::work_item::VerifiedWorkItem;

use crate::command::TypedHostCommand;
use crate::error::HostError;

/// Verify that a requested [`TypedHostAction`] is strictly permitted by the approved plan action's
/// [`ActionKind`].
///
/// - `ActionKind::Observe` admits ONLY read-only [`TypedHostAction::InspectFacts`].
/// - `ActionKind::Verify` admits ONLY read-only [`TypedHostAction::VerifyPostcondition`].
/// - `ActionKind::Converge` admits ONLY mutating host actions (`TypedHostAction::is_mutating()`).
///
/// This prevents a compromised unprivileged worker holding an `Observe` or `Verify` work item from
/// requesting any state-mutating privileged action.
#[must_use]
pub const fn action_matches_plan_kind(kind: ActionKind, action: TypedHostAction) -> bool {
    match kind {
        ActionKind::Observe => matches!(action, TypedHostAction::InspectFacts),
        ActionKind::Verify => matches!(action, TypedHostAction::VerifyPostcondition),
        ActionKind::Converge => action.is_mutating(),
        _ => false,
    }
}

/// Trusted privileged-adapter port that independently fetches and verifies the signed `WorkItem`
/// corresponding to an authenticated [`HostStepRequest`] by invoking
/// [`munio_execution::work_item::verify_work_item`] inside the privileged host-adapter process.
///
/// Because [`VerifiedWorkItem`] can only be constructed by `munio_execution::verify_work_item`,
/// returning `Ok(VerifiedWorkItem)` proves cryptographic delivery co-signature, lease, epoch,
/// trust-floor, device-safety, and hardware-quorum verification ran independently of the worker.
pub trait IndependentWorkItemVerifier {
    /// Independently fetch and verify the signed `WorkItem` authorizing `request`.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionError`] if the work item cannot be loaded or fails any verification
    /// gate.
    fn verify_work_item(
        &self,
        request: &HostStepRequest,
    ) -> Result<VerifiedWorkItem, ExecutionError>;
}

/// Unforgeable witness proving that an [`AuthorizedHostStepRequest`] and [`TypedHostCommand`]
/// passed independent [`VerifiedWorkItem`] cross-binding and fresh clock-window validation.
///
/// Constructible exclusively via [`bind_verified_work_item`]. Deliberately non-`Clone` to prevent
/// accidental witness duplication across requests.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedWorkItemBinding {
    tenant_id: TenantId,
    operation_id: String,
    step_id: String,
    target_id: String,
    plan_digest: Sha512Digest,
    lease_id: String,
    executor_id: String,
    action_kind: ActionKind,
    action: TypedHostAction,
    host_step_commitment: Sha512Digest,
    checked_at_unix: u64,
    effective_not_before_unix: u64,
    effective_expires_at_unix: u64,
    has_verified_quorum: bool,
}

impl VerifiedWorkItemBinding {
    /// Owning tenant bound across request and independently verified work item.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Logical operation identifier bound across request and verified work item.
    #[must_use]
    pub fn operation_id(&self) -> &str {
        &self.operation_id
    }

    /// Step identifier bound across request, verified work item, and approved plan action.
    #[must_use]
    pub fn step_id(&self) -> &str {
        &self.step_id
    }

    /// Target identifier bound across request, verified work item, and approved plan action.
    #[must_use]
    pub fn target_id(&self) -> &str {
        &self.target_id
    }

    /// Authoritative SHA-512 digest of the compiled plan.
    #[must_use]
    pub const fn plan_digest(&self) -> Sha512Digest {
        self.plan_digest
    }

    /// Authoritative execution lease identifier.
    #[must_use]
    pub fn lease_id(&self) -> &str {
        &self.lease_id
    }

    /// Authoritative executor identifier.
    #[must_use]
    pub fn executor_id(&self) -> &str {
        &self.executor_id
    }

    /// Approved plan [`ActionKind`] matched against [`Self::action`].
    #[must_use]
    pub const fn action_kind(&self) -> ActionKind {
        self.action_kind
    }

    /// Authorized closed [`TypedHostAction`].
    #[must_use]
    pub const fn action(&self) -> TypedHostAction {
        self.action
    }

    /// Authenticated domain-separated SHA-512 commitment binding the exact [`TypedHostAction`] and
    /// canonical MCJ-1 parameters committed inside the signed compiled plan.
    #[must_use]
    pub const fn host_step_commitment(&self) -> Sha512Digest {
        self.host_step_commitment
    }

    /// Authoritative Unix timestamp at which independent re-verification succeeded.
    #[must_use]
    pub const fn checked_at_unix(&self) -> u64 {
        self.checked_at_unix
    }

    /// Tightened inclusive lower validity bound (maximum of request authorization issuance,
    /// execution lease issuance, and signed work-item authorization lower bound).
    #[must_use]
    pub const fn effective_not_before_unix(&self) -> u64 {
        self.effective_not_before_unix
    }

    /// Tightened exclusive upper validity bound (minimum of request authorization expiry,
    /// execution lease expiry, and signed work-item authorization upper bound).
    #[must_use]
    pub const fn effective_expires_at_unix(&self) -> u64 {
        self.effective_expires_at_unix
    }

    /// Returns `true` if the independently verified work item carried a verified hardware quorum.
    #[must_use]
    pub const fn has_verified_quorum(&self) -> bool {
        self.has_verified_quorum
    }
}

/// Cross-check an authenticated [`AuthorizedHostStepRequest`] and parsed [`TypedHostCommand`]
/// against an independently verified [`VerifiedWorkItem`] and fresh [`HostIpcClockSample`].
///
/// Enforces every identity binding, [`action_matches_plan_kind`], the plan-bound
/// `host_step_commitment` digest (populated into `PlanAction.extra_fields` under
/// [`munio_execution::work_item::HOST_STEP_COMMITMENT_KEY`] by the control-plane plan producer
/// outside the IO-free, hash-free `munio-kernel` via
/// [`munio_execution::host_ipc::compute_host_step_commitment`] and
/// [`munio_execution::host_ipc::format_host_step_commitment_metadata`] prior to plan hashing and
/// approver signing), conservative authorization-bound validity
/// (`SignedAuthorizationBounds::validate_at`), request authorization validity window, and
/// authoritative lease window under symmetric clock uncertainty.
///
/// # Errors
///
/// Returns [`HostError::ReverificationDenied`] on any identity, plan-digest, lease, executor,
/// action-kind, missing/mismatched `host_step_commitment`, or clock-window mismatch.
pub fn bind_verified_work_item(
    authorized: &AuthorizedHostStepRequest,
    command: &TypedHostCommand,
    verified: &VerifiedWorkItem,
    clock_sample: HostIpcClockSample,
) -> Result<VerifiedWorkItemBinding, HostError> {
    let req = authorized.request();
    if command.action() != req.action {
        return Err(HostError::ReverificationDenied(
            "parsed command action does not match authenticated request action",
        ));
    }
    if verified.tenant_id() != &req.tenant_id
        || verified.operation_id() != req.operation_id
        || verified.step_id() != req.step_id
        || verified.target_id() != req.target_id
        || verified.plan_digest() != req.plan_digest
    {
        return Err(HostError::ReverificationDenied(
            "independently verified work item identity or plan digest does not match host IPC request",
        ));
    }
    let lease = verified.lease();
    if lease.lease_id() != req.lease_id || lease.executor_id() != req.executor_id {
        return Err(HostError::ReverificationDenied(
            "independently verified execution lease does not match host IPC request",
        ));
    }
    let approved_action = verified.verified_action();
    if !action_matches_plan_kind(approved_action.kind(), req.action) {
        return Err(HostError::ReverificationDenied(
            "requested typed host action is not permitted by approved plan action kind",
        ));
    }
    let Some(expected_commitment) = approved_action.host_step_commitment() else {
        return Err(HostError::ReverificationDenied(
            "approved plan action is missing required host_step_commitment",
        ));
    };
    let Ok(actual_commitment) = compute_host_step_commitment(req.action, &req.params) else {
        return Err(HostError::ReverificationDenied(
            "failed to compute canonical host step commitment for host IPC request",
        ));
    };
    if actual_commitment != expected_commitment {
        return Err(HostError::ReverificationDenied(
            "host IPC request action or parameters do not match authenticated plan host_step_commitment",
        ));
    }

    let earliest = clock_sample
        .now_unix
        .checked_sub(clock_sample.clock_uncertainty_secs)
        .ok_or(HostError::ReverificationDenied(
            "authoritative clock sample underflowed under clock uncertainty",
        ))?;
    let latest = clock_sample
        .now_unix
        .checked_add(clock_sample.clock_uncertainty_secs)
        .ok_or(HostError::ReverificationDenied(
            "authoritative clock sample overflowed under clock uncertainty",
        ))?;

    verified
        .auth_bounds()
        .validate_at(clock_sample.now_unix, clock_sample.clock_uncertainty_secs)
        .map_err(|_| {
            HostError::ReverificationDenied(
                "independently verified work item authorization bounds are not active",
            )
        })?;

    if earliest < req.authorization.issued_at_unix || latest >= req.authorization.expires_at_unix {
        return Err(HostError::ReverificationDenied(
            "host IPC request authorization window expired before dispatch",
        ));
    }
    let lease_window = lease.window();
    if earliest < lease_window.issued_at_unix || latest >= lease_window.expires_at_unix {
        return Err(HostError::ReverificationDenied(
            "independently verified execution lease window expired before dispatch",
        ));
    }

    let effective_not_before_unix = req
        .authorization
        .issued_at_unix
        .max(lease_window.issued_at_unix)
        .max(verified.auth_bounds().not_before_unix().unwrap_or(0));
    let effective_expires_at_unix = req
        .authorization
        .expires_at_unix
        .min(lease_window.expires_at_unix)
        .min(verified.auth_bounds().expires_at_unix().unwrap_or(u64::MAX));

    Ok(VerifiedWorkItemBinding {
        tenant_id: req.tenant_id.clone(),
        operation_id: req.operation_id.clone(),
        step_id: req.step_id.clone(),
        target_id: req.target_id.clone(),
        plan_digest: req.plan_digest,
        lease_id: req.lease_id.clone(),
        executor_id: req.executor_id.clone(),
        action_kind: approved_action.kind(),
        action: req.action,
        host_step_commitment: expected_commitment,
        checked_at_unix: clock_sample.now_unix,
        effective_not_before_unix,
        effective_expires_at_unix,
        has_verified_quorum: verified.verified_quorum().is_some(),
    })
}

/// Independent re-verification hook invoked by [`crate::server::HostAdapterServer`] after IPC
/// authorization and command parsing and strictly before any OS backend execution.
///
/// # Freshness Contract
///
/// Custom implementations MUST sample a fresh authoritative clock and verify active work-item
/// authorization bounds and execution lease windows on every invocation (matching
/// [`WorkItemStepReverifier`]). Returning cached bindings from prior requests violates the
/// freshness contract; as defense in depth, `HostAdapterServer` also re-checks the binding's
/// tightened `[effective_not_before_unix, effective_expires_at_unix)` window against a fresh
/// authoritative clock sample immediately before minting a [`VerifiedHostStep`] dispatch token.
pub trait HostStepReverifier {
    /// Independently re-verify the work item authorizing `(authorized, command)` and produce an
    /// unforgeable [`VerifiedWorkItemBinding`].
    ///
    /// # Errors
    ///
    /// Returns [`HostError::ReverificationDenied`] or [`HostError::Execution`] if independent
    /// re-verification fails.
    fn reverify(
        &self,
        authorized: &AuthorizedHostStepRequest,
        command: &TypedHostCommand,
    ) -> Result<VerifiedWorkItemBinding, HostError>;
}

/// Canonical [`HostStepReverifier`] combining an [`IndependentWorkItemVerifier`] and a fresh
/// authoritative [`HostIpcClockProvider`].
pub struct WorkItemStepReverifier<'a, V, C> {
    verifier: &'a V,
    clock_provider: &'a C,
}

impl<'a, V, C> WorkItemStepReverifier<'a, V, C>
where
    V: IndependentWorkItemVerifier,
    C: HostIpcClockProvider,
{
    /// Construct a [`WorkItemStepReverifier`] bound to trusted composition-root verifier and clock
    /// ports.
    #[must_use]
    pub const fn new(verifier: &'a V, clock_provider: &'a C) -> Self {
        Self {
            verifier,
            clock_provider,
        }
    }
}

fn reverify_work_item_dyn(
    verifier: &dyn IndependentWorkItemVerifier,
    clock_provider: &dyn HostIpcClockProvider,
    authorized: &AuthorizedHostStepRequest,
    command: &TypedHostCommand,
) -> Result<VerifiedWorkItemBinding, HostError> {
    let Ok(verified) = verifier.verify_work_item(authorized.request()) else {
        return Err(HostError::ReverificationDenied(
            "independent work-item cryptographic or safety verification failed",
        ));
    };
    let Ok(clock_sample) = clock_provider.sample_host_ipc_clock() else {
        return Err(HostError::ReverificationDenied(
            "authoritative host IPC clock sample failed",
        ));
    };
    bind_verified_work_item(authorized, command, &verified, clock_sample)
}

impl<V, C> HostStepReverifier for WorkItemStepReverifier<'_, V, C>
where
    V: IndependentWorkItemVerifier,
    C: HostIpcClockProvider,
{
    fn reverify(
        &self,
        authorized: &AuthorizedHostStepRequest,
        command: &TypedHostCommand,
    ) -> Result<VerifiedWorkItemBinding, HostError> {
        reverify_work_item_dyn(self.verifier, self.clock_provider, authorized, command)
    }
}

/// Sealed capability token required by [`crate::server::HostStepBackend::execute_step`].
///
/// A [`VerifiedHostStep`] can ONLY be minted inside `munio-host` after:
/// 1. OS peer identity ACL admission,
/// 2. bounded frame decoding, lease/clock/co-signature verification, and single-use replay
///    consumption via `munio_execution::host_ipc::accept_and_authorize_request`,
/// 3. closed-schema typed command parsing (plus policy value-digest integrity validation), and
/// 4. independent `WorkItem` re-verification producing a matching [`VerifiedWorkItemBinding`]
///    whose tightened validity window remains active against a fresh authoritative clock sample.
///
/// Deliberately non-`Clone` to prevent accidental duplication of dispatch capability tokens.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedHostStep {
    peer_identity: PeerIdentity,
    authorized: AuthorizedHostStepRequest,
    command: TypedHostCommand,
    binding: VerifiedWorkItemBinding,
}

impl VerifiedHostStep {
    /// Authenticated OS peer identity of the local IPC caller.
    #[must_use]
    pub const fn peer_identity(&self) -> &PeerIdentity {
        &self.peer_identity
    }

    /// Underlying authenticated [`HostStepRequest`].
    #[must_use]
    pub const fn request(&self) -> &HostStepRequest {
        self.authorized.request()
    }

    /// Authenticated request wrapper including its cryptographic `PolicyDecision`.
    #[must_use]
    pub const fn authorized(&self) -> &AuthorizedHostStepRequest {
        &self.authorized
    }

    /// Validated, shell-free [`TypedHostCommand`] to execute.
    #[must_use]
    pub const fn command(&self) -> &TypedHostCommand {
        &self.command
    }

    /// Independent [`VerifiedWorkItemBinding`] witness.
    #[must_use]
    pub const fn binding(&self) -> &VerifiedWorkItemBinding {
        &self.binding
    }
}

/// Conservative sub-second margin (in whole seconds) subtracted from integer-second Unix
/// timestamps when converting remaining wall-clock authorization/lease validity into a monotonic
/// microsecond execution budget, preventing up to `999_999` microseconds of floor-truncation
/// overshoot past `effective_expires_at_unix`.
const WALL_CLOCK_PRECISION_MARGIN_SECS: u64 = 1;

pub(crate) struct MintedHostStep {
    pub(crate) step: VerifiedHostStep,
    pub(crate) mono_at_wall_sample: u64,
    pub(crate) conservative_wall_remaining_secs: u64,
}

pub(crate) fn reverify_and_mint_step(
    peer_identity: PeerIdentity,
    authorized: AuthorizedHostStepRequest,
    command: TypedHostCommand,
    reverifier: &dyn HostStepReverifier,
    clock_provider: &dyn HostIpcClockProvider,
    mono_clock: &dyn HostIpcMonotonicClock,
) -> Result<MintedHostStep, Box<(AuthorizedHostStepRequest, HostError)>> {
    let binding = match reverifier.reverify(&authorized, &command) {
        Ok(binding) => binding,
        Err(err) => return Err(Box::new((authorized, err))),
    };
    // Sample the monotonic clock strictly BEFORE sampling wall time so any sampling latency
    // tightens (never extends) the monotonic deadline derived from wall-clock expiry.
    let mono_at_wall_sample = mono_clock.now_monotonic_micros();
    let Ok(fresh_clock) = clock_provider.sample_host_ipc_clock() else {
        return Err(Box::new((
            authorized,
            HostError::ReverificationDenied(
                "authoritative host IPC clock sample failed during dispatch minting",
            ),
        )));
    };
    let (Some(earliest), Some(latest_conservative)) = (
        fresh_clock
            .now_unix
            .checked_sub(fresh_clock.clock_uncertainty_secs),
        fresh_clock
            .now_unix
            .checked_add(fresh_clock.clock_uncertainty_secs)
            .and_then(|latest| latest.checked_add(WALL_CLOCK_PRECISION_MARGIN_SECS)),
    ) else {
        return Err(Box::new((
            authorized,
            HostError::ReverificationDenied(
                "authoritative clock sample overflowed or underflowed during dispatch minting",
            ),
        )));
    };
    let req = authorized.request();
    let Ok(actual_commitment) = compute_host_step_commitment(req.action, &req.params) else {
        return Err(Box::new((
            authorized,
            HostError::ReverificationDenied(
                "failed to compute canonical host step commitment during dispatch minting",
            ),
        )));
    };
    // Defense-in-depth: even if a custom HostStepReverifier returns a cached or cross-request
    // binding, enforce exact field agreement, exact host_step_commitment match, and active
    // tightened validity bounds (including conservative sub-second precision margin) against a
    // fresh authoritative clock sample before sealing VerifiedHostStep.
    if binding.tenant_id() != &req.tenant_id
        || binding.operation_id() != req.operation_id
        || binding.step_id() != req.step_id
        || binding.target_id() != req.target_id
        || binding.plan_digest() != req.plan_digest
        || binding.lease_id() != req.lease_id
        || binding.executor_id() != req.executor_id
        || binding.action() != req.action
        || binding.host_step_commitment() != actual_commitment
        || earliest < binding.effective_not_before_unix()
        || latest_conservative >= binding.effective_expires_at_unix()
    {
        return Err(Box::new((
            authorized,
            HostError::ReverificationDenied(
                "re-verification binding does not match authenticated host IPC request or is outside its active validity window",
            ),
        )));
    }
    let conservative_wall_remaining_secs = binding
        .effective_expires_at_unix()
        .saturating_sub(latest_conservative);
    Ok(MintedHostStep {
        step: VerifiedHostStep {
            peer_identity,
            authorized,
            command,
            binding,
        },
        mono_at_wall_sample,
        conservative_wall_remaining_secs,
    })
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_action_matches_plan_kind_partition() {
        let action_idx: u8 = kani::any();
        kani::assume(action_idx < 7);
        let action = match action_idx {
            0 => TypedHostAction::InspectFacts,
            1 => TypedHostAction::ManagePackage,
            2 => TypedHostAction::ManageService,
            3 => TypedHostAction::ManageFile,
            4 => TypedHostAction::ApplyPolicySetting,
            5 => TypedHostAction::ScheduleReboot,
            _ => TypedHostAction::VerifyPostcondition,
        };

        let m_obs = action_matches_plan_kind(ActionKind::Observe, action);
        let m_ver = action_matches_plan_kind(ActionKind::Verify, action);
        let m_conv = action_matches_plan_kind(ActionKind::Converge, action);

        // Strict partition: every TypedHostAction belongs to exactly one ActionKind.
        let count = u8::from(m_obs) + u8::from(m_ver) + u8::from(m_conv);
        assert_eq!(count, 1);

        // Observe and Verify never admit mutating actions; Converge admits only mutating actions.
        if action.is_mutating() {
            assert!(m_conv);
            assert!(!m_obs);
            assert!(!m_ver);
        } else {
            assert!(!m_conv);
            assert!(m_obs != m_ver);
        }

        kani::cover!(m_obs);
        kani::cover!(m_ver);
        kani::cover!(m_conv);
    }
}

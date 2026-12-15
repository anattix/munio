//! Pure 16-state execution lifecycle machine for agent and agentless work items.
//!
//! This module is `#![no_std]`, forbids `unsafe` code, and performs zero IO. It encodes the
//! closed execution state vocabulary and pure transition function [`step`], guaranteeing:
//!
//! - [`ExecutionState::Succeeded`] is reachable exclusively from [`ExecutionState::Verifying`]
//!   upon [`ExecutionEvent::PostconditionsVerified`];
//! - connection loss transitions active execution states to [`ExecutionState::Unknown`];
//! - once a destructive step begins running, its [`DestructiveEffectStatus`] latches
//!   (`PotentiallyApplied` on [`ExecutionEvent::Start`], `Applied` upon entering
//!   [`ExecutionState::Verifying`], `Completed` on [`ExecutionEvent::PostconditionsVerified`])
//!   so retries cannot re-enter [`ExecutionState::Running`] after applied or uncertain outcomes
//!   unless [`ExecutionEvent::ReconcileToNotApplied`] explicitly proves an uncertain
//!   `PotentiallyApplied` attempt never mutated the target;
//! - once `Applied` or `Completed`, no transition sequence can ever re-enter
//!   [`ExecutionState::Running`].

use core::fmt;

/// Closed 16-state execution lifecycle shared by agent and agentless executors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum ExecutionState {
    /// Plan or step exists as an unevaluated draft.
    Draft = 0,
    /// Policy, capability, and target preconditions have been evaluated.
    Evaluated = 1,
    /// Waiting for independent tenant hardware quorum authorization.
    AwaitingApproval = 2,
    /// Required authorization is complete and valid; ready for lease issuance.
    Authorized = 3,
    /// Active execution lease has been issued for a target executor.
    Leased = 4,
    /// Artifacts and typed step inputs have been staged for execution.
    Staged = 5,
    /// Typed step action is actively running.
    Running = 6,
    /// Step initiated a planned reboot and awaits post-reboot checkpoint resumption.
    AwaitingReboot = 7,
    /// Step effect finished; postconditions are being independently verified.
    Verifying = 8,
    /// Postconditions were verified; step completed successfully.
    Succeeded = 9,
    /// Step or postcondition verification failed.
    Failed = 10,
    /// Operation was explicitly canceled before reaching a terminal state.
    Canceled = 11,
    /// Execution lease or horizon expired before completion.
    Expired = 12,
    /// Safety or policy gate observed an active unsafe veto (`blocked`).
    Blocked = 13,
    /// Transport or runtime interruption left remote state uncertain until reconciliation.
    Unknown = 14,
    /// Safety gate had missing, stale, conflicting, or unverified state (`safety-unknown`).
    SafetyUnknown = 15,
}

impl ExecutionState {
    /// All 16 execution states in discriminant order.
    pub const ALL: [Self; 16] = [
        Self::Draft,
        Self::Evaluated,
        Self::AwaitingApproval,
        Self::Authorized,
        Self::Leased,
        Self::Staged,
        Self::Running,
        Self::AwaitingReboot,
        Self::Verifying,
        Self::Succeeded,
        Self::Failed,
        Self::Canceled,
        Self::Expired,
        Self::Blocked,
        Self::Unknown,
        Self::SafetyUnknown,
    ];

    /// Canonical lowercase wire string for this execution state.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Evaluated => "evaluated",
            Self::AwaitingApproval => "awaiting-approval",
            Self::Authorized => "authorized",
            Self::Leased => "leased",
            Self::Staged => "staged",
            Self::Running => "running",
            Self::AwaitingReboot => "awaiting-reboot",
            Self::Verifying => "verifying",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Canceled => "canceled",
            Self::Expired => "expired",
            Self::Blocked => "blocked",
            Self::Unknown => "unknown",
            Self::SafetyUnknown => "safety-unknown",
        }
    }

    /// Parse a canonical lowercase wire execution state string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "draft" => Some(Self::Draft),
            "evaluated" => Some(Self::Evaluated),
            "awaiting-approval" => Some(Self::AwaitingApproval),
            "authorized" => Some(Self::Authorized),
            "leased" => Some(Self::Leased),
            "staged" => Some(Self::Staged),
            "running" => Some(Self::Running),
            "awaiting-reboot" => Some(Self::AwaitingReboot),
            "verifying" => Some(Self::Verifying),
            "succeeded" => Some(Self::Succeeded),
            "failed" => Some(Self::Failed),
            "canceled" => Some(Self::Canceled),
            "expired" => Some(Self::Expired),
            "blocked" => Some(Self::Blocked),
            "unknown" => Some(Self::Unknown),
            "safety-unknown" => Some(Self::SafetyUnknown),
            _ => None,
        }
    }

    /// Convert from discriminant `0..16`.
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Draft),
            1 => Some(Self::Evaluated),
            2 => Some(Self::AwaitingApproval),
            3 => Some(Self::Authorized),
            4 => Some(Self::Leased),
            5 => Some(Self::Staged),
            6 => Some(Self::Running),
            7 => Some(Self::AwaitingReboot),
            8 => Some(Self::Verifying),
            9 => Some(Self::Succeeded),
            10 => Some(Self::Failed),
            11 => Some(Self::Canceled),
            12 => Some(Self::Expired),
            13 => Some(Self::Blocked),
            14 => Some(Self::Unknown),
            15 => Some(Self::SafetyUnknown),
            _ => None,
        }
    }

    /// Returns `true` for terminal states that cannot be canceled.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Failed | Self::Canceled | Self::Expired
        )
    }
}

impl fmt::Display for ExecutionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether a step performs an irreversible/destructive mutation that must never re-execute once
/// its effect has been started, applied, or completed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationStepKind {
    /// Non-destructive step (observation, reversible change, or recoverable change).
    NonDestructive,
    /// Destructive step whose started/applied/completed effect must never re-enter
    /// [`ExecutionState::Running`] via retry unless an uncertain attempt is explicitly reconciled
    /// as not applied.
    Destructive,
}

/// Monotonic effect-application status for a destructive step.
///
/// For [`OperationStepKind::NonDestructive`] steps, this status is always
/// [`DestructiveEffectStatus::NotStarted`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum DestructiveEffectStatus {
    /// Destructive step has not started running (or an uncertain attempt was reconciled as not
    /// applied).
    NotStarted = 0,
    /// Destructive step entered [`ExecutionState::Running`] (or paused in
    /// [`ExecutionState::AwaitingReboot`]); remote mutation may have occurred.
    PotentiallyApplied = 1,
    /// Destructive step finished effect execution and entered [`ExecutionState::Verifying`];
    /// remote mutation is known applied even if postcondition verification fails or loses
    /// connectivity.
    Applied = 2,
    /// Destructive step's postconditions were verified ([`ExecutionState::Succeeded`]).
    Completed = 3,
}

impl DestructiveEffectStatus {
    /// All 4 destructive effect statuses in discriminant order.
    pub const ALL: [Self; 4] = [
        Self::NotStarted,
        Self::PotentiallyApplied,
        Self::Applied,
        Self::Completed,
    ];

    /// Canonical lowercase wire string for this destructive effect status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotStarted => "not-started",
            Self::PotentiallyApplied => "potentially-applied",
            Self::Applied => "applied",
            Self::Completed => "completed",
        }
    }

    /// Convert from discriminant `0..4`.
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::NotStarted),
            1 => Some(Self::PotentiallyApplied),
            2 => Some(Self::Applied),
            3 => Some(Self::Completed),
            _ => None,
        }
    }

    /// Returns `true` when retrying or re-starting a destructive step is blocked.
    #[must_use]
    pub const fn blocks_reexecution(self) -> bool {
        !matches!(self, Self::NotStarted)
    }

    /// Returns `true` once the destructive effect is known applied or completed and can never be
    /// cleared even by reconciliation.
    #[must_use]
    pub const fn is_irreversible(self) -> bool {
        matches!(self, Self::Applied | Self::Completed)
    }
}

impl fmt::Display for DestructiveEffectStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Monotonic prerequisite checkpoint recording the highest authorization, lease, and staging
/// gate satisfied by the current execution lifecycle state.
///
/// Retries from `Blocked`, `SafetyUnknown`, `Expired`, or pre-start `Failed` states return
/// strictly to the checkpoint recorded here so no retry path can skip evaluation, approval,
/// fresh lease issuance after expiry, or input staging.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PrerequisiteStage {
    /// Draft only; evaluation and authorization have not yet completed.
    Draft = 0,
    /// Preconditions evaluated; authorization or approval has not yet completed.
    Evaluated = 1,
    /// Waiting for tenant hardware quorum approval.
    AwaitingApproval = 2,
    /// Authorization completed, but no active execution lease is currently held.
    Authorized = 3,
    /// Active execution lease held; inputs not yet staged.
    Leased = 4,
    /// Active execution lease held and inputs staged.
    Staged = 5,
}

impl PrerequisiteStage {
    /// All six prerequisite stages in canonical discriminant order.
    pub const ALL: [Self; 6] = [
        Self::Draft,
        Self::Evaluated,
        Self::AwaitingApproval,
        Self::Authorized,
        Self::Leased,
        Self::Staged,
    ];

    /// Canonical wire string for this prerequisite stage.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Evaluated => "evaluated",
            Self::AwaitingApproval => "awaiting-approval",
            Self::Authorized => "authorized",
            Self::Leased => "leased",
            Self::Staged => "staged",
        }
    }

    /// Parse a canonical wire string into a [`PrerequisiteStage`].
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "draft" => Some(Self::Draft),
            "evaluated" => Some(Self::Evaluated),
            "awaiting-approval" => Some(Self::AwaitingApproval),
            "authorized" => Some(Self::Authorized),
            "leased" => Some(Self::Leased),
            "staged" => Some(Self::Staged),
            _ => None,
        }
    }

    /// Convert from discriminant `0..6`.
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Draft),
            1 => Some(Self::Evaluated),
            2 => Some(Self::AwaitingApproval),
            3 => Some(Self::Authorized),
            4 => Some(Self::Leased),
            5 => Some(Self::Staged),
            _ => None,
        }
    }

    /// Returns `true` once the step has passed authorization (`Authorized`, `Leased`, or `Staged`).
    #[must_use]
    pub const fn is_authorized(self) -> bool {
        matches!(self, Self::Authorized | Self::Leased | Self::Staged)
    }

    /// Returns `true` when an active execution lease is held (`Leased` or `Staged`).
    #[must_use]
    pub const fn has_active_lease(self) -> bool {
        matches!(self, Self::Leased | Self::Staged)
    }

    /// Target lifecycle state when retrying from a recoverable state at this prerequisite stage.
    #[must_use]
    pub const fn retry_target_state(self) -> ExecutionState {
        match self {
            Self::Draft => ExecutionState::Draft,
            Self::Evaluated => ExecutionState::Evaluated,
            Self::AwaitingApproval => ExecutionState::AwaitingApproval,
            Self::Authorized => ExecutionState::Authorized,
            Self::Leased => ExecutionState::Leased,
            Self::Staged => ExecutionState::Staged,
        }
    }
}

impl fmt::Display for PrerequisiteStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Pure state snapshot carried by the execution state machine across transitions and attempts.
///
/// All fields are private so callers cannot forge prerequisite authorization, active leases,
/// execution start evidence, or destructive effect latches; states are constructed exclusively via
/// [`ExecutionMachineState::new`], [`ExecutionMachineState::rehydrate`], or [`step`].
///
/// ```compile_fail
/// use munio_kernel::exec_state::{
///     DestructiveEffectStatus, ExecutionMachineState, ExecutionState, OperationStepKind,
///     PrerequisiteStage,
/// };
///
/// let _forged = ExecutionMachineState {
///     state: ExecutionState::Failed,
///     step_kind: OperationStepKind::Destructive,
///     attempt: 1,
///     postconditions_verified: false,
///     destructive_effect: DestructiveEffectStatus::NotStarted,
///     prerequisite: PrerequisiteStage::Staged,
///     execution_started: false,
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExecutionMachineState {
    state: ExecutionState,
    step_kind: OperationStepKind,
    attempt: u32,
    postconditions_verified: bool,
    destructive_effect: DestructiveEffectStatus,
    prerequisite: PrerequisiteStage,
    execution_started: bool,
}

impl ExecutionMachineState {
    /// Create a fresh execution state machine starting in [`ExecutionState::Draft`].
    #[must_use]
    pub const fn new(step_kind: OperationStepKind) -> Self {
        Self {
            state: ExecutionState::Draft,
            step_kind,
            attempt: 0,
            postconditions_verified: false,
            destructive_effect: DestructiveEffectStatus::NotStarted,
            prerequisite: PrerequisiteStage::Draft,
            execution_started: false,
        }
    }

    /// Rehydrate an execution state snapshot from durable storage after enforcing all structural,
    /// prerequisite, lease, start-evidence, and destructive-effect invariants.
    ///
    /// # Errors
    ///
    /// Returns [`ExecStateError::InvalidSnapshot`] when any field combination violates the
    /// execution state machine's reachability, prerequisite, or destructive-effect invariants.
    pub const fn rehydrate(
        state: ExecutionState,
        step_kind: OperationStepKind,
        attempt: u32,
        postconditions_verified: bool,
        destructive_effect: DestructiveEffectStatus,
        prerequisite: PrerequisiteStage,
        execution_started: bool,
    ) -> Result<Self, ExecStateError> {
        if matches!(step_kind, OperationStepKind::NonDestructive)
            && !matches!(destructive_effect, DestructiveEffectStatus::NotStarted)
        {
            return Err(ExecStateError::InvalidSnapshot);
        }
        if postconditions_verified != matches!(state, ExecutionState::Succeeded) {
            return Err(ExecStateError::InvalidSnapshot);
        }
        if !execution_started && !matches!(destructive_effect, DestructiveEffectStatus::NotStarted)
        {
            return Err(ExecStateError::InvalidSnapshot);
        }
        if execution_started && attempt == 0 {
            return Err(ExecStateError::InvalidSnapshot);
        }
        match state {
            ExecutionState::Draft => {
                if !matches!(prerequisite, PrerequisiteStage::Draft) || attempt > 0 {
                    return Err(ExecStateError::InvalidSnapshot);
                }
            }
            ExecutionState::Evaluated => {
                if !matches!(prerequisite, PrerequisiteStage::Evaluated) || attempt > 0 {
                    return Err(ExecStateError::InvalidSnapshot);
                }
            }
            ExecutionState::AwaitingApproval => {
                if !matches!(prerequisite, PrerequisiteStage::AwaitingApproval) || attempt > 0 {
                    return Err(ExecStateError::InvalidSnapshot);
                }
            }
            ExecutionState::Authorized => {
                if !matches!(prerequisite, PrerequisiteStage::Authorized) || execution_started {
                    return Err(ExecStateError::InvalidSnapshot);
                }
            }
            ExecutionState::Leased => {
                if !matches!(prerequisite, PrerequisiteStage::Leased) || execution_started {
                    return Err(ExecStateError::InvalidSnapshot);
                }
            }
            ExecutionState::Staged => {
                if !matches!(prerequisite, PrerequisiteStage::Staged) || execution_started {
                    return Err(ExecStateError::InvalidSnapshot);
                }
            }
            ExecutionState::Running
            | ExecutionState::AwaitingReboot
            | ExecutionState::Verifying
            | ExecutionState::Succeeded
            | ExecutionState::Unknown => {
                if !matches!(prerequisite, PrerequisiteStage::Staged) || !execution_started {
                    return Err(ExecStateError::InvalidSnapshot);
                }
            }
            ExecutionState::Expired => {
                if !matches!(prerequisite, PrerequisiteStage::Authorized) {
                    return Err(ExecStateError::InvalidSnapshot);
                }
            }
            ExecutionState::Failed => {
                if !prerequisite.is_authorized() {
                    return Err(ExecStateError::InvalidSnapshot);
                }
                if matches!(prerequisite, PrerequisiteStage::Authorized)
                    && (execution_started || attempt == 0)
                {
                    return Err(ExecStateError::InvalidSnapshot);
                }
                if execution_started && !matches!(prerequisite, PrerequisiteStage::Staged) {
                    return Err(ExecStateError::InvalidSnapshot);
                }
            }
            ExecutionState::Blocked | ExecutionState::SafetyUnknown | ExecutionState::Canceled => {
                if !prerequisite.is_authorized() && (attempt > 0 || execution_started) {
                    return Err(ExecStateError::InvalidSnapshot);
                }
                if execution_started && !matches!(prerequisite, PrerequisiteStage::Staged) {
                    return Err(ExecStateError::InvalidSnapshot);
                }
            }
        }
        if matches!(step_kind, OperationStepKind::Destructive) {
            if execution_started
                && matches!(destructive_effect, DestructiveEffectStatus::NotStarted)
            {
                return Err(ExecStateError::InvalidSnapshot);
            }
            if matches!(state, ExecutionState::Succeeded)
                != matches!(destructive_effect, DestructiveEffectStatus::Completed)
            {
                return Err(ExecStateError::InvalidSnapshot);
            }
            if matches!(
                state,
                ExecutionState::Running | ExecutionState::AwaitingReboot
            ) && !matches!(
                destructive_effect,
                DestructiveEffectStatus::PotentiallyApplied
            ) {
                return Err(ExecStateError::InvalidSnapshot);
            }
            if matches!(state, ExecutionState::Verifying)
                && !matches!(destructive_effect, DestructiveEffectStatus::Applied)
            {
                return Err(ExecStateError::InvalidSnapshot);
            }
            if matches!(
                state,
                ExecutionState::Blocked | ExecutionState::SafetyUnknown
            ) && matches!(
                destructive_effect,
                DestructiveEffectStatus::Applied | DestructiveEffectStatus::Completed
            ) {
                return Err(ExecStateError::InvalidSnapshot);
            }
            if matches!(state, ExecutionState::Unknown) && !destructive_effect.blocks_reexecution()
            {
                return Err(ExecStateError::InvalidSnapshot);
            }
        }
        Ok(Self {
            state,
            step_kind,
            attempt,
            postconditions_verified,
            destructive_effect,
            prerequisite,
            execution_started,
        })
    }

    /// Current lifecycle state.
    #[must_use]
    pub const fn state(self) -> ExecutionState {
        self.state
    }

    /// Destructiveness classification of the step.
    #[must_use]
    pub const fn step_kind(self) -> OperationStepKind {
        self.step_kind
    }

    /// Monotonic attempt counter (0 before first run, incremented on initial start and retries).
    #[must_use]
    pub const fn attempt(self) -> u32 {
        self.attempt
    }

    /// Whether postconditions were explicitly verified for the current attempt.
    #[must_use]
    pub const fn postconditions_verified(self) -> bool {
        self.postconditions_verified
    }

    /// Monotonic destructive effect latch status.
    #[must_use]
    pub const fn destructive_effect(self) -> DestructiveEffectStatus {
        self.destructive_effect
    }

    /// Highest prerequisite checkpoint satisfied for this lifecycle state.
    #[must_use]
    pub const fn prerequisite(self) -> PrerequisiteStage {
        self.prerequisite
    }

    /// Returns `true` if `ExecutionEvent::Start` has already executed for the current attempt
    /// without being cleared by `ReconcileToNotApplied` or a subsequent `Retry`.
    #[must_use]
    pub const fn execution_started(self) -> bool {
        self.execution_started
    }

    /// Returns `true` once a destructive step has completed with verified postconditions.
    #[must_use]
    pub const fn destructive_completed(self) -> bool {
        matches!(self.step_kind, OperationStepKind::Destructive)
            && matches!(self.destructive_effect, DestructiveEffectStatus::Completed)
    }

    /// Returns `true` when a destructive step cannot be retried or re-started without explicit
    /// not-applied reconciliation.
    #[must_use]
    pub const fn is_destructive_reexecution_blocked(self) -> bool {
        matches!(self.step_kind, OperationStepKind::Destructive)
            && self.destructive_effect.blocks_reexecution()
    }
}

/// Deterministic event alphabet accepted by [`step`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ExecutionEvent {
    /// Draft passed planning and precondition evaluation (`draft -> evaluated`).
    Evaluate = 0,
    /// Evaluated step requires tenant hardware quorum approval (`evaluated -> awaiting-approval`).
    RequireApproval = 1,
    /// Evaluated step requires no additional quorum (`evaluated -> authorized`).
    AuthorizeDirectly = 2,
    /// Tenant hardware quorum verified (`awaiting-approval -> authorized`).
    Approve = 3,
    /// Execution lease bound to executor (`authorized -> leased`).
    IssueLease = 4,
    /// Step inputs and content verified and staged (`leased -> staged`).
    StageInputs = 5,
    /// Executor starts running the staged step (`staged -> running`).
    Start = 6,
    /// Running step triggers a planned reboot checkpoint (`running -> awaiting-reboot`).
    RequestReboot = 7,
    /// Host resumed after reboot and still has remaining pre-verification work
    /// (`awaiting-reboot -> running`).
    ResumeAfterRebootToRunning = 8,
    /// Host resumed after reboot with effect already applied (`awaiting-reboot -> verifying`).
    ResumeAfterRebootToVerifying = 9,
    /// Step effect finished; begin independent postcondition checks (`running -> verifying`).
    BeginVerify = 10,
    /// Independent postcondition checks succeeded (`verifying -> succeeded`).
    PostconditionsVerified = 11,
    /// Independent postcondition checks failed (`verifying -> failed`).
    PostconditionsFailed = 12,
    /// Active step failed prior to postcondition verification (`staged|running|awaiting-reboot -> failed`).
    ExecutionFailed = 13,
    /// Connection or runtime channel lost mid-flight (`leased|staged -> failed`,
    /// `running|awaiting-reboot|verifying -> unknown`).
    ConnectionLost = 14,
    /// Durable receipt reconciliation proved effect completed and awaits verification
    /// (`unknown -> verifying`).
    ReconcileToVerifying = 15,
    /// Durable receipt reconciliation proved attempt failed (`unknown -> failed`).
    ReconcileToFailed = 16,
    /// Safety gate observed an active unsafe veto (`-> blocked`).
    SafetyBlocked = 17,
    /// Safety gate observed missing, stale, or conflicting data (`-> safety-unknown`).
    SafetyIndeterminate = 18,
    /// Execution lease or horizon expired (`-> expired`).
    ExpireLease = 19,
    /// Explicit cancellation of any non-terminal state (`-> canceled`).
    Cancel = 20,
    /// Retry from a recoverable state, returning strictly to the highest prerequisite stage
    /// satisfied (`draft`/`evaluated`/`awaiting-approval`/`authorized`/`leased`/`staged`).
    Retry = 21,
    /// Durable receipt reconciliation proved an uncertain destructive attempt (`PotentiallyApplied`)
    /// never applied its effect on target (`unknown -> failed`, or `expired|failed|blocked|safety-unknown`
    /// when `execution_started` is true), clearing the uncertain latch so an explicit retry may proceed.
    /// Forbidden once `Applied` or `Completed`.
    ReconcileToNotApplied = 22,
    /// Explicit safety-gate clearance exiting `blocked` or `safety-unknown`, capping any prior
    /// `staged` prerequisite back to `leased` so inputs must be re-staged before `start`, and
    /// advancing the attempt counter when already authorized. Forbidden for destructive steps while
    /// an effect latch blocks re-execution.
    SafetyCleared = 23,
}

impl ExecutionEvent {
    /// All 24 events in discriminant order.
    pub const ALL: [Self; 24] = [
        Self::Evaluate,
        Self::RequireApproval,
        Self::AuthorizeDirectly,
        Self::Approve,
        Self::IssueLease,
        Self::StageInputs,
        Self::Start,
        Self::RequestReboot,
        Self::ResumeAfterRebootToRunning,
        Self::ResumeAfterRebootToVerifying,
        Self::BeginVerify,
        Self::PostconditionsVerified,
        Self::PostconditionsFailed,
        Self::ExecutionFailed,
        Self::ConnectionLost,
        Self::ReconcileToVerifying,
        Self::ReconcileToFailed,
        Self::SafetyBlocked,
        Self::SafetyIndeterminate,
        Self::ExpireLease,
        Self::Cancel,
        Self::Retry,
        Self::ReconcileToNotApplied,
        Self::SafetyCleared,
    ];

    /// Convert from discriminant `0..24`.
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Evaluate),
            1 => Some(Self::RequireApproval),
            2 => Some(Self::AuthorizeDirectly),
            3 => Some(Self::Approve),
            4 => Some(Self::IssueLease),
            5 => Some(Self::StageInputs),
            6 => Some(Self::Start),
            7 => Some(Self::RequestReboot),
            8 => Some(Self::ResumeAfterRebootToRunning),
            9 => Some(Self::ResumeAfterRebootToVerifying),
            10 => Some(Self::BeginVerify),
            11 => Some(Self::PostconditionsVerified),
            12 => Some(Self::PostconditionsFailed),
            13 => Some(Self::ExecutionFailed),
            14 => Some(Self::ConnectionLost),
            15 => Some(Self::ReconcileToVerifying),
            16 => Some(Self::ReconcileToFailed),
            17 => Some(Self::SafetyBlocked),
            18 => Some(Self::SafetyIndeterminate),
            19 => Some(Self::ExpireLease),
            20 => Some(Self::Cancel),
            21 => Some(Self::Retry),
            22 => Some(Self::ReconcileToNotApplied),
            23 => Some(Self::SafetyCleared),
            _ => None,
        }
    }
}

/// Deterministic error returned when [`step`] or [`ExecutionMachineState::rehydrate`] rejects an
/// illegal, unsafe, or structurally inconsistent state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ExecStateError {
    /// The `(state, event)` transition is not permitted by the execution state machine.
    InvalidTransition {
        /// Current state before the rejected transition.
        from: ExecutionState,
        /// Rejected event.
        event: ExecutionEvent,
    },
    /// A started, applied, or completed destructive step cannot be retried, re-started, or
    /// cleared against its irreversible latch.
    CompletedDestructiveReexecutionForbidden,
    /// Attempt counter reached `u32::MAX` and cannot increment further.
    AttemptCounterOverflow,
    /// Rehydrated snapshot fields violate the execution state machine invariants.
    InvalidSnapshot,
}

impl fmt::Display for ExecStateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTransition { from, event } => write!(
                f,
                "exec_state: invalid transition from `{from}` on event `{event:?}`"
            ),
            Self::CompletedDestructiveReexecutionForbidden => f.write_str(
                "exec_state: started, applied, or completed destructive step cannot be retried or re-executed",
            ),
            Self::AttemptCounterOverflow => {
                f.write_str("exec_state: attempt counter overflowed u32::MAX")
            }
            Self::InvalidSnapshot => {
                f.write_str("exec_state: snapshot violates execution state machine invariants")
            }
        }
    }
}

impl core::error::Error for ExecStateError {}

const fn normalize_destructive_effect(current: ExecutionMachineState) -> DestructiveEffectStatus {
    match current.step_kind {
        OperationStepKind::NonDestructive => DestructiveEffectStatus::NotStarted,
        OperationStepKind::Destructive => {
            if matches!(current.state, ExecutionState::Succeeded) {
                DestructiveEffectStatus::Completed
            } else {
                current.destructive_effect
            }
        }
    }
}

const fn latch_applied(
    step_kind: OperationStepKind,
    current_effect: DestructiveEffectStatus,
) -> DestructiveEffectStatus {
    match step_kind {
        OperationStepKind::NonDestructive => DestructiveEffectStatus::NotStarted,
        OperationStepKind::Destructive => match current_effect {
            DestructiveEffectStatus::Completed => DestructiveEffectStatus::Completed,
            DestructiveEffectStatus::NotStarted
            | DestructiveEffectStatus::PotentiallyApplied
            | DestructiveEffectStatus::Applied => DestructiveEffectStatus::Applied,
        },
    }
}

const fn transition_state(
    current: ExecutionMachineState,
    state: ExecutionState,
    attempt: u32,
    postconditions_verified: bool,
    destructive_effect: DestructiveEffectStatus,
    prerequisite: PrerequisiteStage,
    execution_started: bool,
) -> ExecutionMachineState {
    ExecutionMachineState {
        state,
        step_kind: current.step_kind,
        attempt,
        postconditions_verified,
        destructive_effect,
        prerequisite,
        execution_started,
    }
}

/// Execute one pure state transition of the execution lifecycle machine.
///
/// # Errors
///
/// Returns:
/// - [`ExecStateError::CompletedDestructiveReexecutionForbidden`] if a started, applied, or
///   completed destructive step attempts to retry, re-start, or clear an irreversible latch;
/// - [`ExecStateError::AttemptCounterOverflow`] if incrementing `attempt` would overflow `u32::MAX`;
/// - [`ExecStateError::InvalidTransition`] for any other forbidden `(state, event)` pair.
pub const fn step(
    current: ExecutionMachineState,
    event: ExecutionEvent,
) -> Result<ExecutionMachineState, ExecStateError> {
    let effect = normalize_destructive_effect(current);
    let is_destructive = matches!(current.step_kind, OperationStepKind::Destructive);

    match event {
        ExecutionEvent::Evaluate => match current.state {
            ExecutionState::Draft => Ok(transition_state(
                current,
                ExecutionState::Evaluated,
                current.attempt,
                false,
                effect,
                PrerequisiteStage::Evaluated,
                false,
            )),
            from => Err(ExecStateError::InvalidTransition { from, event }),
        },
        ExecutionEvent::RequireApproval => match current.state {
            ExecutionState::Evaluated => Ok(transition_state(
                current,
                ExecutionState::AwaitingApproval,
                current.attempt,
                false,
                effect,
                PrerequisiteStage::AwaitingApproval,
                false,
            )),
            from => Err(ExecStateError::InvalidTransition { from, event }),
        },
        ExecutionEvent::AuthorizeDirectly => match current.state {
            ExecutionState::Evaluated => Ok(transition_state(
                current,
                ExecutionState::Authorized,
                current.attempt,
                false,
                effect,
                PrerequisiteStage::Authorized,
                false,
            )),
            from => Err(ExecStateError::InvalidTransition { from, event }),
        },
        ExecutionEvent::Approve => match current.state {
            ExecutionState::AwaitingApproval => Ok(transition_state(
                current,
                ExecutionState::Authorized,
                current.attempt,
                false,
                effect,
                PrerequisiteStage::Authorized,
                false,
            )),
            from => Err(ExecStateError::InvalidTransition { from, event }),
        },
        ExecutionEvent::IssueLease => match current.state {
            ExecutionState::Authorized => Ok(transition_state(
                current,
                ExecutionState::Leased,
                current.attempt,
                false,
                effect,
                PrerequisiteStage::Leased,
                false,
            )),
            from => Err(ExecStateError::InvalidTransition { from, event }),
        },
        ExecutionEvent::StageInputs => match current.state {
            ExecutionState::Leased => Ok(transition_state(
                current,
                ExecutionState::Staged,
                current.attempt,
                false,
                effect,
                PrerequisiteStage::Staged,
                false,
            )),
            from => Err(ExecStateError::InvalidTransition { from, event }),
        },
        ExecutionEvent::Start => {
            if is_destructive && effect.blocks_reexecution() {
                return Err(ExecStateError::CompletedDestructiveReexecutionForbidden);
            }
            match current.state {
                ExecutionState::Staged
                    if matches!(current.prerequisite, PrerequisiteStage::Staged) =>
                {
                    let next_attempt = if current.attempt == 0 {
                        1
                    } else {
                        current.attempt
                    };
                    let next_effect = if is_destructive {
                        DestructiveEffectStatus::PotentiallyApplied
                    } else {
                        DestructiveEffectStatus::NotStarted
                    };
                    Ok(transition_state(
                        current,
                        ExecutionState::Running,
                        next_attempt,
                        false,
                        next_effect,
                        PrerequisiteStage::Staged,
                        true,
                    ))
                }
                from => Err(ExecStateError::InvalidTransition { from, event }),
            }
        }
        ExecutionEvent::RequestReboot => match current.state {
            ExecutionState::Running => Ok(transition_state(
                current,
                ExecutionState::AwaitingReboot,
                current.attempt,
                false,
                effect,
                current.prerequisite,
                current.execution_started,
            )),
            from => Err(ExecStateError::InvalidTransition { from, event }),
        },
        ExecutionEvent::ResumeAfterRebootToRunning => {
            if is_destructive && effect.is_irreversible() {
                return Err(ExecStateError::CompletedDestructiveReexecutionForbidden);
            }
            match current.state {
                ExecutionState::AwaitingReboot => {
                    let next_effect = if is_destructive {
                        DestructiveEffectStatus::PotentiallyApplied
                    } else {
                        DestructiveEffectStatus::NotStarted
                    };
                    Ok(transition_state(
                        current,
                        ExecutionState::Running,
                        current.attempt,
                        false,
                        next_effect,
                        current.prerequisite,
                        current.execution_started,
                    ))
                }
                from => Err(ExecStateError::InvalidTransition { from, event }),
            }
        }
        ExecutionEvent::ResumeAfterRebootToVerifying => match current.state {
            ExecutionState::AwaitingReboot => Ok(transition_state(
                current,
                ExecutionState::Verifying,
                current.attempt,
                false,
                latch_applied(current.step_kind, effect),
                current.prerequisite,
                current.execution_started,
            )),
            from => Err(ExecStateError::InvalidTransition { from, event }),
        },
        ExecutionEvent::BeginVerify => match current.state {
            ExecutionState::Running => Ok(transition_state(
                current,
                ExecutionState::Verifying,
                current.attempt,
                false,
                latch_applied(current.step_kind, effect),
                current.prerequisite,
                current.execution_started,
            )),
            from => Err(ExecStateError::InvalidTransition { from, event }),
        },
        ExecutionEvent::PostconditionsVerified => match current.state {
            ExecutionState::Verifying => {
                let next_effect = if is_destructive {
                    DestructiveEffectStatus::Completed
                } else {
                    DestructiveEffectStatus::NotStarted
                };
                Ok(transition_state(
                    current,
                    ExecutionState::Succeeded,
                    current.attempt,
                    true,
                    next_effect,
                    current.prerequisite,
                    current.execution_started,
                ))
            }
            from => Err(ExecStateError::InvalidTransition { from, event }),
        },
        ExecutionEvent::PostconditionsFailed => match current.state {
            ExecutionState::Verifying => Ok(transition_state(
                current,
                ExecutionState::Failed,
                current.attempt,
                false,
                latch_applied(current.step_kind, effect),
                current.prerequisite,
                current.execution_started,
            )),
            from => Err(ExecStateError::InvalidTransition { from, event }),
        },
        ExecutionEvent::ExecutionFailed => match current.state {
            ExecutionState::Leased | ExecutionState::Staged => Ok(transition_state(
                current,
                ExecutionState::Failed,
                current.attempt,
                false,
                DestructiveEffectStatus::NotStarted,
                current.prerequisite,
                false,
            )),
            ExecutionState::Running | ExecutionState::AwaitingReboot => Ok(transition_state(
                current,
                ExecutionState::Failed,
                current.attempt,
                false,
                effect,
                current.prerequisite,
                current.execution_started,
            )),
            from => Err(ExecStateError::InvalidTransition { from, event }),
        },
        ExecutionEvent::ConnectionLost => match current.state {
            ExecutionState::Leased | ExecutionState::Staged => Ok(transition_state(
                current,
                ExecutionState::Failed,
                current.attempt,
                false,
                DestructiveEffectStatus::NotStarted,
                current.prerequisite,
                false,
            )),
            ExecutionState::Running
            | ExecutionState::AwaitingReboot
            | ExecutionState::Verifying => {
                let next_effect = if matches!(current.state, ExecutionState::Verifying) {
                    latch_applied(current.step_kind, effect)
                } else {
                    effect
                };
                Ok(transition_state(
                    current,
                    ExecutionState::Unknown,
                    current.attempt,
                    false,
                    next_effect,
                    current.prerequisite,
                    current.execution_started,
                ))
            }
            from => Err(ExecStateError::InvalidTransition { from, event }),
        },
        ExecutionEvent::ReconcileToVerifying => match current.state {
            ExecutionState::Unknown
                if current.execution_started
                    && current.attempt > 0
                    && matches!(current.prerequisite, PrerequisiteStage::Staged)
                    && (!is_destructive || effect.blocks_reexecution()) =>
            {
                Ok(transition_state(
                    current,
                    ExecutionState::Verifying,
                    current.attempt,
                    false,
                    latch_applied(current.step_kind, effect),
                    current.prerequisite,
                    true,
                ))
            }
            from => Err(ExecStateError::InvalidTransition { from, event }),
        },
        ExecutionEvent::ReconcileToFailed => match current.state {
            ExecutionState::Unknown => Ok(transition_state(
                current,
                ExecutionState::Failed,
                current.attempt,
                false,
                effect,
                current.prerequisite,
                current.execution_started,
            )),
            from => Err(ExecStateError::InvalidTransition { from, event }),
        },
        ExecutionEvent::ReconcileToNotApplied => {
            if is_destructive && effect.is_irreversible() {
                return Err(ExecStateError::CompletedDestructiveReexecutionForbidden);
            }
            match current.state {
                ExecutionState::Unknown => Ok(transition_state(
                    current,
                    ExecutionState::Failed,
                    current.attempt,
                    false,
                    DestructiveEffectStatus::NotStarted,
                    current.prerequisite,
                    false,
                )),
                ExecutionState::Expired | ExecutionState::Failed if current.execution_started => {
                    Ok(transition_state(
                        current,
                        ExecutionState::Failed,
                        current.attempt,
                        false,
                        DestructiveEffectStatus::NotStarted,
                        current.prerequisite,
                        false,
                    ))
                }
                ExecutionState::Blocked | ExecutionState::SafetyUnknown
                    if current.execution_started =>
                {
                    // Reconciling a started step out of a safety-halted state clears the started
                    // latch into Failed while dropping any active-lease/staged prerequisite back
                    // to Authorized so a fresh lease + safety check is required before retry.
                    Ok(transition_state(
                        current,
                        ExecutionState::Failed,
                        current.attempt,
                        false,
                        DestructiveEffectStatus::NotStarted,
                        PrerequisiteStage::Authorized,
                        false,
                    ))
                }
                from => Err(ExecStateError::InvalidTransition { from, event }),
            }
        }
        ExecutionEvent::SafetyBlocked => match current.state {
            ExecutionState::Draft
            | ExecutionState::Evaluated
            | ExecutionState::AwaitingApproval
            | ExecutionState::Authorized
            | ExecutionState::Leased
            | ExecutionState::Staged
            | ExecutionState::Running
            | ExecutionState::AwaitingReboot => Ok(transition_state(
                current,
                ExecutionState::Blocked,
                current.attempt,
                false,
                effect,
                current.prerequisite,
                current.execution_started,
            )),
            from => Err(ExecStateError::InvalidTransition { from, event }),
        },
        ExecutionEvent::SafetyIndeterminate => match current.state {
            ExecutionState::Draft
            | ExecutionState::Evaluated
            | ExecutionState::AwaitingApproval
            | ExecutionState::Authorized
            | ExecutionState::Leased
            | ExecutionState::Staged
            | ExecutionState::Running
            | ExecutionState::AwaitingReboot => Ok(transition_state(
                current,
                ExecutionState::SafetyUnknown,
                current.attempt,
                false,
                effect,
                current.prerequisite,
                current.execution_started,
            )),
            from => Err(ExecStateError::InvalidTransition { from, event }),
        },
        ExecutionEvent::ExpireLease => match current.state {
            ExecutionState::Authorized
            | ExecutionState::Leased
            | ExecutionState::Staged
            | ExecutionState::Running
            | ExecutionState::AwaitingReboot
            | ExecutionState::Verifying
            | ExecutionState::Unknown => {
                let next_effect = if matches!(current.state, ExecutionState::Verifying) {
                    latch_applied(current.step_kind, effect)
                } else {
                    effect
                };
                Ok(transition_state(
                    current,
                    ExecutionState::Expired,
                    current.attempt,
                    false,
                    next_effect,
                    PrerequisiteStage::Authorized,
                    current.execution_started,
                ))
            }
            ExecutionState::Blocked | ExecutionState::SafetyUnknown
                if current.prerequisite.is_authorized() =>
            {
                Ok(transition_state(
                    current,
                    ExecutionState::Expired,
                    current.attempt,
                    false,
                    effect,
                    PrerequisiteStage::Authorized,
                    current.execution_started,
                ))
            }
            from => Err(ExecStateError::InvalidTransition { from, event }),
        },
        ExecutionEvent::Cancel => {
            if current.state.is_terminal() {
                Err(ExecStateError::InvalidTransition {
                    from: current.state,
                    event,
                })
            } else {
                let next_effect = if matches!(current.state, ExecutionState::Verifying) {
                    latch_applied(current.step_kind, effect)
                } else {
                    effect
                };
                Ok(transition_state(
                    current,
                    ExecutionState::Canceled,
                    current.attempt,
                    false,
                    next_effect,
                    current.prerequisite,
                    current.execution_started,
                ))
            }
        }
        ExecutionEvent::Retry => {
            if is_destructive && effect.blocks_reexecution() {
                return Err(ExecStateError::CompletedDestructiveReexecutionForbidden);
            }
            match current.state {
                ExecutionState::Failed | ExecutionState::Expired | ExecutionState::Unknown => {
                    let target = current.prerequisite.retry_target_state();
                    let next_attempt = if current.prerequisite.is_authorized() {
                        let Some(next) = current.attempt.checked_add(1) else {
                            return Err(ExecStateError::AttemptCounterOverflow);
                        };
                        next
                    } else {
                        current.attempt
                    };
                    Ok(transition_state(
                        current,
                        target,
                        next_attempt,
                        false,
                        DestructiveEffectStatus::NotStarted,
                        current.prerequisite,
                        false,
                    ))
                }
                from => Err(ExecStateError::InvalidTransition { from, event }),
            }
        }
        ExecutionEvent::SafetyCleared => {
            if is_destructive && effect.blocks_reexecution() {
                return Err(ExecStateError::CompletedDestructiveReexecutionForbidden);
            }
            match current.state {
                ExecutionState::Blocked | ExecutionState::SafetyUnknown => {
                    let cleared_prereq = match current.prerequisite {
                        PrerequisiteStage::Staged => PrerequisiteStage::Leased,
                        other => other,
                    };
                    let target = cleared_prereq.retry_target_state();
                    let next_attempt = if current.prerequisite.is_authorized() {
                        let Some(next) = current.attempt.checked_add(1) else {
                            return Err(ExecStateError::AttemptCounterOverflow);
                        };
                        next
                    } else {
                        current.attempt
                    };
                    Ok(transition_state(
                        current,
                        target,
                        next_attempt,
                        false,
                        DestructiveEffectStatus::NotStarted,
                        cleared_prereq,
                        false,
                    ))
                }
                from => Err(ExecStateError::InvalidTransition { from, event }),
            }
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(2)]
    #[kani::solver(cadical)]
    fn kani_exec_state_success_needs_postcondition() {
        let state_raw: u8 = kani::any();
        kani::assume(state_raw < 16);
        let Some(state) = ExecutionState::from_u8(state_raw) else {
            return;
        };
        let event_raw: u8 = kani::any();
        kani::assume(event_raw < 24);
        let Some(event) = ExecutionEvent::from_u8(event_raw) else {
            return;
        };
        let is_destructive: bool = kani::any();
        let attempt: u32 = kani::any();
        let postconditions_verified: bool = kani::any();
        let effect_raw: u8 = kani::any();
        kani::assume(effect_raw < 4);
        let Some(destructive_effect) = DestructiveEffectStatus::from_u8(effect_raw) else {
            return;
        };

        let prereq_raw: u8 = kani::any();
        kani::assume(prereq_raw < 6);
        let Some(prerequisite) = PrerequisiteStage::from_u8(prereq_raw) else {
            return;
        };
        let execution_started: bool = kani::any();

        let Ok(cur) = ExecutionMachineState::rehydrate(
            state,
            if is_destructive {
                OperationStepKind::Destructive
            } else {
                OperationStepKind::NonDestructive
            },
            attempt,
            postconditions_verified,
            destructive_effect,
            prerequisite,
            execution_started,
        ) else {
            return;
        };

        let res = step(cur, event);
        if let Ok(next) = res {
            if next.state == ExecutionState::Succeeded {
                assert_eq!(cur.state, ExecutionState::Verifying);
                assert_eq!(event, ExecutionEvent::PostconditionsVerified);
                assert!(next.postconditions_verified);
            }
            if event == ExecutionEvent::ConnectionLost {
                if matches!(cur.state, ExecutionState::Leased | ExecutionState::Staged) {
                    assert_eq!(next.state, ExecutionState::Failed);
                    assert!(!next.execution_started);
                } else {
                    assert_eq!(next.state, ExecutionState::Unknown);
                    assert!(next.execution_started);
                }
                assert!(!next.postconditions_verified);
            }
            if event == ExecutionEvent::ReconcileToVerifying {
                assert!(cur.execution_started);
                assert!(cur.attempt > 0);
                assert_eq!(next.attempt, cur.attempt);
            }
        }

        kani::cover!(
            matches!(
                res,
                Ok(ExecutionMachineState {
                    state: ExecutionState::Succeeded,
                    postconditions_verified: true,
                    ..
                })
            ),
            "succeeded reached via verified postconditions"
        );
        kani::cover!(
            matches!(
                res,
                Ok(ExecutionMachineState {
                    state: ExecutionState::Unknown,
                    ..
                })
            ),
            "post-start connection loss yields unknown"
        );
        kani::cover!(
            event == ExecutionEvent::ConnectionLost
                && matches!(
                    res,
                    Ok(ExecutionMachineState {
                        state: ExecutionState::Failed,
                        ..
                    })
                ),
            "pre-start connection loss yields failed"
        );
    }

    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(cadical)]
    fn kani_exec_state_prereq_and_lease_enforced() {
        // Branch 1: from any pre-authorization state (Draft/Evaluated/AwaitingApproval or
        // Blocked/SafetyUnknown entered prior to authorization), no sequence of up to 4 events
        // that omits AuthorizeDirectly and Approve can ever reach Authorized, Leased, Staged,
        // or Running.
        let state_raw: u8 = kani::any();
        kani::assume(state_raw < 16);
        let Some(start_state) = ExecutionState::from_u8(state_raw) else {
            return;
        };
        let prereq_raw: u8 = kani::any();
        kani::assume(prereq_raw < 3);
        let Some(start_prereq) = PrerequisiteStage::from_u8(prereq_raw) else {
            return;
        };
        let is_destructive: bool = kani::any();
        let kind = if is_destructive {
            OperationStepKind::Destructive
        } else {
            OperationStepKind::NonDestructive
        };
        let pre_attempt: u32 = kani::any();
        let pre_effect_raw: u8 = kani::any();
        kani::assume(pre_effect_raw < 4);
        let Some(pre_effect) = DestructiveEffectStatus::from_u8(pre_effect_raw) else {
            return;
        };
        let pre_started: bool = kani::any();
        if let Ok(mut cur) = ExecutionMachineState::rehydrate(
            start_state,
            kind,
            pre_attempt,
            false,
            pre_effect,
            start_prereq,
            pre_started,
        ) {
            let mut i = 0;
            while i < 4 {
                let ev_raw: u8 = kani::any();
                kani::assume(ev_raw < 24);
                kani::assume(ev_raw != ExecutionEvent::AuthorizeDirectly as u8);
                kani::assume(ev_raw != ExecutionEvent::Approve as u8);
                if let Some(ev) = ExecutionEvent::from_u8(ev_raw)
                    && let Ok(next) = step(cur, ev)
                {
                    assert!(!next.prerequisite.is_authorized());
                    assert!(!matches!(
                        next.state,
                        ExecutionState::Authorized
                            | ExecutionState::Leased
                            | ExecutionState::Staged
                            | ExecutionState::Running
                    ));
                    cur = next;
                }
                i += 1;
            }
        }

        // Branch 2: from any valid Expired state (both NonDestructive and Destructive, across all
        // valid effect statuses), no sequence of up to 4 events omitting IssueLease can ever reach
        // Leased, Staged, or Running.
        let exp_attempt: u32 = kani::any();
        let exp_started: bool = kani::any();
        let exp_is_destructive: bool = kani::any();
        let exp_kind = if exp_is_destructive {
            OperationStepKind::Destructive
        } else {
            OperationStepKind::NonDestructive
        };
        let exp_effect_raw: u8 = kani::any();
        kani::assume(exp_effect_raw < 4);
        let Some(exp_effect) = DestructiveEffectStatus::from_u8(exp_effect_raw) else {
            return;
        };
        if let Ok(mut exp) = ExecutionMachineState::rehydrate(
            ExecutionState::Expired,
            exp_kind,
            exp_attempt,
            false,
            exp_effect,
            PrerequisiteStage::Authorized,
            exp_started,
        ) {
            let mut j = 0;
            while j < 4 {
                let ev_raw: u8 = kani::any();
                kani::assume(ev_raw < 24);
                kani::assume(ev_raw != ExecutionEvent::IssueLease as u8);
                if let Some(ev) = ExecutionEvent::from_u8(ev_raw)
                    && let Ok(next) = step(exp, ev)
                {
                    assert!(!next.prerequisite.has_active_lease());
                    assert!(!matches!(
                        next.state,
                        ExecutionState::Leased | ExecutionState::Staged | ExecutionState::Running
                    ));
                    exp = next;
                }
                j += 1;
            }
            kani::cover!(
                exp.state == ExecutionState::Authorized && !exp_is_destructive,
                "non-destructive expired retry returns to authorized awaiting fresh lease"
            );
            kani::cover!(
                exp.state == ExecutionState::Authorized && exp_is_destructive && exp_started,
                "started destructive expired step reconciles and returns to authorized awaiting fresh lease"
            );
        }
    }

    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(cadical)]
    fn kani_exec_state_retry_no_reexecute() {
        // Branch 1: once a destructive step has reached Applied or Completed in ANY valid
        // state (Verifying, Unknown, Failed, Expired, Canceled, Succeeded), no sequence of
        // up to 4 events can ever re-enter ExecutionState::Running or clear the irreversible latch.
        let state_raw: u8 = kani::any();
        kani::assume(state_raw < 16);
        let Some(start_state) = ExecutionState::from_u8(state_raw) else {
            return;
        };
        let effect_raw: u8 = kani::any();
        kani::assume(effect_raw == 2 || effect_raw == 3);
        let Some(start_effect) = DestructiveEffectStatus::from_u8(effect_raw) else {
            return;
        };
        let prereq_raw: u8 = kani::any();
        kani::assume(prereq_raw < 6);
        let Some(start_prereq) = PrerequisiteStage::from_u8(prereq_raw) else {
            return;
        };
        let attempt: u32 = kani::any();
        let verified = matches!(start_state, ExecutionState::Succeeded);
        let Ok(mut cur) = ExecutionMachineState::rehydrate(
            start_state,
            OperationStepKind::Destructive,
            attempt,
            verified,
            start_effect,
            start_prereq,
            true,
        ) else {
            return;
        };

        let mut i = 0;
        while i < 4 {
            let ev_raw: u8 = kani::any();
            kani::assume(ev_raw < 24);
            if let Some(ev) = ExecutionEvent::from_u8(ev_raw)
                && let Ok(next) = step(cur, ev)
            {
                assert_ne!(next.state, ExecutionState::Running);
                assert!(next.destructive_effect.is_irreversible());
                cur = next;
            }
            i += 1;
        }
        kani::cover!(
            start_state == ExecutionState::Verifying && cur.state == ExecutionState::Unknown,
            "applied destructive step transitions verifying -> unknown without re-execution"
        );
        kani::cover!(
            start_state == ExecutionState::Succeeded,
            "completed destructive remains guarded against re-entry"
        );

        // Branch 2: for ANY state, prerequisite, and symbolic destructive effect when
        // execution_started == true on a Destructive step:
        // - DestructiveEffectStatus::NotStarted MUST be rejected as InvalidSnapshot across every
        //   state (including Failed, Blocked, SafetyUnknown, Canceled, and Expired).
        // - Every accepted snapshot MUST block re-execution, forbid Retry without valid
        //   ReconcileToNotApplied, and preserve that prohibition across arbitrary events omitting
        //   ReconcileToNotApplied.
        let sym_state_raw: u8 = kani::any();
        kani::assume(sym_state_raw < 16);
        let Some(sym_state) = ExecutionState::from_u8(sym_state_raw) else {
            return;
        };
        let sym_effect_raw: u8 = kani::any();
        kani::assume(sym_effect_raw < 4);
        let Some(sym_effect) = DestructiveEffectStatus::from_u8(sym_effect_raw) else {
            return;
        };
        let sym_prereq_raw: u8 = kani::any();
        kani::assume(sym_prereq_raw < 6);
        let Some(sym_prereq) = PrerequisiteStage::from_u8(sym_prereq_raw) else {
            return;
        };
        let sym_attempt: u32 = kani::any();
        let sym_verified = matches!(sym_state, ExecutionState::Succeeded);
        let rehydrated_started = ExecutionMachineState::rehydrate(
            sym_state,
            OperationStepKind::Destructive,
            sym_attempt,
            sym_verified,
            sym_effect,
            sym_prereq,
            true,
        );
        if matches!(sym_effect, DestructiveEffectStatus::NotStarted) {
            assert_eq!(rehydrated_started, Err(ExecStateError::InvalidSnapshot));
            kani::cover!(
                matches!(
                    sym_state,
                    ExecutionState::Failed
                        | ExecutionState::Blocked
                        | ExecutionState::SafetyUnknown
                        | ExecutionState::Canceled
                        | ExecutionState::Expired
                ),
                "started destructive snapshot with NotStarted effect rejected across all states"
            );
        } else if let Ok(mut started_cur) = rehydrated_started {
            assert!(started_cur.destructive_effect.blocks_reexecution());
            assert_eq!(
                step(started_cur, ExecutionEvent::Retry),
                Err(ExecStateError::CompletedDestructiveReexecutionForbidden)
            );
            if started_cur.state == ExecutionState::Unknown
                && !started_cur.destructive_effect.is_irreversible()
            {
                let reconciled = step(started_cur, ExecutionEvent::ReconcileToNotApplied);
                assert!(reconciled.is_ok());
                if let Ok(failed_not_applied) = reconciled {
                    assert_eq!(
                        failed_not_applied.destructive_effect,
                        DestructiveEffectStatus::NotStarted
                    );
                    assert!(!failed_not_applied.execution_started);
                    let retried = step(failed_not_applied, ExecutionEvent::Retry);
                    if started_cur.attempt < u32::MAX {
                        assert!(retried.is_ok());
                    }
                }
            }
            let mut k = 0;
            while k < 3 {
                let ev_raw: u8 = kani::any();
                kani::assume(ev_raw < 24);
                kani::assume(ev_raw != ExecutionEvent::ReconcileToNotApplied as u8);
                if let Some(ev) = ExecutionEvent::from_u8(ev_raw)
                    && let Ok(next) = step(started_cur, ev)
                {
                    assert!(next.destructive_effect.blocks_reexecution());
                    assert_ne!(ev, ExecutionEvent::Retry);
                    assert_ne!(ev, ExecutionEvent::Start);
                    started_cur = next;
                }
                k += 1;
            }
            kani::cover!(
                sym_state == ExecutionState::Unknown
                    && matches!(sym_effect, DestructiveEffectStatus::PotentiallyApplied),
                "started potentially-applied destructive step remains protected without reconciliation"
            );
        }

        // Branch 3: a failed non-destructive step can retry and re-enter Running with attempt+1.
        let Ok(non_destructive) = ExecutionMachineState::rehydrate(
            ExecutionState::Failed,
            OperationStepKind::NonDestructive,
            1,
            false,
            DestructiveEffectStatus::NotStarted,
            PrerequisiteStage::Staged,
            true,
        ) else {
            return;
        };
        let retried = step(non_destructive, ExecutionEvent::Retry);
        if let Ok(staged) = retried {
            assert_eq!(staged.state, ExecutionState::Staged);
            assert_eq!(staged.attempt, 2);
            let restarted = step(staged, ExecutionEvent::Start);
            assert!(matches!(
                restarted,
                Ok(ExecutionMachineState {
                    state: ExecutionState::Running,
                    attempt: 2,
                    ..
                })
            ));
        }
        kani::cover!(retried.is_ok(), "non-destructive retry advances attempt");
    }

    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::solver(cadical)]
    fn kani_exec_state_blocked_safety_unknown_requires_safety_cleared() {
        let state = if kani::any() {
            ExecutionState::Blocked
        } else {
            ExecutionState::SafetyUnknown
        };
        let is_destructive: bool = kani::any();
        let kind = if is_destructive {
            OperationStepKind::Destructive
        } else {
            OperationStepKind::NonDestructive
        };
        let attempt: u32 = kani::any();
        let effect_raw: u8 = kani::any();
        kani::assume(effect_raw < 4);
        let Some(effect) = DestructiveEffectStatus::from_u8(effect_raw) else {
            return;
        };
        let prereq_raw: u8 = kani::any();
        kani::assume(prereq_raw < 6);
        let Some(prereq) = PrerequisiteStage::from_u8(prereq_raw) else {
            return;
        };
        let started: bool = kani::any();

        let Ok(start) =
            ExecutionMachineState::rehydrate(state, kind, attempt, false, effect, prereq, started)
        else {
            return;
        };

        // Direct Retry out of Blocked/SafetyUnknown is always forbidden.
        assert!(step(start, ExecutionEvent::Retry).is_err());

        // Without SafetyCleared AND without a fresh IssueLease (which re-evaluates the live
        // safety gate at dispatch), no sequence of up to 5 events can reach Running or Staged.
        let mut cur = start;
        let mut i = 0;
        while i < 5 {
            let ev_raw: u8 = kani::any();
            kani::assume(ev_raw < 24);
            kani::assume(ev_raw != ExecutionEvent::SafetyCleared as u8);
            kani::assume(ev_raw != ExecutionEvent::IssueLease as u8);
            if let Some(ev) = ExecutionEvent::from_u8(ev_raw)
                && let Ok(next) = step(cur, ev)
            {
                assert_ne!(next.state, ExecutionState::Running);
                assert_ne!(next.state, ExecutionState::Staged);
                cur = next;
            }
            i += 1;
        }

        // Even WITH SafetyCleared, a Staged prerequisite is capped to Leased so Start cannot
        // fire immediately without an explicit StageInputs transition.
        if let Ok(cleared) = step(start, ExecutionEvent::SafetyCleared) {
            assert_ne!(cleared.state, ExecutionState::Staged);
            assert_ne!(cleared.state, ExecutionState::Running);
            assert!(step(cleared, ExecutionEvent::Start).is_err());
        }
        kani::cover!(
            prereq == PrerequisiteStage::Staged && !is_destructive,
            "staged non-destructive blocked state requires SafetyCleared and re-staging"
        );
        kani::cover!(
            state == ExecutionState::SafetyUnknown && is_destructive && started,
            "started destructive safety-unknown state requires reconciliation and fresh lease"
        );
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;

    /// Independent declarative transition oracle covering every `(state, event, kind, effect)` tuple.
    fn reference_step(
        cur: ExecutionMachineState,
        ev: ExecutionEvent,
    ) -> Result<ExecutionMachineState, ExecStateError> {
        let is_destructive = cur.step_kind == OperationStepKind::Destructive;
        let effect = if !is_destructive {
            DestructiveEffectStatus::NotStarted
        } else if cur.state == ExecutionState::Succeeded {
            DestructiveEffectStatus::Completed
        } else {
            cur.destructive_effect
        };

        if is_destructive {
            match ev {
                ExecutionEvent::Start | ExecutionEvent::Retry | ExecutionEvent::SafetyCleared
                    if effect.blocks_reexecution() =>
                {
                    return Err(ExecStateError::CompletedDestructiveReexecutionForbidden);
                }
                ExecutionEvent::ResumeAfterRebootToRunning
                | ExecutionEvent::ReconcileToNotApplied
                    if effect.is_irreversible() =>
                {
                    return Err(ExecStateError::CompletedDestructiveReexecutionForbidden);
                }
                _ => {}
            }
        }

        let allowed_target = match (cur.state, ev) {
            (ExecutionState::Draft, ExecutionEvent::Evaluate) => Some(ExecutionState::Evaluated),
            (ExecutionState::Evaluated, ExecutionEvent::RequireApproval) => {
                Some(ExecutionState::AwaitingApproval)
            }
            (ExecutionState::Evaluated, ExecutionEvent::AuthorizeDirectly) => {
                Some(ExecutionState::Authorized)
            }
            (ExecutionState::AwaitingApproval, ExecutionEvent::Approve) => {
                Some(ExecutionState::Authorized)
            }
            (ExecutionState::Authorized, ExecutionEvent::IssueLease) => {
                Some(ExecutionState::Leased)
            }
            (ExecutionState::Leased, ExecutionEvent::StageInputs) => Some(ExecutionState::Staged),
            (ExecutionState::Staged, ExecutionEvent::Start)
                if cur.prerequisite == PrerequisiteStage::Staged =>
            {
                Some(ExecutionState::Running)
            }
            (ExecutionState::Running, ExecutionEvent::RequestReboot) => {
                Some(ExecutionState::AwaitingReboot)
            }
            (ExecutionState::AwaitingReboot, ExecutionEvent::ResumeAfterRebootToRunning) => {
                Some(ExecutionState::Running)
            }
            (ExecutionState::AwaitingReboot, ExecutionEvent::ResumeAfterRebootToVerifying) => {
                Some(ExecutionState::Verifying)
            }
            (ExecutionState::Running, ExecutionEvent::BeginVerify) => {
                Some(ExecutionState::Verifying)
            }
            (ExecutionState::Verifying, ExecutionEvent::PostconditionsVerified) => {
                Some(ExecutionState::Succeeded)
            }
            (ExecutionState::Verifying, ExecutionEvent::PostconditionsFailed) => {
                Some(ExecutionState::Failed)
            }
            (
                ExecutionState::Leased
                | ExecutionState::Staged
                | ExecutionState::Running
                | ExecutionState::AwaitingReboot,
                ExecutionEvent::ExecutionFailed,
            ) => Some(ExecutionState::Failed),
            (ExecutionState::Leased | ExecutionState::Staged, ExecutionEvent::ConnectionLost) => {
                Some(ExecutionState::Failed)
            }
            (
                ExecutionState::Running
                | ExecutionState::AwaitingReboot
                | ExecutionState::Verifying,
                ExecutionEvent::ConnectionLost,
            ) => Some(ExecutionState::Unknown),
            (ExecutionState::Unknown, ExecutionEvent::ReconcileToVerifying)
                if cur.execution_started
                    && cur.attempt > 0
                    && cur.prerequisite == PrerequisiteStage::Staged
                    && (!is_destructive || effect.blocks_reexecution()) =>
            {
                Some(ExecutionState::Verifying)
            }
            (
                ExecutionState::Unknown,
                ExecutionEvent::ReconcileToFailed | ExecutionEvent::ReconcileToNotApplied,
            ) => Some(ExecutionState::Failed),
            (
                ExecutionState::Expired
                | ExecutionState::Failed
                | ExecutionState::Blocked
                | ExecutionState::SafetyUnknown,
                ExecutionEvent::ReconcileToNotApplied,
            ) if cur.execution_started => Some(ExecutionState::Failed),
            (
                ExecutionState::Draft
                | ExecutionState::Evaluated
                | ExecutionState::AwaitingApproval
                | ExecutionState::Authorized
                | ExecutionState::Leased
                | ExecutionState::Staged
                | ExecutionState::Running
                | ExecutionState::AwaitingReboot,
                ExecutionEvent::SafetyBlocked,
            ) => Some(ExecutionState::Blocked),
            (
                ExecutionState::Draft
                | ExecutionState::Evaluated
                | ExecutionState::AwaitingApproval
                | ExecutionState::Authorized
                | ExecutionState::Leased
                | ExecutionState::Staged
                | ExecutionState::Running
                | ExecutionState::AwaitingReboot,
                ExecutionEvent::SafetyIndeterminate,
            ) => Some(ExecutionState::SafetyUnknown),
            (
                ExecutionState::Authorized
                | ExecutionState::Leased
                | ExecutionState::Staged
                | ExecutionState::Running
                | ExecutionState::AwaitingReboot
                | ExecutionState::Verifying
                | ExecutionState::Unknown,
                ExecutionEvent::ExpireLease,
            ) => Some(ExecutionState::Expired),
            (
                ExecutionState::Blocked | ExecutionState::SafetyUnknown,
                ExecutionEvent::ExpireLease,
            ) if cur.prerequisite.is_authorized() => Some(ExecutionState::Expired),
            (s, ExecutionEvent::Cancel) if !s.is_terminal() => Some(ExecutionState::Canceled),
            (
                ExecutionState::Failed | ExecutionState::Expired | ExecutionState::Unknown,
                ExecutionEvent::Retry,
            ) => Some(cur.prerequisite.retry_target_state()),
            (
                ExecutionState::Blocked | ExecutionState::SafetyUnknown,
                ExecutionEvent::SafetyCleared,
            ) => {
                let cleared_prereq = match cur.prerequisite {
                    PrerequisiteStage::Staged => PrerequisiteStage::Leased,
                    other => other,
                };
                Some(cleared_prereq.retry_target_state())
            }
            _ => None,
        };

        let Some(next_state) = allowed_target else {
            return Err(ExecStateError::InvalidTransition {
                from: cur.state,
                event: ev,
            });
        };

        let next_prerequisite = match ev {
            ExecutionEvent::Evaluate => PrerequisiteStage::Evaluated,
            ExecutionEvent::RequireApproval => PrerequisiteStage::AwaitingApproval,
            ExecutionEvent::AuthorizeDirectly
            | ExecutionEvent::Approve
            | ExecutionEvent::ExpireLease => PrerequisiteStage::Authorized,
            ExecutionEvent::ReconcileToNotApplied
                if matches!(
                    cur.state,
                    ExecutionState::Blocked | ExecutionState::SafetyUnknown
                ) =>
            {
                PrerequisiteStage::Authorized
            }
            ExecutionEvent::SafetyCleared => match cur.prerequisite {
                PrerequisiteStage::Staged => PrerequisiteStage::Leased,
                other => other,
            },
            ExecutionEvent::IssueLease => PrerequisiteStage::Leased,
            ExecutionEvent::StageInputs | ExecutionEvent::Start => PrerequisiteStage::Staged,
            _ => cur.prerequisite,
        };
        let next_started = match ev {
            ExecutionEvent::Evaluate
            | ExecutionEvent::RequireApproval
            | ExecutionEvent::AuthorizeDirectly
            | ExecutionEvent::Approve
            | ExecutionEvent::IssueLease
            | ExecutionEvent::StageInputs
            | ExecutionEvent::ReconcileToNotApplied
            | ExecutionEvent::Retry
            | ExecutionEvent::SafetyCleared => false,
            ExecutionEvent::ConnectionLost | ExecutionEvent::ExecutionFailed
                if matches!(cur.state, ExecutionState::Leased | ExecutionState::Staged) =>
            {
                false
            }
            ExecutionEvent::Start | ExecutionEvent::ReconcileToVerifying => true,
            _ => cur.execution_started,
        };
        let next_attempt = match ev {
            ExecutionEvent::Start if cur.attempt == 0 => 1,
            ExecutionEvent::Retry | ExecutionEvent::SafetyCleared
                if cur.prerequisite.is_authorized() =>
            {
                cur.attempt
                    .checked_add(1)
                    .ok_or(ExecStateError::AttemptCounterOverflow)?
            }
            _ => cur.attempt,
        };
        let verified = ev == ExecutionEvent::PostconditionsVerified;
        let next_effect = if !is_destructive {
            DestructiveEffectStatus::NotStarted
        } else {
            match ev {
                ExecutionEvent::Start | ExecutionEvent::ResumeAfterRebootToRunning => {
                    DestructiveEffectStatus::PotentiallyApplied
                }
                ExecutionEvent::BeginVerify
                | ExecutionEvent::ResumeAfterRebootToVerifying
                | ExecutionEvent::ReconcileToVerifying
                | ExecutionEvent::PostconditionsFailed => {
                    if effect == DestructiveEffectStatus::Completed {
                        DestructiveEffectStatus::Completed
                    } else {
                        DestructiveEffectStatus::Applied
                    }
                }
                ExecutionEvent::PostconditionsVerified => DestructiveEffectStatus::Completed,
                ExecutionEvent::ReconcileToNotApplied
                | ExecutionEvent::Retry
                | ExecutionEvent::SafetyCleared => DestructiveEffectStatus::NotStarted,
                ExecutionEvent::ConnectionLost | ExecutionEvent::ExecutionFailed
                    if matches!(cur.state, ExecutionState::Leased | ExecutionState::Staged) =>
                {
                    DestructiveEffectStatus::NotStarted
                }
                ExecutionEvent::ConnectionLost
                | ExecutionEvent::ExpireLease
                | ExecutionEvent::Cancel
                    if cur.state == ExecutionState::Verifying =>
                {
                    if effect == DestructiveEffectStatus::Completed {
                        DestructiveEffectStatus::Completed
                    } else {
                        DestructiveEffectStatus::Applied
                    }
                }
                _ => effect,
            }
        };

        Ok(ExecutionMachineState {
            state: next_state,
            step_kind: cur.step_kind,
            attempt: next_attempt,
            postconditions_verified: verified,
            destructive_effect: next_effect,
            prerequisite: next_prerequisite,
            execution_started: next_started,
        })
    }

    #[test]
    fn exhaustive_differential_oracle_matches_step() {
        for state in ExecutionState::ALL {
            for event in ExecutionEvent::ALL {
                for kind in [
                    OperationStepKind::NonDestructive,
                    OperationStepKind::Destructive,
                ] {
                    for effect in DestructiveEffectStatus::ALL {
                        for verified in [false, true] {
                            for attempt in [0u32, 1, u32::MAX] {
                                for prerequisite in PrerequisiteStage::ALL {
                                    for execution_started in [false, true] {
                                        let cur = ExecutionMachineState {
                                            state,
                                            step_kind: kind,
                                            attempt,
                                            postconditions_verified: verified,
                                            destructive_effect: effect,
                                            prerequisite,
                                            execution_started,
                                        };
                                        let actual = step(cur, event);
                                        assert_eq!(
                                            actual,
                                            reference_step(cur, event),
                                            "mismatch for cur={cur:?}, event={event:?}"
                                        );
                                        // Inductive closure: every valid rehydrated state
                                        // transitions to another valid rehydrated state.
                                        if ExecutionMachineState::rehydrate(
                                            state,
                                            kind,
                                            attempt,
                                            verified,
                                            effect,
                                            prerequisite,
                                            execution_started,
                                        )
                                        .is_ok()
                                            && let Ok(next) = actual
                                        {
                                            assert_eq!(
                                                ExecutionMachineState::rehydrate(
                                                    next.state(),
                                                    next.step_kind(),
                                                    next.attempt(),
                                                    next.postconditions_verified(),
                                                    next.destructive_effect(),
                                                    next.prerequisite(),
                                                    next.execution_started(),
                                                ),
                                                Ok(next),
                                                "rehydrate invariant broken after {cur:?} --{event:?}--> {next:?}"
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn state_and_event_roundtrip_and_display() {
        for (idx, state) in ExecutionState::ALL.iter().copied().enumerate() {
            assert_eq!(ExecutionState::from_u8(idx as u8), Some(state));
            assert_eq!(ExecutionState::parse(state.as_str()), Some(state));
            assert_eq!(format!("{state}"), state.as_str());
            let expected_terminal = matches!(
                state,
                ExecutionState::Succeeded
                    | ExecutionState::Failed
                    | ExecutionState::Canceled
                    | ExecutionState::Expired
            );
            assert_eq!(state.is_terminal(), expected_terminal);
        }
        assert_eq!(ExecutionState::from_u8(16), None);
        assert_eq!(ExecutionState::parse("not-a-state"), None);

        for (idx, ev) in ExecutionEvent::ALL.iter().copied().enumerate() {
            assert_eq!(ExecutionEvent::from_u8(idx as u8), Some(ev));
        }
        assert_eq!(ExecutionEvent::from_u8(24), None);

        for (idx, st) in DestructiveEffectStatus::ALL.iter().copied().enumerate() {
            assert_eq!(DestructiveEffectStatus::from_u8(idx as u8), Some(st));
            assert_eq!(format!("{st}"), st.as_str());
        }
        assert_eq!(DestructiveEffectStatus::from_u8(4), None);

        for (idx, prereq) in PrerequisiteStage::ALL.iter().copied().enumerate() {
            assert_eq!(PrerequisiteStage::from_u8(idx as u8), Some(prereq));
            assert_eq!(PrerequisiteStage::parse(prereq.as_str()), Some(prereq));
            assert_eq!(format!("{prereq}"), prereq.as_str());
        }
        assert_eq!(PrerequisiteStage::from_u8(6), None);
        assert_eq!(PrerequisiteStage::parse("not-a-stage"), None);

        let err1 = ExecStateError::InvalidTransition {
            from: ExecutionState::Draft,
            event: ExecutionEvent::Start,
        };
        assert!(format!("{err1}").contains("draft"));
        assert!(
            format!(
                "{}",
                ExecStateError::CompletedDestructiveReexecutionForbidden
            )
            .contains("destructive")
        );
        assert!(format!("{}", ExecStateError::AttemptCounterOverflow).contains("overflow"));
        assert!(format!("{}", ExecStateError::InvalidSnapshot).contains("snapshot"));
    }

    #[test]
    fn rehydrate_rejects_forged_and_inconsistent_snapshots() {
        // Wire string and Display round-trip for every DestructiveEffectStatus variant.
        let expected_effect_wire = [
            (DestructiveEffectStatus::NotStarted, "not-started"),
            (
                DestructiveEffectStatus::PotentiallyApplied,
                "potentially-applied",
            ),
            (DestructiveEffectStatus::Applied, "applied"),
            (DestructiveEffectStatus::Completed, "completed"),
        ];
        for (status, wire) in expected_effect_wire {
            assert_eq!(status.as_str(), wire);
            assert_eq!(format!("{status}"), wire);
        }

        // Valid pre-start snapshots (attempt == 0, NotStarted) must rehydrate cleanly.
        for (pre_start, prereq) in [
            (ExecutionState::Draft, PrerequisiteStage::Draft),
            (ExecutionState::Evaluated, PrerequisiteStage::Evaluated),
            (
                ExecutionState::AwaitingApproval,
                PrerequisiteStage::AwaitingApproval,
            ),
            (ExecutionState::Authorized, PrerequisiteStage::Authorized),
            (ExecutionState::Leased, PrerequisiteStage::Leased),
        ] {
            let ok_d = ExecutionMachineState::rehydrate(
                pre_start,
                OperationStepKind::Destructive,
                0,
                false,
                DestructiveEffectStatus::NotStarted,
                prereq,
                false,
            );
            assert!(ok_d.is_ok());
            if let Ok(state) = ok_d {
                assert!(!state.destructive_completed());
                assert!(!state.is_destructive_reexecution_blocked());
                assert_eq!(state.prerequisite(), prereq);
                assert!(!state.execution_started());
            }
            let ok_n = ExecutionMachineState::rehydrate(
                pre_start,
                OperationStepKind::NonDestructive,
                0,
                false,
                DestructiveEffectStatus::NotStarted,
                prereq,
                false,
            );
            assert!(ok_n.is_ok());
            if let Ok(state) = ok_n {
                assert!(!state.destructive_completed());
                assert!(!state.is_destructive_reexecution_blocked());
            }
        }

        // Non-destructive cannot carry a destructive effect latch.
        assert_eq!(
            ExecutionMachineState::rehydrate(
                ExecutionState::Failed,
                OperationStepKind::NonDestructive,
                1,
                false,
                DestructiveEffectStatus::Applied,
                PrerequisiteStage::Staged,
                true,
            ),
            Err(ExecStateError::InvalidSnapshot)
        );
        // Succeeded requires postconditions_verified=true and Completed for destructive steps.
        assert_eq!(
            ExecutionMachineState::rehydrate(
                ExecutionState::Succeeded,
                OperationStepKind::Destructive,
                1,
                false,
                DestructiveEffectStatus::Completed,
                PrerequisiteStage::Staged,
                true,
            ),
            Err(ExecStateError::InvalidSnapshot)
        );
        assert_eq!(
            ExecutionMachineState::rehydrate(
                ExecutionState::Succeeded,
                OperationStepKind::Destructive,
                1,
                true,
                DestructiveEffectStatus::Applied,
                PrerequisiteStage::Staged,
                true,
            ),
            Err(ExecStateError::InvalidSnapshot)
        );
        // Verifying destructive step must carry Applied, never NotStarted.
        assert_eq!(
            ExecutionMachineState::rehydrate(
                ExecutionState::Verifying,
                OperationStepKind::Destructive,
                1,
                false,
                DestructiveEffectStatus::NotStarted,
                PrerequisiteStage::Staged,
                true,
            ),
            Err(ExecStateError::InvalidSnapshot)
        );
        // Running destructive step must carry PotentiallyApplied, attempt >= 1, and started=true.
        assert_eq!(
            ExecutionMachineState::rehydrate(
                ExecutionState::Running,
                OperationStepKind::Destructive,
                0,
                false,
                DestructiveEffectStatus::PotentiallyApplied,
                PrerequisiteStage::Staged,
                true,
            ),
            Err(ExecStateError::InvalidSnapshot)
        );
        assert_eq!(
            ExecutionMachineState::rehydrate(
                ExecutionState::Running,
                OperationStepKind::Destructive,
                1,
                false,
                DestructiveEffectStatus::NotStarted,
                PrerequisiteStage::Staged,
                true,
            ),
            Err(ExecStateError::InvalidSnapshot)
        );
        // Pre-authorization and pre-start states reject forged prerequisite or start flags.
        assert_eq!(
            ExecutionMachineState::rehydrate(
                ExecutionState::Draft,
                OperationStepKind::Destructive,
                1,
                false,
                DestructiveEffectStatus::NotStarted,
                PrerequisiteStage::Draft,
                false,
            ),
            Err(ExecStateError::InvalidSnapshot)
        );
        assert_eq!(
            ExecutionMachineState::rehydrate(
                ExecutionState::Leased,
                OperationStepKind::Destructive,
                0,
                false,
                DestructiveEffectStatus::Applied,
                PrerequisiteStage::Leased,
                false,
            ),
            Err(ExecStateError::InvalidSnapshot)
        );
        assert_eq!(
            ExecutionMachineState::rehydrate(
                ExecutionState::Staged,
                OperationStepKind::Destructive,
                1,
                false,
                DestructiveEffectStatus::Applied,
                PrerequisiteStage::Staged,
                false,
            ),
            Err(ExecStateError::InvalidSnapshot)
        );
        assert_eq!(
            ExecutionMachineState::rehydrate(
                ExecutionState::Unknown,
                OperationStepKind::Destructive,
                0,
                false,
                DestructiveEffectStatus::PotentiallyApplied,
                PrerequisiteStage::Staged,
                true,
            ),
            Err(ExecStateError::InvalidSnapshot)
        );
        assert_eq!(
            ExecutionMachineState::rehydrate(
                ExecutionState::Unknown,
                OperationStepKind::NonDestructive,
                0,
                false,
                DestructiveEffectStatus::NotStarted,
                PrerequisiteStage::Leased,
                false,
            ),
            Err(ExecStateError::InvalidSnapshot)
        );
        assert_eq!(
            ExecutionMachineState::rehydrate(
                ExecutionState::Expired,
                OperationStepKind::NonDestructive,
                1,
                false,
                DestructiveEffectStatus::NotStarted,
                PrerequisiteStage::Staged,
                false,
            ),
            Err(ExecStateError::InvalidSnapshot)
        );
    }

    #[test]
    fn retry_never_bypasses_authorization_or_lease_and_prestart_loss_fails_closed()
    -> Result<(), ExecStateError> {
        // Draft -> SafetyBlocked rejects direct Retry; SafetyCleared returns to Draft, never
        // Staged/Running.
        let m = ExecutionMachineState::new(OperationStepKind::NonDestructive);
        let blocked = step(m, ExecutionEvent::SafetyBlocked)?;
        assert_eq!(blocked.state(), ExecutionState::Blocked);
        assert_eq!(blocked.prerequisite(), PrerequisiteStage::Draft);
        assert!(step(blocked, ExecutionEvent::ExpireLease).is_err());
        assert!(step(blocked, ExecutionEvent::Retry).is_err());
        let cleared = step(blocked, ExecutionEvent::SafetyCleared)?;
        assert_eq!(cleared.state(), ExecutionState::Draft);
        assert!(step(cleared, ExecutionEvent::Start).is_err());

        // AwaitingApproval -> SafetyIndeterminate rejects direct Retry; SafetyCleared returns to
        // AwaitingApproval.
        let awaiting = step(
            step(m, ExecutionEvent::Evaluate)?,
            ExecutionEvent::RequireApproval,
        )?;
        let safety_unknown = step(awaiting, ExecutionEvent::SafetyIndeterminate)?;
        assert!(step(safety_unknown, ExecutionEvent::Retry).is_err());
        let cleared_approval = step(safety_unknown, ExecutionEvent::SafetyCleared)?;
        assert_eq!(cleared_approval.state(), ExecutionState::AwaitingApproval);
        assert!(step(cleared_approval, ExecutionEvent::IssueLease).is_err());
        assert!(step(cleared_approval, ExecutionEvent::Start).is_err());

        // Staged -> SafetyBlocked rejects direct Retry; SafetyCleared caps prerequisite back to
        // Leased so Start requires explicit re-staging via StageInputs.
        let leased_for_block = step(
            step(awaiting, ExecutionEvent::Approve)?,
            ExecutionEvent::IssueLease,
        )?;
        let staged_for_block = step(leased_for_block, ExecutionEvent::StageInputs)?;
        let blocked_staged = step(staged_for_block, ExecutionEvent::SafetyBlocked)?;
        assert!(step(blocked_staged, ExecutionEvent::Retry).is_err());
        let cleared_leased = step(blocked_staged, ExecutionEvent::SafetyCleared)?;
        assert_eq!(cleared_leased.state(), ExecutionState::Leased);
        assert_eq!(cleared_leased.prerequisite(), PrerequisiteStage::Leased);
        assert_eq!(cleared_leased.attempt(), 1);
        assert!(step(cleared_leased, ExecutionEvent::Start).is_err());
        let restaged = step(cleared_leased, ExecutionEvent::StageInputs)?;
        let restarted_after_clear = step(restaged, ExecutionEvent::Start)?;
        assert_eq!(restarted_after_clear.state(), ExecutionState::Running);
        assert_eq!(restarted_after_clear.attempt(), 1);

        // Started Destructive -> SafetyBlocked rejects SafetyCleared until ReconcileToNotApplied,
        // which drops prerequisite to Authorized so a fresh lease is required before Start.
        let mut d_blocked = ExecutionMachineState::new(OperationStepKind::Destructive);
        for ev in [
            ExecutionEvent::Evaluate,
            ExecutionEvent::RequireApproval,
            ExecutionEvent::Approve,
            ExecutionEvent::IssueLease,
            ExecutionEvent::StageInputs,
            ExecutionEvent::Start,
            ExecutionEvent::SafetyBlocked,
        ] {
            d_blocked = step(d_blocked, ev)?;
        }
        assert_eq!(
            step(d_blocked, ExecutionEvent::SafetyCleared),
            Err(ExecStateError::CompletedDestructiveReexecutionForbidden)
        );
        let d_reconciled = step(d_blocked, ExecutionEvent::ReconcileToNotApplied)?;
        assert_eq!(d_reconciled.state(), ExecutionState::Failed);
        assert_eq!(d_reconciled.prerequisite(), PrerequisiteStage::Authorized);
        let d_retried = step(d_reconciled, ExecutionEvent::Retry)?;
        assert_eq!(d_retried.state(), ExecutionState::Authorized);
        assert!(step(d_retried, ExecutionEvent::StageInputs).is_err());
        assert!(step(d_retried, ExecutionEvent::Start).is_err());

        // Expired -> Retry must return to Authorized and require a fresh IssueLease -> StageInputs.
        let leased = step(
            step(awaiting, ExecutionEvent::Approve)?,
            ExecutionEvent::IssueLease,
        )?;
        let running = step(
            step(leased, ExecutionEvent::StageInputs)?,
            ExecutionEvent::Start,
        )?;
        let expired = step(running, ExecutionEvent::ExpireLease)?;
        assert_eq!(expired.state(), ExecutionState::Expired);
        assert_eq!(expired.prerequisite(), PrerequisiteStage::Authorized);
        let retried_expired = step(expired, ExecutionEvent::Retry)?;
        assert_eq!(retried_expired.state(), ExecutionState::Authorized);
        assert_eq!(retried_expired.attempt(), 2);
        assert!(step(retried_expired, ExecutionEvent::Start).is_err());
        assert!(step(retried_expired, ExecutionEvent::StageInputs).is_err());
        let re_leased = step(retried_expired, ExecutionEvent::IssueLease)?;
        let re_staged = step(re_leased, ExecutionEvent::StageInputs)?;
        let re_running = step(re_staged, ExecutionEvent::Start)?;
        assert_eq!(re_running.state(), ExecutionState::Running);
        assert_eq!(re_running.attempt(), 2);

        // Pre-start ConnectionLost on Leased or Staged transitions to Failed (not Unknown),
        // blocking ReconcileToVerifying and preventing synthetic Succeeded without Start.
        let pre_lost_leased = step(leased, ExecutionEvent::ConnectionLost)?;
        assert_eq!(pre_lost_leased.state(), ExecutionState::Failed);
        assert!(!pre_lost_leased.execution_started());
        assert!(step(pre_lost_leased, ExecutionEvent::ReconcileToVerifying).is_err());
        let retried_leased = step(pre_lost_leased, ExecutionEvent::Retry)?;
        assert_eq!(retried_leased.state(), ExecutionState::Leased);
        assert!(step(retried_leased, ExecutionEvent::Start).is_err());

        let staged = step(leased, ExecutionEvent::StageInputs)?;
        let pre_lost_staged = step(staged, ExecutionEvent::ConnectionLost)?;
        assert_eq!(pre_lost_staged.state(), ExecutionState::Failed);
        assert!(!pre_lost_staged.execution_started());
        assert!(step(pre_lost_staged, ExecutionEvent::ReconcileToVerifying).is_err());
        Ok(())
    }

    #[test]
    fn destructive_applied_and_uncertain_effects_cannot_blindly_reexecute()
    -> Result<(), ExecStateError> {
        // Regression: Verifying -> ConnectionLost -> Unknown must NEVER allow Retry or
        // ReconcileToNotApplied; only ReconcileToVerifying -> PostconditionsVerified is legal.
        let mut m = ExecutionMachineState::new(OperationStepKind::Destructive);
        for ev in [
            ExecutionEvent::Evaluate,
            ExecutionEvent::RequireApproval,
            ExecutionEvent::Approve,
            ExecutionEvent::IssueLease,
            ExecutionEvent::StageInputs,
            ExecutionEvent::Start,
            ExecutionEvent::BeginVerify,
            ExecutionEvent::ConnectionLost,
        ] {
            m = step(m, ev)?;
        }
        assert_eq!(m.state(), ExecutionState::Unknown);
        assert_eq!(m.destructive_effect(), DestructiveEffectStatus::Applied);
        assert!(m.is_destructive_reexecution_blocked());
        assert_eq!(
            step(m, ExecutionEvent::Retry),
            Err(ExecStateError::CompletedDestructiveReexecutionForbidden)
        );
        assert_eq!(
            step(m, ExecutionEvent::ReconcileToNotApplied),
            Err(ExecStateError::CompletedDestructiveReexecutionForbidden)
        );
        // Even ReconcileToFailed preserves Applied and blocks Retry.
        let failed_applied = step(m, ExecutionEvent::ReconcileToFailed)?;
        assert_eq!(
            failed_applied.destructive_effect(),
            DestructiveEffectStatus::Applied
        );
        assert_eq!(
            step(failed_applied, ExecutionEvent::Retry),
            Err(ExecStateError::CompletedDestructiveReexecutionForbidden)
        );
        // PostconditionsFailed from Verifying also preserves Applied and blocks Retry.
        let verifying = step(m, ExecutionEvent::ReconcileToVerifying)?;
        let post_failed = step(verifying, ExecutionEvent::PostconditionsFailed)?;
        assert_eq!(
            post_failed.destructive_effect(),
            DestructiveEffectStatus::Applied
        );
        assert_eq!(
            step(post_failed, ExecutionEvent::Retry),
            Err(ExecStateError::CompletedDestructiveReexecutionForbidden)
        );

        // Running -> ConnectionLost -> Unknown (PotentiallyApplied): direct Retry and
        // ReconcileToFailed -> Retry are both forbidden; only explicit ReconcileToNotApplied
        // unlocks a clean Retry.
        let mut u = ExecutionMachineState::new(OperationStepKind::Destructive);
        for ev in [
            ExecutionEvent::Evaluate,
            ExecutionEvent::RequireApproval,
            ExecutionEvent::Approve,
            ExecutionEvent::IssueLease,
            ExecutionEvent::StageInputs,
            ExecutionEvent::Start,
            ExecutionEvent::ConnectionLost,
        ] {
            u = step(u, ev)?;
        }
        assert_eq!(
            u.destructive_effect(),
            DestructiveEffectStatus::PotentiallyApplied
        );
        assert!(!u.destructive_completed());
        assert!(u.is_destructive_reexecution_blocked());
        assert_eq!(
            step(u, ExecutionEvent::Retry),
            Err(ExecStateError::CompletedDestructiveReexecutionForbidden)
        );
        let u_failed = step(u, ExecutionEvent::ReconcileToFailed)?;
        assert_eq!(
            step(u_failed, ExecutionEvent::Retry),
            Err(ExecStateError::CompletedDestructiveReexecutionForbidden)
        );
        // Running -> ExecutionFailed / ReconcileToFailed -> Failed (PotentiallyApplied) can
        // recover ONLY via explicit ReconcileToNotApplied, never direct Retry.
        let u_failed_reconciled = step(u_failed, ExecutionEvent::ReconcileToNotApplied)?;
        assert_eq!(u_failed_reconciled.state(), ExecutionState::Failed);
        assert_eq!(
            u_failed_reconciled.destructive_effect(),
            DestructiveEffectStatus::NotStarted
        );
        assert!(!u_failed_reconciled.execution_started());
        let u_failed_retried = step(u_failed_reconciled, ExecutionEvent::Retry)?;
        assert_eq!(u_failed_retried.state(), ExecutionState::Staged);
        assert_eq!(u_failed_retried.attempt(), 2);

        // PostconditionsFailed (Applied) MUST still reject ReconcileToNotApplied.
        assert_eq!(
            step(post_failed, ExecutionEvent::ReconcileToNotApplied),
            Err(ExecStateError::CompletedDestructiveReexecutionForbidden)
        );

        // Blocked / SafetyUnknown snapshots with Applied effect are unreachable and rejected.
        for state in [ExecutionState::Blocked, ExecutionState::SafetyUnknown] {
            assert_eq!(
                ExecutionMachineState::rehydrate(
                    state,
                    OperationStepKind::Destructive,
                    1,
                    false,
                    DestructiveEffectStatus::Applied,
                    PrerequisiteStage::Staged,
                    true,
                ),
                Err(ExecStateError::InvalidSnapshot)
            );
        }

        let u_not_applied = step(u, ExecutionEvent::ReconcileToNotApplied)?;
        assert_eq!(
            u_not_applied.destructive_effect(),
            DestructiveEffectStatus::NotStarted
        );
        let u_retried = step(u_not_applied, ExecutionEvent::Retry)?;
        assert_eq!(u_retried.state(), ExecutionState::Staged);
        assert_eq!(u_retried.attempt(), 2);
        let u_restarted = step(u_retried, ExecutionEvent::Start)?;
        assert_eq!(u_restarted.state(), ExecutionState::Running);
        assert_eq!(
            u_restarted.destructive_effect(),
            DestructiveEffectStatus::PotentiallyApplied
        );
        Ok(())
    }

    #[test]
    fn end_to_end_happy_reboot_unknown_and_destructive_guards() -> Result<(), ExecStateError> {
        // Destructive happy path through approval, reboot, verify, succeed, then reject retry.
        let mut m = ExecutionMachineState::new(OperationStepKind::Destructive);
        for ev in [
            ExecutionEvent::Evaluate,
            ExecutionEvent::RequireApproval,
            ExecutionEvent::Approve,
            ExecutionEvent::IssueLease,
            ExecutionEvent::StageInputs,
            ExecutionEvent::Start,
            ExecutionEvent::RequestReboot,
            ExecutionEvent::ResumeAfterRebootToRunning,
            ExecutionEvent::RequestReboot,
            ExecutionEvent::ResumeAfterRebootToVerifying,
            ExecutionEvent::PostconditionsVerified,
        ] {
            m = step(m, ev)?;
        }
        assert_eq!(m.state(), ExecutionState::Succeeded);
        assert_eq!(m.attempt(), 1);
        assert!(m.postconditions_verified());
        assert!(m.destructive_completed());
        assert_eq!(m.destructive_effect(), DestructiveEffectStatus::Completed);

        // Retry and start are forbidden forever after destructive completion.
        assert_eq!(
            step(m, ExecutionEvent::Retry),
            Err(ExecStateError::CompletedDestructiveReexecutionForbidden)
        );
        assert_eq!(
            step(m, ExecutionEvent::Start),
            Err(ExecStateError::CompletedDestructiveReexecutionForbidden)
        );

        // Connection lost yields Unknown, which must pass through Verifying to reach Succeeded.
        let mut n = ExecutionMachineState::new(OperationStepKind::NonDestructive);
        for ev in [
            ExecutionEvent::Evaluate,
            ExecutionEvent::AuthorizeDirectly,
            ExecutionEvent::IssueLease,
            ExecutionEvent::StageInputs,
            ExecutionEvent::Start,
            ExecutionEvent::ConnectionLost,
        ] {
            n = step(n, ev)?;
        }
        assert_eq!(n.state(), ExecutionState::Unknown);
        assert!(step(n, ExecutionEvent::PostconditionsVerified).is_err());
        let n = step(n, ExecutionEvent::ReconcileToVerifying)?;
        let n = step(n, ExecutionEvent::PostconditionsVerified)?;
        assert_eq!(n.state(), ExecutionState::Succeeded);
        assert!(!n.destructive_completed());
        assert!(!n.is_destructive_reexecution_blocked());
        Ok(())
    }

    #[test]
    fn rehydrate_rejects_started_destructive_with_unset_effect_in_every_state() {
        for state_raw in 0..16_u8 {
            let Some(state) = ExecutionState::from_u8(state_raw) else {
                continue;
            };
            for prereq_raw in 0..6_u8 {
                let Some(prereq) = PrerequisiteStage::from_u8(prereq_raw) else {
                    continue;
                };
                for verified in [false, true] {
                    let res = ExecutionMachineState::rehydrate(
                        state,
                        OperationStepKind::Destructive,
                        1,
                        verified,
                        DestructiveEffectStatus::NotStarted,
                        prereq,
                        true,
                    );
                    assert_eq!(
                        res,
                        Err(ExecStateError::InvalidSnapshot),
                        "expected InvalidSnapshot for state={state:?} prereq={prereq:?} verified={verified}"
                    );
                }
            }
        }
    }

    #[test]
    fn rehydrate_rejects_failed_authorized_with_zero_attempt_unstarted() {
        assert_eq!(
            ExecutionMachineState::rehydrate(
                ExecutionState::Failed,
                OperationStepKind::NonDestructive,
                0,
                false,
                DestructiveEffectStatus::NotStarted,
                PrerequisiteStage::Authorized,
                false,
            ),
            Err(ExecStateError::InvalidSnapshot)
        );
    }

    #[test]
    fn prerequisite_stage_has_active_lease_only_for_leased_and_staged() {
        for (stage, expected) in [
            (PrerequisiteStage::Draft, false),
            (PrerequisiteStage::Evaluated, false),
            (PrerequisiteStage::AwaitingApproval, false),
            (PrerequisiteStage::Authorized, false),
            (PrerequisiteStage::Leased, true),
            (PrerequisiteStage::Staged, true),
        ] {
            assert_eq!(stage.has_active_lease(), expected, "stage={stage:?}");
        }
    }

    #[test]
    fn bounded_transition_and_rehydration_closure_holds_for_both_step_kinds() {
        use alloc::collections::BTreeSet;
        use alloc::vec::Vec;

        let to_tuple = |m: ExecutionMachineState| {
            let prereq_ord: u8 = match m.prerequisite() {
                PrerequisiteStage::Draft => 0,
                PrerequisiteStage::Evaluated => 1,
                PrerequisiteStage::AwaitingApproval => 2,
                PrerequisiteStage::Authorized => 3,
                PrerequisiteStage::Leased => 4,
                PrerequisiteStage::Staged => 5,
            };
            (
                m.state(),
                m.attempt(),
                m.postconditions_verified(),
                m.destructive_effect(),
                prereq_ord,
                m.execution_started(),
            )
        };

        for kind in [
            OperationStepKind::NonDestructive,
            OperationStepKind::Destructive,
        ] {
            let start = ExecutionMachineState::new(kind);
            let mut visited = BTreeSet::new();
            let mut queue = Vec::new();
            visited.insert(to_tuple(start));
            queue.push(start);

            while let Some(cur) = queue.pop() {
                // Every reachable state MUST round-trip through `rehydrate`.
                assert_eq!(
                    ExecutionMachineState::rehydrate(
                        cur.state(),
                        cur.step_kind(),
                        cur.attempt(),
                        cur.postconditions_verified(),
                        cur.destructive_effect(),
                        cur.prerequisite(),
                        cur.execution_started(),
                    ),
                    Ok(cur),
                    "reachable state must rehydrate cleanly: {cur:?}"
                );
                for ev in ExecutionEvent::ALL {
                    if let Ok(next) = step(cur, ev) {
                        assert_eq!(
                            ExecutionMachineState::rehydrate(
                                next.state(),
                                next.step_kind(),
                                next.attempt(),
                                next.postconditions_verified(),
                                next.destructive_effect(),
                                next.prerequisite(),
                                next.execution_started(),
                            ),
                            Ok(next),
                            "transition {cur:?} --{ev:?}--> {next:?} must satisfy rehydrate"
                        );
                        if next.attempt() <= 2 && visited.insert(to_tuple(next)) {
                            queue.push(next);
                        }
                    }
                }
            }
            assert!(
                visited.len() > 20,
                "expected non-trivial reachable closure for {kind:?}"
            );
        }
    }
}

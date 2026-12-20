//! Core domain models, bounded validators, and canonical wire vocabularies for `munio-selfservice`.

use alloc::collections::BTreeSet;
use alloc::string::String;

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::{PrincipalId, TenantId, is_canonical_identifier};

use crate::error::SelfServiceError;

/// Maximum byte length for canonical identifiers (`item_id`, `device_id`, `session_id`, etc.).
pub const MAX_IDENTIFIER_BYTES: usize = 128;

/// Maximum byte length for bounded display text fields (`title`, descriptions).
pub const MAX_TEXT_BYTES: usize = 512;

/// Maximum number of group memberships permitted on a single [`SessionContext`].
pub const MAX_GROUPS_PER_SESSION: usize = 128;

/// Maximum number of dynamic targeting tags permitted on a single [`SessionContext`].
pub const MAX_DYNAMIC_TAGS_PER_SESSION: usize = 128;

/// Maximum number of assignments evaluated in a single entitlement call.
pub const MAX_ASSIGNMENTS_PER_EVALUATION: usize = 4_096;

/// Maximum number of catalog items evaluated in a single portal catalog projection.
pub const MAX_CATALOG_ITEMS_PER_PROJECTION: usize = 4_096;

/// Maximum distinct approvers accepted on a single approval policy threshold.
pub const MAX_APPROVAL_THRESHOLD: usize = munio_kernel::quorum::MAX_QUORUM_APPROVERS;

/// Validate a bounded canonical identifier (non-empty, `<= MAX_IDENTIFIER_BYTES`, canonical
/// ASCII-safe identifier characters).
#[must_use]
pub fn is_valid_selfservice_id(raw: &str) -> bool {
    !raw.is_empty() && raw.len() <= MAX_IDENTIFIER_BYTES && is_canonical_identifier(raw)
}

/// Validate bounded non-empty display text rejecting control characters, Unicode line/paragraph
/// separators, and bidirectional or invisible Unicode format characters.
#[must_use]
pub fn is_valid_bounded_text(raw: &str, max_bytes: usize) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed != raw || raw.len() > max_bytes {
        return false;
    }
    !raw.chars().any(is_disallowed_text_char)
}

const fn is_disallowed_text_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch as u32,
            0x00AD
                | 0x061C
                | 0x180E
                | 0x200B..=0x200F
                | 0x2028..=0x202E
                | 0x2060..=0x206F
                | 0xFEFF
                | 0xFFF9..=0xFFFB
        )
}

/// Endpoint host class determining multi-session and user-context targeting rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum HostClass {
    /// Dedicated single-user client workstation (Windows client, Linux desktop, macOS).
    SingleUserWorkstation,
    /// Multi-session shared host (RDS, AVD, Citrix multi-session, shared clinical workstation).
    MultiSessionHost,
    /// Non-persistent virtual desktop pool where machine state resets on logoff/recompose.
    NonPersistentVdi,
    /// Headless server host without interactive user-session package runners (for example, Server Core).
    HeadlessServer,
}

impl HostClass {
    /// Return the canonical lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SingleUserWorkstation => "single-user-workstation",
            Self::MultiSessionHost => "multi-session-host",
            Self::NonPersistentVdi => "non-persistent-vdi",
            Self::HeadlessServer => "headless-server",
        }
    }

    /// Parse a canonical lowercase wire host class.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "single-user-workstation" => Some(Self::SingleUserWorkstation),
            "multi-session-host" => Some(Self::MultiSessionHost),
            "non-persistent-vdi" => Some(Self::NonPersistentVdi),
            "headless-server" => Some(Self::HeadlessServer),
            _ => None,
        }
    }
}

/// Intended installation privilege context.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ExecutionContext {
    /// Per-user scope (user profile, per-user registry, MSIX user install).
    User,
    /// Machine/system scope executed exclusively via constrained local IPC to the privileged adapter.
    System,
}

impl ExecutionContext {
    /// Return the canonical lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::System => "system",
        }
    }

    /// Parse a canonical lowercase wire execution context.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "user" => Some(Self::User),
            "system" => Some(Self::System),
            _ => None,
        }
    }
}

/// Verified endpoint runner route selected for an entitled deployment.
///
/// Guarantees that user-scope installs always run through a user-context runner and that
/// system-scope installs cross a constrained authenticated local IPC boundary rather than
/// conferring local administrator rights or exposing an interactive administrator shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ExecutionRunnerRoute {
    /// Dedicated unprivileged user-session runner bound to the active user session.
    UserContextRunner,
    /// Authenticated constrained local IPC request to the privileged host adapter (no admin shell).
    ConstrainedPrivilegedIpc,
}

impl ExecutionRunnerRoute {
    /// Return the canonical runner route required for `context`.
    #[must_use]
    pub const fn for_context(context: ExecutionContext) -> Self {
        match context {
            ExecutionContext::User => Self::UserContextRunner,
            ExecutionContext::System => Self::ConstrainedPrivilegedIpc,
        }
    }

    /// Return the canonical lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UserContextRunner => "user-context-runner",
            Self::ConstrainedPrivilegedIpc => "constrained-privileged-ipc",
        }
    }
}

/// Exhaustive scope classification for an assignment [`TargetKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum TargetScope {
    /// Scoped directly to a user principal or user group (`User`, `Group`).
    User,
    /// Scoped explicitly to a single managed endpoint (`Device`).
    Device,
    /// Scoped dynamically to evaluated `(user, device)` session tags (`DynamicGroup`).
    ///
    /// Because dynamic session tags can vary across concurrent users on a shared endpoint,
    /// multi-session and non-persistent VDI host-safety checks treat `DynamicSession` as
    /// non-device-targeted and refuse `system`-context mutations on shared hosts.
    DynamicSession,
}

impl TargetScope {
    /// Return the canonical lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Device => "device",
            Self::DynamicSession => "dynamic-session",
        }
    }
}

/// Target selector for a deployment assignment.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum TargetKind {
    /// Targets a specific authenticated canonical user principal.
    User(PrincipalId),
    /// Targets a specific managed device identifier.
    Device(String),
    /// Targets members of a directory or tenant group.
    Group(String),
    /// Targets subjects/devices matching a dynamic membership tag evaluated from inventory.
    DynamicGroup(String),
}

impl TargetKind {
    /// Validate identifier bounds on this target selector.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] if an embedded device, group, or dynamic tag
    /// identifier is non-canonical.
    pub fn validate(&self) -> Result<(), SelfServiceError> {
        match self {
            Self::User(_) => Ok(()),
            Self::Device(id) => {
                if is_valid_selfservice_id(id) {
                    Ok(())
                } else {
                    Err(SelfServiceError::InvalidField {
                        field: "target.device_id",
                    })
                }
            }
            Self::Group(id) => {
                if is_valid_selfservice_id(id) {
                    Ok(())
                } else {
                    Err(SelfServiceError::InvalidField {
                        field: "target.group_id",
                    })
                }
            }
            Self::DynamicGroup(tag) => {
                if is_valid_selfservice_id(tag) {
                    Ok(())
                } else {
                    Err(SelfServiceError::InvalidField {
                        field: "target.dynamic_tag",
                    })
                }
            }
        }
    }

    /// Return the exhaustive [`TargetScope`] classification for this target selector.
    #[must_use]
    pub const fn scope(&self) -> TargetScope {
        match self {
            Self::User(_) | Self::Group(_) => TargetScope::User,
            Self::Device(_) => TargetScope::Device,
            Self::DynamicGroup(_) => TargetScope::DynamicSession,
        }
    }

    /// Return `true` when this target selector is explicitly device-scoped
    /// ([`TargetScope::Device`]).
    #[must_use]
    pub const fn is_device_targeted(&self) -> bool {
        matches!(self.scope(), TargetScope::Device)
    }
}

/// Desired deployment intent on an assignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum AssignmentIntent {
    /// Automatically enforced installation for matching targets.
    Required,
    /// Offered in the Self-Service Portal for on-demand user request.
    Available,
    /// Mandatory removal of the application.
    Uninstall,
    /// Explicitly prohibited application; overrides all permissive intents.
    Prohibited,
}

impl AssignmentIntent {
    /// Return the canonical lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::Available => "available",
            Self::Uninstall => "uninstall",
            Self::Prohibited => "prohibited",
        }
    }

    /// Parse a canonical lowercase wire assignment intent.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "required" => Some(Self::Required),
            "available" => Some(Self::Available),
            "uninstall" => Some(Self::Uninstall),
            "prohibited" => Some(Self::Prohibited),
            _ => None,
        }
    }
}

/// Approval policy controlling whether a self-service request can proceed automatically or must
/// pass through the independent distinct-principal quorum engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ApprovalPolicy {
    /// Pre-authorized catalog entitlement requiring no per-request human quorum.
    AutoApproved,
    /// Requires `required_approvers` distinct independent human approvers via the kernel quorum engine.
    IndependentQuorum {
        /// Minimum distinct approvers (`1..=MAX_APPROVAL_THRESHOLD`).
        required_approvers: usize,
    },
}

impl ApprovalPolicy {
    /// Validate approval policy bounds.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] if `required_approvers` is zero or exceeds
    /// [`MAX_APPROVAL_THRESHOLD`].
    pub const fn validate(self) -> Result<(), SelfServiceError> {
        match self {
            Self::AutoApproved => Ok(()),
            Self::IndependentQuorum { required_approvers } => {
                if required_approvers == 0 || required_approvers > MAX_APPROVAL_THRESHOLD {
                    Err(SelfServiceError::InvalidField {
                        field: "approval_policy.required_approvers",
                    })
                } else {
                    Ok(())
                }
            }
        }
    }
}

/// Recovery class declared by a catalog item and projected onto portal request views.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum RecoveryClass {
    /// Reversal path was tested against a verified fixture.
    TestedReversal,
    /// Recovery relies on a compensating action rather than exact state reversal.
    Compensation,
    /// Recovery requires restoring from a snapshot or backup.
    Restore,
    /// Operation cannot be automatically reversed.
    Irreversible,
}

impl RecoveryClass {
    /// Return the canonical lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TestedReversal => "tested_reversal",
            Self::Compensation => "compensation",
            Self::Restore => "restore",
            Self::Irreversible => "irreversible",
        }
    }

    /// Parse a canonical lowercase wire recovery class.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "tested_reversal" => Some(Self::TestedReversal),
            "compensation" => Some(Self::Compensation),
            "restore" => Some(Self::Restore),
            "irreversible" => Some(Self::Irreversible),
            _ => None,
        }
    }
}

/// Schedule window and optional deadline bound attached to an assignment or portal request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ScheduleWindow {
    /// Inclusive earliest UTC timestamp in seconds when execution may start.
    pub not_before_secs: Option<i64>,
    /// Exclusive latest UTC timestamp in seconds when execution may start.
    pub not_after_secs: Option<i64>,
    /// Optional exclusive UTC deadline timestamp in seconds.
    pub deadline_secs: Option<i64>,
}

impl ScheduleWindow {
    /// Validate temporal ordering invariants of this schedule window.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] if `not_before_secs >= not_after_secs` or if
    /// `deadline_secs` precedes `not_before_secs`.
    pub const fn validate(self) -> Result<(), SelfServiceError> {
        if let (Some(start), Some(end)) = (self.not_before_secs, self.not_after_secs)
            && start >= end
        {
            return Err(SelfServiceError::InvalidField {
                field: "schedule.window_bounds",
            });
        }
        if let (Some(start), Some(deadline)) = (self.not_before_secs, self.deadline_secs)
            && deadline <= start
        {
            return Err(SelfServiceError::InvalidField {
                field: "schedule.deadline_secs",
            });
        }
        Ok(())
    }

    /// Verify that `now_secs` lies within the schedule window and before any deadline.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::DeadlinePassed`] if `deadline_secs` has elapsed, or
    /// [`SelfServiceError::WindowClosed`] if `now_secs` is outside `[not_before_secs, not_after_secs)`.
    pub const fn check_open_at(self, now_secs: i64) -> Result<(), SelfServiceError> {
        if let Some(deadline) = self.deadline_secs
            && now_secs >= deadline
        {
            return Err(SelfServiceError::DeadlinePassed);
        }
        if let Some(start) = self.not_before_secs
            && now_secs < start
        {
            return Err(SelfServiceError::WindowClosed);
        }
        if let Some(end) = self.not_after_secs
            && now_secs >= end
        {
            return Err(SelfServiceError::WindowClosed);
        }
        Ok(())
    }
}

/// Verified authenticated runtime session binding `(tenant, user, device, session)`.
///
/// Every `SessionContext` represents an already authenticated user session. Local OS-authenticated
/// sessions set `directory_authenticated = false`, while enterprise directory/SSO sessions set
/// `directory_authenticated = true`. Catalog items declaring `requires_directory_auth = true`
/// refuse locally authenticated sessions fail-closed.
///
/// Directory authentication never confers local administrator rights;
/// `claims_directory_local_admin` exists solely to fail closed if an upstream adapter erroneously
/// claims directory-derived administrator privilege.
///
/// # Trusted composition boundary
///
/// `SessionContext` is a public data carrier for this `#![no_std]` pure domain crate. Rust
/// visibility rules do not prevent untrusted in-process code from constructing a
/// `SessionContext`; production compositions MUST construct `SessionContext` exclusively inside
/// audited `L5`/`L6` transport/session adapters after authenticating the requester's session
/// credential and device binding. Within this crate, `SessionContext` is validated for structural
/// invariants and enforced for exact request/cache session binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionContext {
    /// Verified tenant identifier.
    pub tenant_id: TenantId,
    /// Verified authenticated user principal.
    pub user_id: PrincipalId,
    /// Verified managed device identifier.
    pub device_id: String,
    /// Unique active OS logon/portal session identifier.
    pub session_id: String,
    /// Host class of `device_id`.
    pub host_class: HostClass,
    /// Verified group identifiers held by `user_id` in `tenant_id`.
    pub user_groups: BTreeSet<String>,
    /// Verified dynamic inventory tags evaluated for `(user_id, device_id)`.
    pub dynamic_tags: BTreeSet<String>,
    /// Whether the user authenticated via a directory identity provider.
    pub directory_authenticated: bool,
    /// Must remain `false`; directory login never confers endpoint local admin privilege.
    pub claims_directory_local_admin: bool,
}

impl SessionContext {
    /// Validate session identifiers, cardinality bounds, and the no-local-admin invariant.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::LocalAdminNotConferred`] if `claims_directory_local_admin` is
    /// `true`, [`SelfServiceError::CapacityExceeded`] if group or dynamic-tag cardinality exceeds
    /// bounds, or [`SelfServiceError::InvalidField`] if any identifier is non-canonical.
    pub fn validate(&self) -> Result<(), SelfServiceError> {
        if self.claims_directory_local_admin {
            return Err(SelfServiceError::LocalAdminNotConferred);
        }
        if !is_valid_selfservice_id(&self.device_id) {
            return Err(SelfServiceError::InvalidField {
                field: "session.device_id",
            });
        }
        if !is_valid_selfservice_id(&self.session_id) {
            return Err(SelfServiceError::InvalidField {
                field: "session.session_id",
            });
        }
        if self.user_groups.len() > MAX_GROUPS_PER_SESSION {
            return Err(SelfServiceError::CapacityExceeded {
                resource: "session.user_groups",
                limit: MAX_GROUPS_PER_SESSION,
            });
        }
        if self.dynamic_tags.len() > MAX_DYNAMIC_TAGS_PER_SESSION {
            return Err(SelfServiceError::CapacityExceeded {
                resource: "session.dynamic_tags",
                limit: MAX_DYNAMIC_TAGS_PER_SESSION,
            });
        }
        for group in &self.user_groups {
            if !is_valid_selfservice_id(group) {
                return Err(SelfServiceError::InvalidField {
                    field: "session.user_groups",
                });
            }
        }
        for tag in &self.dynamic_tags {
            if !is_valid_selfservice_id(tag) {
                return Err(SelfServiceError::InvalidField {
                    field: "session.dynamic_tags",
                });
            }
        }
        Ok(())
    }
}

/// Immutable catalog item revision eligible for assignment and self-service delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogItem {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Stable catalog item identifier.
    pub item_id: String,
    /// Monotonic catalog item revision number (`>= 1`).
    pub revision: u64,
    /// Human-readable display title.
    pub title: String,
    /// SHA-256 digest of the signed application manifest/content.
    pub content_digest: Sha256Digest,
    /// Execution contexts supported by the application installer.
    pub supported_contexts: BTreeSet<ExecutionContext>,
    /// Host classes supported by this catalog item.
    pub supported_host_classes: BTreeSet<HostClass>,
    /// Whether installation requires an enterprise directory-authenticated session.
    pub requires_directory_auth: bool,
    /// Whether installation requires an endpoint restart before completion.
    pub requires_restart: bool,
    /// Declared recovery class for rollback/remediation transparency.
    pub recovery_class: RecoveryClass,
    /// Whether this catalog item revision is active and publishable.
    pub active: bool,
}

impl CatalogItem {
    /// Validate catalog item identifiers, revision, title, and non-empty support declarations.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] if any invariant is violated.
    pub fn validate(&self) -> Result<(), SelfServiceError> {
        if !is_valid_selfservice_id(&self.item_id) {
            return Err(SelfServiceError::InvalidField {
                field: "catalog_item.item_id",
            });
        }
        if self.revision == 0 {
            return Err(SelfServiceError::InvalidField {
                field: "catalog_item.revision",
            });
        }
        if !is_valid_bounded_text(&self.title, MAX_TEXT_BYTES) {
            return Err(SelfServiceError::InvalidField {
                field: "catalog_item.title",
            });
        }
        if self.supported_contexts.is_empty() {
            return Err(SelfServiceError::InvalidField {
                field: "catalog_item.supported_contexts",
            });
        }
        if self.supported_host_classes.is_empty() {
            return Err(SelfServiceError::InvalidField {
                field: "catalog_item.supported_host_classes",
            });
        }
        Ok(())
    }
}

/// Assignment primitive binding target, intent, context, approval policy, schedule, and precedence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assignment {
    /// Stable assignment identifier.
    pub assignment_id: String,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Target catalog item identifier.
    pub item_id: String,
    /// Target selector (`user`, `device`, `group`, or `dynamic`).
    pub target: TargetKind,
    /// Desired intent (`required`, `available`, `uninstall`, or `prohibited`).
    pub intent: AssignmentIntent,
    /// Execution context (`user` or `system`).
    pub context: ExecutionContext,
    /// Approval requirement for self-service requests matching this assignment.
    pub approval_policy: ApprovalPolicy,
    /// Execution schedule window and optional deadline.
    pub schedule: ScheduleWindow,
    /// Explicit numeric precedence (higher wins among compatible non-prohibited intents).
    pub precedence: u32,
    /// Monotonic entitlement revision number (`>= 1`).
    pub entitlement_revision: u64,
    /// Whether this assignment is active.
    pub active: bool,
}

impl Assignment {
    /// Validate all structural invariants of this assignment.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] if any identifier, approval policy, revision,
    /// or schedule bound is invalid.
    pub fn validate(&self) -> Result<(), SelfServiceError> {
        if !is_valid_selfservice_id(&self.assignment_id) {
            return Err(SelfServiceError::InvalidField {
                field: "assignment.assignment_id",
            });
        }
        if !is_valid_selfservice_id(&self.item_id) {
            return Err(SelfServiceError::InvalidField {
                field: "assignment.item_id",
            });
        }
        if self.entitlement_revision == 0 {
            return Err(SelfServiceError::InvalidField {
                field: "assignment.entitlement_revision",
            });
        }
        self.target.validate()?;
        self.approval_policy.validate()?;
        self.schedule.validate()?;
        Ok(())
    }

    /// Return `true` when this assignment applies to `session` (assuming tenant already verified).
    #[must_use]
    pub fn matches_session(&self, session: &SessionContext) -> bool {
        match &self.target {
            TargetKind::User(user) => user == &session.user_id,
            TargetKind::Device(device_id) => device_id == &session.device_id,
            TargetKind::Group(group_id) => session.user_groups.contains(group_id),
            TargetKind::DynamicGroup(tag) => session.dynamic_tags.contains(tag),
        }
    }
}

/// Closed 13-state Self-Service Portal request lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum PortalRequestState {
    /// Initial user request recorded after entitlement verification.
    Requested = 0,
    /// Waiting on independent tenant approver quorum.
    AwaitingApproval = 1,
    /// Entitlement and approval requirements satisfied; ready to schedule or dispatch.
    Approved = 2,
    /// Scheduled for an upcoming maintenance or requested execution window.
    Scheduled = 3,
    /// Signed package artifacts are actively downloading/staging.
    Downloading = 4,
    /// Package installation is running via the verified user or constrained-IPC runner.
    Installing = 5,
    /// Installation staged changes that require an endpoint restart prior to verification.
    RestartRequired = 6,
    /// Post-install verification succeeded; terminal success state.
    Completed = 7,
    /// Execution or post-install verification failed; terminal failure state.
    Failed = 8,
    /// Request was denied by policy, entitlement revocation, or approver refusal.
    Denied = 9,
    /// Request expired before execution began.
    Expired = 10,
    /// Request was canceled at a safe boundary before irreversible installation.
    Canceled = 11,
    /// Transport or host interruption left outcome uncertain until explicit reconciliation.
    Unknown = 12,
}

impl PortalRequestState {
    /// All 13 portal request states in canonical order.
    pub const ALL: [Self; 13] = [
        Self::Requested,
        Self::AwaitingApproval,
        Self::Approved,
        Self::Scheduled,
        Self::Downloading,
        Self::Installing,
        Self::RestartRequired,
        Self::Completed,
        Self::Failed,
        Self::Denied,
        Self::Expired,
        Self::Canceled,
        Self::Unknown,
    ];

    /// Return the canonical lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Requested => "requested",
            Self::AwaitingApproval => "awaiting-approval",
            Self::Approved => "approved",
            Self::Scheduled => "scheduled",
            Self::Downloading => "downloading",
            Self::Installing => "installing",
            Self::RestartRequired => "restart-required",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::Canceled => "canceled",
            Self::Unknown => "unknown",
        }
    }

    /// Parse a canonical lowercase wire portal request state.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "requested" => Some(Self::Requested),
            "awaiting-approval" => Some(Self::AwaitingApproval),
            "approved" => Some(Self::Approved),
            "scheduled" => Some(Self::Scheduled),
            "downloading" => Some(Self::Downloading),
            "installing" => Some(Self::Installing),
            "restart-required" => Some(Self::RestartRequired),
            "completed" => Some(Self::Completed),
            "failed" => Some(Self::Failed),
            "denied" => Some(Self::Denied),
            "expired" => Some(Self::Expired),
            "canceled" => Some(Self::Canceled),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }

    /// Return `true` if this state is terminal (no further forward execution transitions).
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Failed | Self::Denied | Self::Expired | Self::Canceled
        )
    }

    /// Return the permitted next action surfaced in portal status projections.
    #[must_use]
    pub const fn permitted_next_action(self) -> PermittedNextAction {
        match self {
            Self::Requested | Self::Approved => PermittedNextAction::Cancel,
            Self::AwaitingApproval => PermittedNextAction::AwaitApproval,
            Self::Scheduled => PermittedNextAction::WaitForSchedule,
            Self::Downloading | Self::Installing => PermittedNextAction::TrackProgress,
            Self::RestartRequired => PermittedNextAction::ScheduleRestart,
            Self::Completed => PermittedNextAction::None,
            Self::Failed | Self::Expired | Self::Canceled => PermittedNextAction::RequestAgain,
            Self::Denied => PermittedNextAction::InspectDenial,
            Self::Unknown => PermittedNextAction::ReconcileOutcome,
        }
    }
}

/// Permitted user/operator next action projected alongside a portal request status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum PermittedNextAction {
    /// No further action required.
    None,
    /// Wait for independent tenant approvers or cancel the pending request.
    AwaitApproval,
    /// Request may be canceled safely before installation starts.
    Cancel,
    /// Wait for the requested schedule window or cancel safely.
    WaitForSchedule,
    /// Follow live download/install progress (do not resubmit).
    TrackProgress,
    /// Schedule or trigger the required endpoint restart.
    ScheduleRestart,
    /// Reconcile uncertain remote outcome before attempting any new request.
    ReconcileOutcome,
    /// Submit a new request if still entitled.
    RequestAgain,
    /// Inspect the structured denial reason code.
    InspectDenial,
}

impl PermittedNextAction {
    /// Return the canonical lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::AwaitApproval => "await-approval",
            Self::Cancel => "cancel",
            Self::WaitForSchedule => "wait-for-schedule",
            Self::TrackProgress => "track-progress",
            Self::ScheduleRestart => "schedule-restart",
            Self::ReconcileOutcome => "reconcile-outcome",
            Self::RequestAgain => "request-again",
            Self::InspectDenial => "inspect-denial",
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;

    #[test]
    fn bounded_text_rejects_invisible_format_bidi_and_line_separator_chars() {
        let disallowed_codepoints: &[u32] = &[
            0x0007, // BEL control char
            0x00AD, // SOFT HYPHEN
            0x061C, // ARABIC LETTER MARK
            0x180E, // MONGOLIAN VOWEL SEPARATOR
            0x200B, // ZERO WIDTH SPACE
            0x200F, // RIGHT-TO-LEFT MARK
            0x2028, // LINE SEPARATOR
            0x2029, // PARAGRAPH SEPARATOR
            0x202A, // LEFT-TO-RIGHT EMBEDDING
            0x202E, // RIGHT-TO-LEFT OVERRIDE
            0x2060, // WORD JOINER
            0x2069, // POP DIRECTIONAL ISOLATE
            0x206A, // INHIBIT SYMMETRIC SWAPPING
            0x206F, // NOMINAL DIGIT SHAPES
            0xFEFF, // ZERO WIDTH NO-BREAK SPACE / BOM
            0xFFF9, // INTERLINEAR ANNOTATION ANCHOR
            0xFFFA, // INTERLINEAR ANNOTATION SEPARATOR
            0xFFFB, // INTERLINEAR ANNOTATION TERMINATOR
        ];
        for &cp in disallowed_codepoints {
            let Some(ch) = char::from_u32(cp) else {
                continue;
            };
            let embedded = format!("Portal{ch}App");
            assert!(
                !is_valid_bounded_text(&embedded, MAX_TEXT_BYTES),
                "expected code point U+{cp:04X} to be rejected"
            );
        }

        // Adjacent printable characters remain accepted so range boundaries stay tight.
        let allowed_codepoints: &[u32] = &[0x00AC, 0x00AE, 0x2010, 0x2070];
        for &cp in allowed_codepoints {
            let Some(ch) = char::from_u32(cp) else {
                continue;
            };
            let embedded = format!("Portal{ch}App");
            assert!(
                is_valid_bounded_text(&embedded, MAX_TEXT_BYTES),
                "expected code point U+{cp:04X} to be accepted"
            );
        }
    }
}

//! Time-bounded, fully audited, human-only break-glass emergency access lifecycle.
//!
//! Break-glass sessions:
//! - May only be initiated by a verified human principal with phishing-resistant MFA or hardware
//!   attestation AND explicit active tenant-scoped break-glass initiation entitlement (either an
//!   active direct binding in the target tenant with [`crate::identity::BreakGlassPermissions::can_initiate`]
//!   or a verified cross-tenant MSP delegation scoped to [`BREAK_GLASS_INITIATE_ACTION`] paired with
//!   an active MSP tenant and active initiator binding).
//! - Always enforce a bounded TTL (`<= 4 hours`), mandatory audit emission, security alerting, and
//!   session recording.
//! - Never waive device or host safety exclusions (for example hospital life-safety exclusions).
//! - Preserve terminal session history (`Expired`, `Revoked`, `EndedByEarlyReview`) across post-hoc
//!   review transitions.
//! - Require mandatory post-hoc review governed by a tenant-bound M-of-N distinct-principal policy
//!   (`>= 2`) performed solely by verified, strongly authenticated, tenant-authorized human
//!   reviewers where the requester cannot count toward their own approval quorum: transitioning to
//!   [`BreakGlassStatus::ReviewedApproved`] requires at least M distinct approving reviewers and
//!   zero incident flags, whereas any single authenticated qualifying reviewer raising
//!   [`BreakGlassReviewOutcome::FlaggedForIncident`] immediately transitions the session to
//!   [`BreakGlassStatus::ReviewedFlagged`] (fail-closed incident escalation). Connected-component
//!   alias collapse merges reviewer records sharing a `PrincipalId` or `(issuer, subject)` pair;
//!   preventing one human from approving across unrelated IdP accounts with distinct
//!   `(issuer, subject)` and `PrincipalId` requires trusted upstream provisioning linkage (for
//!   example a stable person identifier).

use alloc::borrow::ToOwned;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use munio_contracts::ids::{PrincipalId, is_canonical_identifier};
use munio_contracts::tenancy::TenantId;
use munio_kernel::KernelError;
use munio_kernel::quorum::{MAX_QUORUM_APPROVERS, QuorumDecision, evaluate_quorum};

use crate::RehydrationMarker;
use crate::error::TenancyError;
use crate::hierarchy::OrgHierarchy;
use crate::identity::{
    ActionScope, DelegationContext, IssuerId, OrgScope, PrincipalBinding, PrincipalKind, SubjectId,
    VerifiedIdentity, check_org_scope_contains,
};
use crate::tenant::{Tenant, validate_display_text};

/// Maximum allowed duration for a break-glass emergency session (4 hours).
pub const MAX_BREAK_GLASS_TTL_SECS: u64 = 14_400;

/// Maximum character length for a break-glass justification reason.
pub const MAX_BREAK_GLASS_REASON_LEN: usize = 256;

/// Default and minimum distinct-principal quorum required for post-hoc break-glass review.
pub const DEFAULT_POST_HOC_REVIEW_QUORUM: usize = 2;

/// Canonical action scope required for delegated MSP break-glass initiation.
pub const BREAK_GLASS_INITIATE_ACTION: &str = "tenancy.break_glass.initiate";

/// Canonical break-glass session identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BreakGlassSessionId(String);

impl BreakGlassSessionId {
    /// Parse a canonical break-glass session identifier.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::InvalidIdentifier`] if `raw` is not a canonical lowercase ASCII
    /// identifier.
    pub fn parse(raw: &str) -> Result<Self, TenancyError> {
        if !is_canonical_identifier(raw) {
            return Err(TenancyError::InvalidIdentifier {
                field: "break_glass_session_id",
            });
        }
        Ok(Self(raw.to_owned()))
    }

    /// Return the canonical string representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for BreakGlassSessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Lifecycle state of a break-glass emergency access session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BreakGlassStatus {
    /// Session is active within its bounded TTL window.
    Active,
    /// Session expired after reaching its TTL deadline.
    Expired,
    /// Session was explicitly revoked while active.
    Revoked,
    /// Post-hoc review quorum approved the emergency access.
    ReviewedApproved,
    /// Post-hoc review quorum flagged the emergency access for incident response.
    ReviewedFlagged,
}

impl BreakGlassStatus {
    /// Return `true` iff post-hoc review has already completed.
    #[must_use]
    pub const fn is_reviewed(self) -> bool {
        matches!(self, Self::ReviewedApproved | Self::ReviewedFlagged)
    }

    /// Return `true` iff the session's active access window has already terminated prior to review.
    #[must_use]
    pub const fn is_terminated(self) -> bool {
        matches!(self, Self::Expired | Self::Revoked)
    }
}

/// Preserved reason explaining how a break-glass session's active access window ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BreakGlassTermination {
    /// Session ended naturally upon reaching its TTL deadline.
    Expired,
    /// Session was explicitly revoked before expiration.
    Revoked,
    /// Active session was closed early when post-hoc review completed before TTL expiration.
    EndedByEarlyReview,
}

/// Outcome recorded by the post-hoc break-glass review quorum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BreakGlassReviewOutcome {
    /// Emergency access was justified and approved post-hoc.
    Approved,
    /// Emergency access was flagged for security incident investigation.
    FlaggedForIncident,
}

/// Trusted policy governing post-hoc break-glass review quorum requirements.
///
/// Enforces a minimum distinct-principal quorum of [`DEFAULT_POST_HOC_REVIEW_QUORUM`] (`2`) so
/// single-reviewer or zero-reviewer policies cannot be constructed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BreakGlassReviewPolicy {
    required_quorum: usize,
}

impl BreakGlassReviewPolicy {
    /// Construct a validated post-hoc break-glass review policy.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::InvalidIdentifier`] (`field: "review_quorum"`) if
    /// `required_quorum < DEFAULT_POST_HOC_REVIEW_QUORUM` or
    /// `required_quorum > MAX_QUORUM_APPROVERS`.
    pub const fn new(required_quorum: usize) -> Result<Self, TenancyError> {
        if required_quorum < DEFAULT_POST_HOC_REVIEW_QUORUM
            || required_quorum > MAX_QUORUM_APPROVERS
        {
            return Err(TenancyError::InvalidIdentifier {
                field: "review_quorum",
            });
        }
        Ok(Self { required_quorum })
    }

    /// Return the default review policy requiring [`DEFAULT_POST_HOC_REVIEW_QUORUM`] distinct
    /// tenant-authorized human reviewers.
    #[must_use]
    pub const fn default_policy() -> Self {
        Self {
            required_quorum: DEFAULT_POST_HOC_REVIEW_QUORUM,
        }
    }

    /// Return the required distinct-principal quorum count.
    #[must_use]
    pub const fn required_quorum(self) -> usize {
        self.required_quorum
    }
}

/// Verified tenant-specific entitlement required to initiate a break-glass emergency session.
#[derive(Debug, Clone, Copy)]
pub enum BreakGlassEntitlement<'a> {
    /// Active direct human binding in the target tenant with `can_initiate` break-glass permission.
    DirectBinding(&'a PrincipalBinding),
    /// Verified cross-tenant MSP delegation scoped to [`BREAK_GLASS_INITIATE_ACTION`] paired with
    /// an active grantee (MSP) tenant and active initiator binding.
    ///
    /// Follows the same parent-tenant policy as [`crate::identity::resolve_tenant_context`]: when
    /// `target_tenant.msp_parent_id()` is `Some(parent_id)`, the grantee tenant MUST match
    /// `parent_id`; when `target_tenant.msp_parent_id()` is `None`, explicit active delegations
    /// granted by the standalone tenant to any active external grantee tenant are permitted.
    Delegated {
        /// Complete verified MSP delegation context.
        context: DelegationContext<'a>,
        /// Requested action scope (must equal [`BREAK_GLASS_INITIATE_ACTION`]).
        action: &'a ActionScope,
    },
}

/// Authenticated and tenant-bound human operator authorized to revoke an active break-glass
/// session.
#[derive(Debug, Clone, Copy)]
pub struct AuthenticatedRevoker<'a> {
    /// Caller identity produced by [`crate::identity::verify_identity`]; cryptographic authenticity
    /// relies on the application composition root wiring an audited
    /// [`crate::identity::IdentityVerifier`] adapter.
    pub identity: &'a VerifiedIdentity,
    /// Active direct binding in the target tenant granting break-glass initiation or review
    /// permission.
    pub binding: &'a PrincipalBinding,
}

/// Authenticated and tenant-bound human reviewer participating in post-hoc break-glass review.
#[derive(Debug, Clone, Copy)]
pub struct AuthenticatedReviewer<'a> {
    /// Caller identity produced by [`crate::identity::verify_identity`]; cryptographic authenticity
    /// relies on the application composition root wiring an audited
    /// [`crate::identity::IdentityVerifier`] adapter.
    pub identity: &'a VerifiedIdentity,
    /// Active direct binding in the target tenant granting `can_review` break-glass permission.
    pub binding: &'a PrincipalBinding,
    /// Independent post-hoc review decision attested by this reviewer.
    pub decision: BreakGlassReviewOutcome,
}

/// Non-disableable telemetry and safety control requirements bound to every break-glass session.
///
/// This value expresses the mandatory **required** control posture enforced by the IO-free domain
/// model, not an attestation that external IO effects have completed. Downstream audit, alerting,
/// session-recording, and cryptographic custody adapters MUST fulfill these requirements and attest
/// delivery outcomes externally.
///
/// All fields are private so external callers can only observe the enforced posture through
/// [`Self::ENFORCED`] and its read-only accessors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BreakGlassMandatoryControls {
    _sealed: (),
}

impl BreakGlassMandatoryControls {
    /// The sole valid required control posture enforced on every break-glass session.
    pub const ENFORCED: Self = Self { _sealed: () };

    /// Return `true` iff mandatory immutable audit stream emission is required for this session.
    #[must_use]
    pub const fn requires_audit_stream(self) -> bool {
        true
    }

    /// Return `true` iff mandatory out-of-band security alert dispatch is required for this
    /// session.
    #[must_use]
    pub const fn requires_security_alert(self) -> bool {
        true
    }

    /// Return `true` iff mandatory session recording is required for this session.
    #[must_use]
    pub const fn requires_session_recording(self) -> bool {
        true
    }

    /// Return `true` iff device and host safety exclusions are waived (always `false`).
    #[must_use]
    pub const fn waives_device_safety_exclusions(self) -> bool {
        false
    }
}

/// Lifecycle action captured by a structured unsigned [`BreakGlassEvidenceRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BreakGlassEvidenceKind {
    /// Break-glass emergency session was initiated.
    Initiated,
    /// Active break-glass emergency session was explicitly revoked before expiration.
    Revoked,
    /// Mandatory post-hoc review completed for the session.
    PostHocReviewed {
        /// Final post-hoc review verdict.
        outcome: BreakGlassReviewOutcome,
        /// Number of distinct qualifying human reviewers recorded.
        distinct_reviewers: usize,
        /// Validated post-hoc review quorum policy actually applied during review (always at least
        /// as strong as [`BreakGlassEvidenceRecord::required_review_policy`]).
        applied_policy: BreakGlassReviewPolicy,
    },
}

/// Issuer-qualified identity attribution for an actor recorded in [`BreakGlassEvidenceRecord`]
/// and [`BreakGlassReviewerRecord`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct BreakGlassActorRecord {
    /// Canonical principal identifier of the acting human principal.
    pub principal_id: PrincipalId,
    /// Verified identity issuer of the acting human principal.
    pub issuer: IssuerId,
    /// Verified identity subject of the acting human principal.
    pub subject: SubjectId,
}

/// Structured unsigned domain evidence record emitted for break-glass lifecycle actions.
///
/// `munio-tenancy` is IO-free and performs no cryptographic signing. Downstream audit and custody
/// adapters seal and persist this structured record onto the immutable evidence stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreakGlassEvidenceRecord {
    session_id: BreakGlassSessionId,
    tenant_id: TenantId,
    org_scope: OrgScope,
    kind: BreakGlassEvidenceKind,
    actors: Vec<BreakGlassActorRecord>,
    reason: Option<String>,
    occurred_at_unix_secs: i64,
    required_review_policy: BreakGlassReviewPolicy,
    controls: BreakGlassMandatoryControls,
}

impl BreakGlassEvidenceRecord {
    /// Return the break-glass session identifier.
    #[must_use]
    pub const fn session_id(&self) -> &BreakGlassSessionId {
        &self.session_id
    }

    /// Return the owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Return the organisational scope authorized for the session.
    #[must_use]
    pub const fn org_scope(&self) -> &OrgScope {
        &self.org_scope
    }

    /// Return the lifecycle event kind captured by this evidence record.
    #[must_use]
    pub const fn kind(&self) -> BreakGlassEvidenceKind {
        self.kind
    }

    /// Return the issuer-qualified actor attribution(s) responsible for this lifecycle action.
    #[must_use]
    pub fn actors(&self) -> &[BreakGlassActorRecord] {
        &self.actors
    }

    /// Return the validated justification or revocation reason, if applicable to this action.
    #[must_use]
    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    /// Return the Unix timestamp when the lifecycle action occurred.
    #[must_use]
    pub const fn occurred_at_unix_secs(&self) -> i64 {
        self.occurred_at_unix_secs
    }

    /// Return the tenant-bound minimum post-hoc review quorum policy committed for this session.
    #[must_use]
    pub const fn required_review_policy(&self) -> BreakGlassReviewPolicy {
        self.required_review_policy
    }

    /// Return the mandatory telemetry and safety controls bound to the session.
    #[must_use]
    pub const fn controls(&self) -> BreakGlassMandatoryControls {
        self.controls
    }
}

/// Canonical identity attribution and attested decision for a single qualifying post-hoc
/// break-glass reviewer equivalence class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreakGlassReviewerRecord {
    /// Canonical principal identifier of the reviewer (lexicographically smallest actor in the
    /// alias equivalence class).
    pub principal_id: PrincipalId,
    /// Verified identity issuer of the canonical reviewer actor.
    pub issuer: IssuerId,
    /// Verified identity subject of the canonical reviewer actor.
    pub subject: SubjectId,
    /// Additional observed alias identities collapsed into this equivalence class,
    /// sorted in strictly ascending `(principal_id, issuer, subject)` order and strictly greater
    /// than the primary actor.
    pub additional_aliases: Vec<BreakGlassActorRecord>,
    /// Post-hoc review decision recorded for this reviewer.
    pub decision: BreakGlassReviewOutcome,
}

/// Persisted break-glass emergency session snapshot validated by [`BreakGlassSession::restore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreakGlassSessionRecord {
    /// Canonical session identifier.
    pub id: BreakGlassSessionId,
    /// Target tenant identifier.
    pub tenant_id: TenantId,
    /// Human requester principal identifier.
    pub requester_id: PrincipalId,
    /// Human requester verified identity issuer.
    pub requester_issuer: IssuerId,
    /// Human requester verified identity subject.
    pub requester_subject: SubjectId,
    /// Organisational scope authorized for this emergency session.
    pub org_scope: OrgScope,
    /// Validated emergency justification.
    pub reason: String,
    /// Start timestamp (Unix seconds, non-negative).
    pub started_at_unix_secs: i64,
    /// Expiration timestamp (Unix seconds, exclusive).
    pub expires_at_unix_secs: i64,
    /// Current lifecycle status.
    pub status: BreakGlassStatus,
    /// Preserved termination reason, if the active access window has ended.
    pub termination: Option<BreakGlassTermination>,
    /// Unix timestamp when the active access window ended, if terminated.
    pub terminated_at_unix_secs: Option<i64>,
    /// Verified principal who explicitly revoked the session, if revoked.
    pub revoked_by: Option<PrincipalId>,
    /// Identity issuer of the revoking principal, if revoked.
    pub revoked_by_issuer: Option<IssuerId>,
    /// Identity subject of the revoking principal, if revoked.
    pub revoked_by_subject: Option<SubjectId>,
    /// Validated revocation reason, if revoked.
    pub revocation_reason: Option<String>,
    /// Mandatory telemetry and safety controls bound to the session.
    pub controls: BreakGlassMandatoryControls,
    /// Minimum post-hoc review quorum policy bound from the owning [`Tenant`] at initiation.
    pub required_review_policy: BreakGlassReviewPolicy,
    /// Validated post-hoc review quorum policy recorded on completion, if reviewed.
    pub review_policy: Option<BreakGlassReviewPolicy>,
    /// Unix timestamp when post-hoc review completed, if reviewed.
    pub reviewed_at_unix_secs: Option<i64>,
    /// Canonical post-hoc reviewer attributions sorted by `principal_id`, if reviewed.
    pub reviewer_records: Vec<BreakGlassReviewerRecord>,
    /// Monotonically increasing optimistic-concurrency revision (`>= 1`).
    pub revision: u64,
}

/// Audited, time-bounded break-glass emergency session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreakGlassSession {
    id: BreakGlassSessionId,
    tenant_id: TenantId,
    requester_id: PrincipalId,
    requester_issuer: IssuerId,
    requester_subject: SubjectId,
    org_scope: OrgScope,
    reason: String,
    started_at_unix_secs: i64,
    expires_at_unix_secs: i64,
    status: BreakGlassStatus,
    termination: Option<BreakGlassTermination>,
    terminated_at_unix_secs: Option<i64>,
    revoked_by: Option<PrincipalId>,
    revoked_by_issuer: Option<IssuerId>,
    revoked_by_subject: Option<SubjectId>,
    revocation_reason: Option<String>,
    controls: BreakGlassMandatoryControls,
    required_review_policy: BreakGlassReviewPolicy,
    review_policy: Option<BreakGlassReviewPolicy>,
    reviewed_at_unix_secs: Option<i64>,
    reviewer_records: Vec<BreakGlassReviewerRecord>,
    reviewers: Vec<PrincipalId>,
    revision: u64,
    rehydration: RehydrationMarker,
}

fn verify_human_strong_auth(identity: &VerifiedIdentity) -> Result<(), TenancyError> {
    match identity.kind() {
        PrincipalKind::AiAssistant => return Err(TenancyError::AiPrincipalForbidden),
        PrincipalKind::Service | PrincipalKind::Device => {
            return Err(TenancyError::HumanPrincipalRequired);
        }
        PrincipalKind::Human => {}
    }
    if !identity.assurance().is_strong_human_auth() {
        return Err(TenancyError::StrongAuthRequired);
    }
    Ok(())
}

fn verify_initiation_entitlement(
    tenant: &Tenant,
    identity: &VerifiedIdentity,
    entitlement: BreakGlassEntitlement<'_>,
    requested_scope: &OrgScope,
    hierarchy: Option<&OrgHierarchy>,
    now_unix_secs: i64,
) -> Result<(), TenancyError> {
    match entitlement {
        BreakGlassEntitlement::DirectBinding(binding) => {
            if binding.tenant_id() != tenant.id()
                || !binding.matches_identity(identity)
                || !binding.break_glass_permissions().can_initiate()
            {
                return Err(TenancyError::BreakGlassEntitlementDenied);
            }
            check_org_scope_contains(binding.org_scope(), requested_scope, hierarchy, tenant.id())
        }
        BreakGlassEntitlement::Delegated { context, action } => {
            if action.as_str() != BREAK_GLASS_INITIATE_ACTION {
                return Err(TenancyError::DelegationScopeMismatch);
            }
            if context.grantee_tenant.id() != context.delegation.grantee_tenant_id() {
                return Err(TenancyError::BreakGlassEntitlementDenied);
            }
            context.grantee_tenant.require_active()?;
            if context.grantee_binding.tenant_id() != context.grantee_tenant.id()
                || !context.grantee_binding.matches_identity(identity)
                || !context
                    .grantee_binding
                    .break_glass_permissions()
                    .can_initiate()
            {
                return Err(TenancyError::BreakGlassEntitlementDenied);
            }
            if let Some(msp_parent) = tenant.msp_parent_id()
                && msp_parent != context.delegation.grantee_tenant_id()
            {
                return Err(TenancyError::CrossTenantAccessDenied);
            }
            context.delegation.validate_for_scope(
                tenant.id(),
                identity,
                action,
                requested_scope,
                hierarchy,
                now_unix_secs,
            )
        }
    }
}

const fn merge_review_decision(
    left: BreakGlassReviewOutcome,
    right: BreakGlassReviewOutcome,
) -> BreakGlassReviewOutcome {
    match (left, right) {
        (BreakGlassReviewOutcome::FlaggedForIncident, _)
        | (_, BreakGlassReviewOutcome::FlaggedForIncident) => {
            BreakGlassReviewOutcome::FlaggedForIncident
        }
        (BreakGlassReviewOutcome::Approved, BreakGlassReviewOutcome::Approved) => {
            BreakGlassReviewOutcome::Approved
        }
    }
}

/// Initialize a stack- or slice-backed Disjoint-Set Union structure where each index in
/// `0..parent.len()` starts as its own singleton component with rank `0`.
fn dsu_init(parent: &mut [usize], rank: &mut [u8]) {
    for (idx, (slot, r)) in parent.iter_mut().zip(rank.iter_mut()).enumerate() {
        *slot = idx;
        *r = 0;
    }
}

/// Find the current DSU root for `node` using path halving, counting pointer-chasing steps.
fn dsu_find(parent: &mut [usize], mut node: usize, steps: &mut usize) -> usize {
    for _ in 0..parent.len() {
        let next = parent[node];
        if next == node {
            break;
        }
        let grand = parent[next];
        parent[node] = grand;
        node = grand;
        *steps = steps.saturating_add(1);
    }
    node
}

/// Union the components containing `left` and `right` using union-by-rank.
fn dsu_union(parent: &mut [usize], rank: &mut [u8], left: usize, right: usize, steps: &mut usize) {
    let root_left = dsu_find(parent, left, steps);
    let root_right = dsu_find(parent, right, steps);
    if root_left == root_right {
        return;
    }
    *steps = steps.saturating_add(1);
    if rank[root_left] < rank[root_right] {
        parent[root_left] = root_right;
    } else {
        parent[root_right] = root_left;
        if rank[root_left] == rank[root_right] {
            rank[root_left] = rank[root_left].saturating_add(1);
        }
    }
}

/// Flatten every DSU entry in `parent` to the minimum member index of its connected component,
/// returning the total number of distinct equivalence components.
fn dsu_finalize_canonical(
    parent: &mut [usize],
    min_member: &mut [usize],
    steps: &mut usize,
) -> usize {
    let n = parent.len().min(min_member.len());
    for slot in min_member.iter_mut().take(n) {
        *slot = usize::MAX;
    }
    for idx in 0..n {
        let root = dsu_find(parent, idx, steps);
        parent[idx] = root;
        if min_member[root] == usize::MAX {
            min_member[root] = idx;
        }
    }
    let mut component_count = 0usize;
    for idx in 0..n {
        let canonical = min_member[parent[idx]];
        parent[idx] = canonical;
        if canonical == idx {
            component_count += 1;
        }
    }
    component_count
}

/// Shared union-driving core for transitive reviewer alias-equivalence collapse.
///
/// Both production (`BTreeMap`-backed first-seen indexing) and bounded formal proofs
/// (fixed-array first-seen indexing) execute this identical loop so every union decision,
/// rank update, path-halving step, and canonical relabeling is exercised by both paths.
fn dsu_collapse_two_key_equivalence<FP, FS>(
    parent: &mut [usize],
    rank: &mut [u8],
    min_member: &mut [usize],
    mut record_or_prev_principal: FP,
    mut record_or_prev_subject: FS,
) -> (usize, usize)
where
    FP: FnMut(usize) -> Option<usize>,
    FS: FnMut(usize) -> Option<usize>,
{
    let n = parent.len().min(rank.len()).min(min_member.len());
    let parent = &mut parent[..n];
    let rank = &mut rank[..n];
    let min_member = &mut min_member[..n];
    dsu_init(parent, rank);
    let mut steps = 0usize;
    for idx in 0..n {
        if let Some(prev_idx) = record_or_prev_principal(idx) {
            dsu_union(parent, rank, prev_idx, idx, &mut steps);
        }
        if let Some(prev_idx) = record_or_prev_subject(idx) {
            dsu_union(parent, rank, prev_idx, idx, &mut steps);
        }
    }
    let component_count = dsu_finalize_canonical(parent, min_member, &mut steps);
    (component_count, steps)
}

/// Collapse transitive reviewer aliases across shared [`PrincipalId`] OR shared
/// `(`[`IssuerId`]`, `[`SubjectId`]`)` in `O(n log n)` time using `BTreeMap` first-seen indices
/// and union-by-rank Disjoint-Set Union with path halving.
///
/// Two records with both distinct `PrincipalId` and distinct `(issuer, subject)` remain separate
/// components unless linked upstream during identity provisioning.
///
/// Returns `(canonical_component_labels, distinct_component_count, dsu_steps)`.
fn assign_actor_equivalence_components(
    entries: &[(BreakGlassActorRecord, BreakGlassReviewOutcome)],
) -> (Vec<usize>, usize, usize) {
    let n = entries.len();
    let mut parent = vec![0usize; n];
    let mut rank = vec![0u8; n];
    let mut min_member = vec![usize::MAX; n];
    let mut first_by_principal: BTreeMap<&PrincipalId, usize> = BTreeMap::new();
    let mut first_by_issuer_subject: BTreeMap<(&IssuerId, &SubjectId), usize> = BTreeMap::new();
    let (component_count, steps) = dsu_collapse_two_key_equivalence(
        &mut parent,
        &mut rank,
        &mut min_member,
        |idx| {
            let principal = &entries[idx].0.principal_id;
            if let Some(&prev_idx) = first_by_principal.get(principal) {
                Some(prev_idx)
            } else {
                first_by_principal.insert(principal, idx);
                None
            }
        },
        |idx| {
            let subject_key = (&entries[idx].0.issuer, &entries[idx].0.subject);
            if let Some(&prev_idx) = first_by_issuer_subject.get(&subject_key) {
                Some(prev_idx)
            } else {
                first_by_issuer_subject.insert(subject_key, idx);
                None
            }
        },
    );
    (parent, component_count, steps)
}

fn verify_review_quorum(
    policy: BreakGlassReviewPolicy,
    reviewers: &[PrincipalId],
) -> Result<usize, TenancyError> {
    let decision =
        evaluate_quorum(policy.required_quorum(), reviewers).map_err(|err| match err {
            KernelError::QuorumNotMet { required, distinct } => {
                TenancyError::BreakGlassQuorumNotMet { required, distinct }
            }
            _ => TenancyError::InvalidIdentifier {
                field: "review_quorum",
            },
        })?;
    let QuorumDecision::Met { distinct_approvers } = decision else {
        return Err(TenancyError::InvalidIdentifier {
            field: "review_quorum",
        });
    };
    Ok(distinct_approvers)
}

fn validate_revocation_fields(
    expected_present: bool,
    revoked_by: &Option<PrincipalId>,
    revoked_by_issuer: &Option<IssuerId>,
    revoked_by_subject: &Option<SubjectId>,
    revocation_reason: Option<&str>,
) -> Result<Option<String>, TenancyError> {
    if expected_present {
        if revoked_by.is_none() || revoked_by_issuer.is_none() || revoked_by_subject.is_none() {
            return Err(TenancyError::InvalidIdentifier {
                field: "revocation_metadata",
            });
        }
        let Some(reason) = revocation_reason else {
            return Err(TenancyError::InvalidIdentifier {
                field: "revocation_metadata",
            });
        };
        let validated =
            validate_display_text(reason, MAX_BREAK_GLASS_REASON_LEN, "revocation_reason")?;
        Ok(Some(validated))
    } else {
        if revoked_by.is_some()
            || revoked_by_issuer.is_some()
            || revoked_by_subject.is_some()
            || revocation_reason.is_some()
        {
            return Err(TenancyError::InvalidIdentifier {
                field: "revocation_metadata",
            });
        }
        Ok(None)
    }
}

fn actors_share_identity(left: &BreakGlassActorRecord, right: &BreakGlassActorRecord) -> bool {
    left.principal_id == right.principal_id
        || (left.issuer == right.issuer && left.subject == right.subject)
}

fn component_is_connected(actors: &[&BreakGlassActorRecord]) -> bool {
    if actors.len() <= 1 {
        return true;
    }
    let mut frontier = vec![0usize];
    let mut remaining: Vec<usize> = (1..actors.len()).collect();
    while let Some(current) = frontier.pop() {
        let mut still_remaining = Vec::with_capacity(remaining.len());
        for next in remaining {
            if actors_share_identity(actors[current], actors[next]) {
                frontier.push(next);
            } else {
                still_remaining.push(next);
            }
        }
        remaining = still_remaining;
    }
    remaining.is_empty()
}

fn actor_matches_requester(
    actor: &BreakGlassActorRecord,
    requester_id: &PrincipalId,
    requester_issuer: &IssuerId,
    requester_subject: &SubjectId,
) -> bool {
    &actor.principal_id == requester_id
        || (&actor.issuer == requester_issuer && &actor.subject == requester_subject)
}

fn validate_review_absent(
    review_policy: Option<BreakGlassReviewPolicy>,
    reviewed_at_unix_secs: Option<i64>,
    reviewer_records: &[BreakGlassReviewerRecord],
) -> Result<(), TenancyError> {
    if review_policy.is_some() || reviewed_at_unix_secs.is_some() || !reviewer_records.is_empty() {
        return Err(TenancyError::InvalidIdentifier {
            field: "review_metadata",
        });
    }
    Ok(())
}

impl BreakGlassSession {
    /// Initiate a new break-glass session after enforcing all principal, assurance, tenant,
    /// entitlement, organisational-scope, and TTL invariants, returning the active session
    /// together with a structured unsigned [`BreakGlassEvidenceRecord`] for downstream sealing
    /// and persistence.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`TenancyError::AiPrincipalForbidden`] if `identity` is an AI assistant.
    /// - [`TenancyError::HumanPrincipalRequired`] if `identity` is a non-human service/device.
    /// - [`TenancyError::StrongAuthRequired`] if the human principal lacks phishing-resistant MFA
    ///   or hardware attestation.
    /// - [`TenancyError::TenantNotActive`] if `tenant` (or the delegated grantee tenant) is not
    ///   active.
    /// - [`TenancyError::BreakGlassEntitlementDenied`] if `identity` lacks an active
    ///   tenant-specific break-glass initiation entitlement.
    /// - [`TenancyError::DelegationRevoked`], [`TenancyError::DelegationExpired`],
    ///   [`TenancyError::DelegationScopeMismatch`], [`TenancyError::OrgUnitNotFound`],
    ///   [`TenancyError::TenantResolutionDenied`], or [`TenancyError::CrossTenantAccessDenied`]
    ///   if the requested `org_scope`, `hierarchy`, or delegated initiation grant is invalid.
    /// - [`TenancyError::InvalidBreakGlassTtl`] if `ttl_secs == 0`, exceeds
    ///   [`MAX_BREAK_GLASS_TTL_SECS`], or overflows `now_unix_secs`.
    /// - [`TenancyError::InvalidIdentifier`] if `now_unix_secs < 0` or `reason` fails display
    ///   validation.
    #[expect(
        clippy::too_many_arguments,
        reason = "All break-glass initiation inputs are domain-essential and validated atomically"
    )]
    pub fn initiate(
        id: BreakGlassSessionId,
        tenant: &Tenant,
        identity: &VerifiedIdentity,
        entitlement: BreakGlassEntitlement<'_>,
        org_scope: OrgScope,
        hierarchy: Option<&OrgHierarchy>,
        reason: &str,
        now_unix_secs: i64,
        ttl_secs: u64,
    ) -> Result<(Self, BreakGlassEvidenceRecord), TenancyError> {
        verify_human_strong_auth(identity)?;
        tenant.require_active()?;
        if now_unix_secs < 0 {
            return Err(TenancyError::InvalidIdentifier {
                field: "started_at_unix_secs",
            });
        }
        verify_initiation_entitlement(
            tenant,
            identity,
            entitlement,
            &org_scope,
            hierarchy,
            now_unix_secs,
        )?;
        if ttl_secs == 0 || ttl_secs > MAX_BREAK_GLASS_TTL_SECS {
            return Err(TenancyError::InvalidBreakGlassTtl);
        }
        let ttl_i64 = i64::try_from(ttl_secs).map_err(|_| TenancyError::InvalidBreakGlassTtl)?;
        let expires_at_unix_secs = now_unix_secs
            .checked_add(ttl_i64)
            .ok_or(TenancyError::InvalidBreakGlassTtl)?;
        let reason = validate_display_text(reason, MAX_BREAK_GLASS_REASON_LEN, "reason")?;

        let controls = BreakGlassMandatoryControls::ENFORCED;
        let required_review_policy = tenant.break_glass_review_policy();
        let evidence = BreakGlassEvidenceRecord {
            session_id: id.clone(),
            tenant_id: tenant.id().clone(),
            org_scope: org_scope.clone(),
            kind: BreakGlassEvidenceKind::Initiated,
            actors: vec![BreakGlassActorRecord {
                principal_id: identity.principal_id().clone(),
                issuer: identity.issuer().clone(),
                subject: identity.subject().clone(),
            }],
            reason: Some(reason.clone()),
            occurred_at_unix_secs: now_unix_secs,
            required_review_policy,
            controls,
        };
        let session = Self {
            id,
            tenant_id: tenant.id().clone(),
            requester_id: identity.principal_id().clone(),
            requester_issuer: identity.issuer().clone(),
            requester_subject: identity.subject().clone(),
            org_scope,
            reason,
            started_at_unix_secs: now_unix_secs,
            expires_at_unix_secs,
            status: BreakGlassStatus::Active,
            termination: None,
            terminated_at_unix_secs: None,
            revoked_by: None,
            revoked_by_issuer: None,
            revoked_by_subject: None,
            revocation_reason: None,
            controls,
            required_review_policy,
            review_policy: None,
            reviewed_at_unix_secs: None,
            reviewer_records: Vec::new(),
            reviewers: Vec::new(),
            revision: 1,
            rehydration: RehydrationMarker::DOMAIN,
        };
        Ok((session, evidence))
    }

    /// Rehydrate a persisted [`BreakGlassSession`] from a [`BreakGlassSessionRecord`], enforcing
    /// every domain invariant across TTL bounds, lifecycle state, monotonic revision floors,
    /// internal consistency against `record.required_review_policy`, termination metadata,
    /// revocation attribution, and post-hoc review quorum / incident-flag integrity.
    ///
    /// # Persistence-Rehydration Trust Boundary
    ///
    /// This constructor is intended solely for storage adapters rehydrating authenticated rows
    /// loaded from persistence. The returned value carries an internal rehydration marker
    /// ([`Self::is_unmodified_rehydration`] returns `true`) until a validated domain lifecycle
    /// transition runs on it; repository write paths MUST reject unmodified rehydrated values and
    /// validate persisted updates through [`Self::validate_persisted_transition`].
    ///
    /// Note that `restore` checks internal consistency of the supplied record; verifying storage
    /// authenticity (preventing tampered `required_review_policy` rows in a compromised store) is
    /// a storage-adapter obligation. Callers holding the session's externally authenticated
    /// committed policy from the immutable initiation [`BreakGlassEvidenceRecord`] SHOULD prefer
    /// [`Self::restore_with_committed_policy`] (NOT the mutable current
    /// [`Tenant::break_glass_review_policy`], which may legitimately change after a session is
    /// initiated).
    ///
    /// Storage adapters implementing [`crate::ports::BreakGlassRepository`] MUST reconstruct
    /// persisted sessions through this boundary (or [`Self::restore_with_committed_policy`] /
    /// [`Self::restore_with_minimum_policy`]).
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`TenancyError::NilTenantForbidden`] if `record.tenant_id` is nil.
    /// - [`TenancyError::InvalidBreakGlassTtl`] if `expires_at_unix_secs - started_at_unix_secs`
    ///   is outside `1..=MAX_BREAK_GLASS_TTL_SECS` or overflows `i64`.
    /// - [`TenancyError::BreakGlassPolicyDowngrade`] if a reviewed session's recorded
    ///   `review_policy` is weaker than `record.required_review_policy`.
    /// - [`TenancyError::RequesterCannotApproveSelf`] if any persisted reviewer or alias matches
    ///   the requester by `principal_id` or `(issuer, subject)`.
    /// - [`TenancyError::BreakGlassQuorumNotMet`] if an approved reviewed session does not satisfy
    ///   its recorded [`BreakGlassReviewPolicy`].
    /// - [`TenancyError::InvalidIdentifier`] if justification/revocation display text,
    ///   termination/revocation/review metadata consistency, non-negative timestamps, minimum
    ///   reachable revision, or canonical reviewer equivalence-class invariants are violated.
    pub fn restore(record: BreakGlassSessionRecord) -> Result<Self, TenancyError> {
        if record.tenant_id.is_nil() {
            return Err(TenancyError::NilTenantForbidden);
        }
        if record.started_at_unix_secs < 0 {
            return Err(TenancyError::InvalidIdentifier {
                field: "started_at_unix_secs",
            });
        }
        let ttl_secs = record
            .expires_at_unix_secs
            .checked_sub(record.started_at_unix_secs)
            .and_then(|delta| u64::try_from(delta).ok())
            .ok_or(TenancyError::InvalidBreakGlassTtl)?;
        if ttl_secs == 0 || ttl_secs > MAX_BREAK_GLASS_TTL_SECS {
            return Err(TenancyError::InvalidBreakGlassTtl);
        }
        let reason = validate_display_text(&record.reason, MAX_BREAK_GLASS_REASON_LEN, "reason")?;

        let min_revision = match (record.status, record.termination) {
            (BreakGlassStatus::Active, _) => 1,
            (
                BreakGlassStatus::ReviewedApproved | BreakGlassStatus::ReviewedFlagged,
                Some(BreakGlassTermination::Revoked),
            ) => 3,
            _ => 2,
        };
        if record.revision < min_revision {
            return Err(TenancyError::InvalidIdentifier { field: "revision" });
        }

        let validated_revocation_reason;
        let mut reviewers = Vec::new();

        match record.status {
            BreakGlassStatus::Active => {
                if record.termination.is_some() || record.terminated_at_unix_secs.is_some() {
                    return Err(TenancyError::InvalidIdentifier {
                        field: "termination_metadata",
                    });
                }
                validated_revocation_reason = validate_revocation_fields(
                    false,
                    &record.revoked_by,
                    &record.revoked_by_issuer,
                    &record.revoked_by_subject,
                    record.revocation_reason.as_deref(),
                )?;
                validate_review_absent(
                    record.review_policy,
                    record.reviewed_at_unix_secs,
                    &record.reviewer_records,
                )?;
            }
            BreakGlassStatus::Expired => {
                if record.termination != Some(BreakGlassTermination::Expired)
                    || record.terminated_at_unix_secs != Some(record.expires_at_unix_secs)
                {
                    return Err(TenancyError::InvalidIdentifier {
                        field: "termination_metadata",
                    });
                }
                validated_revocation_reason = validate_revocation_fields(
                    false,
                    &record.revoked_by,
                    &record.revoked_by_issuer,
                    &record.revoked_by_subject,
                    record.revocation_reason.as_deref(),
                )?;
                validate_review_absent(
                    record.review_policy,
                    record.reviewed_at_unix_secs,
                    &record.reviewer_records,
                )?;
            }
            BreakGlassStatus::Revoked => {
                if record.termination != Some(BreakGlassTermination::Revoked) {
                    return Err(TenancyError::InvalidIdentifier {
                        field: "termination_metadata",
                    });
                }
                let Some(terminated_at) = record.terminated_at_unix_secs else {
                    return Err(TenancyError::InvalidIdentifier {
                        field: "termination_metadata",
                    });
                };
                if terminated_at < record.started_at_unix_secs
                    || terminated_at >= record.expires_at_unix_secs
                {
                    return Err(TenancyError::InvalidIdentifier {
                        field: "terminated_at_unix_secs",
                    });
                }
                validated_revocation_reason = validate_revocation_fields(
                    true,
                    &record.revoked_by,
                    &record.revoked_by_issuer,
                    &record.revoked_by_subject,
                    record.revocation_reason.as_deref(),
                )?;
                validate_review_absent(
                    record.review_policy,
                    record.reviewed_at_unix_secs,
                    &record.reviewer_records,
                )?;
            }
            BreakGlassStatus::ReviewedApproved | BreakGlassStatus::ReviewedFlagged => {
                let (Some(termination), Some(terminated_at)) =
                    (record.termination, record.terminated_at_unix_secs)
                else {
                    return Err(TenancyError::InvalidIdentifier {
                        field: "termination_metadata",
                    });
                };
                let (Some(policy), Some(reviewed_at)) =
                    (record.review_policy, record.reviewed_at_unix_secs)
                else {
                    return Err(TenancyError::InvalidIdentifier {
                        field: "review_metadata",
                    });
                };
                if policy.required_quorum() < record.required_review_policy.required_quorum() {
                    return Err(TenancyError::BreakGlassPolicyDowngrade {
                        required: record.required_review_policy.required_quorum(),
                        supplied: policy.required_quorum(),
                    });
                }

                match termination {
                    BreakGlassTermination::Expired => {
                        if terminated_at != record.expires_at_unix_secs {
                            return Err(TenancyError::InvalidIdentifier {
                                field: "terminated_at_unix_secs",
                            });
                        }
                        validated_revocation_reason = validate_revocation_fields(
                            false,
                            &record.revoked_by,
                            &record.revoked_by_issuer,
                            &record.revoked_by_subject,
                            record.revocation_reason.as_deref(),
                        )?;
                        if reviewed_at < terminated_at {
                            return Err(TenancyError::InvalidIdentifier {
                                field: "reviewed_at_unix_secs",
                            });
                        }
                    }
                    BreakGlassTermination::Revoked => {
                        if terminated_at < record.started_at_unix_secs
                            || terminated_at >= record.expires_at_unix_secs
                        {
                            return Err(TenancyError::InvalidIdentifier {
                                field: "terminated_at_unix_secs",
                            });
                        }
                        validated_revocation_reason = validate_revocation_fields(
                            true,
                            &record.revoked_by,
                            &record.revoked_by_issuer,
                            &record.revoked_by_subject,
                            record.revocation_reason.as_deref(),
                        )?;
                        if reviewed_at < terminated_at {
                            return Err(TenancyError::InvalidIdentifier {
                                field: "reviewed_at_unix_secs",
                            });
                        }
                    }
                    BreakGlassTermination::EndedByEarlyReview => {
                        if terminated_at < record.started_at_unix_secs
                            || terminated_at >= record.expires_at_unix_secs
                        {
                            return Err(TenancyError::InvalidIdentifier {
                                field: "terminated_at_unix_secs",
                            });
                        }
                        validated_revocation_reason = validate_revocation_fields(
                            false,
                            &record.revoked_by,
                            &record.revoked_by_issuer,
                            &record.revoked_by_subject,
                            record.revocation_reason.as_deref(),
                        )?;
                        if reviewed_at != terminated_at {
                            return Err(TenancyError::InvalidIdentifier {
                                field: "reviewed_at_unix_secs",
                            });
                        }
                    }
                }

                if record.reviewer_records.len() > MAX_QUORUM_APPROVERS {
                    return Err(TenancyError::InvalidIdentifier {
                        field: "review_quorum",
                    });
                }
                let mut total_observed_actors = 0usize;
                let mut seen_principals: BTreeSet<&PrincipalId> = BTreeSet::new();
                let mut seen_subjects: BTreeSet<(&IssuerId, &SubjectId)> = BTreeSet::new();
                let mut prev_principal: Option<&PrincipalId> = None;
                let mut any_flagged = false;
                reviewers.reserve(record.reviewer_records.len());
                for reviewer in &record.reviewer_records {
                    let component_size = 1usize
                        .checked_add(reviewer.additional_aliases.len())
                        .ok_or(TenancyError::InvalidIdentifier {
                            field: "review_quorum",
                        })?;
                    total_observed_actors = total_observed_actors
                        .checked_add(component_size)
                        .ok_or(TenancyError::InvalidIdentifier {
                            field: "review_quorum",
                        })?;
                    if total_observed_actors > MAX_QUORUM_APPROVERS {
                        return Err(TenancyError::InvalidIdentifier {
                            field: "review_quorum",
                        });
                    }
                    if let Some(prev) = prev_principal
                        && reviewer.principal_id <= *prev
                    {
                        return Err(TenancyError::InvalidIdentifier { field: "reviewers" });
                    }
                    prev_principal = Some(&reviewer.principal_id);

                    let primary = BreakGlassActorRecord {
                        principal_id: reviewer.principal_id.clone(),
                        issuer: reviewer.issuer.clone(),
                        subject: reviewer.subject.clone(),
                    };
                    if actor_matches_requester(
                        &primary,
                        &record.requester_id,
                        &record.requester_issuer,
                        &record.requester_subject,
                    ) {
                        return Err(TenancyError::RequesterCannotApproveSelf);
                    }
                    let mut prev_actor = &primary;
                    let mut component_actors: Vec<&BreakGlassActorRecord> =
                        Vec::with_capacity(component_size);
                    component_actors.push(&primary);
                    for alias in &reviewer.additional_aliases {
                        if actor_matches_requester(
                            alias,
                            &record.requester_id,
                            &record.requester_issuer,
                            &record.requester_subject,
                        ) {
                            return Err(TenancyError::RequesterCannotApproveSelf);
                        }
                        if alias <= prev_actor {
                            return Err(TenancyError::InvalidIdentifier { field: "reviewers" });
                        }
                        prev_actor = alias;
                        component_actors.push(alias);
                    }
                    if !component_is_connected(&component_actors) {
                        return Err(TenancyError::InvalidIdentifier { field: "reviewers" });
                    }
                    for actor in &component_actors {
                        if seen_principals.contains(&actor.principal_id)
                            || seen_subjects.contains(&(&actor.issuer, &actor.subject))
                        {
                            return Err(TenancyError::InvalidIdentifier { field: "reviewers" });
                        }
                    }
                    seen_principals.insert(&reviewer.principal_id);
                    seen_subjects.insert((&reviewer.issuer, &reviewer.subject));
                    for alias in &reviewer.additional_aliases {
                        seen_principals.insert(&alias.principal_id);
                        seen_subjects.insert((&alias.issuer, &alias.subject));
                    }

                    if matches!(
                        reviewer.decision,
                        BreakGlassReviewOutcome::FlaggedForIncident
                    ) {
                        any_flagged = true;
                    }
                    reviewers.push(reviewer.principal_id.clone());
                }
                if matches!(record.status, BreakGlassStatus::ReviewedFlagged) {
                    if !any_flagged {
                        return Err(TenancyError::InvalidIdentifier { field: "reviewers" });
                    }
                } else {
                    if any_flagged {
                        return Err(TenancyError::InvalidIdentifier { field: "reviewers" });
                    }
                    verify_review_quorum(policy, &reviewers)?;
                }
            }
        }

        Ok(Self {
            id: record.id,
            tenant_id: record.tenant_id,
            requester_id: record.requester_id,
            requester_issuer: record.requester_issuer,
            requester_subject: record.requester_subject,
            org_scope: record.org_scope,
            reason,
            started_at_unix_secs: record.started_at_unix_secs,
            expires_at_unix_secs: record.expires_at_unix_secs,
            status: record.status,
            termination: record.termination,
            terminated_at_unix_secs: record.terminated_at_unix_secs,
            revoked_by: record.revoked_by,
            revoked_by_issuer: record.revoked_by_issuer,
            revoked_by_subject: record.revoked_by_subject,
            revocation_reason: validated_revocation_reason,
            controls: record.controls,
            required_review_policy: record.required_review_policy,
            review_policy: record.review_policy,
            reviewed_at_unix_secs: record.reviewed_at_unix_secs,
            reviewer_records: record.reviewer_records,
            reviewers,
            revision: record.revision,
            rehydration: RehydrationMarker::REHYDRATED,
        })
    }

    /// Export this break-glass session as a persistence-ready [`BreakGlassSessionRecord`] snapshot.
    #[must_use]
    pub fn to_record(&self) -> BreakGlassSessionRecord {
        BreakGlassSessionRecord {
            id: self.id.clone(),
            tenant_id: self.tenant_id.clone(),
            requester_id: self.requester_id.clone(),
            requester_issuer: self.requester_issuer.clone(),
            requester_subject: self.requester_subject.clone(),
            org_scope: self.org_scope.clone(),
            reason: self.reason.clone(),
            started_at_unix_secs: self.started_at_unix_secs,
            expires_at_unix_secs: self.expires_at_unix_secs,
            status: self.status,
            termination: self.termination,
            terminated_at_unix_secs: self.terminated_at_unix_secs,
            revoked_by: self.revoked_by.clone(),
            revoked_by_issuer: self.revoked_by_issuer.clone(),
            revoked_by_subject: self.revoked_by_subject.clone(),
            revocation_reason: self.revocation_reason.clone(),
            controls: self.controls,
            required_review_policy: self.required_review_policy,
            review_policy: self.review_policy,
            reviewed_at_unix_secs: self.reviewed_at_unix_secs,
            reviewer_records: self.reviewer_records.clone(),
            revision: self.revision,
        }
    }

    /// Return the session identifier.
    #[must_use]
    pub const fn id(&self) -> &BreakGlassSessionId {
        &self.id
    }

    /// Return the target tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Return the human requester principal identifier.
    #[must_use]
    pub const fn requester_id(&self) -> &PrincipalId {
        &self.requester_id
    }

    /// Return the human requester's verified identity issuer.
    #[must_use]
    pub const fn requester_issuer(&self) -> &IssuerId {
        &self.requester_issuer
    }

    /// Return the human requester's verified identity subject.
    #[must_use]
    pub const fn requester_subject(&self) -> &SubjectId {
        &self.requester_subject
    }

    /// Return the organisational scope authorized for this break-glass session.
    #[must_use]
    pub const fn org_scope(&self) -> &OrgScope {
        &self.org_scope
    }

    /// Return the recorded emergency justification.
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// Return the start timestamp (Unix seconds).
    #[must_use]
    pub const fn started_at_unix_secs(&self) -> i64 {
        self.started_at_unix_secs
    }

    /// Return the expiration timestamp (Unix seconds, exclusive).
    #[must_use]
    pub const fn expires_at_unix_secs(&self) -> i64 {
        self.expires_at_unix_secs
    }

    /// Return the current lifecycle status.
    #[must_use]
    pub const fn status(&self) -> BreakGlassStatus {
        self.status
    }

    /// Return how the active access window ended, preserved even after post-hoc review completes.
    #[must_use]
    pub const fn termination(&self) -> Option<BreakGlassTermination> {
        self.termination
    }

    /// Return the Unix timestamp when the active access window ended, if terminated.
    #[must_use]
    pub const fn terminated_at_unix_secs(&self) -> Option<i64> {
        self.terminated_at_unix_secs
    }

    /// Return the verified human principal who explicitly revoked this session, if revoked.
    #[must_use]
    pub const fn revoked_by(&self) -> Option<&PrincipalId> {
        self.revoked_by.as_ref()
    }

    /// Return the identity issuer of the principal who revoked this session, if revoked.
    #[must_use]
    pub const fn revoked_by_issuer(&self) -> Option<&IssuerId> {
        self.revoked_by_issuer.as_ref()
    }

    /// Return the identity subject of the principal who revoked this session, if revoked.
    #[must_use]
    pub const fn revoked_by_subject(&self) -> Option<&SubjectId> {
        self.revoked_by_subject.as_ref()
    }

    /// Return the validated revocation reason recorded when this session was revoked, if any.
    #[must_use]
    pub fn revocation_reason(&self) -> Option<&str> {
        self.revocation_reason.as_deref()
    }

    /// Return the non-disableable telemetry and safety controls bound to this session.
    #[must_use]
    pub const fn mandatory_controls(&self) -> BreakGlassMandatoryControls {
        self.controls
    }

    /// Break-glass sessions NEVER waive device or host safety exclusions.
    #[must_use]
    pub const fn waives_device_safety_exclusions(&self) -> bool {
        false
    }

    /// Return the minimum post-hoc review policy bound from the owning [`Tenant`] at initiation.
    #[must_use]
    pub const fn required_review_policy(&self) -> BreakGlassReviewPolicy {
        self.required_review_policy
    }

    /// Return the validated review policy recorded when post-hoc review completed, if reviewed.
    #[must_use]
    pub const fn review_policy(&self) -> Option<BreakGlassReviewPolicy> {
        self.review_policy
    }

    /// Return the monotonically increasing optimistic-concurrency revision (`>= 1`).
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Return the Unix timestamp when post-hoc review completed, if reviewed.
    #[must_use]
    pub const fn reviewed_at_unix_secs(&self) -> Option<i64> {
        self.reviewed_at_unix_secs
    }

    /// Return the canonical deduplicated post-hoc reviewer attributions recorded for this session.
    #[must_use]
    pub fn reviewer_records(&self) -> &[BreakGlassReviewerRecord] {
        &self.reviewer_records
    }

    /// Return the canonical deduplicated post-hoc reviewers recorded for this session.
    #[must_use]
    pub fn reviewers(&self) -> &[PrincipalId] {
        &self.reviewers
    }

    /// Return `true` iff this value was freshly constructed by [`Self::restore`] (or
    /// [`Self::restore_with_committed_policy`] / [`Self::restore_with_minimum_policy`]) and has
    /// not yet undergone any validated domain lifecycle transition.
    ///
    /// Repository write paths MUST reject unmodified rehydrated sessions so callers cannot forge
    /// arbitrary session transitions by constructing a [`BreakGlassSessionRecord`] and passing it
    /// straight into [`crate::ports::BreakGlassRepository::save_session`].
    #[must_use]
    pub const fn is_unmodified_rehydration(&self) -> bool {
        self.rehydration.is_rehydrated()
    }

    /// Validate that transitioning a persisted session from `self` to `next` obeys every
    /// break-glass lifecycle, immutability, revision, and provenance invariant.
    ///
    /// Repository adapters implementing [`crate::ports::BreakGlassRepository::save_session`] MUST
    /// call this method against the currently persisted session before committing any update.
    ///
    /// # Allowed Revision Deltas & Termination Provenance
    ///
    /// - Single-step transitions (`Active -> Expired`, `Active -> Revoked`,
    ///   `Active -> Reviewed*` via direct early review with `EndedByEarlyReview`,
    ///   `Active -> Reviewed*` via direct post-expiry review with `Expired`, and
    ///   `Expired | Revoked -> Reviewed*`) require the exact checked successor `self.revision + 1`.
    /// - The explicitly supported combined `Active -> Expired -> Reviewed*` sequence
    ///   ([`Self::expire_if_elapsed`] followed by [`Self::record_post_hoc_review`] without an
    ///   intermediate save) requires `next.termination == Some(BreakGlassTermination::Expired)`,
    ///   `next.terminated_at_unix_secs == Some(self.expires_at_unix_secs)`, no revocation fields,
    ///   and exact revision `self.revision + 2`.
    /// - Direct `Active -> Reviewed*` transitions attributed to [`BreakGlassTermination::Revoked`]
    ///   are rejected: revocation MUST first be persisted via `Active -> Revoked` (`+1`) so
    ///   persisted history establishes revocation provenance before `Revoked -> Reviewed*` (`+1`).
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`TenancyError::InvalidIdentifier`] (`field: "session_transition"`) if `next` is an
    ///   unmodified rehydration snapshot or stays in [`BreakGlassStatus::Active`].
    /// - [`TenancyError::CrossTenantAccessDenied`] if `next.tenant_id() != self.tenant_id()`.
    /// - [`TenancyError::InvalidIdentifier`] (`field: "session_immutable_field"`) if any
    ///   immutable session attribute (`id`, requester identity, `org_scope`, `reason`, start or
    ///   expiration timestamps, `controls`, or `required_review_policy`) changed.
    /// - [`TenancyError::BreakGlassAlreadyReviewed`] if `self` is already in a terminal reviewed
    ///   state.
    /// - [`TenancyError::Conflict`] if `self.revision()` overflows or `next.revision()` does not
    ///   match the exact permitted revision delta for the transition.
    /// - [`TenancyError::BreakGlassAlreadyTerminated`] if `self` is already expired or revoked and
    ///   `next` attempts to revert or re-terminate instead of completing post-hoc review.
    /// - [`TenancyError::InvalidIdentifier`] (`field: "termination_metadata"`) if termination or
    ///   revocation attribution does not match the transition provenance or changed across a
    ///   post-hoc review transition.
    pub fn validate_persisted_transition(&self, next: &Self) -> Result<(), TenancyError> {
        if next.is_unmodified_rehydration() {
            return Err(TenancyError::InvalidIdentifier {
                field: "session_transition",
            });
        }
        if next.tenant_id != self.tenant_id {
            return Err(TenancyError::CrossTenantAccessDenied);
        }
        if next.id != self.id
            || next.requester_id != self.requester_id
            || next.requester_issuer != self.requester_issuer
            || next.requester_subject != self.requester_subject
            || next.org_scope != self.org_scope
            || next.reason != self.reason
            || next.started_at_unix_secs != self.started_at_unix_secs
            || next.expires_at_unix_secs != self.expires_at_unix_secs
            || next.controls != self.controls
            || next.required_review_policy != self.required_review_policy
        {
            return Err(TenancyError::InvalidIdentifier {
                field: "session_immutable_field",
            });
        }
        if self.status.is_reviewed() {
            return Err(TenancyError::BreakGlassAlreadyReviewed);
        }
        let rev_plus_1 = self.revision.checked_add(1).ok_or(TenancyError::Conflict {
            expected_revision: self.revision,
            actual_revision: u64::MAX,
        })?;
        match self.status {
            BreakGlassStatus::Active => match next.status {
                BreakGlassStatus::Active => {
                    return Err(TenancyError::InvalidIdentifier {
                        field: "session_transition",
                    });
                }
                BreakGlassStatus::Expired => {
                    if next.revision != rev_plus_1 {
                        return Err(TenancyError::Conflict {
                            expected_revision: rev_plus_1,
                            actual_revision: next.revision,
                        });
                    }
                    if next.termination != Some(BreakGlassTermination::Expired)
                        || next.terminated_at_unix_secs != Some(self.expires_at_unix_secs)
                        || next.revoked_by.is_some()
                        || next.revoked_by_issuer.is_some()
                        || next.revoked_by_subject.is_some()
                        || next.revocation_reason.is_some()
                    {
                        return Err(TenancyError::InvalidIdentifier {
                            field: "termination_metadata",
                        });
                    }
                }
                BreakGlassStatus::Revoked => {
                    if next.revision != rev_plus_1 {
                        return Err(TenancyError::Conflict {
                            expected_revision: rev_plus_1,
                            actual_revision: next.revision,
                        });
                    }
                    if next.termination != Some(BreakGlassTermination::Revoked)
                        || next.terminated_at_unix_secs.is_none()
                        || next.revoked_by.is_none()
                        || next.revoked_by_issuer.is_none()
                        || next.revoked_by_subject.is_none()
                        || next.revocation_reason.is_none()
                    {
                        return Err(TenancyError::InvalidIdentifier {
                            field: "termination_metadata",
                        });
                    }
                }
                BreakGlassStatus::ReviewedApproved | BreakGlassStatus::ReviewedFlagged => {
                    match next.termination {
                        Some(BreakGlassTermination::EndedByEarlyReview) => {
                            if next.revision != rev_plus_1 {
                                return Err(TenancyError::Conflict {
                                    expected_revision: rev_plus_1,
                                    actual_revision: next.revision,
                                });
                            }
                            let valid_early_ts = next.terminated_at_unix_secs.is_some_and(|ts| {
                                ts >= self.started_at_unix_secs && ts < self.expires_at_unix_secs
                            });
                            if !valid_early_ts
                                || next.revoked_by.is_some()
                                || next.revoked_by_issuer.is_some()
                                || next.revoked_by_subject.is_some()
                                || next.revocation_reason.is_some()
                            {
                                return Err(TenancyError::InvalidIdentifier {
                                    field: "termination_metadata",
                                });
                            }
                        }
                        Some(BreakGlassTermination::Expired) => {
                            let valid_rev = next.revision == rev_plus_1
                                || self.revision.checked_add(2) == Some(next.revision);
                            if !valid_rev {
                                return Err(TenancyError::Conflict {
                                    expected_revision: rev_plus_1,
                                    actual_revision: next.revision,
                                });
                            }
                            if next.terminated_at_unix_secs != Some(self.expires_at_unix_secs)
                                || next.revoked_by.is_some()
                                || next.revoked_by_issuer.is_some()
                                || next.revoked_by_subject.is_some()
                                || next.revocation_reason.is_some()
                            {
                                return Err(TenancyError::InvalidIdentifier {
                                    field: "termination_metadata",
                                });
                            }
                        }
                        Some(BreakGlassTermination::Revoked) | None => {
                            return Err(TenancyError::InvalidIdentifier {
                                field: "termination_metadata",
                            });
                        }
                    }
                }
            },
            BreakGlassStatus::Expired | BreakGlassStatus::Revoked => {
                if next.revision != rev_plus_1 {
                    return Err(TenancyError::Conflict {
                        expected_revision: rev_plus_1,
                        actual_revision: next.revision,
                    });
                }
                if !next.status.is_reviewed() {
                    return Err(TenancyError::BreakGlassAlreadyTerminated);
                }
                if next.termination != self.termination
                    || next.terminated_at_unix_secs != self.terminated_at_unix_secs
                    || next.revoked_by != self.revoked_by
                    || next.revoked_by_issuer != self.revoked_by_issuer
                    || next.revoked_by_subject != self.revoked_by_subject
                    || next.revocation_reason != self.revocation_reason
                {
                    return Err(TenancyError::InvalidIdentifier {
                        field: "termination_metadata",
                    });
                }
            }
            BreakGlassStatus::ReviewedApproved | BreakGlassStatus::ReviewedFlagged => {
                return Err(TenancyError::BreakGlassAlreadyReviewed);
            }
        }
        Ok(())
    }

    /// Rehydrate a persisted [`BreakGlassSession`] while asserting exact equality against the
    /// session's externally authenticated initiation policy (`committed_required_policy`, sourced
    /// from the immutable initiation [`BreakGlassEvidenceRecord`]).
    ///
    /// Unlike checking against a mutable live [`Tenant::break_glass_review_policy`], matching
    /// against the session's immutable initiation evidence guarantees that a later tenant policy
    /// increase cannot brick active-session revocation or expiration, while any downward or upward
    /// tampering of the stored `required_review_policy` row fails closed.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`TenancyError::BreakGlassPolicyDowngrade`] if
    ///   `record.required_review_policy.required_quorum() < committed_required_policy.required_quorum()`.
    /// - [`TenancyError::InvalidIdentifier`] (`field: "required_review_policy"`) if
    ///   `record.required_review_policy.required_quorum() > committed_required_policy.required_quorum()`.
    /// - Any error returned by [`Self::restore`].
    pub fn restore_with_committed_policy(
        record: BreakGlassSessionRecord,
        committed_required_policy: BreakGlassReviewPolicy,
    ) -> Result<Self, TenancyError> {
        let recorded = record.required_review_policy.required_quorum();
        let committed = committed_required_policy.required_quorum();
        if recorded < committed {
            return Err(TenancyError::BreakGlassPolicyDowngrade {
                required: committed,
                supplied: recorded,
            });
        }
        if recorded > committed {
            return Err(TenancyError::InvalidIdentifier {
                field: "required_review_policy",
            });
        }
        Self::restore(record)
    }

    /// Rehydrate a persisted [`BreakGlassSession`] while additionally enforcing an externally
    /// authenticated minimum post-hoc review policy floor (`min_required_policy`), preventing a
    /// tampered database row from silently downgrading `record.required_review_policy`.
    ///
    /// Callers that have access to the session's immutable initiation [`BreakGlassEvidenceRecord`]
    /// SHOULD prefer [`Self::restore_with_committed_policy`]; do not pass a mutable current
    /// [`Tenant::break_glass_review_policy`] here if the tenant policy may have been tightened
    /// after session initiation.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::BreakGlassPolicyDowngrade`] if
    /// `record.required_review_policy.required_quorum() < min_required_policy.required_quorum()`,
    /// or any error returned by [`Self::restore`].
    pub fn restore_with_minimum_policy(
        record: BreakGlassSessionRecord,
        min_required_policy: BreakGlassReviewPolicy,
    ) -> Result<Self, TenancyError> {
        if record.required_review_policy.required_quorum() < min_required_policy.required_quorum() {
            return Err(TenancyError::BreakGlassPolicyDowngrade {
                required: min_required_policy.required_quorum(),
                supplied: record.required_review_policy.required_quorum(),
            });
        }
        Self::restore(record)
    }

    /// Return `true` iff this stored session snapshot is in [`BreakGlassStatus::Active`] within
    /// its half-open `[started_at_unix_secs, expires_at_unix_secs)` window.
    ///
    /// This is a pure stored-record liveness predicate and MUST NOT be used alone to authorize
    /// ongoing break-glass operations: it does not re-verify live tenant status, identity
    /// assurance, principal bindings, MSP delegations, or organisational scope. Callers
    /// authorizing ongoing operations MUST call [`Self::reauthorize_at`].
    #[must_use]
    pub const fn is_active_at(&self, now_unix_secs: i64) -> bool {
        matches!(self.status, BreakGlassStatus::Active)
            && now_unix_secs >= self.started_at_unix_secs
            && now_unix_secs < self.expires_at_unix_secs
    }

    /// Re-authorize an ongoing break-glass operation at `now_unix_secs` against current live
    /// tenant state, verified requester identity, strong authentication, and active direct or
    /// delegated entitlement covering [`Self::org_scope`].
    ///
    /// Callers MUST invoke this method before permitting privileged operations under an active
    /// break-glass session so post-initiation tenant suspension, binding revocation, scope
    /// narrowing, or MSP delegation revocation/expiration take effect immediately.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`TenancyError::BreakGlassAlreadyReviewed`] if post-hoc review has already completed.
    /// - [`TenancyError::BreakGlassAlreadyTerminated`] if the session is expired/revoked or
    ///   `now_unix_secs >= self.expires_at_unix_secs()`.
    /// - [`TenancyError::InvalidIdentifier`] (`field: "now_unix_secs"`) if
    ///   `now_unix_secs < self.started_at_unix_secs()`.
    /// - [`TenancyError::CrossTenantAccessDenied`] if `tenant.id() != self.tenant_id()` or
    ///   `hierarchy` / MSP parent does not match.
    /// - [`TenancyError::TenantNotActive`] if `tenant` (or the delegated grantee tenant) is not
    ///   active.
    /// - [`TenancyError::AiPrincipalForbidden`], [`TenancyError::HumanPrincipalRequired`], or
    ///   [`TenancyError::StrongAuthRequired`] if `identity` fails human strong-auth verification.
    /// - [`TenancyError::BreakGlassEntitlementDenied`] if `identity` does not match the session
    ///   requester across `(principal_id, issuer, subject)` or no longer holds an active
    ///   initiation entitlement.
    /// - [`TenancyError::DelegationRevoked`], [`TenancyError::DelegationExpired`],
    ///   [`TenancyError::DelegationScopeMismatch`], [`TenancyError::OrgUnitNotFound`], or
    ///   [`TenancyError::TenantResolutionDenied`] if the caller's live direct binding or MSP
    ///   delegation no longer covers `self.org_scope()`.
    pub fn reauthorize_at(
        &self,
        tenant: &Tenant,
        identity: &VerifiedIdentity,
        entitlement: BreakGlassEntitlement<'_>,
        hierarchy: Option<&OrgHierarchy>,
        now_unix_secs: i64,
    ) -> Result<(), TenancyError> {
        if self.status.is_reviewed() {
            return Err(TenancyError::BreakGlassAlreadyReviewed);
        }
        if self.status.is_terminated() || now_unix_secs >= self.expires_at_unix_secs {
            return Err(TenancyError::BreakGlassAlreadyTerminated);
        }
        if now_unix_secs < self.started_at_unix_secs {
            return Err(TenancyError::InvalidIdentifier {
                field: "now_unix_secs",
            });
        }
        if tenant.id() != &self.tenant_id {
            return Err(TenancyError::CrossTenantAccessDenied);
        }
        tenant.require_active()?;
        verify_human_strong_auth(identity)?;
        if identity.principal_id() != &self.requester_id
            || identity.issuer() != &self.requester_issuer
            || identity.subject() != &self.requester_subject
        {
            return Err(TenancyError::BreakGlassEntitlementDenied);
        }
        verify_initiation_entitlement(
            tenant,
            identity,
            entitlement,
            &self.org_scope,
            hierarchy,
            now_unix_secs,
        )
    }

    fn bump_revision(&mut self) -> Result<(), TenancyError> {
        let next = self.revision.checked_add(1).ok_or(TenancyError::Conflict {
            expected_revision: self.revision,
            actual_revision: u64::MAX,
        })?;
        self.revision = next;
        self.rehydration = RehydrationMarker::DOMAIN;
        Ok(())
    }

    /// Transition an active session to [`BreakGlassStatus::Expired`] if its TTL has elapsed.
    ///
    /// Returns `Ok(true)` if the status transitioned to `Expired` (advancing [`Self::revision`] by
    /// `+1`), or `Ok(false)` if no transition occurred.
    ///
    /// # Trusted Clock Boundary
    ///
    /// `now_unix_secs` MUST originate from a trusted server/database clock — never an untrusted
    /// client timestamp. Persistence adapters implementing
    /// [`crate::ports::BreakGlassRepository::save_session`] MUST additionally validate expiration
    /// transitions against authoritative database time (for example
    /// `EXTRACT(EPOCH FROM clock_timestamp()) >= expires_at_unix_secs`) before committing so an
    /// erroneously advanced caller clock cannot terminate a live session early.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::Conflict`] if the revision counter overflows.
    pub fn expire_if_elapsed(&mut self, now_unix_secs: i64) -> Result<bool, TenancyError> {
        if matches!(self.status, BreakGlassStatus::Active)
            && now_unix_secs >= self.expires_at_unix_secs
        {
            self.bump_revision()?;
            self.status = BreakGlassStatus::Expired;
            self.termination = Some(BreakGlassTermination::Expired);
            self.terminated_at_unix_secs = Some(self.expires_at_unix_secs);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn apply_revocation(
        &mut self,
        identity: &VerifiedIdentity,
        reason: &str,
        now_unix_secs: i64,
    ) -> Result<BreakGlassEvidenceRecord, TenancyError> {
        let validated_reason =
            validate_display_text(reason, MAX_BREAK_GLASS_REASON_LEN, "revocation_reason")?;
        self.bump_revision()?;

        self.status = BreakGlassStatus::Revoked;
        self.termination = Some(BreakGlassTermination::Revoked);
        self.terminated_at_unix_secs = Some(now_unix_secs);
        self.revoked_by = Some(identity.principal_id().clone());
        self.revoked_by_issuer = Some(identity.issuer().clone());
        self.revoked_by_subject = Some(identity.subject().clone());
        self.revocation_reason = Some(validated_reason.clone());
        Ok(BreakGlassEvidenceRecord {
            session_id: self.id.clone(),
            tenant_id: self.tenant_id.clone(),
            org_scope: self.org_scope.clone(),
            kind: BreakGlassEvidenceKind::Revoked,
            actors: vec![BreakGlassActorRecord {
                principal_id: identity.principal_id().clone(),
                issuer: identity.issuer().clone(),
                subject: identity.subject().clone(),
            }],
            reason: Some(validated_reason),
            occurred_at_unix_secs: now_unix_secs,
            required_review_policy: self.required_review_policy,
            controls: self.controls,
        })
    }

    /// Explicitly revoke an active, non-expired, unreviewed session on behalf of an authenticated,
    /// strongly authenticated, tenant-entitled human operator whose organisational scope covers
    /// this session's [`Self::org_scope`], returning a structured unsigned
    /// [`BreakGlassEvidenceRecord`].
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`TenancyError::BreakGlassAlreadyReviewed`] if post-hoc review has already completed.
    /// - [`TenancyError::BreakGlassAlreadyTerminated`] if the session is already expired/revoked or
    ///   `now_unix_secs >= self.expires_at_unix_secs()`.
    /// - [`TenancyError::InvalidIdentifier`] (`field: "revoked_at_unix_secs"`) if
    ///   `now_unix_secs < self.started_at_unix_secs()`, or (`field: "revocation_reason"`) if
    ///   `reason` fails display validation.
    /// - [`TenancyError::AiPrincipalForbidden`], [`TenancyError::HumanPrincipalRequired`], or
    ///   [`TenancyError::StrongAuthRequired`] if `revoker` fails human strong-auth verification.
    /// - [`TenancyError::BreakGlassEntitlementDenied`] if `revoker` lacks an active direct binding
    ///   in this session's tenant with break-glass initiation or review permission matching their
    ///   verified identity.
    /// - [`TenancyError::DelegationScopeMismatch`], [`TenancyError::OrgUnitNotFound`], or
    ///   [`TenancyError::CrossTenantAccessDenied`] if `revoker`'s organisational scope does not
    ///   cover `self.org_scope()` or `hierarchy` belongs to another tenant.
    pub fn revoke(
        &mut self,
        revoker: AuthenticatedRevoker<'_>,
        hierarchy: Option<&OrgHierarchy>,
        reason: &str,
        now_unix_secs: i64,
    ) -> Result<BreakGlassEvidenceRecord, TenancyError> {
        if self.status.is_reviewed() {
            return Err(TenancyError::BreakGlassAlreadyReviewed);
        }
        if self.status.is_terminated() || now_unix_secs >= self.expires_at_unix_secs {
            return Err(TenancyError::BreakGlassAlreadyTerminated);
        }
        if now_unix_secs < self.started_at_unix_secs {
            return Err(TenancyError::InvalidIdentifier {
                field: "revoked_at_unix_secs",
            });
        }
        verify_human_strong_auth(revoker.identity)?;
        let perms = revoker.binding.break_glass_permissions();
        if revoker.binding.tenant_id() != &self.tenant_id
            || !revoker.binding.matches_identity(revoker.identity)
            || !(perms.can_initiate() || perms.can_review())
        {
            return Err(TenancyError::BreakGlassEntitlementDenied);
        }
        check_org_scope_contains(
            revoker.binding.org_scope(),
            &self.org_scope,
            hierarchy,
            &self.tenant_id,
        )?;
        self.apply_revocation(revoker.identity, reason, now_unix_secs)
    }

    /// Explicitly revoke an active, non-expired, unreviewed session by its own strongly
    /// authenticated delegated human requester when that requester holds no direct binding in the
    /// target tenant, returning a structured unsigned [`BreakGlassEvidenceRecord`].
    ///
    /// Enforces that `identity` matches this session's recorded requester across
    /// `(principal_id, issuer, subject)` and presents an active [`DelegationContext`] for
    /// [`BREAK_GLASS_INITIATE_ACTION`] covering `self.org_scope()` in `tenant`.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`TenancyError::BreakGlassAlreadyReviewed`] if post-hoc review has already completed.
    /// - [`TenancyError::BreakGlassAlreadyTerminated`] if the session is already expired/revoked or
    ///   `now_unix_secs >= self.expires_at_unix_secs()`.
    /// - [`TenancyError::InvalidIdentifier`] (`field: "revoked_at_unix_secs"`) if
    ///   `now_unix_secs < self.started_at_unix_secs()`, or (`field: "revocation_reason"`) if
    ///   `reason` fails display validation.
    /// - [`TenancyError::CrossTenantAccessDenied`] if `tenant.id() != self.tenant_id()` or
    ///   `hierarchy` / MSP parent does not match.
    /// - [`TenancyError::AiPrincipalForbidden`], [`TenancyError::HumanPrincipalRequired`], or
    ///   [`TenancyError::StrongAuthRequired`] if `identity` fails human strong-auth verification.
    /// - [`TenancyError::BreakGlassEntitlementDenied`] if `identity` does not match the session
    ///   requester or lacks an active initiator binding in the grantee tenant.
    /// - [`TenancyError::TenantNotActive`], [`TenancyError::DelegationRevoked`],
    ///   [`TenancyError::DelegationExpired`], [`TenancyError::DelegationScopeMismatch`],
    ///   [`TenancyError::OrgUnitNotFound`], or [`TenancyError::TenantResolutionDenied`] if the
    ///   delegation context fails verification.
    #[expect(
        clippy::too_many_arguments,
        reason = "Delegated break-glass self-revocation validates tenant, identity, delegation context, hierarchy, reason, and timestamp atomically"
    )]
    pub fn revoke_by_delegated_requester(
        &mut self,
        tenant: &Tenant,
        identity: &VerifiedIdentity,
        context: DelegationContext<'_>,
        action: &ActionScope,
        hierarchy: Option<&OrgHierarchy>,
        reason: &str,
        now_unix_secs: i64,
    ) -> Result<BreakGlassEvidenceRecord, TenancyError> {
        if self.status.is_reviewed() {
            return Err(TenancyError::BreakGlassAlreadyReviewed);
        }
        if self.status.is_terminated() || now_unix_secs >= self.expires_at_unix_secs {
            return Err(TenancyError::BreakGlassAlreadyTerminated);
        }
        if now_unix_secs < self.started_at_unix_secs {
            return Err(TenancyError::InvalidIdentifier {
                field: "revoked_at_unix_secs",
            });
        }
        if tenant.id() != &self.tenant_id {
            return Err(TenancyError::CrossTenantAccessDenied);
        }
        verify_human_strong_auth(identity)?;
        if identity.principal_id() != &self.requester_id
            || identity.issuer() != &self.requester_issuer
            || identity.subject() != &self.requester_subject
        {
            return Err(TenancyError::BreakGlassEntitlementDenied);
        }
        verify_initiation_entitlement(
            tenant,
            identity,
            BreakGlassEntitlement::Delegated { context, action },
            &self.org_scope,
            hierarchy,
            now_unix_secs,
        )?;
        self.apply_revocation(identity, reason, now_unix_secs)
    }

    /// Record the mandatory post-hoc M-of-N distinct-principal review using a validated
    /// [`BreakGlassReviewPolicy`] and authenticated, tenant-authorized human reviewers whose
    /// organisational scopes cover this session's [`Self::org_scope`].
    ///
    /// Each [`AuthenticatedReviewer`] supplies an independent [`BreakGlassReviewOutcome`] decision.
    /// Reviewers are deduplicated deterministically and order-independently via connected-component
    /// equivalence closure across shared `(issuer, subject)` identity OR shared [`PrincipalId`], so
    /// any transitive chain of aliases sharing either identifier collapses into a single reviewer
    /// equivalence class while preserving every observed alias in
    /// [`BreakGlassReviewerRecord::additional_aliases`] and [`BreakGlassEvidenceRecord::actors`].
    /// Preventing one human from approving across unrelated IdP accounts that share neither
    /// `(issuer, subject)` nor `PrincipalId` requires trusted upstream provisioning linkage.
    /// Duplicate or aliased identities with conflicting verdicts preserve
    /// [`BreakGlassReviewOutcome::FlaggedForIncident`] fail-closed.
    ///
    /// Policy and incident-escalation semantics:
    /// - `policy` MUST be at least as strong as [`Self::required_review_policy`] (bound from the
    ///   owning [`Tenant`] at initiation), preventing caller-side quorum downgrade.
    /// - Any authenticated qualifying reviewer raising
    ///   [`BreakGlassReviewOutcome::FlaggedForIncident`] immediately transitions the session to
    ///   [`BreakGlassStatus::ReviewedFlagged`] even when fewer than `policy.required_quorum()`
    ///   reviewers have participated, so a single auditor cannot be blocked from escalating an
    ///   incident.
    /// - Transitioning to [`BreakGlassStatus::ReviewedApproved`] requires zero incident flags and
    ///   a qualifying approving quorum satisfying `policy`.
    /// - If the session was already expired or revoked, its original [`BreakGlassTermination`] and
    ///   timestamp are preserved (and `now_unix_secs` must be at or after the recorded termination
    ///   timestamp); otherwise termination is recorded as [`BreakGlassTermination::Expired`] (if
    ///   elapsed at `now_unix_secs`) or [`BreakGlassTermination::EndedByEarlyReview`].
    ///
    /// Returns a structured unsigned [`BreakGlassEvidenceRecord`] capturing the derived review
    /// verdict, distinct qualifying reviewer count, and all observed reviewer actors.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`TenancyError::BreakGlassAlreadyReviewed`] if already reviewed.
    /// - [`TenancyError::BreakGlassPolicyDowngrade`] if `policy.required_quorum()` is lower than
    ///   [`Self::required_review_policy`].
    /// - [`TenancyError::InvalidIdentifier`] (`field: "reviewed_at_unix_secs"`) if
    ///   `now_unix_secs < self.started_at_unix_secs()` or earlier than a recorded termination
    ///   timestamp.
    /// - [`TenancyError::InvalidIdentifier`] (`field: "review_quorum"`) if the raw `reviewers`
    ///   slice exceeds [`MAX_QUORUM_APPROVERS`] or fails kernel quorum bounds.
    /// - [`TenancyError::CrossTenantAccessDenied`] or [`TenancyError::OrgUnitNotFound`] if
    ///   `hierarchy` belongs to another tenant or does not contain a required session OU.
    /// - [`TenancyError::AiPrincipalForbidden`], [`TenancyError::HumanPrincipalRequired`], or
    ///   [`TenancyError::StrongAuthRequired`] if any reviewer fails human strong-auth verification.
    /// - [`TenancyError::BreakGlassEntitlementDenied`] if any reviewer lacks an active direct
    ///   binding in this session's tenant with `can_review` permission matching their verified
    ///   identity.
    /// - [`TenancyError::DelegationScopeMismatch`] if the organizational scope of any reviewer does
    ///   not cover `self.org_scope()`.
    /// - [`TenancyError::RequesterCannotApproveSelf`] if any reviewer matches the session requester
    ///   by `PrincipalId` or `(issuer, subject)`.
    /// - [`TenancyError::BreakGlassQuorumNotMet`] if no reviewer flagged an incident and fewer than
    ///   `policy.required_quorum()` distinct reviewer equivalence classes are supplied.
    /// - [`TenancyError::Conflict`] if the revision counter overflows.
    pub fn record_post_hoc_review(
        &mut self,
        policy: BreakGlassReviewPolicy,
        reviewers: &[AuthenticatedReviewer<'_>],
        hierarchy: Option<&OrgHierarchy>,
        now_unix_secs: i64,
    ) -> Result<BreakGlassEvidenceRecord, TenancyError> {
        if self.status.is_reviewed() {
            return Err(TenancyError::BreakGlassAlreadyReviewed);
        }
        if policy.required_quorum() < self.required_review_policy.required_quorum() {
            return Err(TenancyError::BreakGlassPolicyDowngrade {
                required: self.required_review_policy.required_quorum(),
                supplied: policy.required_quorum(),
            });
        }
        if now_unix_secs < self.started_at_unix_secs
            || self
                .terminated_at_unix_secs
                .is_some_and(|terminated_at| now_unix_secs < terminated_at)
        {
            return Err(TenancyError::InvalidIdentifier {
                field: "reviewed_at_unix_secs",
            });
        }
        if reviewers.len() > MAX_QUORUM_APPROVERS {
            return Err(TenancyError::InvalidIdentifier {
                field: "review_quorum",
            });
        }
        if let Some(tree) = hierarchy
            && tree.tenant_id() != &self.tenant_id
        {
            return Err(TenancyError::CrossTenantAccessDenied);
        }

        let mut validated_scopes: BTreeSet<&OrgScope> = BTreeSet::new();
        let mut entries: Vec<(BreakGlassActorRecord, BreakGlassReviewOutcome)> =
            Vec::with_capacity(reviewers.len());
        for reviewer in reviewers {
            verify_human_strong_auth(reviewer.identity)?;
            if reviewer.binding.tenant_id() != &self.tenant_id
                || !reviewer.binding.matches_identity(reviewer.identity)
                || !reviewer.binding.break_glass_permissions().can_review()
            {
                return Err(TenancyError::BreakGlassEntitlementDenied);
            }
            let reviewer_scope = reviewer.binding.org_scope();
            if !validated_scopes.contains(reviewer_scope) {
                check_org_scope_contains(
                    reviewer_scope,
                    &self.org_scope,
                    hierarchy,
                    &self.tenant_id,
                )?;
                validated_scopes.insert(reviewer_scope);
            }
            let actor = BreakGlassActorRecord {
                principal_id: reviewer.identity.principal_id().clone(),
                issuer: reviewer.identity.issuer().clone(),
                subject: reviewer.identity.subject().clone(),
            };
            if actor_matches_requester(
                &actor,
                &self.requester_id,
                &self.requester_issuer,
                &self.requester_subject,
            ) {
                return Err(TenancyError::RequesterCannotApproveSelf);
            }
            entries.push((actor, reviewer.decision));
        }

        // Collapse transitive alias chains across shared `PrincipalId` OR shared
        // `(issuer, subject)` via O(n log n) DSU connected components and single-pass grouping so
        // deduplication is strictly order-independent and preserves every alias in canonical order.
        let (labels, component_count, _dsu_steps) = assign_actor_equivalence_components(&entries);
        let mut grouped: BTreeMap<
            usize,
            (BTreeSet<BreakGlassActorRecord>, BreakGlassReviewOutcome),
        > = BTreeMap::new();
        for (idx, (actor, decision)) in entries.into_iter().enumerate() {
            let root = labels[idx];
            let entry = grouped
                .entry(root)
                .or_insert_with(|| (BTreeSet::new(), BreakGlassReviewOutcome::Approved));
            entry.0.insert(actor);
            entry.1 = merge_review_decision(entry.1, decision);
        }
        let mut reviewer_records: Vec<BreakGlassReviewerRecord> =
            Vec::with_capacity(component_count);
        for (_, (component_actors, component_decision)) in grouped {
            let mut actors_iter = component_actors.into_iter();
            if let Some(primary) = actors_iter.next() {
                let additional_aliases: Vec<BreakGlassActorRecord> = actors_iter.collect();
                reviewer_records.push(BreakGlassReviewerRecord {
                    principal_id: primary.principal_id,
                    issuer: primary.issuer,
                    subject: primary.subject,
                    additional_aliases,
                    decision: component_decision,
                });
            }
        }
        reviewer_records.sort_by(|left, right| left.principal_id.cmp(&right.principal_id));

        let mut distinct_reviewer_ids: Vec<PrincipalId> =
            Vec::with_capacity(reviewer_records.len());
        let mut any_flagged = false;
        for record in &reviewer_records {
            if matches!(record.decision, BreakGlassReviewOutcome::FlaggedForIncident) {
                any_flagged = true;
            }
            distinct_reviewer_ids.push(record.principal_id.clone());
        }

        let (outcome, distinct_reviewers) = if any_flagged {
            (
                BreakGlassReviewOutcome::FlaggedForIncident,
                distinct_reviewer_ids.len(),
            )
        } else {
            let distinct_approvers = verify_review_quorum(policy, &distinct_reviewer_ids)?;
            (BreakGlassReviewOutcome::Approved, distinct_approvers)
        };

        self.bump_revision()?;
        if self.termination.is_none() {
            if now_unix_secs >= self.expires_at_unix_secs {
                self.termination = Some(BreakGlassTermination::Expired);
                self.terminated_at_unix_secs = Some(self.expires_at_unix_secs);
            } else {
                self.termination = Some(BreakGlassTermination::EndedByEarlyReview);
                self.terminated_at_unix_secs = Some(now_unix_secs);
            }
        }
        self.review_policy = Some(policy);
        self.reviewed_at_unix_secs = Some(now_unix_secs);
        self.reviewer_records = reviewer_records;
        self.reviewers = distinct_reviewer_ids;
        self.status = match outcome {
            BreakGlassReviewOutcome::Approved => BreakGlassStatus::ReviewedApproved,
            BreakGlassReviewOutcome::FlaggedForIncident => BreakGlassStatus::ReviewedFlagged,
        };
        let mut evidence_actors: Vec<BreakGlassActorRecord> = Vec::new();
        for reviewer in &self.reviewer_records {
            evidence_actors.push(BreakGlassActorRecord {
                principal_id: reviewer.principal_id.clone(),
                issuer: reviewer.issuer.clone(),
                subject: reviewer.subject.clone(),
            });
            evidence_actors.extend(reviewer.additional_aliases.iter().cloned());
        }
        evidence_actors.sort();
        Ok(BreakGlassEvidenceRecord {
            session_id: self.id.clone(),
            tenant_id: self.tenant_id.clone(),
            org_scope: self.org_scope.clone(),
            kind: BreakGlassEvidenceKind::PostHocReviewed {
                outcome,
                distinct_reviewers,
                applied_policy: policy,
            },
            actors: evidence_actors,
            reason: None,
            occurred_at_unix_secs: now_unix_secs,
            required_review_policy: self.required_review_policy,
            controls: self.controls,
        })
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;
    use crate::hierarchy::{InheritanceMode, OrgUnit, OrgUnitId, OrgUnitKind};
    use crate::identity::{
        AuthAssurance, BreakGlassPermissions, Delegation, DelegationId, OrgScope,
    };
    use crate::tenant::{CanonicalSlug, DataResidencyPolicy, RegionId, TenantQuotas};

    fn active_tenant(
        byte: u8,
        slug: &str,
        msp_parent: Option<TenantId>,
    ) -> Result<Tenant, TenancyError> {
        let fr = RegionId::parse("eu-west-fr")?;
        let residency = DataResidencyPolicy::new(fr.clone(), vec![fr], true)?;
        let quotas = TenantQuotas::new(1_000, 500, 100, 100)?;
        let mut tenant = Tenant::new_provisioning(
            TenantId::from_bytes([byte; 16]),
            CanonicalSlug::parse(slug)?,
            "Hospital CH",
            msp_parent,
            residency,
            quotas,
        )?;
        tenant.activate()?;
        Ok(tenant)
    }

    fn principal(raw: &str) -> Result<PrincipalId, TenancyError> {
        PrincipalId::parse(raw).map_err(|_| TenancyError::InvalidIdentifier { field: "principal" })
    }

    fn verified_with(
        raw: &str,
        kind: PrincipalKind,
        issuer: &str,
        subject: &str,
        assurance: AuthAssurance,
    ) -> Result<VerifiedIdentity, TenancyError> {
        VerifiedIdentity::new(
            principal(raw)?,
            kind,
            IssuerId::parse(issuer)?,
            SubjectId::parse(subject)?,
            assurance,
        )
    }

    fn verified(
        raw: &str,
        kind: PrincipalKind,
        assurance: AuthAssurance,
    ) -> Result<VerifiedIdentity, TenancyError> {
        let subject = raw.replace('@', ".");
        verified_with(raw, kind, "oidc.hospital.invalid", &subject, assurance)
    }

    fn binding_for_scope(
        tenant_id: &TenantId,
        identity: &VerifiedIdentity,
        active: bool,
        org_scope: OrgScope,
        perms: BreakGlassPermissions,
    ) -> Result<PrincipalBinding, TenancyError> {
        PrincipalBinding::new(
            tenant_id.clone(),
            identity.principal_id().clone(),
            identity.kind(),
            identity.issuer().clone(),
            identity.subject().clone(),
            active,
            org_scope,
        )?
        .with_break_glass_permissions(perms)
    }

    fn binding_for(
        tenant_id: &TenantId,
        identity: &VerifiedIdentity,
        active: bool,
        perms: BreakGlassPermissions,
    ) -> Result<PrincipalBinding, TenancyError> {
        binding_for_scope(tenant_id, identity, active, OrgScope::whole_tenant(), perms)
    }

    #[test]
    fn break_glass_enforces_entitlement_human_strong_auth_ttl_and_post_hoc_quorum()
    -> Result<(), TenancyError> {
        let tenant = active_tenant(0x44, "hospital-ch", None)?;
        let other_tenant = active_tenant(0x55, "other-hospital", None)?;
        let bg_id = BreakGlassSessionId::parse("bg-2026-001")?;
        assert_eq!(bg_id.as_str(), "bg-2026-001");
        assert_eq!(format!("{bg_id}"), "bg-2026-001");
        assert_eq!(
            BreakGlassSessionId::parse("BAD ID"),
            Err(TenancyError::InvalidIdentifier {
                field: "break_glass_session_id"
            })
        );

        let strong = verified(
            "alice@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let alice_init_binding =
            binding_for(tenant.id(), &strong, true, BreakGlassPermissions::INITIATOR)?;

        let ai = verified(
            "assistant-1",
            PrincipalKind::AiAssistant,
            AuthAssurance::WorkloadMtls,
        )?;
        assert_eq!(
            BreakGlassSession::initiate(
                bg_id.clone(),
                &tenant,
                &ai,
                BreakGlassEntitlement::DirectBinding(&alice_init_binding),
                OrgScope::whole_tenant(),
                None,
                "Incident",
                1_000,
                3_600
            ),
            Err(TenancyError::AiPrincipalForbidden)
        );

        let svc = verified(
            "svc-bot",
            PrincipalKind::Service,
            AuthAssurance::WorkloadMtls,
        )?;
        assert_eq!(
            BreakGlassSession::initiate(
                bg_id.clone(),
                &tenant,
                &svc,
                BreakGlassEntitlement::DirectBinding(&alice_init_binding),
                OrgScope::whole_tenant(),
                None,
                "Incident",
                1_000,
                3_600
            ),
            Err(TenancyError::HumanPrincipalRequired)
        );

        let weak = verified(
            "alice@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::PasswordOnly,
        )?;
        assert_eq!(
            BreakGlassSession::initiate(
                bg_id.clone(),
                &tenant,
                &weak,
                BreakGlassEntitlement::DirectBinding(&alice_init_binding),
                OrgScope::whole_tenant(),
                None,
                "Incident",
                1_000,
                3_600
            ),
            Err(TenancyError::StrongAuthRequired)
        );

        // Entitlement checks: wrong tenant, inactive binding, missing can_initiate, wrong issuer/subject.
        let wrong_tenant_binding = binding_for(
            other_tenant.id(),
            &strong,
            true,
            BreakGlassPermissions::INITIATOR,
        )?;
        assert_eq!(
            BreakGlassSession::initiate(
                bg_id.clone(),
                &tenant,
                &strong,
                BreakGlassEntitlement::DirectBinding(&wrong_tenant_binding),
                OrgScope::whole_tenant(),
                None,
                "Incident",
                1_000,
                3_600
            ),
            Err(TenancyError::BreakGlassEntitlementDenied)
        );

        let inactive_binding = binding_for(
            tenant.id(),
            &strong,
            false,
            BreakGlassPermissions::INITIATOR,
        )?;
        assert_eq!(
            BreakGlassSession::initiate(
                bg_id.clone(),
                &tenant,
                &strong,
                BreakGlassEntitlement::DirectBinding(&inactive_binding),
                OrgScope::whole_tenant(),
                None,
                "Incident",
                1_000,
                3_600
            ),
            Err(TenancyError::BreakGlassEntitlementDenied)
        );

        let review_only_binding =
            binding_for(tenant.id(), &strong, true, BreakGlassPermissions::REVIEWER)?;
        assert_eq!(
            BreakGlassSession::initiate(
                bg_id.clone(),
                &tenant,
                &strong,
                BreakGlassEntitlement::DirectBinding(&review_only_binding),
                OrgScope::whole_tenant(),
                None,
                "Incident",
                1_000,
                3_600
            ),
            Err(TenancyError::BreakGlassEntitlementDenied)
        );

        let foreign_alice = verified_with(
            "alice@hosp.invalid",
            PrincipalKind::Human,
            "oidc.attacker.invalid",
            "alice.hosp.invalid",
            AuthAssurance::HardwareAttested,
        )?;
        assert_eq!(
            BreakGlassSession::initiate(
                bg_id.clone(),
                &tenant,
                &foreign_alice,
                BreakGlassEntitlement::DirectBinding(&alice_init_binding),
                OrgScope::whole_tenant(),
                None,
                "Incident",
                1_000,
                3_600
            ),
            Err(TenancyError::BreakGlassEntitlementDenied)
        );

        // TTL and display validation (including bidi spoofing).
        assert_eq!(
            BreakGlassSession::initiate(
                bg_id.clone(),
                &tenant,
                &strong,
                BreakGlassEntitlement::DirectBinding(&alice_init_binding),
                OrgScope::whole_tenant(),
                None,
                "Incident",
                1_000,
                0
            ),
            Err(TenancyError::InvalidBreakGlassTtl)
        );
        assert_eq!(
            BreakGlassSession::initiate(
                bg_id.clone(),
                &tenant,
                &strong,
                BreakGlassEntitlement::DirectBinding(&alice_init_binding),
                OrgScope::whole_tenant(),
                None,
                "Incident",
                1_000,
                MAX_BREAK_GLASS_TTL_SECS + 1
            ),
            Err(TenancyError::InvalidBreakGlassTtl)
        );
        assert_eq!(
            BreakGlassSession::initiate(
                bg_id.clone(),
                &tenant,
                &strong,
                BreakGlassEntitlement::DirectBinding(&alice_init_binding),
                OrgScope::whole_tenant(),
                None,
                "Incident",
                i64::MAX,
                60
            ),
            Err(TenancyError::InvalidBreakGlassTtl)
        );
        assert_eq!(
            BreakGlassSession::initiate(
                bg_id.clone(),
                &tenant,
                &strong,
                BreakGlassEntitlement::DirectBinding(&alice_init_binding),
                OrgScope::whole_tenant(),
                None,
                "",
                1_000,
                60
            ),
            Err(TenancyError::InvalidIdentifier { field: "reason" })
        );
        let Some(rlo) = char::from_u32(0x202E) else {
            return Err(TenancyError::InvalidIdentifier { field: "reason" });
        };
        let spoofed_reason = format!("ICU {rlo}tneicni");
        assert_eq!(
            BreakGlassSession::initiate(
                bg_id.clone(),
                &tenant,
                &strong,
                BreakGlassEntitlement::DirectBinding(&alice_init_binding),
                OrgScope::whole_tenant(),
                None,
                &spoofed_reason,
                1_000,
                60
            ),
            Err(TenancyError::InvalidIdentifier { field: "reason" })
        );

        let (mut session, init_evidence) = BreakGlassSession::initiate(
            bg_id.clone(),
            &tenant,
            &strong,
            BreakGlassEntitlement::DirectBinding(&alice_init_binding),
            OrgScope::whole_tenant(),
            None,
            "Restore ICU identity broker outage",
            1_000,
            MAX_BREAK_GLASS_TTL_SECS,
        )?;
        assert_eq!(init_evidence.session_id(), &bg_id);
        assert_eq!(init_evidence.tenant_id(), tenant.id());
        assert_eq!(init_evidence.org_scope(), &OrgScope::whole_tenant());
        assert_eq!(init_evidence.kind(), BreakGlassEvidenceKind::Initiated);
        assert_eq!(
            init_evidence.actors(),
            &[BreakGlassActorRecord {
                principal_id: strong.principal_id().clone(),
                issuer: strong.issuer().clone(),
                subject: strong.subject().clone(),
            }]
        );
        assert_eq!(
            init_evidence.reason(),
            Some("Restore ICU identity broker outage")
        );
        assert_eq!(init_evidence.occurred_at_unix_secs(), 1_000);
        assert_eq!(
            init_evidence.controls(),
            BreakGlassMandatoryControls::ENFORCED
        );
        assert_eq!(session.id(), &bg_id);
        assert_eq!(session.tenant_id(), tenant.id());
        assert_eq!(session.org_scope(), &OrgScope::whole_tenant());
        assert_eq!(session.requester_id().as_str(), "alice@hosp.invalid");
        assert_eq!(session.requester_issuer().as_str(), "oidc.hospital.invalid");
        assert_eq!(session.requester_subject().as_str(), "alice.hosp.invalid");
        assert_eq!(session.reason(), "Restore ICU identity broker outage");
        assert_eq!(session.started_at_unix_secs(), 1_000);
        assert_eq!(session.expires_at_unix_secs(), 15_400);
        assert_eq!(session.status(), BreakGlassStatus::Active);
        assert_eq!(session.termination(), None);
        assert_eq!(session.terminated_at_unix_secs(), None);
        assert_eq!(session.revoked_by(), None);
        assert_eq!(session.revoked_by_issuer(), None);
        assert_eq!(session.revoked_by_subject(), None);
        assert_eq!(session.revocation_reason(), None);
        assert_eq!(session.review_policy(), None);
        assert_eq!(session.reviewed_at_unix_secs(), None);
        assert!(session.reviewer_records().is_empty());
        let controls = session.mandatory_controls();
        assert_eq!(controls, BreakGlassMandatoryControls::ENFORCED);
        assert!(controls.requires_audit_stream());
        assert!(controls.requires_security_alert());
        assert!(controls.requires_session_recording());
        assert!(!controls.waives_device_safety_exclusions());
        assert!(!session.waives_device_safety_exclusions());
        assert!(session.is_active_at(1_000));
        assert!(session.is_active_at(15_399));
        assert!(!session.is_active_at(999));
        assert!(!session.is_active_at(15_400));

        let alice_revoker = AuthenticatedRevoker {
            identity: &strong,
            binding: &alice_init_binding,
        };

        // Revoking before start timestamp is rejected cleanly.
        assert_eq!(
            session.revoke(alice_revoker, None, "Early revoke", 999),
            Err(TenancyError::InvalidIdentifier {
                field: "revoked_at_unix_secs"
            })
        );
        // Revoking at/after expiry without prior expire_if_elapsed fails as already terminated.
        assert_eq!(
            session.revoke(alice_revoker, None, "Late revoke", 15_400),
            Err(TenancyError::BreakGlassAlreadyTerminated)
        );
        assert_eq!(session.status(), BreakGlassStatus::Active);

        assert!(!session.expire_if_elapsed(15_399)?);
        assert!(session.expire_if_elapsed(15_400)?);
        assert_eq!(session.status(), BreakGlassStatus::Expired);
        assert_eq!(session.termination(), Some(BreakGlassTermination::Expired));
        assert_eq!(session.terminated_at_unix_secs(), Some(15_400));
        assert!(!session.is_active_at(1_500));
        // Cannot revoke an already-expired session.
        assert_eq!(
            session.revoke(alice_revoker, None, "After expiry", 15_500),
            Err(TenancyError::BreakGlassAlreadyTerminated)
        );

        // Review policy rejects quorum < 2 or > MAX_QUORUM_APPROVERS.
        assert_eq!(
            BreakGlassReviewPolicy::new(0),
            Err(TenancyError::InvalidIdentifier {
                field: "review_quorum"
            })
        );
        assert_eq!(
            BreakGlassReviewPolicy::new(1),
            Err(TenancyError::InvalidIdentifier {
                field: "review_quorum"
            })
        );
        assert_eq!(
            BreakGlassReviewPolicy::new(MAX_QUORUM_APPROVERS)?.required_quorum(),
            MAX_QUORUM_APPROVERS
        );
        assert_eq!(
            BreakGlassReviewPolicy::new(MAX_QUORUM_APPROVERS + 1),
            Err(TenancyError::InvalidIdentifier {
                field: "review_quorum"
            })
        );
        let policy = BreakGlassReviewPolicy::default_policy();
        assert_eq!(policy.required_quorum(), 2);
        assert_eq!(BreakGlassReviewPolicy::new(3)?.required_quorum(), 3);

        let bob_id = verified(
            "bob@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::PhishingResistantMfa,
        )?;
        let bob_binding = binding_for(tenant.id(), &bob_id, true, BreakGlassPermissions::REVIEWER)?;
        let carol_id = verified(
            "carol@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let carol_binding = binding_for(
            tenant.id(),
            &carol_id,
            true,
            BreakGlassPermissions::INITIATOR_AND_REVIEWER,
        )?;
        let alice_dual_binding = binding_for(
            tenant.id(),
            &strong,
            true,
            BreakGlassPermissions::INITIATOR_AND_REVIEWER,
        )?;

        let bob_rev = AuthenticatedReviewer {
            identity: &bob_id,
            binding: &bob_binding,
            decision: BreakGlassReviewOutcome::Approved,
        };
        let bob_flag = AuthenticatedReviewer {
            identity: &bob_id,
            binding: &bob_binding,
            decision: BreakGlassReviewOutcome::FlaggedForIncident,
        };
        let carol_rev = AuthenticatedReviewer {
            identity: &carol_id,
            binding: &carol_binding,
            decision: BreakGlassReviewOutcome::Approved,
        };
        let carol_flag = AuthenticatedReviewer {
            identity: &carol_id,
            binding: &carol_binding,
            decision: BreakGlassReviewOutcome::FlaggedForIncident,
        };

        // Review timestamp before session start is rejected.
        assert_eq!(
            session.record_post_hoc_review(policy, &[bob_rev, carol_rev], None, 999),
            Err(TenancyError::InvalidIdentifier {
                field: "reviewed_at_unix_secs"
            })
        );

        // Self-approval blocked (direct and same issuer/subject alias).
        assert_eq!(
            session.record_post_hoc_review(
                policy,
                &[
                    AuthenticatedReviewer {
                        identity: &strong,
                        binding: &alice_dual_binding,
                        decision: BreakGlassReviewOutcome::Approved,
                    },
                    bob_rev,
                ],
                None,
                16_000,
            ),
            Err(TenancyError::RequesterCannotApproveSelf)
        );

        let alice_alias = verified_with(
            "alice-admin@hosp.invalid",
            PrincipalKind::Human,
            "oidc.hospital.invalid",
            "alice.hosp.invalid",
            AuthAssurance::HardwareAttested,
        )?;
        let alice_alias_binding = binding_for(
            tenant.id(),
            &alice_alias,
            true,
            BreakGlassPermissions::REVIEWER,
        )?;
        assert_eq!(
            session.record_post_hoc_review(
                policy,
                &[
                    AuthenticatedReviewer {
                        identity: &alice_alias,
                        binding: &alice_alias_binding,
                        decision: BreakGlassReviewOutcome::Approved,
                    },
                    bob_rev,
                ],
                None,
                16_000,
            ),
            Err(TenancyError::RequesterCannotApproveSelf)
        );

        // Duplicate reviewer (or second alias for same issuer+subject) cannot satisfy 2-of-N quorum.
        let bob_alias = verified_with(
            "bob-alt@hosp.invalid",
            PrincipalKind::Human,
            "oidc.hospital.invalid",
            "bob.hosp.invalid",
            AuthAssurance::PhishingResistantMfa,
        )?;
        let bob_alias_binding = binding_for(
            tenant.id(),
            &bob_alias,
            true,
            BreakGlassPermissions::REVIEWER,
        )?;
        assert_eq!(
            session.record_post_hoc_review(
                policy,
                &[
                    bob_rev,
                    AuthenticatedReviewer {
                        identity: &bob_alias,
                        binding: &bob_alias_binding,
                        decision: BreakGlassReviewOutcome::Approved,
                    },
                ],
                None,
                16_000,
            ),
            Err(TenancyError::BreakGlassQuorumNotMet {
                required: 2,
                distinct: 1
            })
        );

        // Unauthorized / weak / foreign-tenant / non-human reviewers are rejected.
        let weak_bob = verified(
            "bob@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::PasswordOnly,
        )?;
        assert_eq!(
            session.record_post_hoc_review(
                policy,
                &[
                    AuthenticatedReviewer {
                        identity: &weak_bob,
                        binding: &bob_binding,
                        decision: BreakGlassReviewOutcome::Approved,
                    },
                    carol_rev,
                ],
                None,
                16_000,
            ),
            Err(TenancyError::StrongAuthRequired)
        );

        let bob_other_tenant = binding_for(
            other_tenant.id(),
            &bob_id,
            true,
            BreakGlassPermissions::REVIEWER,
        )?;
        assert_eq!(
            session.record_post_hoc_review(
                policy,
                &[
                    AuthenticatedReviewer {
                        identity: &bob_id,
                        binding: &bob_other_tenant,
                        decision: BreakGlassReviewOutcome::Approved,
                    },
                    carol_rev,
                ],
                None,
                16_000,
            ),
            Err(TenancyError::BreakGlassEntitlementDenied)
        );

        let bob_no_review_perm =
            binding_for(tenant.id(), &bob_id, true, BreakGlassPermissions::INITIATOR)?;
        assert_eq!(
            session.record_post_hoc_review(
                policy,
                &[
                    AuthenticatedReviewer {
                        identity: &bob_id,
                        binding: &bob_no_review_perm,
                        decision: BreakGlassReviewOutcome::Approved,
                    },
                    carol_rev,
                ],
                None,
                16_000,
            ),
            Err(TenancyError::BreakGlassEntitlementDenied)
        );

        // Valid 2-of-N distinct review completes lifecycle and preserves Expired termination history.
        let review_evidence =
            session.record_post_hoc_review(policy, &[carol_rev, bob_rev, bob_rev], None, 16_000)?;
        assert_eq!(review_evidence.session_id(), &bg_id);
        assert_eq!(review_evidence.tenant_id(), tenant.id());
        assert_eq!(review_evidence.org_scope(), &OrgScope::whole_tenant());
        assert_eq!(
            review_evidence.kind(),
            BreakGlassEvidenceKind::PostHocReviewed {
                outcome: BreakGlassReviewOutcome::Approved,
                distinct_reviewers: 2,
                applied_policy: policy,
            }
        );
        assert_eq!(
            review_evidence.actors(),
            &[
                BreakGlassActorRecord {
                    principal_id: bob_id.principal_id().clone(),
                    issuer: bob_id.issuer().clone(),
                    subject: bob_id.subject().clone(),
                },
                BreakGlassActorRecord {
                    principal_id: carol_id.principal_id().clone(),
                    issuer: carol_id.issuer().clone(),
                    subject: carol_id.subject().clone(),
                },
            ]
        );
        assert_eq!(review_evidence.reason(), None);
        assert_eq!(review_evidence.occurred_at_unix_secs(), 16_000);
        assert_eq!(
            review_evidence.controls(),
            BreakGlassMandatoryControls::ENFORCED
        );
        assert_eq!(session.status(), BreakGlassStatus::ReviewedApproved);
        assert_eq!(session.termination(), Some(BreakGlassTermination::Expired));
        assert_eq!(session.terminated_at_unix_secs(), Some(15_400));
        assert_eq!(session.review_policy(), Some(policy));
        assert_eq!(session.reviewed_at_unix_secs(), Some(16_000));
        assert_eq!(
            session.reviewers(),
            &[
                bob_id.principal_id().clone(),
                carol_id.principal_id().clone()
            ]
        );

        // Re-review or revoke after review is denied.
        assert_eq!(
            session.record_post_hoc_review(policy, &[bob_rev, carol_rev], None, 16_100),
            Err(TenancyError::BreakGlassAlreadyReviewed)
        );
        assert_eq!(
            session.revoke(alice_revoker, None, "Post-review revoke", 16_100),
            Err(TenancyError::BreakGlassAlreadyReviewed)
        );

        // Revoke + FlaggedForIncident path preserves Revoked termination history and actor attribution.
        let (mut session2, _) = BreakGlassSession::initiate(
            BreakGlassSessionId::parse("bg-2026-002")?,
            &tenant,
            &strong,
            BreakGlassEntitlement::DirectBinding(&alice_init_binding),
            OrgScope::whole_tenant(),
            None,
            "Emergency firewall recovery",
            2_000,
            600,
        )?;
        let bob_revoker = AuthenticatedRevoker {
            identity: &bob_id,
            binding: &bob_binding,
        };
        let revoke_evidence =
            session2.revoke(bob_revoker, None, "Incident resolved early", 2_120)?;
        assert_eq!(revoke_evidence.session_id(), session2.id());
        assert_eq!(revoke_evidence.tenant_id(), tenant.id());
        assert_eq!(revoke_evidence.org_scope(), &OrgScope::whole_tenant());
        assert_eq!(revoke_evidence.kind(), BreakGlassEvidenceKind::Revoked);
        assert_eq!(
            revoke_evidence.actors(),
            &[BreakGlassActorRecord {
                principal_id: bob_id.principal_id().clone(),
                issuer: bob_id.issuer().clone(),
                subject: bob_id.subject().clone(),
            }]
        );
        assert_eq!(revoke_evidence.reason(), Some("Incident resolved early"));
        assert_eq!(revoke_evidence.occurred_at_unix_secs(), 2_120);
        assert_eq!(
            revoke_evidence.controls(),
            BreakGlassMandatoryControls::ENFORCED
        );
        assert_eq!(session2.status(), BreakGlassStatus::Revoked);
        assert_eq!(session2.termination(), Some(BreakGlassTermination::Revoked));
        assert_eq!(session2.terminated_at_unix_secs(), Some(2_120));
        assert_eq!(session2.revoked_by(), Some(bob_id.principal_id()));
        assert_eq!(session2.revoked_by_issuer(), Some(bob_id.issuer()));
        assert_eq!(session2.revoked_by_subject(), Some(bob_id.subject()));
        assert_eq!(
            session2.revocation_reason(),
            Some("Incident resolved early")
        );
        assert_eq!(
            session2.revoke(bob_revoker, None, "Duplicate revoke", 2_200),
            Err(TenancyError::BreakGlassAlreadyTerminated)
        );
        let flagged_evidence =
            session2.record_post_hoc_review(policy, &[bob_flag, carol_flag], None, 2_300)?;
        assert_eq!(
            flagged_evidence.kind(),
            BreakGlassEvidenceKind::PostHocReviewed {
                outcome: BreakGlassReviewOutcome::FlaggedForIncident,
                distinct_reviewers: 2,
                applied_policy: policy,
            }
        );
        assert_eq!(session2.status(), BreakGlassStatus::ReviewedFlagged);
        assert_eq!(session2.termination(), Some(BreakGlassTermination::Revoked));
        assert_eq!(session2.terminated_at_unix_secs(), Some(2_120));

        // Early review on still-active session records EndedByEarlyReview; elapsed review records Expired.
        let (mut session3, _) = BreakGlassSession::initiate(
            BreakGlassSessionId::parse("bg-2026-003")?,
            &tenant,
            &strong,
            BreakGlassEntitlement::DirectBinding(&alice_init_binding),
            OrgScope::whole_tenant(),
            None,
            "Urgent certificate restore",
            3_000,
            600,
        )?;
        session3.record_post_hoc_review(policy, &[bob_rev, carol_rev], None, 3_200)?;
        assert_eq!(session3.status(), BreakGlassStatus::ReviewedApproved);
        assert_eq!(
            session3.termination(),
            Some(BreakGlassTermination::EndedByEarlyReview)
        );
        assert_eq!(session3.terminated_at_unix_secs(), Some(3_200));

        let (mut session4, _) = BreakGlassSession::initiate(
            BreakGlassSessionId::parse("bg-2026-004")?,
            &tenant,
            &strong,
            BreakGlassEntitlement::DirectBinding(&alice_init_binding),
            OrgScope::whole_tenant(),
            None,
            "Post-expiry review without explicit expire call",
            4_000,
            600,
        )?;
        session4.record_post_hoc_review(policy, &[bob_rev, carol_rev], None, 5_000)?;
        assert_eq!(session4.termination(), Some(BreakGlassTermination::Expired));
        assert_eq!(session4.terminated_at_unix_secs(), Some(4_600));
        Ok(())
    }

    #[test]
    fn break_glass_delegated_initiation_enforces_msp_tenant_and_action_scope()
    -> Result<(), TenancyError> {
        let mut msp = active_tenant(0x71, "msp-ops", None)?;
        let wrong_msp = active_tenant(0x72, "other-msp", None)?;
        let customer = active_tenant(0x73, "clinic-nord", Some(msp.id().clone()))?;

        let tech = verified_with(
            "tech@msp.invalid",
            PrincipalKind::Human,
            "oidc.msp.invalid",
            "tech-sub",
            AuthAssurance::HardwareAttested,
        )?;
        let tech_binding = binding_for(msp.id(), &tech, true, BreakGlassPermissions::INITIATOR)?;
        let bg_action = ActionScope::parse(BREAK_GLASS_INITIATE_ACTION)?;
        let read_action = ActionScope::parse("fleet.read")?;
        let delegation = Delegation::new(
            DelegationId::parse("del-bg-1")?,
            customer.id().clone(),
            msp.id().clone(),
            tech.principal_id().clone(),
            tech.issuer().clone(),
            tech.subject().clone(),
            vec![bg_action.clone()],
            OrgScope::whole_tenant(),
            1_000,
            2_000,
        )?;

        // Wrong action scope rejected.
        assert_eq!(
            BreakGlassSession::initiate(
                BreakGlassSessionId::parse("bg-msp-1")?,
                &customer,
                &tech,
                BreakGlassEntitlement::Delegated {
                    context: DelegationContext {
                        delegation: &delegation,
                        grantee_tenant: &msp,
                        grantee_binding: &tech_binding,
                    },
                    action: &read_action,
                },
                OrgScope::whole_tenant(),
                None,
                "MSP incident",
                1_500,
                600,
            ),
            Err(TenancyError::DelegationScopeMismatch)
        );

        // Wrong grantee tenant rejected.
        assert_eq!(
            BreakGlassSession::initiate(
                BreakGlassSessionId::parse("bg-msp-1")?,
                &customer,
                &tech,
                BreakGlassEntitlement::Delegated {
                    context: DelegationContext {
                        delegation: &delegation,
                        grantee_tenant: &wrong_msp,
                        grantee_binding: &tech_binding,
                    },
                    action: &bg_action,
                },
                OrgScope::whole_tenant(),
                None,
                "MSP incident",
                1_500,
                600,
            ),
            Err(TenancyError::BreakGlassEntitlementDenied)
        );

        // Mismatched customer msp_parent_id rejected.
        let wrong_msp_del = Delegation::new(
            DelegationId::parse("del-bg-wrong")?,
            customer.id().clone(),
            wrong_msp.id().clone(),
            tech.principal_id().clone(),
            tech.issuer().clone(),
            tech.subject().clone(),
            vec![bg_action.clone()],
            OrgScope::whole_tenant(),
            1_000,
            2_000,
        )?;
        let wrong_msp_tech_binding = binding_for(
            wrong_msp.id(),
            &tech,
            true,
            BreakGlassPermissions::INITIATOR,
        )?;
        assert_eq!(
            BreakGlassSession::initiate(
                BreakGlassSessionId::parse("bg-msp-1")?,
                &customer,
                &tech,
                BreakGlassEntitlement::Delegated {
                    context: DelegationContext {
                        delegation: &wrong_msp_del,
                        grantee_tenant: &wrong_msp,
                        grantee_binding: &wrong_msp_tech_binding,
                    },
                    action: &bg_action,
                },
                OrgScope::whole_tenant(),
                None,
                "MSP incident",
                1_500,
                600,
            ),
            Err(TenancyError::CrossTenantAccessDenied)
        );

        // Technician binding from wrong tenant (matching identity + can_initiate) rejected.
        let wrong_tenant_binding =
            binding_for(customer.id(), &tech, true, BreakGlassPermissions::INITIATOR)?;
        assert_eq!(
            BreakGlassSession::initiate(
                BreakGlassSessionId::parse("bg-msp-1")?,
                &customer,
                &tech,
                BreakGlassEntitlement::Delegated {
                    context: DelegationContext {
                        delegation: &delegation,
                        grantee_tenant: &msp,
                        grantee_binding: &wrong_tenant_binding,
                    },
                    action: &bg_action,
                },
                OrgScope::whole_tenant(),
                None,
                "MSP incident",
                1_500,
                600,
            ),
            Err(TenancyError::BreakGlassEntitlementDenied)
        );

        // Technician binding in MSP tenant for a different human (can_initiate = true) rejected.
        let other_tech = verified(
            "tech-other@msp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let other_tech_binding = binding_for(
            msp.id(),
            &other_tech,
            true,
            BreakGlassPermissions::INITIATOR,
        )?;
        assert_eq!(
            BreakGlassSession::initiate(
                BreakGlassSessionId::parse("bg-msp-1")?,
                &customer,
                &tech,
                BreakGlassEntitlement::Delegated {
                    context: DelegationContext {
                        delegation: &delegation,
                        grantee_tenant: &msp,
                        grantee_binding: &other_tech_binding,
                    },
                    action: &bg_action,
                },
                OrgScope::whole_tenant(),
                None,
                "MSP incident",
                1_500,
                600,
            ),
            Err(TenancyError::BreakGlassEntitlementDenied)
        );

        // Technician without can_initiate in MSP tenant rejected.
        let tech_no_init = binding_for(msp.id(), &tech, true, BreakGlassPermissions::NONE)?;
        assert_eq!(
            BreakGlassSession::initiate(
                BreakGlassSessionId::parse("bg-msp-1")?,
                &customer,
                &tech,
                BreakGlassEntitlement::Delegated {
                    context: DelegationContext {
                        delegation: &delegation,
                        grantee_tenant: &msp,
                        grantee_binding: &tech_no_init,
                    },
                    action: &bg_action,
                },
                OrgScope::whole_tenant(),
                None,
                "MSP incident",
                1_500,
                600,
            ),
            Err(TenancyError::BreakGlassEntitlementDenied)
        );

        // Happy delegated initiation path succeeds.
        let (session, init_evidence) = BreakGlassSession::initiate(
            BreakGlassSessionId::parse("bg-msp-1")?,
            &customer,
            &tech,
            BreakGlassEntitlement::Delegated {
                context: DelegationContext {
                    delegation: &delegation,
                    grantee_tenant: &msp,
                    grantee_binding: &tech_binding,
                },
                action: &bg_action,
            },
            OrgScope::whole_tenant(),
            None,
            "MSP emergency identity recovery",
            1_500,
            600,
        )?;
        assert_eq!(session.tenant_id(), customer.id());
        assert_eq!(session.requester_id(), tech.principal_id());
        assert_eq!(init_evidence.kind(), BreakGlassEvidenceKind::Initiated);
        assert_eq!(init_evidence.tenant_id(), customer.id());
        assert_eq!(
            init_evidence.actors(),
            &[BreakGlassActorRecord {
                principal_id: tech.principal_id().clone(),
                issuer: tech.issuer().clone(),
                subject: tech.subject().clone(),
            }]
        );

        // Suspended MSP tenant immediately blocks delegated break-glass initiation.
        msp.suspend()?;
        assert_eq!(
            BreakGlassSession::initiate(
                BreakGlassSessionId::parse("bg-msp-2")?,
                &customer,
                &tech,
                BreakGlassEntitlement::Delegated {
                    context: DelegationContext {
                        delegation: &delegation,
                        grantee_tenant: &msp,
                        grantee_binding: &tech_binding,
                    },
                    action: &bg_action,
                },
                OrgScope::whole_tenant(),
                None,
                "MSP incident after suspend",
                1_500,
                600,
            ),
            Err(TenancyError::TenantNotActive {
                state: crate::tenant::TenantLifecycleState::Suspended
            })
        );
        Ok(())
    }

    #[test]
    fn revoke_and_review_accept_exact_started_at_boundary() -> Result<(), TenancyError> {
        let tenant = active_tenant(0x66, "tenant-boundary", None)?;
        let requester = verified(
            "req-b@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let rev1 = verified(
            "rev-b1@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let rev2 = verified(
            "rev-b2@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;

        let req_binding = binding_for(
            tenant.id(),
            &requester,
            true,
            BreakGlassPermissions::INITIATOR,
        )?;
        let rev1_binding = binding_for(tenant.id(), &rev1, true, BreakGlassPermissions::REVIEWER)?;
        let rev2_binding = binding_for(tenant.id(), &rev2, true, BreakGlassPermissions::REVIEWER)?;

        // Exact started_at timestamp succeeds for revoke.
        let (mut s_revoke, _) = BreakGlassSession::initiate(
            BreakGlassSessionId::parse("bg-bound-rev")?,
            &tenant,
            &requester,
            BreakGlassEntitlement::DirectBinding(&req_binding),
            OrgScope::whole_tenant(),
            None,
            "immediate revoke test",
            5_000,
            600,
        )?;
        let req_revoker = AuthenticatedRevoker {
            identity: &requester,
            binding: &req_binding,
        };
        let rev_evidence = s_revoke.revoke(req_revoker, None, "Immediate termination", 5_000)?;
        assert_eq!(rev_evidence.kind(), BreakGlassEvidenceKind::Revoked);
        assert_eq!(s_revoke.status(), BreakGlassStatus::Revoked);
        assert_eq!(s_revoke.terminated_at_unix_secs(), Some(5_000));
        assert_eq!(s_revoke.revoked_by(), Some(requester.principal_id()));

        // Exact started_at timestamp succeeds for post-hoc review.
        let (mut s_review, _) = BreakGlassSession::initiate(
            BreakGlassSessionId::parse("bg-bound-post")?,
            &tenant,
            &requester,
            BreakGlassEntitlement::DirectBinding(&req_binding),
            OrgScope::whole_tenant(),
            None,
            "immediate review test",
            5_000,
            600,
        )?;
        let policy = BreakGlassReviewPolicy::new(2)?;
        let reviewers = [
            AuthenticatedReviewer {
                identity: &rev1,
                binding: &rev1_binding,
                decision: BreakGlassReviewOutcome::Approved,
            },
            AuthenticatedReviewer {
                identity: &rev2,
                binding: &rev2_binding,
                decision: BreakGlassReviewOutcome::Approved,
            },
        ];
        let evidence = s_review.record_post_hoc_review(policy, &reviewers, None, 5_000)?;
        assert_eq!(
            evidence.kind(),
            BreakGlassEvidenceKind::PostHocReviewed {
                outcome: BreakGlassReviewOutcome::Approved,
                distinct_reviewers: 2,
                applied_policy: policy,
            }
        );
        assert_eq!(s_review.status(), BreakGlassStatus::ReviewedApproved);
        assert_eq!(s_review.terminated_at_unix_secs(), Some(5_000));
        Ok(())
    }

    #[test]
    fn revoke_enforces_strong_auth_tenant_entitlement_and_reason_validation()
    -> Result<(), TenancyError> {
        let tenant = active_tenant(0x77, "tenant-rev", None)?;
        let other_tenant = active_tenant(0x78, "other-rev", None)?;
        let requester = verified(
            "req-r@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let req_binding = binding_for(
            tenant.id(),
            &requester,
            true,
            BreakGlassPermissions::INITIATOR,
        )?;
        let (mut session, _) = BreakGlassSession::initiate(
            BreakGlassSessionId::parse("bg-auth-rev")?,
            &tenant,
            &requester,
            BreakGlassEntitlement::DirectBinding(&req_binding),
            OrgScope::whole_tenant(),
            None,
            "Revocation authz test",
            1_000,
            600,
        )?;

        // AI assistant, service principal, and weak-auth human are denied.
        let ai = verified(
            "ai-revoker",
            PrincipalKind::AiAssistant,
            AuthAssurance::WorkloadMtls,
        )?;
        let svc = verified(
            "svc-revoker",
            PrincipalKind::Service,
            AuthAssurance::WorkloadMtls,
        )?;
        let weak = verified(
            "req-r@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::PasswordOnly,
        )?;
        assert_eq!(
            session.revoke(
                AuthenticatedRevoker {
                    identity: &ai,
                    binding: &req_binding,
                },
                None,
                "Revoke",
                1_100,
            ),
            Err(TenancyError::AiPrincipalForbidden)
        );
        assert_eq!(
            session.revoke(
                AuthenticatedRevoker {
                    identity: &svc,
                    binding: &req_binding,
                },
                None,
                "Revoke",
                1_100,
            ),
            Err(TenancyError::HumanPrincipalRequired)
        );
        assert_eq!(
            session.revoke(
                AuthenticatedRevoker {
                    identity: &weak,
                    binding: &req_binding,
                },
                None,
                "Revoke",
                1_100,
            ),
            Err(TenancyError::StrongAuthRequired)
        );

        // Wrong tenant, inactive binding, mismatched identity, and no break-glass permissions fail.
        let wrong_tenant_binding = binding_for(
            other_tenant.id(),
            &requester,
            true,
            BreakGlassPermissions::INITIATOR,
        )?;
        assert_eq!(
            session.revoke(
                AuthenticatedRevoker {
                    identity: &requester,
                    binding: &wrong_tenant_binding,
                },
                None,
                "Revoke",
                1_100,
            ),
            Err(TenancyError::BreakGlassEntitlementDenied)
        );
        let inactive_binding = binding_for(
            tenant.id(),
            &requester,
            false,
            BreakGlassPermissions::INITIATOR,
        )?;
        assert_eq!(
            session.revoke(
                AuthenticatedRevoker {
                    identity: &requester,
                    binding: &inactive_binding,
                },
                None,
                "Revoke",
                1_100,
            ),
            Err(TenancyError::BreakGlassEntitlementDenied)
        );
        let no_perms_binding =
            binding_for(tenant.id(), &requester, true, BreakGlassPermissions::NONE)?;
        assert_eq!(
            session.revoke(
                AuthenticatedRevoker {
                    identity: &requester,
                    binding: &no_perms_binding,
                },
                None,
                "Revoke",
                1_100,
            ),
            Err(TenancyError::BreakGlassEntitlementDenied)
        );
        let foreign_issuer = verified_with(
            "req-r@hosp.invalid",
            PrincipalKind::Human,
            "oidc.foreign.invalid",
            "req-r.hosp.invalid",
            AuthAssurance::HardwareAttested,
        )?;
        assert_eq!(
            session.revoke(
                AuthenticatedRevoker {
                    identity: &foreign_issuer,
                    binding: &req_binding,
                },
                None,
                "Revoke",
                1_100,
            ),
            Err(TenancyError::BreakGlassEntitlementDenied)
        );

        // Empty or bidi-spoofed revocation reason fails without mutating session state.
        assert_eq!(
            session.revoke(
                AuthenticatedRevoker {
                    identity: &requester,
                    binding: &req_binding,
                },
                None,
                "",
                1_100,
            ),
            Err(TenancyError::InvalidIdentifier {
                field: "revocation_reason"
            })
        );
        assert_eq!(session.status(), BreakGlassStatus::Active);
        assert_eq!(session.revoked_by(), None);

        // Valid revocation with initiator-only permission succeeds.
        let ev = session.revoke(
            AuthenticatedRevoker {
                identity: &requester,
                binding: &req_binding,
            },
            None,
            "Resolved via primary broker",
            1_100,
        )?;
        assert_eq!(ev.kind(), BreakGlassEvidenceKind::Revoked);
        assert_eq!(ev.reason(), Some("Resolved via primary broker"));
        assert_eq!(session.revoked_by(), Some(requester.principal_id()));
        assert_eq!(session.revoked_by_issuer(), Some(requester.issuer()));
        assert_eq!(session.revoked_by_subject(), Some(requester.subject()));
        assert_eq!(
            session.revocation_reason(),
            Some("Resolved via primary broker")
        );
        Ok(())
    }

    #[test]
    fn post_hoc_review_enforces_raw_reviewer_slice_bound_before_allocation()
    -> Result<(), TenancyError> {
        let tenant = active_tenant(0x88, "tenant-quorum-cap", None)?;
        let requester = verified(
            "req-cap@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let rev1 = verified(
            "rev-cap-1@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let rev2 = verified(
            "rev-cap-2@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::PhishingResistantMfa,
        )?;
        let req_binding = binding_for(
            tenant.id(),
            &requester,
            true,
            BreakGlassPermissions::INITIATOR,
        )?;
        let rev1_binding = binding_for(tenant.id(), &rev1, true, BreakGlassPermissions::REVIEWER)?;
        let rev2_binding = binding_for(tenant.id(), &rev2, true, BreakGlassPermissions::REVIEWER)?;

        let r1 = AuthenticatedReviewer {
            identity: &rev1,
            binding: &rev1_binding,
            decision: BreakGlassReviewOutcome::Approved,
        };
        let r2 = AuthenticatedReviewer {
            identity: &rev2,
            binding: &rev2_binding,
            decision: BreakGlassReviewOutcome::Approved,
        };

        let (mut session, _) = BreakGlassSession::initiate(
            BreakGlassSessionId::parse("bg-cap-1")?,
            &tenant,
            &requester,
            BreakGlassEntitlement::DirectBinding(&req_binding),
            OrgScope::whole_tenant(),
            None,
            "Quorum cap test",
            2_000,
            600,
        )?;

        // Over-limit raw slice (MAX_QUORUM_APPROVERS + 1, even all duplicates) is rejected before allocation.
        let mut oversized = vec![r1; MAX_QUORUM_APPROVERS];
        oversized.push(r2);
        assert_eq!(oversized.len(), MAX_QUORUM_APPROVERS + 1);
        assert_eq!(
            session.record_post_hoc_review(
                BreakGlassReviewPolicy::default_policy(),
                &oversized,
                None,
                2_100,
            ),
            Err(TenancyError::InvalidIdentifier {
                field: "review_quorum"
            })
        );
        assert_eq!(session.status(), BreakGlassStatus::Active);

        // Exact limit (MAX_QUORUM_APPROVERS = 1024) succeeds with 2 distinct qualifying reviewers.
        let mut exact_limit = vec![r1; MAX_QUORUM_APPROVERS - 1];
        exact_limit.push(r2);
        assert_eq!(exact_limit.len(), MAX_QUORUM_APPROVERS);
        let ev = session.record_post_hoc_review(
            BreakGlassReviewPolicy::default_policy(),
            &exact_limit,
            None,
            2_100,
        )?;
        assert_eq!(
            ev.kind(),
            BreakGlassEvidenceKind::PostHocReviewed {
                outcome: BreakGlassReviewOutcome::Approved,
                distinct_reviewers: 2,
                applied_policy: BreakGlassReviewPolicy::default_policy(),
            }
        );
        assert_eq!(session.status(), BreakGlassStatus::ReviewedApproved);
        Ok(())
    }

    #[test]
    fn break_glass_enforces_org_scope_across_initiation_revocation_and_review()
    -> Result<(), TenancyError> {
        let msp = active_tenant(0x91, "msp-scope", None)?;
        let tenant = active_tenant(0x92, "hospital-scope", Some(msp.id().clone()))?;
        let foreign_tenant = active_tenant(0x93, "foreign-scope", None)?;

        let clinics_id = OrgUnitId::parse("clinics")?;
        let icu_id = OrgUnitId::parse("icu")?;
        let billing_id = OrgUnitId::parse("billing")?;
        let unknown_id = OrgUnitId::parse("unknown")?;

        let hierarchy = OrgHierarchy::from_units(
            tenant.id().clone(),
            vec![
                OrgUnit::new(
                    clinics_id.clone(),
                    tenant.id().clone(),
                    None,
                    OrgUnitKind::Unit,
                    "Clinics",
                    InheritanceMode::Inherit,
                )?,
                OrgUnit::new(
                    icu_id.clone(),
                    tenant.id().clone(),
                    Some(clinics_id.clone()),
                    OrgUnitKind::Unit,
                    "ICU",
                    InheritanceMode::Inherit,
                )?,
                OrgUnit::new(
                    billing_id.clone(),
                    tenant.id().clone(),
                    None,
                    OrgUnitKind::Unit,
                    "Billing",
                    InheritanceMode::Inherit,
                )?,
            ],
        )?;
        let foreign_hierarchy = OrgHierarchy::from_units(
            foreign_tenant.id().clone(),
            vec![OrgUnit::new(
                clinics_id.clone(),
                foreign_tenant.id().clone(),
                None,
                OrgUnitKind::Unit,
                "Foreign Clinics",
                InheritanceMode::Inherit,
            )?],
        )?;

        let clinics_scope = OrgScope::org_units(vec![clinics_id.clone()])?;
        let icu_scope = OrgScope::org_units(vec![icu_id.clone()])?;
        let billing_scope = OrgScope::org_units(vec![billing_id])?;
        let unknown_scope = OrgScope::org_units(vec![unknown_id])?;

        let alice = verified(
            "alice-ou@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let bob = verified(
            "bob-ou@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let carol = verified(
            "carol-ou@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::PhishingResistantMfa,
        )?;
        let alice_clinics = binding_for_scope(
            tenant.id(),
            &alice,
            true,
            clinics_scope.clone(),
            BreakGlassPermissions::INITIATOR,
        )?;
        let alice_icu = binding_for_scope(
            tenant.id(),
            &alice,
            true,
            icu_scope.clone(),
            BreakGlassPermissions::INITIATOR,
        )?;
        let bob_billing = binding_for_scope(
            tenant.id(),
            &bob,
            true,
            billing_scope,
            BreakGlassPermissions::INITIATOR_AND_REVIEWER,
        )?;
        let bob_clinics = binding_for_scope(
            tenant.id(),
            &bob,
            true,
            clinics_scope.clone(),
            BreakGlassPermissions::INITIATOR_AND_REVIEWER,
        )?;
        let carol_icu = binding_for_scope(
            tenant.id(),
            &carol,
            true,
            icu_scope.clone(),
            BreakGlassPermissions::REVIEWER,
        )?;

        // Direct initiator scoped to ICU cannot request whole-tenant or parent clinics scope.
        assert_eq!(
            BreakGlassSession::initiate(
                BreakGlassSessionId::parse("bg-ou-1")?,
                &tenant,
                &alice,
                BreakGlassEntitlement::DirectBinding(&alice_icu),
                OrgScope::whole_tenant(),
                Some(&hierarchy),
                "Too broad",
                1_000,
                600,
            ),
            Err(TenancyError::DelegationScopeMismatch)
        );
        assert_eq!(
            BreakGlassSession::initiate(
                BreakGlassSessionId::parse("bg-ou-1")?,
                &tenant,
                &alice,
                BreakGlassEntitlement::DirectBinding(&alice_icu),
                clinics_scope.clone(),
                Some(&hierarchy),
                "Parent exceeds binding",
                1_000,
                600,
            ),
            Err(TenancyError::DelegationScopeMismatch)
        );
        assert_eq!(
            BreakGlassSession::initiate(
                BreakGlassSessionId::parse("bg-ou-1")?,
                &tenant,
                &alice,
                BreakGlassEntitlement::DirectBinding(&alice_clinics),
                unknown_scope,
                Some(&hierarchy),
                "Unknown OU",
                1_000,
                600,
            ),
            Err(TenancyError::OrgUnitNotFound)
        );
        assert_eq!(
            BreakGlassSession::initiate(
                BreakGlassSessionId::parse("bg-ou-1")?,
                &tenant,
                &alice,
                BreakGlassEntitlement::DirectBinding(&alice_clinics),
                icu_scope.clone(),
                Some(&foreign_hierarchy),
                "Foreign hierarchy",
                1_000,
                600,
            ),
            Err(TenancyError::CrossTenantAccessDenied)
        );

        // Ancestor binding (clinics) authorizes descendant (icu) session when hierarchy is given.
        let (mut session, init_ev) = BreakGlassSession::initiate(
            BreakGlassSessionId::parse("bg-ou-2")?,
            &tenant,
            &alice,
            BreakGlassEntitlement::DirectBinding(&alice_clinics),
            icu_scope.clone(),
            Some(&hierarchy),
            "ICU pump gateway recovery",
            1_000,
            600,
        )?;
        assert_eq!(session.org_scope(), &icu_scope);
        assert_eq!(init_ev.org_scope(), &icu_scope);

        // Sibling OU revoker and foreign hierarchy are denied; ancestor OU revoker succeeds.
        assert_eq!(
            session.revoke(
                AuthenticatedRevoker {
                    identity: &bob,
                    binding: &bob_billing,
                },
                Some(&hierarchy),
                "Out of scope revoke",
                1_100,
            ),
            Err(TenancyError::DelegationScopeMismatch)
        );
        assert_eq!(
            session.revoke(
                AuthenticatedRevoker {
                    identity: &bob,
                    binding: &bob_clinics,
                },
                Some(&foreign_hierarchy),
                "Foreign hierarchy revoke",
                1_100,
            ),
            Err(TenancyError::CrossTenantAccessDenied)
        );
        let rev_ev = session.revoke(
            AuthenticatedRevoker {
                identity: &bob,
                binding: &bob_clinics,
            },
            Some(&hierarchy),
            "Ancestor OU revoke",
            1_100,
        )?;
        assert_eq!(rev_ev.org_scope(), &icu_scope);

        // Foreign hierarchy is rejected even on empty reviewers; sibling OU reviewer is rejected.
        let policy = BreakGlassReviewPolicy::default_policy();
        assert_eq!(
            session.record_post_hoc_review(policy, &[], Some(&foreign_hierarchy), 1_200),
            Err(TenancyError::CrossTenantAccessDenied)
        );
        assert_eq!(
            session.record_post_hoc_review(
                policy,
                &[
                    AuthenticatedReviewer {
                        identity: &bob,
                        binding: &bob_billing,
                        decision: BreakGlassReviewOutcome::Approved,
                    },
                    AuthenticatedReviewer {
                        identity: &carol,
                        binding: &carol_icu,
                        decision: BreakGlassReviewOutcome::Approved,
                    },
                ],
                Some(&hierarchy),
                1_200,
            ),
            Err(TenancyError::DelegationScopeMismatch)
        );

        // Ancestor (clinics) + exact-match (icu) reviewers succeed.
        let post_ev = session.record_post_hoc_review(
            policy,
            &[
                AuthenticatedReviewer {
                    identity: &bob,
                    binding: &bob_clinics,
                    decision: BreakGlassReviewOutcome::Approved,
                },
                AuthenticatedReviewer {
                    identity: &carol,
                    binding: &carol_icu,
                    decision: BreakGlassReviewOutcome::Approved,
                },
            ],
            Some(&hierarchy),
            1_200,
        )?;
        assert_eq!(post_ev.org_scope(), &icu_scope);

        // Delegated MSP break-glass enforces delegation OrgScope against requested scope.
        let tech = verified_with(
            "tech-ou@msp.invalid",
            PrincipalKind::Human,
            "oidc.msp.invalid",
            "tech-ou-sub",
            AuthAssurance::HardwareAttested,
        )?;
        let tech_binding = binding_for(msp.id(), &tech, true, BreakGlassPermissions::INITIATOR)?;
        let bg_action = ActionScope::parse(BREAK_GLASS_INITIATE_ACTION)?;
        let clinics_del = Delegation::new(
            DelegationId::parse("del-ou-1")?,
            tenant.id().clone(),
            msp.id().clone(),
            tech.principal_id().clone(),
            tech.issuer().clone(),
            tech.subject().clone(),
            vec![bg_action.clone()],
            clinics_scope,
            1_000,
            2_000,
        )?;
        assert_eq!(
            BreakGlassSession::initiate(
                BreakGlassSessionId::parse("bg-msp-ou-deny")?,
                &tenant,
                &tech,
                BreakGlassEntitlement::Delegated {
                    context: DelegationContext {
                        delegation: &clinics_del,
                        grantee_tenant: &msp,
                        grantee_binding: &tech_binding,
                    },
                    action: &bg_action,
                },
                OrgScope::whole_tenant(),
                Some(&hierarchy),
                "Escalation attempt",
                1_500,
                600,
            ),
            Err(TenancyError::DelegationScopeMismatch)
        );
        let (delegated_session, _) = BreakGlassSession::initiate(
            BreakGlassSessionId::parse("bg-msp-ou-ok")?,
            &tenant,
            &tech,
            BreakGlassEntitlement::Delegated {
                context: DelegationContext {
                    delegation: &clinics_del,
                    grantee_tenant: &msp,
                    grantee_binding: &tech_binding,
                },
                action: &bg_action,
            },
            icu_scope.clone(),
            Some(&hierarchy),
            "Delegated ICU recovery",
            1_500,
            600,
        )?;
        assert_eq!(delegated_session.org_scope(), &icu_scope);
        Ok(())
    }

    #[test]
    fn post_hoc_review_rejects_pre_termination_timestamps_and_canonicalizes_order_independently()
    -> Result<(), TenancyError> {
        let tenant = active_tenant(0x94, "tenant-chronology", None)?;
        let requester = verified(
            "req-c@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let req_binding = binding_for(
            tenant.id(),
            &requester,
            true,
            BreakGlassPermissions::INITIATOR,
        )?;

        let bob_a = verified_with(
            "bob-a@hosp.invalid",
            PrincipalKind::Human,
            "oidc.hospital.invalid",
            "bob-shared-sub",
            AuthAssurance::HardwareAttested,
        )?;
        let bob_z = verified_with(
            "bob-z@hosp.invalid",
            PrincipalKind::Human,
            "oidc.hospital.invalid",
            "bob-shared-sub",
            AuthAssurance::HardwareAttested,
        )?;
        let carol_iss_a = verified_with(
            "carol@hosp.invalid",
            PrincipalKind::Human,
            "oidc.alpha.invalid",
            "carol-sub-a",
            AuthAssurance::PhishingResistantMfa,
        )?;
        let carol_iss_b = verified_with(
            "carol@hosp.invalid",
            PrincipalKind::Human,
            "oidc.beta.invalid",
            "carol-sub-b",
            AuthAssurance::PhishingResistantMfa,
        )?;

        let bob_a_b = binding_for(tenant.id(), &bob_a, true, BreakGlassPermissions::REVIEWER)?;
        let bob_z_b = binding_for(tenant.id(), &bob_z, true, BreakGlassPermissions::REVIEWER)?;
        let carol_a_b = binding_for(
            tenant.id(),
            &carol_iss_a,
            true,
            BreakGlassPermissions::REVIEWER,
        )?;
        let carol_b_b = binding_for(
            tenant.id(),
            &carol_iss_b,
            true,
            BreakGlassPermissions::REVIEWER,
        )?;

        let r_bob_a = AuthenticatedReviewer {
            identity: &bob_a,
            binding: &bob_a_b,
            decision: BreakGlassReviewOutcome::Approved,
        };
        let r_bob_z = AuthenticatedReviewer {
            identity: &bob_z,
            binding: &bob_z_b,
            decision: BreakGlassReviewOutcome::Approved,
        };
        let r_carol_a = AuthenticatedReviewer {
            identity: &carol_iss_a,
            binding: &carol_a_b,
            decision: BreakGlassReviewOutcome::Approved,
        };
        let r_carol_b = AuthenticatedReviewer {
            identity: &carol_iss_b,
            binding: &carol_b_b,
            decision: BreakGlassReviewOutcome::Approved,
        };
        let policy = BreakGlassReviewPolicy::default_policy();

        // Revoked session rejects review earlier than revoked_at, accepts exact revoked_at.
        let (mut revoked, _) = BreakGlassSession::initiate(
            BreakGlassSessionId::parse("bg-chrono-rev")?,
            &tenant,
            &requester,
            BreakGlassEntitlement::DirectBinding(&req_binding),
            OrgScope::whole_tenant(),
            None,
            "Chronology revoke",
            1_000,
            600,
        )?;
        revoked.revoke(
            AuthenticatedRevoker {
                identity: &requester,
                binding: &req_binding,
            },
            None,
            "Ended early",
            1_300,
        )?;
        assert_eq!(
            revoked.record_post_hoc_review(policy, &[r_bob_a, r_carol_a], None, 1_299),
            Err(TenancyError::InvalidIdentifier {
                field: "reviewed_at_unix_secs"
            })
        );
        assert_eq!(revoked.status(), BreakGlassStatus::Revoked);
        revoked.record_post_hoc_review(
            policy,
            &[r_bob_z, r_carol_b, r_bob_a, r_carol_a],
            None,
            1_300,
        )?;

        // Expired session rejects review earlier than expires_at, accepts exact expires_at.
        let (mut expired, _) = BreakGlassSession::initiate(
            BreakGlassSessionId::parse("bg-chrono-exp")?,
            &tenant,
            &requester,
            BreakGlassEntitlement::DirectBinding(&req_binding),
            OrgScope::whole_tenant(),
            None,
            "Chronology expire",
            1_000,
            600,
        )?;
        assert!(expired.expire_if_elapsed(1_600)?);
        assert_eq!(
            expired.record_post_hoc_review(policy, &[r_bob_a, r_carol_a], None, 1_599),
            Err(TenancyError::InvalidIdentifier {
                field: "reviewed_at_unix_secs"
            })
        );
        assert_eq!(expired.status(), BreakGlassStatus::Expired);
        expired.record_post_hoc_review(
            policy,
            &[r_carol_a, r_bob_a, r_carol_b, r_bob_z],
            None,
            1_600,
        )?;

        // Canonical reviewer attribution is identical regardless of input permutation and
        // preserves every collapsed alias in canonical order.
        assert_eq!(revoked.reviewers(), expired.reviewers());
        assert_eq!(revoked.reviewer_records(), expired.reviewer_records());
        assert_eq!(
            revoked.reviewer_records(),
            &[
                BreakGlassReviewerRecord {
                    principal_id: bob_a.principal_id().clone(),
                    issuer: bob_a.issuer().clone(),
                    subject: bob_a.subject().clone(),
                    additional_aliases: vec![BreakGlassActorRecord {
                        principal_id: bob_z.principal_id().clone(),
                        issuer: bob_z.issuer().clone(),
                        subject: bob_z.subject().clone(),
                    }],
                    decision: BreakGlassReviewOutcome::Approved,
                },
                BreakGlassReviewerRecord {
                    principal_id: carol_iss_a.principal_id().clone(),
                    issuer: carol_iss_a.issuer().clone(),
                    subject: carol_iss_a.subject().clone(),
                    additional_aliases: vec![BreakGlassActorRecord {
                        principal_id: carol_iss_b.principal_id().clone(),
                        issuer: carol_iss_b.issuer().clone(),
                        subject: carol_iss_b.subject().clone(),
                    }],
                    decision: BreakGlassReviewOutcome::Approved,
                },
            ]
        );
        Ok(())
    }

    #[test]
    fn break_glass_restore_round_trips_every_lifecycle_path_and_rejects_corrupt_records()
    -> Result<(), TenancyError> {
        let tenant = active_tenant(0x95, "tenant-restore", None)?;
        let requester = verified(
            "req-res@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let bob = verified(
            "bob-res@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let carol = verified(
            "carol-res@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::PhishingResistantMfa,
        )?;
        let req_b = binding_for(
            tenant.id(),
            &requester,
            true,
            BreakGlassPermissions::INITIATOR,
        )?;
        let bob_b = binding_for(tenant.id(), &bob, true, BreakGlassPermissions::REVIEWER)?;
        let carol_b = binding_for(tenant.id(), &carol, true, BreakGlassPermissions::REVIEWER)?;
        let r_bob = AuthenticatedReviewer {
            identity: &bob,
            binding: &bob_b,
            decision: BreakGlassReviewOutcome::Approved,
        };
        let r_bob_flag = AuthenticatedReviewer {
            identity: &bob,
            binding: &bob_b,
            decision: BreakGlassReviewOutcome::FlaggedForIncident,
        };
        let r_carol = AuthenticatedReviewer {
            identity: &carol,
            binding: &carol_b,
            decision: BreakGlassReviewOutcome::Approved,
        };
        let policy = BreakGlassReviewPolicy::default_policy();

        // 1. Active round-trip
        let (active, _) = BreakGlassSession::initiate(
            BreakGlassSessionId::parse("bg-res-active")?,
            &tenant,
            &requester,
            BreakGlassEntitlement::DirectBinding(&req_b),
            OrgScope::whole_tenant(),
            None,
            "Active restore",
            1_000,
            600,
        )?;
        let active_rec = active.to_record();
        assert_eq!(BreakGlassSession::restore(active_rec.clone())?, active);

        // 2. Expired round-trip
        let mut expired = active.clone();
        assert!(expired.expire_if_elapsed(1_600)?);
        let expired_rec = expired.to_record();
        assert_eq!(BreakGlassSession::restore(expired_rec.clone())?, expired);

        // 3. Revoked round-trip
        let mut revoked = active.clone();
        revoked.revoke(
            AuthenticatedRevoker {
                identity: &requester,
                binding: &req_b,
            },
            None,
            "Revoked restore",
            1_200,
        )?;
        let revoked_rec = revoked.to_record();
        assert_eq!(BreakGlassSession::restore(revoked_rec.clone())?, revoked);

        // 4. ReviewedApproved + Expired round-trip
        let mut rev_exp = expired.clone();
        rev_exp.record_post_hoc_review(policy, &[r_bob, r_carol], None, 1_700)?;
        let rev_exp_rec = rev_exp.to_record();
        assert_eq!(BreakGlassSession::restore(rev_exp_rec.clone())?, rev_exp);

        // 5. ReviewedFlagged + Revoked round-trip (mixed decisions derive FlaggedForIncident)
        let mut rev_rev = revoked.clone();
        rev_rev.record_post_hoc_review(policy, &[r_bob_flag, r_carol], None, 1_300)?;
        let rev_rev_rec = rev_rev.to_record();
        assert_eq!(BreakGlassSession::restore(rev_rev_rec.clone())?, rev_rev);

        // 6. ReviewedApproved + EndedByEarlyReview round-trip
        let mut rev_early = active.clone();
        rev_early.record_post_hoc_review(policy, &[r_bob, r_carol], None, 1_250)?;
        let rev_early_rec = rev_early.to_record();
        assert_eq!(
            BreakGlassSession::restore(rev_early_rec.clone())?,
            rev_early
        );

        // Exact maximum TTL boundary succeeds.
        let mut max_ttl_rec = active_rec.clone();
        max_ttl_rec.expires_at_unix_secs =
            1_000 + i64::try_from(MAX_BREAK_GLASS_TTL_SECS).unwrap_or(0);
        assert_eq!(
            BreakGlassSession::restore(max_ttl_rec)?.expires_at_unix_secs(),
            1_000 + i64::try_from(MAX_BREAK_GLASS_TTL_SECS).unwrap_or(0)
        );

        // Top-level invariants: nil tenant, invalid TTLs, invalid reason.
        let mut bad = active_rec.clone();
        bad.tenant_id = TenantId::from_bytes([0; 16]);
        assert_eq!(
            BreakGlassSession::restore(bad),
            Err(TenancyError::NilTenantForbidden)
        );

        for (start, end) in [
            (1_000, 1_000),
            (1_000, 999),
            (
                1_000,
                1_000 + i64::try_from(MAX_BREAK_GLASS_TTL_SECS).unwrap_or(0) + 1,
            ),
            (0, i64::MAX),
        ] {
            let mut ttl_bad = active_rec.clone();
            ttl_bad.started_at_unix_secs = start;
            ttl_bad.expires_at_unix_secs = end;
            assert_eq!(
                BreakGlassSession::restore(ttl_bad),
                Err(TenancyError::InvalidBreakGlassTtl)
            );
        }
        let mut neg_start = active_rec.clone();
        neg_start.started_at_unix_secs = i64::MIN;
        neg_start.expires_at_unix_secs = 1;
        assert_eq!(
            BreakGlassSession::restore(neg_start),
            Err(TenancyError::InvalidIdentifier {
                field: "started_at_unix_secs"
            })
        );
        let mut bad_reason = active_rec.clone();
        bad_reason.reason = String::new();
        assert_eq!(
            BreakGlassSession::restore(bad_reason),
            Err(TenancyError::InvalidIdentifier { field: "reason" })
        );

        // Active with stray termination, revocation (each field), or review (each field).
        let mut a1 = active_rec.clone();
        a1.termination = Some(BreakGlassTermination::Expired);
        assert_eq!(
            BreakGlassSession::restore(a1),
            Err(TenancyError::InvalidIdentifier {
                field: "termination_metadata"
            })
        );
        let mut a2 = active_rec.clone();
        a2.terminated_at_unix_secs = Some(1_100);
        assert_eq!(
            BreakGlassSession::restore(a2),
            Err(TenancyError::InvalidIdentifier {
                field: "termination_metadata"
            })
        );
        let mut a_rev1 = active_rec.clone();
        a_rev1.revoked_by = Some(bob.principal_id().clone());
        assert_eq!(
            BreakGlassSession::restore(a_rev1),
            Err(TenancyError::InvalidIdentifier {
                field: "revocation_metadata"
            })
        );
        let mut a_rev2 = active_rec.clone();
        a_rev2.revoked_by_issuer = Some(bob.issuer().clone());
        assert_eq!(
            BreakGlassSession::restore(a_rev2),
            Err(TenancyError::InvalidIdentifier {
                field: "revocation_metadata"
            })
        );
        let mut a_rev3 = active_rec.clone();
        a_rev3.revoked_by_subject = Some(bob.subject().clone());
        assert_eq!(
            BreakGlassSession::restore(a_rev3),
            Err(TenancyError::InvalidIdentifier {
                field: "revocation_metadata"
            })
        );
        let mut a_rev4 = active_rec.clone();
        a_rev4.revocation_reason = Some("Stray".to_owned());
        assert_eq!(
            BreakGlassSession::restore(a_rev4),
            Err(TenancyError::InvalidIdentifier {
                field: "revocation_metadata"
            })
        );
        let mut a_post1 = active_rec.clone();
        a_post1.review_policy = Some(policy);
        assert_eq!(
            BreakGlassSession::restore(a_post1),
            Err(TenancyError::InvalidIdentifier {
                field: "review_metadata"
            })
        );
        let mut a_post2 = active_rec.clone();
        a_post2.reviewed_at_unix_secs = Some(1_100);
        assert_eq!(
            BreakGlassSession::restore(a_post2),
            Err(TenancyError::InvalidIdentifier {
                field: "review_metadata"
            })
        );
        let mut a_post3 = active_rec;
        a_post3.reviewer_records = rev_exp_rec.reviewer_records.clone();
        assert_eq!(
            BreakGlassSession::restore(a_post3),
            Err(TenancyError::InvalidIdentifier {
                field: "review_metadata"
            })
        );

        // Expired corruptions.
        let mut e1 = expired_rec.clone();
        e1.termination = Some(BreakGlassTermination::Revoked);
        assert_eq!(
            BreakGlassSession::restore(e1),
            Err(TenancyError::InvalidIdentifier {
                field: "termination_metadata"
            })
        );
        let mut e2 = expired_rec.clone();
        e2.terminated_at_unix_secs = Some(1_599);
        assert_eq!(
            BreakGlassSession::restore(e2),
            Err(TenancyError::InvalidIdentifier {
                field: "termination_metadata"
            })
        );
        let mut e3 = expired_rec.clone();
        e3.revoked_by = Some(bob.principal_id().clone());
        assert_eq!(
            BreakGlassSession::restore(e3),
            Err(TenancyError::InvalidIdentifier {
                field: "revocation_metadata"
            })
        );
        let mut e4 = expired_rec;
        e4.review_policy = Some(policy);
        assert_eq!(
            BreakGlassSession::restore(e4),
            Err(TenancyError::InvalidIdentifier {
                field: "review_metadata"
            })
        );

        // Revoked corruptions (termination, timestamp bounds, each missing revocation field, bad reason, review).
        let mut r1 = revoked_rec.clone();
        r1.termination = Some(BreakGlassTermination::Expired);
        assert_eq!(
            BreakGlassSession::restore(r1),
            Err(TenancyError::InvalidIdentifier {
                field: "termination_metadata"
            })
        );
        let mut r2 = revoked_rec.clone();
        r2.terminated_at_unix_secs = None;
        assert_eq!(
            BreakGlassSession::restore(r2),
            Err(TenancyError::InvalidIdentifier {
                field: "termination_metadata"
            })
        );
        for bad_ts in [999, 1_600] {
            let mut r_ts = revoked_rec.clone();
            r_ts.terminated_at_unix_secs = Some(bad_ts);
            assert_eq!(
                BreakGlassSession::restore(r_ts),
                Err(TenancyError::InvalidIdentifier {
                    field: "terminated_at_unix_secs"
                })
            );
        }
        let mut r_nb = revoked_rec.clone();
        r_nb.revoked_by = None;
        assert_eq!(
            BreakGlassSession::restore(r_nb),
            Err(TenancyError::InvalidIdentifier {
                field: "revocation_metadata"
            })
        );
        let mut r_ni = revoked_rec.clone();
        r_ni.revoked_by_issuer = None;
        assert_eq!(
            BreakGlassSession::restore(r_ni),
            Err(TenancyError::InvalidIdentifier {
                field: "revocation_metadata"
            })
        );
        let mut r_ns = revoked_rec.clone();
        r_ns.revoked_by_subject = None;
        assert_eq!(
            BreakGlassSession::restore(r_ns),
            Err(TenancyError::InvalidIdentifier {
                field: "revocation_metadata"
            })
        );
        let mut r_nr = revoked_rec.clone();
        r_nr.revocation_reason = None;
        assert_eq!(
            BreakGlassSession::restore(r_nr),
            Err(TenancyError::InvalidIdentifier {
                field: "revocation_metadata"
            })
        );
        let mut r_br = revoked_rec.clone();
        r_br.revocation_reason = Some(String::new());
        assert_eq!(
            BreakGlassSession::restore(r_br),
            Err(TenancyError::InvalidIdentifier {
                field: "revocation_reason"
            })
        );
        // Exact lower boundary: revoked at started_at_unix_secs succeeds.
        let mut r_at_start = revoked_rec.clone();
        r_at_start.terminated_at_unix_secs = Some(1_000);
        assert_eq!(
            BreakGlassSession::restore(r_at_start)?.terminated_at_unix_secs(),
            Some(1_000)
        );
        let mut r_rev = revoked_rec;
        r_rev.reviewed_at_unix_secs = Some(1_250);
        assert_eq!(
            BreakGlassSession::restore(r_rev),
            Err(TenancyError::InvalidIdentifier {
                field: "review_metadata"
            })
        );

        // Reviewed corruptions across Expired, Revoked, and EndedByEarlyReview paths.
        let mut p_no_term = rev_exp_rec.clone();
        p_no_term.termination = None;
        assert_eq!(
            BreakGlassSession::restore(p_no_term),
            Err(TenancyError::InvalidIdentifier {
                field: "termination_metadata"
            })
        );
        let mut p_no_pol = rev_exp_rec.clone();
        p_no_pol.review_policy = None;
        assert_eq!(
            BreakGlassSession::restore(p_no_pol),
            Err(TenancyError::InvalidIdentifier {
                field: "review_metadata"
            })
        );
        let mut p_exp_ts = rev_exp_rec.clone();
        p_exp_ts.terminated_at_unix_secs = Some(1_599);
        assert_eq!(
            BreakGlassSession::restore(p_exp_ts),
            Err(TenancyError::InvalidIdentifier {
                field: "terminated_at_unix_secs"
            })
        );
        // Exact boundary: reviewed at expiration timestamp succeeds.
        let mut p_exp_eq = rev_exp_rec.clone();
        p_exp_eq.reviewed_at_unix_secs = Some(1_600);
        assert_eq!(
            BreakGlassSession::restore(p_exp_eq)?.reviewed_at_unix_secs(),
            Some(1_600)
        );
        let mut p_exp_early = rev_exp_rec.clone();
        p_exp_early.reviewed_at_unix_secs = Some(1_599);
        assert_eq!(
            BreakGlassSession::restore(p_exp_early),
            Err(TenancyError::InvalidIdentifier {
                field: "reviewed_at_unix_secs"
            })
        );
        let mut p_exp_rev = rev_exp_rec.clone();
        p_exp_rev.revoked_by = Some(bob.principal_id().clone());
        assert_eq!(
            BreakGlassSession::restore(p_exp_rev),
            Err(TenancyError::InvalidIdentifier {
                field: "revocation_metadata"
            })
        );

        for bad_ts in [999, 1_600] {
            let mut p_rev_ts = rev_rev_rec.clone();
            p_rev_ts.terminated_at_unix_secs = Some(bad_ts);
            assert_eq!(
                BreakGlassSession::restore(p_rev_ts),
                Err(TenancyError::InvalidIdentifier {
                    field: "terminated_at_unix_secs"
                })
            );
        }
        let mut p_rev_early = rev_rev_rec.clone();
        p_rev_early.reviewed_at_unix_secs = Some(1_199);
        assert_eq!(
            BreakGlassSession::restore(p_rev_early),
            Err(TenancyError::InvalidIdentifier {
                field: "reviewed_at_unix_secs"
            })
        );
        // Exact boundary: revoked and reviewed at started_at_unix_secs succeeds.
        let mut p_rev_eq = rev_rev_rec.clone();
        p_rev_eq.terminated_at_unix_secs = Some(1_000);
        p_rev_eq.reviewed_at_unix_secs = Some(1_000);
        assert_eq!(
            BreakGlassSession::restore(p_rev_eq)?.reviewed_at_unix_secs(),
            Some(1_000)
        );
        let mut p_rev_missing = rev_rev_rec.clone();
        p_rev_missing.revoked_by = None;
        assert_eq!(
            BreakGlassSession::restore(p_rev_missing),
            Err(TenancyError::InvalidIdentifier {
                field: "revocation_metadata"
            })
        );

        for bad_ts in [999, 1_600] {
            let mut p_early_ts = rev_early_rec.clone();
            p_early_ts.terminated_at_unix_secs = Some(bad_ts);
            assert_eq!(
                BreakGlassSession::restore(p_early_ts),
                Err(TenancyError::InvalidIdentifier {
                    field: "terminated_at_unix_secs"
                })
            );
        }
        let mut p_early_mismatch = rev_early_rec.clone();
        p_early_mismatch.reviewed_at_unix_secs = Some(1_251);
        assert_eq!(
            BreakGlassSession::restore(p_early_mismatch),
            Err(TenancyError::InvalidIdentifier {
                field: "reviewed_at_unix_secs"
            })
        );
        // Exact boundary: early-reviewed at started_at_unix_secs succeeds.
        let mut p_early_eq = rev_early_rec.clone();
        p_early_eq.terminated_at_unix_secs = Some(1_000);
        p_early_eq.reviewed_at_unix_secs = Some(1_000);
        assert_eq!(
            BreakGlassSession::restore(p_early_eq)?.reviewed_at_unix_secs(),
            Some(1_000)
        );
        let mut p_early_rev = rev_early_rec;
        p_early_rev.revoked_by = Some(bob.principal_id().clone());
        assert_eq!(
            BreakGlassSession::restore(p_early_rev),
            Err(TenancyError::InvalidIdentifier {
                field: "revocation_metadata"
            })
        );

        // Persisted reviewer integrity checks: self-approval, unsorted, duplicate principal,
        // duplicate subject, oversized slice, and unmet quorum.
        let mut self_by_id = rev_exp_rec.clone();
        self_by_id.reviewer_records[0].principal_id = requester.principal_id().clone();
        assert_eq!(
            BreakGlassSession::restore(self_by_id),
            Err(TenancyError::RequesterCannotApproveSelf)
        );
        let mut self_by_sub = rev_exp_rec.clone();
        self_by_sub.reviewer_records[0].issuer = requester.issuer().clone();
        self_by_sub.reviewer_records[0].subject = requester.subject().clone();
        assert_eq!(
            BreakGlassSession::restore(self_by_sub),
            Err(TenancyError::RequesterCannotApproveSelf)
        );

        let mut unsorted = rev_exp_rec.clone();
        unsorted.reviewer_records.reverse();
        assert_eq!(
            BreakGlassSession::restore(unsorted),
            Err(TenancyError::InvalidIdentifier { field: "reviewers" })
        );

        let mut dup_principal = rev_exp_rec.clone();
        dup_principal.reviewer_records[1].principal_id =
            dup_principal.reviewer_records[0].principal_id.clone();
        assert_eq!(
            BreakGlassSession::restore(dup_principal),
            Err(TenancyError::InvalidIdentifier { field: "reviewers" })
        );

        let mut dup_subject = rev_exp_rec.clone();
        dup_subject.reviewer_records[1].issuer = dup_subject.reviewer_records[0].issuer.clone();
        dup_subject.reviewer_records[1].subject = dup_subject.reviewer_records[0].subject.clone();
        assert_eq!(
            BreakGlassSession::restore(dup_subject),
            Err(TenancyError::InvalidIdentifier { field: "reviewers" })
        );

        // Exact ceiling: MAX_QUORUM_APPROVERS distinct sorted reviewers succeeds.
        let mut exact_max_reviewers = rev_exp_rec.clone();
        let mut max_records = Vec::with_capacity(MAX_QUORUM_APPROVERS);
        for idx in 0..MAX_QUORUM_APPROVERS {
            let pid = principal(&format!("rev-{idx:05}@hosp.invalid"))?;
            let sub = SubjectId::parse(&format!("sub-rev-{idx:05}"))?;
            max_records.push(BreakGlassReviewerRecord {
                principal_id: pid,
                issuer: bob.issuer().clone(),
                subject: sub,
                additional_aliases: Vec::new(),
                decision: BreakGlassReviewOutcome::Approved,
            });
        }
        max_records.sort_by(|left, right| left.principal_id.cmp(&right.principal_id));
        exact_max_reviewers.reviewer_records = max_records;
        assert_eq!(
            BreakGlassSession::restore(exact_max_reviewers)?
                .reviewers()
                .len(),
            MAX_QUORUM_APPROVERS
        );

        let mut oversized = rev_exp_rec.clone();
        oversized.reviewer_records = vec![
            BreakGlassReviewerRecord {
                principal_id: bob.principal_id().clone(),
                issuer: bob.issuer().clone(),
                subject: bob.subject().clone(),
                additional_aliases: Vec::new(),
                decision: BreakGlassReviewOutcome::Approved,
            };
            MAX_QUORUM_APPROVERS + 1
        ];
        assert_eq!(
            BreakGlassSession::restore(oversized),
            Err(TenancyError::InvalidIdentifier {
                field: "review_quorum"
            })
        );

        // Outcome consistency on restore: ReviewedApproved rejects any FlaggedForIncident record,
        // and ReviewedFlagged rejects records where every reviewer approved.
        let mut approved_with_flag = rev_exp_rec.clone();
        approved_with_flag.reviewer_records[0].decision =
            BreakGlassReviewOutcome::FlaggedForIncident;
        assert_eq!(
            BreakGlassSession::restore(approved_with_flag),
            Err(TenancyError::InvalidIdentifier { field: "reviewers" })
        );

        let mut flagged_all_approved = rev_rev_rec.clone();
        for rec in &mut flagged_all_approved.reviewer_records {
            rec.decision = BreakGlassReviewOutcome::Approved;
        }
        assert_eq!(
            BreakGlassSession::restore(flagged_all_approved),
            Err(TenancyError::InvalidIdentifier { field: "reviewers" })
        );

        let mut short_quorum = rev_exp_rec;
        short_quorum.reviewer_records.truncate(1);
        assert_eq!(
            BreakGlassSession::restore(short_quorum),
            Err(TenancyError::BreakGlassQuorumNotMet {
                required: 2,
                distinct: 1
            })
        );
        Ok(())
    }

    #[test]
    fn break_glass_evidence_preserves_distinct_issuer_and_subject_across_lifecycle()
    -> Result<(), TenancyError> {
        let tenant = active_tenant(0x61, "hospital-multi-idp", None)?;
        let alice = verified_with(
            "alice@hosp.invalid",
            PrincipalKind::Human,
            "idp-primary.hospital.invalid",
            "sub-alice-001",
            AuthAssurance::HardwareAttested,
        )?;
        let bob = verified_with(
            "bob@hosp.invalid",
            PrincipalKind::Human,
            "idp-federated.hospital.invalid",
            "sub-bob-002",
            AuthAssurance::PhishingResistantMfa,
        )?;
        let carol = verified_with(
            "carol@hosp.invalid",
            PrincipalKind::Human,
            "idp-auditors.hospital.invalid",
            "sub-carol-003",
            AuthAssurance::HardwareAttested,
        )?;

        let alice_binding =
            binding_for(tenant.id(), &alice, true, BreakGlassPermissions::INITIATOR)?;
        let bob_binding = binding_for(tenant.id(), &bob, true, BreakGlassPermissions::REVIEWER)?;
        let carol_binding =
            binding_for(tenant.id(), &carol, true, BreakGlassPermissions::REVIEWER)?;

        let (mut session, init_ev) = BreakGlassSession::initiate(
            BreakGlassSessionId::parse("bg-multi-idp-1")?,
            &tenant,
            &alice,
            BreakGlassEntitlement::DirectBinding(&alice_binding),
            OrgScope::whole_tenant(),
            None,
            "Cross-IdP emergency recovery",
            5_000,
            600,
        )?;
        assert_eq!(init_ev.kind(), BreakGlassEvidenceKind::Initiated);
        assert_eq!(
            init_ev.actors(),
            &[BreakGlassActorRecord {
                principal_id: alice.principal_id().clone(),
                issuer: IssuerId::parse("idp-primary.hospital.invalid")?,
                subject: SubjectId::parse("sub-alice-001")?,
            }]
        );

        let rev_ev = session.revoke(
            AuthenticatedRevoker {
                identity: &bob,
                binding: &bob_binding,
            },
            None,
            "Federated security officer terminated session",
            5_120,
        )?;
        assert_eq!(rev_ev.kind(), BreakGlassEvidenceKind::Revoked);
        assert_eq!(
            rev_ev.actors(),
            &[BreakGlassActorRecord {
                principal_id: bob.principal_id().clone(),
                issuer: IssuerId::parse("idp-federated.hospital.invalid")?,
                subject: SubjectId::parse("sub-bob-002")?,
            }]
        );

        let review_ev = session.record_post_hoc_review(
            BreakGlassReviewPolicy::default_policy(),
            &[
                AuthenticatedReviewer {
                    identity: &carol,
                    binding: &carol_binding,
                    decision: BreakGlassReviewOutcome::Approved,
                },
                AuthenticatedReviewer {
                    identity: &bob,
                    binding: &bob_binding,
                    decision: BreakGlassReviewOutcome::Approved,
                },
            ],
            None,
            5_500,
        )?;
        assert_eq!(
            review_ev.kind(),
            BreakGlassEvidenceKind::PostHocReviewed {
                outcome: BreakGlassReviewOutcome::Approved,
                distinct_reviewers: 2,
                applied_policy: BreakGlassReviewPolicy::default_policy(),
            }
        );
        assert_eq!(
            review_ev.actors(),
            &[
                BreakGlassActorRecord {
                    principal_id: bob.principal_id().clone(),
                    issuer: IssuerId::parse("idp-federated.hospital.invalid")?,
                    subject: SubjectId::parse("sub-bob-002")?,
                },
                BreakGlassActorRecord {
                    principal_id: carol.principal_id().clone(),
                    issuer: IssuerId::parse("idp-auditors.hospital.invalid")?,
                    subject: SubjectId::parse("sub-carol-003")?,
                },
            ]
        );
        Ok(())
    }

    #[test]
    fn post_hoc_review_derives_outcome_from_per_reviewer_decisions_and_preserves_dissent()
    -> Result<(), TenancyError> {
        let tenant = active_tenant(0x62, "hospital-dissent", None)?;
        let alice = verified(
            "alice@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let bob = verified_with(
            "bob@hosp.invalid",
            PrincipalKind::Human,
            "oidc.hospital.invalid",
            "sub-bob",
            AuthAssurance::HardwareAttested,
        )?;
        let bob_alias = verified_with(
            "bob-alt@hosp.invalid",
            PrincipalKind::Human,
            "oidc.hospital.invalid",
            "sub-bob",
            AuthAssurance::HardwareAttested,
        )?;
        let carol_a = verified_with(
            "carol@hosp.invalid",
            PrincipalKind::Human,
            "oidc.alpha.invalid",
            "sub-carol-a",
            AuthAssurance::PhishingResistantMfa,
        )?;
        let carol_b = verified_with(
            "carol@hosp.invalid",
            PrincipalKind::Human,
            "oidc.beta.invalid",
            "sub-carol-b",
            AuthAssurance::PhishingResistantMfa,
        )?;
        let dave = verified(
            "dave@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;

        let alice_b = binding_for(tenant.id(), &alice, true, BreakGlassPermissions::INITIATOR)?;
        let bob_b = binding_for(tenant.id(), &bob, true, BreakGlassPermissions::REVIEWER)?;
        let bob_alias_b = binding_for(
            tenant.id(),
            &bob_alias,
            true,
            BreakGlassPermissions::REVIEWER,
        )?;
        let carol_a_b = binding_for(tenant.id(), &carol_a, true, BreakGlassPermissions::REVIEWER)?;
        let carol_b_b = binding_for(tenant.id(), &carol_b, true, BreakGlassPermissions::REVIEWER)?;
        let dave_b = binding_for(tenant.id(), &dave, true, BreakGlassPermissions::REVIEWER)?;
        let policy = BreakGlassReviewPolicy::new(2)?;

        let make_session = |id: &str| -> Result<BreakGlassSession, TenancyError> {
            let (session, _) = BreakGlassSession::initiate(
                BreakGlassSessionId::parse(id)?,
                &tenant,
                &alice,
                BreakGlassEntitlement::DirectBinding(&alice_b),
                OrgScope::whole_tenant(),
                None,
                "Emergency escalation audit",
                10_000,
                600,
            )?;
            Ok(session)
        };

        // 1. A single authenticated flagging reviewer immediately escalates to ReviewedFlagged
        //    even below the approval quorum, whereas a single approving reviewer is rejected.
        let mut s_short_approve = make_session("bg-dissent-short-approve")?;
        assert_eq!(
            s_short_approve.record_post_hoc_review(
                policy,
                &[AuthenticatedReviewer {
                    identity: &bob,
                    binding: &bob_b,
                    decision: BreakGlassReviewOutcome::Approved,
                }],
                None,
                10_100,
            ),
            Err(TenancyError::BreakGlassQuorumNotMet {
                required: 2,
                distinct: 1,
            })
        );
        let mut s_short_flag = make_session("bg-dissent-short")?;
        let ev_short_flag = s_short_flag.record_post_hoc_review(
            policy,
            &[AuthenticatedReviewer {
                identity: &bob,
                binding: &bob_b,
                decision: BreakGlassReviewOutcome::FlaggedForIncident,
            }],
            None,
            10_100,
        )?;
        assert_eq!(
            ev_short_flag.kind(),
            BreakGlassEvidenceKind::PostHocReviewed {
                outcome: BreakGlassReviewOutcome::FlaggedForIncident,
                distinct_reviewers: 1,
                applied_policy: policy,
            }
        );
        assert_eq!(s_short_flag.status(), BreakGlassStatus::ReviewedFlagged);
        assert_eq!(
            BreakGlassSession::restore(s_short_flag.to_record())?,
            s_short_flag
        );

        // 2. Mixed 1 Approve + 1 Flag under 2-of-N derives FlaggedForIncident.
        let mut s_mixed_2 = make_session("bg-dissent-mixed2")?;
        let ev_mixed_2 = s_mixed_2.record_post_hoc_review(
            policy,
            &[
                AuthenticatedReviewer {
                    identity: &bob,
                    binding: &bob_b,
                    decision: BreakGlassReviewOutcome::Approved,
                },
                AuthenticatedReviewer {
                    identity: &carol_a,
                    binding: &carol_a_b,
                    decision: BreakGlassReviewOutcome::FlaggedForIncident,
                },
            ],
            None,
            10_100,
        )?;
        assert_eq!(
            ev_mixed_2.kind(),
            BreakGlassEvidenceKind::PostHocReviewed {
                outcome: BreakGlassReviewOutcome::FlaggedForIncident,
                distinct_reviewers: 2,
                applied_policy: policy,
            }
        );
        assert_eq!(s_mixed_2.status(), BreakGlassStatus::ReviewedFlagged);
        assert_eq!(
            s_mixed_2.reviewer_records()[0].decision,
            BreakGlassReviewOutcome::Approved
        );
        assert_eq!(
            s_mixed_2.reviewer_records()[1].decision,
            BreakGlassReviewOutcome::FlaggedForIncident
        );

        // 3. Mixed 2 Approve + 1 Flag under 2-of-N preserves dissenting FlaggedForIncident.
        let mut s_mixed_3 = make_session("bg-dissent-mixed3")?;
        let ev_mixed_3 = s_mixed_3.record_post_hoc_review(
            policy,
            &[
                AuthenticatedReviewer {
                    identity: &bob,
                    binding: &bob_b,
                    decision: BreakGlassReviewOutcome::Approved,
                },
                AuthenticatedReviewer {
                    identity: &carol_a,
                    binding: &carol_a_b,
                    decision: BreakGlassReviewOutcome::Approved,
                },
                AuthenticatedReviewer {
                    identity: &dave,
                    binding: &dave_b,
                    decision: BreakGlassReviewOutcome::FlaggedForIncident,
                },
            ],
            None,
            10_100,
        )?;
        assert_eq!(
            ev_mixed_3.kind(),
            BreakGlassEvidenceKind::PostHocReviewed {
                outcome: BreakGlassReviewOutcome::FlaggedForIncident,
                distinct_reviewers: 3,
                applied_policy: policy,
            }
        );
        assert_eq!(s_mixed_3.status(), BreakGlassStatus::ReviewedFlagged);

        // 4. Duplicate identities with conflicting verdicts preserve FlaggedForIncident
        //    deterministically and order-independently across both same-subject aliases and
        //    shared-PrincipalId entries.
        let bob_ok = AuthenticatedReviewer {
            identity: &bob,
            binding: &bob_b,
            decision: BreakGlassReviewOutcome::Approved,
        };
        let bob_alias_flag = AuthenticatedReviewer {
            identity: &bob_alias,
            binding: &bob_alias_b,
            decision: BreakGlassReviewOutcome::FlaggedForIncident,
        };
        let carol_a_ok = AuthenticatedReviewer {
            identity: &carol_a,
            binding: &carol_a_b,
            decision: BreakGlassReviewOutcome::Approved,
        };
        let carol_b_flag = AuthenticatedReviewer {
            identity: &carol_b,
            binding: &carol_b_b,
            decision: BreakGlassReviewOutcome::FlaggedForIncident,
        };

        let mut s_ord_1 = make_session("bg-dissent-ord1")?;
        s_ord_1.record_post_hoc_review(
            policy,
            &[bob_ok, bob_alias_flag, carol_a_ok, carol_b_flag],
            None,
            10_200,
        )?;
        let mut s_ord_2 = make_session("bg-dissent-ord2")?;
        s_ord_2.record_post_hoc_review(
            policy,
            &[carol_b_flag, bob_alias_flag, carol_a_ok, bob_ok],
            None,
            10_200,
        )?;
        assert_eq!(s_ord_1.status(), BreakGlassStatus::ReviewedFlagged);
        assert_eq!(s_ord_2.status(), BreakGlassStatus::ReviewedFlagged);
        assert_eq!(s_ord_1.reviewer_records(), s_ord_2.reviewer_records());
        assert_eq!(
            s_ord_1.reviewer_records(),
            &[
                BreakGlassReviewerRecord {
                    principal_id: bob_alias.principal_id().clone(),
                    issuer: bob_alias.issuer().clone(),
                    subject: bob_alias.subject().clone(),
                    additional_aliases: vec![BreakGlassActorRecord {
                        principal_id: bob.principal_id().clone(),
                        issuer: bob.issuer().clone(),
                        subject: bob.subject().clone(),
                    }],
                    decision: BreakGlassReviewOutcome::FlaggedForIncident,
                },
                BreakGlassReviewerRecord {
                    principal_id: carol_a.principal_id().clone(),
                    issuer: carol_a.issuer().clone(),
                    subject: carol_a.subject().clone(),
                    additional_aliases: vec![BreakGlassActorRecord {
                        principal_id: carol_b.principal_id().clone(),
                        issuer: carol_b.issuer().clone(),
                        subject: carol_b.subject().clone(),
                    }],
                    decision: BreakGlassReviewOutcome::FlaggedForIncident,
                },
            ]
        );
        Ok(())
    }

    #[test]
    fn break_glass_revoke_by_delegated_requester_enforces_identity_and_delegation_bounds()
    -> Result<(), TenancyError> {
        let msp = active_tenant(0x63, "msp-self-rev", None)?;
        let customer = active_tenant(0x64, "clinic-self-rev", Some(msp.id().clone()))?;
        let other_customer = active_tenant(0x65, "clinic-other", Some(msp.id().clone()))?;

        let root_ou = OrgUnitId::parse("ou-root")?;
        let icu_ou = OrgUnitId::parse("ou-icu")?;
        let billing_ou = OrgUnitId::parse("ou-billing")?;
        let hierarchy = OrgHierarchy::from_units(
            customer.id().clone(),
            vec![
                OrgUnit::new(
                    root_ou.clone(),
                    customer.id().clone(),
                    None,
                    OrgUnitKind::Department,
                    "Root",
                    InheritanceMode::Inherit,
                )?,
                OrgUnit::new(
                    icu_ou.clone(),
                    customer.id().clone(),
                    Some(root_ou.clone()),
                    OrgUnitKind::Department,
                    "ICU",
                    InheritanceMode::Inherit,
                )?,
                OrgUnit::new(
                    billing_ou.clone(),
                    customer.id().clone(),
                    Some(root_ou.clone()),
                    OrgUnitKind::Department,
                    "Billing",
                    InheritanceMode::Inherit,
                )?,
            ],
        )?;
        let icu_scope = OrgScope::org_units(vec![icu_ou])?;
        let root_scope = OrgScope::org_units(vec![root_ou])?;
        let billing_scope = OrgScope::org_units(vec![billing_ou])?;

        let tech = verified_with(
            "tech@msp.invalid",
            PrincipalKind::Human,
            "oidc.msp.invalid",
            "sub-tech-1",
            AuthAssurance::HardwareAttested,
        )?;
        let other_tech = verified_with(
            "other-tech@msp.invalid",
            PrincipalKind::Human,
            "oidc.msp.invalid",
            "sub-tech-2",
            AuthAssurance::HardwareAttested,
        )?;
        let tech_wrong_issuer = verified_with(
            "tech@msp.invalid",
            PrincipalKind::Human,
            "oidc.other-msp.invalid",
            "sub-tech-1",
            AuthAssurance::HardwareAttested,
        )?;
        let tech_wrong_subject = verified_with(
            "tech@msp.invalid",
            PrincipalKind::Human,
            "oidc.msp.invalid",
            "sub-tech-other",
            AuthAssurance::HardwareAttested,
        )?;
        let weak_tech = verified_with(
            "tech@msp.invalid",
            PrincipalKind::Human,
            "oidc.msp.invalid",
            "sub-tech-1",
            AuthAssurance::PasswordOnly,
        )?;

        let tech_binding = binding_for(msp.id(), &tech, true, BreakGlassPermissions::INITIATOR)?;
        let other_tech_binding = binding_for(
            msp.id(),
            &other_tech,
            true,
            BreakGlassPermissions::INITIATOR,
        )?;
        let wrong_issuer_binding = binding_for(
            msp.id(),
            &tech_wrong_issuer,
            true,
            BreakGlassPermissions::INITIATOR,
        )?;
        let wrong_subject_binding = binding_for(
            msp.id(),
            &tech_wrong_subject,
            true,
            BreakGlassPermissions::INITIATOR,
        )?;
        let bg_action = ActionScope::parse(BREAK_GLASS_INITIATE_ACTION)?;
        let read_action = ActionScope::parse("fleet.read")?;
        let del = Delegation::new(
            DelegationId::parse("del-self-rev")?,
            customer.id().clone(),
            msp.id().clone(),
            tech.principal_id().clone(),
            tech.issuer().clone(),
            tech.subject().clone(),
            vec![bg_action.clone()],
            root_scope.clone(),
            1_000,
            2_500,
        )?;
        let other_tech_del = Delegation::new(
            DelegationId::parse("del-self-rev-other")?,
            customer.id().clone(),
            msp.id().clone(),
            other_tech.principal_id().clone(),
            other_tech.issuer().clone(),
            other_tech.subject().clone(),
            vec![bg_action.clone()],
            root_scope.clone(),
            1_000,
            2_500,
        )?;
        let wrong_issuer_del = Delegation::new(
            DelegationId::parse("del-self-rev-wrong-iss")?,
            customer.id().clone(),
            msp.id().clone(),
            tech_wrong_issuer.principal_id().clone(),
            tech_wrong_issuer.issuer().clone(),
            tech_wrong_issuer.subject().clone(),
            vec![bg_action.clone()],
            root_scope.clone(),
            1_000,
            2_500,
        )?;
        let wrong_subject_del = Delegation::new(
            DelegationId::parse("del-self-rev-wrong-sub")?,
            customer.id().clone(),
            msp.id().clone(),
            tech_wrong_subject.principal_id().clone(),
            tech_wrong_subject.issuer().clone(),
            tech_wrong_subject.subject().clone(),
            vec![bg_action.clone()],
            root_scope,
            1_000,
            2_500,
        )?;
        let narrow_del = Delegation::new(
            DelegationId::parse("del-self-rev-narrow")?,
            customer.id().clone(),
            msp.id().clone(),
            tech.principal_id().clone(),
            tech.issuer().clone(),
            tech.subject().clone(),
            vec![bg_action.clone()],
            billing_scope,
            1_000,
            2_500,
        )?;
        let mut revoked_del = del.clone();
        revoked_del.revoke()?;

        let (mut session, _) = BreakGlassSession::initiate(
            BreakGlassSessionId::parse("bg-del-self-rev")?,
            &customer,
            &tech,
            BreakGlassEntitlement::Delegated {
                context: DelegationContext {
                    delegation: &del,
                    grantee_tenant: &msp,
                    grantee_binding: &tech_binding,
                },
                action: &bg_action,
            },
            icu_scope,
            Some(&hierarchy),
            "Delegated emergency triage",
            1_200,
            600,
        )?;

        let valid_ctx = DelegationContext {
            delegation: &del,
            grantee_tenant: &msp,
            grantee_binding: &tech_binding,
        };

        // Pre-start, post-expiry, wrong tenant, weak auth, and non-requester identities fail.
        assert_eq!(
            session.revoke_by_delegated_requester(
                &customer,
                &tech,
                valid_ctx,
                &bg_action,
                Some(&hierarchy),
                "Too early",
                1_199,
            ),
            Err(TenancyError::InvalidIdentifier {
                field: "revoked_at_unix_secs"
            })
        );
        assert_eq!(
            session.revoke_by_delegated_requester(
                &customer,
                &tech,
                valid_ctx,
                &bg_action,
                Some(&hierarchy),
                "Expired",
                1_800,
            ),
            Err(TenancyError::BreakGlassAlreadyTerminated)
        );
        assert_eq!(
            session.revoke_by_delegated_requester(
                &other_customer,
                &tech,
                valid_ctx,
                &bg_action,
                Some(&hierarchy),
                "Wrong tenant",
                1_300,
            ),
            Err(TenancyError::CrossTenantAccessDenied)
        );
        assert_eq!(
            session.revoke_by_delegated_requester(
                &customer,
                &weak_tech,
                valid_ctx,
                &bg_action,
                Some(&hierarchy),
                "Weak auth",
                1_300,
            ),
            Err(TenancyError::StrongAuthRequired)
        );
        for (wrong_id, wrong_del, wrong_binding) in [
            (&other_tech, &other_tech_del, &other_tech_binding),
            (&tech_wrong_issuer, &wrong_issuer_del, &wrong_issuer_binding),
            (
                &tech_wrong_subject,
                &wrong_subject_del,
                &wrong_subject_binding,
            ),
        ] {
            assert_eq!(
                session.revoke_by_delegated_requester(
                    &customer,
                    wrong_id,
                    DelegationContext {
                        delegation: wrong_del,
                        grantee_tenant: &msp,
                        grantee_binding: wrong_binding,
                    },
                    &bg_action,
                    Some(&hierarchy),
                    "Impersonation",
                    1_300,
                ),
                Err(TenancyError::BreakGlassEntitlementDenied)
            );
        }
        assert_eq!(
            session.revoke_by_delegated_requester(
                &customer,
                &tech,
                valid_ctx,
                &read_action,
                Some(&hierarchy),
                "Wrong action",
                1_300,
            ),
            Err(TenancyError::DelegationScopeMismatch)
        );
        assert_eq!(
            session.revoke_by_delegated_requester(
                &customer,
                &tech,
                DelegationContext {
                    delegation: &narrow_del,
                    grantee_tenant: &msp,
                    grantee_binding: &tech_binding,
                },
                &bg_action,
                Some(&hierarchy),
                "Narrow scope",
                1_300,
            ),
            Err(TenancyError::DelegationScopeMismatch)
        );
        assert_eq!(
            session.revoke_by_delegated_requester(
                &customer,
                &tech,
                DelegationContext {
                    delegation: &revoked_del,
                    grantee_tenant: &msp,
                    grantee_binding: &tech_binding,
                },
                &bg_action,
                Some(&hierarchy),
                "Revoked delegation",
                1_300,
            ),
            Err(TenancyError::DelegationRevoked)
        );

        // Delegated requester revokes their own active session cleanly at the exact
        // `started_at_unix_secs` boundary.
        let ev = session.revoke_by_delegated_requester(
            &customer,
            &tech,
            valid_ctx,
            &bg_action,
            Some(&hierarchy),
            "Emergency resolved by MSP requester",
            1_200,
        )?;
        assert_eq!(ev.kind(), BreakGlassEvidenceKind::Revoked);
        assert_eq!(session.status(), BreakGlassStatus::Revoked);
        assert_eq!(session.revoked_by(), Some(tech.principal_id()));
        assert_eq!(session.revoked_by_issuer(), Some(tech.issuer()));
        assert_eq!(session.revoked_by_subject(), Some(tech.subject()));
        assert_eq!(
            session.revocation_reason(),
            Some("Emergency resolved by MSP requester")
        );

        // Subsequent revocation after termination or review is rejected.
        assert_eq!(
            session.revoke_by_delegated_requester(
                &customer,
                &tech,
                valid_ctx,
                &bg_action,
                Some(&hierarchy),
                "Duplicate",
                1_400,
            ),
            Err(TenancyError::BreakGlassAlreadyTerminated)
        );

        let rev1 = verified(
            "rev1-del@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let rev2 = verified(
            "rev2-del@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::PhishingResistantMfa,
        )?;
        let rev1_b = binding_for(customer.id(), &rev1, true, BreakGlassPermissions::REVIEWER)?;
        let rev2_b = binding_for(customer.id(), &rev2, true, BreakGlassPermissions::REVIEWER)?;
        session.record_post_hoc_review(
            BreakGlassReviewPolicy::default_policy(),
            &[
                AuthenticatedReviewer {
                    identity: &rev1,
                    binding: &rev1_b,
                    decision: BreakGlassReviewOutcome::Approved,
                },
                AuthenticatedReviewer {
                    identity: &rev2,
                    binding: &rev2_b,
                    decision: BreakGlassReviewOutcome::Approved,
                },
            ],
            Some(&hierarchy),
            1_450,
        )?;
        assert_eq!(
            session.revoke_by_delegated_requester(
                &customer,
                &tech,
                valid_ctx,
                &bg_action,
                Some(&hierarchy),
                "After review",
                1_500,
            ),
            Err(TenancyError::BreakGlassAlreadyReviewed)
        );
        Ok(())
    }

    #[test]
    fn transitive_alias_chains_collapse_order_independently_and_preserve_evidence()
    -> Result<(), TenancyError> {
        let tenant = active_tenant(0x71, "hospital-transitive", None)?;
        let requester = verified(
            "req-trans@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let req_b = binding_for(
            tenant.id(),
            &requester,
            true,
            BreakGlassPermissions::INITIATOR,
        )?;

        // Four entries linked transitively:
        // (p1, iss, sub1) <-> (p2, iss, sub1) <-> (p2, iss, sub2) <-> (p3, iss, sub2)
        // They represent ONE human across rotated principal/subject aliases.
        let a1 = verified_with(
            "rev-p1@hosp.invalid",
            PrincipalKind::Human,
            "oidc.hospital.invalid",
            "sub-chain-1",
            AuthAssurance::HardwareAttested,
        )?;
        let a2 = verified_with(
            "rev-p2@hosp.invalid",
            PrincipalKind::Human,
            "oidc.hospital.invalid",
            "sub-chain-1",
            AuthAssurance::HardwareAttested,
        )?;
        let a3 = verified_with(
            "rev-p2@hosp.invalid",
            PrincipalKind::Human,
            "oidc.hospital.invalid",
            "sub-chain-2",
            AuthAssurance::HardwareAttested,
        )?;
        let a4 = verified_with(
            "rev-p3@hosp.invalid",
            PrincipalKind::Human,
            "oidc.hospital.invalid",
            "sub-chain-2",
            AuthAssurance::HardwareAttested,
        )?;
        let second = verified_with(
            "rev-z@hosp.invalid",
            PrincipalKind::Human,
            "oidc.hospital.invalid",
            "sub-distinct",
            AuthAssurance::PhishingResistantMfa,
        )?;

        let b1 = binding_for(tenant.id(), &a1, true, BreakGlassPermissions::REVIEWER)?;
        let b2 = binding_for(tenant.id(), &a2, true, BreakGlassPermissions::REVIEWER)?;
        let b3 = binding_for(tenant.id(), &a3, true, BreakGlassPermissions::REVIEWER)?;
        let b4 = binding_for(tenant.id(), &a4, true, BreakGlassPermissions::REVIEWER)?;
        let b_second = binding_for(tenant.id(), &second, true, BreakGlassPermissions::REVIEWER)?;

        let r1 = AuthenticatedReviewer {
            identity: &a1,
            binding: &b1,
            decision: BreakGlassReviewOutcome::Approved,
        };
        let r2 = AuthenticatedReviewer {
            identity: &a2,
            binding: &b2,
            decision: BreakGlassReviewOutcome::Approved,
        };
        let r3 = AuthenticatedReviewer {
            identity: &a3,
            binding: &b3,
            decision: BreakGlassReviewOutcome::Approved,
        };
        let r4 = AuthenticatedReviewer {
            identity: &a4,
            binding: &b4,
            decision: BreakGlassReviewOutcome::Approved,
        };
        let r_second = AuthenticatedReviewer {
            identity: &second,
            binding: &b_second,
            decision: BreakGlassReviewOutcome::Approved,
        };

        let policy = BreakGlassReviewPolicy::new(2)?;
        let init = |id: &str| -> Result<BreakGlassSession, TenancyError> {
            let (s, _) = BreakGlassSession::initiate(
                BreakGlassSessionId::parse(id)?,
                &tenant,
                &requester,
                BreakGlassEntitlement::DirectBinding(&req_b),
                OrgScope::whole_tenant(),
                None,
                "Transitive alias quorum check",
                10_000,
                600,
            )?;
            Ok(s)
        };

        // Chain alone collapses to 1 distinct reviewer and cannot meet a 2-of-N approval quorum
        // regardless of presentation order.
        for perm in [
            [r1, r2, r3, r4],
            [r4, r3, r2, r1],
            [r3, r1, r4, r2],
            [r2, r4, r1, r3],
        ] {
            let mut s = init("bg-chain-short")?;
            assert_eq!(
                s.record_post_hoc_review(policy, &perm, None, 10_100),
                Err(TenancyError::BreakGlassQuorumNotMet {
                    required: 2,
                    distinct: 1,
                })
            );
        }

        // Adding a genuinely independent second reviewer meets quorum with 2 distinct reviewers
        // while preserving all 4 observed actors in canonical order regardless of permutation.
        let mut s_fwd = init("bg-chain-fwd")?;
        let ev_fwd =
            s_fwd.record_post_hoc_review(policy, &[r1, r2, r3, r4, r_second], None, 10_100)?;
        let mut s_rev = init("bg-chain-rev")?;
        let ev_rev =
            s_rev.record_post_hoc_review(policy, &[r_second, r4, r2, r3, r1], None, 10_100)?;

        assert_eq!(s_fwd.reviewer_records(), s_rev.reviewer_records());
        assert_eq!(ev_fwd.actors(), ev_rev.actors());
        assert_eq!(
            ev_fwd.kind(),
            BreakGlassEvidenceKind::PostHocReviewed {
                outcome: BreakGlassReviewOutcome::Approved,
                distinct_reviewers: 2,
                applied_policy: policy,
            }
        );
        assert_eq!(s_fwd.reviewer_records().len(), 2);
        assert_eq!(s_fwd.reviewer_records()[0].principal_id, *a1.principal_id());
        assert_eq!(
            s_fwd.reviewer_records()[0].additional_aliases,
            vec![
                BreakGlassActorRecord {
                    principal_id: a2.principal_id().clone(),
                    issuer: a2.issuer().clone(),
                    subject: a2.subject().clone(),
                },
                BreakGlassActorRecord {
                    principal_id: a3.principal_id().clone(),
                    issuer: a3.issuer().clone(),
                    subject: a3.subject().clone(),
                },
                BreakGlassActorRecord {
                    principal_id: a4.principal_id().clone(),
                    issuer: a4.issuer().clone(),
                    subject: a4.subject().clone(),
                },
            ]
        );
        assert_eq!(ev_fwd.actors().len(), 5);
        assert_eq!(BreakGlassSession::restore(s_fwd.to_record())?, s_fwd);

        // Restore rejects corrupted alias equivalence classes:
        // Case 1: alias matching requester principal or (issuer, subject)
        let mut req_alias = s_fwd.to_record();
        req_alias.reviewer_records[0]
            .additional_aliases
            .push(BreakGlassActorRecord {
                principal_id: requester.principal_id().clone(),
                issuer: a4.issuer().clone(),
                subject: a4.subject().clone(),
            });
        assert_eq!(
            BreakGlassSession::restore(req_alias),
            Err(TenancyError::RequesterCannotApproveSelf)
        );
        let mut req_sub_alias = s_fwd.to_record();
        req_sub_alias.reviewer_records[0]
            .additional_aliases
            .push(BreakGlassActorRecord {
                principal_id: principal("zz-req-sub@hosp.invalid")?,
                issuer: requester.issuer().clone(),
                subject: requester.subject().clone(),
            });
        assert_eq!(
            BreakGlassSession::restore(req_sub_alias),
            Err(TenancyError::RequesterCannotApproveSelf)
        );

        // Case 2: unsorted or <= primary alias
        let mut unsorted_alias = s_fwd.to_record();
        unsorted_alias.reviewer_records[0]
            .additional_aliases
            .reverse();
        assert_eq!(
            BreakGlassSession::restore(unsorted_alias),
            Err(TenancyError::InvalidIdentifier { field: "reviewers" })
        );
        let mut eq_primary_alias = s_fwd.to_record();
        eq_primary_alias.reviewer_records[0]
            .additional_aliases
            .insert(
                0,
                BreakGlassActorRecord {
                    principal_id: a1.principal_id().clone(),
                    issuer: a1.issuer().clone(),
                    subject: a1.subject().clone(),
                },
            );
        assert_eq!(
            BreakGlassSession::restore(eq_primary_alias),
            Err(TenancyError::InvalidIdentifier { field: "reviewers" })
        );

        // Case 3: disconnected alias crammed into another equivalence class
        let mut disconnected = s_fwd.to_record();
        disconnected.reviewer_records[0]
            .additional_aliases
            .push(BreakGlassActorRecord {
                principal_id: principal("rev-unrelated@hosp.invalid")?,
                issuer: IssuerId::parse("oidc.unrelated.invalid")?,
                subject: SubjectId::parse("sub-unrelated")?,
            });
        assert_eq!(
            BreakGlassSession::restore(disconnected),
            Err(TenancyError::InvalidIdentifier { field: "reviewers" })
        );

        // Case 4: cross-record overlap via additional_aliases (both principal_id and (issuer, subject))
        let mut overlap_principal = s_fwd.to_record();
        overlap_principal.reviewer_records[0]
            .additional_aliases
            .push(BreakGlassActorRecord {
                principal_id: second.principal_id().clone(),
                issuer: a4.issuer().clone(),
                subject: a4.subject().clone(),
            });
        assert_eq!(
            BreakGlassSession::restore(overlap_principal),
            Err(TenancyError::InvalidIdentifier { field: "reviewers" })
        );
        let mut overlap_subject = s_fwd.to_record();
        overlap_subject.reviewer_records[0]
            .additional_aliases
            .push(BreakGlassActorRecord {
                principal_id: a4.principal_id().clone(),
                issuer: second.issuer().clone(),
                subject: second.subject().clone(),
            });
        // Sort record 0's aliases so ordering check passes and cross-record subject overlap is hit.
        overlap_subject.reviewer_records[0]
            .additional_aliases
            .sort();
        assert_eq!(
            BreakGlassSession::restore(overlap_subject),
            Err(TenancyError::InvalidIdentifier { field: "reviewers" })
        );
        // And verify total observed actors (primary + additional_aliases) exceeding MAX_QUORUM_APPROVERS fails.
        let mut alias_overflow = s_fwd.to_record();
        let mut many_aliases = Vec::with_capacity(MAX_QUORUM_APPROVERS);
        for idx in 0..MAX_QUORUM_APPROVERS {
            many_aliases.push(BreakGlassActorRecord {
                principal_id: principal(&format!("rev-overflow-{idx:05}@hosp.invalid"))?,
                issuer: a1.issuer().clone(),
                subject: a1.subject().clone(),
            });
        }
        many_aliases.sort();
        alias_overflow.reviewer_records[0].additional_aliases = many_aliases;
        assert_eq!(
            BreakGlassSession::restore(alias_overflow),
            Err(TenancyError::InvalidIdentifier {
                field: "review_quorum"
            })
        );
        Ok(())
    }

    #[test]
    fn tenant_bound_review_policy_blocks_caller_downgrade_and_allows_single_incident_flag()
    -> Result<(), TenancyError> {
        let mut tenant = active_tenant(0x72, "hospital-strict-quorum", None)?;
        let strict_policy = BreakGlassReviewPolicy::new(3)?;
        tenant.update_break_glass_review_policy(strict_policy)?;

        let requester = verified(
            "req-strict@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let rev1 = verified(
            "rev1-strict@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let rev2 = verified(
            "rev2-strict@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::PhishingResistantMfa,
        )?;
        let rev3 = verified(
            "rev3-strict@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let rev4 = verified(
            "rev4-strict@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let req_b = binding_for(
            tenant.id(),
            &requester,
            true,
            BreakGlassPermissions::INITIATOR,
        )?;
        let rev1_b = binding_for(tenant.id(), &rev1, true, BreakGlassPermissions::REVIEWER)?;
        let rev2_b = binding_for(tenant.id(), &rev2, true, BreakGlassPermissions::REVIEWER)?;
        let rev3_b = binding_for(tenant.id(), &rev3, true, BreakGlassPermissions::REVIEWER)?;
        let rev4_b = binding_for(tenant.id(), &rev4, true, BreakGlassPermissions::REVIEWER)?;

        let (mut session, _) = BreakGlassSession::initiate(
            BreakGlassSessionId::parse("bg-strict-01")?,
            &tenant,
            &requester,
            BreakGlassEntitlement::DirectBinding(&req_b),
            OrgScope::whole_tenant(),
            None,
            "Strict 3-of-N review policy session",
            2_000,
            600,
        )?;
        assert_eq!(session.required_review_policy(), strict_policy);

        let r1 = AuthenticatedReviewer {
            identity: &rev1,
            binding: &rev1_b,
            decision: BreakGlassReviewOutcome::Approved,
        };
        let r2 = AuthenticatedReviewer {
            identity: &rev2,
            binding: &rev2_b,
            decision: BreakGlassReviewOutcome::Approved,
        };
        let r3 = AuthenticatedReviewer {
            identity: &rev3,
            binding: &rev3_b,
            decision: BreakGlassReviewOutcome::Approved,
        };
        let r4 = AuthenticatedReviewer {
            identity: &rev4,
            binding: &rev4_b,
            decision: BreakGlassReviewOutcome::Approved,
        };
        let r1_flag = AuthenticatedReviewer {
            identity: &rev1,
            binding: &rev1_b,
            decision: BreakGlassReviewOutcome::FlaggedForIncident,
        };

        // Caller cannot downgrade from tenant's 3-of-N floor to 2-of-N (neither approve nor flag).
        let weaker = BreakGlassReviewPolicy::new(2)?;
        assert_eq!(
            session.record_post_hoc_review(weaker, &[r1, r2], None, 2_100),
            Err(TenancyError::BreakGlassPolicyDowngrade {
                required: 3,
                supplied: 2,
            })
        );
        assert_eq!(
            session.record_post_hoc_review(weaker, &[r1_flag], None, 2_100),
            Err(TenancyError::BreakGlassPolicyDowngrade {
                required: 3,
                supplied: 2,
            })
        );

        // Two approving reviewers fail under the tenant's 3-of-N policy.
        assert_eq!(
            session.record_post_hoc_review(strict_policy, &[r1, r2], None, 2_100),
            Err(TenancyError::BreakGlassQuorumNotMet {
                required: 3,
                distinct: 2,
            })
        );

        // A single authenticated flagging reviewer succeeds even under 3-of-N policy.
        let mut flagged_session = session.clone();
        let flag_ev =
            flagged_session.record_post_hoc_review(strict_policy, &[r1_flag], None, 2_100)?;
        assert_eq!(flagged_session.status(), BreakGlassStatus::ReviewedFlagged);
        assert_eq!(
            flag_ev.kind(),
            BreakGlassEvidenceKind::PostHocReviewed {
                outcome: BreakGlassReviewOutcome::FlaggedForIncident,
                distinct_reviewers: 1,
                applied_policy: strict_policy,
            }
        );
        let flagged_rec = flagged_session.to_record();
        assert_eq!(
            BreakGlassSession::restore(flagged_rec.clone())?,
            flagged_session
        );

        // Restore rejects empty reviewer_records on ReviewedFlagged and rejects downgraded policy.
        let mut empty_flagged = flagged_rec.clone();
        empty_flagged.reviewer_records.clear();
        assert_eq!(
            BreakGlassSession::restore(empty_flagged),
            Err(TenancyError::InvalidIdentifier { field: "reviewers" })
        );
        let mut downgraded_rec = flagged_rec;
        downgraded_rec.review_policy = Some(weaker);
        assert_eq!(
            BreakGlassSession::restore(downgraded_rec),
            Err(TenancyError::BreakGlassPolicyDowngrade {
                required: 3,
                supplied: 2,
            })
        );

        // Stronger caller policy (4-of-N >= 3-of-N) is permitted and enforced.
        let stronger = BreakGlassReviewPolicy::new(4)?;
        assert_eq!(
            session.record_post_hoc_review(stronger, &[r1, r2, r3], None, 2_100),
            Err(TenancyError::BreakGlassQuorumNotMet {
                required: 4,
                distinct: 3,
            })
        );
        session.record_post_hoc_review(stronger, &[r1, r2, r3, r4], None, 2_100)?;
        assert_eq!(session.status(), BreakGlassStatus::ReviewedApproved);
        assert_eq!(session.review_policy(), Some(stronger));
        assert_eq!(BreakGlassSession::restore(session.to_record())?, session);
        Ok(())
    }

    #[test]
    fn break_glass_timestamps_enforce_non_negative_unix_epoch_bounds() -> Result<(), TenancyError> {
        let tenant = active_tenant(0x73, "hospital-epoch", None)?;
        let requester = verified(
            "req-epoch@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let req_b = binding_for(
            tenant.id(),
            &requester,
            true,
            BreakGlassPermissions::INITIATOR,
        )?;

        assert_eq!(
            BreakGlassSession::initiate(
                BreakGlassSessionId::parse("bg-neg-start")?,
                &tenant,
                &requester,
                BreakGlassEntitlement::DirectBinding(&req_b),
                OrgScope::whole_tenant(),
                None,
                "Negative start rejected",
                -1,
                60,
            ),
            Err(TenancyError::InvalidIdentifier {
                field: "started_at_unix_secs"
            })
        );

        // Exact epoch 0 is valid on initiate and restore.
        let (mut epoch_zero, _) = BreakGlassSession::initiate(
            BreakGlassSessionId::parse("bg-zero-start")?,
            &tenant,
            &requester,
            BreakGlassEntitlement::DirectBinding(&req_b),
            OrgScope::whole_tenant(),
            None,
            "Epoch zero valid",
            0,
            60,
        )?;
        assert_eq!(epoch_zero.started_at_unix_secs(), 0);
        assert_eq!(
            BreakGlassSession::restore(epoch_zero.to_record())?,
            epoch_zero
        );

        let mut neg_restore = epoch_zero.to_record();
        neg_restore.started_at_unix_secs = -1;
        neg_restore.expires_at_unix_secs = 59;
        assert_eq!(
            BreakGlassSession::restore(neg_restore),
            Err(TenancyError::InvalidIdentifier {
                field: "started_at_unix_secs"
            })
        );

        // Negative revocation timestamp is rejected.
        assert_eq!(
            epoch_zero.revoke(
                AuthenticatedRevoker {
                    identity: &requester,
                    binding: &req_b,
                },
                None,
                "Negative revoke",
                -1,
            ),
            Err(TenancyError::InvalidIdentifier {
                field: "revoked_at_unix_secs"
            })
        );
        Ok(())
    }

    #[test]
    fn break_glass_revision_and_cas_repository_reject_stale_concurrent_writes()
    -> Result<(), TenancyError> {
        use alloc::collections::BTreeMap;
        use core::cell::RefCell;

        use crate::ports::BreakGlassRepository;

        struct InMemoryBreakGlassRepo {
            sessions: RefCell<BTreeMap<(TenantId, BreakGlassSessionId), BreakGlassSessionRecord>>,
        }

        impl BreakGlassRepository for InMemoryBreakGlassRepo {
            fn get_session(
                &self,
                tenant_id: &TenantId,
                session_id: &BreakGlassSessionId,
            ) -> Result<Option<BreakGlassSession>, TenancyError> {
                match self
                    .sessions
                    .borrow()
                    .get(&(tenant_id.clone(), session_id.clone()))
                {
                    Some(rec) => Ok(Some(BreakGlassSession::restore(rec.clone())?)),
                    None => Ok(None),
                }
            }

            fn save_session(
                &self,
                session: &BreakGlassSession,
                expected_revision: Option<u64>,
            ) -> Result<(), TenancyError> {
                if session.is_unmodified_rehydration() {
                    return Err(TenancyError::InvalidIdentifier {
                        field: "session_transition",
                    });
                }
                let key = (session.tenant_id().clone(), session.id().clone());
                let mut sessions = self.sessions.borrow_mut();
                let current_rec = sessions.get(&key).cloned();
                match (expected_revision, current_rec) {
                    (None, None) => {
                        if session.revision() != 1 {
                            return Err(TenancyError::Conflict {
                                expected_revision: 1,
                                actual_revision: session.revision(),
                            });
                        }
                    }
                    (None, Some(existing)) => {
                        return Err(TenancyError::Conflict {
                            expected_revision: 0,
                            actual_revision: existing.revision,
                        });
                    }
                    (Some(expected), Some(existing)) => {
                        if existing.revision != expected {
                            return Err(TenancyError::Conflict {
                                expected_revision: expected,
                                actual_revision: existing.revision,
                            });
                        }
                        let current = BreakGlassSession::restore(existing)?;
                        current.validate_persisted_transition(session)?;
                    }
                    (Some(expected), None) => {
                        return Err(TenancyError::Conflict {
                            expected_revision: expected,
                            actual_revision: 0,
                        });
                    }
                }
                sessions.insert(key, session.to_record());
                Ok(())
            }
        }

        let tenant = active_tenant(0x74, "hospital-cas", None)?;
        let requester = verified(
            "req-cas@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let rev1 = verified(
            "rev1-cas@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let rev2 = verified(
            "rev2-cas@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::PhishingResistantMfa,
        )?;
        let req_b = binding_for(
            tenant.id(),
            &requester,
            true,
            BreakGlassPermissions::INITIATOR,
        )?;
        let rev1_b = binding_for(tenant.id(), &rev1, true, BreakGlassPermissions::REVIEWER)?;
        let rev2_b = binding_for(tenant.id(), &rev2, true, BreakGlassPermissions::REVIEWER)?;

        let (session_v1, _) = BreakGlassSession::initiate(
            BreakGlassSessionId::parse("bg-cas-01")?,
            &tenant,
            &requester,
            BreakGlassEntitlement::DirectBinding(&req_b),
            OrgScope::whole_tenant(),
            None,
            "CAS concurrency verification",
            5_000,
            600,
        )?;
        assert_eq!(session_v1.revision(), 1);

        let repo = InMemoryBreakGlassRepo {
            sessions: RefCell::new(BTreeMap::new()),
        };
        repo.save_session(&session_v1, None)?;
        assert_eq!(
            repo.save_session(&session_v1, None),
            Err(TenancyError::Conflict {
                expected_revision: 0,
                actual_revision: 1,
            })
        );

        // Two concurrent readers load rev 1: Writer A revokes (rev 1 -> 2), Writer B attempts
        // an early review (rev 1 -> 2) and loses the CAS check.
        let mut writer_a = repo
            .get_session(tenant.id(), session_v1.id())?
            .ok_or(TenancyError::TenantNotFound)?;
        let mut writer_b = repo
            .get_session(tenant.id(), session_v1.id())?
            .ok_or(TenancyError::TenantNotFound)?;

        writer_a.revoke(
            AuthenticatedRevoker {
                identity: &requester,
                binding: &req_b,
            },
            None,
            "Operator closed session",
            5_100,
        )?;
        assert_eq!(writer_a.revision(), 2);
        repo.save_session(&writer_a, Some(1))?;

        let r1 = AuthenticatedReviewer {
            identity: &rev1,
            binding: &rev1_b,
            decision: BreakGlassReviewOutcome::Approved,
        };
        let r2 = AuthenticatedReviewer {
            identity: &rev2,
            binding: &rev2_b,
            decision: BreakGlassReviewOutcome::Approved,
        };
        writer_b.record_post_hoc_review(
            BreakGlassReviewPolicy::default_policy(),
            &[r1, r2],
            None,
            5_150,
        )?;
        assert_eq!(writer_b.revision(), 2);
        assert_eq!(
            repo.save_session(&writer_b, Some(1)),
            Err(TenancyError::Conflict {
                expected_revision: 1,
                actual_revision: 2,
            })
        );

        // Reloading rev 2 and completing post-hoc review advances to rev 3 and commits cleanly.
        let mut reloaded = repo
            .get_session(tenant.id(), session_v1.id())?
            .ok_or(TenancyError::TenantNotFound)?;
        assert_eq!(reloaded.status(), BreakGlassStatus::Revoked);
        assert_eq!(reloaded.revision(), 2);
        reloaded.record_post_hoc_review(
            BreakGlassReviewPolicy::default_policy(),
            &[r1, r2],
            None,
            5_200,
        )?;
        assert_eq!(reloaded.revision(), 3);
        repo.save_session(&reloaded, Some(2))?;

        // Restore minimum revision floors across every lifecycle path.
        let mut bad_active = session_v1.to_record();
        bad_active.revision = 0;
        assert_eq!(
            BreakGlassSession::restore(bad_active),
            Err(TenancyError::InvalidIdentifier { field: "revision" })
        );

        let mut bad_revoked = writer_a.to_record();
        bad_revoked.revision = 1;
        assert_eq!(
            BreakGlassSession::restore(bad_revoked),
            Err(TenancyError::InvalidIdentifier { field: "revision" })
        );

        let mut bad_reviewed_revoked = reloaded.to_record();
        bad_reviewed_revoked.revision = 2;
        assert_eq!(
            BreakGlassSession::restore(bad_reviewed_revoked),
            Err(TenancyError::InvalidIdentifier { field: "revision" })
        );

        // Reviewed + EndedByEarlyReview has minimum reachable revision 2.
        let mut bad_reviewed_early = writer_b.to_record();
        bad_reviewed_early.revision = 1;
        assert_eq!(
            BreakGlassSession::restore(bad_reviewed_early),
            Err(TenancyError::InvalidIdentifier { field: "revision" })
        );

        // Revision overflow at u64::MAX fails closed without mutating state.
        let mut maxed_rec = session_v1.to_record();
        maxed_rec.revision = u64::MAX;
        let mut maxed = BreakGlassSession::restore(maxed_rec)?;
        assert_eq!(
            maxed.expire_if_elapsed(5_600),
            Err(TenancyError::Conflict {
                expected_revision: u64::MAX,
                actual_revision: u64::MAX,
            })
        );
        assert_eq!(maxed.status(), BreakGlassStatus::Active);
        assert_eq!(
            maxed.revoke(
                AuthenticatedRevoker {
                    identity: &requester,
                    binding: &req_b,
                },
                None,
                "Overflow revoke",
                5_100,
            ),
            Err(TenancyError::Conflict {
                expected_revision: u64::MAX,
                actual_revision: u64::MAX,
            })
        );
        assert_eq!(maxed.status(), BreakGlassStatus::Active);
        assert_eq!(
            maxed.record_post_hoc_review(
                BreakGlassReviewPolicy::default_policy(),
                &[r1, r2],
                None,
                5_100,
            ),
            Err(TenancyError::Conflict {
                expected_revision: u64::MAX,
                actual_revision: u64::MAX,
            })
        );
        assert_eq!(maxed.status(), BreakGlassStatus::Active);
        Ok(())
    }

    #[test]
    fn dsu_actor_equivalence_collapses_multi_hop_chains_and_scales_linearly_at_1024_entries()
    -> Result<(), TenancyError> {
        let mk =
            |p: &str, i: &str, s: &str, d: BreakGlassReviewOutcome| -> Result<_, TenancyError> {
                Ok((
                    BreakGlassActorRecord {
                        principal_id: principal(p)?,
                        issuer: IssuerId::parse(i)?,
                        subject: SubjectId::parse(s)?,
                    },
                    d,
                ))
            };

        // Empty and single-element inputs.
        let (empty_labels, empty_count, empty_ops) = assign_actor_equivalence_components(&[]);
        assert!(empty_labels.is_empty());
        assert_eq!(empty_count, 0);
        assert_eq!(empty_ops, 0);

        let single = [mk(
            "rev0@hospital.invalid",
            "idp-0.invalid",
            "sub-0",
            BreakGlassReviewOutcome::Approved,
        )?];
        let (single_labels, single_count, _) = assign_actor_equivalence_components(&single);
        assert_eq!(single_labels, vec![0]);
        assert_eq!(single_count, 1);

        // Reverse-ordered multi-hop transitive chain: 0 <-> 2 <-> 3 <-> 1 collapses to 1 component.
        let chain = [
            mk(
                "actor-zero@hospital.invalid",
                "idp.invalid",
                "sub-alpha",
                BreakGlassReviewOutcome::Approved,
            )?,
            mk(
                "actor-three@hospital.invalid",
                "idp.invalid",
                "sub-gamma",
                BreakGlassReviewOutcome::FlaggedForIncident,
            )?,
            mk(
                "actor-zero@hospital.invalid",
                "idp.invalid",
                "sub-beta",
                BreakGlassReviewOutcome::Approved,
            )?,
            mk(
                "actor-three@hospital.invalid",
                "idp.invalid",
                "sub-beta",
                BreakGlassReviewOutcome::Approved,
            )?,
        ];
        let (chain_labels, chain_count, _) = assign_actor_equivalence_components(&chain);
        assert_eq!(chain_count, 1);
        assert_eq!(chain_labels, vec![0, 0, 0, 0]);

        // Two distinct components of sizes 2 and 2.
        let paired = [
            mk(
                "actor-one@hospital.invalid",
                "idp.invalid",
                "sub-one",
                BreakGlassReviewOutcome::Approved,
            )?,
            mk(
                "actor-two@hospital.invalid",
                "idp.invalid",
                "sub-two",
                BreakGlassReviewOutcome::Approved,
            )?,
            mk(
                "actor-one@hospital.invalid",
                "idp.invalid",
                "sub-nine",
                BreakGlassReviewOutcome::Approved,
            )?,
            mk(
                "actor-nine@hospital.invalid",
                "idp.invalid",
                "sub-two",
                BreakGlassReviewOutcome::Approved,
            )?,
        ];
        let (paired_labels, paired_count, _) = assign_actor_equivalence_components(&paired);
        assert_eq!(paired_count, 2);
        assert_eq!(paired_labels, vec![0, 1, 0, 1]);

        // Exercise all union-by-rank branches explicitly (equal rank -> rank increment,
        // rank[left] < rank[right] -> attach left under right, rank[left] > rank[right] -> attach
        // right under left, and redundant same-component union).
        let mut p = [0usize; 6];
        let mut r = [0u8; 6];
        let mut min_m = [usize::MAX; 6];
        let mut unit_ops = 0usize;
        dsu_init(&mut p, &mut r);
        // Merge 0 & 1 (equal rank 0 -> rank[0] becomes 1, parent[1] = 0).
        dsu_union(&mut p, &mut r, 0, 1, &mut unit_ops);
        assert_eq!(r[0], 1);
        assert_eq!(p[1], 0);
        // Merge 2 (rank 0) with 0 (rank 1) -> rank[left] < rank[right] attaches 2 under 0.
        dsu_union(&mut p, &mut r, 2, 0, &mut unit_ops);
        assert_eq!(p[2], 0);
        // Merge 0 (rank 1) with 3 (rank 0) -> rank[left] > rank[right] attaches 3 under 0.
        dsu_union(&mut p, &mut r, 0, 3, &mut unit_ops);
        assert_eq!(p[3], 0);
        // Merge 4 & 5 (equal rank 0 -> rank[4] becomes 1), then merge 0 (rank 1) & 4 (rank 1) -> rank[0] becomes 2.
        dsu_union(&mut p, &mut r, 4, 5, &mut unit_ops);
        dsu_union(&mut p, &mut r, 0, 4, &mut unit_ops);
        assert_eq!(r[0], 2);
        assert_eq!(p[4], 0);
        // Redundant union within the same component is a no-op (after finding roots).
        let ops_before_dup = unit_ops;
        dsu_union(&mut p, &mut r, 5, 1, &mut unit_ops);
        assert!(unit_ops <= ops_before_dup + 2);
        let cnt = dsu_finalize_canonical(&mut p, &mut min_m, &mut unit_ops);
        assert_eq!(cnt, 1);
        assert_eq!(p, [0, 0, 0, 0, 0, 0]);

        // Deterministic complexity regression at 1,024 entries (no wall-clock assertions):
        // build an alternating transitive chain of 512 aliases + 512 distinct reviewers in
        // reverse-interleaved order and prove total DSU operations stay O(n alpha(n)) (< 4 * n).
        let mut large_entries = Vec::with_capacity(1_024);
        for k in (0..512usize).rev() {
            let p_id = format!("chain-{k}@hospital.invalid");
            let s_id = format!("chain-sub-{}", k / 2);
            large_entries.push(mk(
                &p_id,
                "idp-chain.invalid",
                &s_id,
                BreakGlassReviewOutcome::Approved,
            )?);
            let link_p = format!("chain-{}@hospital.invalid", k.saturating_add(1).min(511));
            large_entries.push(mk(
                &link_p,
                "idp-chain.invalid",
                &s_id,
                BreakGlassReviewOutcome::Approved,
            )?);
        }
        assert_eq!(large_entries.len(), 1_024);
        let (large_labels, large_count, large_ops) =
            assign_actor_equivalence_components(&large_entries);
        assert_eq!(large_count, 1);
        assert!(large_labels.iter().all(|&lbl| lbl == 0));
        assert!(
            large_ops <= 4 * large_entries.len(),
            "DSU operation count {large_ops} exceeded linear-alpha budget for 1,024 entries"
        );
        Ok(())
    }

    #[test]
    fn alias_collapse_differential_oracle_checks_connectivity_separation_and_order_invariance()
    -> Result<(), TenancyError> {
        // Independent O(n^2) BFS connected-component oracle over `actors_share_identity`.
        fn oracle_components(
            entries: &[(BreakGlassActorRecord, BreakGlassReviewOutcome)],
        ) -> (Vec<usize>, usize) {
            let n = entries.len();
            let mut visited = vec![false; n];
            let mut labels = vec![usize::MAX; n];
            let mut count = 0usize;
            for start in 0..n {
                if visited[start] {
                    continue;
                }
                let mut stack = vec![start];
                let mut members = Vec::new();
                visited[start] = true;
                while let Some(curr) = stack.pop() {
                    members.push(curr);
                    for next in 0..n {
                        if !visited[next]
                            && actors_share_identity(&entries[curr].0, &entries[next].0)
                        {
                            visited[next] = true;
                            stack.push(next);
                        }
                    }
                }
                let canonical = members.iter().copied().min().unwrap_or(start);
                for member in members {
                    labels[member] = canonical;
                }
                count += 1;
            }
            (labels, count)
        }

        // Deterministic xorshift64 generator across 240 generated graphs of sizes 0..=16.
        let mut state: u64 = 0x517c_c1b7_2722_0a95;
        let mut next_u64 = || -> u64 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        for case in 0..240usize {
            let len = case % 17;
            let p_mod = (case % 5) + 2;
            let i_mod = (case % 3) + 1;
            let s_mod = (case % 4) + 2;

            let mut entries = Vec::with_capacity(len);
            for _ in 0..len {
                let p_tag = (next_u64() as usize) % p_mod;
                let i_tag = (next_u64() as usize) % i_mod;
                let s_tag = (next_u64() as usize) % s_mod;
                let outcome = if (next_u64() & 1) == 0 {
                    BreakGlassReviewOutcome::Approved
                } else {
                    BreakGlassReviewOutcome::FlaggedForIncident
                };
                entries.push((
                    BreakGlassActorRecord {
                        principal_id: PrincipalId::parse(&format!("p{p_tag}@hospital.invalid"))
                            .map_err(|_| TenancyError::InvalidIdentifier {
                                field: "principal_id",
                            })?,
                        issuer: IssuerId::parse(&format!("idp-{i_tag}.invalid"))?,
                        subject: SubjectId::parse(&format!("sub-{s_tag}"))?,
                    },
                    outcome,
                ));
            }

            let (prod_labels, prod_count, prod_steps) =
                assign_actor_equivalence_components(&entries);
            let (oracle_labels, oracle_count) = oracle_components(&entries);

            assert_eq!(
                prod_count, oracle_count,
                "case {case} component count mismatch"
            );
            assert_eq!(
                prod_labels, oracle_labels,
                "case {case} canonical labels mismatch"
            );
            if len > 0 {
                assert!(
                    prod_steps <= 6 * len,
                    "case {case} exceeded DSU step budget"
                );
            }

            // Verify within-component connectivity AND cross-component separation directly.
            let mut by_comp: BTreeMap<usize, Vec<&BreakGlassActorRecord>> = BTreeMap::new();
            for (idx, &lbl) in prod_labels.iter().enumerate() {
                by_comp.entry(lbl).or_default().push(&entries[idx].0);
            }
            assert_eq!(by_comp.len(), prod_count);
            for members in by_comp.values() {
                assert!(
                    component_is_connected(members),
                    "case {case} disconnected component"
                );
            }
            for i in 0..len {
                for j in (i + 1)..len {
                    if prod_labels[i] != prod_labels[j] {
                        assert!(
                            !actors_share_identity(&entries[i].0, &entries[j].0),
                            "case {case} separated aliasing actors ({i}, {j})"
                        );
                    }
                }
            }

            // Deterministic Fisher-Yates permutation: partition and merged outcomes are invariant.
            let mut perm_indices: Vec<usize> = (0..len).collect();
            for i in (1..len).rev() {
                let j = (next_u64() as usize) % (i + 1);
                perm_indices.swap(i, j);
            }
            let permuted: Vec<_> = perm_indices
                .iter()
                .map(|&idx| entries[idx].clone())
                .collect();
            let (perm_labels, perm_count, _) = assign_actor_equivalence_components(&permuted);
            assert_eq!(
                perm_count, prod_count,
                "case {case} permutation changed count"
            );
            for i in 0..len {
                for j in 0..len {
                    assert_eq!(
                        prod_labels[perm_indices[i]] == prod_labels[perm_indices[j]],
                        perm_labels[i] == perm_labels[j],
                        "case {case} permutation broke partition isomorphism"
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn reauthorize_at_enforces_live_state_identity_entitlement_and_delegation()
    -> Result<(), TenancyError> {
        let tenant = active_tenant(0x61, "hospital-reauth", None)?;
        let other_tenant = active_tenant(0x62, "other-reauth", None)?;

        let root_ou = OrgUnitId::parse("ou-root")?;
        let clinical_ou = OrgUnitId::parse("ou-clinical")?;
        let icu_ou = OrgUnitId::parse("ou-icu")?;
        let hierarchy = OrgHierarchy::from_units(
            tenant.id().clone(),
            vec![
                OrgUnit::new(
                    root_ou.clone(),
                    tenant.id().clone(),
                    None,
                    OrgUnitKind::Department,
                    "Root",
                    InheritanceMode::Enforced,
                )?,
                OrgUnit::new(
                    clinical_ou.clone(),
                    tenant.id().clone(),
                    Some(root_ou),
                    OrgUnitKind::Department,
                    "Clinical",
                    InheritanceMode::Enforced,
                )?,
                OrgUnit::new(
                    icu_ou.clone(),
                    tenant.id().clone(),
                    Some(clinical_ou.clone()),
                    OrgUnitKind::Unit,
                    "ICU",
                    InheritanceMode::Enforced,
                )?,
            ],
        )?;
        let clinical_scope = OrgScope::org_units(vec![clinical_ou])?;
        let icu_scope = OrgScope::org_units(vec![icu_ou])?;

        let alice = verified_with(
            "alice@hosp.invalid",
            PrincipalKind::Human,
            "oidc.hospital.invalid",
            "sub-alice",
            AuthAssurance::HardwareAttested,
        )?;
        let alice_binding = binding_for_scope(
            tenant.id(),
            &alice,
            true,
            clinical_scope.clone(),
            BreakGlassPermissions::INITIATOR,
        )?;

        let (mut session, _) = BreakGlassSession::initiate(
            BreakGlassSessionId::parse("bg-reauth-direct")?,
            &tenant,
            &alice,
            BreakGlassEntitlement::DirectBinding(&alice_binding),
            clinical_scope.clone(),
            Some(&hierarchy),
            "Live reauthorization test",
            1_000,
            600,
        )?;

        // Half-open window [1_000, 1_600): valid at start, middle, and expires - 1.
        session.reauthorize_at(
            &tenant,
            &alice,
            BreakGlassEntitlement::DirectBinding(&alice_binding),
            Some(&hierarchy),
            1_000,
        )?;
        session.reauthorize_at(
            &tenant,
            &alice,
            BreakGlassEntitlement::DirectBinding(&alice_binding),
            Some(&hierarchy),
            1_300,
        )?;
        session.reauthorize_at(
            &tenant,
            &alice,
            BreakGlassEntitlement::DirectBinding(&alice_binding),
            Some(&hierarchy),
            1_599,
        )?;

        // Boundary rejections: before start and at/after expiry.
        assert_eq!(
            session.reauthorize_at(
                &tenant,
                &alice,
                BreakGlassEntitlement::DirectBinding(&alice_binding),
                Some(&hierarchy),
                999,
            ),
            Err(TenancyError::InvalidIdentifier {
                field: "now_unix_secs"
            })
        );
        assert_eq!(
            session.reauthorize_at(
                &tenant,
                &alice,
                BreakGlassEntitlement::DirectBinding(&alice_binding),
                Some(&hierarchy),
                1_600,
            ),
            Err(TenancyError::BreakGlassAlreadyTerminated)
        );
        assert_eq!(
            session.reauthorize_at(
                &tenant,
                &alice,
                BreakGlassEntitlement::DirectBinding(&alice_binding),
                Some(&hierarchy),
                1_700,
            ),
            Err(TenancyError::BreakGlassAlreadyTerminated)
        );

        // Cross-tenant rejection.
        assert_eq!(
            session.reauthorize_at(
                &other_tenant,
                &alice,
                BreakGlassEntitlement::DirectBinding(&alice_binding),
                Some(&hierarchy),
                1_200,
            ),
            Err(TenancyError::CrossTenantAccessDenied)
        );

        // Weak auth and non-human identities rejected.
        let alice_weak = verified_with(
            "alice@hosp.invalid",
            PrincipalKind::Human,
            "oidc.hospital.invalid",
            "sub-alice",
            AuthAssurance::PasswordOnly,
        )?;
        assert_eq!(
            session.reauthorize_at(
                &tenant,
                &alice_weak,
                BreakGlassEntitlement::DirectBinding(&alice_binding),
                Some(&hierarchy),
                1_200,
            ),
            Err(TenancyError::StrongAuthRequired)
        );
        let ai_identity = verified(
            "assistant-reauth",
            PrincipalKind::AiAssistant,
            AuthAssurance::WorkloadMtls,
        )?;
        assert_eq!(
            session.reauthorize_at(
                &tenant,
                &ai_identity,
                BreakGlassEntitlement::DirectBinding(&alice_binding),
                Some(&hierarchy),
                1_200,
            ),
            Err(TenancyError::AiPrincipalForbidden)
        );

        // Each requester identity component (principal_id, issuer, subject) must match exactly.
        let wrong_principal = verified_with(
            "bob@hosp.invalid",
            PrincipalKind::Human,
            "oidc.hospital.invalid",
            "sub-alice",
            AuthAssurance::HardwareAttested,
        )?;
        let wrong_principal_binding = binding_for_scope(
            tenant.id(),
            &wrong_principal,
            true,
            clinical_scope.clone(),
            BreakGlassPermissions::INITIATOR,
        )?;
        assert_eq!(
            session.reauthorize_at(
                &tenant,
                &wrong_principal,
                BreakGlassEntitlement::DirectBinding(&wrong_principal_binding),
                Some(&hierarchy),
                1_200,
            ),
            Err(TenancyError::BreakGlassEntitlementDenied)
        );

        let wrong_issuer = verified_with(
            "alice@hosp.invalid",
            PrincipalKind::Human,
            "oidc.other.invalid",
            "sub-alice",
            AuthAssurance::HardwareAttested,
        )?;
        let wrong_issuer_binding = binding_for_scope(
            tenant.id(),
            &wrong_issuer,
            true,
            clinical_scope.clone(),
            BreakGlassPermissions::INITIATOR,
        )?;
        assert_eq!(
            session.reauthorize_at(
                &tenant,
                &wrong_issuer,
                BreakGlassEntitlement::DirectBinding(&wrong_issuer_binding),
                Some(&hierarchy),
                1_200,
            ),
            Err(TenancyError::BreakGlassEntitlementDenied)
        );

        let wrong_subject = verified_with(
            "alice@hosp.invalid",
            PrincipalKind::Human,
            "oidc.hospital.invalid",
            "sub-other",
            AuthAssurance::HardwareAttested,
        )?;
        let wrong_subject_binding = binding_for_scope(
            tenant.id(),
            &wrong_subject,
            true,
            clinical_scope.clone(),
            BreakGlassPermissions::INITIATOR,
        )?;
        assert_eq!(
            session.reauthorize_at(
                &tenant,
                &wrong_subject,
                BreakGlassEntitlement::DirectBinding(&wrong_subject_binding),
                Some(&hierarchy),
                1_200,
            ),
            Err(TenancyError::BreakGlassEntitlementDenied)
        );

        // Live binding revocation and scope narrowing take effect immediately.
        let deactivated_binding = binding_for_scope(
            tenant.id(),
            &alice,
            false,
            clinical_scope.clone(),
            BreakGlassPermissions::INITIATOR,
        )?;
        assert_eq!(
            session.reauthorize_at(
                &tenant,
                &alice,
                BreakGlassEntitlement::DirectBinding(&deactivated_binding),
                Some(&hierarchy),
                1_200,
            ),
            Err(TenancyError::BreakGlassEntitlementDenied)
        );
        let narrowed_binding = binding_for_scope(
            tenant.id(),
            &alice,
            true,
            icu_scope,
            BreakGlassPermissions::INITIATOR,
        )?;
        assert_eq!(
            session.reauthorize_at(
                &tenant,
                &alice,
                BreakGlassEntitlement::DirectBinding(&narrowed_binding),
                Some(&hierarchy),
                1_200,
            ),
            Err(TenancyError::DelegationScopeMismatch)
        );

        // Post-initiation tenant suspension takes effect immediately.
        let mut suspended_tenant = tenant.clone();
        suspended_tenant.suspend()?;
        assert_eq!(
            session.reauthorize_at(
                &suspended_tenant,
                &alice,
                BreakGlassEntitlement::DirectBinding(&alice_binding),
                Some(&hierarchy),
                1_200,
            ),
            Err(TenancyError::TenantNotActive {
                state: crate::tenant::TenantLifecycleState::Suspended,
            })
        );

        // Revoked session is rejected even within its original TTL window.
        let mut revoked_session = session.clone();
        revoked_session.revoke(
            AuthenticatedRevoker {
                identity: &alice,
                binding: &alice_binding,
            },
            Some(&hierarchy),
            "No longer needed",
            1_200,
        )?;
        assert_eq!(
            revoked_session.reauthorize_at(
                &tenant,
                &alice,
                BreakGlassEntitlement::DirectBinding(&alice_binding),
                Some(&hierarchy),
                1_250,
            ),
            Err(TenancyError::BreakGlassAlreadyTerminated)
        );

        // Reviewed session returns BreakGlassAlreadyReviewed.
        let bob = verified(
            "bob@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::PhishingResistantMfa,
        )?;
        let bob_binding = binding_for(tenant.id(), &bob, true, BreakGlassPermissions::REVIEWER)?;
        let carol = verified(
            "carol@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let carol_binding =
            binding_for(tenant.id(), &carol, true, BreakGlassPermissions::REVIEWER)?;
        session.record_post_hoc_review(
            BreakGlassReviewPolicy::default_policy(),
            &[
                AuthenticatedReviewer {
                    identity: &bob,
                    binding: &bob_binding,
                    decision: BreakGlassReviewOutcome::Approved,
                },
                AuthenticatedReviewer {
                    identity: &carol,
                    binding: &carol_binding,
                    decision: BreakGlassReviewOutcome::Approved,
                },
            ],
            Some(&hierarchy),
            1_300,
        )?;
        assert_eq!(
            session.reauthorize_at(
                &tenant,
                &alice,
                BreakGlassEntitlement::DirectBinding(&alice_binding),
                Some(&hierarchy),
                1_300,
            ),
            Err(TenancyError::BreakGlassAlreadyReviewed)
        );

        // Delegated MSP re-authorization reflects revocation, expiration, and MSP suspension.
        let mut msp = active_tenant(0x63, "msp-reauth", None)?;
        let customer = active_tenant(0x64, "customer-reauth", Some(msp.id().clone()))?;
        let tech = verified(
            "tech@msp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let tech_binding = binding_for(msp.id(), &tech, true, BreakGlassPermissions::INITIATOR)?;
        let bg_action = ActionScope::parse(BREAK_GLASS_INITIATE_ACTION)?;
        let mut delegation = Delegation::new(
            DelegationId::parse("del-reauth")?,
            customer.id().clone(),
            msp.id().clone(),
            tech.principal_id().clone(),
            tech.issuer().clone(),
            tech.subject().clone(),
            vec![bg_action.clone()],
            OrgScope::whole_tenant(),
            1_000,
            1_500,
        )?;
        let (msp_session, _) = BreakGlassSession::initiate(
            BreakGlassSessionId::parse("bg-reauth-msp")?,
            &customer,
            &tech,
            BreakGlassEntitlement::Delegated {
                context: DelegationContext {
                    delegation: &delegation,
                    grantee_tenant: &msp,
                    grantee_binding: &tech_binding,
                },
                action: &bg_action,
            },
            OrgScope::whole_tenant(),
            None,
            "MSP emergency",
            1_100,
            600,
        )?;

        msp_session.reauthorize_at(
            &customer,
            &tech,
            BreakGlassEntitlement::Delegated {
                context: DelegationContext {
                    delegation: &delegation,
                    grantee_tenant: &msp,
                    grantee_binding: &tech_binding,
                },
                action: &bg_action,
            },
            None,
            1_200,
        )?;

        // Delegation expiry while break-glass session is still inside its own TTL.
        assert_eq!(
            msp_session.reauthorize_at(
                &customer,
                &tech,
                BreakGlassEntitlement::Delegated {
                    context: DelegationContext {
                        delegation: &delegation,
                        grantee_tenant: &msp,
                        grantee_binding: &tech_binding,
                    },
                    action: &bg_action,
                },
                None,
                1_500,
            ),
            Err(TenancyError::DelegationExpired)
        );

        // Grantee MSP tenant suspension while session is active.
        msp.suspend()?;
        assert_eq!(
            msp_session.reauthorize_at(
                &customer,
                &tech,
                BreakGlassEntitlement::Delegated {
                    context: DelegationContext {
                        delegation: &delegation,
                        grantee_tenant: &msp,
                        grantee_binding: &tech_binding,
                    },
                    action: &bg_action,
                },
                None,
                1_250,
            ),
            Err(TenancyError::TenantNotActive {
                state: crate::tenant::TenantLifecycleState::Suspended,
            })
        );
        msp.activate()?;

        // Delegation revocation while session is active.
        delegation.revoke()?;
        assert_eq!(
            msp_session.reauthorize_at(
                &customer,
                &tech,
                BreakGlassEntitlement::Delegated {
                    context: DelegationContext {
                        delegation: &delegation,
                        grantee_tenant: &msp,
                        grantee_binding: &tech_binding,
                    },
                    action: &bg_action,
                },
                None,
                1_250,
            ),
            Err(TenancyError::DelegationRevoked)
        );

        // Ensure tenant binding test left original tenant active.
        tenant.require_active()?;
        Ok(())
    }

    #[test]
    fn restore_with_minimum_policy_and_evidence_commit_required_review_policy()
    -> Result<(), TenancyError> {
        let mut tenant = active_tenant(0x65, "hospital-policy-floor", None)?;
        let policy_two = BreakGlassReviewPolicy::new(2)?;
        let policy_three = BreakGlassReviewPolicy::new(3)?;
        let policy_four = BreakGlassReviewPolicy::new(4)?;
        tenant.update_break_glass_review_policy(policy_three)?;

        let alice = verified(
            "alice@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let alice_binding = binding_for(
            tenant.id(),
            &alice,
            true,
            BreakGlassPermissions::INITIATOR_AND_REVIEWER,
        )?;
        let bob = verified(
            "bob@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::PhishingResistantMfa,
        )?;
        let bob_binding = binding_for(tenant.id(), &bob, true, BreakGlassPermissions::REVIEWER)?;
        let carol = verified(
            "carol@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let carol_binding =
            binding_for(tenant.id(), &carol, true, BreakGlassPermissions::REVIEWER)?;
        let dave = verified(
            "dave@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::PhishingResistantMfa,
        )?;
        let dave_binding = binding_for(tenant.id(), &dave, true, BreakGlassPermissions::REVIEWER)?;

        let (mut session, init_evidence) = BreakGlassSession::initiate(
            BreakGlassSessionId::parse("bg-policy-floor")?,
            &tenant,
            &alice,
            BreakGlassEntitlement::DirectBinding(&alice_binding),
            OrgScope::whole_tenant(),
            None,
            "Policy floor evidence check",
            2_000,
            1_800,
        )?;
        assert_eq!(init_evidence.required_review_policy(), policy_three);

        let record = session.to_record();
        // Equal or weaker minimum policy floor succeeds.
        let restored_eq =
            BreakGlassSession::restore_with_minimum_policy(record.clone(), policy_three)?;
        assert_eq!(restored_eq.required_review_policy(), policy_three);
        let restored_gt =
            BreakGlassSession::restore_with_minimum_policy(record.clone(), policy_two)?;
        assert_eq!(restored_gt.required_review_policy(), policy_three);

        // Tampered record below externally authenticated minimum floor is rejected.
        assert_eq!(
            BreakGlassSession::restore_with_minimum_policy(record.clone(), policy_four),
            Err(TenancyError::BreakGlassPolicyDowngrade {
                required: 4,
                supplied: 3,
            })
        );

        // Underlying restore validation still executes when the floor passes.
        let mut bad_record = record;
        bad_record.tenant_id = TenantId::nil();
        assert_eq!(
            BreakGlassSession::restore_with_minimum_policy(bad_record, policy_three),
            Err(TenancyError::NilTenantForbidden)
        );

        let revoke_evidence = session.revoke(
            AuthenticatedRevoker {
                identity: &alice,
                binding: &alice_binding,
            },
            None,
            "Resolved early",
            2_300,
        )?;
        assert_eq!(revoke_evidence.required_review_policy(), policy_three);

        let review_evidence = session.record_post_hoc_review(
            policy_three,
            &[
                AuthenticatedReviewer {
                    identity: &bob,
                    binding: &bob_binding,
                    decision: BreakGlassReviewOutcome::Approved,
                },
                AuthenticatedReviewer {
                    identity: &carol,
                    binding: &carol_binding,
                    decision: BreakGlassReviewOutcome::Approved,
                },
                AuthenticatedReviewer {
                    identity: &dave,
                    binding: &dave_binding,
                    decision: BreakGlassReviewOutcome::Approved,
                },
            ],
            None,
            2_600,
        )?;
        assert_eq!(review_evidence.required_review_policy(), policy_three);
        assert_eq!(
            review_evidence.kind(),
            BreakGlassEvidenceKind::PostHocReviewed {
                outcome: BreakGlassReviewOutcome::Approved,
                distinct_reviewers: 3,
                applied_policy: policy_three,
            }
        );
        Ok(())
    }

    #[test]
    fn restore_with_committed_policy_survives_tenant_tightening_and_rejects_tampering()
    -> Result<(), TenancyError> {
        let mut tenant = active_tenant(0x7c, "hospital-committed-policy", None)?;
        let policy_two = BreakGlassReviewPolicy::default_policy();
        let policy_three = BreakGlassReviewPolicy::new(3)?;
        let policy_four = BreakGlassReviewPolicy::new(4)?;

        let alice = verified(
            "alice@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let bob = verified(
            "bob@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let carol = verified(
            "carol@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::PhishingResistantMfa,
        )?;
        let dave = verified(
            "dave@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::PhishingResistantMfa,
        )?;
        let alice_b = binding_for(tenant.id(), &alice, true, BreakGlassPermissions::INITIATOR)?;
        let bob_b = binding_for(tenant.id(), &bob, true, BreakGlassPermissions::REVIEWER)?;
        let carol_b = binding_for(tenant.id(), &carol, true, BreakGlassPermissions::REVIEWER)?;
        let dave_b = binding_for(tenant.id(), &dave, true, BreakGlassPermissions::REVIEWER)?;

        // Session initiated while tenant requires 2-of-N review.
        let (session, init_ev) = BreakGlassSession::initiate(
            BreakGlassSessionId::parse("bg-committed-01")?,
            &tenant,
            &alice,
            BreakGlassEntitlement::DirectBinding(&alice_b),
            OrgScope::whole_tenant(),
            None,
            "Initiated under 2-of-N",
            3_000,
            1_800,
        )?;
        assert_eq!(init_ev.required_review_policy(), policy_two);
        assert!(!session.is_unmodified_rehydration());

        // Later, tenant raises its quorum policy to 3-of-N.
        tenant.update_break_glass_review_policy(policy_three)?;
        assert_eq!(tenant.break_glass_review_policy(), policy_three);

        // Restoring the older session against its immutable initiation evidence succeeds and allows
        // immediate revocation even though the tenant's live policy is now stricter (3-of-N).
        let record = session.to_record();
        let mut restored = BreakGlassSession::restore_with_committed_policy(
            record.clone(),
            init_ev.required_review_policy(),
        )?;
        assert!(restored.is_unmodified_rehydration());
        assert_eq!(restored.required_review_policy(), policy_two);

        // Tampering with `required_review_policy` downward or upward fails closed.
        let mut tampered_up = record.clone();
        tampered_up.required_review_policy = policy_three;
        assert_eq!(
            BreakGlassSession::restore_with_committed_policy(tampered_up, policy_two),
            Err(TenancyError::InvalidIdentifier {
                field: "required_review_policy",
            })
        );
        assert_eq!(
            BreakGlassSession::restore_with_committed_policy(record, policy_three),
            Err(TenancyError::BreakGlassPolicyDowngrade {
                required: 3,
                supplied: 2,
            })
        );

        // Revocation clears the rehydration marker and advances revision.
        restored.revoke(
            AuthenticatedRevoker {
                identity: &alice,
                binding: &alice_b,
            },
            None,
            "Containment complete after tenant policy change",
            3_100,
        )?;
        assert!(!restored.is_unmodified_rehydration());

        // Applying a stricter review policy (3-of-N) than the session's initiation floor (2-of-N)
        // records both `required_review_policy` (2) and `applied_policy` (3) distinctly in evidence.
        let review_ev = restored.record_post_hoc_review(
            policy_three,
            &[
                AuthenticatedReviewer {
                    identity: &bob,
                    binding: &bob_b,
                    decision: BreakGlassReviewOutcome::Approved,
                },
                AuthenticatedReviewer {
                    identity: &carol,
                    binding: &carol_b,
                    decision: BreakGlassReviewOutcome::Approved,
                },
                AuthenticatedReviewer {
                    identity: &dave,
                    binding: &dave_b,
                    decision: BreakGlassReviewOutcome::Approved,
                },
            ],
            None,
            3_200,
        )?;
        assert_eq!(review_ev.required_review_policy(), policy_two);
        assert_eq!(
            review_ev.kind(),
            BreakGlassEvidenceKind::PostHocReviewed {
                outcome: BreakGlassReviewOutcome::Approved,
                distinct_reviewers: 3,
                applied_policy: policy_three,
            }
        );

        // Ensure upward tamper against a higher committed policy (4-of-N) fails closed too.
        let mut rec_rev = restored.to_record();
        rec_rev.required_review_policy = policy_three;
        assert_eq!(
            BreakGlassSession::restore_with_committed_policy(rec_rev, policy_four),
            Err(TenancyError::BreakGlassPolicyDowngrade {
                required: 4,
                supplied: 3,
            })
        );
        Ok(())
    }

    #[test]
    fn break_glass_validate_persisted_transition_blocks_forged_and_illegal_updates()
    -> Result<(), TenancyError> {
        let tenant = active_tenant(0x7d, "hospital-trans-check", None)?;
        let other_tenant = active_tenant(0x7e, "hospital-trans-other", None)?;
        let alice = verified(
            "alice@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let bob = verified(
            "bob@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::HardwareAttested,
        )?;
        let carol = verified(
            "carol@hosp.invalid",
            PrincipalKind::Human,
            AuthAssurance::PhishingResistantMfa,
        )?;
        let alice_b = binding_for(tenant.id(), &alice, true, BreakGlassPermissions::INITIATOR)?;
        let bob_b = binding_for(tenant.id(), &bob, true, BreakGlassPermissions::REVIEWER)?;
        let carol_b = binding_for(tenant.id(), &carol, true, BreakGlassPermissions::REVIEWER)?;

        let (session_v1, _) = BreakGlassSession::initiate(
            BreakGlassSessionId::parse("bg-trans-01")?,
            &tenant,
            &alice,
            BreakGlassEntitlement::DirectBinding(&alice_b),
            OrgScope::whole_tenant(),
            None,
            "Transition validation test",
            4_000,
            600,
        )?;

        // Unmodified rehydration snapshot is rejected as a transition target.
        let forged_same = BreakGlassSession::restore(session_v1.to_record())?;
        assert_eq!(
            session_v1.validate_persisted_transition(&forged_same),
            Err(TenancyError::InvalidIdentifier {
                field: "session_transition",
            })
        );

        // Valid Active -> Revoked transition passes.
        let mut revoked = BreakGlassSession::restore(session_v1.to_record())?;
        revoked.revoke(
            AuthenticatedRevoker {
                identity: &alice,
                binding: &alice_b,
            },
            None,
            "Closed cleanly",
            4_100,
        )?;
        session_v1.validate_persisted_transition(&revoked)?;

        // Cross-tenant swap is rejected even after a domain transition on the target.
        let (mut other_session, _) = BreakGlassSession::initiate(
            BreakGlassSessionId::parse("bg-trans-01")?,
            &other_tenant,
            &alice,
            BreakGlassEntitlement::DirectBinding(&binding_for(
                other_tenant.id(),
                &alice,
                true,
                BreakGlassPermissions::INITIATOR,
            )?),
            OrgScope::whole_tenant(),
            None,
            "Transition validation test",
            4_000,
            600,
        )?;
        other_session.expire_if_elapsed(4_700)?;
        assert_eq!(
            session_v1.validate_persisted_transition(&other_session),
            Err(TenancyError::CrossTenantAccessDenied)
        );

        // Immutable field mutation (`reason`, `required_review_policy`, `id`) is rejected.
        let mut altered_reason_rec = session_v1.to_record();
        altered_reason_rec.reason = "Altered justification".to_owned();
        let mut altered_reason = BreakGlassSession::restore(altered_reason_rec)?;
        altered_reason.expire_if_elapsed(4_700)?;
        assert_eq!(
            session_v1.validate_persisted_transition(&altered_reason),
            Err(TenancyError::InvalidIdentifier {
                field: "session_immutable_field",
            })
        );

        let mut altered_policy_rec = session_v1.to_record();
        altered_policy_rec.required_review_policy = BreakGlassReviewPolicy::new(3)?;
        let mut altered_policy = BreakGlassSession::restore(altered_policy_rec)?;
        altered_policy.expire_if_elapsed(4_700)?;
        assert_eq!(
            session_v1.validate_persisted_transition(&altered_policy),
            Err(TenancyError::InvalidIdentifier {
                field: "session_immutable_field",
            })
        );

        // Non-advancing revision is rejected with Conflict (expected exact successor 3).
        let mut stale_rev_rec = session_v1.to_record();
        stale_rev_rec.revision = 1;
        let mut rev2_from_v1 = BreakGlassSession::restore(stale_rev_rec)?;
        rev2_from_v1.expire_if_elapsed(4_700)?;
        assert_eq!(
            revoked.validate_persisted_transition(&rev2_from_v1),
            Err(TenancyError::Conflict {
                expected_revision: 3,
                actual_revision: 2,
            })
        );

        // Re-terminating an already-revoked session (Revoked -> Expired) is rejected.
        let mut active_rev2_rec = session_v1.to_record();
        active_rev2_rec.revision = 2;
        let mut expired_rev3 = BreakGlassSession::restore(active_rev2_rec)?;
        expired_rev3.expire_if_elapsed(4_700)?;
        assert_eq!(
            revoked.validate_persisted_transition(&expired_rev3),
            Err(TenancyError::BreakGlassAlreadyTerminated)
        );

        // Mutating termination metadata across Revoked -> ReviewedApproved is rejected.
        let mut active_for_early = session_v1.to_record();
        active_for_early.revision = 2;
        let mut early_reviewed_rev3 = BreakGlassSession::restore(active_for_early)?;
        early_reviewed_rev3.record_post_hoc_review(
            BreakGlassReviewPolicy::default_policy(),
            &[
                AuthenticatedReviewer {
                    identity: &bob,
                    binding: &bob_b,
                    decision: BreakGlassReviewOutcome::Approved,
                },
                AuthenticatedReviewer {
                    identity: &carol,
                    binding: &carol_b,
                    decision: BreakGlassReviewOutcome::Approved,
                },
            ],
            None,
            4_200,
        )?;
        assert_eq!(
            revoked.validate_persisted_transition(&early_reviewed_rev3),
            Err(TenancyError::InvalidIdentifier {
                field: "termination_metadata",
            })
        );

        // Valid Revoked -> ReviewedApproved transition passes, and any further transition out of
        // a terminal reviewed state is rejected with BreakGlassAlreadyReviewed.
        let mut reviewed = BreakGlassSession::restore(revoked.to_record())?;
        reviewed.record_post_hoc_review(
            BreakGlassReviewPolicy::default_policy(),
            &[
                AuthenticatedReviewer {
                    identity: &bob,
                    binding: &bob_b,
                    decision: BreakGlassReviewOutcome::Approved,
                },
                AuthenticatedReviewer {
                    identity: &carol,
                    binding: &carol_b,
                    decision: BreakGlassReviewOutcome::Approved,
                },
            ],
            None,
            4_200,
        )?;
        revoked.validate_persisted_transition(&reviewed)?;

        let mut active_rev3_rec = session_v1.to_record();
        active_rev3_rec.revision = 3;
        let mut rev4_target = BreakGlassSession::restore(active_rev3_rec)?;
        rev4_target.expire_if_elapsed(4_700)?;
        assert_eq!(
            reviewed.validate_persisted_transition(&rev4_target),
            Err(TenancyError::BreakGlassAlreadyReviewed)
        );

        // Single-field immutable mutations on an otherwise-valid Active -> Revoked transition.
        let base_revoked = revoked.clone();
        let immutable_mutations: Vec<(&str, BreakGlassSession)> = vec![
            ("id", {
                let mut s = base_revoked.clone();
                s.id = BreakGlassSessionId::parse("bg-trans-99")?;
                s
            }),
            ("requester_id", {
                let mut s = base_revoked.clone();
                s.requester_id = bob.principal_id().clone();
                s
            }),
            ("requester_issuer", {
                let mut s = base_revoked.clone();
                s.requester_issuer = IssuerId::parse("https://other.idp.invalid")?;
                s
            }),
            ("requester_subject", {
                let mut s = base_revoked.clone();
                s.requester_subject = SubjectId::parse("other-subject")?;
                s
            }),
            ("org_scope", {
                let mut s = base_revoked.clone();
                s.org_scope = OrgScope::org_units(vec![OrgUnitId::parse("ou-ward-1")?])?;
                s
            }),
            ("started_at_unix_secs", {
                let mut s = base_revoked.clone();
                s.started_at_unix_secs += 1;
                s
            }),
            ("expires_at_unix_secs", {
                let mut s = base_revoked;
                s.expires_at_unix_secs += 1;
                s
            }),
        ];
        for (label, mutated) in immutable_mutations {
            assert_eq!(
                session_v1.validate_persisted_transition(&mutated),
                Err(TenancyError::InvalidIdentifier {
                    field: "session_immutable_field",
                }),
                "expected single immutable field mutation `{label}` to fail"
            );
        }

        // Single-field termination metadata mutations on an otherwise-valid Revoked -> ReviewedApproved transition.
        let base_reviewed = reviewed.clone();
        let term_mutations: Vec<(&str, BreakGlassSession)> = vec![
            ("termination", {
                let mut s = base_reviewed.clone();
                s.termination = Some(BreakGlassTermination::Expired);
                s
            }),
            ("terminated_at_unix_secs", {
                let mut s = base_reviewed.clone();
                s.terminated_at_unix_secs = Some(4_101);
                s
            }),
            ("revoked_by", {
                let mut s = base_reviewed.clone();
                s.revoked_by = Some(bob.principal_id().clone());
                s
            }),
            ("revoked_by_issuer", {
                let mut s = base_reviewed.clone();
                s.revoked_by_issuer = Some(IssuerId::parse("https://other.idp.invalid")?);
                s
            }),
            ("revoked_by_subject", {
                let mut s = base_reviewed.clone();
                s.revoked_by_subject = Some(SubjectId::parse("other-revoker")?);
                s
            }),
            ("revocation_reason", {
                let mut s = base_reviewed;
                s.revocation_reason = Some("Altered close reason".to_owned());
                s
            }),
        ];
        for (label, mutated) in term_mutations {
            assert_eq!(
                revoked.validate_persisted_transition(&mutated),
                Err(TenancyError::InvalidIdentifier {
                    field: "termination_metadata",
                }),
                "expected single termination metadata mutation `{label}` to fail"
            );
        }

        // Active -> Reviewed* provenance and exact revision-delta enforcement:
        // 1. Direct Active -> ReviewedApproved before expiry (EndedByEarlyReview, +1) succeeds.
        let mut early_direct = BreakGlassSession::restore(session_v1.to_record())?;
        early_direct.record_post_hoc_review(
            BreakGlassReviewPolicy::default_policy(),
            &[
                AuthenticatedReviewer {
                    identity: &bob,
                    binding: &bob_b,
                    decision: BreakGlassReviewOutcome::Approved,
                },
                AuthenticatedReviewer {
                    identity: &carol,
                    binding: &carol_b,
                    decision: BreakGlassReviewOutcome::Approved,
                },
            ],
            None,
            4_200,
        )?;
        assert_eq!(
            early_direct.termination(),
            Some(BreakGlassTermination::EndedByEarlyReview)
        );
        session_v1.validate_persisted_transition(&early_direct)?;

        // Skipped revision (+2) on EndedByEarlyReview fails with Conflict.
        let mut early_skipped = early_direct.clone();
        early_skipped.revision = 3;
        assert_eq!(
            session_v1.validate_persisted_transition(&early_skipped),
            Err(TenancyError::Conflict {
                expected_revision: 2,
                actual_revision: 3,
            })
        );

        // 2. Direct Active -> ReviewedApproved at/after expiry (Expired, +1) succeeds.
        let mut post_expiry_direct = BreakGlassSession::restore(session_v1.to_record())?;
        post_expiry_direct.record_post_hoc_review(
            BreakGlassReviewPolicy::default_policy(),
            &[
                AuthenticatedReviewer {
                    identity: &bob,
                    binding: &bob_b,
                    decision: BreakGlassReviewOutcome::Approved,
                },
                AuthenticatedReviewer {
                    identity: &carol,
                    binding: &carol_b,
                    decision: BreakGlassReviewOutcome::Approved,
                },
            ],
            None,
            4_700,
        )?;
        assert_eq!(
            post_expiry_direct.termination(),
            Some(BreakGlassTermination::Expired)
        );
        assert_eq!(post_expiry_direct.revision(), 2);
        session_v1.validate_persisted_transition(&post_expiry_direct)?;

        // 3. Combined expire_if_elapsed (+1) followed by record_post_hoc_review (+1 -> delta +2)
        //    succeeds for Expired termination, while +3 fails closed with Conflict.
        let mut expire_then_review = BreakGlassSession::restore(session_v1.to_record())?;
        assert!(expire_then_review.expire_if_elapsed(4_700)?);
        expire_then_review.record_post_hoc_review(
            BreakGlassReviewPolicy::default_policy(),
            &[
                AuthenticatedReviewer {
                    identity: &bob,
                    binding: &bob_b,
                    decision: BreakGlassReviewOutcome::Approved,
                },
                AuthenticatedReviewer {
                    identity: &carol,
                    binding: &carol_b,
                    decision: BreakGlassReviewOutcome::Approved,
                },
            ],
            None,
            4_800,
        )?;
        assert_eq!(expire_then_review.revision(), 3);
        session_v1.validate_persisted_transition(&expire_then_review)?;

        let mut expire_review_gap = expire_then_review.clone();
        expire_review_gap.revision = 4;
        assert_eq!(
            session_v1.validate_persisted_transition(&expire_review_gap),
            Err(TenancyError::Conflict {
                expected_revision: 2,
                actual_revision: 4,
            })
        );

        // 4. Direct Active -> Reviewed* attributed to Revoked is REJECTED: revocation must be
        //    persisted first via Active -> Revoked (+1) to establish persisted provenance.
        assert_eq!(
            session_v1.validate_persisted_transition(&reviewed),
            Err(TenancyError::InvalidIdentifier {
                field: "termination_metadata",
            })
        );

        // 5. Skipped revisions on Active -> Expired, Active -> Revoked, Revoked -> Reviewed*, and
        //    u64::MAX overflow boundary all fail closed with Conflict.
        let mut expired_v2 = BreakGlassSession::restore(session_v1.to_record())?;
        assert!(expired_v2.expire_if_elapsed(4_700)?);
        session_v1.validate_persisted_transition(&expired_v2)?;
        let mut expired_gap = expired_v2.clone();
        expired_gap.revision = 3;
        assert_eq!(
            session_v1.validate_persisted_transition(&expired_gap),
            Err(TenancyError::Conflict {
                expected_revision: 2,
                actual_revision: 3,
            })
        );

        let mut revoked_gap = revoked.clone();
        revoked_gap.revision = 3;
        assert_eq!(
            session_v1.validate_persisted_transition(&revoked_gap),
            Err(TenancyError::Conflict {
                expected_revision: 2,
                actual_revision: 3,
            })
        );

        let mut reviewed_gap = reviewed.clone();
        reviewed_gap.revision = 4;
        assert_eq!(
            revoked.validate_persisted_transition(&reviewed_gap),
            Err(TenancyError::Conflict {
                expected_revision: 3,
                actual_revision: 4,
            })
        );

        let expired_term_mutations: Vec<(&str, BreakGlassSession)> = vec![
            ("expired_wrong_termination", {
                let mut s = expired_v2.clone();
                s.termination = Some(BreakGlassTermination::Revoked);
                s
            }),
            ("expired_wrong_terminated_at", {
                let mut s = expired_v2.clone();
                s.terminated_at_unix_secs = Some(session_v1.expires_at_unix_secs() - 1);
                s
            }),
            ("expired_spurious_revoked_by", {
                let mut s = expired_v2.clone();
                s.revoked_by = Some(bob.principal_id().clone());
                s
            }),
            ("expired_spurious_revoked_by_issuer", {
                let mut s = expired_v2.clone();
                s.revoked_by_issuer = Some(IssuerId::parse("https://other.idp.invalid")?);
                s
            }),
            ("expired_spurious_revoked_by_subject", {
                let mut s = expired_v2.clone();
                s.revoked_by_subject = Some(SubjectId::parse("other-revoker")?);
                s
            }),
            ("expired_spurious_revocation_reason", {
                let mut s = expired_v2.clone();
                s.revocation_reason = Some("spurious".to_owned());
                s
            }),
            ("revoked_wrong_termination", {
                let mut s = revoked.clone();
                s.termination = Some(BreakGlassTermination::Expired);
                s
            }),
            ("revoked_missing_terminated_at", {
                let mut s = revoked.clone();
                s.terminated_at_unix_secs = None;
                s
            }),
            ("revoked_missing_revoked_by", {
                let mut s = revoked.clone();
                s.revoked_by = None;
                s
            }),
            ("revoked_missing_revoked_by_issuer", {
                let mut s = revoked.clone();
                s.revoked_by_issuer = None;
                s
            }),
            ("revoked_missing_revoked_by_subject", {
                let mut s = revoked.clone();
                s.revoked_by_subject = None;
                s
            }),
            ("revoked_missing_revocation_reason", {
                let mut s = revoked.clone();
                s.revocation_reason = None;
                s
            }),
            ("early_review_missing_terminated_at", {
                let mut s = early_direct.clone();
                s.terminated_at_unix_secs = None;
                s
            }),
            ("early_review_before_start", {
                let mut s = early_direct.clone();
                s.terminated_at_unix_secs = Some(session_v1.started_at_unix_secs() - 1);
                s
            }),
            ("early_review_at_expiry", {
                let mut s = early_direct.clone();
                s.terminated_at_unix_secs = Some(session_v1.expires_at_unix_secs());
                s
            }),
            ("early_review_spurious_revoked_by", {
                let mut s = early_direct.clone();
                s.revoked_by = Some(bob.principal_id().clone());
                s
            }),
            ("early_review_spurious_revoked_by_issuer", {
                let mut s = early_direct.clone();
                s.revoked_by_issuer = Some(IssuerId::parse("https://other.idp.invalid")?);
                s
            }),
            ("early_review_spurious_revoked_by_subject", {
                let mut s = early_direct.clone();
                s.revoked_by_subject = Some(SubjectId::parse("other-revoker")?);
                s
            }),
            ("early_review_spurious_revocation_reason", {
                let mut s = early_direct;
                s.revocation_reason = Some("spurious".to_owned());
                s
            }),
            ("post_expiry_review_wrong_terminated_at", {
                let mut s = post_expiry_direct.clone();
                s.terminated_at_unix_secs = Some(session_v1.expires_at_unix_secs() - 1);
                s
            }),
            ("post_expiry_review_spurious_revoked_by", {
                let mut s = post_expiry_direct.clone();
                s.revoked_by = Some(bob.principal_id().clone());
                s
            }),
            ("post_expiry_review_spurious_revoked_by_issuer", {
                let mut s = post_expiry_direct.clone();
                s.revoked_by_issuer = Some(IssuerId::parse("https://other.idp.invalid")?);
                s
            }),
            ("post_expiry_review_spurious_revoked_by_subject", {
                let mut s = post_expiry_direct.clone();
                s.revoked_by_subject = Some(SubjectId::parse("other-revoker")?);
                s
            }),
            ("post_expiry_review_spurious_revocation_reason", {
                let mut s = post_expiry_direct;
                s.revocation_reason = Some("spurious".to_owned());
                s
            }),
        ];
        for (label, mutated) in expired_term_mutations {
            assert_eq!(
                session_v1.validate_persisted_transition(&mutated),
                Err(TenancyError::InvalidIdentifier {
                    field: "termination_metadata",
                }),
                "expected active transition mutation `{label}` to fail"
            );
        }

        let mut max_active = session_v1.clone();
        max_active.revision = u64::MAX;
        let mut max_target = expired_v2;
        max_target.revision = u64::MAX;
        assert_eq!(
            max_active.validate_persisted_transition(&max_target),
            Err(TenancyError::Conflict {
                expected_revision: u64::MAX,
                actual_revision: u64::MAX,
            })
        );
        Ok(())
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn any_outcome() -> BreakGlassReviewOutcome {
        if kani::any() {
            BreakGlassReviewOutcome::Approved
        } else {
            BreakGlassReviewOutcome::FlaggedForIncident
        }
    }

    #[derive(Clone, Copy)]
    struct SymbolicReviewer {
        principal_tag: u8,
        issuer_tag: u8,
        subject_tag: u8,
    }

    fn symbolic_share_identity(left: &SymbolicReviewer, right: &SymbolicReviewer) -> bool {
        left.principal_tag == right.principal_tag
            || (left.issuer_tag == right.issuer_tag && left.subject_tag == right.subject_tag)
    }

    fn assign_symbolic_dsu_components(
        items: &[SymbolicReviewer; 4],
        labels: &mut [usize; 4],
    ) -> usize {
        let mut rank = [0u8; 4];
        let mut min_member = [usize::MAX; 4];
        let mut first_principal = [u8::MAX; 4];
        let mut first_issuer_subject = [u8::MAX; 4];
        let (component_count, _steps) = dsu_collapse_two_key_equivalence(
            labels,
            &mut rank,
            &mut min_member,
            |idx| {
                let p_slot = usize::from(items[idx].principal_tag);
                if first_principal[p_slot] != u8::MAX {
                    Some(usize::from(first_principal[p_slot]))
                } else {
                    #[expect(
                        clippy::cast_possible_truncation,
                        reason = "idx is strictly bounded by fixed 4-element symbolic array"
                    )]
                    {
                        first_principal[p_slot] = idx as u8;
                    }
                    None
                }
            },
            |idx| {
                let is_slot =
                    (usize::from(items[idx].issuer_tag) << 1) | usize::from(items[idx].subject_tag);
                if first_issuer_subject[is_slot] != u8::MAX {
                    Some(usize::from(first_issuer_subject[is_slot]))
                } else {
                    #[expect(
                        clippy::cast_possible_truncation,
                        reason = "idx is strictly bounded by fixed 4-element symbolic array"
                    )]
                    {
                        first_issuer_subject[is_slot] = idx as u8;
                    }
                    None
                }
            },
        );
        component_count
    }

    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::solver(cadical)]
    fn kani_review_decision_merge_semilattice() {
        let a = any_outcome();
        let b = any_outcome();
        let c = any_outcome();

        // Commutative, associative, idempotent, and FlaggedForIncident-absorbing.
        assert_eq!(merge_review_decision(a, b), merge_review_decision(b, a));
        assert_eq!(
            merge_review_decision(merge_review_decision(a, b), c),
            merge_review_decision(a, merge_review_decision(b, c))
        );
        assert_eq!(merge_review_decision(a, a), a);
        assert_eq!(
            merge_review_decision(a, BreakGlassReviewOutcome::FlaggedForIncident),
            BreakGlassReviewOutcome::FlaggedForIncident
        );

        let all_approved = matches!(
            (a, b),
            (
                BreakGlassReviewOutcome::Approved,
                BreakGlassReviewOutcome::Approved
            )
        );
        assert_eq!(
            matches!(
                merge_review_decision(a, b),
                BreakGlassReviewOutcome::Approved
            ),
            all_approved
        );

        kani::cover!(all_approved);
        kani::cover!(!all_approved);
    }

    /// Bounded proof of the shared 4-reviewer DSU union core (`dsu_collapse_two_key_equivalence`):
    /// proves exact partition soundness and completeness against an independent 4x4 Floyd-Warshall
    /// transitive-closure oracle, and proves exact partition isomorphism under every adjacent
    /// transposition (the Coxeter generators of `S_4`).
    ///
    /// Scope note: this harness verifies the bounded 4-reviewer union core using fixed-array
    /// first-seen lookup callbacks; the full production `BTreeMap` grouping, canonical sorting,
    /// and requester-exclusion path is verified by differential oracle tests in `mod tests`.
    /// Per-component decision-fold invariance over isomorphic partitions is proved separately in
    /// `kani_component_decision_fold_order_independent` so orthogonal decision booleans do not
    /// multiply the DSU SAT formula.
    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::solver(cadical)]
    fn kani_alias_collapse_order_independent() {
        // Restricted-growth symmetry breaking on the tag alphabets (without loss of generality):
        // both `symbolic_share_identity` and `assign_symbolic_dsu_components` depend solely on
        // tag equality, so every pair of two-key equivalence partitions on 4 items is isomorphic
        // under tag renaming to one with first-seen canonical labels (Bell(4) = 15 partitions per
        // key family). This eliminates 291x isomorphic SAT symmetries with zero loss of generality.
        let p0 = 0u8;
        let p1 = kani::any::<u8>() & 0x01;
        let p2 = kani::any::<u8>() & 0x03;
        kani::assume(p2 <= p1 + 1);
        let p3 = kani::any::<u8>() & 0x03;
        let p_max = if p1 >= p2 { p1 } else { p2 };
        kani::assume(p3 <= p_max + 1);

        let is0 = 0u8;
        let is1 = kani::any::<u8>() & 0x01;
        let is2 = kani::any::<u8>() & 0x03;
        kani::assume(is2 <= is1 + 1);
        let is3 = kani::any::<u8>() & 0x03;
        let is_max = if is1 >= is2 { is1 } else { is2 };
        kani::assume(is3 <= is_max + 1);

        let items = [
            SymbolicReviewer {
                principal_tag: p0,
                issuer_tag: is0 >> 1,
                subject_tag: is0 & 0x01,
            },
            SymbolicReviewer {
                principal_tag: p1,
                issuer_tag: is1 >> 1,
                subject_tag: is1 & 0x01,
            },
            SymbolicReviewer {
                principal_tag: p2,
                issuer_tag: is2 >> 1,
                subject_tag: is2 & 0x01,
            },
            SymbolicReviewer {
                principal_tag: p3,
                issuer_tag: is3 >> 1,
                subject_tag: is3 & 0x01,
            },
        ];

        // Arbitrary adjacent transposition (a, a + 1) with a in 0..3. Adjacent transpositions are
        // the Coxeter generators of S_4, so invariance under every adjacent swap on universally
        // quantified inputs proves invariance under all 24 permutations in S_4.
        let a = kani::any::<usize>();
        kani::assume(a < 3);
        let b = a + 1;
        let mut p = [0usize, 1, 2, 3];
        p.swap(a, b);
        let mut perm = items;
        perm.swap(a, b);

        let mut labels_orig = [0usize; 4];
        let count_orig = assign_symbolic_dsu_components(&items, &mut labels_orig);
        let mut labels_perm = [0usize; 4];
        let count_perm = assign_symbolic_dsu_components(&perm, &mut labels_perm);

        // Independent stack-only 4x4 Floyd-Warshall transitive closure oracle: proves both
        // soundness (no over-collapse) and completeness (every transitive alias chain collapses)
        // without relying on the DSU implementation under test.
        let mut reach = [[false; 4]; 4];
        for i in 0..4 {
            for j in 0..4 {
                reach[i][j] = i == j || symbolic_share_identity(&items[i], &items[j]);
            }
        }
        for k in 0..4 {
            for i in 0..4 {
                for j in 0..4 {
                    if reach[i][k] && reach[k][j] {
                        reach[i][j] = true;
                    }
                }
            }
        }
        let mut expected_components = 0usize;
        for i in 0..4 {
            let mut is_first_in_component = true;
            for j in 0..i {
                if reach[j][i] {
                    is_first_in_component = false;
                }
            }
            if is_first_in_component {
                expected_components += 1;
            }
        }

        // Component count (distinct reviewer count) matches the independent transitive closure
        // oracle and is invariant under arbitrary input reordering.
        assert_eq!(count_orig, expected_components);
        assert_eq!(count_orig, count_perm);
        assert!((1..=4).contains(&count_orig));

        // Exact partition equality against the independent transitive closure oracle and exact
        // partition isomorphism across arbitrary reordering.
        for i in 0..4 {
            for j in 0..4 {
                assert_eq!(labels_orig[i] == labels_orig[j], reach[i][j]);
                assert_eq!(
                    labels_orig[p[i]] == labels_orig[p[j]],
                    labels_perm[i] == labels_perm[j]
                );
            }
        }

        // Cover distinct non-trivial partition cardinalities.
        kani::cover!(count_orig == 1);
        kani::cover!(count_orig == 2);
        kani::cover!(count_orig == 4);
    }

    /// Bounded proof of per-component `merge_review_decision` folding across all canonical
    /// 4-element equivalence partitions (`Bell(4) = 15`), all 4-element outcome vectors, and all
    /// adjacent transpositions (generating `S_4`). Composes directly with
    /// `kani_alias_collapse_order_independent` and `kani_review_decision_merge_semilattice`.
    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::solver(cadical)]
    fn kani_component_decision_fold_order_independent() {
        let c0 = 0usize;
        let c1 = usize::from(kani::any::<u8>() & 0x01);
        let c2 = usize::from(kani::any::<u8>() & 0x03);
        kani::assume(c2 <= c1 + 1);
        let c3 = usize::from(kani::any::<u8>() & 0x03);
        let c_max = if c1 >= c2 { c1 } else { c2 };
        kani::assume(c3 <= c_max + 1);

        // Canonical min-member root labels for the original order.
        let raw_orig = [c0, c1, c2, c3];
        let mut labels_orig = [0usize; 4];
        for i in 0..4 {
            let mut min_idx = i;
            for j in 0..i {
                if raw_orig[j] == raw_orig[i] && j < min_idx {
                    min_idx = j;
                }
            }
            labels_orig[i] = min_idx;
        }

        let decisions = [any_outcome(), any_outcome(), any_outcome(), any_outcome()];

        let a = kani::any::<usize>();
        kani::assume(a < 3);
        let b = a + 1;
        let mut perm_raw = raw_orig;
        perm_raw.swap(a, b);
        let mut perm_decisions = decisions;
        perm_decisions.swap(a, b);

        // Canonical min-member root labels for the permuted order (isomorphic partition).
        let mut labels_perm = [0usize; 4];
        for i in 0..4 {
            let mut min_idx = i;
            for j in 0..i {
                if perm_raw[j] == perm_raw[i] && j < min_idx {
                    min_idx = j;
                }
            }
            labels_perm[i] = min_idx;
        }

        let mut distinct_components = 0usize;
        let mut orig_any_flagged = false;
        for root in 0..4 {
            if labels_orig[root] != root {
                continue;
            }
            distinct_components += 1;
            let mut merged = BreakGlassReviewOutcome::Approved;
            let mut saw_flag = false;
            for idx in 0..4 {
                if labels_orig[idx] == root {
                    merged = merge_review_decision(merged, decisions[idx]);
                    if matches!(decisions[idx], BreakGlassReviewOutcome::FlaggedForIncident) {
                        saw_flag = true;
                    }
                }
            }
            assert_eq!(
                matches!(merged, BreakGlassReviewOutcome::FlaggedForIncident),
                saw_flag
            );
            orig_any_flagged |= saw_flag;
        }

        let mut perm_any_flagged = false;
        for root in 0..4 {
            if labels_perm[root] != root {
                continue;
            }
            let mut merged = BreakGlassReviewOutcome::Approved;
            let mut saw_flag = false;
            for idx in 0..4 {
                if labels_perm[idx] == root {
                    merged = merge_review_decision(merged, perm_decisions[idx]);
                    if matches!(
                        perm_decisions[idx],
                        BreakGlassReviewOutcome::FlaggedForIncident
                    ) {
                        saw_flag = true;
                    }
                }
            }
            assert_eq!(
                matches!(merged, BreakGlassReviewOutcome::FlaggedForIncident),
                saw_flag
            );
            perm_any_flagged |= saw_flag;
        }

        assert_eq!(orig_any_flagged, perm_any_flagged);

        kani::cover!(distinct_components == 1 && orig_any_flagged);
        kani::cover!(distinct_components == 2 && orig_any_flagged);
        kani::cover!(distinct_components == 4 && !orig_any_flagged);
    }
}

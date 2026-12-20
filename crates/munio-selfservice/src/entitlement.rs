//! Pure entitlement evaluation, assignment conflict detection, host/context safety matrix, and
//! Self-Service Portal catalog projection.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::TenantId;

use crate::error::{SelfServiceDenialCode, SelfServiceError};
use crate::model::{
    ApprovalPolicy, Assignment, AssignmentIntent, CatalogItem, ExecutionContext,
    ExecutionRunnerRoute, HostClass, MAX_ASSIGNMENTS_PER_EVALUATION,
    MAX_CATALOG_ITEMS_PER_PROJECTION, MAX_TEXT_BYTES, RecoveryClass, ScheduleWindow,
    SessionContext, TargetKind, is_valid_bounded_text, is_valid_selfservice_id,
};

/// Verified, conflict-free entitlement resolved for a single catalog item and session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedEntitlement {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Target catalog item identifier.
    pub item_id: String,
    /// Verified catalog item revision.
    pub item_revision: u64,
    /// Verified SHA-256 digest of the catalog item's signed manifest/content.
    pub content_digest: Sha256Digest,
    /// Winning assignment identifier after precedence and conflict checks.
    pub winning_assignment_id: String,
    /// Monotonic entitlement revision of the winning assignment.
    pub entitlement_revision: u64,
    /// Resolved deployment intent.
    pub intent: AssignmentIntent,
    /// Verified execution context.
    pub context: ExecutionContext,
    /// Verified endpoint runner route selected for execution.
    pub runner_route: ExecutionRunnerRoute,
    /// Approval policy required before execution.
    pub approval_policy: ApprovalPolicy,
    /// Effective schedule window and optional deadline.
    pub schedule: ScheduleWindow,
    /// Whether installation requires an endpoint restart.
    pub requires_restart: bool,
    /// Declared recovery class.
    pub recovery_class: RecoveryClass,
}

/// Per-item fail-closed diagnostic emitted by [`project_portal_catalog`] when an individual
/// catalog item is omitted because equal-precedence assignments conflict semantically.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalCatalogDiagnostic {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Catalog item identifier omitted fail-closed from [`PortalCatalogProjection::entries`].
    pub item_id: String,
    /// First conflicting equal-precedence assignment identifier.
    pub first_assignment_id: String,
    /// Second conflicting equal-precedence assignment identifier.
    pub second_assignment_id: String,
}

/// Deterministic output of [`project_portal_catalog`], pairing admissible portal entries with
/// per-item fail-closed conflict diagnostics so one conflicted item cannot hide unrelated valid
/// catalog entries.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PortalCatalogProjection {
    /// Deterministically sorted (`item_id`) admissible Self-Service Portal catalog entries.
    pub entries: Vec<PortalCatalogEntry>,
    /// Deterministically sorted (`item_id`) per-item conflict diagnostics for items omitted
    /// fail-closed due to equal-precedence assignment conflicts.
    pub diagnostics: Vec<PortalCatalogDiagnostic>,
}

/// Read-only Self-Service Portal catalog entry projected for a verified user session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalCatalogEntry {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Stable catalog item identifier.
    pub item_id: String,
    /// Catalog item revision.
    pub item_revision: u64,
    /// Human-readable display title.
    pub title: String,
    /// SHA-256 digest of the signed application manifest/content.
    pub content_digest: Sha256Digest,
    /// Winning `available` assignment identifier.
    pub assignment_id: String,
    /// Entitlement revision of the winning assignment.
    pub entitlement_revision: u64,
    /// Verified execution context.
    pub context: ExecutionContext,
    /// Verified endpoint runner route selected for installation.
    pub runner_route: ExecutionRunnerRoute,
    /// Approval policy surfaced to the user before requesting.
    pub approval_policy: ApprovalPolicy,
    /// Effective schedule window and optional deadline.
    pub schedule: ScheduleWindow,
    /// Whether installation requires an endpoint restart.
    pub requires_restart: bool,
    /// Declared recovery class.
    pub recovery_class: RecoveryClass,
    /// Whether the schedule window is open at the projection timestamp.
    pub window_open: bool,
    /// Structured denial code if requested immediately outside the open schedule window.
    pub window_denial_code: Option<SelfServiceDenialCode>,
}

impl PortalCatalogEntry {
    /// Validate structural invariants of a projected or deserialized catalog entry.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] if any identifier, title, revision, approval
    /// policy, or schedule window bound is invalid.
    pub fn validate(&self) -> Result<(), SelfServiceError> {
        if !is_valid_selfservice_id(&self.item_id) {
            return Err(SelfServiceError::InvalidField {
                field: "catalog_entry.item_id",
            });
        }
        if self.item_revision == 0 {
            return Err(SelfServiceError::InvalidField {
                field: "catalog_entry.item_revision",
            });
        }
        if !is_valid_bounded_text(&self.title, MAX_TEXT_BYTES) {
            return Err(SelfServiceError::InvalidField {
                field: "catalog_entry.title",
            });
        }
        if !is_valid_selfservice_id(&self.assignment_id) {
            return Err(SelfServiceError::InvalidField {
                field: "catalog_entry.assignment_id",
            });
        }
        if self.entitlement_revision == 0 {
            return Err(SelfServiceError::InvalidField {
                field: "catalog_entry.entitlement_revision",
            });
        }
        self.approval_policy.validate()?;
        self.schedule.validate()?;
        Ok(())
    }
}

/// Validate the safety matrix across target selector, execution context, and host class, returning
/// the mandatory endpoint execution runner route.
///
/// Enforces:
/// - Headless servers cannot run interactive `user`-context installers.
/// - Multi-session shared hosts (RDS/AVD/Citrix) disallow user-targeted `system`-context installs
///   so one user's self-service action cannot mutate shared machine state across other sessions.
/// - Non-persistent VDI pools disallow user-targeted `system`-context installs because machine
///   state resets on logoff or pool recompose.
/// - `user`-context installs always route through [`ExecutionRunnerRoute::UserContextRunner`].
/// - `system`-context installs always route through [`ExecutionRunnerRoute::ConstrainedPrivilegedIpc`],
///   never conferring local administrator rights to the user.
///
/// # Errors
///
/// Returns [`SelfServiceError::UnsupportedHostCombination`] if the combination is disallowed.
pub const fn validate_host_execution_combination(
    target: &TargetKind,
    context: ExecutionContext,
    host_class: HostClass,
) -> Result<ExecutionRunnerRoute, SelfServiceError> {
    match (host_class, context) {
        (HostClass::HeadlessServer, ExecutionContext::User) => {
            Err(SelfServiceError::UnsupportedHostCombination {
                reason: "headless-server-disallows-user-context",
            })
        }
        (HostClass::MultiSessionHost, ExecutionContext::System) if !target.is_device_targeted() => {
            Err(SelfServiceError::UnsupportedHostCombination {
                reason: "multi-session-host-requires-device-target-for-system-context",
            })
        }
        (HostClass::NonPersistentVdi, ExecutionContext::System) if !target.is_device_targeted() => {
            Err(SelfServiceError::UnsupportedHostCombination {
                reason: "non-persistent-vdi-requires-device-target-for-system-context",
            })
        }
        (_, ExecutionContext::User) => Ok(ExecutionRunnerRoute::UserContextRunner),
        (_, ExecutionContext::System) => Ok(ExecutionRunnerRoute::ConstrainedPrivilegedIpc),
    }
}

/// Validate that all assignments belong to `session.tenant_id`, satisfy cardinality bounds, and pass
/// structural validation.
fn validate_assignments_for_tenant(
    tenant_id: &TenantId,
    assignments: &[Assignment],
) -> Result<(), SelfServiceError> {
    if assignments.len() > MAX_ASSIGNMENTS_PER_EVALUATION {
        return Err(SelfServiceError::CapacityExceeded {
            resource: "entitlement.assignments",
            limit: MAX_ASSIGNMENTS_PER_EVALUATION,
        });
    }
    for assignment in assignments {
        if &assignment.tenant_id != tenant_id {
            return Err(SelfServiceError::TenantMismatch);
        }
        assignment.validate()?;
    }
    Ok(())
}

/// Resolve the winning assignment for `(session, item)` without checking schedule openness.
///
/// Returns `Ok(None)` when the item is inactive or no active assignment matches.
/// Returns `Err(Prohibited)` whenever any matching active assignment has intent `Prohibited`.
/// Returns `Err(AssignmentConflict)` when multiple matching active assignments share the highest
/// precedence with incompatible effective semantics.
fn resolve_winning_assignment<'a>(
    session: &SessionContext,
    item: &CatalogItem,
    assignments: &'a [Assignment],
) -> Result<Option<(&'a Assignment, ExecutionRunnerRoute)>, SelfServiceError> {
    if !item.active {
        return Ok(None);
    }
    if item.requires_directory_auth && !session.directory_authenticated {
        return Err(SelfServiceError::DirectoryAuthRequired);
    }

    let mut prohibited_id: Option<&str> = None;
    let mut best_precedence: Option<u32> = None;
    let mut top_candidates: Vec<&'a Assignment> = Vec::new();

    for assignment in assignments {
        if !assignment.active || assignment.item_id != item.item_id {
            continue;
        }
        if !assignment.matches_session(session) {
            continue;
        }

        if assignment.intent == AssignmentIntent::Prohibited {
            let candidate_id = assignment.assignment_id.as_str();
            prohibited_id = match prohibited_id {
                Some(current) if current <= candidate_id => Some(current),
                _ => Some(candidate_id),
            };
            continue;
        }

        match best_precedence {
            None => {
                best_precedence = Some(assignment.precedence);
                top_candidates.push(assignment);
            }
            Some(current) if assignment.precedence > current => {
                best_precedence = Some(assignment.precedence);
                top_candidates.clear();
                top_candidates.push(assignment);
            }
            Some(current) if assignment.precedence == current => {
                top_candidates.push(assignment);
            }
            Some(_) => {}
        }
    }

    if let Some(assignment_id) = prohibited_id {
        return Err(SelfServiceError::Prohibited {
            assignment_id: alloc::string::String::from(assignment_id),
        });
    }

    if top_candidates.is_empty() {
        return Ok(None);
    }

    top_candidates.sort_by(|left, right| left.assignment_id.cmp(&right.assignment_id));
    let winner = top_candidates[0];

    for peer in &top_candidates[1..] {
        let same_semantics = peer.intent == winner.intent
            && peer.context == winner.context
            && peer.approval_policy == winner.approval_policy
            && peer.schedule == winner.schedule
            && peer.entitlement_revision == winner.entitlement_revision
            && peer.target.is_device_targeted() == winner.target.is_device_targeted();
        if !same_semantics {
            return Err(SelfServiceError::AssignmentConflict {
                first_assignment_id: winner.assignment_id.clone(),
                second_assignment_id: peer.assignment_id.clone(),
            });
        }
    }

    if !item.supported_contexts.contains(&winner.context) {
        return Err(SelfServiceError::UnsupportedHostCombination {
            reason: "catalog-item-does-not-support-execution-context",
        });
    }
    if !item.supported_host_classes.contains(&session.host_class) {
        return Err(SelfServiceError::UnsupportedHostCombination {
            reason: "catalog-item-does-not-support-host-class",
        });
    }
    let runner_route =
        validate_host_execution_combination(&winner.target, winner.context, session.host_class)?;

    Ok(Some((winner, runner_route)))
}

/// Evaluate effective assignment entitlement for `(session, item)` at `now_secs`.
///
/// Enforces tenant isolation, bounded evaluation, `prohibited`-overrides-all semantics,
/// fail-closed tie conflict detection, host/context safety routing, and schedule window bounds.
///
/// # Errors
///
/// Returns [`SelfServiceError`] if validation fails, a tenant boundary is crossed, an active
/// `prohibited` assignment matches, equal-precedence assignments conflict, host/context routing
/// is unsupported, no matching assignment exists, or the schedule window is closed/expired.
pub fn evaluate_item_entitlement(
    session: &SessionContext,
    item: &CatalogItem,
    assignments: &[Assignment],
    now_secs: i64,
) -> Result<ResolvedEntitlement, SelfServiceError> {
    session.validate()?;
    if item.tenant_id != session.tenant_id {
        return Err(SelfServiceError::TenantMismatch);
    }
    item.validate()?;
    validate_assignments_for_tenant(&session.tenant_id, assignments)?;

    let Some((winner, runner_route)) = resolve_winning_assignment(session, item, assignments)?
    else {
        return Err(SelfServiceError::NotEntitled);
    };

    winner.schedule.check_open_at(now_secs)?;

    Ok(ResolvedEntitlement {
        tenant_id: session.tenant_id.clone(),
        item_id: item.item_id.clone(),
        item_revision: item.revision,
        content_digest: item.content_digest,
        winning_assignment_id: winner.assignment_id.clone(),
        entitlement_revision: winner.entitlement_revision,
        intent: winner.intent,
        context: winner.context,
        runner_route,
        approval_policy: winner.approval_policy,
        schedule: winner.schedule,
        requires_restart: item.requires_restart,
        recovery_class: item.recovery_class,
    })
}

/// Evaluate whether `session` holds an active, open Self-Service Portal (`available`) entitlement
/// for `item` at `now_secs`.
///
/// Only assignments resolving to [`AssignmentIntent::Available`] are admissible for user-initiated
/// portal requests; `required` and `uninstall` intents return [`SelfServiceError::NotEntitled`],
/// and `prohibited` returns [`SelfServiceError::Prohibited`].
///
/// # Errors
///
/// Returns [`SelfServiceError`] if entitlement resolution fails or the winning intent is not
/// [`AssignmentIntent::Available`].
pub fn evaluate_self_service_entitlement(
    session: &SessionContext,
    item: &CatalogItem,
    assignments: &[Assignment],
    now_secs: i64,
) -> Result<ResolvedEntitlement, SelfServiceError> {
    let resolved = evaluate_item_entitlement(session, item, assignments, now_secs)?;
    if resolved.intent != AssignmentIntent::Available {
        return Err(SelfServiceError::NotEntitled);
    }
    Ok(resolved)
}

/// Project the deterministic Self-Service Portal catalog for `session` at `now_secs`.
///
/// Only items with an active, compatible [`AssignmentIntent::Available`] entitlement are included
/// in [`PortalCatalogProjection::entries`]. Prohibited, non-entitled, required-only,
/// uninstall-only, and host-incompatible items are omitted from the portal catalog view. Items
/// with equal-precedence semantic assignment conflicts are omitted fail-closed per item and
/// surfaced in [`PortalCatalogProjection::diagnostics`] so one misconfigured item cannot hide
/// unrelated valid catalog items. Structural errors, tenant mismatches, duplicate item
/// identifiers, and capacity overflows still fail closed.
///
/// # Errors
///
/// Returns [`SelfServiceError`] if `session`, any catalog item, or any assignment violates
/// validation, tenant isolation, duplicate-item, or cardinality ceiling checks.
pub fn project_portal_catalog(
    session: &SessionContext,
    items: &[CatalogItem],
    assignments: &[Assignment],
    now_secs: i64,
) -> Result<PortalCatalogProjection, SelfServiceError> {
    session.validate()?;
    if items.len() > MAX_CATALOG_ITEMS_PER_PROJECTION {
        return Err(SelfServiceError::CapacityExceeded {
            resource: "catalog.items",
            limit: MAX_CATALOG_ITEMS_PER_PROJECTION,
        });
    }
    validate_assignments_for_tenant(&session.tenant_id, assignments)?;

    let mut seen_item_ids: BTreeSet<&str> = BTreeSet::new();
    for item in items {
        if item.tenant_id != session.tenant_id {
            return Err(SelfServiceError::TenantMismatch);
        }
        item.validate()?;
        if !seen_item_ids.insert(item.item_id.as_str()) {
            return Err(SelfServiceError::InvalidField {
                field: "catalog.duplicate_item_id",
            });
        }
    }

    let mut entries = Vec::new();
    let mut diagnostics = Vec::new();
    for item in items {
        let resolved = match resolve_winning_assignment(session, item, assignments) {
            Ok(Some((winner, runner_route))) => (winner, runner_route),
            Ok(None)
            | Err(
                SelfServiceError::Prohibited { .. }
                | SelfServiceError::UnsupportedHostCombination { .. }
                | SelfServiceError::DirectoryAuthRequired,
            ) => continue,
            Err(SelfServiceError::AssignmentConflict {
                first_assignment_id,
                second_assignment_id,
            }) => {
                diagnostics.push(PortalCatalogDiagnostic {
                    tenant_id: session.tenant_id.clone(),
                    item_id: item.item_id.clone(),
                    first_assignment_id,
                    second_assignment_id,
                });
                continue;
            }
            Err(err) => return Err(err),
        };
        let (winner, runner_route) = resolved;
        if winner.intent != AssignmentIntent::Available {
            continue;
        }

        let (window_open, window_denial_code) = match winner.schedule.check_open_at(now_secs) {
            Ok(()) => (true, None),
            Err(err) => (false, err.denial_code()),
        };

        entries.push(PortalCatalogEntry {
            tenant_id: session.tenant_id.clone(),
            item_id: item.item_id.clone(),
            item_revision: item.revision,
            title: item.title.clone(),
            content_digest: item.content_digest,
            assignment_id: winner.assignment_id.clone(),
            entitlement_revision: winner.entitlement_revision,
            context: winner.context,
            runner_route,
            approval_policy: winner.approval_policy,
            schedule: winner.schedule,
            requires_restart: item.requires_restart,
            recovery_class: item.recovery_class,
            window_open,
            window_denial_code,
        });
    }

    entries.sort_by(|left, right| left.item_id.cmp(&right.item_id));
    diagnostics.sort_by(|left, right| left.item_id.cmp(&right.item_id));
    Ok(PortalCatalogProjection {
        entries,
        diagnostics,
    })
}

//! Deterministic policy compiler front-end.
//!
//! Expands a single-tenant [`ScopeTree`], resolves [`PolicyAssignment`]s with three-valued
//! Kleene predicates, enforces OS mechanism ownership and coexistence invariants, delegates all
//! six merge operators to [`munio_kernel::merge`], enforces explicit pre-existing authorization
//! for [`PolicyLifecycleMode::AutoCorrect`], handles unassignment (`remove-on-unassign` vs
//! `persist`), and compiles a normalized [`CompiledPlan`] via [`munio_kernel::planner::compile_plan`].

use std::collections::{BTreeMap, BTreeSet};

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::{PrincipalId, TenantId, is_canonical_identifier};
use munio_contracts::mcj1::JsonValue;
use munio_contracts::plan::{
    ActionKind, CompiledPlan, PLAN_SCHEMA_VERSION, PlanAction, PlanSnapshot,
};
use munio_crypto::digest::sha256;
use munio_kernel::merge::{
    Contribution, EffectDecision, EliminatedContribution, ExclusiveRootContribution, MergeOperator,
    PartialOrder, PrecedenceKey, SettingContext, deny_overrides, first_root_exclusive,
    intersection, most_restrictive, ordered_last_writer, union,
};
use munio_kernel::planner::compile_plan;

use crate::document::{
    AttributeValue, PolicyLifecycleMode, PolicyRevision, PolicySetting, PolicyValue,
    PredictionFidelity, ResourceMechanism, UnassignBehavior,
};
use crate::error::PolicyError;
use crate::scope::{PolicyAssignment, ScopeResolution, ScopeTree};

/// Minimum admitted drift detection interval (60 seconds).
pub const MIN_DRIFT_INTERVAL_SECONDS: u64 = 60;

/// Maximum admitted drift detection interval (24 hours).
pub const MAX_DRIFT_INTERVAL_SECONDS: u64 = 86_400;

/// Minimum admitted jitter ratio in basis points (one hundred basis points).
pub const MIN_DRIFT_JITTER_BPS: u16 = 100;

/// Maximum admitted jitter ratio in basis points (five thousand basis points).
pub const MAX_DRIFT_JITTER_BPS: u16 = 5_000;

/// Maximum prior managed setting entries evaluated during unassignment planning.
pub const MAX_PRIOR_MANAGED_SETTINGS: usize = 4096;

/// Bounded drift detection schedule configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriftSchedule {
    /// Polling / evaluation interval in seconds.
    pub interval_seconds: u64,
    /// Deterministic jitter bound in basis points (`100..=5000`).
    pub jitter_bps: u16,
}

impl DriftSchedule {
    /// Validate interval and jitter bounds.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidDriftSchedule`] if either parameter is out of range.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.interval_seconds < MIN_DRIFT_INTERVAL_SECONDS
            || self.interval_seconds > MAX_DRIFT_INTERVAL_SECONDS
        {
            return Err(PolicyError::InvalidDriftSchedule(format!(
                "interval_seconds {} outside {MIN_DRIFT_INTERVAL_SECONDS}..={MAX_DRIFT_INTERVAL_SECONDS}",
                self.interval_seconds
            )));
        }
        if self.jitter_bps < MIN_DRIFT_JITTER_BPS || self.jitter_bps > MAX_DRIFT_JITTER_BPS {
            return Err(PolicyError::InvalidDriftSchedule(format!(
                "jitter_bps {} outside {MIN_DRIFT_JITTER_BPS}..={MAX_DRIFT_JITTER_BPS}",
                self.jitter_bps
            )));
        }
        Ok(())
    }
}

/// Classification of observed endpoint drift against a compiled effective setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum DriftClassification {
    /// Observed state matches effective desired state.
    InSync,
    /// Managed setting exists but its observed value differs from desired state.
    ValueDrifted,
    /// Managed setting is missing on the endpoint.
    MissingManagedObject,
    /// Unowned object exists outside the ownership ledger; retained untouched.
    UnownedRetained,
    /// Competing OS mechanism or external owner detected.
    OwnershipConflict,
    /// Observation could not complete deterministically.
    ObservationUncertain,
}

/// Classify drift between an expected effective value digest and an observed endpoint state.
#[must_use]
pub fn classify_setting_drift(
    desired_digest: &Sha256Digest,
    observed_digest: Option<&Sha256Digest>,
    observation_complete: bool,
    competing_owner_present: bool,
) -> DriftClassification {
    if !observation_complete {
        return DriftClassification::ObservationUncertain;
    }
    if competing_owner_present {
        return DriftClassification::OwnershipConflict;
    }
    match observed_digest {
        None => DriftClassification::MissingManagedObject,
        Some(obs) if obs == desired_digest => DriftClassification::InSync,
        Some(_) => DriftClassification::ValueDrifted,
    }
}

/// Explicit pre-existing authorization required to compile mutations under
/// [`PolicyLifecycleMode::AutoCorrect`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoCorrectAuthorization {
    /// Canonical authorization record identifier.
    pub authorization_id: String,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Authorizing human or governance principal.
    pub authorized_by: PrincipalId,
    /// Scope node for which auto-correction is authorized (must be an ancestor of or equal to target).
    pub scope_id: String,
    /// Highest lifecycle mode admitted by this authorization.
    pub max_mode: PolicyLifecycleMode,
}

/// Previously managed setting record used to compute unassignment steps (`remove-on-unassign` vs
/// `persist`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorManagedSetting {
    /// Canonical setting key.
    pub setting_key: String,
    /// Resource identifier bound to the prior setting.
    pub resource_id: String,
    /// Owner identifier that originally managed the setting.
    pub owner: String,
    /// Declared unassign behavior from the previous revision.
    pub unassign_behavior: UnassignBehavior,
    /// Must be `true` (backed by an authenticated ownership ledger) for any revert step to be emitted.
    pub owned_in_ledger: bool,
}

/// Diagnostic outcome for a setting that was previously managed but is no longer assigned.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnassignDiagnostic {
    /// Setting declared `remove-on-unassign` and was actively owned in the ledger; revert step emitted.
    RevertPlanned {
        /// Canonical setting key.
        setting_key: String,
        /// Target resource identifier.
        resource_id: String,
        /// Owning root identifier.
        owner: String,
    },
    /// Setting declared `remove-on-unassign` but was NOT actively owned in the ledger; revert blocked.
    SkippedNotOwnedInLedger {
        /// Canonical setting key.
        setting_key: String,
        /// Target resource identifier.
        resource_id: String,
    },
    /// Setting declared `persist`; retained residue recorded explicitly in diagnostics.
    RetainedResidue {
        /// Canonical setting key.
        setting_key: String,
        /// Target resource identifier.
        resource_id: String,
        /// Owning root identifier.
        owner: String,
    },
}

/// Request envelope passed to [`compile_policy_plan`].
#[derive(Debug, Clone)]
pub struct PolicyCompileRequest<'a> {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Deterministic canonical plan identifier.
    pub plan_id: String,
    /// Target leaf scope identifier (e.g. device or user scope ID in `scope_tree`).
    pub target_scope_id: String,
    /// Requested lifecycle mode for the compiled plan.
    pub requested_mode: PolicyLifecycleMode,
    /// Optional explicit pre-existing authorization required when `requested_mode == AutoCorrect`.
    pub auto_correct_authorization: Option<AutoCorrectAuthorization>,
    /// Validated single-tenant scope tree.
    pub scope_tree: &'a ScopeTree,
    /// Policy assignments to evaluate against `scope_tree`.
    pub assignments: &'a [PolicyAssignment],
    /// Policy revisions indexed by `(policy_id, revision)`.
    pub revisions: &'a BTreeMap<(String, u64), PolicyRevision>,
    /// Pinned inventory schema attribute names permitted in target predicates.
    pub pinned_schema_attributes: &'a BTreeSet<String>,
    /// Observed target inventory facts used for three-valued Kleene predicate evaluation.
    pub target_facts: &'a BTreeMap<String, AttributeValue>,
    /// Validated partial orders indexed by canonical `partial_order_id` for `most-restrictive`.
    pub partial_orders: &'a BTreeMap<String, PartialOrder>,
    /// Previously managed settings on this target for explicit unassignment planning.
    pub prior_managed_settings: &'a [PriorManagedSetting],
    /// Drift detection schedule bounds.
    pub drift_schedule: DriftSchedule,
}

/// Full merge provenance and effective value for a single compiled policy setting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledSetting {
    /// Canonical setting key.
    pub setting_key: String,
    /// Declared device or user context.
    pub context: SettingContext,
    /// Target OS configuration mechanism.
    pub mechanism: ResourceMechanism,
    /// Merge operator evaluated by [`munio_kernel::merge`].
    pub merge_operator: MergeOperator,
    /// Effective owner identifier.
    pub owner: String,
    /// Pinned resource identifier.
    pub resource_id: String,
    /// Prediction fidelity from the pinned resource schema.
    pub prediction_fidelity: PredictionFidelity,
    /// Whether the pinned resource is assertion-only.
    pub assertion_only: bool,
    /// Effective merged value.
    pub effective_value: PolicyValue,
    /// SHA-256 digest of the canonical MCJ-1 encoding of `effective_value`.
    pub effective_value_digest: Sha256Digest,
    /// Precedence keys of winning active contributions.
    pub winning_keys: Vec<PrecedenceKey<String>>,
    /// Eliminated contributions with exact reasons.
    pub eliminated: Vec<EliminatedContribution<String>>,
    /// Compliance control mappings aggregated from winning contributions.
    pub compliance_mappings: BTreeSet<String>,
}

/// Complete deterministic output of [`compile_policy_plan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledPolicyBundle {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Target scope identifier.
    pub target_scope_id: String,
    /// Lifecycle mode enforced during compilation.
    pub lifecycle_mode: PolicyLifecycleMode,
    /// Validated drift schedule.
    pub drift_schedule: DriftSchedule,
    /// Scope and predicate resolution trace.
    pub scope_resolution: ScopeResolution,
    /// Effective merged settings keyed by canonical setting key.
    pub effective_settings: BTreeMap<String, CompiledSetting>,
    /// Unassignment diagnostics for settings removed since prior convergence.
    pub unassign_diagnostics: Vec<UnassignDiagnostic>,
    /// Kernel-normalized canonical [`CompiledPlan`].
    pub compiled_plan: CompiledPlan,
    /// SHA-256 digest of [`CompiledPlan::canonical_bytes`].
    pub plan_digest: Sha256Digest,
}

impl CompiledPolicyBundle {
    /// Produce a deterministic human- and machine-readable explain summary of winning and
    /// eliminated contributions per setting.
    #[must_use]
    pub fn explain_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for (key, setting) in &self.effective_settings {
            let winners: Vec<String> = setting
                .winning_keys
                .iter()
                .map(|k| format!("{}:{}:{}", k.scope_depth, k.link_order, k.assignment_id))
                .collect();
            lines.push(format!(
                "setting={key} op={} mechanism={} owner={} winners=[{}] eliminated={}",
                setting.merge_operator.as_str(),
                setting.mechanism.as_str(),
                setting.owner,
                winners.join(","),
                setting.eliminated.len()
            ));
        }
        lines
    }
}

/// Enforce device security restriction dominance over a user entitlement decision.
#[must_use]
pub const fn evaluate_user_entitlement_against_device(
    device_restriction: EffectDecision,
    user_entitlement: EffectDecision,
) -> EffectDecision {
    match device_restriction {
        EffectDecision::Allow => user_entitlement,
        _ => EffectDecision::Deny,
    }
}

struct CollectedContribution<'a> {
    precedence: PrecedenceKey<String>,
    enforced: bool,
    setting: &'a PolicySetting,
    schema_digest: Sha256Digest,
    assertion_only: bool,
    prediction_fidelity: PredictionFidelity,
}

/// Deterministically compile resolved policy assignments into a kernel-normalized
/// [`CompiledPolicyBundle`].
///
/// # Errors
///
/// Fails closed on cross-tenant references, missing/invalid revisions, unauthorized `AutoCorrect`,
/// OS mechanism ownership conflicts (Windows GP vs MDM, competing macOS profile payload owners,
/// incompatible mechanisms/operators), merge errors (conflicting enforced values, competing
/// exclusive roots, incomparable partial-order values), or kernel plan normalization errors.
pub fn compile_policy_plan(
    req: &PolicyCompileRequest<'_>,
) -> Result<CompiledPolicyBundle, PolicyError> {
    if req.tenant_id.is_nil() {
        return Err(PolicyError::InvalidIdentifier {
            field: "tenant_id",
            value: req.tenant_id.as_str().to_owned(),
        });
    }
    if req.scope_tree.tenant_id() != &req.tenant_id {
        return Err(PolicyError::CrossTenantViolation);
    }
    if !is_canonical_identifier(&req.plan_id) {
        return Err(PolicyError::InvalidIdentifier {
            field: "plan_id",
            value: req.plan_id.clone(),
        });
    }
    req.drift_schedule.validate()?;

    let scope_resolution = req.scope_tree.resolve_assignments(
        &req.target_scope_id,
        req.assignments,
        req.pinned_schema_attributes,
        req.target_facts,
    )?;

    // Enforce AutoCorrect explicit pre-existing authorization before emitting any mutating actions.
    if req.requested_mode == PolicyLifecycleMode::AutoCorrect {
        let Some(auth) = &req.auto_correct_authorization else {
            return Err(PolicyError::AutoCorrectNotAuthorized);
        };
        if auth.tenant_id != req.tenant_id {
            return Err(PolicyError::CrossTenantViolation);
        }
        if !is_canonical_identifier(&auth.authorization_id) {
            return Err(PolicyError::InvalidIdentifier {
                field: "auto_correct_authorization.authorization_id",
                value: auth.authorization_id.clone(),
            });
        }
        let scope_on_ancestor_path = scope_resolution
            .ancestor_path
            .iter()
            .any(|a| a.scope_id == auth.scope_id);
        if auth.max_mode != PolicyLifecycleMode::AutoCorrect || !scope_on_ancestor_path {
            return Err(PolicyError::AutoCorrectNotAuthorized);
        }
    }

    // Collect contributions per setting key across all matched assignments.
    let mut grouped: BTreeMap<String, Vec<CollectedContribution<'_>>> = BTreeMap::new();
    for matched in &scope_resolution.matched {
        let rev_key = (matched.policy_id.clone(), matched.policy_revision);
        let revision = req.revisions.get(&rev_key).ok_or_else(|| {
            PolicyError::InvalidDocument(format!(
                "assignment `{}` references missing revision `{}@{}`",
                matched.precedence.assignment_id, matched.policy_id, matched.policy_revision
            ))
        })?;
        if revision.tenant_id != req.tenant_id {
            return Err(PolicyError::CrossTenantViolation);
        }
        if revision.policy_id != matched.policy_id || revision.revision != matched.policy_revision {
            return Err(PolicyError::InvalidDocument(format!(
                "revision map entry `{}@{}` does not match revision body `{}@{}`",
                matched.policy_id, matched.policy_revision, revision.policy_id, revision.revision
            )));
        }
        revision.validate()?;

        for (setting_key, setting) in &revision.settings {
            let pin = revision
                .resource_pins
                .get(&setting.resource_id)
                .ok_or_else(|| PolicyError::UnpinnedResourceSchema(setting.resource_id.clone()))?;
            grouped
                .entry(setting_key.clone())
                .or_default()
                .push(CollectedContribution {
                    precedence: matched.precedence.clone(),
                    enforced: matched.enforced,
                    setting,
                    schema_digest: pin.schema_digest,
                    assertion_only: pin.assertion_only,
                    prediction_fidelity: pin.prediction_fidelity,
                });
        }
    }

    let mut effective_settings = BTreeMap::new();
    for (setting_key, contribs) in grouped {
        let compiled = merge_setting_group(
            &setting_key,
            &contribs,
            scope_resolution.block_inheritance_depth,
            req.partial_orders,
        )?;
        effective_settings.insert(setting_key, compiled);
    }

    // Handle unassignment for previously managed settings absent from current effective settings.
    if req.prior_managed_settings.len() > MAX_PRIOR_MANAGED_SETTINGS {
        return Err(PolicyError::BoundExceeded {
            collection: "prior_managed_settings",
            max: MAX_PRIOR_MANAGED_SETTINGS,
            found: req.prior_managed_settings.len(),
        });
    }
    let mut unassign_diagnostics = Vec::new();
    let mut revert_actions: Vec<PlanAction> = Vec::new();
    let mut prior_sorted: Vec<&PriorManagedSetting> = req.prior_managed_settings.iter().collect();
    prior_sorted.sort_by(|a, b| a.setting_key.cmp(&b.setting_key));

    let mut seen_prior_keys = BTreeSet::new();
    for prior in prior_sorted {
        if !is_canonical_identifier(&prior.setting_key) {
            return Err(PolicyError::InvalidIdentifier {
                field: "prior.setting_key",
                value: prior.setting_key.clone(),
            });
        }
        if !is_canonical_identifier(&prior.resource_id) {
            return Err(PolicyError::InvalidIdentifier {
                field: "prior.resource_id",
                value: prior.resource_id.clone(),
            });
        }
        if !is_canonical_identifier(&prior.owner) {
            return Err(PolicyError::InvalidIdentifier {
                field: "prior.owner",
                value: prior.owner.clone(),
            });
        }
        if !seen_prior_keys.insert(prior.setting_key.as_str()) {
            return Err(PolicyError::InvalidDocument(format!(
                "duplicate prior managed setting `{}`",
                prior.setting_key
            )));
        }
        if effective_settings.contains_key(&prior.setting_key) {
            continue;
        }
        match prior.unassign_behavior {
            UnassignBehavior::Persist => {
                unassign_diagnostics.push(UnassignDiagnostic::RetainedResidue {
                    setting_key: prior.setting_key.clone(),
                    resource_id: prior.resource_id.clone(),
                    owner: prior.owner.clone(),
                });
            }
            UnassignBehavior::RemoveOnUnassign => {
                if !prior.owned_in_ledger {
                    unassign_diagnostics.push(UnassignDiagnostic::SkippedNotOwnedInLedger {
                        setting_key: prior.setting_key.clone(),
                        resource_id: prior.resource_id.clone(),
                    });
                } else {
                    unassign_diagnostics.push(UnassignDiagnostic::RevertPlanned {
                        setting_key: prior.setting_key.clone(),
                        resource_id: prior.resource_id.clone(),
                        owner: prior.owner.clone(),
                    });
                    let kind = match req.requested_mode {
                        PolicyLifecycleMode::MonitorOnly => ActionKind::Verify,
                        PolicyLifecycleMode::AuditStage => ActionKind::Observe,
                        PolicyLifecycleMode::AutoCorrect => ActionKind::Converge,
                    };
                    let mut extra = BTreeMap::new();
                    extra.insert(
                        "policy_operation".to_owned(),
                        JsonValue::String("revert-owned".to_owned()),
                    );
                    extra.insert("owner".to_owned(), JsonValue::String(prior.owner.clone()));
                    extra.insert(
                        "resource_id".to_owned(),
                        JsonValue::String(prior.resource_id.clone()),
                    );
                    revert_actions.push(PlanAction {
                        action_id: format!("revert.{}", prior.setting_key),
                        target: prior.setting_key.clone(),
                        kind,
                        priority: 200,
                        extra_fields: extra,
                    });
                }
            }
        }
    }

    // Build canonical PlanSnapshot actions from effective settings and revert actions.
    let mut actions = Vec::with_capacity(effective_settings.len() + revert_actions.len());
    for (setting_key, compiled) in &effective_settings {
        let kind = match req.requested_mode {
            PolicyLifecycleMode::MonitorOnly => ActionKind::Verify,
            PolicyLifecycleMode::AuditStage => ActionKind::Observe,
            PolicyLifecycleMode::AutoCorrect => {
                if compiled.assertion_only {
                    ActionKind::Verify
                } else {
                    ActionKind::Converge
                }
            }
        };
        let mut extra = BTreeMap::new();
        extra.insert(
            "policy_operation".to_owned(),
            JsonValue::String("apply-setting".to_owned()),
        );
        extra.insert(
            "mechanism".to_owned(),
            JsonValue::String(compiled.mechanism.as_str().to_owned()),
        );
        extra.insert(
            "merge_operator".to_owned(),
            JsonValue::String(compiled.merge_operator.as_str().to_owned()),
        );
        extra.insert(
            "context".to_owned(),
            JsonValue::String(compiled.context.as_str().to_owned()),
        );
        extra.insert(
            "owner".to_owned(),
            JsonValue::String(compiled.owner.clone()),
        );
        extra.insert(
            "resource_id".to_owned(),
            JsonValue::String(compiled.resource_id.clone()),
        );
        extra.insert(
            "prediction_fidelity".to_owned(),
            JsonValue::String(compiled.prediction_fidelity.as_str().to_owned()),
        );
        extra.insert(
            "effective_value_digest".to_owned(),
            JsonValue::String(compiled.effective_value_digest.to_hex()),
        );
        actions.push(PlanAction {
            action_id: format!("setting.{setting_key}"),
            target: setting_key.clone(),
            kind,
            priority: 100,
            extra_fields: extra,
        });
    }
    actions.extend(revert_actions);

    if actions.is_empty() {
        return Err(PolicyError::InvalidDocument(
            "no effective policy actions matched target scope".to_owned(),
        ));
    }

    let mut plan_extra = BTreeMap::new();
    plan_extra.insert(
        "target_scope_id".to_owned(),
        JsonValue::String(req.target_scope_id.clone()),
    );
    plan_extra.insert(
        "lifecycle_mode".to_owned(),
        JsonValue::String(req.requested_mode.as_str().to_owned()),
    );
    plan_extra.insert(
        "drift_interval_seconds".to_owned(),
        JsonValue::String(req.drift_schedule.interval_seconds.to_string()),
    );
    plan_extra.insert(
        "drift_jitter_bps".to_owned(),
        JsonValue::Int(i64::from(req.drift_schedule.jitter_bps)),
    );

    let snapshot = PlanSnapshot {
        schema_version: PLAN_SCHEMA_VERSION,
        tenant_id: req.tenant_id.clone(),
        plan_id: req.plan_id.clone(),
        actions,
        extra_fields: plan_extra,
    };

    let compiled_plan = compile_plan(snapshot).map_err(PolicyError::Kernel)?;
    let plan_digest = sha256(compiled_plan.canonical_bytes());

    Ok(CompiledPolicyBundle {
        tenant_id: req.tenant_id.clone(),
        target_scope_id: req.target_scope_id.clone(),
        lifecycle_mode: req.requested_mode,
        drift_schedule: req.drift_schedule,
        scope_resolution,
        effective_settings,
        unassign_diagnostics,
        compiled_plan,
        plan_digest,
    })
}

fn merge_setting_group(
    setting_key: &str,
    contribs: &[CollectedContribution<'_>],
    block_depth: Option<u32>,
    partial_orders: &BTreeMap<String, PartialOrder>,
) -> Result<CompiledSetting, PolicyError> {
    let Some(first) = contribs.first() else {
        return Err(PolicyError::InvalidDocument(format!(
            "setting `{setting_key}` has no contributions"
        )));
    };

    let expected_context = first.setting.context;
    let expected_operator = first.setting.merge_operator;
    let expected_mechanism = first.setting.mechanism;
    let expected_resource_id = first.setting.resource_id.as_str();

    // Enforce mechanism coexistence and homogeneous operator/context across assignments.
    for item in contribs.iter().skip(1) {
        if item.setting.merge_operator != expected_operator {
            return Err(PolicyError::MechanismOwnershipConflict {
                setting_key: setting_key.to_owned(),
                reason: format!(
                    "conflicting merge operators `{}` and `{}`",
                    expected_operator.as_str(),
                    item.setting.merge_operator.as_str()
                ),
            });
        }
        if item.setting.mechanism != expected_mechanism {
            return Err(PolicyError::MechanismOwnershipConflict {
                setting_key: setting_key.to_owned(),
                reason: describe_mechanism_conflict(expected_mechanism, item.setting.mechanism),
            });
        }
        if item.setting.resource_id != expected_resource_id {
            return Err(PolicyError::MechanismOwnershipConflict {
                setting_key: setting_key.to_owned(),
                reason: format!(
                    "conflicting resource schemas `{expected_resource_id}` and `{}`",
                    item.setting.resource_id
                ),
            });
        }
        if item.schema_digest != first.schema_digest
            || item.assertion_only != first.assertion_only
            || item.prediction_fidelity != first.prediction_fidelity
        {
            return Err(PolicyError::MechanismOwnershipConflict {
                setting_key: setting_key.to_owned(),
                reason: format!(
                    "conflicting pinned schema metadata for resource `{expected_resource_id}`"
                ),
            });
        }
        // Exclusive single-owner mechanisms (macOS DDM profiles, atomic PAM/firewall stacks)
        // reject competing owners across assignments.
        if requires_single_mechanism_owner(expected_mechanism)
            && item.setting.owner != first.setting.owner
        {
            return Err(PolicyError::MechanismOwnershipConflict {
                setting_key: setting_key.to_owned(),
                reason: format!(
                    "mechanism `{}` permits a single owner, found `{}` and `{}`",
                    expected_mechanism.as_str(),
                    first.setting.owner,
                    item.setting.owner
                ),
            });
        }
    }

    let mut compliance_mappings = BTreeSet::new();
    let mut effective_owner = first.setting.owner.clone();
    let (effective_value, winning_keys, eliminated) =
        match expected_operator {
            MergeOperator::OrderedLastWriter => {
                let inputs: Vec<Contribution<String, PolicyValue>> = contribs
                    .iter()
                    .map(|c| Contribution {
                        key: c.precedence.clone(),
                        context: c.setting.context,
                        enforced: c.enforced,
                        value: c.setting.value.clone(),
                    })
                    .collect();
                let outcome = ordered_last_writer(&inputs, expected_context, block_depth).map_err(
                    |source| PolicyError::Merge {
                        setting_key: setting_key.to_owned(),
                        source,
                    },
                )?;
                (outcome.effective, outcome.winning_keys, outcome.eliminated)
            }
            MergeOperator::DenyOverrides => {
                let mut inputs = Vec::with_capacity(contribs.len());
                for c in contribs {
                    let PolicyValue::Effect(eff) = c.setting.value else {
                        return Err(PolicyError::InvalidDocument(format!(
                            "setting `{setting_key}` requires effect value for deny-overrides"
                        )));
                    };
                    inputs.push(Contribution {
                        key: c.precedence.clone(),
                        context: c.setting.context,
                        enforced: c.enforced,
                        value: eff,
                    });
                }
                let outcome =
                    deny_overrides(&inputs, expected_context, block_depth).map_err(|source| {
                        PolicyError::Merge {
                            setting_key: setting_key.to_owned(),
                            source,
                        }
                    })?;
                (
                    PolicyValue::Effect(outcome.effective),
                    outcome.winning_keys,
                    outcome.eliminated,
                )
            }
            MergeOperator::Intersection => {
                let mut inputs = Vec::with_capacity(contribs.len());
                for c in contribs {
                    let PolicyValue::StringSet(set) = &c.setting.value else {
                        return Err(PolicyError::InvalidDocument(format!(
                            "setting `{setting_key}` requires string-set value for intersection"
                        )));
                    };
                    inputs.push(Contribution {
                        key: c.precedence.clone(),
                        context: c.setting.context,
                        enforced: c.enforced,
                        value: set.clone(),
                    });
                }
                let outcome =
                    intersection(&inputs, expected_context, block_depth).map_err(|source| {
                        PolicyError::Merge {
                            setting_key: setting_key.to_owned(),
                            source,
                        }
                    })?;
                (
                    PolicyValue::StringSet(outcome.effective),
                    outcome.winning_keys,
                    outcome.eliminated,
                )
            }
            MergeOperator::Union => {
                let mut inputs = Vec::with_capacity(contribs.len());
                for c in contribs {
                    let PolicyValue::StringSet(set) = &c.setting.value else {
                        return Err(PolicyError::InvalidDocument(format!(
                            "setting `{setting_key}` requires string-set value for union"
                        )));
                    };
                    inputs.push(Contribution {
                        key: c.precedence.clone(),
                        context: c.setting.context,
                        enforced: c.enforced,
                        value: set.clone(),
                    });
                }
                let outcome = union(&inputs, expected_context, block_depth).map_err(|source| {
                    PolicyError::Merge {
                        setting_key: setting_key.to_owned(),
                        source,
                    }
                })?;
                (
                    PolicyValue::StringSet(outcome.effective),
                    outcome.winning_keys,
                    outcome.eliminated,
                )
            }
            MergeOperator::FirstRootExclusive => {
                let inputs: Vec<ExclusiveRootContribution<String, String, PolicyValue>> = contribs
                    .iter()
                    .map(|c| ExclusiveRootContribution {
                        key: c.precedence.clone(),
                        context: c.setting.context,
                        enforced: c.enforced,
                        root_owner: c.setting.owner.clone(),
                        value: c.setting.value.clone(),
                    })
                    .collect();
                let outcome = first_root_exclusive(&inputs, expected_context, block_depth)
                    .map_err(|source| PolicyError::Merge {
                        setting_key: setting_key.to_owned(),
                        source,
                    })?;
                effective_owner = outcome.root_owner;
                (outcome.effective, outcome.winning_keys, outcome.eliminated)
            }
            MergeOperator::MostRestrictive => {
                let PolicyValue::OrderedRank {
                    partial_order_id, ..
                } = &first.setting.value
                else {
                    return Err(PolicyError::InvalidDocument(format!(
                        "setting `{setting_key}` requires ordered-rank value for most-restrictive"
                    )));
                };
                let order = partial_orders
                    .get(partial_order_id)
                    .ok_or_else(|| PolicyError::UnknownPartialOrder(partial_order_id.clone()))?;
                let mut inputs = Vec::with_capacity(contribs.len());
                for c in contribs {
                    let PolicyValue::OrderedRank {
                        partial_order_id: cid,
                        rank,
                    } = &c.setting.value
                    else {
                        return Err(PolicyError::InvalidDocument(format!(
                            "setting `{setting_key}` requires ordered-rank value"
                        )));
                    };
                    if cid != partial_order_id {
                        return Err(PolicyError::MechanismOwnershipConflict {
                            setting_key: setting_key.to_owned(),
                            reason: format!(
                                "conflicting partial orders `{partial_order_id}` and `{cid}`"
                            ),
                        });
                    }
                    inputs.push(Contribution {
                        key: c.precedence.clone(),
                        context: c.setting.context,
                        enforced: c.enforced,
                        value: *rank,
                    });
                }
                let outcome = most_restrictive(&inputs, expected_context, block_depth, order)
                    .map_err(|source| PolicyError::Merge {
                        setting_key: setting_key.to_owned(),
                        source,
                    })?;
                (
                    PolicyValue::OrderedRank {
                        partial_order_id: partial_order_id.clone(),
                        rank: outcome.effective,
                    },
                    outcome.winning_keys,
                    outcome.eliminated,
                )
            }
            _ => {
                return Err(PolicyError::InvalidDocument(format!(
                    "unsupported merge operator for setting `{setting_key}`"
                )));
            }
        };

    for win_key in &winning_keys {
        if let Some(found) = contribs.iter().find(|c| &c.precedence == win_key) {
            effective_owner = found.setting.owner.clone();
            for m in &found.setting.compliance_mappings {
                compliance_mappings.insert(m.clone());
            }
        }
    }

    let canonical_val = effective_value
        .to_json_value()
        .to_canonical_string()
        .map_err(PolicyError::Mcj1)?;
    let effective_value_digest = sha256(canonical_val.as_bytes());

    Ok(CompiledSetting {
        setting_key: setting_key.to_owned(),
        context: expected_context,
        mechanism: expected_mechanism,
        merge_operator: expected_operator,
        owner: effective_owner,
        resource_id: expected_resource_id.to_owned(),
        prediction_fidelity: first.prediction_fidelity,
        assertion_only: first.assertion_only,
        effective_value,
        effective_value_digest,
        winning_keys,
        eliminated,
        compliance_mappings,
    })
}

const fn requires_single_mechanism_owner(mechanism: ResourceMechanism) -> bool {
    matches!(
        mechanism,
        ResourceMechanism::MacOsProfileDdm
            | ResourceMechanism::LinuxPamStack
            | ResourceMechanism::LinuxFirewallAtomic
    )
}

fn describe_mechanism_conflict(a: ResourceMechanism, b: ResourceMechanism) -> String {
    let is_win_gp_vs_mdm = matches!(
        (a, b),
        (
            ResourceMechanism::WindowsRegistryAdmx | ResourceMechanism::WindowsSecurityPolicy,
            ResourceMechanism::WindowsPolicyCsp
        ) | (
            ResourceMechanism::WindowsPolicyCsp,
            ResourceMechanism::WindowsRegistryAdmx | ResourceMechanism::WindowsSecurityPolicy
        )
    );
    if is_win_gp_vs_mdm {
        format!(
            "windows GP (`{}`) and MDM/CSP (`{}`) cannot both claim ownership of the same setting",
            a.as_str(),
            b.as_str()
        )
    } else {
        format!(
            "competing OS mechanisms `{}` and `{}` cannot share the same setting key",
            a.as_str(),
            b.as_str()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::document::{POLICY_CONTRACT_VERSION, PolicyLayer, ResourceSchemaPin};
    use crate::scope::{ScopeKind, ScopeNode};

    fn tenant_a() -> TenantId {
        match TenantId::parse("11111111-1111-4111-8111-111111111111") {
            Ok(id) => id,
            Err(err) => {
                assert!(err.to_string().is_empty(), "valid UUID must parse");
                TenantId::nil()
            }
        }
    }

    fn principal_admin() -> Result<PrincipalId, Box<dyn std::error::Error>> {
        Ok(PrincipalId::parse("sec-officer")?)
    }

    fn sample_tree() -> Result<ScopeTree, Box<dyn std::error::Error>> {
        let tid = tenant_a();
        Ok(ScopeTree::new(
            tid.clone(),
            vec![
                ScopeNode {
                    scope_id: "tenant-root".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Tenant,
                    parent_id: None,
                    block_inheritance: false,
                },
                ScopeNode {
                    scope_id: "site-hospital".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Site,
                    parent_id: Some("tenant-root".to_owned()),
                    block_inheritance: true,
                },
                ScopeNode {
                    scope_id: "dev-01".to_owned(),
                    tenant_id: tid,
                    kind: ScopeKind::Device,
                    parent_id: Some("site-hospital".to_owned()),
                    block_inheritance: false,
                },
            ],
        )?)
    }

    fn make_pin(resource_id: &str) -> ResourceSchemaPin {
        ResourceSchemaPin {
            resource_id: resource_id.to_owned(),
            schema_version: "1.0.0".to_owned(),
            schema_digest: sha256(resource_id.as_bytes()),
            assertion_only: false,
            supports_delete: true,
            prediction_fidelity: PredictionFidelity::Native,
        }
    }

    fn make_revision(
        policy_id: &str,
        settings: Vec<PolicySetting>,
    ) -> Result<PolicyRevision, Box<dyn std::error::Error>> {
        let mut pins = BTreeMap::new();
        let mut smap = BTreeMap::new();
        for s in settings {
            pins.entry(s.resource_id.clone())
                .or_insert_with(|| make_pin(&s.resource_id));
            smap.insert(s.key.clone(), s);
        }
        Ok(PolicyRevision {
            contract_version: POLICY_CONTRACT_VERSION.to_owned(),
            tenant_id: tenant_a(),
            authority_principal: principal_admin()?,
            policy_id: policy_id.to_owned(),
            revision: 1,
            layer: PolicyLayer::Runtime,
            lifecycle_mode: PolicyLifecycleMode::AuditStage,
            resource_pins: pins,
            settings: smap,
            critical_extensions: BTreeSet::new(),
        })
    }

    #[test]
    fn compiler_enforces_auto_correct_authorization_and_merges_settings()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tree = sample_tree()?;
        let tls_order = PartialOrder::new(&[0b111, 0b110, 0b100])?;
        let mut orders = BTreeMap::new();
        orders.insert("po.tls".to_owned(), tls_order);

        let rev_root = make_revision(
            "pol-root",
            vec![
                PolicySetting {
                    key: "tls.min_version".to_owned(),
                    value: PolicyValue::OrderedRank {
                        partial_order_id: "po.tls".to_owned(),
                        rank: 1,
                    },
                    context: SettingContext::Device,
                    mechanism: ResourceMechanism::LinuxDropIn,
                    merge_operator: MergeOperator::MostRestrictive,
                    owner: "sec-team".to_owned(),
                    unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                    resource_id: "res.linux.tls".to_owned(),
                    compliance_mappings: vec!["anssi.tls.1".to_owned()],
                },
                PolicySetting {
                    key: "usb.storage".to_owned(),
                    value: PolicyValue::Effect(EffectDecision::Deny),
                    context: SettingContext::Device,
                    mechanism: ResourceMechanism::LinuxDropIn,
                    merge_operator: MergeOperator::DenyOverrides,
                    owner: "sec-team".to_owned(),
                    unassign_behavior: UnassignBehavior::Persist,
                    resource_id: "res.linux.usb".to_owned(),
                    compliance_mappings: vec![],
                },
            ],
        )?;
        let rev_site = make_revision(
            "pol-site",
            vec![
                PolicySetting {
                    key: "tls.min_version".to_owned(),
                    value: PolicyValue::OrderedRank {
                        partial_order_id: "po.tls".to_owned(),
                        rank: 0,
                    },
                    context: SettingContext::Device,
                    mechanism: ResourceMechanism::LinuxDropIn,
                    merge_operator: MergeOperator::MostRestrictive,
                    owner: "site-team".to_owned(),
                    unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                    resource_id: "res.linux.tls".to_owned(),
                    compliance_mappings: vec!["hds.tls.strict".to_owned()],
                },
                PolicySetting {
                    key: "usb.storage".to_owned(),
                    value: PolicyValue::Effect(EffectDecision::Allow),
                    context: SettingContext::Device,
                    mechanism: ResourceMechanism::LinuxDropIn,
                    merge_operator: MergeOperator::DenyOverrides,
                    owner: "site-team".to_owned(),
                    unassign_behavior: UnassignBehavior::Persist,
                    resource_id: "res.linux.usb".to_owned(),
                    compliance_mappings: vec![],
                },
            ],
        )?;

        let mut revisions = BTreeMap::new();
        revisions.insert(("pol-root".to_owned(), 1), rev_root);
        revisions.insert(("pol-site".to_owned(), 1), rev_site);

        let assignments = vec![
            PolicyAssignment {
                assignment_id: "asg-root".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "tenant-root".to_owned(),
                link_order: 1,
                enforced: true,
                policy_id: "pol-root".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
            PolicyAssignment {
                assignment_id: "asg-site".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                link_order: 1,
                enforced: true,
                policy_id: "pol-site".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
        ];

        let prior = vec![
            PriorManagedSetting {
                setting_key: "old.owned.setting".to_owned(),
                resource_id: "res.linux.old".to_owned(),
                owner: "sec-team".to_owned(),
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                owned_in_ledger: true,
            },
            PriorManagedSetting {
                setting_key: "old.unowned.setting".to_owned(),
                resource_id: "res.linux.old".to_owned(),
                owner: "sec-team".to_owned(),
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                owned_in_ledger: false,
            },
            PriorManagedSetting {
                setting_key: "old.persist.setting".to_owned(),
                resource_id: "res.linux.old".to_owned(),
                owner: "sec-team".to_owned(),
                unassign_behavior: UnassignBehavior::Persist,
                owned_in_ledger: true,
            },
        ];

        let schema = BTreeSet::new();
        let facts = BTreeMap::new();
        let schedule = DriftSchedule {
            interval_seconds: 900,
            jitter_bps: 1000,
        };

        // AutoCorrect without explicit authorization fails closed.
        let req_unauth = PolicyCompileRequest {
            tenant_id: tid.clone(),
            plan_id: "plan-01".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::AutoCorrect,
            auto_correct_authorization: None,
            scope_tree: &tree,
            assignments: &assignments,
            revisions: &revisions,
            pinned_schema_attributes: &schema,
            target_facts: &facts,
            partial_orders: &orders,
            prior_managed_settings: &prior,
            drift_schedule: schedule,
        };
        assert_eq!(
            compile_policy_plan(&req_unauth),
            Err(PolicyError::AutoCorrectNotAuthorized)
        );

        // With explicit pre-existing authorization on ancestor scope, AutoCorrect succeeds.
        let req_auth = PolicyCompileRequest {
            auto_correct_authorization: Some(AutoCorrectAuthorization {
                authorization_id: "auth-clinical-01".to_owned(),
                tenant_id: tid,
                authorized_by: principal_admin()?,
                scope_id: "site-hospital".to_owned(),
                max_mode: PolicyLifecycleMode::AutoCorrect,
            }),
            ..req_unauth
        };
        let bundle = compile_policy_plan(&req_auth)?;

        // MostRestrictive picks rank 0 (most restrictive).
        assert_eq!(
            bundle
                .effective_settings
                .get("tls.min_version")
                .map(|s| &s.effective_value),
            Some(&PolicyValue::OrderedRank {
                partial_order_id: "po.tls".to_owned(),
                rank: 0,
            })
        );
        // DenyOverrides picks Deny even though site allowed.
        assert_eq!(
            bundle
                .effective_settings
                .get("usb.storage")
                .map(|s| &s.effective_value),
            Some(&PolicyValue::Effect(EffectDecision::Deny))
        );
        assert_eq!(bundle.unassign_diagnostics.len(), 3);
        assert_eq!(bundle.compiled_plan.snapshot().actions.len(), 3);
        assert_eq!(bundle.explain_lines().len(), 2);
        Ok(())
    }

    #[test]
    fn compiler_rejects_windows_gp_vs_mdm_conflict() -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tree = sample_tree()?;
        let rev_gp = make_revision(
            "pol-gp",
            vec![PolicySetting {
                key: "bitlocker.enforce".to_owned(),
                value: PolicyValue::Bool(true),
                context: SettingContext::Device,
                mechanism: ResourceMechanism::WindowsRegistryAdmx,
                merge_operator: MergeOperator::OrderedLastWriter,
                owner: "win-gp".to_owned(),
                unassign_behavior: UnassignBehavior::Persist,
                resource_id: "res.win.bitlocker".to_owned(),
                compliance_mappings: vec![],
            }],
        )?;
        let rev_mdm = make_revision(
            "pol-mdm",
            vec![PolicySetting {
                key: "bitlocker.enforce".to_owned(),
                value: PolicyValue::Bool(true),
                context: SettingContext::Device,
                mechanism: ResourceMechanism::WindowsPolicyCsp,
                merge_operator: MergeOperator::OrderedLastWriter,
                owner: "win-mdm".to_owned(),
                unassign_behavior: UnassignBehavior::Persist,
                resource_id: "res.win.bitlocker".to_owned(),
                compliance_mappings: vec![],
            }],
        )?;
        let mut revisions = BTreeMap::new();
        revisions.insert(("pol-gp".to_owned(), 1), rev_gp);
        revisions.insert(("pol-mdm".to_owned(), 1), rev_mdm);

        let assignments = vec![
            PolicyAssignment {
                assignment_id: "asg-gp".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "tenant-root".to_owned(),
                link_order: 1,
                enforced: true,
                policy_id: "pol-gp".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
            PolicyAssignment {
                assignment_id: "asg-mdm".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                link_order: 1,
                enforced: true,
                policy_id: "pol-mdm".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
        ];

        let req = PolicyCompileRequest {
            tenant_id: tid,
            plan_id: "plan-conflict".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::MonitorOnly,
            auto_correct_authorization: None,
            scope_tree: &tree,
            assignments: &assignments,
            revisions: &revisions,
            pinned_schema_attributes: &BTreeSet::new(),
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &[],
            drift_schedule: DriftSchedule {
                interval_seconds: 600,
                jitter_bps: 500,
            },
        };
        let err = compile_policy_plan(&req);
        assert!(matches!(
            err,
            Err(PolicyError::MechanismOwnershipConflict { .. })
        ));
        Ok(())
    }

    #[test]
    fn drift_classification_and_device_restriction_helpers() {
        let d1 = sha256(b"desired");
        let d2 = sha256(b"drifted");
        assert_eq!(
            classify_setting_drift(&d1, Some(&d1), true, false),
            DriftClassification::InSync
        );
        assert_eq!(
            classify_setting_drift(&d1, Some(&d2), true, false),
            DriftClassification::ValueDrifted
        );
        assert_eq!(
            classify_setting_drift(&d1, None, true, false),
            DriftClassification::MissingManagedObject
        );
        assert_eq!(
            classify_setting_drift(&d1, Some(&d1), false, false),
            DriftClassification::ObservationUncertain
        );
        assert_eq!(
            classify_setting_drift(&d1, Some(&d1), true, true),
            DriftClassification::OwnershipConflict
        );
        assert_eq!(
            evaluate_user_entitlement_against_device(EffectDecision::Deny, EffectDecision::Allow),
            EffectDecision::Deny
        );
    }

    #[test]
    fn compiler_rejects_mismatched_revision_key_conflicting_schema_and_tracks_winning_owner()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tree = sample_tree()?;
        let schedule = DriftSchedule {
            interval_seconds: 900,
            jitter_bps: 500,
        };

        // 1) Revision map key does not match revision's embedded policy_id/revision.
        let mismatched_rev = make_revision(
            "pol-actual",
            vec![PolicySetting {
                key: "audit.enabled".to_owned(),
                value: PolicyValue::Bool(true),
                context: SettingContext::Device,
                mechanism: ResourceMechanism::LinuxDropIn,
                merge_operator: MergeOperator::OrderedLastWriter,
                owner: "sec-team".to_owned(),
                unassign_behavior: UnassignBehavior::Persist,
                resource_id: "res.linux.audit".to_owned(),
                compliance_mappings: vec![],
            }],
        )?;
        let mut bad_revs = BTreeMap::new();
        bad_revs.insert(("pol-expected".to_owned(), 1), mismatched_rev);
        let bad_asg = vec![PolicyAssignment {
            assignment_id: "asg-1".to_owned(),
            tenant_id: tid.clone(),
            scope_id: "tenant-root".to_owned(),
            link_order: 1,
            enforced: true,
            policy_id: "pol-expected".to_owned(),
            policy_revision: 1,
            target_predicate: None,
        }];
        let bad_req = PolicyCompileRequest {
            tenant_id: tid.clone(),
            plan_id: "plan-mismatch".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::MonitorOnly,
            auto_correct_authorization: None,
            scope_tree: &tree,
            assignments: &bad_asg,
            revisions: &bad_revs,
            pinned_schema_attributes: &BTreeSet::new(),
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &[],
            drift_schedule: schedule,
        };
        assert!(matches!(
            compile_policy_plan(&bad_req),
            Err(PolicyError::InvalidDocument(_))
        ));

        // 2) Conflicting schema_digest across two policies sharing a resource_id is rejected.
        let rev_a = make_revision(
            "pol-a",
            vec![PolicySetting {
                key: "sysctl.kptr".to_owned(),
                value: PolicyValue::Int(1),
                context: SettingContext::Device,
                mechanism: ResourceMechanism::LinuxDropIn,
                merge_operator: MergeOperator::OrderedLastWriter,
                owner: "root-team".to_owned(),
                unassign_behavior: UnassignBehavior::Persist,
                resource_id: "res.linux.sysctl".to_owned(),
                compliance_mappings: vec![],
            }],
        )?;
        let mut rev_b = make_revision(
            "pol-b",
            vec![PolicySetting {
                key: "sysctl.kptr".to_owned(),
                value: PolicyValue::Int(2),
                context: SettingContext::Device,
                mechanism: ResourceMechanism::LinuxDropIn,
                merge_operator: MergeOperator::OrderedLastWriter,
                owner: "site-team".to_owned(),
                unassign_behavior: UnassignBehavior::Persist,
                resource_id: "res.linux.sysctl".to_owned(),
                compliance_mappings: vec![],
            }],
        )?;
        if let Some(pin) = rev_b.resource_pins.get_mut("res.linux.sysctl") {
            pin.schema_digest = sha256(b"divergent-schema-digest");
        }
        let mut revs_schema = BTreeMap::new();
        revs_schema.insert(("pol-a".to_owned(), 1), rev_a.clone());
        revs_schema.insert(("pol-b".to_owned(), 1), rev_b);
        let asgs_pair = vec![
            PolicyAssignment {
                assignment_id: "asg-a".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "tenant-root".to_owned(),
                link_order: 1,
                enforced: false,
                policy_id: "pol-a".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
            PolicyAssignment {
                assignment_id: "asg-b".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                link_order: 1,
                enforced: false,
                policy_id: "pol-b".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
        ];
        let req_schema = PolicyCompileRequest {
            tenant_id: tid.clone(),
            plan_id: "plan-schema-conflict".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::MonitorOnly,
            auto_correct_authorization: None,
            scope_tree: &tree,
            assignments: &asgs_pair,
            revisions: &revs_schema,
            pinned_schema_attributes: &BTreeSet::new(),
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &[],
            drift_schedule: schedule,
        };
        assert!(matches!(
            compile_policy_plan(&req_schema),
            Err(PolicyError::MechanismOwnershipConflict { .. })
        ));

        // 3) Duplicate prior_managed_settings and invalid prior.owner are rejected;
        //    winning_keys owner attribution updates from site-hospital when tenant-root is blocked.
        let rev_b_clean = make_revision(
            "pol-b",
            vec![PolicySetting {
                key: "sysctl.kptr".to_owned(),
                value: PolicyValue::Int(2),
                context: SettingContext::Device,
                mechanism: ResourceMechanism::LinuxDropIn,
                merge_operator: MergeOperator::OrderedLastWriter,
                owner: "site-team".to_owned(),
                unassign_behavior: UnassignBehavior::Persist,
                resource_id: "res.linux.sysctl".to_owned(),
                compliance_mappings: vec![],
            }],
        )?;
        let mut revs_ok = BTreeMap::new();
        revs_ok.insert(("pol-a".to_owned(), 1), rev_a);
        revs_ok.insert(("pol-b".to_owned(), 1), rev_b_clean);

        let dup_prior = vec![
            PriorManagedSetting {
                setting_key: "dup.key".to_owned(),
                resource_id: "res.old".to_owned(),
                owner: "sec-team".to_owned(),
                unassign_behavior: UnassignBehavior::Persist,
                owned_in_ledger: false,
            },
            PriorManagedSetting {
                setting_key: "dup.key".to_owned(),
                resource_id: "res.old".to_owned(),
                owner: "sec-team".to_owned(),
                unassign_behavior: UnassignBehavior::Persist,
                owned_in_ledger: false,
            },
        ];
        let req_dup = PolicyCompileRequest {
            tenant_id: tid.clone(),
            plan_id: "plan-dup-prior".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::MonitorOnly,
            auto_correct_authorization: None,
            scope_tree: &tree,
            assignments: &asgs_pair,
            revisions: &revs_ok,
            pinned_schema_attributes: &BTreeSet::new(),
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &dup_prior,
            drift_schedule: schedule,
        };
        assert!(matches!(
            compile_policy_plan(&req_dup),
            Err(PolicyError::InvalidDocument(_))
        ));

        let bad_owner_prior = vec![PriorManagedSetting {
            setting_key: "old.key".to_owned(),
            resource_id: "res.old".to_owned(),
            owner: "BAD OWNER".to_owned(),
            unassign_behavior: UnassignBehavior::Persist,
            owned_in_ledger: false,
        }];
        let req_bad_owner = PolicyCompileRequest {
            prior_managed_settings: &bad_owner_prior,
            ..req_dup
        };
        assert!(matches!(
            compile_policy_plan(&req_bad_owner),
            Err(PolicyError::InvalidIdentifier {
                field: "prior.owner",
                ..
            })
        ));

        // Clean run: tenant-root is non-enforced and site-hospital has block_inheritance=true,
        // so site-team must be the effective_owner (not eliminated root-team).
        let req_win = PolicyCompileRequest {
            tenant_id: tid,
            plan_id: "plan-win-owner".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::MonitorOnly,
            auto_correct_authorization: None,
            scope_tree: &tree,
            assignments: &asgs_pair,
            revisions: &revs_ok,
            pinned_schema_attributes: &BTreeSet::new(),
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &[],
            drift_schedule: schedule,
        };
        let bundle = compile_policy_plan(&req_win)?;
        let compiled = bundle.effective_settings.get("sysctl.kptr");
        assert_eq!(compiled.map(|c| c.owner.as_str()), Some("site-team"));
        assert_eq!(
            compiled.map(|c| &c.effective_value),
            Some(&PolicyValue::Int(2))
        );
        Ok(())
    }

    #[test]
    fn compiler_covers_all_merge_operators_modes_and_fail_closed_error_paths()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tid_b = TenantId::parse("22222222-2222-4222-8222-222222222222")?;
        let tree = sample_tree()?;
        let ok_schedule = DriftSchedule {
            interval_seconds: 900,
            jitter_bps: 500,
        };

        // DriftSchedule bounds
        for bad in [
            DriftSchedule {
                interval_seconds: MIN_DRIFT_INTERVAL_SECONDS - 1,
                jitter_bps: 500,
            },
            DriftSchedule {
                interval_seconds: MAX_DRIFT_INTERVAL_SECONDS + 1,
                jitter_bps: 500,
            },
            DriftSchedule {
                interval_seconds: 900,
                jitter_bps: MIN_DRIFT_JITTER_BPS - 1,
            },
            DriftSchedule {
                interval_seconds: 900,
                jitter_bps: MAX_DRIFT_JITTER_BPS + 1,
            },
        ] {
            assert!(matches!(
                bad.validate(),
                Err(PolicyError::InvalidDriftSchedule(_))
            ));
        }

        // evaluate_user_entitlement_against_device when device allows
        assert_eq!(
            evaluate_user_entitlement_against_device(EffectDecision::Allow, EffectDecision::Allow),
            EffectDecision::Allow
        );
        assert_eq!(
            evaluate_user_entitlement_against_device(EffectDecision::Allow, EffectDecision::Deny),
            EffectDecision::Deny
        );

        // Build revisions covering Intersection, Union, FirstRootExclusive, assertion-only
        let mut rev_1 = make_revision(
            "pol-ops-1",
            vec![
                PolicySetting {
                    key: "tls.ciphers".to_owned(),
                    value: PolicyValue::StringSet(BTreeSet::from([
                        "aes256".to_owned(),
                        "chacha20".to_owned(),
                    ])),
                    context: SettingContext::Device,
                    mechanism: ResourceMechanism::LinuxDropIn,
                    merge_operator: MergeOperator::Intersection,
                    owner: "sec-root".to_owned(),
                    unassign_behavior: UnassignBehavior::Persist,
                    resource_id: "res.tls.ciphers".to_owned(),
                    compliance_mappings: vec!["ctrl.1".to_owned()],
                },
                PolicySetting {
                    key: "audit.rules".to_owned(),
                    value: PolicyValue::StringSet(BTreeSet::from(["execve".to_owned()])),
                    context: SettingContext::Device,
                    mechanism: ResourceMechanism::LinuxDropIn,
                    merge_operator: MergeOperator::Union,
                    owner: "sec-root".to_owned(),
                    unassign_behavior: UnassignBehavior::Persist,
                    resource_id: "res.audit.rules".to_owned(),
                    compliance_mappings: vec![],
                },
                PolicySetting {
                    key: "firewall.profile".to_owned(),
                    value: PolicyValue::Text("strict".to_owned()),
                    context: SettingContext::Device,
                    mechanism: ResourceMechanism::LinuxFirewallAtomic,
                    merge_operator: MergeOperator::FirstRootExclusive,
                    owner: "net-root".to_owned(),
                    unassign_behavior: UnassignBehavior::Persist,
                    resource_id: "res.fw".to_owned(),
                    compliance_mappings: vec![],
                },
                PolicySetting {
                    key: "kernel.probe".to_owned(),
                    value: PolicyValue::Bool(true),
                    context: SettingContext::Device,
                    mechanism: ResourceMechanism::LinuxDropIn,
                    merge_operator: MergeOperator::OrderedLastWriter,
                    owner: "sec-root".to_owned(),
                    unassign_behavior: UnassignBehavior::Persist,
                    resource_id: "res.probe".to_owned(),
                    compliance_mappings: vec![],
                },
            ],
        )?;
        if let Some(pin) = rev_1.resource_pins.get_mut("res.probe") {
            pin.assertion_only = true;
            pin.supports_delete = false;
        }
        let rev_2 = make_revision(
            "pol-ops-2",
            vec![
                PolicySetting {
                    key: "tls.ciphers".to_owned(),
                    value: PolicyValue::StringSet(BTreeSet::from(["aes256".to_owned()])),
                    context: SettingContext::Device,
                    mechanism: ResourceMechanism::LinuxDropIn,
                    merge_operator: MergeOperator::Intersection,
                    owner: "sec-site".to_owned(),
                    unassign_behavior: UnassignBehavior::Persist,
                    resource_id: "res.tls.ciphers".to_owned(),
                    compliance_mappings: vec!["ctrl.2".to_owned()],
                },
                PolicySetting {
                    key: "audit.rules".to_owned(),
                    value: PolicyValue::StringSet(BTreeSet::from(["openat".to_owned()])),
                    context: SettingContext::Device,
                    mechanism: ResourceMechanism::LinuxDropIn,
                    merge_operator: MergeOperator::Union,
                    owner: "sec-site".to_owned(),
                    unassign_behavior: UnassignBehavior::Persist,
                    resource_id: "res.audit.rules".to_owned(),
                    compliance_mappings: vec![],
                },
            ],
        )?;
        let mut revisions = BTreeMap::new();
        revisions.insert(("pol-ops-1".to_owned(), 1), rev_1.clone());
        revisions.insert(("pol-ops-2".to_owned(), 1), rev_2);
        let assignments = vec![
            PolicyAssignment {
                assignment_id: "asg-1".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "tenant-root".to_owned(),
                link_order: 1,
                enforced: true,
                policy_id: "pol-ops-1".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
            PolicyAssignment {
                assignment_id: "asg-2".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                link_order: 1,
                enforced: true,
                policy_id: "pol-ops-2".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
        ];

        let prior_active_and_old = vec![
            PriorManagedSetting {
                setting_key: "tls.ciphers".to_owned(),
                resource_id: "res.tls.ciphers".to_owned(),
                owner: "sec-root".to_owned(),
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                owned_in_ledger: true,
            },
            PriorManagedSetting {
                setting_key: "old.removed".to_owned(),
                resource_id: "res.old".to_owned(),
                owner: "sec-root".to_owned(),
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                owned_in_ledger: true,
            },
        ];

        let base_req = PolicyCompileRequest {
            tenant_id: tid.clone(),
            plan_id: "plan-ops".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::AuditStage,
            auto_correct_authorization: None,
            scope_tree: &tree,
            assignments: &assignments,
            revisions: &revisions,
            pinned_schema_attributes: &BTreeSet::new(),
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &prior_active_and_old,
            drift_schedule: ok_schedule,
        };

        // AuditStage compilation succeeds: Intersection, Union, FirstRootExclusive, prior still-active skipped, revert Observe
        let audit_bundle = compile_policy_plan(&base_req)?;
        assert_eq!(
            audit_bundle
                .effective_settings
                .get("tls.ciphers")
                .map(|s| &s.effective_value),
            Some(&PolicyValue::StringSet(BTreeSet::from([
                "aes256".to_owned()
            ])))
        );
        assert_eq!(
            audit_bundle
                .effective_settings
                .get("audit.rules")
                .map(|s| &s.effective_value),
            Some(&PolicyValue::StringSet(BTreeSet::from([
                "execve".to_owned(),
                "openat".to_owned()
            ])))
        );
        assert_eq!(
            audit_bundle
                .effective_settings
                .get("firewall.profile")
                .map(|s| s.owner.as_str()),
            Some("net-root")
        );
        assert_eq!(audit_bundle.unassign_diagnostics.len(), 1);

        // MonitorOnly emits Verify revert actions
        let mon_bundle = compile_policy_plan(&PolicyCompileRequest {
            requested_mode: PolicyLifecycleMode::MonitorOnly,
            ..base_req.clone()
        })?;
        assert!(
            mon_bundle
                .compiled_plan
                .snapshot()
                .actions
                .iter()
                .all(|a| a.kind == ActionKind::Verify)
        );

        // AutoCorrect with assertion_only resource emits Verify for probe and Converge for others
        let auto_bundle = compile_policy_plan(&PolicyCompileRequest {
            requested_mode: PolicyLifecycleMode::AutoCorrect,
            auto_correct_authorization: Some(AutoCorrectAuthorization {
                authorization_id: "auth-1".to_owned(),
                tenant_id: tid.clone(),
                authorized_by: principal_admin()?,
                scope_id: "tenant-root".to_owned(),
                max_mode: PolicyLifecycleMode::AutoCorrect,
            }),
            ..base_req.clone()
        })?;
        assert!(
            auto_bundle
                .compiled_plan
                .snapshot()
                .actions
                .iter()
                .any(|a| a.action_id == "setting.kernel.probe" && a.kind == ActionKind::Verify)
        );

        // Request-level validation errors
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: TenantId::nil(),
                ..base_req.clone()
            }),
            Err(PolicyError::InvalidIdentifier {
                field: "tenant_id",
                ..
            })
        ));
        assert_eq!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid_b.clone(),
                ..base_req.clone()
            }),
            Err(PolicyError::CrossTenantViolation)
        );
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                plan_id: "BAD PLAN".to_owned(),
                ..base_req.clone()
            }),
            Err(PolicyError::InvalidIdentifier {
                field: "plan_id",
                ..
            })
        ));
        // AutoCorrect authorization errors: cross-tenant, bad id, wrong max_mode, non-ancestor scope
        assert_eq!(
            compile_policy_plan(&PolicyCompileRequest {
                requested_mode: PolicyLifecycleMode::AutoCorrect,
                auto_correct_authorization: Some(AutoCorrectAuthorization {
                    authorization_id: "auth-1".to_owned(),
                    tenant_id: tid_b.clone(),
                    authorized_by: principal_admin()?,
                    scope_id: "tenant-root".to_owned(),
                    max_mode: PolicyLifecycleMode::AutoCorrect,
                }),
                ..base_req.clone()
            }),
            Err(PolicyError::CrossTenantViolation)
        );
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                requested_mode: PolicyLifecycleMode::AutoCorrect,
                auto_correct_authorization: Some(AutoCorrectAuthorization {
                    authorization_id: "BAD AUTH".to_owned(),
                    tenant_id: tid.clone(),
                    authorized_by: principal_admin()?,
                    scope_id: "tenant-root".to_owned(),
                    max_mode: PolicyLifecycleMode::AutoCorrect,
                }),
                ..base_req.clone()
            }),
            Err(PolicyError::InvalidIdentifier {
                field: "auto_correct_authorization.authorization_id",
                ..
            })
        ));
        assert_eq!(
            compile_policy_plan(&PolicyCompileRequest {
                requested_mode: PolicyLifecycleMode::AutoCorrect,
                auto_correct_authorization: Some(AutoCorrectAuthorization {
                    authorization_id: "auth-1".to_owned(),
                    tenant_id: tid.clone(),
                    authorized_by: principal_admin()?,
                    scope_id: "tenant-root".to_owned(),
                    max_mode: PolicyLifecycleMode::AuditStage,
                }),
                ..base_req.clone()
            }),
            Err(PolicyError::AutoCorrectNotAuthorized)
        );

        // Missing revision & cross-tenant revision
        let empty_revs = BTreeMap::new();
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                revisions: &empty_revs,
                ..base_req.clone()
            }),
            Err(PolicyError::InvalidDocument(_))
        ));
        let mut cross_rev = rev_1.clone();
        cross_rev.tenant_id = tid_b;
        let mut cross_revs = BTreeMap::new();
        cross_revs.insert(("pol-ops-1".to_owned(), 1), cross_rev);
        assert_eq!(
            compile_policy_plan(&PolicyCompileRequest {
                revisions: &cross_revs,
                assignments: &assignments[..1],
                ..base_req.clone()
            }),
            Err(PolicyError::CrossTenantViolation)
        );

        // Prior managed settings bounds & invalid fields
        let too_many_prior: Vec<PriorManagedSetting> = (0..=MAX_PRIOR_MANAGED_SETTINGS)
            .map(|i| PriorManagedSetting {
                setting_key: format!("k-{i}"),
                resource_id: "res.x".to_owned(),
                owner: "sec-root".to_owned(),
                unassign_behavior: UnassignBehavior::Persist,
                owned_in_ledger: false,
            })
            .collect();
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                prior_managed_settings: &too_many_prior,
                ..base_req.clone()
            }),
            Err(PolicyError::BoundExceeded {
                collection: "prior_managed_settings",
                ..
            })
        ));
        let bad_key_prior = [PriorManagedSetting {
            setting_key: "BAD KEY".to_owned(),
            resource_id: "res.x".to_owned(),
            owner: "sec-root".to_owned(),
            unassign_behavior: UnassignBehavior::Persist,
            owned_in_ledger: false,
        }];
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                prior_managed_settings: &bad_key_prior,
                ..base_req.clone()
            }),
            Err(PolicyError::InvalidIdentifier {
                field: "prior.setting_key",
                ..
            })
        ));
        let bad_res_prior = [PriorManagedSetting {
            setting_key: "ok.key".to_owned(),
            resource_id: "BAD RES".to_owned(),
            owner: "sec-root".to_owned(),
            unassign_behavior: UnassignBehavior::Persist,
            owned_in_ledger: false,
        }];
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                prior_managed_settings: &bad_res_prior,
                ..base_req.clone()
            }),
            Err(PolicyError::InvalidIdentifier {
                field: "prior.resource_id",
                ..
            })
        ));

        // Empty actions rejected
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                assignments: &[],
                prior_managed_settings: &[],
                ..base_req
            }),
            Err(PolicyError::InvalidDocument(_))
        ));
        Ok(())
    }

    #[test]
    fn merge_setting_group_rejects_conflicts_mismatches_and_unknown_partial_orders()
    -> Result<(), Box<dyn std::error::Error>> {
        let digest = sha256(b"schema");
        let empty_orders = BTreeMap::new();

        // Empty contributions
        assert!(matches!(
            merge_setting_group("k", &[], None, &empty_orders),
            Err(PolicyError::InvalidDocument(_))
        ));

        let mk = |key: &str,
                  val: PolicyValue,
                  mech: ResourceMechanism,
                  op: MergeOperator,
                  owner: &str,
                  res: &str| PolicySetting {
            key: key.to_owned(),
            value: val,
            context: SettingContext::Device,
            mechanism: mech,
            merge_operator: op,
            owner: owner.to_owned(),
            unassign_behavior: UnassignBehavior::Persist,
            resource_id: res.to_owned(),
            compliance_mappings: vec![],
        };
        let p0 = PrecedenceKey {
            scope_depth: 0,
            link_order: 1,
            assignment_id: "a0".to_owned(),
        };
        let p1 = PrecedenceKey {
            scope_depth: 1,
            link_order: 1,
            assignment_id: "a1".to_owned(),
        };

        // Conflicting merge operators
        let s_op1 = mk(
            "k",
            PolicyValue::Bool(true),
            ResourceMechanism::LinuxDropIn,
            MergeOperator::OrderedLastWriter,
            "o1",
            "r1",
        );
        let s_op2 = mk(
            "k",
            PolicyValue::Bool(true),
            ResourceMechanism::LinuxDropIn,
            MergeOperator::FirstRootExclusive,
            "o1",
            "r1",
        );
        let c_ops = [
            CollectedContribution {
                precedence: p0.clone(),
                enforced: false,
                setting: &s_op1,
                schema_digest: digest,
                assertion_only: false,
                prediction_fidelity: PredictionFidelity::Native,
            },
            CollectedContribution {
                precedence: p1.clone(),
                enforced: false,
                setting: &s_op2,
                schema_digest: digest,
                assertion_only: false,
                prediction_fidelity: PredictionFidelity::Native,
            },
        ];
        assert!(matches!(
            merge_setting_group("k", &c_ops, None, &empty_orders),
            Err(PolicyError::MechanismOwnershipConflict { .. })
        ));

        // Non-Windows GP vs MDM competing mechanism message
        let s_mech2 = mk(
            "k",
            PolicyValue::Bool(true),
            ResourceMechanism::LinuxPamStack,
            MergeOperator::OrderedLastWriter,
            "o1",
            "r1",
        );
        let c_mech = [
            CollectedContribution {
                precedence: p0.clone(),
                enforced: false,
                setting: &s_op1,
                schema_digest: digest,
                assertion_only: false,
                prediction_fidelity: PredictionFidelity::Native,
            },
            CollectedContribution {
                precedence: p1.clone(),
                enforced: false,
                setting: &s_mech2,
                schema_digest: digest,
                assertion_only: false,
                prediction_fidelity: PredictionFidelity::Native,
            },
        ];
        assert!(matches!(
            merge_setting_group("k", &c_mech, None, &empty_orders),
            Err(PolicyError::MechanismOwnershipConflict { .. })
        ));

        // Conflicting resource_id
        let s_res2 = mk(
            "k",
            PolicyValue::Bool(true),
            ResourceMechanism::LinuxDropIn,
            MergeOperator::OrderedLastWriter,
            "o1",
            "r2",
        );
        let c_res = [
            CollectedContribution {
                precedence: p0.clone(),
                enforced: false,
                setting: &s_op1,
                schema_digest: digest,
                assertion_only: false,
                prediction_fidelity: PredictionFidelity::Native,
            },
            CollectedContribution {
                precedence: p1.clone(),
                enforced: false,
                setting: &s_res2,
                schema_digest: digest,
                assertion_only: false,
                prediction_fidelity: PredictionFidelity::Native,
            },
        ];
        assert!(matches!(
            merge_setting_group("k", &c_res, None, &empty_orders),
            Err(PolicyError::MechanismOwnershipConflict { .. })
        ));

        // Single-mechanism-owner conflict (macOS DDM with two owners)
        let s_ddm1 = mk(
            "k",
            PolicyValue::Bool(true),
            ResourceMechanism::MacOsProfileDdm,
            MergeOperator::OrderedLastWriter,
            "owner-a",
            "r1",
        );
        let s_ddm2 = mk(
            "k",
            PolicyValue::Bool(true),
            ResourceMechanism::MacOsProfileDdm,
            MergeOperator::OrderedLastWriter,
            "owner-b",
            "r1",
        );
        let c_ddm = [
            CollectedContribution {
                precedence: p0.clone(),
                enforced: false,
                setting: &s_ddm1,
                schema_digest: digest,
                assertion_only: false,
                prediction_fidelity: PredictionFidelity::Native,
            },
            CollectedContribution {
                precedence: p1.clone(),
                enforced: false,
                setting: &s_ddm2,
                schema_digest: digest,
                assertion_only: false,
                prediction_fidelity: PredictionFidelity::Native,
            },
        ];
        assert!(matches!(
            merge_setting_group("k", &c_ddm, None, &empty_orders),
            Err(PolicyError::MechanismOwnershipConflict { .. })
        ));

        // OrderedLastWriter merge conflict (conflicting enforced values)
        let s_enf1 = mk(
            "k",
            PolicyValue::Int(1),
            ResourceMechanism::LinuxDropIn,
            MergeOperator::OrderedLastWriter,
            "o1",
            "r1",
        );
        let s_enf2 = mk(
            "k",
            PolicyValue::Int(2),
            ResourceMechanism::LinuxDropIn,
            MergeOperator::OrderedLastWriter,
            "o1",
            "r1",
        );
        let c_enf = [
            CollectedContribution {
                precedence: p0.clone(),
                enforced: true,
                setting: &s_enf1,
                schema_digest: digest,
                assertion_only: false,
                prediction_fidelity: PredictionFidelity::Native,
            },
            CollectedContribution {
                precedence: p1.clone(),
                enforced: true,
                setting: &s_enf2,
                schema_digest: digest,
                assertion_only: false,
                prediction_fidelity: PredictionFidelity::Native,
            },
        ];
        assert!(matches!(
            merge_setting_group("k", &c_enf, None, &empty_orders),
            Err(PolicyError::Merge { .. })
        ));

        // Wrong value kinds for DenyOverrides, Intersection, Union, MostRestrictive
        for (op, expected_err_doc) in [
            (MergeOperator::DenyOverrides, true),
            (MergeOperator::Intersection, true),
            (MergeOperator::Union, true),
            (MergeOperator::MostRestrictive, true),
        ] {
            let s_bad = mk(
                "k",
                PolicyValue::Bool(true),
                ResourceMechanism::LinuxDropIn,
                op,
                "o1",
                "r1",
            );
            let c_bad = [CollectedContribution {
                precedence: p0.clone(),
                enforced: false,
                setting: &s_bad,
                schema_digest: digest,
                assertion_only: false,
                prediction_fidelity: PredictionFidelity::Native,
            }];
            let res = merge_setting_group("k", &c_bad, None, &empty_orders);
            assert!(expected_err_doc && matches!(res, Err(PolicyError::InvalidDocument(_))));
        }

        // Context mismatch merge error across DenyOverrides, Intersection, Union, FirstRootExclusive
        let mk_ctx = |val: PolicyValue, op: MergeOperator, ctx: SettingContext| PolicySetting {
            key: "k".to_owned(),
            value: val,
            context: ctx,
            mechanism: ResourceMechanism::LinuxDropIn,
            merge_operator: op,
            owner: "o1".to_owned(),
            unassign_behavior: UnassignBehavior::Persist,
            resource_id: "r1".to_owned(),
            compliance_mappings: vec![],
        };
        for (v, op) in [
            (
                PolicyValue::Effect(EffectDecision::Allow),
                MergeOperator::DenyOverrides,
            ),
            (
                PolicyValue::StringSet(BTreeSet::from(["a".to_owned()])),
                MergeOperator::Intersection,
            ),
            (
                PolicyValue::StringSet(BTreeSet::from(["a".to_owned()])),
                MergeOperator::Union,
            ),
            (PolicyValue::Bool(true), MergeOperator::FirstRootExclusive),
        ] {
            let s1 = mk_ctx(v.clone(), op, SettingContext::Device);
            let s2 = mk_ctx(v, op, SettingContext::User);
            let cs = [
                CollectedContribution {
                    precedence: p0.clone(),
                    enforced: false,
                    setting: &s1,
                    schema_digest: digest,
                    assertion_only: false,
                    prediction_fidelity: PredictionFidelity::Native,
                },
                CollectedContribution {
                    precedence: p1.clone(),
                    enforced: false,
                    setting: &s2,
                    schema_digest: digest,
                    assertion_only: false,
                    prediction_fidelity: PredictionFidelity::Native,
                },
            ];
            assert!(matches!(
                merge_setting_group("k", &cs, None, &empty_orders),
                Err(PolicyError::Merge { .. })
            ));
        }

        // MostRestrictive: unknown partial order, second non-rank, conflicting partial order IDs, incomparable rank merge error
        let s_po1 = mk(
            "k",
            PolicyValue::OrderedRank {
                partial_order_id: "po.a".to_owned(),
                rank: 0,
            },
            ResourceMechanism::LinuxDropIn,
            MergeOperator::MostRestrictive,
            "o1",
            "r1",
        );
        let c_po_unknown = [CollectedContribution {
            precedence: p0.clone(),
            enforced: false,
            setting: &s_po1,
            schema_digest: digest,
            assertion_only: false,
            prediction_fidelity: PredictionFidelity::Native,
        }];
        assert!(matches!(
            merge_setting_group("k", &c_po_unknown, None, &empty_orders),
            Err(PolicyError::UnknownPartialOrder(_))
        ));

        let mut orders = BTreeMap::new();
        // Two incomparable elements (0 and 1)
        orders.insert("po.a".to_owned(), PartialOrder::new(&[0b01, 0b10])?);

        let s_non_rank = mk(
            "k",
            PolicyValue::Bool(true),
            ResourceMechanism::LinuxDropIn,
            MergeOperator::MostRestrictive,
            "o1",
            "r1",
        );
        let c_po_non_rank = [
            CollectedContribution {
                precedence: p0.clone(),
                enforced: false,
                setting: &s_po1,
                schema_digest: digest,
                assertion_only: false,
                prediction_fidelity: PredictionFidelity::Native,
            },
            CollectedContribution {
                precedence: p1.clone(),
                enforced: false,
                setting: &s_non_rank,
                schema_digest: digest,
                assertion_only: false,
                prediction_fidelity: PredictionFidelity::Native,
            },
        ];
        assert!(matches!(
            merge_setting_group("k", &c_po_non_rank, None, &orders),
            Err(PolicyError::InvalidDocument(_))
        ));

        let s_po_other = mk(
            "k",
            PolicyValue::OrderedRank {
                partial_order_id: "po.b".to_owned(),
                rank: 0,
            },
            ResourceMechanism::LinuxDropIn,
            MergeOperator::MostRestrictive,
            "o1",
            "r1",
        );
        let c_po_conflict = [
            CollectedContribution {
                precedence: p0.clone(),
                enforced: false,
                setting: &s_po1,
                schema_digest: digest,
                assertion_only: false,
                prediction_fidelity: PredictionFidelity::Native,
            },
            CollectedContribution {
                precedence: p1.clone(),
                enforced: false,
                setting: &s_po_other,
                schema_digest: digest,
                assertion_only: false,
                prediction_fidelity: PredictionFidelity::Native,
            },
        ];
        assert!(matches!(
            merge_setting_group("k", &c_po_conflict, None, &orders),
            Err(PolicyError::MechanismOwnershipConflict { .. })
        ));

        let s_po_incomp = mk(
            "k",
            PolicyValue::OrderedRank {
                partial_order_id: "po.a".to_owned(),
                rank: 1,
            },
            ResourceMechanism::LinuxDropIn,
            MergeOperator::MostRestrictive,
            "o1",
            "r1",
        );
        let c_po_incomp = [
            CollectedContribution {
                precedence: p0,
                enforced: false,
                setting: &s_po1,
                schema_digest: digest,
                assertion_only: false,
                prediction_fidelity: PredictionFidelity::Native,
            },
            CollectedContribution {
                precedence: p1,
                enforced: false,
                setting: &s_po_incomp,
                schema_digest: digest,
                assertion_only: false,
                prediction_fidelity: PredictionFidelity::Native,
            },
        ];
        assert!(matches!(
            merge_setting_group("k", &c_po_incomp, None, &orders),
            Err(PolicyError::Merge { .. })
        ));
        Ok(())
    }

    #[test]
    fn drift_schedule_and_compiler_exact_boundaries() -> Result<(), Box<dyn std::error::Error>> {
        // Exact inclusive bounds of DriftSchedule::validate.
        DriftSchedule {
            interval_seconds: MIN_DRIFT_INTERVAL_SECONDS,
            jitter_bps: MIN_DRIFT_JITTER_BPS,
        }
        .validate()?;
        DriftSchedule {
            interval_seconds: MAX_DRIFT_INTERVAL_SECONDS,
            jitter_bps: MAX_DRIFT_JITTER_BPS,
        }
        .validate()?;

        // Single-node ancestor path with matching AutoCorrect auth scope succeeds (kills == -> !=),
        // and multi-node ancestor path with off-path auth scope is denied.
        let tid = tenant_a();
        let single_tree = ScopeTree::new(
            tid.clone(),
            vec![ScopeNode {
                scope_id: "tenant-root".to_owned(),
                tenant_id: tid.clone(),
                kind: ScopeKind::Tenant,
                parent_id: None,
                block_inheritance: false,
            }],
        )?;
        let setting = PolicySetting {
            key: "linux.sysctl.aslr".to_owned(),
            value: PolicyValue::Int(2),
            context: SettingContext::Device,
            mechanism: ResourceMechanism::LinuxDropIn,
            merge_operator: MergeOperator::OrderedLastWriter,
            owner: "sec-root".to_owned(),
            unassign_behavior: UnassignBehavior::Persist,
            resource_id: "munio.res.linux.sysctl".to_owned(),
            compliance_mappings: vec![],
        };
        let rev = make_revision("pol-base", vec![setting.clone()])?;
        let mut revisions = BTreeMap::new();
        revisions.insert(("pol-base".to_owned(), 1), rev);
        let assignments = vec![PolicyAssignment {
            assignment_id: "assign-root".to_owned(),
            tenant_id: tid.clone(),
            scope_id: "tenant-root".to_owned(),
            link_order: 1,
            enforced: false,
            policy_id: "pol-base".to_owned(),
            policy_revision: 1,
            target_predicate: None,
        }];

        // Exact MAX_PRIOR_MANAGED_SETTINGS entries, exercising both owned_in_ledger = false and
        // owned_in_ledger = true under RemoveOnUnassign.
        let mut priors = Vec::with_capacity(MAX_PRIOR_MANAGED_SETTINGS);
        for idx in 0..MAX_PRIOR_MANAGED_SETTINGS {
            priors.push(PriorManagedSetting {
                setting_key: format!("prior.key.{idx:03}"),
                resource_id: "munio.res.linux.sysctl".to_owned(),
                owner: "sec-root".to_owned(),
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                owned_in_ledger: idx % 2 == 0,
            });
        }
        let empty_schema = BTreeSet::new();
        let empty_facts = BTreeMap::new();
        let empty_orders = BTreeMap::new();
        let on_path_auth = AutoCorrectAuthorization {
            authorization_id: "auth-root".to_owned(),
            tenant_id: tid.clone(),
            authorized_by: principal_admin()?,
            scope_id: "tenant-root".to_owned(),
            max_mode: PolicyLifecycleMode::AutoCorrect,
        };
        let compiled = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tid.clone(),
            plan_id: "plan-boundary".to_owned(),
            target_scope_id: "tenant-root".to_owned(),
            requested_mode: PolicyLifecycleMode::AutoCorrect,
            auto_correct_authorization: Some(on_path_auth),
            scope_tree: &single_tree,
            assignments: &assignments,
            revisions: &revisions,
            pinned_schema_attributes: &empty_schema,
            target_facts: &empty_facts,
            partial_orders: &empty_orders,
            prior_managed_settings: &priors,
            drift_schedule: DriftSchedule {
                interval_seconds: MIN_DRIFT_INTERVAL_SECONDS,
                jitter_bps: MIN_DRIFT_JITTER_BPS,
            },
        })?;
        assert_eq!(
            compiled.unassign_diagnostics.len(),
            MAX_PRIOR_MANAGED_SETTINGS
        );
        assert!(compiled.unassign_diagnostics.iter().any(|d| matches!(
            d,
            UnassignDiagnostic::SkippedNotOwnedInLedger { setting_key, .. }
                if setting_key == "prior.key.001"
        )));
        assert!(compiled.unassign_diagnostics.iter().any(|d| matches!(
            d,
            UnassignDiagnostic::RevertPlanned { setting_key, .. }
                if setting_key == "prior.key.000"
        )));

        // Off-path scope authorization on a multi-node tree must be denied.
        let multi_tree = sample_tree()?;
        let off_path_auth = AutoCorrectAuthorization {
            authorization_id: "auth-other".to_owned(),
            tenant_id: tid.clone(),
            authorized_by: principal_admin()?,
            scope_id: "other-site".to_owned(),
            max_mode: PolicyLifecycleMode::AutoCorrect,
        };
        assert_eq!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid,
                plan_id: "plan-offpath".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AutoCorrect,
                auto_correct_authorization: Some(off_path_auth),
                scope_tree: &multi_tree,
                assignments: &assignments,
                revisions: &revisions,
                pinned_schema_attributes: &empty_schema,
                target_facts: &empty_facts,
                partial_orders: &empty_orders,
                prior_managed_settings: &[],
                drift_schedule: DriftSchedule {
                    interval_seconds: MIN_DRIFT_INTERVAL_SECONDS,
                    jitter_bps: MIN_DRIFT_JITTER_BPS,
                },
            }),
            Err(PolicyError::AutoCorrectNotAuthorized)
        );

        // Single-field prediction_fidelity mismatch in merge_setting_group must conflict even when
        // schema_digest and assertion_only match.
        let digest = sha256(b"same-schema");
        let p0 = PrecedenceKey {
            scope_depth: 0,
            link_order: 1,
            assignment_id: "a0".to_owned(),
        };
        let p1 = PrecedenceKey {
            scope_depth: 1,
            link_order: 1,
            assignment_id: "a1".to_owned(),
        };
        let fidelity_mismatch = [
            CollectedContribution {
                precedence: p0,
                enforced: false,
                setting: &setting,
                schema_digest: digest,
                assertion_only: false,
                prediction_fidelity: PredictionFidelity::Native,
            },
            CollectedContribution {
                precedence: p1,
                enforced: false,
                setting: &setting,
                schema_digest: digest,
                assertion_only: false,
                prediction_fidelity: PredictionFidelity::SynthesizedFromTest,
            },
        ];
        assert!(matches!(
            merge_setting_group("linux.sysctl.aslr", &fidelity_mismatch, None, &empty_orders),
            Err(PolicyError::MechanismOwnershipConflict { .. })
        ));
        Ok(())
    }
}

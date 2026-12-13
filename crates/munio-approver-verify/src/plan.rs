//! Pure signing-free ceremony lifecycle state machine and independent `CompiledPlan` verification,
//! target-scope/window/content digest derivation, and impact classification.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use munio_contracts::digest::{Sha256Digest, Sha512Digest};
use munio_contracts::ids::TenantId;
use munio_contracts::mcj1::JsonValue;
use munio_contracts::plan::{ActionKind, CompiledPlan, PlanAction};
use munio_crypto::digest::{try_sha256, try_sha512};

use crate::enrollment::APPROVER_OBJECT_SCHEMA_VERSION;
use crate::error::ApproverError;
use crate::subject::{AuthorizationSubject, ExecutionWindow, ImpactClass, QuorumSpec};

/// Normative domain-separation string for canonical plan target-scope digests.
pub const TARGET_SCOPE_DOMAIN: &str = "munio/auth01/target-scope/01";

/// Normative domain-separation string for canonical plan execution-window digests.
pub const EXECUTION_WINDOW_DOMAIN: &str = "munio/auth01/window/01";

/// Monotonic lifecycle state of an approval ceremony.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CeremonyState {
    /// Subject, policy, and approver snapshot were prepared and validated.
    Prepared,
    /// Original plan and subject digests were independently verified and rendered to the human.
    Reviewed,
    /// Per-signature hardware activation (PIN and fresh presence) succeeded for this subject.
    Activated,
    /// Complete composite `CoSignatureEnvelope` was produced for this approver.
    Signed,
    /// Executor independently verified the complete human quorum and cryptographic proofs.
    Verified,
    /// Execution consumed the authorization under replay protection.
    Consumed,
    /// Approver explicitly denied the authorization request (terminal).
    Denied,
    /// Subject validity window elapsed before completion (terminal).
    Expired,
    /// Enrolled key or ceremony was revoked (terminal).
    Revoked,
    /// Ceremony terminated due to hardware or integrity failure (terminal).
    Failed,
}

impl CeremonyState {
    /// Canonical lowercase wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::Reviewed => "reviewed",
            Self::Activated => "activated",
            Self::Signed => "signed",
            Self::Verified => "verified",
            Self::Consumed => "consumed",
            Self::Denied => "denied",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::Failed => "failed",
        }
    }

    /// Return `true` iff this state is terminal and admits no further transitions.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Consumed | Self::Denied | Self::Expired | Self::Revoked | Self::Failed
        )
    }

    /// Validate whether transitioning from `self` to `next` is permitted by the monotonic ceremony
    /// state machine.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidTransition`] if `self` is terminal or `next` is not a valid
    /// successor state.
    pub const fn transition_to(self, next: Self) -> Result<Self, ApproverError> {
        let allowed = match self {
            Self::Prepared => matches!(
                next,
                Self::Reviewed | Self::Denied | Self::Expired | Self::Revoked | Self::Failed
            ),
            Self::Reviewed => matches!(
                next,
                Self::Activated | Self::Denied | Self::Expired | Self::Revoked | Self::Failed
            ),
            Self::Activated => matches!(
                next,
                Self::Signed | Self::Denied | Self::Expired | Self::Revoked | Self::Failed
            ),
            Self::Signed => matches!(
                next,
                Self::Verified | Self::Expired | Self::Revoked | Self::Failed
            ),
            Self::Verified => matches!(
                next,
                Self::Consumed | Self::Expired | Self::Revoked | Self::Failed
            ),
            Self::Consumed | Self::Denied | Self::Expired | Self::Revoked | Self::Failed => false,
        };
        if allowed {
            Ok(next)
        } else {
            Err(ApproverError::InvalidTransition {
                from: self,
                to: next,
            })
        }
    }
}

impl fmt::Display for CeremonyState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Quorum enforcement classification derived from the compiled plan and declared subject impact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QuorumRequirement {
    /// Subject impact does not mandate tenant hardware quorum (opt-in ceremonies remain valid).
    Optional,
    /// Subject impact mandates independent tenant hardware quorum approval.
    MandatoryHardwareQuorum,
}

/// Independently verified plan review summary rendered directly by the tenant approver artifact
/// or verified by an executor without trusting any management-plane page or UI summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndependentPlanView {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Canonical plan identifier.
    pub plan_id: String,
    /// Common SHA-512 subject digest (`H`) that the human approves.
    pub subject_digest: Sha512Digest,
    /// Minimum impact class independently derived from the compiled plan actions and metadata.
    pub derived_minimum_impact: ImpactClass,
    /// Verified impact class of the authorization subject (always `>= derived_minimum_impact`).
    pub impact_class: ImpactClass,
    /// Whether `impact_class` mandates independent tenant hardware quorum approval.
    pub requires_tenant_quorum: bool,
    /// Required M-of-N distinct human quorum.
    pub quorum: QuorumSpec,
    /// Optional typed scheduled execution window enforced during verification and consumption.
    pub execution_window: Option<ExecutionWindow>,
    /// Total action count inside the compiled plan.
    pub action_count: usize,
    /// Count of state-mutating `converge` actions.
    pub converge_action_count: usize,
    /// Sorted unique targets affected by the compiled plan.
    pub targets: Vec<String>,
    /// Monotonic recovery generation bound into the subject.
    pub recovery_generation: u64,
    /// Subject expiry timestamp (seconds since Unix epoch).
    pub expires_at: u64,
}

/// Compute canonical `(SHA-256, SHA-512)` target-scope digests from `plan`'s owning tenant and
/// deduplicated sorted target set.
///
/// # Errors
///
/// Returns [`ApproverError::CanonicalEncode`] if MCJ-1 canonicalization or hashing fails.
pub fn compute_target_scope_digests(
    plan: &CompiledPlan,
) -> Result<(Sha256Digest, Sha512Digest), ApproverError> {
    let mut targets = BTreeSet::new();
    for action in &plan.snapshot().actions {
        targets.insert(action.target.clone());
    }
    let mut map = BTreeMap::new();
    map.insert(
        String::from("schema_version"),
        JsonValue::String(String::from(APPROVER_OBJECT_SCHEMA_VERSION)),
    );
    map.insert(
        String::from("domain"),
        JsonValue::String(String::from(TARGET_SCOPE_DOMAIN)),
    );
    map.insert(
        String::from("tenant_id"),
        JsonValue::String(String::from(plan.snapshot().tenant_id.as_str())),
    );
    map.insert(
        String::from("targets"),
        JsonValue::Array(targets.into_iter().map(JsonValue::String).collect()),
    );
    let canonical = JsonValue::Object(map)
        .to_canonical_string()
        .map_err(|_| ApproverError::CanonicalEncode("failed to serialize target scope"))?;
    let sha256 = try_sha256(canonical.as_bytes())
        .map_err(|_| ApproverError::CanonicalEncode("failed to hash target scope SHA-256"))?;
    let sha512 = try_sha512(canonical.as_bytes())
        .map_err(|_| ApproverError::CanonicalEncode("failed to hash target scope SHA-512"))?;
    Ok((sha256, sha512))
}

/// Parse and validate `plan`'s optional top-level `execution_window` extra field into a typed
/// [`ExecutionWindow`] (`None` when absent or `null`).
///
/// # Errors
///
/// Returns [`ApproverError::InvalidSubject`] if `execution_window` is present with malformed
/// fields, unknown keys, or invalid bounds (`start_unix_secs >= end_unix_secs`).
pub fn parse_plan_execution_window(
    plan: &CompiledPlan,
) -> Result<Option<ExecutionWindow>, ApproverError> {
    match plan.snapshot().extra_fields.get("execution_window") {
        None => Ok(None),
        Some(value) => ExecutionWindow::parse_from_json(value),
    }
}

/// Compute the canonical SHA-256 execution-window digest from `plan`'s validated optional
/// top-level `execution_window` field (`null` when absent).
///
/// # Errors
///
/// Returns [`ApproverError::InvalidSubject`] if `execution_window` is malformed, or
/// [`ApproverError::CanonicalEncode`] if MCJ-1 canonicalization or hashing fails.
pub fn compute_window_digest(plan: &CompiledPlan) -> Result<Sha256Digest, ApproverError> {
    let parsed_window = parse_plan_execution_window(plan)?;
    let window_val = match parsed_window {
        None => JsonValue::Null,
        Some(window) => window.to_json_value()?,
    };
    let mut map = BTreeMap::new();
    map.insert(
        String::from("schema_version"),
        JsonValue::String(String::from(APPROVER_OBJECT_SCHEMA_VERSION)),
    );
    map.insert(
        String::from("domain"),
        JsonValue::String(String::from(EXECUTION_WINDOW_DOMAIN)),
    );
    map.insert(String::from("window"), window_val);
    let canonical = JsonValue::Object(map)
        .to_canonical_string()
        .map_err(|_| ApproverError::CanonicalEncode("failed to serialize execution window"))?;
    try_sha256(canonical.as_bytes())
        .map_err(|_| ApproverError::CanonicalEncode("failed to hash execution window SHA-256"))
}

fn parse_prefixed_sha256_value(val: &JsonValue) -> Result<Sha256Digest, ApproverError> {
    let JsonValue::String(raw) = val else {
        return Err(ApproverError::PlanDigestMismatch);
    };
    let hex = raw
        .strip_prefix("sha256:")
        .ok_or(ApproverError::PlanDigestMismatch)?;
    Sha256Digest::from_hex(hex).map_err(|_| ApproverError::PlanDigestMismatch)
}

fn collect_content_digests_from_map(
    extra: &BTreeMap<String, JsonValue>,
    out: &mut BTreeSet<[u8; 32]>,
) -> Result<(), ApproverError> {
    if let Some(single) = extra.get("content_digest") {
        let digest = parse_prefixed_sha256_value(single)?;
        out.insert(*digest.as_bytes());
    }
    if let Some(list) = extra.get("content_digests") {
        let JsonValue::Array(items) = list else {
            return Err(ApproverError::PlanDigestMismatch);
        };
        for item in items {
            let digest = parse_prefixed_sha256_value(item)?;
            out.insert(*digest.as_bytes());
        }
    }
    Ok(())
}

/// Extract canonical deduplicated, byte-sorted SHA-256 content digests declared in `plan` and its
/// actions (`content_digest` / `content_digests` extra fields).
///
/// # Errors
///
/// Returns [`ApproverError::PlanDigestMismatch`] if any declared content digest entry is malformed.
pub fn extract_plan_content_digests(
    plan: &CompiledPlan,
) -> Result<Vec<Sha256Digest>, ApproverError> {
    let mut digests = BTreeSet::new();
    collect_content_digests_from_map(&plan.snapshot().extra_fields, &mut digests)?;
    for action in &plan.snapshot().actions {
        collect_content_digests_from_map(&action.extra_fields, &mut digests)?;
    }
    Ok(digests.into_iter().map(Sha256Digest::from_bytes).collect())
}

fn parse_optional_impact_field(
    extra: &BTreeMap<String, JsonValue>,
) -> Result<Option<ImpactClass>, ApproverError> {
    match extra.get("impact_class") {
        None => Ok(None),
        Some(JsonValue::String(raw)) => {
            ImpactClass::parse(raw)
                .map(Some)
                .ok_or(ApproverError::InvalidSubject(
                    "unrecognized impact_class inside compiled plan",
                ))
        }
        Some(_) => Err(ApproverError::InvalidSubject(
            "non-string impact_class inside compiled plan",
        )),
    }
}

/// Trusted authoritative classifier mapping a [`PlanAction`] to its minimum required
/// [`ImpactClass`].
///
/// Untrusted plan metadata cannot lower a classifier-derived impact floor; callers without a
/// domain-specific classifier should use [`ConservativeImpactClassifier`], which requires at
/// least [`ImpactClass::DisruptiveChange`] (mandatory tenant hardware quorum) for every
/// state-mutating `converge` action.
pub trait ActionImpactClassifier {
    /// Derive the authoritative minimum [`ImpactClass`] for `action`.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidSubject`] if `action` lacks required semantics or declares
    /// an invalid classification.
    fn classify_action(&self, action: &PlanAction) -> Result<ImpactClass, ApproverError>;
}

/// Default fail-closed [`ActionImpactClassifier`] requiring mandatory tenant hardware quorum
/// ([`ImpactClass::DisruptiveChange`]) for every state-mutating `converge` action regardless of
/// omitted or understated plan metadata.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ConservativeImpactClassifier;

impl ActionImpactClassifier for ConservativeImpactClassifier {
    fn classify_action(&self, action: &PlanAction) -> Result<ImpactClass, ApproverError> {
        match action.kind {
            ActionKind::Observe | ActionKind::Verify => Ok(ImpactClass::Observe),
            // `ActionKind::Converge` and any future `#[non_exhaustive]` variants fail closed as
            // disruptive changes requiring mandatory hardware quorum.
            _ => Ok(ImpactClass::DisruptiveChange),
        }
    }
}

/// Independently derive the minimum [`ImpactClass`] required by `plan`'s actions and metadata
/// using a trusted [`ActionImpactClassifier`].
///
/// Enforces fail-closed rules:
/// - Every `converge` action unconditionally requires at least [`ImpactClass::DisruptiveChange`]
///   (mandatory tenant hardware quorum), regardless of explicit `impact_class` metadata or custom
///   classifier results.
/// - Any `converge` action declaring `impact_class = "observe"` or classified as `Observe` is
///   rejected fail-closed with [`ApproverError::InvalidSubject`].
/// - Explicit `impact_class` metadata on the plan or any action can only raise the floor
///   monotonically above both the unconditional `converge` floor and the classifier's
///   authoritative result; it can never lower it.
///
/// # Errors
///
/// Returns [`ApproverError::InvalidSubject`] if an embedded `impact_class` metadata entry is
/// non-string, unrecognized, or attempts to classify a mutating `converge` action as `observe`,
/// or if `classifier` rejects an action.
pub fn derive_minimum_impact_class_with_classifier(
    plan: &CompiledPlan,
    classifier: &dyn ActionImpactClassifier,
) -> Result<ImpactClass, ApproverError> {
    let mut floor = ImpactClass::Observe;
    if let Some(plan_impact) = parse_optional_impact_field(&plan.snapshot().extra_fields)? {
        floor = floor.max(plan_impact);
    }
    for action in &plan.snapshot().actions {
        let classified = classifier.classify_action(action)?;
        let action_impact = parse_optional_impact_field(&action.extra_fields)?;
        if action.kind == ActionKind::Converge {
            if action_impact == Some(ImpactClass::Observe) {
                return Err(ApproverError::InvalidSubject(
                    "mutating converge action cannot declare observe impact_class",
                ));
            }
            if classified == ImpactClass::Observe {
                return Err(ApproverError::InvalidSubject(
                    "mutating converge action cannot be classified as observe",
                ));
            }
            floor = floor.max(ImpactClass::DisruptiveChange);
        }
        floor = floor.max(classified);
        if let Some(explicit) = action_impact {
            floor = floor.max(explicit);
        }
    }
    Ok(floor)
}

/// Independently derive the minimum [`ImpactClass`] required by `plan`'s actions and metadata
/// under the fail-closed [`ConservativeImpactClassifier`].
///
/// Every `converge` action elevates the minimum floor to at least
/// [`ImpactClass::DisruptiveChange`] (mandatory tenant hardware quorum); explicit `impact_class`
/// metadata on the plan or any action can only raise the floor further.
///
/// # Errors
///
/// Returns [`ApproverError::InvalidSubject`] if an embedded `impact_class` metadata entry is
/// non-string, unrecognized, or attempts to classify a mutating `converge` action as `observe`.
pub fn derive_minimum_impact_class(plan: &CompiledPlan) -> Result<ImpactClass, ApproverError> {
    derive_minimum_impact_class_with_classifier(plan, &ConservativeImpactClassifier)
}

/// Enforce that `subject_impact` does not understate `plan`'s minimum impact class derived via
/// `classifier`, and return whether independent tenant hardware quorum is mandatory.
///
/// # Errors
///
/// Returns [`ApproverError::InvalidSubject`] if `subject_impact` understates the compiled plan's
/// derived minimum impact class or if plan impact metadata or classification is invalid.
pub fn evaluate_quorum_requirement_with_classifier(
    plan: &CompiledPlan,
    subject_impact: ImpactClass,
    classifier: &dyn ActionImpactClassifier,
) -> Result<QuorumRequirement, ApproverError> {
    let min_impact = derive_minimum_impact_class_with_classifier(plan, classifier)?;
    if subject_impact < min_impact {
        return Err(ApproverError::InvalidSubject(
            "subject impact_class understates compiled plan minimum impact",
        ));
    }
    if subject_impact.requires_tenant_quorum() {
        Ok(QuorumRequirement::MandatoryHardwareQuorum)
    } else {
        Ok(QuorumRequirement::Optional)
    }
}

/// Enforce that `subject_impact` does not understate `plan`'s conservative minimum impact class
/// and return whether independent tenant hardware quorum is mandatory.
///
/// # Errors
///
/// Returns [`ApproverError::InvalidSubject`] if `subject_impact` understates the compiled plan's
/// derived minimum impact class or if embedded plan impact metadata is invalid.
pub fn evaluate_quorum_requirement(
    plan: &CompiledPlan,
    subject_impact: ImpactClass,
) -> Result<QuorumRequirement, ApproverError> {
    evaluate_quorum_requirement_with_classifier(plan, subject_impact, &ConservativeImpactClassifier)
}

/// Independently verify that `plan` matches `subject`'s `tenant_id`, dual plan digests, dual
/// target-scope digests, typed execution-window digest, content digests, and minimum impact class
/// derived via `classifier`, returning a deterministic [`IndependentPlanView`].
///
/// # Errors
///
/// Returns [`ApproverError::PlanDigestMismatch`] if the tenant ID or any plan, target-scope,
/// window, or content digest diverges from `subject`, [`ApproverError::InvalidSubject`] if the
/// execution window is malformed or the subject understates the plan's minimum impact class, or
/// [`ApproverError::CanonicalEncode`] if digest computation fails.
pub fn verify_and_render_plan_with_classifier(
    subject: &AuthorizationSubject,
    plan: &CompiledPlan,
    classifier: &dyn ActionImpactClassifier,
) -> Result<IndependentPlanView, ApproverError> {
    let fields = subject.fields();
    if plan.snapshot().tenant_id != fields.tenant_id {
        return Err(ApproverError::PlanDigestMismatch);
    }
    let observed_sha256 = try_sha256(plan.canonical_bytes())
        .map_err(|_| ApproverError::CanonicalEncode("failed to hash plan SHA-256"))?;
    let observed_sha512 = try_sha512(plan.canonical_bytes())
        .map_err(|_| ApproverError::CanonicalEncode("failed to hash plan SHA-512"))?;
    if observed_sha256 != fields.plan_digest || observed_sha512 != fields.secure_plan_digest {
        return Err(ApproverError::PlanDigestMismatch);
    }

    let (observed_scope_256, observed_scope_512) = compute_target_scope_digests(plan)?;
    if observed_scope_256 != fields.target_scope_digest
        || observed_scope_512 != fields.secure_scope_digest
    {
        return Err(ApproverError::PlanDigestMismatch);
    }

    let execution_window = parse_plan_execution_window(plan)?;
    let observed_window = compute_window_digest(plan)?;
    if observed_window != fields.window_digest {
        return Err(ApproverError::PlanDigestMismatch);
    }

    let observed_contents = extract_plan_content_digests(plan)?;
    if observed_contents != fields.content_digests {
        return Err(ApproverError::PlanDigestMismatch);
    }

    let derived_minimum_impact = derive_minimum_impact_class_with_classifier(plan, classifier)?;
    let requirement =
        evaluate_quorum_requirement_with_classifier(plan, fields.impact_class, classifier)?;

    let mut targets = BTreeSet::new();
    let mut converge_action_count = 0usize;
    for action in &plan.snapshot().actions {
        targets.insert(action.target.clone());
        if action.kind == ActionKind::Converge {
            converge_action_count = converge_action_count.saturating_add(1);
        }
    }

    Ok(IndependentPlanView {
        tenant_id: fields.tenant_id.clone(),
        plan_id: plan.snapshot().plan_id.clone(),
        subject_digest: subject.subject_digest(),
        derived_minimum_impact,
        impact_class: fields.impact_class,
        requires_tenant_quorum: requirement == QuorumRequirement::MandatoryHardwareQuorum,
        quorum: fields.quorum,
        execution_window,
        action_count: plan.snapshot().actions.len(),
        converge_action_count,
        targets: targets.into_iter().collect(),
        recovery_generation: fields.recovery_generation,
        expires_at: fields.expires_at,
    })
}

/// Independently verify that `plan` matches `subject`'s `tenant_id`, dual plan digests, dual
/// target-scope digests, typed execution-window digest, content digests, and minimum derived
/// impact class under [`ConservativeImpactClassifier`], returning a deterministic
/// [`IndependentPlanView`].
///
/// # Errors
///
/// Returns [`ApproverError::PlanDigestMismatch`] if the tenant ID or any plan, target-scope,
/// window, or content digest diverges from `subject`, [`ApproverError::InvalidSubject`] if the
/// execution window is malformed or the subject understates the plan's minimum impact class, or
/// [`ApproverError::CanonicalEncode`] if digest computation fails.
pub fn verify_and_render_plan(
    subject: &AuthorizationSubject,
    plan: &CompiledPlan,
) -> Result<IndependentPlanView, ApproverError> {
    verify_and_render_plan_with_classifier(subject, plan, &ConservativeImpactClassifier)
}

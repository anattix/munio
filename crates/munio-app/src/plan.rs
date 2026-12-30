//! Mode-neutral canonical plan inspection and caller-attested authorization preflight validation.

use munio_authz::{AuthzInput, EntityUid, SnapshotRevisions, evaluate as evaluate_authz};
use munio_contracts::authz::{AuthzDecision, AuthzDecisionRecord};
use munio_contracts::digest::{Sha256Digest, Sha512Digest};
use munio_contracts::ids::TenantId;
use munio_contracts::plan::PLAN_SCHEMA_VERSION;
use munio_crypto::digest::{try_digest_cas_object, try_digest_plan_canonical, try_sha256_domain};
use munio_kernel::authz_gate::decide_record;
use munio_kernel::planner::validate_plan_bytes;

use crate::error::AppError;

/// Required authorization action identifier for plan validation preflights.
pub const PLAN_VALIDATE_AUTHZ_ACTION_ID: &str = "validate";

/// Canonical inspection report produced from raw MCJ-1 plan bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanInspection {
    /// Plan schema version (`PLAN_SCHEMA_VERSION`).
    pub schema_version: i64,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Logical plan identifier.
    pub plan_id: String,
    /// Number of declared plan actions.
    pub action_count: usize,
    /// Domain-separated SHA-512 digest of the canonical plan bytes.
    pub plan_canonical_sha512: Sha512Digest,
    /// Domain-separated SHA-256 content-addressable digest of the canonical plan bytes.
    pub cas_object_sha256: Sha256Digest,
    /// Canonical MCJ-1 UTF-8 JSON representation of the plan.
    pub canonical_json: String,
}

/// Caller-attested authorization preflight parameters pinned to independently trusted
/// authorization snapshot digests.
///
/// This structure enforces two distinct trust boundaries:
/// - **Authorization snapshot digest pinning:** `expected_policy_digest`,
///   `expected_schema_digest`, and `expected_entities_digest` pin the Cedar policy, schema, and
///   entities snapshots evaluated by `munio-authz` and must be populated from an authoritative
///   trust boundary rather than from untrusted fields inside `input`.
/// - **Plan identity binding (distinct from plan content revision pinning):** during evaluation,
///   the authorization request is bound to the target plan's `(tenant_id, Plan::<plan_id>,
///   Action::validate)` identity. To additionally pin the exact canonical MCJ-1 plan content
///   revision bytes, callers must supply `expected_sha512` to [`evaluate_plan_validation`] or
///   [`validate_plan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanAuthzPreflight {
    /// Parsed authorization input snapshot.
    pub input: AuthzInput,
    /// Trusted expected policy snapshot SHA-256 digest (pins authorization policy snapshot).
    pub expected_policy_digest: Sha256Digest,
    /// Trusted expected schema snapshot SHA-256 digest (pins authorization schema snapshot).
    pub expected_schema_digest: Sha256Digest,
    /// Trusted expected entities snapshot SHA-256 digest (pins authorization entities snapshot).
    pub expected_entities_digest: Sha256Digest,
}

/// Evaluated authorization preflight summary bound to a specific plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanAuthzSummary {
    /// Full authorization decision record emitted by `munio-authz`.
    pub decision_record: AuthzDecisionRecord,
    /// Whether both principal and resource tenants matched the plan tenant.
    pub plan_tenant_match: bool,
    /// Whether the authorization resource matched `Plan::<plan_id>`.
    pub plan_resource_match: bool,
    /// Whether the authorization action matched `Action::validate`.
    pub plan_action_match: bool,
    /// `true` if and only if decision is `Allow` and tenant, resource, and action all match.
    pub allowed: bool,
}

/// Mode-neutral plan validation report payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanValidationReport {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Logical plan identifier.
    pub plan_id: String,
    /// Domain-separated SHA-512 digest of the canonical plan bytes.
    pub plan_canonical_sha512: Sha512Digest,
    /// Optional caller-attested authorization preflight summary.
    pub authz: Option<PlanAuthzSummary>,
}

/// Explicit outcome of [`evaluate_plan_validation`], separating schema/digest validation from an
/// evaluated, bound authorization decision.
///
/// Forces consumers (such as CLI JSON renderers) to explicitly distinguish [`Self::SchemaValid`]
/// (no authorization preflight evaluated), [`Self::Allowed`] (authorization preflight evaluated
/// and bound to the target plan), and [`Self::Denied`] rather than mistaking schema validation
/// for authorization approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanValidationOutcome {
    /// Plan passed schema and optional canonical digest checks, with no authorization preflight
    /// evaluated (`report.authz == None`).
    SchemaValid(PlanValidationReport),
    /// Plan passed schema, optional canonical digest, and caller-attested authorization preflight
    /// checks (`report.authz.is_some()` and allowed for the target plan).
    Allowed(PlanValidationReport),
    /// Plan passed schema and digest checks, but caller-attested authorization preflight denied or
    /// mismatched the target plan.
    Denied {
        /// Structured report containing the full [`AuthzDecisionRecord`] for operator diagnostics.
        report: PlanValidationReport,
        /// Stable machine-readable denial code (`authz_denied`, `authz_tenant_mismatch`,
        /// `authz_resource_mismatch`, or `authz_action_mismatch`).
        code: &'static str,
        /// Human-readable denial diagnostic.
        detail: String,
    },
}

impl PlanValidationOutcome {
    /// Returns `true` if and only if this outcome is [`Self::SchemaValid`].
    #[must_use]
    pub const fn is_schema_valid(&self) -> bool {
        matches!(self, Self::SchemaValid(_))
    }

    /// Returns `true` if and only if this outcome is [`Self::Allowed`] (an evaluated, bound
    /// authorization allow).
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed(_))
    }

    /// Borrow the underlying [`PlanValidationReport`] regardless of outcome variant.
    #[must_use]
    pub const fn report(&self) -> &PlanValidationReport {
        match self {
            Self::SchemaValid(report) | Self::Allowed(report) | Self::Denied { report, .. } => {
                report
            }
        }
    }

    /// Convert this outcome into an authorization-enforced `Result`, succeeding **only** for
    /// [`Self::Allowed`].
    ///
    /// Both [`Self::SchemaValid`] (absent authorization preflight) and [`Self::Denied`] fail
    /// closed with [`AppError::AuthDenied`].
    ///
    /// # Errors
    ///
    /// Returns [`AppError::AuthDenied`] when authorization was not evaluated
    /// (`authz_preflight_required`) or when authorization was denied/mismatched.
    pub fn into_allowed(self) -> Result<PlanValidationReport, AppError> {
        match self {
            Self::Allowed(report) => Ok(report),
            Self::SchemaValid(_) => Err(AppError::auth_denied(
                "authz_preflight_required",
                "authorization preflight was not evaluated; schema validation alone does not grant authorization",
            )),
            Self::Denied { code, detail, .. } => Err(AppError::auth_denied(code, detail)),
        }
    }
}

/// Parse, validate, canonicalize, and digest raw plan bytes.
///
/// # Errors
///
/// Returns [`AppError::Validation`] if `raw` is not valid UTF-8, violates the canonical plan
/// schema, or exceeds canonical digest bounds.
pub fn inspect_plan(raw: &[u8]) -> Result<PlanInspection, AppError> {
    let compiled = validate_plan_bytes(raw).map_err(|err| AppError::from_kernel_error(&err))?;
    let plan_canonical_sha512 = try_digest_plan_canonical(compiled.canonical_bytes())
        .map_err(|err| AppError::from_digest_error(&err))?;
    let cas_object_sha256 = try_digest_cas_object(compiled.canonical_bytes())
        .map_err(|err| AppError::from_digest_error(&err))?;
    let (snapshot, canonical_json) = compiled.into_parts();

    Ok(PlanInspection {
        schema_version: PLAN_SCHEMA_VERSION,
        tenant_id: snapshot.tenant_id,
        plan_id: snapshot.plan_id,
        action_count: snapshot.actions.len(),
        plan_canonical_sha512,
        cas_object_sha256,
        canonical_json,
    })
}

fn validate_plan_schema_inspection(
    raw: &[u8],
    expected_sha512: Option<Sha512Digest>,
) -> Result<PlanInspection, AppError> {
    let inspection = inspect_plan(raw)?;

    if let Some(expected) = expected_sha512
        && inspection.plan_canonical_sha512 != expected
    {
        return Err(AppError::validation(
            "plan_digest_mismatch",
            format!(
                "canonical SHA-512 digest mismatch (expected {}, got {})",
                expected.to_hex(),
                inspection.plan_canonical_sha512.to_hex()
            ),
        ));
    }

    Ok(inspection)
}

/// Validate raw plan bytes against an optional expected canonical plan content digest
/// (`expected_sha512`) and an optional authorization-snapshot-pinned caller-attested preflight
/// (`authz`), returning an explicit [`PlanValidationOutcome`] so callers cannot mistake
/// schema-only validation ([`PlanValidationOutcome::SchemaValid`]) or an authorization denial
/// ([`PlanValidationOutcome::Denied`]) for an evaluated authorization allow
/// ([`PlanValidationOutcome::Allowed`]).
///
/// Note the distinction between the two independent pins:
/// - `expected_sha512` pins the **plan content revision** (domain-separated SHA-512 over canonical
///   MCJ-1 plan bytes); passing `None` validates plan schema and binds `authz` to the plan's
///   `(tenant_id, plan_id)` identity without pinning a specific plan content revision.
/// - `authz` pins the **authorization snapshots** (`policy`, `schema`, `entities`) via
///   [`PlanAuthzPreflight`] and binds the evaluated request to `Plan::<plan_id>` and
///   `Action::validate`.
///
/// Callers that want schema and content-digest verification without authorization should call
/// [`validate_plan_schema`]. Callers that require evaluated authorization enforcement without
/// rendering a structured denial report should call [`validate_plan`].
///
/// # Errors
///
/// Returns [`AppError::Validation`] on malformed plans, digest computation failures, or digest
/// mismatch.
pub fn evaluate_plan_validation(
    raw: &[u8],
    expected_sha512: Option<Sha512Digest>,
    authz: Option<PlanAuthzPreflight>,
) -> Result<PlanValidationOutcome, AppError> {
    let inspection = validate_plan_schema_inspection(raw, expected_sha512)?;

    let Some(mut preflight) = authz else {
        return Ok(PlanValidationOutcome::SchemaValid(PlanValidationReport {
            tenant_id: inspection.tenant_id,
            plan_id: inspection.plan_id,
            plan_canonical_sha512: inspection.plan_canonical_sha512,
            authz: None,
        }));
    };

    preflight.input.revisions = SnapshotRevisions {
        expected_policy_digest: preflight.expected_policy_digest,
        expected_schema_digest: preflight.expected_schema_digest,
        expected_entities_digest: preflight.expected_entities_digest,
    };
    preflight.input.budget = preflight.input.budget.clamped();

    let record = evaluate_authz(&preflight.input, try_sha256_domain);
    let gate_decision = decide_record(&record);
    let plan_tenant_match = record.principal_tenant.as_ref() == Some(&inspection.tenant_id)
        && record.resource_tenant.as_ref() == Some(&inspection.tenant_id);
    let plan_resource_match =
        preflight.input.request.resource == EntityUid::new("Plan", &inspection.plan_id);
    let plan_action_match =
        preflight.input.request.action == EntityUid::new("Action", PLAN_VALIDATE_AUTHZ_ACTION_ID);
    let allowed = gate_decision == AuthzDecision::Allow
        && plan_tenant_match
        && plan_resource_match
        && plan_action_match;

    let summary = PlanAuthzSummary {
        decision_record: record,
        plan_tenant_match,
        plan_resource_match,
        plan_action_match,
        allowed,
    };

    let report = PlanValidationReport {
        tenant_id: inspection.tenant_id,
        plan_id: inspection.plan_id,
        plan_canonical_sha512: inspection.plan_canonical_sha512,
        authz: Some(summary),
    };

    if let Some(summary) = &report.authz
        && !summary.allowed
    {
        let (code, detail) = if decide_record(&summary.decision_record) != AuthzDecision::Allow {
            let reason = summary
                .decision_record
                .deny_reason
                .map_or("denied", |r| r.as_str());
            ("authz_denied", format!("authorization denied ({reason})"))
        } else if !summary.plan_tenant_match {
            (
                "authz_tenant_mismatch",
                "authorization tenant mismatch with plan tenant".to_owned(),
            )
        } else if !summary.plan_resource_match {
            (
                "authz_resource_mismatch",
                "authorization resource mismatch with target plan".to_owned(),
            )
        } else {
            (
                "authz_action_mismatch",
                format!(
                    "authorization action mismatch (expected Action::{PLAN_VALIDATE_AUTHZ_ACTION_ID})"
                ),
            )
        };
        return Ok(PlanValidationOutcome::Denied {
            report,
            code,
            detail,
        });
    }

    Ok(PlanValidationOutcome::Allowed(report))
}

/// Validate a plan's canonical schema and optional expected canonical content revision digest
/// (`expected_sha512`) without evaluating an authorization preflight.
///
/// The returned report always carries `authz == None`.
///
/// # Errors
///
/// Returns [`AppError::Validation`] on invalid plans or digest mismatches.
pub fn validate_plan_schema(
    raw: &[u8],
    expected_sha512: Option<Sha512Digest>,
) -> Result<PlanValidationReport, AppError> {
    let inspection = validate_plan_schema_inspection(raw, expected_sha512)?;
    Ok(PlanValidationReport {
        tenant_id: inspection.tenant_id,
        plan_id: inspection.plan_id,
        plan_canonical_sha512: inspection.plan_canonical_sha512,
        authz: None,
    })
}

/// Validate a plan against a mandatory authorization-snapshot-pinned preflight (`authz`) and an
/// optional canonical plan content revision pin (`expected_sha512`), failing closed with
/// [`AppError::AuthDenied`] whenever authorization is denied or mismatched.
///
/// `authz` pins the policy, schema, and entities snapshots and binds the authorization decision to
/// the plan's `(tenant_id, Plan::<plan_id>, Action::validate)` identity; supply
/// `Some(expected_sha512)` to additionally pin the canonical MCJ-1 plan content revision bytes.
///
/// # Errors
///
/// Returns [`AppError::Validation`] on invalid plans or digest mismatches, and
/// [`AppError::AuthDenied`] when `authz` is denied or mismatched.
pub fn validate_plan(
    raw: &[u8],
    expected_sha512: Option<Sha512Digest>,
    authz: PlanAuthzPreflight,
) -> Result<PlanValidationReport, AppError> {
    evaluate_plan_validation(raw, expected_sha512, Some(authz))?.into_allowed()
}

#[cfg(test)]
mod tests {
    use munio_authz::{canonical_entities_json, canonical_policies_json};
    use munio_contracts::ids::MunioExitCode;
    use munio_crypto::digest::{
        try_digest_authz_entities_snapshot, try_digest_authz_policy_snapshot,
        try_digest_authz_schema_snapshot,
    };

    use super::*;

    const VALID_PLAN_JSON: &str = concat!(
        r#"{"schema_version":1,"tenant_id":"0193a8b2-7c4d-7e01-8a9b-0123456789ab","#,
        r#""plan_id":"plan-alpha","actions":[{"action_id":"act-1","target":"host-1","kind":"verify","priority":10}]}"#
    );

    fn authz_preflight_for(
        tenant: &str,
        resource_id: &str,
        action_id: &str,
        effect: &str,
    ) -> Result<PlanAuthzPreflight, Box<dyn std::error::Error>> {
        authz_preflight_split_tenants(tenant, tenant, resource_id, action_id, effect)
    }

    fn authz_preflight_split_tenants(
        principal_tenant: &str,
        resource_tenant: &str,
        resource_id: &str,
        action_id: &str,
        effect: &str,
    ) -> Result<PlanAuthzPreflight, Box<dyn std::error::Error>> {
        let placeholder_hex = "1111111111111111111111111111111111111111111111111111111111111111";
        let raw_input = format!(
            r#"{{
                "schema": {{
                    "entity_types": {{
                        "User": {{"attrs": {{}}, "allowed_parent_types": []}},
                        "Plan": {{"attrs": {{}}, "allowed_parent_types": []}}
                    }},
                    "actions": {{
                        "{action_id}": {{
                            "principal_types": ["User"],
                            "resource_types": ["Plan"],
                            "required_context": {{"mfa": {{"kind": "bool"}}}},
                            "optional_context": {{}}
                        }}
                    }}
                }},
                "entities": [
                    {{"uid": {{"type": "User", "id": "alice"}}, "tenant": "{principal_tenant}", "parents": [], "attrs": {{}}}},
                    {{"uid": {{"type": "Plan", "id": "{resource_id}"}}, "tenant": "{resource_tenant}", "parents": [], "attrs": {{}}}}
                ],
                "policies": [
                    {{
                        "id": "policy-plan-validate",
                        "effect": "{effect}",
                        "principal": {{"op": "any"}},
                        "action": {{"op": "eq", "entity": {{"type": "Action", "id": "{action_id}"}}}},
                        "resource": {{"op": "any"}},
                        "condition": {{"op": "context_attr", "attr": "mfa"}}
                    }}
                ],
                "request": {{
                    "principal": {{"type": "User", "id": "alice"}},
                    "action": {{"type": "Action", "id": "{action_id}"}},
                    "resource": {{"type": "Plan", "id": "{resource_id}"}},
                    "context": {{"mfa": {{"kind": "bool", "value": true}}}}
                }},
                "revisions": {{
                    "expected_policy_digest": "{placeholder_hex}",
                    "expected_schema_digest": "{placeholder_hex}",
                    "expected_entities_digest": "{placeholder_hex}"
                }},
                "budget": {{
                    "max_input_bytes": 262144,
                    "max_policies": 64,
                    "max_entities": 512,
                    "max_ast_nodes": 2048,
                    "max_nesting_depth": 16
                }}
            }}"#
        );
        let input = AuthzInput::from_json_str(&raw_input)?;
        let policy_json = canonical_policies_json(&input.policies)?;
        let schema_json = input.schema.to_canonical_json()?;
        let entities_json = canonical_entities_json(&input.entities)?;
        let expected_policy_digest = try_digest_authz_policy_snapshot(policy_json.as_bytes())?;
        let expected_schema_digest = try_digest_authz_schema_snapshot(schema_json.as_bytes())?;
        let expected_entities_digest =
            try_digest_authz_entities_snapshot(entities_json.as_bytes())?;
        Ok(PlanAuthzPreflight {
            input,
            expected_policy_digest,
            expected_schema_digest,
            expected_entities_digest,
        })
    }

    #[test]
    fn inspect_and_validate_plan_cover_happy_and_rejection_paths()
    -> Result<(), Box<dyn std::error::Error>> {
        let inspected = inspect_plan(VALID_PLAN_JSON.as_bytes())?;
        assert_eq!(inspected.schema_version, PLAN_SCHEMA_VERSION);
        assert_eq!(inspected.plan_id, "plan-alpha");
        assert_eq!(inspected.action_count, 1);
        assert!(!inspected.canonical_json.is_empty());

        let ok = validate_plan_schema(
            VALID_PLAN_JSON.as_bytes(),
            Some(inspected.plan_canonical_sha512),
        )?;
        assert_eq!(ok.plan_id, "plan-alpha");
        assert!(ok.authz.is_none());

        let schema_outcome = evaluate_plan_validation(
            VALID_PLAN_JSON.as_bytes(),
            Some(inspected.plan_canonical_sha512),
            None,
        )?;
        assert!(schema_outcome.is_schema_valid());
        assert!(!schema_outcome.is_allowed());
        assert_eq!(schema_outcome.report().plan_id, "plan-alpha");
        assert!(schema_outcome.report().authz.is_none());
        let Err(missing_preflight_err) = schema_outcome.into_allowed() else {
            return Err("schema-only outcome must not convert into an allowed authz report".into());
        };
        assert_eq!(missing_preflight_err.exit_code(), MunioExitCode::AuthDenied);
        assert_eq!(missing_preflight_err.code(), "authz_preflight_required");

        let Err(bad_digest) = validate_plan_schema(
            VALID_PLAN_JSON.as_bytes(),
            Some(Sha512Digest::from_bytes([0u8; 64])),
        ) else {
            return Err("expected plan digest mismatch error".into());
        };
        assert_eq!(bad_digest.exit_code(), MunioExitCode::ValidationError);
        assert_eq!(bad_digest.code(), "plan_digest_mismatch");

        let Err(bad_json) = inspect_plan(b"{invalid") else {
            return Err("expected invalid plan JSON error".into());
        };
        assert_eq!(bad_json.exit_code(), MunioExitCode::ValidationError);

        let allow = authz_preflight_for(
            "0193a8b2-7c4d-7e01-8a9b-0123456789ab",
            "plan-alpha",
            "validate",
            "permit",
        )?;
        let allowed_outcome =
            evaluate_plan_validation(VALID_PLAN_JSON.as_bytes(), None, Some(allow.clone()))?;
        assert!(allowed_outcome.is_allowed());
        assert!(!allowed_outcome.is_schema_valid());
        let allowed_report = validate_plan(VALID_PLAN_JSON.as_bytes(), None, allow)?;
        assert!(allowed_report.authz.as_ref().is_some_and(|a| a.allowed));

        // Trusted snapshot digest pins override untrusted input revisions and fail closed on mismatch.
        let mut stale_policy = authz_preflight_for(
            "0193a8b2-7c4d-7e01-8a9b-0123456789ab",
            "plan-alpha",
            "validate",
            "permit",
        )?;
        stale_policy.input.revisions = SnapshotRevisions {
            expected_policy_digest: stale_policy.expected_policy_digest,
            expected_schema_digest: stale_policy.expected_schema_digest,
            expected_entities_digest: stale_policy.expected_entities_digest,
        };
        stale_policy.expected_policy_digest = Sha256Digest::from_bytes([0x99; 32]);
        let Err(stale_err) = validate_plan(VALID_PLAN_JSON.as_bytes(), None, stale_policy) else {
            return Err("expected pinned snapshot digest mismatch refusal".into());
        };
        assert_eq!(stale_err.exit_code(), MunioExitCode::AuthDenied);
        assert_eq!(stale_err.code(), "authz_denied");

        // Oversized caller budgets are clamped prior to evaluation and audit digesting.
        let mut oversized = authz_preflight_for(
            "0193a8b2-7c4d-7e01-8a9b-0123456789ab",
            "plan-alpha",
            "validate",
            "permit",
        )?;
        let mut clamped_expected = oversized.clone();
        oversized.input.budget.max_policies = usize::MAX;
        clamped_expected.input.budget = oversized.input.budget.clamped();
        let oversized_report = validate_plan(VALID_PLAN_JSON.as_bytes(), None, oversized)?;
        let clamped_report = validate_plan(VALID_PLAN_JSON.as_bytes(), None, clamped_expected)?;
        assert_eq!(
            oversized_report
                .authz
                .as_ref()
                .map(|a| a.decision_record.input_digest),
            clamped_report
                .authz
                .as_ref()
                .map(|a| a.decision_record.input_digest)
        );

        let deny = authz_preflight_for(
            "0193a8b2-7c4d-7e01-8a9b-0123456789ab",
            "plan-alpha",
            "validate",
            "forbid",
        )?;
        let deny_outcome = evaluate_plan_validation(VALID_PLAN_JSON.as_bytes(), None, Some(deny))?;
        assert!(!deny_outcome.is_allowed());
        assert!(!deny_outcome.is_schema_valid());
        assert_eq!(deny_outcome.report().plan_id, "plan-alpha");
        let Err(denied_err) = deny_outcome.into_allowed() else {
            return Err("expected authz denied error".into());
        };
        assert_eq!(denied_err.exit_code(), MunioExitCode::AuthDenied);
        assert_eq!(denied_err.code(), "authz_denied");

        let wrong_tenant = authz_preflight_for(
            "0193a8b2-7c4d-7e01-8a9b-ffffffffffff",
            "plan-alpha",
            "validate",
            "permit",
        )?;
        let Err(tenant_err) = validate_plan(VALID_PLAN_JSON.as_bytes(), None, wrong_tenant) else {
            return Err("expected authz tenant mismatch error".into());
        };
        assert_eq!(tenant_err.code(), "authz_tenant_mismatch");

        let split_tenant = authz_preflight_split_tenants(
            "0193a8b2-7c4d-7e01-8a9b-0123456789ab",
            "0193a8b2-7c4d-7e01-8a9b-ffffffffffff",
            "plan-alpha",
            "validate",
            "permit",
        )?;
        let split_outcome =
            evaluate_plan_validation(VALID_PLAN_JSON.as_bytes(), None, Some(split_tenant))?;
        assert!(!split_outcome.is_allowed());
        assert!(
            split_outcome
                .report()
                .authz
                .as_ref()
                .is_some_and(|a| !a.plan_tenant_match && !a.allowed)
        );

        let wrong_resource = authz_preflight_for(
            "0193a8b2-7c4d-7e01-8a9b-0123456789ab",
            "plan-beta",
            "validate",
            "permit",
        )?;
        let Err(resource_err) = validate_plan(VALID_PLAN_JSON.as_bytes(), None, wrong_resource)
        else {
            return Err("expected authz resource mismatch error".into());
        };
        assert_eq!(resource_err.code(), "authz_resource_mismatch");

        let wrong_action = authz_preflight_for(
            "0193a8b2-7c4d-7e01-8a9b-0123456789ab",
            "plan-alpha",
            "apply",
            "permit",
        )?;
        let Err(action_err) = validate_plan(VALID_PLAN_JSON.as_bytes(), None, wrong_action) else {
            return Err("expected authz action mismatch error".into());
        };
        assert_eq!(action_err.code(), "authz_action_mismatch");
        Ok(())
    }
}

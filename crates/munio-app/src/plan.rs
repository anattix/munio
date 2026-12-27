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

/// Caller-attested authorization preflight parameters pinned to independently trusted snapshot
/// digests.
///
/// Callers must populate `expected_policy_digest`, `expected_schema_digest`, and
/// `expected_entities_digest` from an authoritative trust boundary rather than from untrusted
/// fields inside `input`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanAuthzPreflight {
    /// Parsed authorization input snapshot.
    pub input: AuthzInput,
    /// Trusted expected policy snapshot SHA-256 digest.
    pub expected_policy_digest: Sha256Digest,
    /// Trusted expected schema snapshot SHA-256 digest.
    pub expected_schema_digest: Sha256Digest,
    /// Trusted expected entities snapshot SHA-256 digest.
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

/// Mode-neutral plan validation outcome.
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

/// Validate raw plan bytes against an optional expected canonical SHA-512 digest and an optional
/// digest-pinned caller-attested authorization preflight.
///
/// # Security
///
/// When `authz` is supplied and authorization is denied or mismatched, this function returns
/// `Ok(PlanValidationReport)` with `authz.allowed == false` so structured CLI renderers can emit
/// the complete [`AuthzDecisionRecord`] before exiting with [`munio_contracts::ids::MunioExitCode::AuthDenied`].
/// Callers must never proceed on a report where `authz.as_ref().is_some_and(|a| !a.allowed)`;
/// prefer [`validate_plan_enforced`] whenever fail-closed `Err(AppError::AuthDenied)` semantics
/// are required directly.
///
/// # Errors
///
/// Returns [`AppError::Validation`] on malformed plans, digest computation failures, or digest
/// mismatch.
pub fn validate_plan(
    raw: &[u8],
    expected_sha512: Option<Sha512Digest>,
    authz: Option<PlanAuthzPreflight>,
) -> Result<PlanValidationReport, AppError> {
    let inspection = inspect_plan(raw)?;

    if let Some(expected) = expected_sha512
        && inspection.plan_canonical_sha512 != expected
    {
        return Err(AppError::validation(
            "plan_digest_mismatch",
            format!(
                "plan digest mismatch (expected {}, computed {})",
                expected.to_hex(),
                inspection.plan_canonical_sha512.to_hex()
            ),
        ));
    }

    let authz_summary = authz.map(|mut preflight| {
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
        let plan_action_match = preflight.input.request.action
            == EntityUid::new("Action", PLAN_VALIDATE_AUTHZ_ACTION_ID);
        let allowed = gate_decision == AuthzDecision::Allow
            && plan_tenant_match
            && plan_resource_match
            && plan_action_match;

        PlanAuthzSummary {
            decision_record: record,
            plan_tenant_match,
            plan_resource_match,
            plan_action_match,
            allowed,
        }
    });

    Ok(PlanValidationReport {
        tenant_id: inspection.tenant_id,
        plan_id: inspection.plan_id,
        plan_canonical_sha512: inspection.plan_canonical_sha512,
        authz: authz_summary,
    })
}

/// Validate a plan and fail closed with [`AppError::AuthDenied`] when an authorization preflight
/// does not allow validation.
///
/// # Errors
///
/// Returns [`AppError::Validation`] on invalid plans or digest mismatches, and
/// [`AppError::AuthDenied`] when `authz` is present and denied or mismatched.
pub fn validate_plan_enforced(
    raw: &[u8],
    expected_sha512: Option<Sha512Digest>,
    authz: Option<PlanAuthzPreflight>,
) -> Result<PlanValidationReport, AppError> {
    let report = validate_plan(raw, expected_sha512, authz)?;
    if let Some(summary) = &report.authz
        && !summary.allowed
    {
        let code = if decide_record(&summary.decision_record) != AuthzDecision::Allow {
            "authz_denied"
        } else if !summary.plan_tenant_match {
            "authz_tenant_mismatch"
        } else if !summary.plan_resource_match {
            "authz_resource_mismatch"
        } else {
            "authz_action_mismatch"
        };
        return Err(AppError::auth_denied(
            code,
            format!("plan `{}` validation denied ({code})", report.plan_id),
        ));
    }
    Ok(report)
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

        let ok = validate_plan_enforced(
            VALID_PLAN_JSON.as_bytes(),
            Some(inspected.plan_canonical_sha512),
            None,
        )?;
        assert_eq!(ok.plan_id, "plan-alpha");
        assert!(ok.authz.is_none());

        let Err(bad_digest) = validate_plan_enforced(
            VALID_PLAN_JSON.as_bytes(),
            Some(Sha512Digest::from_bytes([0u8; 64])),
            None,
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
        let allowed_report = validate_plan_enforced(VALID_PLAN_JSON.as_bytes(), None, Some(allow))?;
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
        let Err(stale_err) =
            validate_plan_enforced(VALID_PLAN_JSON.as_bytes(), None, Some(stale_policy))
        else {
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
        let oversized_report =
            validate_plan_enforced(VALID_PLAN_JSON.as_bytes(), None, Some(oversized))?;
        let clamped_report =
            validate_plan_enforced(VALID_PLAN_JSON.as_bytes(), None, Some(clamped_expected))?;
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
        let Err(denied_err) = validate_plan_enforced(VALID_PLAN_JSON.as_bytes(), None, Some(deny))
        else {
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
        let Err(tenant_err) =
            validate_plan_enforced(VALID_PLAN_JSON.as_bytes(), None, Some(wrong_tenant))
        else {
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
        let split_report = validate_plan(VALID_PLAN_JSON.as_bytes(), None, Some(split_tenant))?;
        assert!(
            split_report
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
        let Err(resource_err) =
            validate_plan_enforced(VALID_PLAN_JSON.as_bytes(), None, Some(wrong_resource))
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
        let Err(action_err) =
            validate_plan_enforced(VALID_PLAN_JSON.as_bytes(), None, Some(wrong_action))
        else {
            return Err("expected authz action mismatch error".into());
        };
        assert_eq!(action_err.code(), "authz_action_mismatch");
        Ok(())
    }
}

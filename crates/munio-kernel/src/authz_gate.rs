//! Total pure five-term authorization decision gate (`ALLOW` iff admissible input,
//! zero diagnostics, >= 1 permit, zero forbid, and strict tenant equality).

pub use munio_contracts::authz::{AuthzDecision, AuthzDecisionRecord};
use munio_contracts::ids::TenantId;

/// Pure input snapshot evaluated by [`decide`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthzGateInput<'a> {
    /// Owning tenant of the acting principal.
    pub principal_tenant: &'a TenantId,
    /// Owning tenant of the target resource.
    pub resource_tenant: &'a TenantId,
    /// Whether policy evaluation produced one or more diagnostics or errors.
    pub has_diagnostics: bool,
    /// Number of matching `permit` statements.
    pub matching_permits: usize,
    /// Number of matching `forbid` statements.
    pub matching_forbids: usize,
    /// Whether all pre-evaluation admissibility gates succeeded.
    pub input_admissible: bool,
}

/// Evaluate the total five-term authorization truth table over `input`.
///
/// Returns [`AuthzDecision::Allow`] if and only if:
/// - `!input.principal_tenant.is_nil()` AND `input.principal_tenant == input.resource_tenant`, AND
/// - `!input.has_diagnostics`, AND
/// - `input.matching_permits >= 1`, AND
/// - `input.matching_forbids == 0`, AND
/// - `input.input_admissible`.
///
/// Every other combination fails closed with [`AuthzDecision::Deny`].
#[must_use]
pub fn decide(input: &AuthzGateInput<'_>) -> AuthzDecision {
    if !input.principal_tenant.is_nil()
        && input.principal_tenant == input.resource_tenant
        && !input.has_diagnostics
        && input.matching_permits >= 1
        && input.matching_forbids == 0
        && input.input_admissible
    {
        AuthzDecision::Allow
    } else {
        AuthzDecision::Deny
    }
}

/// Re-evaluate an [`AuthzDecisionRecord`] through the pure five-term kernel gate.
///
/// Fails closed with [`AuthzDecision::Deny`] if the record violates internal invariants,
/// lacks either tenant identifier, or fails any of the five gate terms.
#[must_use]
pub fn decide_record(record: &AuthzDecisionRecord) -> AuthzDecision {
    if record.validate_invariants().is_err() {
        return AuthzDecision::Deny;
    }
    let (Some(principal_tenant), Some(resource_tenant)) =
        (&record.principal_tenant, &record.resource_tenant)
    else {
        return AuthzDecision::Deny;
    };
    let gate_input = AuthzGateInput {
        principal_tenant,
        resource_tenant,
        has_diagnostics: !record.diagnostic_policy_ids.is_empty(),
        matching_permits: usize::from(record.vector.permit_matched),
        matching_forbids: usize::from(!record.vector.forbid_absent),
        input_admissible: record.vector.input_admissible,
    };
    decide(&gate_input)
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn symbolic_tenant_id() -> TenantId {
        let Ok(t0) = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab") else {
            unreachable!();
        };
        let Ok(t1) = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ac") else {
            unreachable!();
        };
        let choice: u8 = kani::any();
        match choice {
            0 => TenantId::nil(),
            1 => t0,
            _ => t1,
        }
    }

    #[kani::proof]
    #[kani::unwind(38)]
    #[kani::solver(cadical)]
    fn kani_authz_truth_table() {
        let principal_tenant = symbolic_tenant_id();
        let resource_tenant = symbolic_tenant_id();
        let has_diagnostics: bool = kani::any();
        let matching_permits: usize = kani::any();
        let matching_forbids: usize = kani::any();
        let input_admissible: bool = kani::any();

        let input = AuthzGateInput {
            principal_tenant: &principal_tenant,
            resource_tenant: &resource_tenant,
            has_diagnostics,
            matching_permits,
            matching_forbids,
            input_admissible,
        };
        let decision = decide(&input);
        // Independent security invariants:
        // 1. Allow strictly requires non-nil same tenant, zero diagnostics, >= 1 permit, zero
        //    forbids, and admissible input.
        if decision == AuthzDecision::Allow {
            assert!(!principal_tenant.is_nil());
            assert!(!resource_tenant.is_nil());
            assert_eq!(principal_tenant, resource_tenant);
            assert!(!has_diagnostics);
            assert!(matching_permits >= 1);
            assert_eq!(matching_forbids, 0);
            assert!(input_admissible);
        }
        // 2. Any single deny condition (including nil tenant) independently forces Deny.
        if principal_tenant.is_nil()
            || principal_tenant != resource_tenant
            || has_diagnostics
            || matching_permits == 0
            || matching_forbids > 0
            || !input_admissible
        {
            assert_eq!(decision, AuthzDecision::Deny);
        } else {
            assert_eq!(decision, AuthzDecision::Allow);
        }
        kani::cover!(decision == AuthzDecision::Allow);
        kani::cover!(decision == AuthzDecision::Deny);
        kani::cover!(
            principal_tenant.is_nil()
                && resource_tenant.is_nil()
                && decision == AuthzDecision::Deny
        );
    }

    #[kani::proof]
    #[kani::unwind(38)]
    #[kani::solver(cadical)]
    fn kani_authz_cross_tenant_deny() {
        let principal_tenant = symbolic_tenant_id();
        let resource_tenant = symbolic_tenant_id();
        kani::assume(principal_tenant != resource_tenant);
        let has_diagnostics: bool = kani::any();
        let matching_permits: usize = kani::any();
        let matching_forbids: usize = kani::any();
        let input_admissible: bool = kani::any();

        let input = AuthzGateInput {
            principal_tenant: &principal_tenant,
            resource_tenant: &resource_tenant,
            has_diagnostics,
            matching_permits,
            matching_forbids,
            input_admissible,
        };
        let decision = decide(&input);
        assert_eq!(decision, AuthzDecision::Deny);
        kani::cover!(
            decision == AuthzDecision::Deny
                && !has_diagnostics
                && matching_permits >= 1
                && matching_forbids == 0
                && input_admissible
        );
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeSet;
    use alloc::string::String;

    use munio_contracts::authz::{AuthzDenyReason, AuthzFiveTermVector};
    use munio_contracts::digest::{AUTHZ_INPUT_DIGEST_PROFILE, Sha256Digest};
    use munio_contracts::ids::TenantIdError;

    use super::*;

    #[test]
    fn exhaustive_truth_table_and_cross_tenant_deny() -> Result<(), TenantIdError> {
        let t1 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let t2 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ac")?;

        for same_tenant in [false, true] {
            for has_diagnostics in [false, true] {
                for matching_permits in [0usize, 1, 3] {
                    for matching_forbids in [0usize, 1, 2] {
                        for input_admissible in [false, true] {
                            let input = AuthzGateInput {
                                principal_tenant: &t1,
                                resource_tenant: if same_tenant { &t1 } else { &t2 },
                                has_diagnostics,
                                matching_permits,
                                matching_forbids,
                                input_admissible,
                            };
                            let expected = if same_tenant
                                && !has_diagnostics
                                && matching_permits >= 1
                                && matching_forbids == 0
                                && input_admissible
                            {
                                AuthzDecision::Allow
                            } else {
                                AuthzDecision::Deny
                            };
                            assert_eq!(decide(&input), expected);
                        }
                    }
                }
            }
        }
        // Nil tenant is always denied even when principal and resource both carry nil.
        let nil = TenantId::nil();
        assert_eq!(
            decide(&AuthzGateInput {
                principal_tenant: &nil,
                resource_tenant: &nil,
                has_diagnostics: false,
                matching_permits: 1,
                matching_forbids: 0,
                input_admissible: true,
            }),
            AuthzDecision::Deny
        );
        Ok(())
    }

    #[test]
    fn decide_record_enforces_invariants_and_all_five_terms() -> Result<(), TenantIdError> {
        let t1 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let t2 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ac")?;

        let allow = AuthzDecisionRecord {
            decision: AuthzDecision::Allow,
            deny_reason: None,
            vector: AuthzFiveTermVector {
                diagnostics_empty: true,
                permit_matched: true,
                forbid_absent: true,
                tenant_equal: true,
                input_admissible: true,
            },
            principal_tenant: Some(t1.clone()),
            resource_tenant: Some(t1.clone()),
            determining_policy_ids: BTreeSet::from([String::from("p1")]),
            diagnostic_policy_ids: BTreeSet::new(),
            input_digest: Some(Sha256Digest::from_bytes([0x22; 32])),
            input_digest_profile: Some(String::from(AUTHZ_INPUT_DIGEST_PROFILE)),
            evaluator_revision: String::from("munio-authz-subset@0.1.0"),
        };
        assert_eq!(decide_record(&allow), AuthzDecision::Allow);

        // Tampered record with Allow decision despite invalid evaluator_revision fails closed
        // even when all five gate terms are true.
        let mut tampered_rev = allow.clone();
        tampered_rev.evaluator_revision = String::new();
        assert_eq!(decide_record(&tampered_rev), AuthzDecision::Deny);

        // Tampered record with Allow decision despite missing input_digest or wrong profile fails closed.
        let mut tampered_digest = allow.clone();
        tampered_digest.input_digest = None;
        tampered_digest.input_digest_profile = None;
        assert_eq!(decide_record(&tampered_digest), AuthzDecision::Deny);

        let mut tampered_profile = allow.clone();
        tampered_profile.input_digest_profile = Some(String::from("munio:wrong:v1"));
        assert_eq!(decide_record(&tampered_profile), AuthzDecision::Deny);

        // Tampered record with Allow decision despite empty determining_policy_ids fails closed.
        let mut tampered_det = allow.clone();
        tampered_det.determining_policy_ids.clear();
        assert_eq!(decide_record(&tampered_det), AuthzDecision::Deny);

        // Tampered record with Allow decision despite non-empty diagnostics fails closed.
        let mut tampered = allow.clone();
        tampered.diagnostic_policy_ids.insert(String::from("p1"));
        assert_eq!(decide_record(&tampered), AuthzDecision::Deny);

        // Valid deny records always fail closed through the gate.
        let mut deny_default = allow.clone();
        deny_default.decision = AuthzDecision::Deny;
        deny_default.deny_reason = Some(AuthzDenyReason::DefaultDeny);
        deny_default.vector.permit_matched = false;
        deny_default.determining_policy_ids.clear();
        assert_eq!(deny_default.validate_invariants(), Ok(()));
        assert_eq!(decide_record(&deny_default), AuthzDecision::Deny);

        let mut deny_inadmissible = allow.clone();
        deny_inadmissible.decision = AuthzDecision::Deny;
        deny_inadmissible.deny_reason = Some(AuthzDenyReason::Validation);
        deny_inadmissible.vector.input_admissible = false;
        deny_inadmissible.vector.permit_matched = false;
        deny_inadmissible.vector.tenant_equal = false;
        deny_inadmissible.principal_tenant = None;
        deny_inadmissible.resource_tenant = None;
        deny_inadmissible.determining_policy_ids.clear();
        assert_eq!(deny_inadmissible.validate_invariants(), Ok(()));
        assert_eq!(decide_record(&deny_inadmissible), AuthzDecision::Deny);

        let mut deny_tenant = allow.clone();
        deny_tenant.decision = AuthzDecision::Deny;
        deny_tenant.deny_reason = Some(AuthzDenyReason::TenantMismatch);
        deny_tenant.vector.tenant_equal = false;
        deny_tenant.resource_tenant = Some(t2);
        assert_eq!(deny_tenant.validate_invariants(), Ok(()));
        assert_eq!(decide_record(&deny_tenant), AuthzDecision::Deny);

        let mut deny_forbid = allow;
        deny_forbid.decision = AuthzDecision::Deny;
        deny_forbid.deny_reason = Some(AuthzDenyReason::ForbidOverride);
        deny_forbid.vector.forbid_absent = false;
        assert_eq!(deny_forbid.validate_invariants(), Ok(()));
        assert_eq!(decide_record(&deny_forbid), AuthzDecision::Deny);
        Ok(())
    }
}

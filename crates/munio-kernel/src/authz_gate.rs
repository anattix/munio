//! Total pure authorization decision gate (`ALLOW` iff zero diagnostics, >= 1 permit,
//! zero forbid, and strict tenant equality).

use munio_contracts::ids::TenantId;

/// Deterministic authorization outcome returned by [`decide`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthzDecision {
    /// Request is explicitly permitted within the same tenant with zero errors and zero forbids.
    Allow,
    /// Request is denied (default-deny, forbid override, diagnostic error, or tenant mismatch).
    Deny,
}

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
}

/// Evaluate the total authorization truth table over `input`.
///
/// Returns [`AuthzDecision::Allow`] if and only if:
/// - `input.principal_tenant == input.resource_tenant`, AND
/// - `!input.has_diagnostics`, AND
/// - `input.matching_permits >= 1`, AND
/// - `input.matching_forbids == 0`.
///
/// Every other combination fails closed with [`AuthzDecision::Deny`].
#[must_use]
pub fn decide(input: &AuthzGateInput<'_>) -> AuthzDecision {
    if input.principal_tenant == input.resource_tenant
        && !input.has_diagnostics
        && input.matching_permits >= 1
        && input.matching_forbids == 0
    {
        AuthzDecision::Allow
    } else {
        AuthzDecision::Deny
    }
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
        if kani::any() { t0 } else { t1 }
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

        let input = AuthzGateInput {
            principal_tenant: &principal_tenant,
            resource_tenant: &resource_tenant,
            has_diagnostics,
            matching_permits,
            matching_forbids,
        };
        let decision = decide(&input);
        // Independent security invariants:
        // 1. Allow strictly requires same tenant, zero diagnostics, >= 1 permit, zero forbids.
        if decision == AuthzDecision::Allow {
            assert_eq!(principal_tenant, resource_tenant);
            assert!(!has_diagnostics);
            assert!(matching_permits >= 1);
            assert_eq!(matching_forbids, 0);
        }
        // 2. Any single deny condition independently forces Deny.
        if principal_tenant != resource_tenant
            || has_diagnostics
            || matching_permits == 0
            || matching_forbids > 0
        {
            assert_eq!(decision, AuthzDecision::Deny);
        } else {
            assert_eq!(decision, AuthzDecision::Allow);
        }
        kani::cover!(decision == AuthzDecision::Allow);
        kani::cover!(decision == AuthzDecision::Deny);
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

        let input = AuthzGateInput {
            principal_tenant: &principal_tenant,
            resource_tenant: &resource_tenant,
            has_diagnostics,
            matching_permits,
            matching_forbids,
        };
        let decision = decide(&input);
        assert_eq!(decision, AuthzDecision::Deny);
        kani::cover!(
            decision == AuthzDecision::Deny
                && !has_diagnostics
                && matching_permits >= 1
                && matching_forbids == 0
        );
    }
}

#[cfg(test)]
mod tests {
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
                        let input = AuthzGateInput {
                            principal_tenant: &t1,
                            resource_tenant: if same_tenant { &t1 } else { &t2 },
                            has_diagnostics,
                            matching_permits,
                            matching_forbids,
                        };
                        let expected = if same_tenant
                            && !has_diagnostics
                            && matching_permits >= 1
                            && matching_forbids == 0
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
        Ok(())
    }
}

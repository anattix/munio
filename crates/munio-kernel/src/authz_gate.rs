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

/// Core boolean truth table over tenant equality, diagnostics, permit presence, and forbid presence.
#[must_use]
const fn decide_core(
    same_tenant: bool,
    has_diagnostics: bool,
    has_permit: bool,
    has_forbid: bool,
) -> AuthzDecision {
    if same_tenant && !has_diagnostics && has_permit && !has_forbid {
        AuthzDecision::Allow
    } else {
        AuthzDecision::Deny
    }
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
    decide_core(
        input.principal_tenant == input.resource_tenant,
        input.has_diagnostics,
        input.matching_permits >= 1,
        input.matching_forbids > 0,
    )
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::solver(cadical)]
    fn kani_authz_truth_table() {
        let same_tenant: bool = kani::any();
        let has_diagnostics: bool = kani::any();
        let has_permit: bool = kani::any();
        let has_forbid: bool = kani::any();

        let decision = decide_core(same_tenant, has_diagnostics, has_permit, has_forbid);
        let expected_allow = same_tenant && !has_diagnostics && has_permit && !has_forbid;
        if expected_allow {
            assert_eq!(decision, AuthzDecision::Allow);
        } else {
            assert_eq!(decision, AuthzDecision::Deny);
        }
    }

    #[kani::proof]
    #[kani::unwind(18)]
    #[kani::solver(cadical)]
    fn kani_authz_cross_tenant_deny() {
        let t1: [u8; 16] = kani::any();
        let t2: [u8; 16] = kani::any();
        kani::assume(t1 != t2);
        let has_diagnostics: bool = kani::any();
        let has_permit: bool = kani::any();
        let has_forbid: bool = kani::any();
        assert_eq!(
            decide_core(t1 == t2, has_diagnostics, has_permit, has_forbid),
            AuthzDecision::Deny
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

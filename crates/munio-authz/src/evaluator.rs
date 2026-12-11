//! Deterministic fail-closed authorization policy evaluator and pluggable [`PolicyEvaluator`] trait.

use std::collections::{BTreeMap, BTreeSet};

use munio_contracts::authz::{
    AuthzDecision, AuthzDecisionRecord, AuthzDenyReason, AuthzFiveTermVector,
};
use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::TenantId;

use crate::admissibility::check_admissibility;
use crate::model::{
    AuthzInput, AuthzRequest, EntityRecord, EntityUid, Expr, Policy, PolicyEffect, ScopeConstraint,
    Value,
};

/// Immutable evaluator identifier recorded on every [`AuthzDecisionRecord`].
pub const EVALUATOR_REVISION: &str = "munio-authz-subset@0.1.0";

/// Deterministic sentinel byte string hashed when canonical input serialization exceeds MCJ-1 bounds.
const CANONICAL_OVERFLOW_TAG: &[u8] = b"munio:authz:canonical-input-budget-exceeded";

/// Pluggable authorization evaluator trait allowing future verified backends to replace or
/// shadow the embedded native evaluator behind an identical contract.
pub trait PolicyEvaluator {
    /// Immutable identifier and version of this evaluator implementation.
    fn revision(&self) -> &'static str;

    /// Evaluate `input` deterministically using the caller-supplied SHA-256 hash function.
    fn evaluate_with_hasher<F>(&self, input: &AuthzInput, hash_bytes: F) -> AuthzDecisionRecord
    where
        F: Fn(&[u8]) -> Sha256Digest;
}

/// Embedded pure-Rust fail-closed policy evaluator for the admitted authorization subset.
#[derive(Debug, Clone, Copy, Default)]
pub struct NativePolicyEvaluator;

/// Convenience entry point executing [`NativePolicyEvaluator`] with a caller-supplied SHA-256 hasher.
#[must_use]
pub fn evaluate<F>(input: &AuthzInput, hash_bytes: F) -> AuthzDecisionRecord
where
    F: Fn(&[u8]) -> Sha256Digest,
{
    NativePolicyEvaluator.evaluate_with_hasher(input, hash_bytes)
}

fn find_entity_tenant(input: &AuthzInput, uid: &EntityUid) -> TenantId {
    input
        .entities
        .iter()
        .find(|e| e.uid == *uid)
        .map_or_else(TenantId::nil, |e| e.tenant.clone())
}

/// Return `true` iff `candidate == ancestor` or `ancestor` is reachable via parent edges.
fn is_in_hierarchy(
    candidate: &EntityUid,
    ancestor: &EntityUid,
    entities: &BTreeMap<&EntityUid, &EntityRecord>,
) -> bool {
    if candidate == ancestor {
        return true;
    }
    let mut visited: BTreeSet<&EntityUid> = BTreeSet::new();
    let mut stack: Vec<&EntityUid> = vec![candidate];
    while let Some(curr) = stack.pop() {
        if !visited.insert(curr) {
            continue;
        }
        if let Some(rec) = entities.get(curr) {
            for parent in &rec.parents {
                if parent == ancestor {
                    return true;
                }
                if !visited.contains(parent) {
                    stack.push(parent);
                }
            }
        }
    }
    false
}

fn scope_matches(
    constraint: &ScopeConstraint,
    target: &EntityUid,
    entities: &BTreeMap<&EntityUid, &EntityRecord>,
) -> bool {
    match constraint {
        ScopeConstraint::Any => true,
        ScopeConstraint::Equals(expected) => target == expected,
        ScopeConstraint::In(ancestor) => is_in_hierarchy(target, ancestor, entities),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EvalDiagnostic;

fn eval_expr(
    expr: &Expr,
    request: &AuthzRequest,
    entities: &BTreeMap<&EntityUid, &EntityRecord>,
) -> Result<Value, EvalDiagnostic> {
    match expr {
        Expr::Bool(b) => Ok(Value::Bool(*b)),
        Expr::Int(n) => Ok(Value::Int(*n)),
        Expr::String(s) => Ok(Value::String(s.clone())),
        Expr::Entity(uid) => Ok(Value::Entity(uid.clone())),
        Expr::Principal => Ok(Value::Entity(request.principal.clone())),
        Expr::Action => Ok(Value::Entity(request.action.clone())),
        Expr::Resource => Ok(Value::Entity(request.resource.clone())),
        Expr::ContextAttr(attr) => request.context.get(attr).cloned().ok_or(EvalDiagnostic),
        Expr::GetAttr { target, attr } => {
            let Value::Entity(uid) = eval_expr(target, request, entities)? else {
                return Err(EvalDiagnostic);
            };
            let rec = entities.get(&uid).ok_or(EvalDiagnostic)?;
            rec.attrs.get(attr).cloned().ok_or(EvalDiagnostic)
        }
        Expr::HasAttr { target, attr } => {
            let Value::Entity(uid) = eval_expr(target, request, entities)? else {
                return Err(EvalDiagnostic);
            };
            let rec = entities.get(&uid).ok_or(EvalDiagnostic)?;
            Ok(Value::Bool(rec.attrs.contains_key(attr)))
        }
        Expr::In { lhs, rhs } => {
            let Value::Entity(l_uid) = eval_expr(lhs, request, entities)? else {
                return Err(EvalDiagnostic);
            };
            let Value::Entity(r_uid) = eval_expr(rhs, request, entities)? else {
                return Err(EvalDiagnostic);
            };
            Ok(Value::Bool(is_in_hierarchy(&l_uid, &r_uid, entities)))
        }
        Expr::Eq { lhs, rhs } => {
            let l_val = eval_expr(lhs, request, entities)?;
            let r_val = eval_expr(rhs, request, entities)?;
            Ok(Value::Bool(l_val == r_val))
        }
        Expr::Not(inner) => {
            let Value::Bool(b) = eval_expr(inner, request, entities)? else {
                return Err(EvalDiagnostic);
            };
            Ok(Value::Bool(!b))
        }
        Expr::And { lhs, rhs } => {
            let Value::Bool(l_bool) = eval_expr(lhs, request, entities)? else {
                return Err(EvalDiagnostic);
            };
            if !l_bool {
                return Ok(Value::Bool(false));
            }
            let Value::Bool(r_bool) = eval_expr(rhs, request, entities)? else {
                return Err(EvalDiagnostic);
            };
            Ok(Value::Bool(r_bool))
        }
        Expr::Or { lhs, rhs } => {
            let Value::Bool(l_bool) = eval_expr(lhs, request, entities)? else {
                return Err(EvalDiagnostic);
            };
            if l_bool {
                return Ok(Value::Bool(true));
            }
            let Value::Bool(r_bool) = eval_expr(rhs, request, entities)? else {
                return Err(EvalDiagnostic);
            };
            Ok(Value::Bool(r_bool))
        }
        Expr::ExtensionCall { .. } => Err(EvalDiagnostic),
    }
}

fn eval_policy(
    policy: &Policy,
    request: &AuthzRequest,
    entities: &BTreeMap<&EntityUid, &EntityRecord>,
) -> Result<bool, EvalDiagnostic> {
    if !scope_matches(&policy.principal, &request.principal, entities)
        || !scope_matches(&policy.action, &request.action, entities)
        || !scope_matches(&policy.resource, &request.resource, entities)
    {
        return Ok(false);
    }
    let Some(cond) = &policy.condition else {
        return Ok(true);
    };
    match eval_expr(cond, request, entities)? {
        Value::Bool(matched) => Ok(matched),
        _ => Err(EvalDiagnostic),
    }
}

impl PolicyEvaluator for NativePolicyEvaluator {
    fn revision(&self) -> &'static str {
        EVALUATOR_REVISION
    }

    fn evaluate_with_hasher<F>(&self, input: &AuthzInput, hash_bytes: F) -> AuthzDecisionRecord
    where
        F: Fn(&[u8]) -> Sha256Digest,
    {
        let canonical = input.to_canonical_json().ok();
        let input_digest = match &canonical {
            Some(text) => hash_bytes(text.as_bytes()),
            None => hash_bytes(CANONICAL_OVERFLOW_TAG),
        };
        let canonical_len = canonical.as_ref().map(String::len);

        let admitted = match check_admissibility(input, canonical_len) {
            Ok(snapshot) => snapshot,
            Err(reason) => {
                let principal_tenant = find_entity_tenant(input, &input.request.principal);
                let resource_tenant = find_entity_tenant(input, &input.request.resource);
                let tenant_equal = principal_tenant == resource_tenant;
                return AuthzDecisionRecord {
                    decision: AuthzDecision::Deny,
                    deny_reason: Some(reason),
                    vector: AuthzFiveTermVector {
                        diagnostics_empty: true,
                        permit_matched: false,
                        forbid_absent: true,
                        tenant_equal,
                        input_admissible: false,
                    },
                    principal_tenant,
                    resource_tenant,
                    determining_policy_ids: BTreeSet::new(),
                    diagnostic_policy_ids: BTreeSet::new(),
                    input_digest,
                    evaluator_revision: self.revision().to_owned(),
                };
            }
        };

        let mut matching_permits = BTreeSet::new();
        let mut matching_forbids = BTreeSet::new();
        let mut diagnostic_policy_ids = BTreeSet::new();

        for policy in &input.policies {
            match eval_policy(policy, &input.request, &admitted.entities) {
                Ok(true) => match policy.effect {
                    PolicyEffect::Permit => {
                        matching_permits.insert(policy.id.clone());
                    }
                    PolicyEffect::Forbid => {
                        matching_forbids.insert(policy.id.clone());
                    }
                },
                Ok(false) => {}
                Err(EvalDiagnostic) => {
                    diagnostic_policy_ids.insert(policy.id.clone());
                }
            }
        }

        let principal_tenant = admitted
            .entities
            .get(&input.request.principal)
            .map_or_else(TenantId::nil, |e| e.tenant.clone());
        let resource_tenant = admitted
            .entities
            .get(&input.request.resource)
            .map_or_else(TenantId::nil, |e| e.tenant.clone());

        let vector = AuthzFiveTermVector {
            diagnostics_empty: diagnostic_policy_ids.is_empty(),
            permit_matched: !matching_permits.is_empty(),
            forbid_absent: matching_forbids.is_empty(),
            tenant_equal: principal_tenant == resource_tenant,
            input_admissible: true,
        };

        let determining_policy_ids = if !matching_forbids.is_empty() {
            matching_forbids
        } else {
            matching_permits
        };

        let (decision, deny_reason) = if vector.is_allow() {
            (AuthzDecision::Allow, None)
        } else if !vector.diagnostics_empty {
            (AuthzDecision::Deny, Some(AuthzDenyReason::DiagnosticError))
        } else if !vector.forbid_absent {
            (AuthzDecision::Deny, Some(AuthzDenyReason::ForbidOverride))
        } else if !vector.tenant_equal {
            (AuthzDecision::Deny, Some(AuthzDenyReason::TenantMismatch))
        } else {
            (AuthzDecision::Deny, Some(AuthzDenyReason::DefaultDeny))
        };

        AuthzDecisionRecord {
            decision,
            deny_reason,
            vector,
            principal_tenant,
            resource_tenant,
            determining_policy_ids,
            diagnostic_policy_ids,
            input_digest,
            evaluator_revision: self.revision().to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        ActionSchema, AttrType, AuthzSchema, EntitySchema, EvalBudget, SnapshotRevisions,
    };

    fn test_hash(bytes: &[u8]) -> Sha256Digest {
        let mut out = [0u8; 32];
        for (idx, &b) in bytes.iter().enumerate() {
            out[idx % 32] ^= b.wrapping_add(u8::try_from(idx % 251).unwrap_or(0));
        }
        Sha256Digest::from_bytes(out)
    }

    fn fixture() -> Result<AuthzInput, Box<dyn std::error::Error>> {
        let t1 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let d = Sha256Digest::from_bytes([0x55; 32]);
        let entity_types = BTreeMap::from([
            (
                "User".to_owned(),
                EntitySchema {
                    attrs: BTreeMap::from([
                        ("active".to_owned(), AttrType::Bool),
                        ("level".to_owned(), AttrType::Int),
                        ("note".to_owned(), AttrType::String),
                    ]),
                    allowed_parent_types: BTreeSet::from(["Group".to_owned()]),
                },
            ),
            (
                "Group".to_owned(),
                EntitySchema {
                    attrs: BTreeMap::new(),
                    allowed_parent_types: BTreeSet::from(["Group".to_owned()]),
                },
            ),
            ("Plan".to_owned(), EntitySchema::default()),
        ]);
        let actions = BTreeMap::from([(
            "validate".to_owned(),
            ActionSchema {
                principal_types: BTreeSet::from(["User".to_owned()]),
                resource_types: BTreeSet::from(["Plan".to_owned()]),
                required_context: BTreeMap::from([("env".to_owned(), AttrType::String)]),
                optional_context: BTreeMap::from([("opt".to_owned(), AttrType::Bool)]),
            },
        )]);

        Ok(AuthzInput {
            schema: AuthzSchema {
                entity_types,
                actions,
            },
            policies: vec![Policy {
                id: "p-allow".to_owned(),
                effect: PolicyEffect::Permit,
                principal: ScopeConstraint::In(EntityUid::new("Group", "root")),
                action: ScopeConstraint::Equals(EntityUid::new("Action", "validate")),
                resource: ScopeConstraint::Equals(EntityUid::new("Plan", "p1")),
                condition: Some(Expr::And {
                    lhs: Box::new(Expr::HasAttr {
                        target: Box::new(Expr::Principal),
                        attr: "active".to_owned(),
                    }),
                    rhs: Box::new(Expr::Eq {
                        lhs: Box::new(Expr::GetAttr {
                            target: Box::new(Expr::Principal),
                            attr: "active".to_owned(),
                        }),
                        rhs: Box::new(Expr::Bool(true)),
                    }),
                }),
            }],
            entities: vec![
                EntityRecord {
                    uid: EntityUid::new("User", "alice"),
                    tenant: t1.clone(),
                    parents: BTreeSet::from([EntityUid::new("Group", "ops")]),
                    attrs: BTreeMap::from([
                        ("active".to_owned(), Value::Bool(true)),
                        ("level".to_owned(), Value::Int(3)),
                    ]),
                },
                EntityRecord {
                    uid: EntityUid::new("Group", "ops"),
                    tenant: t1.clone(),
                    parents: BTreeSet::from([EntityUid::new("Group", "root")]),
                    attrs: BTreeMap::new(),
                },
                EntityRecord {
                    uid: EntityUid::new("Group", "root"),
                    tenant: t1.clone(),
                    parents: BTreeSet::new(),
                    attrs: BTreeMap::new(),
                },
                EntityRecord {
                    uid: EntityUid::new("Plan", "p1"),
                    tenant: t1,
                    parents: BTreeSet::new(),
                    attrs: BTreeMap::new(),
                },
            ],
            request: AuthzRequest {
                principal: EntityUid::new("User", "alice"),
                action: EntityUid::new("Action", "validate"),
                resource: EntityUid::new("Plan", "p1"),
                context: BTreeMap::from([("env".to_owned(), Value::String("prod".to_owned()))]),
            },
            revisions: SnapshotRevisions {
                expected_policy_digest: d,
                actual_policy_digest: d,
                expected_schema_digest: d,
                actual_schema_digest: d,
            },
            budget: EvalBudget::default(),
        })
    }

    #[test]
    fn evaluates_permit_forbid_diagnostics_short_circuit_and_cross_type_eq()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = fixture()?;
        let allow = evaluate(&base, test_hash);
        assert_eq!(allow.decision, AuthzDecision::Allow);
        assert_eq!(allow.deny_reason, None);
        assert_eq!(allow.validate_invariants(), Ok(()));
        assert_eq!(
            allow.determining_policy_ids,
            BTreeSet::from(["p-allow".to_owned()])
        );
        assert_eq!(allow.evaluator_revision, EVALUATOR_REVISION);

        // Short-circuit `true || error` and `false && error` produce zero diagnostics!
        let mut sc = base.clone();
        sc.policies[0].condition = Some(Expr::And {
            lhs: Box::new(Expr::Or {
                lhs: Box::new(Expr::Bool(true)),
                rhs: Box::new(Expr::GetAttr {
                    target: Box::new(Expr::Principal),
                    attr: "note".to_owned(),
                }),
            }),
            rhs: Box::new(Expr::Not(Box::new(Expr::And {
                lhs: Box::new(Expr::Bool(false)),
                rhs: Box::new(Expr::ContextAttr("opt".to_owned())),
            }))),
        });
        let sc_rec = evaluate(&sc, test_hash);
        assert_eq!(sc_rec.decision, AuthzDecision::Allow);
        assert!(sc_rec.diagnostic_policy_ids.is_empty());

        // Cross-type `==` evaluates to `false` with zero diagnostics.
        let mut xtype = base.clone();
        xtype.policies[0].condition = Some(Expr::Not(Box::new(Expr::Eq {
            lhs: Box::new(Expr::Int(1)),
            rhs: Box::new(Expr::String("1".to_owned())),
        })));
        let xtype_rec = evaluate(&xtype, test_hash);
        assert_eq!(xtype_rec.decision, AuthzDecision::Allow);
        assert!(xtype_rec.diagnostic_policy_ids.is_empty());

        // Permit + error strengthening -> DiagnosticError denies even with another matching permit.
        let mut diag = base.clone();
        diag.policies.push(Policy {
            id: "p-err".to_owned(),
            effect: PolicyEffect::Permit,
            principal: ScopeConstraint::Any,
            action: ScopeConstraint::Any,
            resource: ScopeConstraint::Any,
            condition: Some(Expr::GetAttr {
                target: Box::new(Expr::Principal),
                attr: "note".to_owned(),
            }),
        });
        let diag_rec = evaluate(&diag, test_hash);
        assert_eq!(diag_rec.decision, AuthzDecision::Deny);
        assert_eq!(diag_rec.deny_reason, Some(AuthzDenyReason::DiagnosticError));
        assert_eq!(
            diag_rec.diagnostic_policy_ids,
            BTreeSet::from(["p-err".to_owned()])
        );
        assert_eq!(diag_rec.validate_invariants(), Ok(()));

        // Forbid overrides permit and populates determining_policy_ids with forbid IDs only.
        let mut forbid = base.clone();
        forbid.policies.push(Policy {
            id: "p-forbid".to_owned(),
            effect: PolicyEffect::Forbid,
            principal: ScopeConstraint::Any,
            action: ScopeConstraint::Any,
            resource: ScopeConstraint::Any,
            condition: None,
        });
        let forbid_rec = evaluate(&forbid, test_hash);
        assert_eq!(forbid_rec.decision, AuthzDecision::Deny);
        assert_eq!(
            forbid_rec.deny_reason,
            Some(AuthzDenyReason::ForbidOverride)
        );
        assert_eq!(
            forbid_rec.determining_policy_ids,
            BTreeSet::from(["p-forbid".to_owned()])
        );
        assert_eq!(forbid_rec.validate_invariants(), Ok(()));

        // Cross-tenant request denied with TenantMismatch.
        let mut xten = base.clone();
        xten.entities[3].tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ac")?;
        let xten_rec = evaluate(&xten, test_hash);
        assert_eq!(xten_rec.decision, AuthzDecision::Deny);
        assert_eq!(xten_rec.deny_reason, Some(AuthzDenyReason::TenantMismatch));
        assert_eq!(xten_rec.validate_invariants(), Ok(()));

        // Default deny when zero permits match.
        let mut no_perm = base;
        no_perm.policies.clear();
        let no_perm_rec = evaluate(&no_perm, test_hash);
        assert_eq!(no_perm_rec.decision, AuthzDecision::Deny);
        assert_eq!(no_perm_rec.deny_reason, Some(AuthzDenyReason::DefaultDeny));
        assert_eq!(no_perm_rec.validate_invariants(), Ok(()));
        Ok(())
    }

    #[test]
    fn evaluates_all_diagnostic_error_paths_and_inadmissible_fallback()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = fixture()?;
        let bad_exprs = [
            // Non-bool top-level condition.
            Expr::Int(5),
            // GetAttr on non-entity target.
            Expr::GetAttr {
                target: Box::new(Expr::Int(1)),
                attr: "active".to_owned(),
            },
            // GetAttr on missing entity literal.
            Expr::GetAttr {
                target: Box::new(Expr::Entity(EntityUid::new("User", "nobody"))),
                attr: "active".to_owned(),
            },
            // HasAttr on non-entity target.
            Expr::HasAttr {
                target: Box::new(Expr::Bool(true)),
                attr: "active".to_owned(),
            },
            // HasAttr on missing entity literal.
            Expr::HasAttr {
                target: Box::new(Expr::Entity(EntityUid::new("User", "nobody"))),
                attr: "active".to_owned(),
            },
            // In on non-entity lhs / rhs.
            Expr::In {
                lhs: Box::new(Expr::Int(1)),
                rhs: Box::new(Expr::Principal),
            },
            Expr::In {
                lhs: Box::new(Expr::Principal),
                rhs: Box::new(Expr::Int(1)),
            },
            // Not on non-bool.
            Expr::Not(Box::new(Expr::Int(1))),
            // And non-bool lhs / rhs.
            Expr::And {
                lhs: Box::new(Expr::Int(1)),
                rhs: Box::new(Expr::Bool(true)),
            },
            Expr::And {
                lhs: Box::new(Expr::Bool(true)),
                rhs: Box::new(Expr::Int(1)),
            },
            // Or non-bool lhs / rhs.
            Expr::Or {
                lhs: Box::new(Expr::Int(1)),
                rhs: Box::new(Expr::Bool(false)),
            },
            Expr::Or {
                lhs: Box::new(Expr::Bool(false)),
                rhs: Box::new(Expr::Int(1)),
            },
            // Missing optional context attribute.
            Expr::ContextAttr("opt".to_owned()),
        ];

        for expr in bad_exprs {
            let mut case = base.clone();
            case.policies[0].condition = Some(expr);
            let rec = evaluate(&case, test_hash);
            assert_eq!(rec.decision, AuthzDecision::Deny);
            assert_eq!(rec.deny_reason, Some(AuthzDenyReason::DiagnosticError));
            assert_eq!(rec.validate_invariants(), Ok(()));
        }

        // Inadmissible input with missing resource falls back to nil tenant and passes invariants.
        let mut missing_res = base.clone();
        missing_res.entities.pop();
        let rec = evaluate(&missing_res, test_hash);
        assert_eq!(rec.decision, AuthzDecision::Deny);
        assert_eq!(
            rec.deny_reason,
            Some(AuthzDenyReason::IncompleteEntityClosure)
        );
        assert_eq!(rec.resource_tenant, TenantId::nil());
        assert_eq!(rec.validate_invariants(), Ok(()));

        // Direct `eval_expr` coverage for ExtensionCall fail-closed branch.
        let entity_map: BTreeMap<&EntityUid, &EntityRecord> =
            base.entities.iter().map(|e| (&e.uid, e)).collect();
        assert_eq!(
            eval_expr(
                &Expr::ExtensionCall {
                    name: "ip".to_owned(),
                    args: vec![],
                },
                &base.request,
                &entity_map,
            ),
            Err(EvalDiagnostic)
        );
        Ok(())
    }

    #[test]
    fn enforces_scope_mismatches_and_hierarchy_membership_boundaries()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut base = fixture()?;
        let t1 = base.entities[0].tenant.clone();
        // Add an extra action, unrelated group, and transitive grandparent to exercise all scope & hierarchy branches.
        if let Some(ac) = base.schema.actions.get("validate").cloned() {
            base.schema.actions.insert("apply".to_owned(), ac);
        }
        base.entities.push(EntityRecord {
            uid: EntityUid::new("Group", "other"),
            tenant: t1,
            parents: BTreeSet::new(),
            attrs: BTreeMap::new(),
        });
        base.policies[0].condition = None;

        // Reflexive (User::alice in User::alice) -> Allow.
        let mut refl = base.clone();
        refl.policies[0].principal = ScopeConstraint::In(EntityUid::new("User", "alice"));
        assert_eq!(evaluate(&refl, test_hash).decision, AuthzDecision::Allow);

        // Transitive grandparent (User::alice -> Group::ops -> Group::root) -> Allow.
        let mut trans = base.clone();
        trans.policies[0].principal = ScopeConstraint::In(EntityUid::new("Group", "root"));
        assert_eq!(evaluate(&trans, test_hash).decision, AuthzDecision::Allow);

        // Non-member group (User::alice not in Group::other) -> DefaultDeny.
        let mut non_member = base.clone();
        non_member.policies[0].principal = ScopeConstraint::In(EntityUid::new("Group", "other"));
        let nm = evaluate(&non_member, test_hash);
        assert_eq!(nm.decision, AuthzDecision::Deny);
        assert_eq!(nm.deny_reason, Some(AuthzDenyReason::DefaultDeny));

        // Action scope mismatch with matching principal and resource -> DefaultDeny.
        let mut bad_action = base.clone();
        bad_action.policies[0].principal = ScopeConstraint::Equals(EntityUid::new("User", "alice"));
        bad_action.policies[0].action = ScopeConstraint::Equals(EntityUid::new("Action", "apply"));
        bad_action.policies[0].resource = ScopeConstraint::Equals(EntityUid::new("Plan", "p1"));
        let ba = evaluate(&bad_action, test_hash);
        assert_eq!(ba.decision, AuthzDecision::Deny);
        assert_eq!(ba.deny_reason, Some(AuthzDenyReason::DefaultDeny));

        // Resource scope mismatch with matching principal and action -> DefaultDeny.
        let mut bad_res = base;
        bad_res.policies[0].principal = ScopeConstraint::Equals(EntityUid::new("User", "alice"));
        bad_res.policies[0].action = ScopeConstraint::Equals(EntityUid::new("Action", "validate"));
        bad_res.policies[0].resource = ScopeConstraint::Equals(EntityUid::new("Plan", "other"));
        let br = evaluate(&bad_res, test_hash);
        assert_eq!(br.decision, AuthzDecision::Deny);
        assert_eq!(br.deny_reason, Some(AuthzDenyReason::DefaultDeny));
        Ok(())
    }
}

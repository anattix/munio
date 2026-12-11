//! Deterministic fail-closed authorization policy evaluator and pluggable [`PolicyEvaluator`] trait.

use std::collections::{BTreeMap, BTreeSet};

use munio_contracts::authz::{
    AuthzDecision, AuthzDecisionRecord, AuthzDenyReason, AuthzFiveTermVector,
};
use munio_contracts::digest::{
    AUTHZ_INPUT_DIGEST_PROFILE, DOMAIN_AUTHZ_INPUT_SHA256_TAG, DomainTag, Sha256Digest,
};
use munio_contracts::ids::TenantId;

use crate::admissibility::check_admissibility;
use crate::model::{
    AuthzInput, AuthzRequest, EntityRecord, EntityUid, Expr, HARD_MAX_INPUT_BYTES, Policy,
    PolicyEffect, ScopeConstraint, Value,
};

/// Immutable evaluator identifier recorded on every [`AuthzDecisionRecord`].
pub const EVALUATOR_REVISION: &str = "munio-authz-subset@0.1.0";

/// Pluggable authorization evaluator trait allowing future verified backends to replace or
/// shadow the embedded native evaluator behind an identical contract.
pub trait PolicyEvaluator {
    /// Immutable identifier and version of this evaluator implementation.
    fn revision(&self) -> &'static str;

    /// Evaluate `input` deterministically using the caller-supplied fallible domain-separated
    /// SHA-256 hash function.
    ///
    /// # Security
    ///
    /// Callers MUST supply `input.revisions` from an independently trusted source (never trusting
    /// self-supplied digests decoded from an untrusted [`AuthzInput`] document) and authenticate
    /// the request principal and entity snapshot at their own trust boundary.
    fn evaluate_with_hasher<F, E>(&self, input: &AuthzInput, hash_domain: F) -> AuthzDecisionRecord
    where
        F: Fn(DomainTag<'_>, &[u8]) -> Result<Sha256Digest, E>;
}

/// Embedded pure-Rust fail-closed policy evaluator for the admitted authorization subset.
#[derive(Debug, Clone, Copy, Default)]
pub struct NativePolicyEvaluator;

/// Convenience entry point executing [`NativePolicyEvaluator`] with a caller-supplied fallible
/// domain-separated SHA-256 hasher.
///
/// # Security
///
/// Callers MUST populate `input.revisions` from an independently trusted source (rather than
/// trusting revisions decoded from an untrusted [`AuthzInput`] payload) so `StaleSnapshot`
/// verification binds the schema, policy set, and entity snapshot to authoritative pins.
#[must_use]
pub fn evaluate<F, E>(input: &AuthzInput, hash_domain: F) -> AuthzDecisionRecord
where
    F: Fn(DomainTag<'_>, &[u8]) -> Result<Sha256Digest, E>,
{
    NativePolicyEvaluator.evaluate_with_hasher(input, hash_domain)
}

/// Order-independent tenant lookup for rejected inputs: returns `Some(tenant)` when every
/// matching entity record agrees on the same non-nil tenant, or `None` if absent, nil, or
/// conflicting across duplicate records.
fn find_entity_tenant(input: &AuthzInput, uid: &EntityUid) -> Option<TenantId> {
    let mut found: Option<&TenantId> = None;
    for entity in &input.entities {
        if entity.uid == *uid {
            if entity.tenant.is_nil() {
                return None;
            }
            match found {
                None => found = Some(&entity.tenant),
                Some(prev) if *prev == entity.tenant => {}
                Some(_) => return None,
            }
        }
    }
    found.cloned()
}

fn try_bounded_audit_digest<F, E>(
    input: &AuthzInput,
    hash_domain: &F,
) -> (Option<Sha256Digest>, Option<String>)
where
    F: Fn(DomainTag<'_>, &[u8]) -> Result<Sha256Digest, E>,
{
    let Ok(canonical) = input.to_canonical_json_bounded(HARD_MAX_INPUT_BYTES) else {
        return (None, None);
    };
    match hash_domain(DOMAIN_AUTHZ_INPUT_SHA256_TAG, canonical.as_bytes()) {
        Ok(digest) => (Some(digest), Some(AUTHZ_INPUT_DIGEST_PROFILE.to_owned())),
        Err(_) => (None, None),
    }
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
    principal_tenant: &TenantId,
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
            let Value::Entity(uid) = eval_expr(target, request, principal_tenant, entities)? else {
                return Err(EvalDiagnostic);
            };
            let rec = entities.get(&uid).ok_or(EvalDiagnostic)?;
            if rec.tenant != *principal_tenant {
                return Err(EvalDiagnostic);
            }
            rec.attrs.get(attr).cloned().ok_or(EvalDiagnostic)
        }
        Expr::HasAttr { target, attr } => {
            let Value::Entity(uid) = eval_expr(target, request, principal_tenant, entities)? else {
                return Err(EvalDiagnostic);
            };
            let rec = entities.get(&uid).ok_or(EvalDiagnostic)?;
            if rec.tenant != *principal_tenant {
                return Err(EvalDiagnostic);
            }
            Ok(Value::Bool(rec.attrs.contains_key(attr)))
        }
        Expr::In { lhs, rhs } => {
            let Value::Entity(l_uid) = eval_expr(lhs, request, principal_tenant, entities)? else {
                return Err(EvalDiagnostic);
            };
            let Value::Entity(r_uid) = eval_expr(rhs, request, principal_tenant, entities)? else {
                return Err(EvalDiagnostic);
            };
            Ok(Value::Bool(is_in_hierarchy(&l_uid, &r_uid, entities)))
        }
        Expr::Eq { lhs, rhs } => {
            let l_val = eval_expr(lhs, request, principal_tenant, entities)?;
            let r_val = eval_expr(rhs, request, principal_tenant, entities)?;
            Ok(Value::Bool(l_val == r_val))
        }
        Expr::Not(inner) => {
            let Value::Bool(b) = eval_expr(inner, request, principal_tenant, entities)? else {
                return Err(EvalDiagnostic);
            };
            Ok(Value::Bool(!b))
        }
        Expr::And { lhs, rhs } => {
            let Value::Bool(l_bool) = eval_expr(lhs, request, principal_tenant, entities)? else {
                return Err(EvalDiagnostic);
            };
            if !l_bool {
                return Ok(Value::Bool(false));
            }
            let Value::Bool(r_bool) = eval_expr(rhs, request, principal_tenant, entities)? else {
                return Err(EvalDiagnostic);
            };
            Ok(Value::Bool(r_bool))
        }
        Expr::Or { lhs, rhs } => {
            let Value::Bool(l_bool) = eval_expr(lhs, request, principal_tenant, entities)? else {
                return Err(EvalDiagnostic);
            };
            if l_bool {
                return Ok(Value::Bool(true));
            }
            let Value::Bool(r_bool) = eval_expr(rhs, request, principal_tenant, entities)? else {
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
    principal_tenant: &TenantId,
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
    match eval_expr(cond, request, principal_tenant, entities)? {
        Value::Bool(matched) => Ok(matched),
        _ => Err(EvalDiagnostic),
    }
}

impl PolicyEvaluator for NativePolicyEvaluator {
    fn revision(&self) -> &'static str {
        EVALUATOR_REVISION
    }

    fn evaluate_with_hasher<F, E>(&self, input: &AuthzInput, hash_domain: F) -> AuthzDecisionRecord
    where
        F: Fn(DomainTag<'_>, &[u8]) -> Result<Sha256Digest, E>,
    {
        let admitted = match check_admissibility(input, &hash_domain) {
            Ok(snapshot) => snapshot,
            Err(reason) => {
                let principal_tenant = find_entity_tenant(input, &input.request.principal);
                let resource_tenant = find_entity_tenant(input, &input.request.resource);
                let tenant_equal = matches!(
                    (&principal_tenant, &resource_tenant),
                    (Some(p), Some(r)) if p == r
                );
                let (input_digest, input_digest_profile) =
                    try_bounded_audit_digest(input, &hash_domain);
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
                    input_digest_profile,
                    evaluator_revision: self.revision().to_owned(),
                };
            }
        };

        let mut matching_permits = BTreeSet::new();
        let mut matching_forbids = BTreeSet::new();
        let mut diagnostic_policy_ids = BTreeSet::new();

        for policy in &input.policies {
            match eval_policy(
                policy,
                &input.request,
                admitted.principal_tenant,
                &admitted.entities,
            ) {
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

        let principal_tenant = Some(admitted.principal_tenant.clone());
        let resource_tenant = Some(admitted.resource_tenant.clone());

        let vector = AuthzFiveTermVector {
            diagnostics_empty: diagnostic_policy_ids.is_empty(),
            permit_matched: !matching_permits.is_empty(),
            forbid_absent: matching_forbids.is_empty(),
            tenant_equal: admitted.principal_tenant == admitted.resource_tenant,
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
            input_digest: Some(admitted.input_digest),
            input_digest_profile: Some(AUTHZ_INPUT_DIGEST_PROFILE.to_owned()),
            evaluator_revision: self.revision().to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use munio_contracts::digest::{
        DOMAIN_AUTHZ_ENTITIES_SNAPSHOT_SHA256_TAG, DOMAIN_AUTHZ_POLICY_SNAPSHOT_SHA256_TAG,
        DOMAIN_AUTHZ_SCHEMA_SNAPSHOT_SHA256_TAG,
    };

    use super::*;
    use crate::model::{
        ActionSchema, AttrType, AuthzSchema, EntitySchema, EvalBudget, SnapshotRevisions,
        canonical_entities_json, canonical_policies_json,
    };

    fn test_hash_domain(tag: DomainTag<'_>, bytes: &[u8]) -> Result<Sha256Digest, ()> {
        let mut state = [0x5Au8; 32];
        for (idx, &b) in tag.as_bytes().iter().chain(bytes.iter()).enumerate() {
            let slot = idx % 32;
            let prev = state[(slot + 31) % 32];
            state[slot] = state[slot].wrapping_mul(33).wrapping_add(b) ^ prev.rotate_left(3);
        }
        Ok(Sha256Digest::from_bytes(state))
    }

    fn sync_revisions(input: &mut AuthzInput) -> Result<(), Box<dyn std::error::Error>> {
        let schema_json = input.schema.to_canonical_json()?;
        let policies_json = canonical_policies_json(&input.policies)?;
        let entities_json = canonical_entities_json(&input.entities)?;
        let expected_schema_digest = test_hash_domain(
            DOMAIN_AUTHZ_SCHEMA_SNAPSHOT_SHA256_TAG,
            schema_json.as_bytes(),
        )
        .map_err(|()| "schema hash failed")?;
        let expected_policy_digest = test_hash_domain(
            DOMAIN_AUTHZ_POLICY_SNAPSHOT_SHA256_TAG,
            policies_json.as_bytes(),
        )
        .map_err(|()| "policy hash failed")?;
        let expected_entities_digest = test_hash_domain(
            DOMAIN_AUTHZ_ENTITIES_SNAPSHOT_SHA256_TAG,
            entities_json.as_bytes(),
        )
        .map_err(|()| "entities hash failed")?;
        input.revisions = SnapshotRevisions {
            expected_policy_digest,
            expected_schema_digest,
            expected_entities_digest,
        };
        Ok(())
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

        let mut input = AuthzInput {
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
                expected_schema_digest: d,
                expected_entities_digest: d,
            },
            budget: EvalBudget::default(),
        };
        sync_revisions(&mut input)?;
        Ok(input)
    }

    #[test]
    fn evaluates_permit_forbid_diagnostics_short_circuit_and_cross_type_eq()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = fixture()?;
        let allow = evaluate(&base, test_hash_domain);
        assert_eq!(allow.decision, AuthzDecision::Allow);
        assert_eq!(allow.deny_reason, None);
        assert_eq!(allow.validate_invariants(), Ok(()));
        assert!(allow.input_digest.is_some());
        assert_eq!(
            allow.input_digest_profile.as_deref(),
            Some(AUTHZ_INPUT_DIGEST_PROFILE)
        );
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
        sync_revisions(&mut sc)?;
        let sc_rec = evaluate(&sc, test_hash_domain);
        assert_eq!(sc_rec.decision, AuthzDecision::Allow);
        assert!(sc_rec.diagnostic_policy_ids.is_empty());

        // Cross-type `==` evaluates to `false` with zero diagnostics.
        let mut xtype = base.clone();
        xtype.policies[0].condition = Some(Expr::Not(Box::new(Expr::Eq {
            lhs: Box::new(Expr::Int(1)),
            rhs: Box::new(Expr::String("1".to_owned())),
        })));
        sync_revisions(&mut xtype)?;
        let xtype_rec = evaluate(&xtype, test_hash_domain);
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
        sync_revisions(&mut diag)?;
        let diag_rec = evaluate(&diag, test_hash_domain);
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
        sync_revisions(&mut forbid)?;
        let forbid_rec = evaluate(&forbid, test_hash_domain);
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
        sync_revisions(&mut xten)?;
        let xten_rec = evaluate(&xten, test_hash_domain);
        assert_eq!(xten_rec.decision, AuthzDecision::Deny);
        assert_eq!(xten_rec.deny_reason, Some(AuthzDenyReason::TenantMismatch));
        assert_eq!(xten_rec.validate_invariants(), Ok(()));

        // Cross-tenant GetAttr/HasAttr on request.resource fails closed with DiagnosticError
        // (defense-in-depth attribute tenant isolation).
        let mut xten_read = xten.clone();
        if let Some(ps) = xten_read.schema.entity_types.get_mut("Plan") {
            ps.attrs.insert("secret".to_owned(), AttrType::String);
        }
        xten_read.entities[3]
            .attrs
            .insert("secret".to_owned(), Value::String("top".to_owned()));
        xten_read.policies[0].condition = Some(Expr::HasAttr {
            target: Box::new(Expr::Resource),
            attr: "secret".to_owned(),
        });
        sync_revisions(&mut xten_read)?;
        let xten_has_rec = evaluate(&xten_read, test_hash_domain);
        assert_eq!(xten_has_rec.decision, AuthzDecision::Deny);
        assert_eq!(
            xten_has_rec.deny_reason,
            Some(AuthzDenyReason::DiagnosticError)
        );
        assert_eq!(xten_has_rec.validate_invariants(), Ok(()));

        xten_read.policies[0].condition = Some(Expr::Eq {
            lhs: Box::new(Expr::GetAttr {
                target: Box::new(Expr::Resource),
                attr: "secret".to_owned(),
            }),
            rhs: Box::new(Expr::String("top".to_owned())),
        });
        sync_revisions(&mut xten_read)?;
        let xten_get_rec = evaluate(&xten_read, test_hash_domain);
        assert_eq!(xten_get_rec.decision, AuthzDecision::Deny);
        assert_eq!(
            xten_get_rec.deny_reason,
            Some(AuthzDenyReason::DiagnosticError)
        );
        assert_eq!(xten_get_rec.validate_invariants(), Ok(()));

        // Default deny when zero permits match.
        let mut no_perm = base;
        no_perm.policies.clear();
        sync_revisions(&mut no_perm)?;
        let no_perm_rec = evaluate(&no_perm, test_hash_domain);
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
            // GetAttr on schema-backed Action UID (admissible, not a stored entity record).
            Expr::GetAttr {
                target: Box::new(Expr::Action),
                attr: "active".to_owned(),
            },
            // HasAttr on non-entity target.
            Expr::HasAttr {
                target: Box::new(Expr::Bool(true)),
                attr: "active".to_owned(),
            },
            // HasAttr on schema-backed Action UID (admissible, not a stored entity record).
            Expr::HasAttr {
                target: Box::new(Expr::Entity(EntityUid::new("Action", "validate"))),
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
            sync_revisions(&mut case)?;
            let rec = evaluate(&case, test_hash_domain);
            assert_eq!(rec.decision, AuthzDecision::Deny);
            assert_eq!(rec.deny_reason, Some(AuthzDenyReason::DiagnosticError));
            assert_eq!(rec.validate_invariants(), Ok(()));
        }

        // Inadmissible input with missing resource records None for resource_tenant and passes invariants.
        let mut missing_res = base.clone();
        missing_res.entities.pop();
        let rec = evaluate(&missing_res, test_hash_domain);
        assert_eq!(rec.decision, AuthzDecision::Deny);
        assert_eq!(
            rec.deny_reason,
            Some(AuthzDenyReason::IncompleteEntityClosure)
        );
        assert_eq!(rec.resource_tenant, None);
        assert!(!rec.vector.tenant_equal);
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
                &base.entities[0].tenant,
                &entity_map,
            ),
            Err(EvalDiagnostic)
        );
        Ok(())
    }

    #[test]
    fn handles_tamper_deep_ast_hasher_failure_and_conflicting_duplicate_entities()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = fixture()?;

        // Policy tamper -> StaleSnapshot.
        let mut tampered_pol = base.clone();
        tampered_pol.policies[0].condition = None;
        let rec = evaluate(&tampered_pol, test_hash_domain);
        assert_eq!(rec.decision, AuthzDecision::Deny);
        assert_eq!(rec.deny_reason, Some(AuthzDenyReason::StaleSnapshot));
        assert_eq!(rec.validate_invariants(), Ok(()));

        // Schema tamper -> StaleSnapshot.
        let mut tampered_sch = base.clone();
        tampered_sch
            .schema
            .entity_types
            .insert("Audit".to_owned(), EntitySchema::default());
        let rec = evaluate(&tampered_sch, test_hash_domain);
        assert_eq!(rec.decision, AuthzDecision::Deny);
        assert_eq!(rec.deny_reason, Some(AuthzDenyReason::StaleSnapshot));
        assert_eq!(rec.validate_invariants(), Ok(()));

        // Deep AST (20_000 nodes) -> BudgetExhausted with input_digest == None (no stack overflow).
        let mut deep = base.clone();
        let mut expr = Expr::Bool(true);
        for _ in 1..20_000 {
            expr = Expr::Not(Box::new(expr));
        }
        deep.policies[0].condition = Some(expr);
        let deep_rec = evaluate(&deep, test_hash_domain);
        assert_eq!(deep_rec.decision, AuthzDecision::Deny);
        assert_eq!(deep_rec.deny_reason, Some(AuthzDenyReason::BudgetExhausted));
        assert_eq!(deep_rec.input_digest, None);
        assert_eq!(deep_rec.input_digest_profile, None);
        assert_eq!(deep_rec.validate_invariants(), Ok(()));

        // Failing hasher -> BudgetExhausted with input_digest == None.
        let fail_hash = |_tag: DomainTag<'_>,
                         _bytes: &[u8]|
         -> Result<Sha256Digest, &'static str> { Err("hash failed") };
        let fail_rec = evaluate(&base, fail_hash);
        assert_eq!(fail_rec.decision, AuthzDecision::Deny);
        assert_eq!(fail_rec.deny_reason, Some(AuthzDenyReason::BudgetExhausted));
        assert_eq!(fail_rec.input_digest, None);
        assert_eq!(fail_rec.input_digest_profile, None);
        assert_eq!(fail_rec.validate_invariants(), Ok(()));

        // Duplicate conflicting-tenant entities in both orders yield identical `None` tenant.
        let t2 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ac")?;
        let mut dup_a = base.clone();
        let mut conflicting = dup_a.entities[0].clone();
        conflicting.tenant = t2;
        dup_a.entities.push(conflicting);
        let mut dup_b = dup_a.clone();
        dup_b.entities.reverse();

        let rec_a = evaluate(&dup_a, test_hash_domain);
        let rec_b = evaluate(&dup_b, test_hash_domain);
        assert_eq!(rec_a.deny_reason, Some(AuthzDenyReason::Validation));
        assert_eq!(rec_a.principal_tenant, None);
        assert_eq!(rec_b.principal_tenant, None);
        assert!(!rec_a.vector.tenant_equal);
        assert_eq!(rec_a, rec_b);
        assert_eq!(rec_a.to_canonical_json(), rec_b.to_canonical_json());

        // Nil-tenant entities fail Validation with `None` tenant and `tenant_equal == false` even
        // when both principal and resource carry nil tenants.
        let mut nil_both = base.clone();
        nil_both.entities[0].tenant = TenantId::nil();
        nil_both.entities[3].tenant = TenantId::nil();
        let rec_nil = evaluate(&nil_both, test_hash_domain);
        assert_eq!(rec_nil.deny_reason, Some(AuthzDenyReason::Validation));
        assert_eq!(rec_nil.principal_tenant, None);
        assert_eq!(rec_nil.resource_tenant, None);
        assert!(!rec_nil.vector.tenant_equal);
        assert_eq!(rec_nil.validate_invariants(), Ok(()));

        // Duplicate same-tenant entities still resolve unambiguously to `Some(tenant)`.
        let mut dup_same = base;
        let same_copy = dup_same.entities[0].clone();
        dup_same.entities.push(same_copy);
        let rec_same = evaluate(&dup_same, test_hash_domain);
        assert_eq!(rec_same.deny_reason, Some(AuthzDenyReason::Validation));
        assert_eq!(
            rec_same.principal_tenant,
            Some(dup_same.entities[0].tenant.clone())
        );

        // Exact HARD_MAX_INPUT_BYTES boundary for bounded audit digest:
        // canonical.len() == HARD_MAX_INPUT_BYTES produces input_digest Some(_);
        // canonical.len() == HARD_MAX_INPUT_BYTES + 1 omits input_digest.
        let mut exact_bytes = fixture()?;
        exact_bytes.budget.max_input_bytes = HARD_MAX_INPUT_BYTES;
        if let Some(user_schema) = exact_bytes.schema.entity_types.get_mut("User") {
            user_schema.attrs.insert("pad".to_owned(), AttrType::String);
        }
        exact_bytes.entities[0]
            .attrs
            .insert("pad".to_owned(), Value::String(String::new()));
        sync_revisions(&mut exact_bytes)?;
        let base_len = exact_bytes.to_canonical_json()?.len();
        let pad_len = HARD_MAX_INPUT_BYTES.saturating_sub(base_len);
        exact_bytes.entities[0]
            .attrs
            .insert("pad".to_owned(), Value::String("a".repeat(pad_len)));
        sync_revisions(&mut exact_bytes)?;
        assert_eq!(exact_bytes.to_canonical_json()?.len(), HARD_MAX_INPUT_BYTES);
        let at_limit = evaluate(&exact_bytes, test_hash_domain);
        assert_eq!(at_limit.decision, AuthzDecision::Allow);
        assert!(at_limit.input_digest.is_some());
        assert_eq!(
            at_limit.input_digest_profile.as_deref(),
            Some(AUTHZ_INPUT_DIGEST_PROFILE)
        );

        // An inadmissible input at the exact HARD_MAX_INPUT_BYTES boundary still receives an
        // audit digest through `try_bounded_audit_digest`.
        let mut exact_inadmissible = exact_bytes.clone();
        exact_inadmissible.revisions.expected_policy_digest = Sha256Digest::from_bytes([0u8; 32]);
        assert_eq!(
            exact_inadmissible.to_canonical_json()?.len(),
            HARD_MAX_INPUT_BYTES
        );
        let at_limit_inadmissible = evaluate(&exact_inadmissible, test_hash_domain);
        assert_eq!(at_limit_inadmissible.decision, AuthzDecision::Deny);
        assert_eq!(
            at_limit_inadmissible.deny_reason,
            Some(AuthzDenyReason::StaleSnapshot)
        );
        assert!(at_limit_inadmissible.input_digest.is_some());
        assert_eq!(
            at_limit_inadmissible.input_digest_profile.as_deref(),
            Some(AUTHZ_INPUT_DIGEST_PROFILE)
        );

        exact_bytes.entities[0]
            .attrs
            .insert("pad".to_owned(), Value::String("a".repeat(pad_len + 1)));
        sync_revisions(&mut exact_bytes)?;
        assert_eq!(
            exact_bytes.to_canonical_json()?.len(),
            HARD_MAX_INPUT_BYTES + 1
        );
        let over_limit = evaluate(&exact_bytes, test_hash_domain);
        assert_eq!(over_limit.decision, AuthzDecision::Deny);
        assert_eq!(
            over_limit.deny_reason,
            Some(AuthzDenyReason::BudgetExhausted)
        );
        assert_eq!(over_limit.input_digest, None);
        assert_eq!(over_limit.input_digest_profile, None);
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
            tenant: t1.clone(),
            parents: BTreeSet::new(),
            attrs: BTreeMap::new(),
        });
        base.entities.push(EntityRecord {
            uid: EntityUid::new("Plan", "other"),
            tenant: t1,
            parents: BTreeSet::new(),
            attrs: BTreeMap::new(),
        });
        base.policies[0].condition = None;
        sync_revisions(&mut base)?;

        // Reflexive (User::alice in User::alice) -> Allow.
        let mut refl = base.clone();
        refl.policies[0].principal = ScopeConstraint::In(EntityUid::new("User", "alice"));
        sync_revisions(&mut refl)?;
        assert_eq!(
            evaluate(&refl, test_hash_domain).decision,
            AuthzDecision::Allow
        );

        // Transitive grandparent (User::alice -> Group::ops -> Group::root) -> Allow.
        let mut trans = base.clone();
        trans.policies[0].principal = ScopeConstraint::In(EntityUid::new("Group", "root"));
        sync_revisions(&mut trans)?;
        assert_eq!(
            evaluate(&trans, test_hash_domain).decision,
            AuthzDecision::Allow
        );

        // Non-member group (User::alice not in Group::other) -> DefaultDeny.
        let mut non_member = base.clone();
        non_member.policies[0].principal = ScopeConstraint::In(EntityUid::new("Group", "other"));
        sync_revisions(&mut non_member)?;
        let nm = evaluate(&non_member, test_hash_domain);
        assert_eq!(nm.decision, AuthzDecision::Deny);
        assert_eq!(nm.deny_reason, Some(AuthzDenyReason::DefaultDeny));

        // Action scope mismatch with matching principal and resource -> DefaultDeny.
        let mut bad_action = base.clone();
        bad_action.policies[0].principal = ScopeConstraint::Equals(EntityUid::new("User", "alice"));
        bad_action.policies[0].action = ScopeConstraint::Equals(EntityUid::new("Action", "apply"));
        bad_action.policies[0].resource = ScopeConstraint::Equals(EntityUid::new("Plan", "p1"));
        sync_revisions(&mut bad_action)?;
        let ba = evaluate(&bad_action, test_hash_domain);
        assert_eq!(ba.decision, AuthzDecision::Deny);
        assert_eq!(ba.deny_reason, Some(AuthzDenyReason::DefaultDeny));

        // Resource scope mismatch with matching principal and action -> DefaultDeny.
        let mut bad_res = base;
        bad_res.policies[0].principal = ScopeConstraint::Equals(EntityUid::new("User", "alice"));
        bad_res.policies[0].action = ScopeConstraint::Equals(EntityUid::new("Action", "validate"));
        bad_res.policies[0].resource = ScopeConstraint::Equals(EntityUid::new("Plan", "other"));
        sync_revisions(&mut bad_res)?;
        let br = evaluate(&bad_res, test_hash_domain);
        assert_eq!(br.decision, AuthzDecision::Deny);
        assert_eq!(br.deny_reason, Some(AuthzDenyReason::DefaultDeny));
        Ok(())
    }
}

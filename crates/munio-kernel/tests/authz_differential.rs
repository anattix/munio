//! Differential verification harness comparing `munio-authz` + `munio-kernel::authz_gate`
//! against the independent zero-dependency `munio-authz-ref` oracle, plus golden vectors
//! and an independent decimal-string oracle for `munio-contracts::mcj1` integer boundaries.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use munio_authz::{
    ActionSchema, AttrType, AuthzInput, AuthzRequest, AuthzSchema, EntityRecord, EntitySchema,
    EntityUid, EvalBudget, Expr, HARD_MAX_ENTITIES, HARD_MAX_NESTING_DEPTH, HARD_MAX_POLICIES,
    Policy, PolicyEffect, ScopeConstraint, SnapshotRevisions, Value, canonical_entities_json,
    canonical_policies_json, evaluate,
};
use munio_authz_ref::{
    REF_DOMAIN_AUTHZ_ENTITIES_SNAPSHOT_SHA256, REF_DOMAIN_AUTHZ_INPUT_SHA256,
    REF_DOMAIN_AUTHZ_POLICY_SNAPSHOT_SHA256, REF_DOMAIN_AUTHZ_SCHEMA_SNAPSHOT_SHA256,
    RefActionSchema, RefAttrType, RefAuthzInput, RefBudget, RefDecision, RefDenyReason,
    RefEntityRecord, RefEntitySchema, RefEntityUid, RefExpr, RefPolicy, RefPolicyEffect,
    RefRequest, RefSchema, RefScopeConstraint, RefSnapshotRevisions, RefValue,
    ref_canonical_entities_json_bounded, ref_canonical_input_json_bounded,
    ref_canonical_policies_json_bounded, ref_canonical_schema_json_bounded, ref_sha256_domain,
};
use munio_contracts::authz::{AuthzDecision, AuthzDenyReason};
use munio_contracts::digest::{AUTHZ_INPUT_DIGEST_PROFILE, Sha256Digest};
use munio_contracts::ids::TenantId;
use munio_contracts::mcj1::{JsonValue, parse as mcj1_parse};
use munio_crypto::digest::{
    DigestError, try_digest_authz_entities_snapshot, try_digest_authz_input,
    try_digest_authz_policy_snapshot, try_digest_authz_schema_snapshot, try_sha256_domain,
};
use munio_kernel::authz_gate::{AuthzGateInput, decide, decide_record};

const TENANT_A: &str = "0193a8b2-7c4d-7e01-8a9b-0123456789ab";
const TENANT_B: &str = "0193a8b2-7c4d-7e01-8a9b-fedcba987654";

fn tenant_a() -> Result<TenantId, String> {
    TenantId::parse(TENANT_A).map_err(|e| e.to_string())
}

fn tenant_b() -> Result<TenantId, String> {
    TenantId::parse(TENANT_B).map_err(|e| e.to_string())
}

fn to_ref_uid(u: &EntityUid) -> RefEntityUid {
    RefEntityUid {
        entity_type: u.entity_type.clone(),
        id: u.id.clone(),
    }
}

fn to_ref_attr_type(t: &AttrType) -> RefAttrType {
    match t {
        AttrType::Bool => RefAttrType::Bool,
        AttrType::Int => RefAttrType::Int,
        AttrType::String => RefAttrType::String,
        AttrType::EntityRef(s) => RefAttrType::EntityRef(s.clone()),
    }
}

fn to_ref_value(v: &Value) -> RefValue {
    match v {
        Value::Bool(b) => RefValue::Bool(*b),
        Value::Int(i) => RefValue::Int(*i),
        Value::String(s) => RefValue::String(s.clone()),
        Value::Entity(u) => RefValue::Entity(to_ref_uid(u)),
    }
}

fn to_ref_scope(s: &ScopeConstraint) -> RefScopeConstraint {
    match s {
        ScopeConstraint::Any => RefScopeConstraint::Any,
        ScopeConstraint::Equals(u) => RefScopeConstraint::Equals(to_ref_uid(u)),
        ScopeConstraint::In(u) => RefScopeConstraint::In(to_ref_uid(u)),
    }
}

enum ToRefExprFrame<'a> {
    Visit(&'a Expr),
    BuildGetAttr(&'a str),
    BuildHasAttr(&'a str),
    BuildIn,
    BuildEq,
    BuildNot,
    BuildAnd,
    BuildOr,
    BuildExt { name: &'a str, arg_count: usize },
}

fn to_ref_expr(root: &Expr) -> RefExpr {
    let mut work: Vec<ToRefExprFrame<'_>> = vec![ToRefExprFrame::Visit(root)];
    let mut out: Vec<RefExpr> = Vec::new();
    while let Some(frame) = work.pop() {
        match frame {
            ToRefExprFrame::Visit(e) => match e {
                Expr::Bool(b) => out.push(RefExpr::Bool(*b)),
                Expr::Int(i) => out.push(RefExpr::Int(*i)),
                Expr::String(s) => out.push(RefExpr::String(s.clone())),
                Expr::Entity(u) => out.push(RefExpr::Entity(to_ref_uid(u))),
                Expr::Principal => out.push(RefExpr::Principal),
                Expr::Action => out.push(RefExpr::Action),
                Expr::Resource => out.push(RefExpr::Resource),
                Expr::ContextAttr(k) => out.push(RefExpr::ContextAttr(k.clone())),
                Expr::GetAttr { target, attr } => {
                    work.push(ToRefExprFrame::BuildGetAttr(attr.as_str()));
                    work.push(ToRefExprFrame::Visit(target));
                }
                Expr::HasAttr { target, attr } => {
                    work.push(ToRefExprFrame::BuildHasAttr(attr.as_str()));
                    work.push(ToRefExprFrame::Visit(target));
                }
                Expr::In { lhs, rhs } => {
                    work.push(ToRefExprFrame::BuildIn);
                    work.push(ToRefExprFrame::Visit(rhs));
                    work.push(ToRefExprFrame::Visit(lhs));
                }
                Expr::Eq { lhs, rhs } => {
                    work.push(ToRefExprFrame::BuildEq);
                    work.push(ToRefExprFrame::Visit(rhs));
                    work.push(ToRefExprFrame::Visit(lhs));
                }
                Expr::Not(inner) => {
                    work.push(ToRefExprFrame::BuildNot);
                    work.push(ToRefExprFrame::Visit(inner));
                }
                Expr::And { lhs, rhs } => {
                    work.push(ToRefExprFrame::BuildAnd);
                    work.push(ToRefExprFrame::Visit(rhs));
                    work.push(ToRefExprFrame::Visit(lhs));
                }
                Expr::Or { lhs, rhs } => {
                    work.push(ToRefExprFrame::BuildOr);
                    work.push(ToRefExprFrame::Visit(rhs));
                    work.push(ToRefExprFrame::Visit(lhs));
                }
                Expr::ExtensionCall { name, args } => {
                    work.push(ToRefExprFrame::BuildExt {
                        name: name.as_str(),
                        arg_count: args.len(),
                    });
                    for arg in args.iter().rev() {
                        work.push(ToRefExprFrame::Visit(arg));
                    }
                }
            },
            ToRefExprFrame::BuildGetAttr(attr) => {
                let target = Box::new(out.pop().unwrap_or(RefExpr::Bool(false)));
                out.push(RefExpr::GetAttr {
                    target,
                    attr: attr.to_owned(),
                });
            }
            ToRefExprFrame::BuildHasAttr(attr) => {
                let target = Box::new(out.pop().unwrap_or(RefExpr::Bool(false)));
                out.push(RefExpr::HasAttr {
                    target,
                    attr: attr.to_owned(),
                });
            }
            ToRefExprFrame::BuildIn => {
                let rhs = Box::new(out.pop().unwrap_or(RefExpr::Bool(false)));
                let lhs = Box::new(out.pop().unwrap_or(RefExpr::Bool(false)));
                out.push(RefExpr::In { lhs, rhs });
            }
            ToRefExprFrame::BuildEq => {
                let rhs = Box::new(out.pop().unwrap_or(RefExpr::Bool(false)));
                let lhs = Box::new(out.pop().unwrap_or(RefExpr::Bool(false)));
                out.push(RefExpr::Eq { lhs, rhs });
            }
            ToRefExprFrame::BuildNot => {
                let inner = Box::new(out.pop().unwrap_or(RefExpr::Bool(false)));
                out.push(RefExpr::Not(inner));
            }
            ToRefExprFrame::BuildAnd => {
                let rhs = Box::new(out.pop().unwrap_or(RefExpr::Bool(false)));
                let lhs = Box::new(out.pop().unwrap_or(RefExpr::Bool(false)));
                out.push(RefExpr::And { lhs, rhs });
            }
            ToRefExprFrame::BuildOr => {
                let rhs = Box::new(out.pop().unwrap_or(RefExpr::Bool(false)));
                let lhs = Box::new(out.pop().unwrap_or(RefExpr::Bool(false)));
                out.push(RefExpr::Or { lhs, rhs });
            }
            ToRefExprFrame::BuildExt { name, arg_count } => {
                let start = out.len().saturating_sub(arg_count);
                let args = out.split_off(start);
                out.push(RefExpr::ExtensionCall {
                    name: name.to_owned(),
                    args,
                });
            }
        }
    }
    out.pop().unwrap_or(RefExpr::Bool(false))
}

fn to_ref_input(input: &AuthzInput) -> RefAuthzInput {
    let entity_types = input
        .schema
        .entity_types
        .iter()
        .map(|(k, v)| {
            (
                k.clone(),
                RefEntitySchema {
                    attrs: v
                        .attrs
                        .iter()
                        .map(|(ak, at)| (ak.clone(), to_ref_attr_type(at)))
                        .collect(),
                    allowed_parent_types: v.allowed_parent_types.clone(),
                },
            )
        })
        .collect();
    let actions = input
        .schema
        .actions
        .iter()
        .map(|(k, v)| {
            (
                k.clone(),
                RefActionSchema {
                    principal_types: v.principal_types.clone(),
                    resource_types: v.resource_types.clone(),
                    required_context: v
                        .required_context
                        .iter()
                        .map(|(ck, ct)| (ck.clone(), to_ref_attr_type(ct)))
                        .collect(),
                    optional_context: v
                        .optional_context
                        .iter()
                        .map(|(ck, ct)| (ck.clone(), to_ref_attr_type(ct)))
                        .collect(),
                },
            )
        })
        .collect();
    let entities = input
        .entities
        .iter()
        .map(|e| RefEntityRecord {
            uid: to_ref_uid(&e.uid),
            tenant: e.tenant.as_str().to_owned(),
            parents: e.parents.iter().map(to_ref_uid).collect(),
            attrs: e
                .attrs
                .iter()
                .map(|(ak, av)| (ak.clone(), to_ref_value(av)))
                .collect(),
        })
        .collect();
    let policies = input
        .policies
        .iter()
        .map(|p| RefPolicy {
            id: p.id.clone(),
            effect: match p.effect {
                PolicyEffect::Permit => RefPolicyEffect::Permit,
                PolicyEffect::Forbid => RefPolicyEffect::Forbid,
            },
            principal: to_ref_scope(&p.principal),
            action: to_ref_scope(&p.action),
            resource: to_ref_scope(&p.resource),
            condition: p.condition.as_ref().map(to_ref_expr),
        })
        .collect();
    let request = RefRequest {
        principal: to_ref_uid(&input.request.principal),
        action: to_ref_uid(&input.request.action),
        resource: to_ref_uid(&input.request.resource),
        context: input
            .request
            .context
            .iter()
            .map(|(k, v)| (k.clone(), to_ref_value(v)))
            .collect(),
    };
    let revisions = RefSnapshotRevisions {
        expected_policy_digest: *input.revisions.expected_policy_digest.as_bytes(),
        expected_schema_digest: *input.revisions.expected_schema_digest.as_bytes(),
        expected_entities_digest: *input.revisions.expected_entities_digest.as_bytes(),
    };
    let budget = RefBudget {
        max_input_bytes: input.budget.max_input_bytes,
        max_policies: input.budget.max_policies,
        max_entities: input.budget.max_entities,
        max_ast_nodes: input.budget.max_ast_nodes,
        max_nesting_depth: input.budget.max_nesting_depth,
    };
    RefAuthzInput {
        schema: RefSchema {
            entity_types,
            actions,
        },
        entities,
        policies,
        request,
        revisions,
        budget,
    }
}

fn map_decision(d: AuthzDecision) -> RefDecision {
    match d {
        AuthzDecision::Allow => RefDecision::Allow,
        AuthzDecision::Deny => RefDecision::Deny,
    }
}

fn map_reason(r: AuthzDenyReason) -> Result<RefDenyReason, String> {
    match r {
        AuthzDenyReason::Validation => Ok(RefDenyReason::Validation),
        AuthzDenyReason::IncompleteEntityClosure => Ok(RefDenyReason::IncompleteEntityClosure),
        AuthzDenyReason::IncompleteContext => Ok(RefDenyReason::IncompleteContext),
        AuthzDenyReason::StaleSnapshot => Ok(RefDenyReason::StaleSnapshot),
        AuthzDenyReason::UnsupportedLanguageFeature => {
            Ok(RefDenyReason::UnsupportedLanguageFeature)
        }
        AuthzDenyReason::BudgetExhausted => Ok(RefDenyReason::BudgetExhausted),
        AuthzDenyReason::DiagnosticError => Ok(RefDenyReason::DiagnosticError),
        AuthzDenyReason::ForbidOverride => Ok(RefDenyReason::ForbidOverride),
        AuthzDenyReason::TenantMismatch => Ok(RefDenyReason::TenantMismatch),
        AuthzDenyReason::DefaultDeny => Ok(RefDenyReason::DefaultDeny),
        other => Err(format!(
            "unhandled AuthzDenyReason variant in differential test: {other:?}"
        )),
    }
}

fn sync_snapshot_revisions(input: &mut AuthzInput) -> Result<(), String> {
    let schema_json = input
        .schema
        .to_canonical_json()
        .map_err(|e| format!("schema canonical json failed: {e}"))?;
    let policy_json = canonical_policies_json(&input.policies)
        .map_err(|e| format!("policy canonical json failed: {e}"))?;
    let entities_json = canonical_entities_json(&input.entities)
        .map_err(|e| format!("entities canonical json failed: {e}"))?;
    input.revisions.expected_schema_digest =
        try_digest_authz_schema_snapshot(schema_json.as_bytes())
            .map_err(|e| format!("schema snapshot digest failed: {e}"))?;
    input.revisions.expected_policy_digest =
        try_digest_authz_policy_snapshot(policy_json.as_bytes())
            .map_err(|e| format!("policy snapshot digest failed: {e}"))?;
    input.revisions.expected_entities_digest =
        try_digest_authz_entities_snapshot(entities_json.as_bytes())
            .map_err(|e| format!("entities snapshot digest failed: {e}"))?;
    Ok(())
}

fn assert_differential_agreement(
    label: &str,
    input: &AuthzInput,
) -> Result<munio_contracts::authz::AuthzDecisionRecord, String> {
    let rec = evaluate(input, try_sha256_domain);
    rec.validate_invariants()
        .map_err(|e| format!("{label}: record failed validate_invariants: {e}"))?;

    let canonical_json = input.to_canonical_json().ok();
    let ref_input = to_ref_input(input);
    let ref_rec = munio_authz_ref::evaluate(&ref_input);

    if map_decision(rec.decision) != ref_rec.decision {
        return Err(format!(
            "{label}: decision mismatch (sut={:?}, ref={:?})",
            rec.decision, ref_rec.decision
        ));
    }
    let mapped_reason = rec.deny_reason.map(map_reason).transpose()?;
    if mapped_reason != ref_rec.deny_reason {
        return Err(format!(
            "{label}: deny_reason mismatch (sut={:?}, ref={:?})",
            rec.deny_reason, ref_rec.deny_reason
        ));
    }
    if rec.vector.diagnostics_empty != ref_rec.vector.diagnostics_empty
        || rec.vector.permit_matched != ref_rec.vector.permit_matched
        || rec.vector.forbid_absent != ref_rec.vector.forbid_absent
        || rec.vector.tenant_equal != ref_rec.vector.tenant_equal
        || rec.vector.input_admissible != ref_rec.vector.input_admissible
    {
        return Err(format!(
            "{label}: vector mismatch (sut={:?}, ref={:?})",
            rec.vector, ref_rec.vector
        ));
    }
    if rec.principal_tenant.as_ref().map(TenantId::as_str) != ref_rec.principal_tenant.as_deref()
        || rec.resource_tenant.as_ref().map(TenantId::as_str) != ref_rec.resource_tenant.as_deref()
    {
        return Err(format!(
            "{label}: tenant mismatch (sut=({:?},{:?}) ref=({:?},{:?}))",
            rec.principal_tenant,
            rec.resource_tenant,
            ref_rec.principal_tenant,
            ref_rec.resource_tenant
        ));
    }
    if rec.determining_policy_ids != ref_rec.determining_policy_ids {
        return Err(format!(
            "{label}: determining_policy_ids mismatch (sut={:?}, ref={:?})",
            rec.determining_policy_ids, ref_rec.determining_policy_ids
        ));
    }
    if rec.diagnostic_policy_ids != ref_rec.diagnostic_policy_ids {
        return Err(format!(
            "{label}: diagnostic_policy_ids mismatch (sut={:?}, ref={:?})",
            rec.diagnostic_policy_ids, ref_rec.diagnostic_policy_ids
        ));
    }

    // Kernel gate must agree both via direct vector and via decide_record.
    let nil_tenant = TenantId::nil();
    let gate_direct = decide(&AuthzGateInput {
        has_diagnostics: !rec.vector.diagnostics_empty,
        matching_permits: usize::from(rec.vector.permit_matched),
        matching_forbids: usize::from(!rec.vector.forbid_absent),
        principal_tenant: rec.principal_tenant.as_ref().unwrap_or(&nil_tenant),
        resource_tenant: rec.resource_tenant.as_ref().unwrap_or(&nil_tenant),
        input_admissible: rec.vector.input_admissible,
    });
    if gate_direct != rec.decision {
        return Err(format!(
            "{label}: kernel decide disagreed (gate={gate_direct:?}, sut={:?})",
            rec.decision
        ));
    }
    let gate_rec = decide_record(&rec);
    if gate_rec != rec.decision {
        return Err(format!(
            "{label}: kernel decide_record disagreed (gate={gate_rec:?}, sut={:?})",
            rec.decision
        ));
    }

    // Determinism check: second evaluation produces byte-identical canonical decision JSON.
    let rec2 = evaluate(input, try_sha256_domain);
    let rec_json1 = rec
        .to_canonical_json()
        .map_err(|e| format!("{label}: decision canonical json failed: {e}"))?;
    let rec_json2 = rec2
        .to_canonical_json()
        .map_err(|e| format!("{label}: decision canonical json 2 failed: {e}"))?;
    if rec_json1 != rec_json2 {
        return Err(format!("{label}: non-deterministic decision JSON"));
    }

    // If the input fits inside MCJ-1 codec bounds, round-trip JSON -> AuthzInput -> evaluate.
    if let Some(json_str) = canonical_json
        && let Ok(roundtripped) = AuthzInput::from_json_str(&json_str)
    {
        let rec_rt = evaluate(&roundtripped, try_sha256_domain);
        let rec_rt_json = rec_rt
            .to_canonical_json()
            .map_err(|e| format!("{label}: roundtrip decision json failed: {e}"))?;
        if rec_rt_json != rec_json1 {
            return Err(format!(
                "{label}: round-trip decision JSON differed from direct evaluation"
            ));
        }
    }

    Ok(rec)
}

fn baseline_input() -> Result<AuthzInput, String> {
    let ta = tenant_a()?;
    let d_pol = Sha256Digest::from_bytes([0x11; 32]);
    let d_sch = Sha256Digest::from_bytes([0x22; 32]);
    let d_ent = Sha256Digest::from_bytes([0x33; 32]);

    let entity_types = BTreeMap::from([
        (
            "User".to_owned(),
            EntitySchema {
                attrs: BTreeMap::from([
                    ("active".to_owned(), AttrType::Bool),
                    ("level".to_owned(), AttrType::Int),
                    ("dept".to_owned(), AttrType::String),
                    ("manager".to_owned(), AttrType::EntityRef("User".to_owned())),
                ]),
                allowed_parent_types: BTreeSet::from(["Group".to_owned()]),
            },
        ),
        (
            "Group".to_owned(),
            EntitySchema {
                attrs: BTreeMap::from([("tier".to_owned(), AttrType::Int)]),
                allowed_parent_types: BTreeSet::from(["Group".to_owned()]),
            },
        ),
        (
            "Plan".to_owned(),
            EntitySchema {
                attrs: BTreeMap::from([
                    ("env".to_owned(), AttrType::String),
                    ("risk".to_owned(), AttrType::Int),
                    ("locked".to_owned(), AttrType::Bool),
                    ("owner".to_owned(), AttrType::EntityRef("User".to_owned())),
                ]),
                allowed_parent_types: BTreeSet::from(["Folder".to_owned()]),
            },
        ),
        (
            "Folder".to_owned(),
            EntitySchema {
                attrs: BTreeMap::new(),
                allowed_parent_types: BTreeSet::from(["Folder".to_owned()]),
            },
        ),
    ]);

    let actions = BTreeMap::from([
        (
            "apply".to_owned(),
            ActionSchema {
                principal_types: BTreeSet::from(["User".to_owned()]),
                resource_types: BTreeSet::from(["Plan".to_owned()]),
                required_context: BTreeMap::from([("mfa".to_owned(), AttrType::Bool)]),
                optional_context: BTreeMap::from([
                    ("ticket".to_owned(), AttrType::String),
                    (
                        "approver".to_owned(),
                        AttrType::EntityRef("User".to_owned()),
                    ),
                    ("priority".to_owned(), AttrType::Int),
                ]),
            },
        ),
        (
            "inspect".to_owned(),
            ActionSchema {
                principal_types: BTreeSet::from(["User".to_owned()]),
                resource_types: BTreeSet::from(["Plan".to_owned()]),
                required_context: BTreeMap::new(),
                optional_context: BTreeMap::new(),
            },
        ),
    ]);

    let alice = EntityUid::new("User", "alice");
    let bob = EntityUid::new("User", "bob");
    let ops = EntityUid::new("Group", "ops");
    let admins = EntityUid::new("Group", "admins");
    let root_grp = EntityUid::new("Group", "root");
    let plan1 = EntityUid::new("Plan", "plan-1");
    let folder1 = EntityUid::new("Folder", "prod");

    let entities = vec![
        EntityRecord {
            uid: alice.clone(),
            tenant: ta.clone(),
            parents: BTreeSet::from([ops.clone()]),
            attrs: BTreeMap::from([
                ("active".to_owned(), Value::Bool(true)),
                ("level".to_owned(), Value::Int(5)),
                ("dept".to_owned(), Value::String("sec".to_owned())),
                ("manager".to_owned(), Value::Entity(bob.clone())),
            ]),
        },
        EntityRecord {
            uid: bob,
            tenant: ta.clone(),
            parents: BTreeSet::from([admins.clone()]),
            attrs: BTreeMap::from([("active".to_owned(), Value::Bool(true))]),
        },
        EntityRecord {
            uid: ops,
            tenant: ta.clone(),
            parents: BTreeSet::from([admins.clone()]),
            attrs: BTreeMap::from([("tier".to_owned(), Value::Int(2))]),
        },
        EntityRecord {
            uid: admins,
            tenant: ta.clone(),
            parents: BTreeSet::from([root_grp.clone()]),
            attrs: BTreeMap::from([("tier".to_owned(), Value::Int(1))]),
        },
        EntityRecord {
            uid: root_grp,
            tenant: ta.clone(),
            parents: BTreeSet::new(),
            attrs: BTreeMap::new(),
        },
        EntityRecord {
            uid: plan1.clone(),
            tenant: ta.clone(),
            parents: BTreeSet::from([folder1.clone()]),
            attrs: BTreeMap::from([
                ("env".to_owned(), Value::String("prod".to_owned())),
                ("risk".to_owned(), Value::Int(2)),
                ("locked".to_owned(), Value::Bool(false)),
                ("owner".to_owned(), Value::Entity(alice.clone())),
            ]),
        },
        EntityRecord {
            uid: folder1,
            tenant: ta,
            parents: BTreeSet::new(),
            attrs: BTreeMap::new(),
        },
    ];

    let mut input = AuthzInput {
        schema: AuthzSchema {
            entity_types,
            actions,
        },
        entities,
        policies: vec![Policy {
            id: "permit-ops-apply".to_owned(),
            effect: PolicyEffect::Permit,
            principal: ScopeConstraint::In(EntityUid::new("Group", "ops")),
            action: ScopeConstraint::Equals(EntityUid::new("Action", "apply")),
            resource: ScopeConstraint::In(EntityUid::new("Folder", "prod")),
            condition: Some(Expr::And {
                lhs: Box::new(Expr::ContextAttr("mfa".to_owned())),
                rhs: Box::new(Expr::GetAttr {
                    target: Box::new(Expr::Principal),
                    attr: "active".to_owned(),
                }),
            }),
        }],
        request: AuthzRequest {
            principal: alice,
            action: EntityUid::new("Action", "apply"),
            resource: plan1,
            context: BTreeMap::from([("mfa".to_owned(), Value::Bool(true))]),
        },
        revisions: SnapshotRevisions {
            expected_policy_digest: d_pol,
            expected_schema_digest: d_sch,
            expected_entities_digest: d_ent,
        },
        budget: EvalBudget::default(),
    };
    sync_snapshot_revisions(&mut input)?;
    Ok(input)
}

fn nested_not(depth: usize) -> Expr {
    let mut e = Expr::Bool(true);
    for _ in 1..depth {
        e = Expr::Not(Box::new(e));
    }
    e
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "single table of >= 64 named golden vectors covering all normative authorization classes"
)]
fn golden_vectors_at_least_64_cover_all_normative_classes() -> Result<(), String> {
    let tb = tenant_b()?;
    let mut vectors: Vec<(
        &'static str,
        AuthzInput,
        AuthzDecision,
        Option<AuthzDenyReason>,
    )> = Vec::new();

    // 01: baseline allow
    vectors.push((
        "01-allow-baseline",
        baseline_input()?,
        AuthzDecision::Allow,
        None,
    ));

    // 02: unconditional permit
    {
        let mut inp = baseline_input()?;
        inp.policies[0].condition = None;
        vectors.push(("02-allow-unconditional", inp, AuthzDecision::Allow, None));
    }

    // 03: scope Any permit
    {
        let mut inp = baseline_input()?;
        inp.policies[0].principal = ScopeConstraint::Any;
        inp.policies[0].action = ScopeConstraint::Any;
        inp.policies[0].resource = ScopeConstraint::Any;
        vectors.push(("03-allow-scope-any", inp, AuthzDecision::Allow, None));
    }

    // 04: exact principal/resource scope equals
    {
        let mut inp = baseline_input()?;
        inp.policies[0].principal = ScopeConstraint::Equals(EntityUid::new("User", "alice"));
        inp.policies[0].resource = ScopeConstraint::Equals(EntityUid::new("Plan", "plan-1"));
        vectors.push(("04-allow-scope-equals", inp, AuthzDecision::Allow, None));
    }

    // 05: reflexive `in` on principal == self
    {
        let mut inp = baseline_input()?;
        inp.policies[0].principal = ScopeConstraint::In(EntityUid::new("User", "alice"));
        vectors.push(("05-allow-reflexive-in", inp, AuthzDecision::Allow, None));
    }

    // 06: 3-hop transitive `in` (alice -> ops -> admins -> root)
    {
        let mut inp = baseline_input()?;
        inp.policies[0].principal = ScopeConstraint::In(EntityUid::new("Group", "root"));
        vectors.push((
            "06-allow-3hop-transitive-in",
            inp,
            AuthzDecision::Allow,
            None,
        ));
    }

    // 07: action ScopeConstraint::In matches equal action
    {
        let mut inp = baseline_input()?;
        inp.policies[0].action = ScopeConstraint::In(EntityUid::new("Action", "apply"));
        vectors.push(("07-allow-action-in-equal", inp, AuthzDecision::Allow, None));
    }

    // 08: action ScopeConstraint::In mismatches other action
    {
        let mut inp = baseline_input()?;
        inp.policies[0].action = ScopeConstraint::In(EntityUid::new("Action", "inspect"));
        vectors.push((
            "08-deny-action-in-mismatch",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::DefaultDeny),
        ));
    }

    // 09: forbid overrides permit
    {
        let mut inp = baseline_input()?;
        inp.policies.push(Policy {
            id: "forbid-prod".to_owned(),
            effect: PolicyEffect::Forbid,
            principal: ScopeConstraint::Any,
            action: ScopeConstraint::Any,
            resource: ScopeConstraint::Any,
            condition: Some(Expr::Eq {
                lhs: Box::new(Expr::GetAttr {
                    target: Box::new(Expr::Resource),
                    attr: "env".to_owned(),
                }),
                rhs: Box::new(Expr::String("prod".to_owned())),
            }),
        });
        vectors.push((
            "09-deny-forbid-override",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::ForbidOverride),
        ));
    }

    // 10: forbid condition false -> permit still allows
    {
        let mut inp = baseline_input()?;
        inp.policies.push(Policy {
            id: "forbid-locked".to_owned(),
            effect: PolicyEffect::Forbid,
            principal: ScopeConstraint::Any,
            action: ScopeConstraint::Any,
            resource: ScopeConstraint::Any,
            condition: Some(Expr::GetAttr {
                target: Box::new(Expr::Resource),
                attr: "locked".to_owned(),
            }),
        });
        vectors.push((
            "10-allow-forbid-not-matched",
            inp,
            AuthzDecision::Allow,
            None,
        ));
    }

    // 11: empty policy set -> default deny
    {
        let mut inp = baseline_input()?;
        inp.policies.clear();
        vectors.push((
            "11-deny-empty-policies",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::DefaultDeny),
        ));
    }

    // 12: permit condition evaluates to false -> default deny
    {
        let mut inp = baseline_input()?;
        inp.request
            .context
            .insert("mfa".to_owned(), Value::Bool(false));
        vectors.push((
            "12-deny-condition-false",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::DefaultDeny),
        ));
    }

    // 13: principal scope mismatch -> default deny
    {
        let mut inp = baseline_input()?;
        inp.policies[0].principal = ScopeConstraint::Equals(EntityUid::new("User", "bob"));
        vectors.push((
            "13-deny-principal-scope-mismatch",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::DefaultDeny),
        ));
    }

    // 14: resource scope mismatch -> default deny
    {
        let mut inp = baseline_input()?;
        inp.entities.push(EntityRecord {
            uid: EntityUid::new("Plan", "other"),
            tenant: tenant_a()?,
            parents: BTreeSet::new(),
            attrs: BTreeMap::new(),
        });
        inp.policies[0].resource = ScopeConstraint::Equals(EntityUid::new("Plan", "other"));
        vectors.push((
            "14-deny-resource-scope-mismatch",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::DefaultDeny),
        ));
    }

    // 15: permit + sibling policy diagnostic -> fail-closed DiagnosticError
    {
        let mut inp = baseline_input()?;
        inp.policies.push(Policy {
            id: "broken-missing-attr".to_owned(),
            effect: PolicyEffect::Permit,
            principal: ScopeConstraint::Any,
            action: ScopeConstraint::Any,
            resource: ScopeConstraint::Any,
            condition: Some(Expr::GetAttr {
                target: Box::new(Expr::Principal),
                attr: "nonexistent".to_owned(),
            }),
        });
        vectors.push((
            "15-deny-permit-plus-diagnostic",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::DiagnosticError),
        ));
    }

    // 16: forbid + diagnostic -> DiagnosticError takes priority over ForbidOverride
    {
        let mut inp = baseline_input()?;
        inp.policies.push(Policy {
            id: "forbid-all".to_owned(),
            effect: PolicyEffect::Forbid,
            principal: ScopeConstraint::Any,
            action: ScopeConstraint::Any,
            resource: ScopeConstraint::Any,
            condition: None,
        });
        inp.policies.push(Policy {
            id: "broken-type".to_owned(),
            effect: PolicyEffect::Permit,
            principal: ScopeConstraint::Any,
            action: ScopeConstraint::Any,
            resource: ScopeConstraint::Any,
            condition: Some(Expr::Int(42)),
        });
        vectors.push((
            "16-deny-diagnostic-beats-forbid",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::DiagnosticError),
        ));
    }

    // 17: short-circuit true || error -> Allow (no diagnostic!)
    {
        let mut inp = baseline_input()?;
        inp.policies[0].condition = Some(Expr::Or {
            lhs: Box::new(Expr::Bool(true)),
            rhs: Box::new(Expr::ContextAttr("ticket".to_owned())),
        });
        vectors.push(("17-allow-short-circuit-or", inp, AuthzDecision::Allow, None));
    }

    // 18: short-circuit false && error -> DefaultDeny (no diagnostic!)
    {
        let mut inp = baseline_input()?;
        inp.policies[0].condition = Some(Expr::And {
            lhs: Box::new(Expr::Bool(false)),
            rhs: Box::new(Expr::ContextAttr("ticket".to_owned())),
        });
        vectors.push((
            "18-deny-short-circuit-and",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::DefaultDeny),
        ));
    }

    // 19: false || error -> DiagnosticError
    {
        let mut inp = baseline_input()?;
        inp.policies[0].condition = Some(Expr::Or {
            lhs: Box::new(Expr::Bool(false)),
            rhs: Box::new(Expr::ContextAttr("ticket".to_owned())),
        });
        vectors.push((
            "19-deny-or-rhs-diagnostic",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::DiagnosticError),
        ));
    }

    // 20: true && error -> DiagnosticError
    {
        let mut inp = baseline_input()?;
        inp.policies[0].condition = Some(Expr::And {
            lhs: Box::new(Expr::Bool(true)),
            rhs: Box::new(Expr::ContextAttr("ticket".to_owned())),
        });
        vectors.push((
            "20-deny-and-rhs-diagnostic",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::DiagnosticError),
        ));
    }

    // 21: has_attr true
    {
        let mut inp = baseline_input()?;
        inp.policies[0].condition = Some(Expr::HasAttr {
            target: Box::new(Expr::Principal),
            attr: "dept".to_owned(),
        });
        vectors.push(("21-allow-has-attr-present", inp, AuthzDecision::Allow, None));
    }

    // 22: has_attr false (missing optional attr on bob) -> DefaultDeny (no diagnostic!)
    {
        let mut inp = baseline_input()?;
        inp.policies[0].condition = Some(Expr::HasAttr {
            target: Box::new(Expr::GetAttr {
                target: Box::new(Expr::Principal),
                attr: "manager".to_owned(),
            }),
            attr: "dept".to_owned(),
        });
        vectors.push((
            "22-deny-has-attr-missing-no-diag",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::DefaultDeny),
        ));
    }

    // 23: has_attr on non-entity -> DiagnosticError
    {
        let mut inp = baseline_input()?;
        inp.policies[0].condition = Some(Expr::HasAttr {
            target: Box::new(Expr::Int(7)),
            attr: "dept".to_owned(),
        });
        vectors.push((
            "23-deny-has-attr-non-entity",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::DiagnosticError),
        ));
    }

    // 24: get_attr on non-entity -> DiagnosticError
    {
        let mut inp = baseline_input()?;
        inp.policies[0].condition = Some(Expr::GetAttr {
            target: Box::new(Expr::String("x".to_owned())),
            attr: "dept".to_owned(),
        });
        vectors.push((
            "24-deny-get-attr-non-entity",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::DiagnosticError),
        ));
    }

    // 25: Expr::In on non-entity lhs -> DiagnosticError
    {
        let mut inp = baseline_input()?;
        inp.policies[0].condition = Some(Expr::In {
            lhs: Box::new(Expr::Bool(true)),
            rhs: Box::new(Expr::Entity(EntityUid::new("Group", "ops"))),
        });
        vectors.push((
            "25-deny-in-non-entity-lhs",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::DiagnosticError),
        ));
    }

    // 26: Expr::In on non-entity rhs -> DiagnosticError
    {
        let mut inp = baseline_input()?;
        inp.policies[0].condition = Some(Expr::In {
            lhs: Box::new(Expr::Principal),
            rhs: Box::new(Expr::Int(1)),
        });
        vectors.push((
            "26-deny-in-non-entity-rhs",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::DiagnosticError),
        ));
    }

    // 27: Expr::Not on non-bool -> DiagnosticError
    {
        let mut inp = baseline_input()?;
        inp.policies[0].condition = Some(Expr::Not(Box::new(Expr::String("false".to_owned()))));
        vectors.push((
            "27-deny-not-non-bool",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::DiagnosticError),
        ));
    }

    // 28: cross-type equality Int == String -> false (no diagnostic)
    {
        let mut inp = baseline_input()?;
        inp.policies[0].condition = Some(Expr::Not(Box::new(Expr::Eq {
            lhs: Box::new(Expr::Int(5)),
            rhs: Box::new(Expr::String("5".to_owned())),
        })));
        vectors.push((
            "28-allow-cross-type-eq-false",
            inp,
            AuthzDecision::Allow,
            None,
        ));
    }

    // 29: entity equality via owner attr == principal
    {
        let mut inp = baseline_input()?;
        inp.policies[0].condition = Some(Expr::Eq {
            lhs: Box::new(Expr::GetAttr {
                target: Box::new(Expr::Resource),
                attr: "owner".to_owned(),
            }),
            rhs: Box::new(Expr::Principal),
        });
        vectors.push(("29-allow-entity-eq", inp, AuthzDecision::Allow, None));
    }

    // 30: action variable equality
    {
        let mut inp = baseline_input()?;
        inp.policies[0].condition = Some(Expr::Eq {
            lhs: Box::new(Expr::Action),
            rhs: Box::new(Expr::Entity(EntityUid::new("Action", "apply"))),
        });
        vectors.push(("30-allow-action-var-eq", inp, AuthzDecision::Allow, None));
    }

    // 31: diamond entity DAG membership (alice -> {ops, sec} -> root)
    {
        let mut inp = baseline_input()?;
        let ta = tenant_a()?;
        let sec = EntityUid::new("Group", "sec");
        inp.entities.push(EntityRecord {
            uid: sec.clone(),
            tenant: ta,
            parents: BTreeSet::from([EntityUid::new("Group", "root")]),
            attrs: BTreeMap::new(),
        });
        inp.entities[0].parents.insert(sec);
        inp.policies[0].condition = Some(Expr::In {
            lhs: Box::new(Expr::Principal),
            rhs: Box::new(Expr::Entity(EntityUid::new("Group", "root"))),
        });
        vectors.push(("31-allow-diamond-dag", inp, AuthzDecision::Allow, None));
    }

    // 32: cross-tenant request (Plan + Folder in Tenant B, User in Tenant A) -> TenantMismatch
    {
        let mut inp = baseline_input()?;
        inp.policies[0].resource = ScopeConstraint::Any;
        for ent in &mut inp.entities {
            if ent.uid.entity_type == "Plan" || ent.uid.entity_type == "Folder" {
                ent.tenant = tb.clone();
                ent.attrs.remove("owner");
            }
        }
        vectors.push((
            "32-deny-cross-tenant-request",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::TenantMismatch),
        ));
    }

    // 33: cross-tenant request + forbid -> ForbidOverride takes priority over TenantMismatch
    {
        let mut inp = baseline_input()?;
        inp.policies[0].resource = ScopeConstraint::Any;
        for ent in &mut inp.entities {
            if ent.uid.entity_type == "Plan" || ent.uid.entity_type == "Folder" {
                ent.tenant = tb.clone();
                ent.attrs.remove("owner");
            }
        }
        inp.policies.push(Policy {
            id: "forbid-cross".to_owned(),
            effect: PolicyEffect::Forbid,
            principal: ScopeConstraint::Any,
            action: ScopeConstraint::Any,
            resource: ScopeConstraint::Any,
            condition: None,
        });
        vectors.push((
            "33-deny-forbid-beats-tenant-mismatch",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::ForbidOverride),
        ));
    }

    // 34: cross-tenant parent edge -> Validation
    {
        let mut inp = baseline_input()?;
        // ops in Tenant B while alice (child) is in Tenant A.
        if let Some(ops) = inp.entities.iter_mut().find(|e| e.uid.id == "ops") {
            ops.tenant = tb.clone();
        }
        vectors.push((
            "34-deny-cross-tenant-parent",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::Validation),
        ));
    }

    // 35: 1-node self-loop cycle -> Validation
    {
        let mut inp = baseline_input()?;
        let root_uid = EntityUid::new("Group", "root");
        if let Some(r) = inp.entities.iter_mut().find(|e| e.uid == root_uid) {
            r.parents.insert(root_uid);
        }
        vectors.push((
            "35-deny-self-loop-cycle",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::Validation),
        ));
    }

    // 36: 3-node cycle (ops -> admins -> root -> ops) -> Validation
    {
        let mut inp = baseline_input()?;
        let root_uid = EntityUid::new("Group", "root");
        if let Some(r) = inp.entities.iter_mut().find(|e| e.uid == root_uid) {
            r.parents.insert(EntityUid::new("Group", "ops"));
        }
        vectors.push((
            "36-deny-3node-cycle",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::Validation),
        ));
    }

    // 37: unknown action in request -> Validation
    {
        let mut inp = baseline_input()?;
        inp.request.action = EntityUid::new("Action", "delete");
        vectors.push((
            "37-deny-unknown-action",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::Validation),
        ));
    }

    // 38: wrong action entity type -> Validation
    {
        let mut inp = baseline_input()?;
        inp.request.action = EntityUid::new("User", "apply");
        vectors.push((
            "38-deny-wrong-action-entity-type",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::Validation),
        ));
    }

    // 39: wrong principal type for action -> Validation
    {
        let mut inp = baseline_input()?;
        inp.request.principal = EntityUid::new("Group", "ops");
        vectors.push((
            "39-deny-wrong-principal-type",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::Validation),
        ));
    }

    // 40: wrong resource type for action -> Validation
    {
        let mut inp = baseline_input()?;
        inp.request.resource = EntityUid::new("Folder", "prod");
        vectors.push((
            "40-deny-wrong-resource-type",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::Validation),
        ));
    }

    // 41: duplicate entity UID -> Validation
    {
        let mut inp = baseline_input()?;
        let dup = inp.entities[0].clone();
        inp.entities.push(dup);
        vectors.push((
            "41-deny-duplicate-entity",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::Validation),
        ));
    }

    // 42: duplicate policy ID -> Validation
    {
        let mut inp = baseline_input()?;
        let dup = inp.policies[0].clone();
        inp.policies.push(dup);
        vectors.push((
            "42-deny-duplicate-policy",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::Validation),
        ));
    }

    // 43: unknown entity attribute -> Validation
    {
        let mut inp = baseline_input()?;
        inp.entities[0]
            .attrs
            .insert("undeclared".to_owned(), Value::Bool(true));
        vectors.push((
            "43-deny-unknown-entity-attr",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::Validation),
        ));
    }

    // 44: mistyped entity attribute -> Validation
    {
        let mut inp = baseline_input()?;
        inp.entities[0]
            .attrs
            .insert("active".to_owned(), Value::Int(1));
        vectors.push((
            "44-deny-mistyped-entity-attr",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::Validation),
        ));
    }

    // 45: disallowed parent entity type -> Validation
    {
        let mut inp = baseline_input()?;
        inp.entities[0]
            .parents
            .insert(EntityUid::new("Folder", "prod"));
        vectors.push((
            "45-deny-disallowed-parent-type",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::Validation),
        ));
    }

    // 46: caller-invented context attribute -> Validation
    {
        let mut inp = baseline_input()?;
        inp.request
            .context
            .insert("sudo".to_owned(), Value::Bool(true));
        vectors.push((
            "46-deny-caller-invented-context",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::Validation),
        ));
    }

    // 47: mistyped context attribute -> Validation
    {
        let mut inp = baseline_input()?;
        inp.request
            .context
            .insert("mfa".to_owned(), Value::String("yes".to_owned()));
        vectors.push((
            "47-deny-mistyped-context",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::Validation),
        ));
    }

    // 48: overlapping required & optional context in schema -> Validation
    {
        let mut inp = baseline_input()?;
        if let Some(ac) = inp.schema.actions.get_mut("apply") {
            ac.optional_context.insert("mfa".to_owned(), AttrType::Bool);
        }
        vectors.push((
            "48-deny-overlapping-schema-context",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::Validation),
        ));
    }

    // 49: missing principal entity -> IncompleteEntityClosure
    {
        let mut inp = baseline_input()?;
        inp.request.principal = EntityUid::new("User", "ghost");
        vectors.push((
            "49-deny-missing-principal",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::IncompleteEntityClosure),
        ));
    }

    // 50: missing resource entity -> IncompleteEntityClosure
    {
        let mut inp = baseline_input()?;
        inp.request.resource = EntityUid::new("Plan", "missing");
        vectors.push((
            "50-deny-missing-resource",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::IncompleteEntityClosure),
        ));
    }

    // 51: missing parent entity -> IncompleteEntityClosure
    {
        let mut inp = baseline_input()?;
        inp.entities.retain(|e| e.uid.id != "root");
        vectors.push((
            "51-deny-missing-parent-entity",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::IncompleteEntityClosure),
        ));
    }

    // 52: missing entity referenced by attribute -> IncompleteEntityClosure
    {
        let mut inp = baseline_input()?;
        inp.entities.retain(|e| e.uid.id != "bob");
        vectors.push((
            "52-deny-missing-attr-entity-ref",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::IncompleteEntityClosure),
        ));
    }

    // 53: missing entity referenced by context -> IncompleteEntityClosure
    {
        let mut inp = baseline_input()?;
        inp.request.context.insert(
            "approver".to_owned(),
            Value::Entity(EntityUid::new("User", "unknown")),
        );
        vectors.push((
            "53-deny-missing-context-entity-ref",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::IncompleteEntityClosure),
        ));
    }

    // 54: missing required context attribute -> IncompleteContext
    {
        let mut inp = baseline_input()?;
        inp.request.context.remove("mfa");
        vectors.push((
            "54-deny-missing-required-context",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::IncompleteContext),
        ));
    }

    // 55: stale policy digest (tampered policy without updating expected digest) -> StaleSnapshot
    {
        let mut inp = baseline_input()?;
        inp.policies[0].condition = None;
        vectors.push((
            "55-deny-stale-policy-digest",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::StaleSnapshot),
        ));
    }

    // 56: stale schema digest (tampered schema without updating expected digest) -> StaleSnapshot
    {
        let mut inp = baseline_input()?;
        inp.schema.entity_types.insert(
            "TamperedType".to_owned(),
            EntitySchema {
                attrs: BTreeMap::new(),
                allowed_parent_types: BTreeSet::new(),
            },
        );
        vectors.push((
            "56-deny-stale-schema-digest",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::StaleSnapshot),
        ));
    }

    // 57: unsupported extension `ip` -> UnsupportedLanguageFeature
    {
        let mut inp = baseline_input()?;
        inp.policies[0].condition = Some(Expr::ExtensionCall {
            name: "ip".to_owned(),
            args: vec![Expr::String("192.0.2.1".to_owned())],
        });
        vectors.push((
            "57-deny-extension-ip",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::UnsupportedLanguageFeature),
        ));
    }

    // 58: unsupported extension `decimal` nested inside Or -> UnsupportedLanguageFeature
    {
        let mut inp = baseline_input()?;
        inp.policies[0].condition = Some(Expr::Or {
            lhs: Box::new(Expr::Bool(true)),
            rhs: Box::new(Expr::ExtensionCall {
                name: "decimal".to_owned(),
                args: vec![Expr::String("1.25".to_owned())],
            }),
        });
        vectors.push((
            "58-deny-extension-decimal-nested",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::UnsupportedLanguageFeature),
        ));
    }

    // 59: unsupported extension `datetime` beats BudgetExhausted -> UnsupportedLanguageFeature
    {
        let mut inp = baseline_input()?;
        inp.policies[0].condition = Some(Expr::ExtensionCall {
            name: "datetime".to_owned(),
            args: vec![Expr::String("2026-01-01T00:00:00Z".to_owned())],
        });
        inp.budget.max_policies = 0;
        vectors.push((
            "59-deny-extension-beats-budget",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::UnsupportedLanguageFeature),
        ));
    }

    // 60: budget exact limit on policies & entities -> Allow
    {
        let mut inp = baseline_input()?;
        inp.budget.max_policies = inp.policies.len();
        inp.budget.max_entities = inp.entities.len();
        inp.budget.max_ast_nodes = 4; // And(ContextAttr, GetAttr(Principal)) = 4 nodes
        inp.budget.max_nesting_depth = 3;
        vectors.push((
            "60-allow-exact-budget-limits",
            inp,
            AuthzDecision::Allow,
            None,
        ));
    }

    // 61: budget exceeded on policies (limit - 1) -> BudgetExhausted
    {
        let mut inp = baseline_input()?;
        inp.budget.max_policies = 0;
        vectors.push((
            "61-deny-budget-policies",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::BudgetExhausted),
        ));
    }

    // 62: budget exceeded on entities -> BudgetExhausted
    {
        let mut inp = baseline_input()?;
        inp.budget.max_entities = inp.entities.len().saturating_sub(1);
        vectors.push((
            "62-deny-budget-entities",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::BudgetExhausted),
        ));
    }

    // 63: budget exceeded on AST nodes -> BudgetExhausted
    {
        let mut inp = baseline_input()?;
        inp.budget.max_ast_nodes = 3;
        vectors.push((
            "63-deny-budget-ast-nodes",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::BudgetExhausted),
        ));
    }

    // 64: budget exceeded on canonical input bytes -> BudgetExhausted
    {
        let mut inp = baseline_input()?;
        inp.budget.max_input_bytes = 64;
        vectors.push((
            "64-deny-budget-input-bytes",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::BudgetExhausted),
        ));
    }

    // 65: hard nesting depth exact 60 -> Allow (59 Nots applied to false => true; fits inside MCJ-1 depth 64)
    {
        let mut inp = baseline_input()?;
        inp.budget.max_nesting_depth = 100;
        let mut expr = Expr::Bool(false);
        for _ in 1..HARD_MAX_NESTING_DEPTH {
            expr = Expr::Not(Box::new(expr));
        }
        // 59 Nots applied to false => true; depth == 60 == HARD_MAX_NESTING_DEPTH.
        inp.policies[0].condition = Some(expr);
        vectors.push(("65-allow-hard-depth-60", inp, AuthzDecision::Allow, None));
    }

    // 66: hard nesting depth 61 -> BudgetExhausted even when configured max_nesting_depth is 100
    {
        let mut inp = baseline_input()?;
        inp.budget.max_nesting_depth = 100;
        inp.policies[0].condition = Some(nested_not(HARD_MAX_NESTING_DEPTH + 1));
        vectors.push((
            "66-deny-hard-depth-61",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::BudgetExhausted),
        ));
    }

    // 67: priority Validation (caller-invented context) beats IncompleteContext
    {
        let mut inp = baseline_input()?;
        inp.request.context.remove("mfa");
        inp.request
            .context
            .insert("extra".to_owned(), Value::Bool(true));
        vectors.push((
            "67-priority-validation-beats-incomplete-context",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::Validation),
        ));
    }

    // 68: priority IncompleteEntityClosure beats IncompleteContext and StaleSnapshot
    {
        let mut inp = baseline_input()?;
        inp.request.principal = EntityUid::new("User", "absent");
        inp.request.context.remove("mfa");
        inp.revisions.expected_policy_digest = Sha256Digest::from_bytes([0xFE; 32]);
        vectors.push((
            "68-priority-closure-beats-context-and-stale",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::IncompleteEntityClosure),
        ));
    }

    // 69: priority IncompleteContext beats StaleSnapshot and Extension
    {
        let mut inp = baseline_input()?;
        inp.request.context.remove("mfa");
        inp.revisions.expected_policy_digest = Sha256Digest::from_bytes([0xFE; 32]);
        inp.policies[0].condition = Some(Expr::ExtensionCall {
            name: "ip".to_owned(),
            args: Vec::new(),
        });
        vectors.push((
            "69-priority-context-beats-stale-and-ext",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::IncompleteContext),
        ));
    }

    // 70: priority StaleSnapshot beats UnsupportedLanguageFeature
    {
        let mut inp = baseline_input()?;
        inp.revisions.expected_schema_digest = Sha256Digest::from_bytes([0xFE; 32]);
        inp.policies[0].condition = Some(Expr::ExtensionCall {
            name: "ip".to_owned(),
            args: Vec::new(),
        });
        vectors.push((
            "70-priority-stale-beats-ext",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::StaleSnapshot),
        ));
    }

    // 71: stale expected_entities_digest -> StaleSnapshot
    {
        let mut inp = baseline_input()?;
        inp.revisions.expected_entities_digest = Sha256Digest::from_bytes([0xFE; 32]);
        vectors.push((
            "71-deny-stale-entities-digest",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::StaleSnapshot),
        ));
    }

    // 72: cross-tenant entity attribute reference (Plan in Tenant B pointing to User in Tenant A) -> Validation
    {
        let mut inp = baseline_input()?;
        for ent in &mut inp.entities {
            if ent.uid.entity_type == "Plan" || ent.uid.entity_type == "Folder" {
                ent.tenant = tb.clone();
            }
        }
        vectors.push((
            "72-deny-cross-tenant-entity-attr-ref",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::Validation),
        ));
    }

    // 73: cross-tenant context entity reference -> Validation
    {
        let mut inp = baseline_input()?;
        let carol = EntityUid::new("User", "carol");
        inp.entities.push(EntityRecord {
            uid: carol.clone(),
            tenant: tb.clone(),
            parents: BTreeSet::new(),
            attrs: BTreeMap::from([("active".to_owned(), Value::Bool(true))]),
        });
        inp.request
            .context
            .insert("approver".to_owned(), Value::Entity(carol));
        vectors.push((
            "73-deny-cross-tenant-context-entity-ref",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::Validation),
        ));
    }

    // 74: cross-tenant policy entity literal referencing non-resource entity -> Validation
    {
        let mut inp = baseline_input()?;
        let foreign_grp = EntityUid::new("Group", "foreign");
        inp.entities.push(EntityRecord {
            uid: foreign_grp.clone(),
            tenant: tb.clone(),
            parents: BTreeSet::new(),
            attrs: BTreeMap::new(),
        });
        inp.policies[0].condition = Some(Expr::HasAttr {
            target: Box::new(Expr::Entity(foreign_grp)),
            attr: "tier".to_owned(),
        });
        vectors.push((
            "74-deny-cross-tenant-policy-entity-literal",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::Validation),
        ));
    }

    // 75: defense-in-depth cross-tenant GetAttr on Resource -> DiagnosticError
    {
        let mut inp = baseline_input()?;
        inp.policies[0].resource = ScopeConstraint::Any;
        for ent in &mut inp.entities {
            if ent.uid.entity_type == "Plan" || ent.uid.entity_type == "Folder" {
                ent.tenant = tb.clone();
                ent.attrs.remove("owner");
            }
        }
        inp.policies[0].condition = Some(Expr::Eq {
            lhs: Box::new(Expr::GetAttr {
                target: Box::new(Expr::Resource),
                attr: "env".to_owned(),
            }),
            rhs: Box::new(Expr::String("prod".to_owned())),
        });
        vectors.push((
            "75-deny-cross-tenant-getattr-resource",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::DiagnosticError),
        ));
    }

    // 76: defense-in-depth cross-tenant HasAttr on Resource -> DiagnosticError
    {
        let mut inp = baseline_input()?;
        inp.policies[0].resource = ScopeConstraint::Any;
        for ent in &mut inp.entities {
            if ent.uid.entity_type == "Plan" || ent.uid.entity_type == "Folder" {
                ent.tenant = tb.clone();
                ent.attrs.remove("owner");
            }
        }
        inp.policies[0].condition = Some(Expr::HasAttr {
            target: Box::new(Expr::Resource),
            attr: "env".to_owned(),
        });
        vectors.push((
            "76-deny-cross-tenant-hasattr-resource",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::DiagnosticError),
        ));
    }

    // 77: nil tenant on entity -> Validation
    {
        let mut inp = baseline_input()?;
        inp.entities[0].tenant = TenantId::nil();
        vectors.push((
            "77-deny-nil-tenant-entity",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::Validation),
        ));
    }

    // 78: forbid with absent principal ScopeConstraint::In UID alongside matching permit -> IncompleteEntityClosure
    {
        let mut inp = baseline_input()?;
        inp.policies.push(Policy {
            id: "forbid-absent-principal-in".to_owned(),
            effect: PolicyEffect::Forbid,
            principal: ScopeConstraint::In(EntityUid::new("Group", "missing-forbid-group")),
            action: ScopeConstraint::Equals(EntityUid::new("Action", "apply")),
            resource: ScopeConstraint::Any,
            condition: None,
        });
        vectors.push((
            "78-deny-absent-policy-principal-in-scope",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::IncompleteEntityClosure),
        ));
    }

    // 79: forbid with absent principal ScopeConstraint::Equals UID alongside matching permit -> IncompleteEntityClosure
    {
        let mut inp = baseline_input()?;
        inp.policies.push(Policy {
            id: "forbid-absent-principal-eq".to_owned(),
            effect: PolicyEffect::Forbid,
            principal: ScopeConstraint::Equals(EntityUid::new("User", "missing-user")),
            action: ScopeConstraint::Equals(EntityUid::new("Action", "apply")),
            resource: ScopeConstraint::Any,
            condition: None,
        });
        vectors.push((
            "79-deny-absent-policy-principal-eq-scope",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::IncompleteEntityClosure),
        ));
    }

    // 80: forbid with absent resource ScopeConstraint::In UID alongside matching permit -> IncompleteEntityClosure
    {
        let mut inp = baseline_input()?;
        inp.policies.push(Policy {
            id: "forbid-absent-resource-in".to_owned(),
            effect: PolicyEffect::Forbid,
            principal: ScopeConstraint::Any,
            action: ScopeConstraint::Equals(EntityUid::new("Action", "apply")),
            resource: ScopeConstraint::In(EntityUid::new("Folder", "missing-folder")),
            condition: None,
        });
        vectors.push((
            "80-deny-absent-policy-resource-in-scope",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::IncompleteEntityClosure),
        ));
    }

    // 81: forbid with absent resource ScopeConstraint::Equals UID alongside matching permit -> IncompleteEntityClosure
    {
        let mut inp = baseline_input()?;
        inp.policies.push(Policy {
            id: "forbid-absent-resource-eq".to_owned(),
            effect: PolicyEffect::Forbid,
            principal: ScopeConstraint::Any,
            action: ScopeConstraint::Equals(EntityUid::new("Action", "apply")),
            resource: ScopeConstraint::Equals(EntityUid::new("Plan", "missing-plan")),
            condition: None,
        });
        vectors.push((
            "81-deny-absent-policy-resource-eq-scope",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::IncompleteEntityClosure),
        ));
    }

    // 82: forbid with absent stored entity literal in condition membership alongside matching permit -> IncompleteEntityClosure
    {
        let mut inp = baseline_input()?;
        inp.policies.push(Policy {
            id: "forbid-absent-cond-group".to_owned(),
            effect: PolicyEffect::Forbid,
            principal: ScopeConstraint::Any,
            action: ScopeConstraint::Equals(EntityUid::new("Action", "apply")),
            resource: ScopeConstraint::Any,
            condition: Some(Expr::In {
                lhs: Box::new(Expr::Principal),
                rhs: Box::new(Expr::Entity(EntityUid::new("Group", "missing-cond-group"))),
            }),
        });
        vectors.push((
            "82-deny-absent-policy-condition-entity-literal",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::IncompleteEntityClosure),
        ));
    }

    // 83: schema-backed Action UID literal in condition stays distinct from stored entities -> Allow
    {
        let mut inp = baseline_input()?;
        inp.policies[0].condition = Some(Expr::Eq {
            lhs: Box::new(Expr::Action),
            rhs: Box::new(Expr::Entity(EntityUid::new("Action", "apply"))),
        });
        vectors.push((
            "83-allow-schema-backed-action-literal-in-condition",
            inp,
            AuthzDecision::Allow,
            None,
        ));
    }

    // 84: unknown schema Action UID literal in condition -> Validation
    {
        let mut inp = baseline_input()?;
        inp.policies[0].condition = Some(Expr::Eq {
            lhs: Box::new(Expr::Action),
            rhs: Box::new(Expr::Entity(EntityUid::new("Action", "no-such-action"))),
        });
        vectors.push((
            "84-deny-unknown-action-literal-in-condition",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::Validation),
        ));
    }

    // 85: unknown entity type literal in condition -> Validation
    {
        let mut inp = baseline_input()?;
        inp.policies[0].condition = Some(Expr::Eq {
            lhs: Box::new(Expr::Principal),
            rhs: Box::new(Expr::Entity(EntityUid::new("UnknownType", "x"))),
        });
        vectors.push((
            "85-deny-unknown-entity-type-literal-in-condition",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::Validation),
        ));
    }

    // 86: invalid UID token in condition entity literal -> Validation
    {
        let mut inp = baseline_input()?;
        inp.policies[0].condition = Some(Expr::Eq {
            lhs: Box::new(Expr::Principal),
            rhs: Box::new(Expr::Entity(EntityUid::new("User", "bad space"))),
        });
        vectors.push((
            "86-deny-invalid-uid-token-in-condition",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::Validation),
        ));
    }

    // 87: schema.entity_types declaring reserved Action type -> Validation
    {
        let mut inp = baseline_input()?;
        inp.schema.entity_types.insert(
            "Action".to_owned(),
            EntitySchema {
                allowed_parent_types: BTreeSet::new(),
                attrs: BTreeMap::new(),
            },
        );
        vectors.push((
            "87-deny-reserved-action-in-entity-types",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::Validation),
        ));
    }

    // 88: absent stored entity literal nested inside short-circuited branch -> IncompleteEntityClosure
    {
        let mut inp = baseline_input()?;
        inp.policies.push(Policy {
            id: "forbid-nested-absent".to_owned(),
            effect: PolicyEffect::Forbid,
            principal: ScopeConstraint::Any,
            action: ScopeConstraint::Equals(EntityUid::new("Action", "apply")),
            resource: ScopeConstraint::Any,
            condition: Some(Expr::Or {
                lhs: Box::new(Expr::Bool(false)),
                rhs: Box::new(Expr::Not(Box::new(Expr::And {
                    lhs: Box::new(Expr::Bool(false)),
                    rhs: Box::new(Expr::HasAttr {
                        target: Box::new(Expr::GetAttr {
                            target: Box::new(Expr::Entity(EntityUid::new("Group", "ghost"))),
                            attr: "tier".to_owned(),
                        }),
                        attr: "tier".to_owned(),
                    }),
                }))),
            }),
        });
        vectors.push((
            "88-deny-nested-absent-policy-condition-entity-literal",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::IncompleteEntityClosure),
        ));
    }

    // 89: absent stored entity literal inside ExtensionCall -> IncompleteEntityClosure beats UnsupportedLanguageFeature
    {
        let mut inp = baseline_input()?;
        inp.policies[0].condition = Some(Expr::ExtensionCall {
            name: "ip".to_owned(),
            args: vec![Expr::Entity(EntityUid::new("Group", "ghost-ext"))],
        });
        vectors.push((
            "89-deny-absent-entity-inside-ext-beats-unsupported",
            inp,
            AuthzDecision::Deny,
            Some(AuthzDenyReason::IncompleteEntityClosure),
        ));
    }

    // Sync expected snapshot digests for every non-stale, within-hard-bounds vector whose
    // policies/schema/entities were customized.
    let skip_sync_vectors = [
        "55-deny-stale-policy-digest",
        "56-deny-stale-schema-digest",
        "66-deny-hard-depth-61",
        "68-priority-closure-beats-context-and-stale",
        "69-priority-context-beats-stale-and-ext",
        "70-priority-stale-beats-ext",
        "71-deny-stale-entities-digest",
    ];
    for (name, inp, _, _) in &mut vectors {
        if !skip_sync_vectors.contains(name) {
            sync_snapshot_revisions(inp)?;
        }
    }

    assert!(
        vectors.len() >= 64,
        "expected >= 64 golden vectors, got {}",
        vectors.len()
    );

    for (name, inp, expected_decision, expected_reason) in &vectors {
        let rec = assert_differential_agreement(name, inp)?;
        if rec.decision != *expected_decision || rec.deny_reason != *expected_reason {
            return Err(format!(
                "{name}: expected ({expected_decision:?}, {expected_reason:?}), got ({:?}, {:?})",
                rec.decision, rec.deny_reason
            ));
        }
    }

    // Determinism across entity slice permutation: canonical input digest and decision JSON match.
    let base = baseline_input()?;
    let mut reversed = base.clone();
    reversed.entities.reverse();
    let rec_a = evaluate(&base, try_sha256_domain);
    let rec_b = evaluate(&reversed, try_sha256_domain);
    assert_eq!(rec_a, rec_b);
    assert_eq!(rec_a.to_canonical_json(), rec_b.to_canonical_json());

    Ok(())
}

#[test]
fn hardening_regressions_tamper_deep_ast_budget_clamping_hasher_and_duplicate_tenants()
-> Result<(), String> {
    // 1. Deeply nested AST (50,000 Not nodes) fails closed with BudgetExhausted and no stack overflow.
    {
        let mut inp = baseline_input()?;
        inp.policies[0].condition = Some(nested_not(50_000));
        let rec = assert_differential_agreement("deep-50k-ast", &inp)?;
        assert_eq!(rec.decision, AuthzDecision::Deny);
        assert_eq!(rec.deny_reason, Some(AuthzDenyReason::BudgetExhausted));
        assert!(rec.input_digest.is_none());
        assert!(rec.input_digest_profile.is_none());
    }

    // 2. Caller-widened budgets are clamped to hard ceilings and usize::MAX fails canonical encoding.
    {
        let mut inp = baseline_input()?;
        inp.budget.max_policies = HARD_MAX_POLICIES.saturating_add(500);
        inp.budget.max_entities = HARD_MAX_ENTITIES.saturating_add(500);
        // Add HARD_MAX_POLICIES + 1 policies -> clamped ceiling still rejects with BudgetExhausted.
        let template = inp.policies[0].clone();
        inp.policies.clear();
        for idx in 0..=HARD_MAX_POLICIES {
            let mut p = template.clone();
            p.id = format!("pol-{idx}");
            inp.policies.push(p);
        }
        assert!(canonical_policies_json(&inp.policies).is_err());
        let rec = assert_differential_agreement("clamped-policy-ceiling", &inp)?;
        assert_eq!(rec.decision, AuthzDecision::Deny);
        assert_eq!(rec.deny_reason, Some(AuthzDenyReason::BudgetExhausted));

        let mut unrepresentable = baseline_input()?;
        unrepresentable.budget.max_input_bytes = usize::MAX;
        assert!(unrepresentable.to_canonical_json().is_err());
        let rec_max = evaluate(&unrepresentable, try_sha256_domain);
        assert_eq!(rec_max.decision, AuthzDecision::Deny);
        assert_eq!(rec_max.deny_reason, Some(AuthzDenyReason::BudgetExhausted));
        assert!(rec_max.input_digest.is_none());
        assert!(rec_max.input_digest_profile.is_none());
    }

    // 3. Fallible domain hasher error fails closed with BudgetExhausted and omits input_digest.
    {
        let inp = baseline_input()?;
        let rec = evaluate(&inp, |_domain, _payload| Err(DigestError::InputTooLong));
        rec.validate_invariants()
            .map_err(|e| format!("failing hasher invariants failed: {e}"))?;
        assert_eq!(rec.decision, AuthzDecision::Deny);
        assert_eq!(rec.deny_reason, Some(AuthzDenyReason::BudgetExhausted));
        assert!(rec.input_digest.is_none());
        assert!(rec.input_digest_profile.is_none());
        assert_eq!(decide_record(&rec), AuthzDecision::Deny);

        // Happy path populates domain-separated input digest and profile.
        let ok_rec = evaluate(&inp, try_sha256_domain);
        assert_eq!(ok_rec.decision, AuthzDecision::Allow);
        assert!(ok_rec.input_digest.is_some());
        assert_eq!(
            ok_rec.input_digest_profile.as_deref(),
            Some(AUTHZ_INPUT_DIGEST_PROFILE)
        );
    }

    // 4. Duplicate conflicting-tenant entities produce order-independent nil principal_tenant.
    {
        let tb = tenant_b()?;
        let mut inp_ab = baseline_input()?;
        let mut dup = inp_ab.entities[0].clone();
        dup.tenant = tb;
        inp_ab.entities.push(dup);

        let mut inp_ba = inp_ab.clone();
        inp_ba.entities.reverse();

        let rec_ab = assert_differential_agreement("dup-tenant-ab", &inp_ab)?;
        let rec_ba = assert_differential_agreement("dup-tenant-ba", &inp_ba)?;
        assert_eq!(rec_ab.decision, AuthzDecision::Deny);
        assert_eq!(rec_ab.deny_reason, Some(AuthzDenyReason::Validation));
        assert_eq!(rec_ab.principal_tenant, None);
        assert_eq!(rec_ab, rec_ba);
        assert_eq!(rec_ab.to_canonical_json(), rec_ba.to_canonical_json());
    }

    // 5. Nil tenant on an entity is refused with None tenant attribution and tenant_equal == false.
    {
        let mut inp = baseline_input()?;
        inp.entities[0].tenant = TenantId::nil();
        sync_snapshot_revisions(&mut inp)?;
        let rec = assert_differential_agreement("nil-tenant-principal", &inp)?;
        assert_eq!(rec.decision, AuthzDecision::Deny);
        assert_eq!(rec.deny_reason, Some(AuthzDenyReason::Validation));
        assert_eq!(rec.principal_tenant, None);
        assert!(!rec.vector.tenant_equal);
        assert_eq!(decide_record(&rec), AuthzDecision::Deny);
    }

    // 6. UnknownField diagnostic escapes control chars and bounds overlong keys to <= 128 chars.
    {
        let overlong = format!(r#"bad\u001b\r\n{}"#, "k".repeat(200));
        let json = format!(r#"{{"{overlong}":1}}"#);
        let err = match AuthzInput::from_json_str(&json) {
            Ok(_) => return Err("expected unknown field error".to_owned()),
            Err(e) => e.to_string(),
        };
        assert!(!err.contains('\x1b'));
        assert!(!err.contains('\r'));
        assert!(!err.contains('\n'));
        assert!(err.contains("[truncated]"), "err: {err}");
    }

    Ok(())
}

#[test]
fn independent_reference_oracle_matches_canonical_bytes_and_domain_digests() -> Result<(), String> {
    let mut inp = baseline_input()?;
    // Include escaped quotes, backslashes, control characters, and multi-byte UTF-8 to cross-check
    // streaming MCJ-1 canonical encoding and domain-separated SHA-256 byte-for-byte.
    inp.request.context.insert(
        "ticket".to_owned(),
        Value::String("INC-\"42\"\\é\n\t\x01".to_owned()),
    );
    sync_snapshot_revisions(&mut inp)?;
    let ref_inp = to_ref_input(&inp);

    let sut_schema = inp
        .schema
        .to_canonical_json()
        .map_err(|e| format!("sut schema: {e}"))?;
    let ref_schema = ref_canonical_schema_json_bounded(&ref_inp.schema, usize::MAX)
        .ok_or_else(|| "ref schema failed".to_owned())?;
    assert_eq!(sut_schema, ref_schema);
    assert_eq!(
        *try_digest_authz_schema_snapshot(sut_schema.as_bytes())
            .map_err(|e| e.to_string())?
            .as_bytes(),
        ref_sha256_domain(
            REF_DOMAIN_AUTHZ_SCHEMA_SNAPSHOT_SHA256,
            ref_schema.as_bytes()
        )
    );

    let sut_policies =
        canonical_policies_json(&inp.policies).map_err(|e| format!("sut policies: {e}"))?;
    let ref_policies = ref_canonical_policies_json_bounded(&ref_inp.policies, usize::MAX)
        .ok_or_else(|| "ref policies failed".to_owned())?;
    assert_eq!(sut_policies, ref_policies);
    assert_eq!(
        *try_digest_authz_policy_snapshot(sut_policies.as_bytes())
            .map_err(|e| e.to_string())?
            .as_bytes(),
        ref_sha256_domain(
            REF_DOMAIN_AUTHZ_POLICY_SNAPSHOT_SHA256,
            ref_policies.as_bytes()
        )
    );

    let sut_entities =
        canonical_entities_json(&inp.entities).map_err(|e| format!("sut entities: {e}"))?;
    let ref_entities = ref_canonical_entities_json_bounded(&ref_inp.entities, usize::MAX)
        .ok_or_else(|| "ref entities failed".to_owned())?;
    assert_eq!(sut_entities, ref_entities);
    assert_eq!(
        *try_digest_authz_entities_snapshot(sut_entities.as_bytes())
            .map_err(|e| e.to_string())?
            .as_bytes(),
        ref_sha256_domain(
            REF_DOMAIN_AUTHZ_ENTITIES_SNAPSHOT_SHA256,
            ref_entities.as_bytes()
        )
    );

    let sut_input = inp
        .to_canonical_json()
        .map_err(|e| format!("sut input: {e}"))?;
    let ref_input = ref_canonical_input_json_bounded(&ref_inp, usize::MAX)
        .ok_or_else(|| "ref input failed".to_owned())?;
    assert_eq!(sut_input, ref_input);
    assert_eq!(
        *try_digest_authz_input(sut_input.as_bytes())
            .map_err(|e| e.to_string())?
            .as_bytes(),
        ref_sha256_domain(REF_DOMAIN_AUTHZ_INPUT_SHA256, ref_input.as_bytes())
    );

    Ok(())
}

/// Deterministic Xorshift64 PRNG (zero external crates).
struct Rng64(u64);

impl Rng64 {
    const fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            return 0;
        }
        usize::try_from(self.next_u64() % (upper as u64)).unwrap_or(0)
    }

    fn gen_bool(&mut self, num: usize, den: usize) -> bool {
        self.gen_range(den) < num
    }
}

fn gen_expr(rng: &mut Rng64, depth: usize) -> Expr {
    if depth == 0 {
        return match rng.gen_range(11) {
            0 => Expr::Bool(true),
            1 => Expr::Bool(false),
            2 => Expr::Int(i64::try_from(rng.gen_range(6)).unwrap_or(0)),
            3 => Expr::String(if rng.gen_bool(1, 2) {
                "prod".to_owned()
            } else {
                "sec".to_owned()
            }),
            4 => Expr::Principal,
            5 => Expr::Action,
            6 => Expr::Resource,
            7 => Expr::ContextAttr("mfa".to_owned()),
            8 => Expr::ContextAttr("ticket".to_owned()),
            9 => Expr::Entity(EntityUid::new("Group", "ops")),
            _ => Expr::Entity(EntityUid::new("Group", "root")),
        };
    }

    match rng.gen_range(10) {
        0 => Expr::Not(Box::new(gen_expr(rng, depth - 1))),
        1 => Expr::And {
            lhs: Box::new(gen_expr(rng, depth - 1)),
            rhs: Box::new(gen_expr(rng, depth - 1)),
        },
        2 => Expr::Or {
            lhs: Box::new(gen_expr(rng, depth - 1)),
            rhs: Box::new(gen_expr(rng, depth - 1)),
        },
        3 => Expr::Eq {
            lhs: Box::new(gen_expr(rng, depth - 1)),
            rhs: Box::new(gen_expr(rng, depth - 1)),
        },
        4 => Expr::In {
            lhs: Box::new(gen_expr(rng, depth - 1)),
            rhs: Box::new(gen_expr(rng, depth - 1)),
        },
        5 => {
            let attr = match rng.gen_range(5) {
                0 => "active",
                1 => "dept",
                2 => "env",
                3 => "locked",
                _ => "missing",
            };
            Expr::GetAttr {
                target: Box::new(gen_expr(rng, depth - 1)),
                attr: attr.to_owned(),
            }
        }
        6 => {
            let attr = match rng.gen_range(4) {
                0 => "active",
                1 => "dept",
                2 => "env",
                _ => "missing",
            };
            Expr::HasAttr {
                target: Box::new(gen_expr(rng, depth - 1)),
                attr: attr.to_owned(),
            }
        }
        7 => Expr::ExtensionCall {
            name: "ip".to_owned(),
            args: vec![Expr::String("192.0.2.1".to_owned())],
        },
        _ => gen_expr(rng, 0),
    }
}

fn gen_scope(rng: &mut Rng64, is_action: bool, is_principal: bool) -> ScopeConstraint {
    match rng.gen_range(4) {
        0 => ScopeConstraint::Any,
        1 => {
            if is_action {
                ScopeConstraint::Equals(EntityUid::new(
                    "Action",
                    if rng.gen_bool(3, 4) {
                        "apply"
                    } else {
                        "inspect"
                    },
                ))
            } else if is_principal {
                ScopeConstraint::Equals(EntityUid::new(
                    "User",
                    if rng.gen_bool(3, 4) { "alice" } else { "bob" },
                ))
            } else {
                ScopeConstraint::Equals(EntityUid::new("Plan", "plan-1"))
            }
        }
        2 => {
            if is_action {
                ScopeConstraint::In(EntityUid::new("Action", "apply"))
            } else if is_principal {
                ScopeConstraint::In(EntityUid::new(
                    "Group",
                    match rng.gen_range(3) {
                        0 => "ops",
                        1 => "admins",
                        _ => "root",
                    },
                ))
            } else {
                ScopeConstraint::In(EntityUid::new("Folder", "prod"))
            }
        }
        _ => ScopeConstraint::Any,
    }
}

#[test]
fn seeded_differential_fuzz_2048_cases_exact_agreement() -> Result<(), String> {
    let mut rng = Rng64::new(0xA1B2_C3D4_E5F6_0718);
    let tb = tenant_b()?;

    let mut allow_count = 0usize;
    let mut deny_counts: BTreeMap<&'static str, usize> = BTreeMap::new();

    for case_idx in 0..2048usize {
        let mut inp = baseline_input()?;

        // Randomly generate 0..=4 policies with varied scopes and condition ASTs.
        let policy_count = rng.gen_range(5);
        inp.policies.clear();
        for p in 0..policy_count {
            let effect = if rng.gen_bool(2, 3) {
                PolicyEffect::Permit
            } else {
                PolicyEffect::Forbid
            };
            let condition = if rng.gen_bool(1, 5) {
                None
            } else {
                let depth = rng.gen_range(4);
                Some(gen_expr(&mut rng, depth))
            };
            inp.policies.push(Policy {
                id: format!("pol-{p}"),
                effect,
                principal: gen_scope(&mut rng, false, true),
                action: gen_scope(&mut rng, true, false),
                resource: gen_scope(&mut rng, false, false),
                condition,
            });
        }
        sync_snapshot_revisions(&mut inp)?;

        // Inject varied edge-case faults at controlled rates so all branches get heavy coverage.
        match rng.gen_range(25) {
            0 => {
                // Cross-tenant resource
                for ent in &mut inp.entities {
                    if ent.uid.entity_type == "Plan" || ent.uid.entity_type == "Folder" {
                        ent.tenant = tb.clone();
                        ent.attrs.remove("owner");
                    }
                }
                sync_snapshot_revisions(&mut inp)?;
            }
            1 => {
                // Cross-tenant parent edge
                if let Some(ops) = inp.entities.iter_mut().find(|e| e.uid.id == "ops") {
                    ops.tenant = tb.clone();
                }
            }
            2 => {
                // Cycle
                if let Some(root) = inp.entities.iter_mut().find(|e| e.uid.id == "root") {
                    root.parents.insert(EntityUid::new("Group", "ops"));
                }
            }
            3 => {
                // Missing entity closure
                inp.entities.retain(|e| e.uid.id != "root");
            }
            4 => {
                // Missing required context
                inp.request.context.remove("mfa");
            }
            5 => {
                // Caller-invented context
                inp.request
                    .context
                    .insert("injected".to_owned(), Value::Bool(true));
            }
            6 => {
                // Stale policy digest
                inp.revisions.expected_policy_digest = Sha256Digest::from_bytes([0xAB; 32]);
            }
            7 => {
                // Stale schema digest
                inp.revisions.expected_schema_digest = Sha256Digest::from_bytes([0xCD; 32]);
            }
            8 => {
                // Tight budget
                inp.budget.max_ast_nodes = rng.gen_range(6);
                inp.budget.max_nesting_depth = rng.gen_range(4);
            }
            9 => {
                // Optional context present
                inp.request
                    .context
                    .insert("ticket".to_owned(), Value::String("INC-1".to_owned()));
            }
            10 => {
                // Flip mfa context
                inp.request
                    .context
                    .insert("mfa".to_owned(), Value::Bool(false));
            }
            11 => {
                // Switch principal to bob
                inp.request.principal = EntityUid::new("User", "bob");
            }
            12 => {
                // Stale entities digest
                inp.revisions.expected_entities_digest = Sha256Digest::from_bytes([0xEF; 32]);
            }
            _ => {}
        }

        let label = format!("fuzz-case-{case_idx}");
        let rec = assert_differential_agreement(&label, &inp)?;
        match rec.decision {
            AuthzDecision::Allow => allow_count += 1,
            AuthzDecision::Deny => {
                let key = rec.deny_reason.map_or("none", AuthzDenyReason::as_str);
                *deny_counts.entry(key).or_insert(0) += 1;
            }
        }
    }

    assert!(
        allow_count > 50,
        "expected diverse allows, got {allow_count}"
    );
    assert!(
        deny_counts.len() >= 8,
        "expected >= 8 distinct deny reasons exercised, got {deny_counts:?}"
    );
    Ok(())
}

/// Independent decimal-string oracle for MCJ-1 safe integer grammar and `±(2^53 - 1)` range.
///
/// Operates purely on ASCII strings with lexicographic digit-length comparison (no `i64::from_str`)
/// so `munio_contracts::mcj1::parse` integer handling is cross-checked independently.
fn decimal_string_oracle_is_safe_mcj1_int(raw: &str) -> bool {
    const MAX_ABS_DIGITS: &str = "9007199254740991"; // 2^53 - 1

    let trimmed = raw.trim_matches(|c| matches!(c, ' ' | '\t' | '\r' | '\n'));
    if trimmed.is_empty() {
        return false;
    }
    let (negative, digits) = match trimmed.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, trimmed),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    // RFC 8259 forbids leading zeros except standalone `0` (including `-0`, which canonicalizes to `0`).
    if digits.len() > 1 && digits.starts_with('0') {
        return false;
    }
    let _ = negative;
    if digits.len() != MAX_ABS_DIGITS.len() {
        return digits.len() < MAX_ABS_DIGITS.len();
    }
    digits <= MAX_ABS_DIGITS
}

#[test]
fn independent_decimal_string_oracle_matches_mcj1_integer_boundaries() {
    let cases: &[&str] = &[
        "0",
        "1",
        "-1",
        "-0",
        "00",
        "-00",
        "01",
        "-01",
        "+1",
        "9007199254740990",
        "9007199254740991",
        "9007199254740992",
        "-9007199254740990",
        "-9007199254740991",
        "-9007199254740992",
        "9223372036854775807",
        "-9223372036854775807",
        "-9223372036854775808",
        "9223372036854775808",
        "18446744073709551615",
        "1.0",
        "0.5",
        "-0.0",
        "1e2",
        "1E2",
        "1e0",
        "1e400",
        "1E-400",
        "9999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999",
        "-9999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999999",
    ];

    for raw in cases {
        let oracle_ok = decimal_string_oracle_is_safe_mcj1_int(raw);
        let parsed = mcj1_parse(raw);
        assert_eq!(
            parsed.is_ok(),
            oracle_ok,
            "MCJ-1 integer boundary disagreement for `{raw}`: parsed={parsed:?}, oracle_ok={oracle_ok}"
        );
        if let Ok(JsonValue::Int(val)) = parsed {
            let expected = if *raw == "-0" { "0" } else { *raw };
            assert_eq!(val.to_string(), expected);
        }
    }
}

#[test]
fn explicit_denial_priority_and_cross_tenant_scope_regressions()
-> Result<(), Box<dyn std::error::Error>> {
    // 1. 129 policies (> HARD_MAX_POLICIES) + stale entities digest MUST return StaleSnapshot
    //    (not BudgetExhausted) in both primary and reference evaluators.
    {
        let mut inp = baseline_input()?;
        for idx in 1..=HARD_MAX_POLICIES {
            inp.policies.push(Policy {
                id: format!("overflow-pol-{idx}"),
                effect: PolicyEffect::Permit,
                principal: ScopeConstraint::Any,
                action: ScopeConstraint::Any,
                resource: ScopeConstraint::Any,
                condition: None,
            });
        }
        inp.revisions.expected_entities_digest = Sha256Digest::from_bytes([0x5A; 32]);
        let rec = assert_differential_agreement("129-policies-stale-entities", &inp)?;
        assert_eq!(rec.decision, AuthzDecision::Deny);
        assert_eq!(rec.deny_reason, Some(AuthzDenyReason::StaleSnapshot));
    }

    // 2. 129 policies + stale schema digest -> StaleSnapshot.
    {
        let mut inp = baseline_input()?;
        for idx in 1..=HARD_MAX_POLICIES {
            inp.policies.push(Policy {
                id: format!("overflow-pol-{idx}"),
                effect: PolicyEffect::Permit,
                principal: ScopeConstraint::Any,
                action: ScopeConstraint::Any,
                resource: ScopeConstraint::Any,
                condition: None,
            });
        }
        inp.revisions.expected_schema_digest = Sha256Digest::from_bytes([0x6B; 32]);
        let rec = assert_differential_agreement("129-policies-stale-schema", &inp)?;
        assert_eq!(rec.decision, AuthzDecision::Deny);
        assert_eq!(rec.deny_reason, Some(AuthzDenyReason::StaleSnapshot));
    }

    // 3. 129 policies + matching schema/entities + unsupported feature -> UnsupportedLanguageFeature.
    {
        let mut inp = baseline_input()?;
        for idx in 1..=HARD_MAX_POLICIES {
            inp.policies.push(Policy {
                id: format!("overflow-pol-{idx}"),
                effect: PolicyEffect::Permit,
                principal: ScopeConstraint::Any,
                action: ScopeConstraint::Any,
                resource: ScopeConstraint::Any,
                condition: (idx == HARD_MAX_POLICIES).then(|| Expr::ExtensionCall {
                    name: "ip".to_owned(),
                    args: vec![Expr::String("192.0.2.1".to_owned())],
                }),
            });
        }
        let rec = assert_differential_agreement("129-policies-unsupported-feature", &inp)?;
        assert_eq!(rec.decision, AuthzDecision::Deny);
        assert_eq!(
            rec.deny_reason,
            Some(AuthzDenyReason::UnsupportedLanguageFeature)
        );
    }

    // 4. 513 entities (> HARD_MAX_ENTITIES) + stale policy digest -> StaleSnapshot.
    {
        let mut inp = baseline_input()?;
        let t1 = inp.entities[0].tenant.clone();
        for idx in 0..=HARD_MAX_ENTITIES {
            inp.entities.push(EntityRecord {
                uid: EntityUid::new("Plan", format!("bulk-{idx}")),
                tenant: t1.clone(),
                parents: BTreeSet::new(),
                attrs: BTreeMap::new(),
            });
        }
        inp.revisions.expected_policy_digest = Sha256Digest::from_bytes([0x7C; 32]);
        let rec = assert_differential_agreement("513-entities-stale-policy", &inp)?;
        assert_eq!(rec.decision, AuthzDecision::Deny);
        assert_eq!(rec.deny_reason, Some(AuthzDenyReason::StaleSnapshot));
    }

    // 5. Oversized schema (> HARD_MAX_INPUT_BYTES) + stale entities digest -> StaleSnapshot.
    {
        let mut inp = baseline_input()?;
        let long_prefix = "s".repeat(200);
        for idx in 0..1400 {
            inp.schema.entity_types.insert(
                format!("{long_prefix}-{idx}"),
                EntitySchema {
                    attrs: BTreeMap::new(),
                    allowed_parent_types: BTreeSet::new(),
                },
            );
        }
        inp.revisions.expected_entities_digest = Sha256Digest::from_bytes([0x8D; 32]);
        let rec = assert_differential_agreement("oversized-schema-stale-entities", &inp)?;
        assert_eq!(rec.decision, AuthzDecision::Deny);
        assert_eq!(rec.deny_reason, Some(AuthzDenyReason::StaleSnapshot));
    }

    // 6. Cross-tenant scope In(<foreign-folder>) and Equals(<foreign-group>) MUST return Validation
    //    (preventing foreign hierarchy membership from changing deny reasons).
    {
        let mut inp = baseline_input()?;
        let t2 = TenantId::parse("22222222-2222-4222-8222-222222222222")?;
        inp.entities.push(EntityRecord {
            uid: EntityUid::new("Folder", "foreign-folder"),
            tenant: t2.clone(),
            parents: BTreeSet::new(),
            attrs: BTreeMap::new(),
        });
        inp.entities.push(EntityRecord {
            uid: EntityUid::new("Plan", "foreign-plan"),
            tenant: t2,
            parents: BTreeSet::from([EntityUid::new("Folder", "foreign-folder")]),
            attrs: BTreeMap::new(),
        });
        inp.request.resource = EntityUid::new("Plan", "foreign-plan");
        inp.policies.push(Policy {
            id: "forbid-foreign-folder".to_owned(),
            effect: PolicyEffect::Forbid,
            principal: ScopeConstraint::Any,
            action: ScopeConstraint::Any,
            resource: ScopeConstraint::In(EntityUid::new("Folder", "foreign-folder")),
            condition: None,
        });
        sync_snapshot_revisions(&mut inp)?;
        let rec = assert_differential_agreement("cross-tenant-scope-in-folder", &inp)?;
        assert_eq!(rec.decision, AuthzDecision::Deny);
        assert_eq!(rec.deny_reason, Some(AuthzDenyReason::Validation));
    }
    {
        let mut inp = baseline_input()?;
        let t2 = TenantId::parse("22222222-2222-4222-8222-222222222222")?;
        inp.entities.push(EntityRecord {
            uid: EntityUid::new("Group", "foreign-ops"),
            tenant: t2,
            parents: BTreeSet::new(),
            attrs: BTreeMap::new(),
        });
        inp.policies.push(Policy {
            id: "permit-foreign-group".to_owned(),
            effect: PolicyEffect::Permit,
            principal: ScopeConstraint::In(EntityUid::new("Group", "foreign-ops")),
            action: ScopeConstraint::Any,
            resource: ScopeConstraint::Any,
            condition: None,
        });
        sync_snapshot_revisions(&mut inp)?;
        let rec = assert_differential_agreement("cross-tenant-scope-in-principal-group", &inp)?;
        assert_eq!(rec.decision, AuthzDecision::Deny);
        assert_eq!(rec.deny_reason, Some(AuthzDenyReason::Validation));
    }

    Ok(())
}

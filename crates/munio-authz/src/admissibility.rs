//! Ordered pre-evaluation admissibility gates for `munio-authz`.
//!
//! Admissibility checks execute strictly in this fixed deterministic priority order:
//! 1. [`AuthzDenyReason::Validation`]
//! 2. [`AuthzDenyReason::IncompleteEntityClosure`] / [`AuthzDenyReason::IncompleteContext`]
//! 3. [`AuthzDenyReason::StaleSnapshot`]
//! 4. [`AuthzDenyReason::UnsupportedLanguageFeature`]
//! 5. [`AuthzDenyReason::BudgetExhausted`]

use std::collections::{BTreeMap, BTreeSet};

use munio_contracts::authz::AuthzDenyReason;

use crate::model::{
    ActionSchema, AuthzInput, EntityRecord, EntityUid, Expr, HARD_MAX_NESTING_DEPTH,
    ScopeConstraint, Value,
};

/// Canonical action entity type name.
pub const ACTION_ENTITY_TYPE: &str = "Action";

/// Validated entity index produced only when all pre-evaluation admissibility gates succeed.
#[derive(Debug, PartialEq, Eq)]
pub struct AdmittedSnapshot<'a> {
    /// Indexed entity records keyed by [`EntityUid`].
    pub entities: BTreeMap<&'a EntityUid, &'a EntityRecord>,
}

fn is_valid_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| (0x21..=0x7E).contains(&b))
}

fn is_valid_uid(uid: &EntityUid) -> bool {
    is_valid_token(&uid.entity_type) && is_valid_token(&uid.id)
}

fn validate_scope_constraint(
    constraint: &ScopeConstraint,
    is_action: bool,
    input: &AuthzInput,
) -> Result<(), AuthzDenyReason> {
    let uid = match constraint {
        ScopeConstraint::Any => return Ok(()),
        ScopeConstraint::Equals(uid) | ScopeConstraint::In(uid) => uid,
    };
    if !is_valid_uid(uid) {
        return Err(AuthzDenyReason::Validation);
    }
    if is_action {
        if uid.entity_type != ACTION_ENTITY_TYPE || !input.schema.actions.contains_key(&uid.id) {
            return Err(AuthzDenyReason::Validation);
        }
    } else if !input.schema.entity_types.contains_key(&uid.entity_type) {
        return Err(AuthzDenyReason::Validation);
    }
    Ok(())
}

fn validate_schema_and_entities(
    input: &AuthzInput,
) -> Result<(BTreeMap<&EntityUid, &EntityRecord>, &ActionSchema), AuthzDenyReason> {
    // Validate schema entity type names, attribute names, and entity references.
    for (et_name, es) in &input.schema.entity_types {
        if !is_valid_token(et_name) {
            return Err(AuthzDenyReason::Validation);
        }
        for parent_type in &es.allowed_parent_types {
            if !input.schema.entity_types.contains_key(parent_type) {
                return Err(AuthzDenyReason::Validation);
            }
        }
        for (attr_name, attr_ty) in &es.attrs {
            if !is_valid_token(attr_name) {
                return Err(AuthzDenyReason::Validation);
            }
            if let crate::model::AttrType::EntityRef(target_ty) = attr_ty
                && !input.schema.entity_types.contains_key(target_ty)
            {
                return Err(AuthzDenyReason::Validation);
            }
        }
    }

    // Validate action schemas: no overlap between required and optional context keys.
    for (act_name, ac) in &input.schema.actions {
        if !is_valid_token(act_name) {
            return Err(AuthzDenyReason::Validation);
        }
        for pt in &ac.principal_types {
            if !input.schema.entity_types.contains_key(pt) {
                return Err(AuthzDenyReason::Validation);
            }
        }
        for rt in &ac.resource_types {
            if !input.schema.entity_types.contains_key(rt) {
                return Err(AuthzDenyReason::Validation);
            }
        }
        for (k, ty) in ac.required_context.iter().chain(ac.optional_context.iter()) {
            if !is_valid_token(k) {
                return Err(AuthzDenyReason::Validation);
            }
            if let crate::model::AttrType::EntityRef(target_ty) = ty
                && !input.schema.entity_types.contains_key(target_ty)
            {
                return Err(AuthzDenyReason::Validation);
            }
        }
        for req_k in ac.required_context.keys() {
            if ac.optional_context.contains_key(req_k) {
                return Err(AuthzDenyReason::Validation);
            }
        }
    }

    // Validate request UIDs and action/principal/resource schema compatibility.
    if !is_valid_uid(&input.request.principal)
        || !is_valid_uid(&input.request.action)
        || !is_valid_uid(&input.request.resource)
    {
        return Err(AuthzDenyReason::Validation);
    }
    if input.request.action.entity_type != ACTION_ENTITY_TYPE {
        return Err(AuthzDenyReason::Validation);
    }
    let Some(action_schema) = input.schema.actions.get(&input.request.action.id) else {
        return Err(AuthzDenyReason::Validation);
    };
    if !action_schema
        .principal_types
        .contains(&input.request.principal.entity_type)
        || !action_schema
            .resource_types
            .contains(&input.request.resource.entity_type)
    {
        return Err(AuthzDenyReason::Validation);
    }

    // Validate policy IDs (non-empty printable ASCII, unique) and scope constraints.
    let mut seen_policy_ids = BTreeSet::new();
    for policy in &input.policies {
        if !is_valid_token(&policy.id) || !seen_policy_ids.insert(policy.id.as_str()) {
            return Err(AuthzDenyReason::Validation);
        }
        validate_scope_constraint(&policy.principal, false, input)?;
        validate_scope_constraint(&policy.action, true, input)?;
        validate_scope_constraint(&policy.resource, false, input)?;
    }

    // Index entities and reject duplicates, unknown types, unknown/mistyped attrs, disallowed parent types.
    let mut entity_map = BTreeMap::new();
    for entity in &input.entities {
        if !is_valid_uid(&entity.uid) {
            return Err(AuthzDenyReason::Validation);
        }
        let Some(es) = input.schema.entity_types.get(&entity.uid.entity_type) else {
            return Err(AuthzDenyReason::Validation);
        };
        if entity_map.insert(&entity.uid, entity).is_some() {
            return Err(AuthzDenyReason::Validation);
        }
        for (attr_name, attr_val) in &entity.attrs {
            let Some(expected_ty) = es.attrs.get(attr_name) else {
                return Err(AuthzDenyReason::Validation);
            };
            if !attr_val.matches_type(expected_ty) {
                return Err(AuthzDenyReason::Validation);
            }
            if let Value::Entity(ref_uid) = attr_val
                && !is_valid_uid(ref_uid)
            {
                return Err(AuthzDenyReason::Validation);
            }
        }
        for parent in &entity.parents {
            if !is_valid_uid(parent) || !es.allowed_parent_types.contains(&parent.entity_type) {
                return Err(AuthzDenyReason::Validation);
            }
        }
    }

    // Refuse any cross-tenant parent edge among present entities.
    for entity in &input.entities {
        for parent in &entity.parents {
            if let Some(parent_rec) = entity_map.get(parent)
                && parent_rec.tenant != entity.tenant
            {
                return Err(AuthzDenyReason::Validation);
            }
        }
    }

    // Refuse any cycle in the entity hierarchy (iterative 3-color DFS).
    if has_entity_cycle(&entity_map) {
        return Err(AuthzDenyReason::Validation);
    }

    // Refuse caller-invented or mistyped context attributes.
    for (ctx_key, ctx_val) in &input.request.context {
        let expected_ty = action_schema
            .required_context
            .get(ctx_key)
            .or_else(|| action_schema.optional_context.get(ctx_key))
            .ok_or(AuthzDenyReason::Validation)?;
        if !ctx_val.matches_type(expected_ty) {
            return Err(AuthzDenyReason::Validation);
        }
        if let Value::Entity(ref_uid) = ctx_val
            && !is_valid_uid(ref_uid)
        {
            return Err(AuthzDenyReason::Validation);
        }
    }

    Ok((entity_map, action_schema))
}

fn has_entity_cycle(entity_map: &BTreeMap<&EntityUid, &EntityRecord>) -> bool {
    // 1 = Visiting (on active DFS stack), 2 = Visited (cycle-free).
    let mut color: BTreeMap<&EntityUid, u8> = BTreeMap::new();
    let mut stack: Vec<(&EntityUid, bool)> = Vec::new();

    for &start in entity_map.keys() {
        if color.contains_key(start) {
            continue;
        }
        stack.push((start, false));
        while let Some((node, exiting)) = stack.pop() {
            if exiting {
                color.insert(node, 2);
                continue;
            }
            if color.contains_key(node) {
                continue;
            }
            color.insert(node, 1);
            stack.push((node, true));
            if let Some(rec) = entity_map.get(node) {
                for parent in &rec.parents {
                    match color.get(parent) {
                        Some(&1) => return true,
                        Some(_) => {}
                        None => {
                            if entity_map.contains_key(parent) {
                                stack.push((parent, false));
                            }
                        }
                    }
                }
            }
        }
    }
    false
}

fn check_closure_and_context(
    input: &AuthzInput,
    entity_map: &BTreeMap<&EntityUid, &EntityRecord>,
    action_schema: &ActionSchema,
) -> Result<(), AuthzDenyReason> {
    if !entity_map.contains_key(&input.request.principal)
        || !entity_map.contains_key(&input.request.resource)
    {
        return Err(AuthzDenyReason::IncompleteEntityClosure);
    }
    for entity in &input.entities {
        for parent in &entity.parents {
            if !entity_map.contains_key(parent) {
                return Err(AuthzDenyReason::IncompleteEntityClosure);
            }
        }
        for attr_val in entity.attrs.values() {
            if let Value::Entity(uid) = attr_val
                && !entity_map.contains_key(uid)
            {
                return Err(AuthzDenyReason::IncompleteEntityClosure);
            }
        }
    }
    for ctx_val in input.request.context.values() {
        if let Value::Entity(uid) = ctx_val
            && !entity_map.contains_key(uid)
        {
            return Err(AuthzDenyReason::IncompleteEntityClosure);
        }
    }

    for req_key in action_schema.required_context.keys() {
        if !input.request.context.contains_key(req_key) {
            return Err(AuthzDenyReason::IncompleteContext);
        }
    }
    Ok(())
}

/// Iteratively walk a policy expression to check for unsupported extension calls and measure
/// exact `(node_count, max_depth)` without risking call-stack overflow.
fn inspect_expr(root: &Expr) -> Result<(usize, usize), AuthzDenyReason> {
    let mut stack: Vec<(&Expr, usize)> = vec![(root, 1)];
    let mut nodes: usize = 0;
    let mut max_depth: usize = 0;

    while let Some((expr, depth)) = stack.pop() {
        nodes = nodes.saturating_add(1);
        max_depth = max_depth.max(depth);
        match expr {
            Expr::ExtensionCall { .. } => {
                return Err(AuthzDenyReason::UnsupportedLanguageFeature);
            }
            Expr::Bool(_)
            | Expr::Int(_)
            | Expr::String(_)
            | Expr::Entity(_)
            | Expr::Principal
            | Expr::Action
            | Expr::Resource
            | Expr::ContextAttr(_) => {}
            Expr::GetAttr { target, .. } | Expr::HasAttr { target, .. } => {
                stack.push((target, depth.saturating_add(1)));
            }
            Expr::Not(inner) => {
                stack.push((inner, depth.saturating_add(1)));
            }
            Expr::In { lhs, rhs }
            | Expr::Eq { lhs, rhs }
            | Expr::And { lhs, rhs }
            | Expr::Or { lhs, rhs } => {
                let next = depth.saturating_add(1);
                stack.push((rhs, next));
                stack.push((lhs, next));
            }
        }
    }

    Ok((nodes, max_depth))
}

/// Run all ordered pre-evaluation admissibility gates on `input`.
///
/// `canonical_input_bytes` is `Some(len)` when canonical MCJ-1 serialization succeeded,
/// or `None` when serialization itself exceeded MCJ-1 resource bounds (which fails at step `(e)`
/// as [`AuthzDenyReason::BudgetExhausted`], after steps `(a)`..`(d)`).
///
/// # Errors
///
/// Returns the highest-priority [`AuthzDenyReason`] admissibility failure.
pub fn check_admissibility<'a>(
    input: &'a AuthzInput,
    canonical_input_bytes: Option<usize>,
) -> Result<AdmittedSnapshot<'a>, AuthzDenyReason> {
    // (a) Schema, hierarchy, cross-tenant parent, cycle, and caller-invented context validation.
    let (entity_map, action_schema) = validate_schema_and_entities(input)?;

    // (b) Incomplete entity closure and missing required context attributes.
    check_closure_and_context(input, &entity_map, action_schema)?;

    // (c) Stale policy-set or schema snapshot revision.
    if input.revisions.actual_policy_digest != input.revisions.expected_policy_digest
        || input.revisions.actual_schema_digest != input.revisions.expected_schema_digest
    {
        return Err(AuthzDenyReason::StaleSnapshot);
    }

    // (d) Unsupported language features (evaluated before budget checks per strict priority).
    let mut total_ast_nodes: usize = 0;
    let mut max_nesting_depth: usize = 0;
    for policy in &input.policies {
        if let Some(cond) = &policy.condition {
            let (nodes, depth) = inspect_expr(cond)?;
            total_ast_nodes = total_ast_nodes.saturating_add(nodes);
            max_nesting_depth = max_nesting_depth.max(depth);
        }
    }

    // (e) Budget exhaustion (canonical input bytes, policy count, entity count, AST nodes, depth).
    let effective_max_depth = input.budget.max_nesting_depth.min(HARD_MAX_NESTING_DEPTH);
    let input_bytes_exceeded =
        canonical_input_bytes.is_none_or(|len| len > input.budget.max_input_bytes);
    if input_bytes_exceeded
        || input.policies.len() > input.budget.max_policies
        || input.entities.len() > input.budget.max_entities
        || total_ast_nodes > input.budget.max_ast_nodes
        || max_nesting_depth > effective_max_depth
    {
        return Err(AuthzDenyReason::BudgetExhausted);
    }

    Ok(AdmittedSnapshot {
        entities: entity_map,
    })
}

#[cfg(test)]
mod tests {
    use munio_contracts::digest::Sha256Digest;
    use munio_contracts::ids::TenantId;

    use super::*;
    use crate::model::{
        ActionSchema, AttrType, AuthzRequest, AuthzSchema, EntitySchema, EvalBudget, Policy,
        PolicyEffect, SnapshotRevisions,
    };

    fn base_input() -> Result<AuthzInput, Box<dyn std::error::Error>> {
        let t1 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let d = Sha256Digest::from_bytes([0x44; 32]);
        let entity_types = BTreeMap::from([
            (
                "User".to_owned(),
                EntitySchema {
                    attrs: BTreeMap::from([
                        ("active".to_owned(), AttrType::Bool),
                        ("sponsor".to_owned(), AttrType::EntityRef("User".to_owned())),
                    ]),
                    allowed_parent_types: BTreeSet::from(["Group".to_owned(), "User".to_owned()]),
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
                optional_context: BTreeMap::from([(
                    "actor".to_owned(),
                    AttrType::EntityRef("User".to_owned()),
                )]),
            },
        )]);
        Ok(AuthzInput {
            schema: AuthzSchema {
                entity_types,
                actions,
            },
            policies: vec![Policy {
                id: "p1".to_owned(),
                effect: PolicyEffect::Permit,
                principal: ScopeConstraint::In(EntityUid::new("Group", "ops")),
                action: ScopeConstraint::Equals(EntityUid::new("Action", "validate")),
                resource: ScopeConstraint::Any,
                condition: Some(Expr::Bool(true)),
            }],
            entities: vec![
                EntityRecord {
                    uid: EntityUid::new("User", "alice"),
                    tenant: t1.clone(),
                    parents: BTreeSet::from([EntityUid::new("Group", "ops")]),
                    attrs: BTreeMap::from([("active".to_owned(), Value::Bool(true))]),
                },
                EntityRecord {
                    uid: EntityUid::new("Group", "ops"),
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
    fn ordered_priority_and_validation_cases() -> Result<(), Box<dyn std::error::Error>> {
        let valid = base_input()?;
        assert!(check_admissibility(&valid, Some(100)).is_ok());

        // Validation beats IncompleteEntityClosure, StaleSnapshot, UnsupportedLanguageFeature, BudgetExhausted.
        let mut all_bad = valid.clone();
        all_bad.entities.clear();
        all_bad.revisions.actual_policy_digest = Sha256Digest::from_bytes([0x99; 32]);
        all_bad.policies[0].condition = Some(Expr::ExtensionCall {
            name: "ip".to_owned(),
            args: vec![],
        });
        all_bad.budget.max_policies = 0;
        all_bad
            .request
            .context
            .insert("invented".to_owned(), Value::Bool(true));
        assert_eq!(
            check_admissibility(&all_bad, None),
            Err(AuthzDenyReason::Validation)
        );

        // Removing invented context leaves IncompleteEntityClosure next.
        all_bad.request.context.remove("invented");
        assert_eq!(
            check_admissibility(&all_bad, None),
            Err(AuthzDenyReason::IncompleteEntityClosure)
        );

        // Restoring entities leaves IncompleteContext next if required context removed.
        all_bad.entities.clone_from(&valid.entities);
        all_bad.request.context.remove("env");
        assert_eq!(
            check_admissibility(&all_bad, None),
            Err(AuthzDenyReason::IncompleteContext)
        );

        // Restoring context leaves StaleSnapshot next.
        all_bad.request.context.clone_from(&valid.request.context);
        assert_eq!(
            check_admissibility(&all_bad, None),
            Err(AuthzDenyReason::StaleSnapshot)
        );

        // Restoring revisions leaves UnsupportedLanguageFeature next.
        all_bad.revisions = valid.revisions;
        assert_eq!(
            check_admissibility(&all_bad, None),
            Err(AuthzDenyReason::UnsupportedLanguageFeature)
        );

        // Removing extension call leaves BudgetExhausted next.
        all_bad.policies[0].condition = Some(Expr::Bool(true));
        assert_eq!(
            check_admissibility(&all_bad, None),
            Err(AuthzDenyReason::BudgetExhausted)
        );
        Ok(())
    }

    #[test]
    fn rejects_cycles_cross_tenant_parents_and_schema_violations()
    -> Result<(), Box<dyn std::error::Error>> {
        let valid = base_input()?;
        let t2 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ac")?;

        // Cross-tenant parent edge.
        let mut cross_parent = valid.clone();
        cross_parent.entities[1].tenant = t2;
        assert_eq!(
            check_admissibility(&cross_parent, Some(100)),
            Err(AuthzDenyReason::Validation)
        );

        // Direct self-cycle.
        let mut self_cycle = valid.clone();
        self_cycle.entities[1]
            .parents
            .insert(EntityUid::new("Group", "ops"));
        assert_eq!(
            check_admissibility(&self_cycle, Some(100)),
            Err(AuthzDenyReason::Validation)
        );

        // Two-node cycle.
        let mut two_cycle = valid.clone();
        two_cycle.entities.push(EntityRecord {
            uid: EntityUid::new("Group", "eng"),
            tenant: valid.entities[0].tenant.clone(),
            parents: BTreeSet::from([EntityUid::new("Group", "ops")]),
            attrs: BTreeMap::new(),
        });
        two_cycle.entities[1]
            .parents
            .insert(EntityUid::new("Group", "eng"));
        assert_eq!(
            check_admissibility(&two_cycle, Some(100)),
            Err(AuthzDenyReason::Validation)
        );

        // Diamond DAG (non-cyclic shared ancestor) MUST be admitted!
        let mut diamond = valid.clone();
        diamond.entities.push(EntityRecord {
            uid: EntityUid::new("Group", "root"),
            tenant: valid.entities[0].tenant.clone(),
            parents: BTreeSet::new(),
            attrs: BTreeMap::new(),
        });
        diamond.entities.push(EntityRecord {
            uid: EntityUid::new("Group", "sec"),
            tenant: valid.entities[0].tenant.clone(),
            parents: BTreeSet::from([EntityUid::new("Group", "root")]),
            attrs: BTreeMap::new(),
        });
        diamond.entities[1]
            .parents
            .insert(EntityUid::new("Group", "root"));
        diamond.entities[0]
            .parents
            .insert(EntityUid::new("Group", "sec"));
        assert!(check_admissibility(&diamond, Some(100)).is_ok());

        // Missing entity referenced by parent edge, entity attr, or context attr.
        let mut missing_parent = valid.clone();
        missing_parent.entities[1]
            .parents
            .insert(EntityUid::new("Group", "ghost"));
        assert_eq!(
            check_admissibility(&missing_parent, Some(100)),
            Err(AuthzDenyReason::IncompleteEntityClosure)
        );

        let mut missing_attr_ref = valid.clone();
        missing_attr_ref.entities[0].attrs.insert(
            "sponsor".to_owned(),
            Value::Entity(EntityUid::new("User", "ghost")),
        );
        assert_eq!(
            check_admissibility(&missing_attr_ref, Some(100)),
            Err(AuthzDenyReason::IncompleteEntityClosure)
        );

        let mut missing_ctx_ref = valid.clone();
        missing_ctx_ref.request.context.insert(
            "actor".to_owned(),
            Value::Entity(EntityUid::new("User", "ghost")),
        );
        assert_eq!(
            check_admissibility(&missing_ctx_ref, Some(100)),
            Err(AuthzDenyReason::IncompleteEntityClosure)
        );

        // Duplicate policy ID and invalid policy ID.
        let mut dup_pol = valid.clone();
        let p_clone = dup_pol.policies[0].clone();
        dup_pol.policies.push(p_clone);
        assert_eq!(
            check_admissibility(&dup_pol, Some(100)),
            Err(AuthzDenyReason::Validation)
        );

        // Duplicate entity UID.
        let mut dup_ent = valid.clone();
        let e_clone = dup_ent.entities[0].clone();
        dup_ent.entities.push(e_clone);
        assert_eq!(
            check_admissibility(&dup_ent, Some(100)),
            Err(AuthzDenyReason::Validation)
        );

        // Required/optional context overlap.
        let mut overlap = valid;
        if let Some(ac) = overlap.schema.actions.get_mut("validate") {
            ac.optional_context
                .insert("env".to_owned(), AttrType::String);
        }
        assert_eq!(
            check_admissibility(&overlap, Some(100)),
            Err(AuthzDenyReason::Validation)
        );
        Ok(())
    }

    #[test]
    fn enforces_exact_budget_and_depth_boundaries() -> Result<(), Box<dyn std::error::Error>> {
        let mut input = base_input()?;
        // Build depth-4 expression: Not(Not(Not(Bool(true)))) -> 4 nodes, depth 4.
        let depth4 = Expr::Not(Box::new(Expr::Not(Box::new(Expr::Not(Box::new(
            Expr::Bool(true),
        ))))));
        input.policies[0].condition = Some(depth4);
        input.budget = EvalBudget {
            max_input_bytes: 500,
            max_policies: 1,
            max_entities: 3,
            max_ast_nodes: 4,
            max_nesting_depth: 4,
        };
        assert!(check_admissibility(&input, Some(500)).is_ok());

        // Exact +1 breach on each budget dimension.
        assert_eq!(
            check_admissibility(&input, Some(501)),
            Err(AuthzDenyReason::BudgetExhausted)
        );
        let mut over_pol = input.clone();
        over_pol.budget.max_policies = 0;
        assert_eq!(
            check_admissibility(&over_pol, Some(500)),
            Err(AuthzDenyReason::BudgetExhausted)
        );
        let mut over_ent = input.clone();
        over_ent.budget.max_entities = 2;
        assert_eq!(
            check_admissibility(&over_ent, Some(500)),
            Err(AuthzDenyReason::BudgetExhausted)
        );
        let mut over_nodes = input.clone();
        over_nodes.budget.max_ast_nodes = 3;
        assert_eq!(
            check_admissibility(&over_nodes, Some(500)),
            Err(AuthzDenyReason::BudgetExhausted)
        );
        let mut over_depth = input;
        over_depth.budget.max_nesting_depth = 3;
        assert_eq!(
            check_admissibility(&over_depth, Some(500)),
            Err(AuthzDenyReason::BudgetExhausted)
        );
        Ok(())
    }

    #[test]
    fn covers_all_schema_scope_request_entity_and_diamond_validation_paths()
    -> Result<(), Box<dyn std::error::Error>> {
        let valid = base_input()?;
        let t1 = valid.entities[0].tenant.clone();

        // Diamond DAG (u -> g1, u -> g2, g1 -> root, g2 -> root) is cycle-free and admitted.
        let mut diamond = valid.clone();
        diamond.entities.push(EntityRecord {
            uid: EntityUid::new("Group", "g2"),
            tenant: t1.clone(),
            parents: BTreeSet::from([EntityUid::new("Group", "root")]),
            attrs: BTreeMap::new(),
        });
        diamond.entities.push(EntityRecord {
            uid: EntityUid::new("Group", "root"),
            tenant: t1.clone(),
            parents: BTreeSet::new(),
            attrs: BTreeMap::new(),
        });
        diamond.entities[1]
            .parents
            .insert(EntityUid::new("Group", "root"));
        diamond.entities[0]
            .parents
            .insert(EntityUid::new("Group", "g2"));
        diamond.entities[0]
            .parents
            .insert(EntityUid::new("Group", "root"));
        assert!(check_admissibility(&diamond, Some(100)).is_ok());

        // Helper for asserting Validation denial on a single mutation.
        let assert_validation = |mutator: &dyn Fn(&mut AuthzInput)| {
            let mut mutated = valid.clone();
            mutator(&mut mutated);
            assert_eq!(
                check_admissibility(&mutated, Some(100)),
                Err(AuthzDenyReason::Validation)
            );
        };

        // Schema entity_types errors: invalid name, unknown parent type, invalid attr name, unknown EntityRef target.
        assert_validation(&|inp| {
            inp.schema
                .entity_types
                .insert("Bad Type".to_owned(), EntitySchema::default());
        });
        assert_validation(&|inp| {
            if let Some(es) = inp.schema.entity_types.get_mut("User") {
                es.allowed_parent_types.insert("UnknownParent".to_owned());
            }
        });
        assert_validation(&|inp| {
            if let Some(es) = inp.schema.entity_types.get_mut("User") {
                es.attrs.insert("bad attr".to_owned(), AttrType::Bool);
            }
        });
        assert_validation(&|inp| {
            if let Some(es) = inp.schema.entity_types.get_mut("User") {
                es.attrs.insert(
                    "dangling".to_owned(),
                    AttrType::EntityRef("MissingType".to_owned()),
                );
            }
        });

        // Schema action errors: invalid action name, unknown principal/resource type, invalid ctx name, unknown ctx EntityRef.
        assert_validation(&|inp| {
            inp.schema
                .actions
                .insert("bad action".to_owned(), ActionSchema::default());
        });
        assert_validation(&|inp| {
            if let Some(ac) = inp.schema.actions.get_mut("validate") {
                ac.principal_types.insert("GhostPrincipal".to_owned());
            }
        });
        assert_validation(&|inp| {
            if let Some(ac) = inp.schema.actions.get_mut("validate") {
                ac.resource_types.insert("GhostResource".to_owned());
            }
        });
        assert_validation(&|inp| {
            if let Some(ac) = inp.schema.actions.get_mut("validate") {
                ac.optional_context
                    .insert("bad ctx".to_owned(), AttrType::Bool);
            }
        });
        assert_validation(&|inp| {
            if let Some(ac) = inp.schema.actions.get_mut("validate") {
                ac.optional_context.insert(
                    "bad_ref".to_owned(),
                    AttrType::EntityRef("GhostRef".to_owned()),
                );
            }
        });

        // Request UID & action/type compatibility errors.
        assert_validation(&|inp| {
            inp.request.principal = EntityUid::new("User", "");
        });
        assert_validation(&|inp| {
            inp.request.action = EntityUid::new("Action", "");
        });
        assert_validation(&|inp| {
            inp.request.resource = EntityUid::new("Plan", "bad id");
        });
        assert_validation(&|inp| {
            inp.request.action = EntityUid::new("NotAction", "validate");
        });
        assert_validation(&|inp| {
            inp.request.action = EntityUid::new("Action", "unknown_action");
        });
        assert_validation(&|inp| {
            inp.request.principal = EntityUid::new("Group", "ops");
        });
        assert_validation(&|inp| {
            inp.request.resource = EntityUid::new("Group", "ops");
        });

        // Scope constraint errors: invalid UID, non-Action entity type in action scope, unknown action ID, unknown principal/resource type.
        assert_validation(&|inp| {
            inp.policies[0].principal = ScopeConstraint::Equals(EntityUid::new("User", "bad id"));
        });
        assert_validation(&|inp| {
            inp.policies[0].action = ScopeConstraint::Equals(EntityUid::new("User", "validate"));
        });
        assert_validation(&|inp| {
            inp.policies[0].action = ScopeConstraint::Equals(EntityUid::new("Action", "nope"));
        });
        assert_validation(&|inp| {
            inp.policies[0].resource = ScopeConstraint::In(EntityUid::new("UnknownRes", "r1"));
        });

        // Entity record errors: invalid UID, unknown entity type, unknown attr, invalid EntityRef attr UID, invalid parent UID.
        assert_validation(&|inp| {
            inp.entities[0].uid = EntityUid::new("User", "bad id");
        });
        assert_validation(&|inp| {
            inp.entities.push(EntityRecord {
                uid: EntityUid::new("Ghost", "g1"),
                tenant: t1.clone(),
                parents: BTreeSet::new(),
                attrs: BTreeMap::new(),
            });
        });
        assert_validation(&|inp| {
            inp.entities[0]
                .attrs
                .insert("undeclared".to_owned(), Value::Bool(true));
        });
        assert_validation(&|inp| {
            inp.entities[0].attrs.insert(
                "sponsor".to_owned(),
                Value::Entity(EntityUid::new("User", "bad id")),
            );
        });
        assert_validation(&|inp| {
            inp.entities[0]
                .parents
                .insert(EntityUid::new("Group", "bad id"));
        });

        // Context EntityRef with invalid UID.
        assert_validation(&|inp| {
            inp.request.context.insert(
                "actor".to_owned(),
                Value::Entity(EntityUid::new("User", "bad id")),
            );
        });

        Ok(())
    }
}

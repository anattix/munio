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
use munio_contracts::digest::{
    DOMAIN_AUTHZ_ENTITIES_SNAPSHOT_SHA256_TAG, DOMAIN_AUTHZ_INPUT_SHA256_TAG,
    DOMAIN_AUTHZ_POLICY_SNAPSHOT_SHA256_TAG, DOMAIN_AUTHZ_SCHEMA_SNAPSHOT_SHA256_TAG, DomainTag,
    Sha256Digest,
};

use crate::model::{
    ActionSchema, AuthzInput, EntityRecord, EntityUid, Expr, HARD_MAX_INPUT_BYTES, Policy,
    ScopeConstraint, Value, canonical_entities_json_bounded, canonical_policies_json_bounded,
};

/// Canonical action entity type name.
pub const ACTION_ENTITY_TYPE: &str = "Action";

/// Validated entity index, resolved request tenants, and input digest produced only when all
/// pre-evaluation admissibility gates succeed.
#[derive(Debug, PartialEq, Eq)]
pub struct AdmittedSnapshot<'a> {
    /// Indexed entity records keyed by [`EntityUid`].
    pub entities: BTreeMap<&'a EntityUid, &'a EntityRecord>,
    /// Verified non-nil owning tenant of `request.principal`.
    pub principal_tenant: &'a munio_contracts::ids::TenantId,
    /// Verified non-nil owning tenant of `request.resource`.
    pub resource_tenant: &'a munio_contracts::ids::TenantId,
    /// Domain-separated SHA-256 digest of the canonical MCJ-1 authorization input.
    pub input_digest: Sha256Digest,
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
    // `ACTION_ENTITY_TYPE` ("Action") is reserved exclusively for schema-backed actions.
    for (et_name, es) in &input.schema.entity_types {
        if !is_valid_token(et_name) || et_name == ACTION_ENTITY_TYPE {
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
        if let Some(cond) = &policy.condition {
            validate_expr_entity_literals(cond, &input.schema)?;
        }
    }

    // Index entities and reject duplicates, nil tenants, unknown types, unknown/mistyped attrs,
    // and disallowed parent types.
    let mut entity_map = BTreeMap::new();
    for entity in &input.entities {
        if !is_valid_uid(&entity.uid) || entity.tenant.is_nil() {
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

    // Refuse any cross-tenant parent edge or cross-tenant entity attribute reference among present
    // entities.
    for entity in &input.entities {
        for parent in &entity.parents {
            if let Some(parent_rec) = entity_map.get(parent)
                && parent_rec.tenant != entity.tenant
            {
                return Err(AuthzDenyReason::Validation);
            }
        }
        for attr_val in entity.attrs.values() {
            if let Value::Entity(ref_uid) = attr_val
                && let Some(target_rec) = entity_map.get(ref_uid)
                && target_rec.tenant != entity.tenant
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

    // Refuse cross-tenant entity references in request context and policy entity literals
    // relative to the principal's tenant (excluding `request.resource`, whose cross-tenant
    // handling belongs to post-evaluation `TenantMismatch` / `ForbidOverride` strengthening).
    if let Some(principal_rec) = entity_map.get(&input.request.principal) {
        for ctx_val in input.request.context.values() {
            if let Value::Entity(ref_uid) = ctx_val
                && let Some(target_rec) = entity_map.get(ref_uid)
                && target_rec.tenant != principal_rec.tenant
            {
                return Err(AuthzDenyReason::Validation);
            }
        }
        for policy in &input.policies {
            if scope_has_cross_tenant_entity_literal(
                &policy.principal,
                &principal_rec.tenant,
                &input.request.resource,
                &entity_map,
            ) || scope_has_cross_tenant_entity_literal(
                &policy.resource,
                &principal_rec.tenant,
                &input.request.resource,
                &entity_map,
            ) {
                return Err(AuthzDenyReason::Validation);
            }
            if let Some(cond) = &policy.condition
                && expr_has_cross_tenant_entity_literal(
                    cond,
                    &principal_rec.tenant,
                    &input.request.resource,
                    &entity_map,
                )
            {
                return Err(AuthzDenyReason::Validation);
            }
        }
    }

    Ok((entity_map, action_schema))
}

fn validate_expr_entity_literals(
    root: &Expr,
    schema: &crate::model::AuthzSchema,
) -> Result<(), AuthzDenyReason> {
    let mut stack: Vec<&Expr> = vec![root];
    while let Some(expr) = stack.pop() {
        match expr {
            Expr::Entity(uid) => {
                if !is_valid_uid(uid) {
                    return Err(AuthzDenyReason::Validation);
                }
                if uid.entity_type == ACTION_ENTITY_TYPE {
                    if !schema.actions.contains_key(&uid.id) {
                        return Err(AuthzDenyReason::Validation);
                    }
                } else if !schema.entity_types.contains_key(&uid.entity_type) {
                    return Err(AuthzDenyReason::Validation);
                }
            }
            Expr::GetAttr { target, .. } | Expr::HasAttr { target, .. } => {
                stack.push(target);
            }
            Expr::Not(inner) => {
                stack.push(inner);
            }
            Expr::In { lhs, rhs }
            | Expr::Eq { lhs, rhs }
            | Expr::And { lhs, rhs }
            | Expr::Or { lhs, rhs } => {
                stack.push(rhs);
                stack.push(lhs);
            }
            Expr::ExtensionCall { args, .. } => {
                for arg in args {
                    stack.push(arg);
                }
            }
            Expr::Bool(_)
            | Expr::Int(_)
            | Expr::String(_)
            | Expr::Principal
            | Expr::Action
            | Expr::Resource
            | Expr::ContextAttr(_) => {}
        }
    }
    Ok(())
}

fn scope_entity_absent(
    constraint: &ScopeConstraint,
    entity_map: &BTreeMap<&EntityUid, &EntityRecord>,
) -> bool {
    match constraint {
        ScopeConstraint::Any => false,
        ScopeConstraint::Equals(uid) | ScopeConstraint::In(uid) => !entity_map.contains_key(uid),
    }
}

fn expr_has_absent_stored_entity_literal(
    root: &Expr,
    entity_map: &BTreeMap<&EntityUid, &EntityRecord>,
) -> bool {
    let mut stack: Vec<&Expr> = vec![root];
    while let Some(expr) = stack.pop() {
        match expr {
            Expr::Entity(uid) => {
                if uid.entity_type != ACTION_ENTITY_TYPE && !entity_map.contains_key(uid) {
                    return true;
                }
            }
            Expr::GetAttr { target, .. } | Expr::HasAttr { target, .. } => {
                stack.push(target);
            }
            Expr::Not(inner) => {
                stack.push(inner);
            }
            Expr::In { lhs, rhs }
            | Expr::Eq { lhs, rhs }
            | Expr::And { lhs, rhs }
            | Expr::Or { lhs, rhs } => {
                stack.push(rhs);
                stack.push(lhs);
            }
            Expr::ExtensionCall { args, .. } => {
                for arg in args {
                    stack.push(arg);
                }
            }
            Expr::Bool(_)
            | Expr::Int(_)
            | Expr::String(_)
            | Expr::Principal
            | Expr::Action
            | Expr::Resource
            | Expr::ContextAttr(_) => {}
        }
    }
    false
}

fn scope_has_cross_tenant_entity_literal(
    constraint: &ScopeConstraint,
    principal_tenant: &munio_contracts::ids::TenantId,
    request_resource: &EntityUid,
    entity_map: &BTreeMap<&EntityUid, &EntityRecord>,
) -> bool {
    let uid = match constraint {
        ScopeConstraint::Any => return false,
        ScopeConstraint::Equals(uid) | ScopeConstraint::In(uid) => uid,
    };
    uid != request_resource
        && entity_map
            .get(uid)
            .is_some_and(|target_rec| target_rec.tenant != *principal_tenant)
}

fn expr_has_cross_tenant_entity_literal(
    root: &Expr,
    principal_tenant: &munio_contracts::ids::TenantId,
    request_resource: &EntityUid,
    entity_map: &BTreeMap<&EntityUid, &EntityRecord>,
) -> bool {
    let mut stack: Vec<&Expr> = vec![root];
    while let Some(expr) = stack.pop() {
        match expr {
            Expr::Entity(uid) => {
                if uid != request_resource
                    && let Some(target_rec) = entity_map.get(uid)
                    && target_rec.tenant != *principal_tenant
                {
                    return true;
                }
            }
            Expr::GetAttr { target, .. } | Expr::HasAttr { target, .. } => {
                stack.push(target);
            }
            Expr::Not(inner) => {
                stack.push(inner);
            }
            Expr::In { lhs, rhs }
            | Expr::Eq { lhs, rhs }
            | Expr::And { lhs, rhs }
            | Expr::Or { lhs, rhs } => {
                stack.push(rhs);
                stack.push(lhs);
            }
            Expr::ExtensionCall { args, .. } => {
                for arg in args {
                    stack.push(arg);
                }
            }
            Expr::Bool(_)
            | Expr::Int(_)
            | Expr::String(_)
            | Expr::Principal
            | Expr::Action
            | Expr::Resource
            | Expr::ContextAttr(_) => {}
        }
    }
    false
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

fn check_closure_and_context<'a>(
    input: &AuthzInput,
    entity_map: &BTreeMap<&'a EntityUid, &'a EntityRecord>,
    action_schema: &ActionSchema,
) -> Result<
    (
        &'a munio_contracts::ids::TenantId,
        &'a munio_contracts::ids::TenantId,
    ),
    AuthzDenyReason,
> {
    let Some(principal_rec) = entity_map.get(&input.request.principal) else {
        return Err(AuthzDenyReason::IncompleteEntityClosure);
    };
    let Some(resource_rec) = entity_map.get(&input.request.resource) else {
        return Err(AuthzDenyReason::IncompleteEntityClosure);
    };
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
    for policy in &input.policies {
        if scope_entity_absent(&policy.principal, entity_map)
            || scope_entity_absent(&policy.resource, entity_map)
        {
            return Err(AuthzDenyReason::IncompleteEntityClosure);
        }
        if let Some(cond) = &policy.condition
            && expr_has_absent_stored_entity_literal(cond, entity_map)
        {
            return Err(AuthzDenyReason::IncompleteEntityClosure);
        }
    }

    for req_key in action_schema.required_context.keys() {
        if !input.request.context.contains_key(req_key) {
            return Err(AuthzDenyReason::IncompleteContext);
        }
    }
    Ok((&principal_rec.tenant, &resource_rec.tenant))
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

fn check_unsupported_features(policies: &[Policy]) -> Result<(usize, usize), AuthzDenyReason> {
    let mut total_ast_nodes: usize = 0;
    let mut max_nesting_depth: usize = 0;
    for policy in policies {
        if let Some(cond) = &policy.condition {
            let (nodes, depth) = inspect_expr(cond)?;
            total_ast_nodes = total_ast_nodes.saturating_add(nodes);
            max_nesting_depth = max_nesting_depth.max(depth);
        }
    }
    Ok((total_ast_nodes, max_nesting_depth))
}

/// Run all ordered pre-evaluation admissibility gates on `input`.
///
/// The caller supplies a fallible domain-separated SHA-256 hashing callback `hash_domain`.
/// Schema and policy-set snapshot digests are derived directly from `input.schema` and
/// `input.policies` and checked against `input.revisions.expected_*_digest` at gate `(c)`.
/// All five `EvalBudget` dimensions are clamped at their `HARD_MAX_*` ceilings at gate `(e)`.
///
/// # Errors
///
/// Returns the highest-priority [`AuthzDenyReason`] admissibility failure.
pub fn check_admissibility<'a, F, E>(
    input: &'a AuthzInput,
    hash_domain: &F,
) -> Result<AdmittedSnapshot<'a>, AuthzDenyReason>
where
    F: Fn(DomainTag<'_>, &[u8]) -> Result<Sha256Digest, E>,
{
    // (a) Schema, hierarchy, cross-tenant parent, cycle, and caller-invented context validation.
    let (entity_map, action_schema) = validate_schema_and_entities(input)?;

    // (b) Incomplete entity closure and missing required context attributes.
    let (principal_tenant, resource_tenant) =
        check_closure_and_context(input, &entity_map, action_schema)?;

    // (c) Stale policy-set, schema, or entity-store snapshot revision derived directly from the
    // input snapshot via streaming bounded MCJ-1 canonicalization. Canonicalization or hasher
    // budget failures are deferred until every independently boundable snapshot component has been
    // verified against its expected digest, preserving strict priority:
    // `StaleSnapshot > UnsupportedLanguageFeature > BudgetExhausted`.
    let mut snapshot_budget_exceeded = false;

    match input.schema.to_canonical_json_bounded(HARD_MAX_INPUT_BYTES) {
        Ok(schema_canonical) => match hash_domain(
            DOMAIN_AUTHZ_SCHEMA_SNAPSHOT_SHA256_TAG,
            schema_canonical.as_bytes(),
        ) {
            Ok(actual_schema_digest) => {
                if actual_schema_digest != input.revisions.expected_schema_digest {
                    return Err(AuthzDenyReason::StaleSnapshot);
                }
            }
            Err(_) => snapshot_budget_exceeded = true,
        },
        Err(_) => snapshot_budget_exceeded = true,
    }

    match canonical_policies_json_bounded(&input.policies, HARD_MAX_INPUT_BYTES) {
        Ok(policies_canonical) => match hash_domain(
            DOMAIN_AUTHZ_POLICY_SNAPSHOT_SHA256_TAG,
            policies_canonical.as_bytes(),
        ) {
            Ok(actual_policy_digest) => {
                if actual_policy_digest != input.revisions.expected_policy_digest {
                    return Err(AuthzDenyReason::StaleSnapshot);
                }
            }
            Err(_) => snapshot_budget_exceeded = true,
        },
        Err(_) => snapshot_budget_exceeded = true,
    }

    match canonical_entities_json_bounded(&input.entities, HARD_MAX_INPUT_BYTES) {
        Ok(entities_canonical) => match hash_domain(
            DOMAIN_AUTHZ_ENTITIES_SNAPSHOT_SHA256_TAG,
            entities_canonical.as_bytes(),
        ) {
            Ok(actual_entities_digest) => {
                if actual_entities_digest != input.revisions.expected_entities_digest {
                    return Err(AuthzDenyReason::StaleSnapshot);
                }
            }
            Err(_) => snapshot_budget_exceeded = true,
        },
        Err(_) => snapshot_budget_exceeded = true,
    }

    // (d) Unsupported language features (evaluated before budget checks per strict priority).
    let (total_ast_nodes, max_nesting_depth) = check_unsupported_features(&input.policies)?;

    // (e) Budget exhaustion across all five clamped dimensions plus streaming canonical digesting.
    if snapshot_budget_exceeded {
        return Err(AuthzDenyReason::BudgetExhausted);
    }
    let eff = input.budget.clamped();
    if input.policies.len() > eff.max_policies
        || input.entities.len() > eff.max_entities
        || total_ast_nodes > eff.max_ast_nodes
        || max_nesting_depth > eff.max_nesting_depth
    {
        return Err(AuthzDenyReason::BudgetExhausted);
    }

    let Ok(canonical_input) = input.to_canonical_json_bounded(eff.max_input_bytes) else {
        return Err(AuthzDenyReason::BudgetExhausted);
    };
    let Ok(input_digest) = hash_domain(DOMAIN_AUTHZ_INPUT_SHA256_TAG, canonical_input.as_bytes())
    else {
        return Err(AuthzDenyReason::BudgetExhausted);
    };

    Ok(AdmittedSnapshot {
        entities: entity_map,
        principal_tenant,
        resource_tenant,
        input_digest,
    })
}

#[cfg(test)]
mod tests {
    use munio_contracts::digest::Sha256Digest;
    use munio_contracts::ids::TenantId;

    use super::*;
    use crate::model::{
        ActionSchema, AttrType, AuthzRequest, AuthzSchema, EntitySchema, EvalBudget,
        HARD_MAX_ENTITIES, HARD_MAX_NESTING_DEPTH, HARD_MAX_POLICIES, Policy, PolicyEffect,
        SnapshotRevisions, canonical_entities_json, canonical_policies_json,
    };

    fn test_hash_domain(tag: DomainTag<'_>, bytes: &[u8]) -> Result<Sha256Digest, ()> {
        let mut state = [0xA5u8; 32];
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
        let mut input = AuthzInput {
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
                expected_schema_digest: d,
                expected_entities_digest: d,
            },
            budget: EvalBudget::default(),
        };
        sync_revisions(&mut input)?;
        Ok(input)
    }

    #[test]
    fn ordered_priority_and_validation_cases() -> Result<(), Box<dyn std::error::Error>> {
        let valid = base_input()?;
        assert!(check_admissibility(&valid, &test_hash_domain).is_ok());

        // Validation beats IncompleteEntityClosure, StaleSnapshot, UnsupportedLanguageFeature, BudgetExhausted.
        let mut all_bad = valid.clone();
        all_bad.entities.clear();
        all_bad.revisions.expected_policy_digest = Sha256Digest::from_bytes([0x99; 32]);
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
            check_admissibility(&all_bad, &test_hash_domain),
            Err(AuthzDenyReason::Validation)
        );

        // Removing invented context leaves IncompleteEntityClosure next.
        all_bad.request.context.remove("invented");
        assert_eq!(
            check_admissibility(&all_bad, &test_hash_domain),
            Err(AuthzDenyReason::IncompleteEntityClosure)
        );

        // Restoring entities leaves IncompleteContext next if required context removed.
        all_bad.entities.clone_from(&valid.entities);
        all_bad.request.context.remove("env");
        assert_eq!(
            check_admissibility(&all_bad, &test_hash_domain),
            Err(AuthzDenyReason::IncompleteContext)
        );

        // Restoring context leaves StaleSnapshot next.
        all_bad.request.context.clone_from(&valid.request.context);
        assert_eq!(
            check_admissibility(&all_bad, &test_hash_domain),
            Err(AuthzDenyReason::StaleSnapshot)
        );

        // Syncing revisions to the extension-bearing policy leaves UnsupportedLanguageFeature next.
        sync_revisions(&mut all_bad)?;
        assert_eq!(
            check_admissibility(&all_bad, &test_hash_domain),
            Err(AuthzDenyReason::UnsupportedLanguageFeature)
        );

        // Removing extension call and syncing revisions leaves BudgetExhausted next.
        all_bad.policies[0].condition = Some(Expr::Bool(true));
        sync_revisions(&mut all_bad)?;
        assert_eq!(
            check_admissibility(&all_bad, &test_hash_domain),
            Err(AuthzDenyReason::BudgetExhausted)
        );
        Ok(())
    }

    #[test]
    fn rejects_tampered_policy_or_schema_and_clamps_hard_budgets()
    -> Result<(), Box<dyn std::error::Error>> {
        let valid = base_input()?;

        // Mutating policy without updating expected_policy_digest MUST fail with StaleSnapshot.
        let mut tampered_policy = valid.clone();
        tampered_policy.policies[0].condition = Some(Expr::Bool(false));
        assert_eq!(
            check_admissibility(&tampered_policy, &test_hash_domain),
            Err(AuthzDenyReason::StaleSnapshot)
        );

        // Mutating schema without updating expected_schema_digest MUST fail with StaleSnapshot.
        let mut tampered_schema = valid.clone();
        tampered_schema
            .schema
            .entity_types
            .insert("Audit".to_owned(), EntitySchema::default());
        assert_eq!(
            check_admissibility(&tampered_schema, &test_hash_domain),
            Err(AuthzDenyReason::StaleSnapshot)
        );

        // Mutating entities without updating expected_entities_digest MUST fail with StaleSnapshot.
        let mut tampered_entities = valid.clone();
        tampered_entities.entities[0]
            .attrs
            .insert("active".to_owned(), Value::Bool(false));
        assert_eq!(
            check_admissibility(&tampered_entities, &test_hash_domain),
            Err(AuthzDenyReason::StaleSnapshot)
        );

        // Multi-MiB in-memory entity attribute fails closed with BudgetExhausted during streaming.
        let mut huge_entities = valid.clone();
        if let Some(us) = huge_entities.schema.entity_types.get_mut("User") {
            us.attrs.insert("blob".to_owned(), AttrType::String);
        }
        huge_entities.entities[0].attrs.insert(
            "blob".to_owned(),
            Value::String("z".repeat(2 * 1024 * 1024)),
        );
        // Update schema digest so gate (c) reaches entities canonicalization.
        let huge_schema_json = huge_entities.schema.to_canonical_json()?;
        huge_entities.revisions.expected_schema_digest = test_hash_domain(
            DOMAIN_AUTHZ_SCHEMA_SNAPSHOT_SHA256_TAG,
            huge_schema_json.as_bytes(),
        )
        .map_err(|()| "schema hash failed")?;
        assert_eq!(
            check_admissibility(&huge_entities, &test_hash_domain),
            Err(AuthzDenyReason::BudgetExhausted)
        );

        // Deep AST (20_000 nodes) fails closed with BudgetExhausted without stack overflow.
        let mut deep = valid.clone();
        let mut expr = Expr::Bool(true);
        for _ in 1..20_000 {
            expr = Expr::Not(Box::new(expr));
        }
        deep.policies[0].condition = Some(expr);
        assert_eq!(
            check_admissibility(&deep, &test_hash_domain),
            Err(AuthzDenyReason::BudgetExhausted)
        );

        // Deep AST containing an ExtensionCall still prioritizes UnsupportedLanguageFeature.
        let mut deep_ext = valid.clone();
        let mut ext_expr = Expr::ExtensionCall {
            name: "ip".to_owned(),
            args: Vec::new(),
        };
        for _ in 1..2_000 {
            ext_expr = Expr::Not(Box::new(ext_expr));
        }
        deep_ext.policies[0].condition = Some(ext_expr);
        assert_eq!(
            check_admissibility(&deep_ext, &test_hash_domain),
            Err(AuthzDenyReason::UnsupportedLanguageFeature)
        );

        // Widened budget dimensions above HARD_MAX_* are clamped unconditionally.
        let mut too_many_policies = valid.clone();
        too_many_policies.budget.max_policies = HARD_MAX_POLICIES + 50;
        for idx in 1..=HARD_MAX_POLICIES {
            too_many_policies.policies.push(Policy {
                id: format!("extra-{idx}"),
                effect: PolicyEffect::Permit,
                principal: ScopeConstraint::Any,
                action: ScopeConstraint::Any,
                resource: ScopeConstraint::Any,
                condition: None,
            });
        }
        assert_eq!(
            check_admissibility(&too_many_policies, &test_hash_domain),
            Err(AuthzDenyReason::BudgetExhausted)
        );

        let mut too_many_entities = valid.clone();
        too_many_entities.budget.max_entities = HARD_MAX_ENTITIES + 50;
        let tenant = too_many_entities.entities[0].tenant.clone();
        for idx in 0..HARD_MAX_ENTITIES {
            too_many_entities.entities.push(EntityRecord {
                uid: EntityUid::new("Plan", format!("extra-{idx}")),
                tenant: tenant.clone(),
                parents: BTreeSet::new(),
                attrs: BTreeMap::new(),
            });
        }
        assert_eq!(
            check_admissibility(&too_many_entities, &test_hash_domain),
            Err(AuthzDenyReason::BudgetExhausted)
        );

        // Failing hasher fails closed with BudgetExhausted.
        let failing_hasher =
            |_tag: DomainTag<'_>, _bytes: &[u8]| -> Result<Sha256Digest, &'static str> {
                Err("injected hash error")
            };
        assert_eq!(
            check_admissibility(&valid, &failing_hasher),
            Err(AuthzDenyReason::BudgetExhausted)
        );

        // Hard depth cap 60 vs 61 when budget.max_nesting_depth is widened.
        let mut depth_over = valid;
        depth_over.budget.max_nesting_depth = 100;
        let mut e = Expr::Bool(true);
        for _ in 0..HARD_MAX_NESTING_DEPTH {
            e = Expr::Not(Box::new(e));
        }
        depth_over.policies[0].condition = Some(e);
        assert_eq!(
            check_admissibility(&depth_over, &test_hash_domain),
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
            check_admissibility(&cross_parent, &test_hash_domain),
            Err(AuthzDenyReason::Validation)
        );

        // Direct self-cycle.
        let mut self_cycle = valid.clone();
        self_cycle.entities[1]
            .parents
            .insert(EntityUid::new("Group", "ops"));
        assert_eq!(
            check_admissibility(&self_cycle, &test_hash_domain),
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
            check_admissibility(&two_cycle, &test_hash_domain),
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
        sync_revisions(&mut diamond)?;
        assert!(check_admissibility(&diamond, &test_hash_domain).is_ok());

        // Nil tenant on any entity is rejected at Validation.
        let mut nil_tenant = valid.clone();
        nil_tenant.entities[0].tenant = TenantId::nil();
        assert_eq!(
            check_admissibility(&nil_tenant, &test_hash_domain),
            Err(AuthzDenyReason::Validation)
        );

        // Cross-tenant entity attribute reference is rejected at Validation.
        let t2_ref = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ac")?;
        let mut cross_attr = valid.clone();
        cross_attr.entities.push(EntityRecord {
            uid: EntityUid::new("User", "bob-t2"),
            tenant: t2_ref.clone(),
            parents: BTreeSet::new(),
            attrs: BTreeMap::new(),
        });
        cross_attr.entities[0].attrs.insert(
            "sponsor".to_owned(),
            Value::Entity(EntityUid::new("User", "bob-t2")),
        );
        assert_eq!(
            check_admissibility(&cross_attr, &test_hash_domain),
            Err(AuthzDenyReason::Validation)
        );

        // Cross-tenant context entity reference is rejected at Validation.
        let mut cross_ctx = valid.clone();
        cross_ctx.entities.push(EntityRecord {
            uid: EntityUid::new("User", "bob-t2"),
            tenant: t2_ref.clone(),
            parents: BTreeSet::new(),
            attrs: BTreeMap::new(),
        });
        cross_ctx.request.context.insert(
            "actor".to_owned(),
            Value::Entity(EntityUid::new("User", "bob-t2")),
        );
        assert_eq!(
            check_admissibility(&cross_ctx, &test_hash_domain),
            Err(AuthzDenyReason::Validation)
        );

        // Cross-tenant Expr::Entity literal (other than request.resource) is rejected at Validation.
        let mut cross_lit = valid.clone();
        cross_lit.entities.push(EntityRecord {
            uid: EntityUid::new("User", "bob-t2"),
            tenant: t2_ref,
            parents: BTreeSet::new(),
            attrs: BTreeMap::from([("active".to_owned(), Value::Bool(true))]),
        });
        cross_lit.policies[0].condition = Some(Expr::HasAttr {
            target: Box::new(Expr::Entity(EntityUid::new("User", "bob-t2"))),
            attr: "active".to_owned(),
        });
        assert_eq!(
            check_admissibility(&cross_lit, &test_hash_domain),
            Err(AuthzDenyReason::Validation)
        );

        // Missing entity referenced by parent edge, entity attr, or context attr.
        let mut missing_parent = valid.clone();
        missing_parent.entities[1]
            .parents
            .insert(EntityUid::new("Group", "ghost"));
        assert_eq!(
            check_admissibility(&missing_parent, &test_hash_domain),
            Err(AuthzDenyReason::IncompleteEntityClosure)
        );

        let mut missing_attr_ref = valid.clone();
        missing_attr_ref.entities[0].attrs.insert(
            "sponsor".to_owned(),
            Value::Entity(EntityUid::new("User", "ghost")),
        );
        assert_eq!(
            check_admissibility(&missing_attr_ref, &test_hash_domain),
            Err(AuthzDenyReason::IncompleteEntityClosure)
        );

        let mut missing_ctx_ref = valid.clone();
        missing_ctx_ref.request.context.insert(
            "actor".to_owned(),
            Value::Entity(EntityUid::new("User", "ghost")),
        );
        assert_eq!(
            check_admissibility(&missing_ctx_ref, &test_hash_domain),
            Err(AuthzDenyReason::IncompleteEntityClosure)
        );

        // Duplicate policy ID and invalid policy ID.
        let mut dup_pol = valid.clone();
        let p_clone = dup_pol.policies[0].clone();
        dup_pol.policies.push(p_clone);
        assert_eq!(
            check_admissibility(&dup_pol, &test_hash_domain),
            Err(AuthzDenyReason::Validation)
        );

        // Duplicate entity UID.
        let mut dup_ent = valid.clone();
        let e_clone = dup_ent.entities[0].clone();
        dup_ent.entities.push(e_clone);
        assert_eq!(
            check_admissibility(&dup_ent, &test_hash_domain),
            Err(AuthzDenyReason::Validation)
        );

        // Required/optional context overlap.
        let mut overlap = valid;
        if let Some(ac) = overlap.schema.actions.get_mut("validate") {
            ac.optional_context
                .insert("env".to_owned(), AttrType::String);
        }
        assert_eq!(
            check_admissibility(&overlap, &test_hash_domain),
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
        sync_revisions(&mut input)?;
        input.budget = EvalBudget {
            max_input_bytes: 16_384,
            max_policies: 1,
            max_entities: 3,
            max_ast_nodes: 4,
            max_nesting_depth: 4,
        };
        let exact_bytes = input.to_canonical_json()?.len();
        input.budget.max_input_bytes = exact_bytes;
        // Re-check canonical length after adjusting the budget integer digit width.
        let exact_bytes = input.to_canonical_json()?.len();
        input.budget.max_input_bytes = exact_bytes;
        assert!(check_admissibility(&input, &test_hash_domain).is_ok());

        // Exact +1 breach on each budget dimension.
        let mut over_bytes = input.clone();
        over_bytes.budget.max_input_bytes = exact_bytes.saturating_sub(1);
        assert_eq!(
            check_admissibility(&over_bytes, &test_hash_domain),
            Err(AuthzDenyReason::BudgetExhausted)
        );
        let mut over_pol = input.clone();
        over_pol.budget.max_policies = 0;
        assert_eq!(
            check_admissibility(&over_pol, &test_hash_domain),
            Err(AuthzDenyReason::BudgetExhausted)
        );
        let mut over_ent = input.clone();
        over_ent.budget.max_entities = 2;
        assert_eq!(
            check_admissibility(&over_ent, &test_hash_domain),
            Err(AuthzDenyReason::BudgetExhausted)
        );
        let mut over_nodes = input.clone();
        over_nodes.budget.max_ast_nodes = 3;
        assert_eq!(
            check_admissibility(&over_nodes, &test_hash_domain),
            Err(AuthzDenyReason::BudgetExhausted)
        );
        let mut over_depth = input;
        over_depth.budget.max_nesting_depth = 3;
        assert_eq!(
            check_admissibility(&over_depth, &test_hash_domain),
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
        sync_revisions(&mut diamond)?;
        assert!(check_admissibility(&diamond, &test_hash_domain).is_ok());

        // Helper for asserting Validation denial on a single mutation.
        let assert_validation = |mutator: &dyn Fn(&mut AuthzInput)| {
            let mut mutated = valid.clone();
            mutator(&mut mutated);
            assert_eq!(
                check_admissibility(&mutated, &test_hash_domain),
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

        // Cross-tenant scope literals (Equals and In) on principal and resource must fail Validation.
        let t2 = TenantId::parse("22222222-2222-4222-8222-222222222222")?;
        assert_validation(&|inp| {
            inp.entities.push(EntityRecord {
                uid: EntityUid::new("Group", "foreign-grp"),
                tenant: t2.clone(),
                parents: BTreeSet::new(),
                attrs: BTreeMap::new(),
            });
            inp.policies[0].principal = ScopeConstraint::In(EntityUid::new("Group", "foreign-grp"));
        });
        assert_validation(&|inp| {
            inp.entities.push(EntityRecord {
                uid: EntityUid::new("User", "foreign-user"),
                tenant: t2.clone(),
                parents: BTreeSet::new(),
                attrs: BTreeMap::new(),
            });
            inp.policies[0].principal =
                ScopeConstraint::Equals(EntityUid::new("User", "foreign-user"));
        });
        assert_validation(&|inp| {
            inp.entities.push(EntityRecord {
                uid: EntityUid::new("Plan", "foreign-plan"),
                tenant: t2.clone(),
                parents: BTreeSet::new(),
                attrs: BTreeMap::new(),
            });
            inp.policies[0].resource =
                ScopeConstraint::Equals(EntityUid::new("Plan", "foreign-plan"));
        });
        assert_validation(&|inp| {
            inp.entities.push(EntityRecord {
                uid: EntityUid::new("Plan", "foreign-plan"),
                tenant: t2.clone(),
                parents: BTreeSet::new(),
                attrs: BTreeMap::new(),
            });
            inp.policies[0].resource = ScopeConstraint::In(EntityUid::new("Plan", "foreign-plan"));
        });

        // Requesting a cross-tenant resource directly while referencing `request.resource` in scope
        // must remain admitted so post-evaluation routes to TenantMismatch / ForbidOverride.
        let mut cross_req = base_input()?;
        cross_req.entities.push(EntityRecord {
            uid: EntityUid::new("Plan", "p-other"),
            tenant: t2,
            parents: BTreeSet::new(),
            attrs: BTreeMap::new(),
        });
        cross_req.request.resource = EntityUid::new("Plan", "p-other");
        cross_req.policies[0].resource = ScopeConstraint::Equals(EntityUid::new("Plan", "p-other"));
        sync_revisions(&mut cross_req)?;
        assert!(check_admissibility(&cross_req, &test_hash_domain).is_ok());

        Ok(())
    }

    #[test]
    fn stale_snapshot_precedes_deferred_component_budget_and_hasher_failures()
    -> Result<(), Box<dyn std::error::Error>> {
        // 129 policies (> HARD_MAX_POLICIES) + stale entities digest -> StaleSnapshot.
        let mut over_pol_stale_ent = base_input()?;
        for idx in 1..=HARD_MAX_POLICIES {
            over_pol_stale_ent.policies.push(Policy {
                id: format!("extra-pol-{idx}"),
                effect: PolicyEffect::Permit,
                principal: ScopeConstraint::Any,
                action: ScopeConstraint::Any,
                resource: ScopeConstraint::Any,
                condition: None,
            });
        }
        over_pol_stale_ent.revisions.expected_entities_digest =
            Sha256Digest::from_bytes([0x5A; 32]);
        assert_eq!(
            check_admissibility(&over_pol_stale_ent, &test_hash_domain).err(),
            Some(AuthzDenyReason::StaleSnapshot)
        );

        // 129 policies + stale schema digest -> StaleSnapshot.
        let mut over_pol_stale_schema = base_input()?;
        for idx in 1..=HARD_MAX_POLICIES {
            over_pol_stale_schema.policies.push(Policy {
                id: format!("extra-pol-{idx}"),
                effect: PolicyEffect::Permit,
                principal: ScopeConstraint::Any,
                action: ScopeConstraint::Any,
                resource: ScopeConstraint::Any,
                condition: None,
            });
        }
        over_pol_stale_schema.revisions.expected_schema_digest =
            Sha256Digest::from_bytes([0x6B; 32]);
        assert_eq!(
            check_admissibility(&over_pol_stale_schema, &test_hash_domain).err(),
            Some(AuthzDenyReason::StaleSnapshot)
        );

        // 129 policies + matching schema/entities + unsupported feature -> UnsupportedLanguageFeature.
        let mut over_pol_unsup = base_input()?;
        for idx in 1..=HARD_MAX_POLICIES {
            over_pol_unsup.policies.push(Policy {
                id: format!("extra-pol-{idx}"),
                effect: PolicyEffect::Permit,
                principal: ScopeConstraint::Any,
                action: ScopeConstraint::Any,
                resource: ScopeConstraint::Any,
                condition: (idx == HARD_MAX_POLICIES).then(|| Expr::ExtensionCall {
                    name: "ip".to_owned(),
                    args: vec![Expr::String("10.0.0.1".to_owned())],
                }),
            });
        }
        assert_eq!(
            check_admissibility(&over_pol_unsup, &test_hash_domain).err(),
            Some(AuthzDenyReason::UnsupportedLanguageFeature)
        );

        // 129 policies + matching schema/entities + valid expr -> BudgetExhausted.
        let mut over_pol_budget = base_input()?;
        for idx in 1..=HARD_MAX_POLICIES {
            over_pol_budget.policies.push(Policy {
                id: format!("extra-pol-{idx}"),
                effect: PolicyEffect::Permit,
                principal: ScopeConstraint::Any,
                action: ScopeConstraint::Any,
                resource: ScopeConstraint::Any,
                condition: None,
            });
        }
        assert_eq!(
            check_admissibility(&over_pol_budget, &test_hash_domain).err(),
            Some(AuthzDenyReason::BudgetExhausted)
        );

        // Oversized schema (> HARD_MAX_INPUT_BYTES) + stale policy digest -> StaleSnapshot.
        let mut big_schema_stale_pol = base_input()?;
        let long_prefix = "a".repeat(200);
        for idx in 0..1400 {
            big_schema_stale_pol.schema.entity_types.insert(
                format!("{long_prefix}-{idx}"),
                EntitySchema {
                    attrs: BTreeMap::new(),
                    allowed_parent_types: BTreeSet::new(),
                },
            );
        }
        big_schema_stale_pol.revisions.expected_policy_digest =
            Sha256Digest::from_bytes([0x7C; 32]);
        assert_eq!(
            check_admissibility(&big_schema_stale_pol, &test_hash_domain).err(),
            Some(AuthzDenyReason::StaleSnapshot)
        );

        // Oversized schema + matching policy/entities -> BudgetExhausted.
        let mut big_schema_budget = base_input()?;
        for idx in 0..1400 {
            big_schema_budget.schema.entity_types.insert(
                format!("{long_prefix}-{idx}"),
                EntitySchema {
                    attrs: BTreeMap::new(),
                    allowed_parent_types: BTreeSet::new(),
                },
            );
        }
        assert_eq!(
            check_admissibility(&big_schema_budget, &test_hash_domain).err(),
            Some(AuthzDenyReason::BudgetExhausted)
        );

        // 513 entities (> HARD_MAX_ENTITIES) + stale policy digest -> StaleSnapshot.
        let mut over_ent_stale_pol = base_input()?;
        let t1 = over_ent_stale_pol.entities[0].tenant.clone();
        for idx in 0..=HARD_MAX_ENTITIES {
            over_ent_stale_pol.entities.push(EntityRecord {
                uid: EntityUid::new("Plan", format!("bulk-{idx}")),
                tenant: t1.clone(),
                parents: BTreeSet::new(),
                attrs: BTreeMap::new(),
            });
        }
        over_ent_stale_pol.revisions.expected_policy_digest = Sha256Digest::from_bytes([0x8D; 32]);
        assert_eq!(
            check_admissibility(&over_ent_stale_pol, &test_hash_domain).err(),
            Some(AuthzDenyReason::StaleSnapshot)
        );

        // Hasher error on schema + stale policy digest -> StaleSnapshot; matching -> BudgetExhausted.
        let mut hash_err_stale = base_input()?;
        hash_err_stale.revisions.expected_policy_digest = Sha256Digest::from_bytes([0x9E; 32]);
        let fail_schema_hash = |tag: DomainTag<'_>, bytes: &[u8]| {
            if tag == DOMAIN_AUTHZ_SCHEMA_SNAPSHOT_SHA256_TAG {
                Err(())
            } else {
                test_hash_domain(tag, bytes)
            }
        };
        assert_eq!(
            check_admissibility(&hash_err_stale, &fail_schema_hash).err(),
            Some(AuthzDenyReason::StaleSnapshot)
        );
        let hash_err_ok = base_input()?;
        assert_eq!(
            check_admissibility(&hash_err_ok, &fail_schema_hash).err(),
            Some(AuthzDenyReason::BudgetExhausted)
        );

        // Hasher error on policies + stale entities digest -> StaleSnapshot; matching -> BudgetExhausted.
        let mut pol_hash_err_stale = base_input()?;
        pol_hash_err_stale.revisions.expected_entities_digest =
            Sha256Digest::from_bytes([0xAF; 32]);
        let fail_policy_hash = |tag: DomainTag<'_>, bytes: &[u8]| {
            if tag == DOMAIN_AUTHZ_POLICY_SNAPSHOT_SHA256_TAG {
                Err(())
            } else {
                test_hash_domain(tag, bytes)
            }
        };
        assert_eq!(
            check_admissibility(&pol_hash_err_stale, &fail_policy_hash).err(),
            Some(AuthzDenyReason::StaleSnapshot)
        );
        assert_eq!(
            check_admissibility(&hash_err_ok, &fail_policy_hash).err(),
            Some(AuthzDenyReason::BudgetExhausted)
        );

        // Hasher error on entities + matching schema/policies -> BudgetExhausted.
        let fail_entities_hash = |tag: DomainTag<'_>, bytes: &[u8]| {
            if tag == DOMAIN_AUTHZ_ENTITIES_SNAPSHOT_SHA256_TAG {
                Err(())
            } else {
                test_hash_domain(tag, bytes)
            }
        };
        assert_eq!(
            check_admissibility(&hash_err_ok, &fail_entities_hash).err(),
            Some(AuthzDenyReason::BudgetExhausted)
        );

        Ok(())
    }

    #[test]
    fn enforces_policy_scope_and_condition_entity_closure_and_action_separation()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. Reserved "Action" type in schema.entity_types is rejected as Validation.
        let mut reserved_action = base_input()?;
        reserved_action
            .schema
            .entity_types
            .insert("Action".to_owned(), EntitySchema::default());
        assert_eq!(
            check_admissibility(&reserved_action, &test_hash_domain).err(),
            Some(AuthzDenyReason::Validation)
        );

        // 2. Present stored entity literal AND schema-backed Action literal in condition are admitted.
        let mut valid_literals = base_input()?;
        valid_literals.policies[0].condition = Some(Expr::And {
            lhs: Box::new(Expr::In {
                lhs: Box::new(Expr::Principal),
                rhs: Box::new(Expr::Entity(EntityUid::new("Group", "ops"))),
            }),
            rhs: Box::new(Expr::Eq {
                lhs: Box::new(Expr::Action),
                rhs: Box::new(Expr::Entity(EntityUid::new("Action", "validate"))),
            }),
        });
        sync_revisions(&mut valid_literals)?;
        assert!(check_admissibility(&valid_literals, &test_hash_domain).is_ok());

        // 3. Unknown entity type, unknown Action ID, and invalid UID token in condition -> Validation.
        for bad_uid in [
            EntityUid::new("UnknownType", "x"),
            EntityUid::new("Action", "no-such-action"),
            EntityUid::new("User", "bad space"),
        ] {
            let mut bad_lit = base_input()?;
            bad_lit.policies[0].condition = Some(Expr::Eq {
                lhs: Box::new(Expr::Principal),
                rhs: Box::new(Expr::Entity(bad_uid)),
            });
            assert_eq!(
                check_admissibility(&bad_lit, &test_hash_domain).err(),
                Some(AuthzDenyReason::Validation)
            );
        }

        // 4. Absent policy principal scope (while resource scope is present) -> IncompleteEntityClosure.
        for constraint in [
            ScopeConstraint::Equals(EntityUid::new("User", "missing-user")),
            ScopeConstraint::In(EntityUid::new("Group", "missing-group")),
        ] {
            let mut absent_p = base_input()?;
            absent_p.policies[0].principal = constraint;
            absent_p.policies[0].resource = ScopeConstraint::Equals(EntityUid::new("Plan", "p1"));
            assert_eq!(
                check_admissibility(&absent_p, &test_hash_domain).err(),
                Some(AuthzDenyReason::IncompleteEntityClosure)
            );
        }

        // 5. Absent policy resource scope (while principal scope is present) -> IncompleteEntityClosure.
        for constraint in [
            ScopeConstraint::Equals(EntityUid::new("Plan", "missing-plan")),
            ScopeConstraint::In(EntityUid::new("Plan", "missing-plan")),
        ] {
            let mut absent_r = base_input()?;
            absent_r.policies[0].principal = ScopeConstraint::In(EntityUid::new("Group", "ops"));
            absent_r.policies[0].resource = constraint;
            assert_eq!(
                check_admissibility(&absent_r, &test_hash_domain).err(),
                Some(AuthzDenyReason::IncompleteEntityClosure)
            );
        }

        // 6. Absent stored entity literal in condition (including nested inside Not/GetAttr/HasAttr/ExtensionCall) -> IncompleteEntityClosure.
        for cond in [
            Expr::In {
                lhs: Box::new(Expr::Principal),
                rhs: Box::new(Expr::Entity(EntityUid::new("Group", "ghost"))),
            },
            Expr::Not(Box::new(Expr::HasAttr {
                target: Box::new(Expr::GetAttr {
                    target: Box::new(Expr::Entity(EntityUid::new("User", "ghost"))),
                    attr: "active".to_owned(),
                }),
                attr: "active".to_owned(),
            })),
            Expr::ExtensionCall {
                name: "ip".to_owned(),
                args: vec![Expr::Entity(EntityUid::new("Group", "ghost-ext"))],
            },
        ] {
            let mut absent_cond = base_input()?;
            absent_cond.policies[0].condition = Some(cond);
            assert_eq!(
                check_admissibility(&absent_cond, &test_hash_domain).err(),
                Some(AuthzDenyReason::IncompleteEntityClosure)
            );
        }

        Ok(())
    }
}

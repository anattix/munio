//! Independent, zero-dependency reference authorization evaluator for differential testing.
//!
//! `munio-authz-ref` deliberately shares no types or code with `munio-authz` or
//! `munio-contracts`. It uses straightforward, unoptimized algorithms (linear entity lookups,
//! explicit fixpoint reachability, and simple recursive AST evaluation bounded by the hard
//! nesting cap) so differential tests against `munio-authz` expose semantic or boundary drift.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

/// Canonical action entity type name recognized by the reference oracle.
pub const REF_ACTION_ENTITY_TYPE: &str = "Action";

/// Absolute nesting depth ceiling enforced by the reference oracle (aligned with canonical MCJ-1
/// JSON nesting headroom `64 - 4 = 60`).
pub const REF_HARD_MAX_NESTING_DEPTH: usize = 60;

/// Deterministic sentinel tenant UUID emitted when an inadmissible input omits an entity.
pub const REF_NIL_TENANT_UUID: &str = "00000000-0000-0000-0000-000000000000";

/// Reference authorization outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RefDecision {
    /// Request is allowed.
    Allow,
    /// Request is denied.
    Deny,
}

/// Reference typed denial reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RefDenyReason {
    /// Schema, hierarchy, attribute type, cycle, cross-tenant parent, or context validation error.
    Validation,
    /// Missing referenced or reachable entity record.
    IncompleteEntityClosure,
    /// Missing schema-required context attribute.
    IncompleteContext,
    /// Stale policy-set or schema digest.
    StaleSnapshot,
    /// Unsupported language construct (such as an extension call).
    UnsupportedLanguageFeature,
    /// Budget ceiling exceeded.
    BudgetExhausted,
    /// Runtime diagnostic occurred during policy evaluation.
    DiagnosticError,
    /// At least one `forbid` policy matched.
    ForbidOverride,
    /// Principal tenant differs from resource tenant.
    TenantMismatch,
    /// Zero `permit` policies matched.
    DefaultDeny,
}

/// Five-term boolean authorization vector computed by the reference oracle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RefFiveTermVector {
    /// True iff zero diagnostics occurred.
    pub diagnostics_empty: bool,
    /// True iff at least one `permit` policy matched.
    pub permit_matched: bool,
    /// True iff zero `forbid` policies matched.
    pub forbid_absent: bool,
    /// True iff principal tenant equals resource tenant.
    pub tenant_equal: bool,
    /// True iff all ordered admissibility checks succeeded.
    pub input_admissible: bool,
}

/// Reference resource ceilings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefBudget {
    /// Maximum canonical input length in bytes.
    pub max_input_bytes: usize,
    /// Maximum policy count.
    pub max_policies: usize,
    /// Maximum entity count.
    pub max_entities: usize,
    /// Maximum total AST nodes across all policy conditions.
    pub max_ast_nodes: usize,
    /// Maximum AST nesting depth (clamped to [`REF_HARD_MAX_NESTING_DEPTH`]).
    pub max_nesting_depth: usize,
}

/// Reference entity UID (`entity_type::id`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RefEntityUid {
    /// Entity type name.
    pub entity_type: String,
    /// Entity identifier.
    pub id: String,
}

/// Reference static attribute type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefAttrType {
    /// Boolean scalar.
    Bool,
    /// Signed integer scalar.
    Int,
    /// UTF-8 string scalar.
    String,
    /// Reference to an entity of the named type.
    EntityRef(String),
}

/// Reference runtime value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefValue {
    /// Boolean value.
    Bool(bool),
    /// Signed integer value.
    Int(i64),
    /// UTF-8 string value.
    String(String),
    /// Entity UID value.
    Entity(RefEntityUid),
}

/// Reference entity type schema.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RefEntitySchema {
    /// Declared attributes and static types.
    pub attrs: BTreeMap<String, RefAttrType>,
    /// Allowed direct parent entity types.
    pub allowed_parent_types: BTreeSet<String>,
}

/// Reference action schema.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RefActionSchema {
    /// Allowed principal entity types.
    pub principal_types: BTreeSet<String>,
    /// Allowed resource entity types.
    pub resource_types: BTreeSet<String>,
    /// Required context attributes.
    pub required_context: BTreeMap<String, RefAttrType>,
    /// Optional context attributes.
    pub optional_context: BTreeMap<String, RefAttrType>,
}

/// Reference authorization schema.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RefSchema {
    /// Entity type schemas.
    pub entity_types: BTreeMap<String, RefEntitySchema>,
    /// Action schemas.
    pub actions: BTreeMap<String, RefActionSchema>,
}

/// Reference entity record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefEntityRecord {
    /// Entity UID.
    pub uid: RefEntityUid,
    /// Canonical lowercase tenant UUID string.
    pub tenant: String,
    /// Direct parent UIDs.
    pub parents: BTreeSet<RefEntityUid>,
    /// Entity attributes.
    pub attrs: BTreeMap<String, RefValue>,
}

/// Reference policy effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefPolicyEffect {
    /// Permit policy.
    Permit,
    /// Forbid policy.
    Forbid,
}

/// Reference scope head constraint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefScopeConstraint {
    /// Unrestricted match.
    Any,
    /// Exact UID equality.
    Equals(RefEntityUid),
    /// Reflexive-transitive hierarchy match.
    In(RefEntityUid),
}

/// Reference policy condition expression AST.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefExpr {
    /// Boolean literal.
    Bool(bool),
    /// Integer literal.
    Int(i64),
    /// String literal.
    String(String),
    /// Entity literal.
    Entity(RefEntityUid),
    /// Request principal reference.
    Principal,
    /// Request action reference.
    Action,
    /// Request resource reference.
    Resource,
    /// Request context attribute lookup.
    ContextAttr(String),
    /// Entity attribute lookup.
    GetAttr {
        /// Target expression.
        target: Box<RefExpr>,
        /// Attribute name.
        attr: String,
    },
    /// Entity attribute presence test.
    HasAttr {
        /// Target expression.
        target: Box<RefExpr>,
        /// Attribute name.
        attr: String,
    },
    /// Reflexive-transitive hierarchy test.
    In {
        /// Descendant expression.
        lhs: Box<RefExpr>,
        /// Ancestor expression.
        rhs: Box<RefExpr>,
    },
    /// Cross-type-safe equality test.
    Eq {
        /// Left operand.
        lhs: Box<RefExpr>,
        /// Right operand.
        rhs: Box<RefExpr>,
    },
    /// Logical negation.
    Not(Box<RefExpr>),
    /// Short-circuiting logical conjunction.
    And {
        /// Left operand.
        lhs: Box<RefExpr>,
        /// Right operand.
        rhs: Box<RefExpr>,
    },
    /// Short-circuiting logical disjunction.
    Or {
        /// Left operand.
        lhs: Box<RefExpr>,
        /// Right operand.
        rhs: Box<RefExpr>,
    },
    /// Extension call (always rejected by admissibility).
    ExtensionCall {
        /// Extension function name.
        name: String,
        /// Extension arguments.
        args: Vec<RefExpr>,
    },
}

/// Reference policy statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefPolicy {
    /// Unique policy identifier.
    pub id: String,
    /// Policy effect.
    pub effect: RefPolicyEffect,
    /// Principal scope constraint.
    pub principal: RefScopeConstraint,
    /// Action scope constraint.
    pub action: RefScopeConstraint,
    /// Resource scope constraint.
    pub resource: RefScopeConstraint,
    /// Optional condition expression.
    pub condition: Option<RefExpr>,
}

/// Reference freshness revision digests (raw 32-byte arrays).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefSnapshotRevisions {
    /// Expected policy-set digest.
    pub expected_policy_digest: [u8; 32],
    /// Actual policy-set digest.
    pub actual_policy_digest: [u8; 32],
    /// Expected schema digest.
    pub expected_schema_digest: [u8; 32],
    /// Actual schema digest.
    pub actual_schema_digest: [u8; 32],
}

/// Reference authorization request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefRequest {
    /// Principal entity UID.
    pub principal: RefEntityUid,
    /// Action entity UID.
    pub action: RefEntityUid,
    /// Resource entity UID.
    pub resource: RefEntityUid,
    /// Request context attributes.
    pub context: BTreeMap<String, RefValue>,
}

/// Complete input evaluated by the reference oracle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefAuthzInput {
    /// Authorization schema.
    pub schema: RefSchema,
    /// Entity records.
    pub entities: Vec<RefEntityRecord>,
    /// Policy statements.
    pub policies: Vec<RefPolicy>,
    /// Request tuple and context.
    pub request: RefRequest,
    /// Snapshot freshness digests.
    pub revisions: RefSnapshotRevisions,
    /// Resource ceilings.
    pub budget: RefBudget,
}

/// Reference decision record emitted by [`evaluate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefDecisionRecord {
    /// Final decision.
    pub decision: RefDecision,
    /// Typed denial reason (`None` iff `Allow`).
    pub deny_reason: Option<RefDenyReason>,
    /// Five-term boolean vector.
    pub vector: RefFiveTermVector,
    /// Acting principal tenant string.
    pub principal_tenant: String,
    /// Target resource tenant string.
    pub resource_tenant: String,
    /// Sorted determining policy IDs.
    pub determining_policy_ids: BTreeSet<String>,
    /// Sorted diagnostic policy IDs.
    pub diagnostic_policy_ids: BTreeSet<String>,
}

fn token_ok(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| (0x21..=0x7E).contains(&b))
}

fn uid_ok(uid: &RefEntityUid) -> bool {
    token_ok(&uid.entity_type) && token_ok(&uid.id)
}

fn value_matches_type(val: &RefValue, ty: &RefAttrType) -> bool {
    match (val, ty) {
        (RefValue::Bool(_), RefAttrType::Bool)
        | (RefValue::Int(_), RefAttrType::Int)
        | (RefValue::String(_), RefAttrType::String) => true,
        (RefValue::Entity(u), RefAttrType::EntityRef(expected)) => u.entity_type == *expected,
        _ => false,
    }
}

fn find_entity<'a>(
    entities: &'a [RefEntityRecord],
    uid: &RefEntityUid,
) -> Option<&'a RefEntityRecord> {
    entities.iter().find(|e| e.uid == *uid)
}

/// Compute the set of strict ancestors reachable from `start` via naive fixpoint expansion.
fn strict_ancestors<'a>(
    entities: &'a [RefEntityRecord],
    start: &RefEntityUid,
) -> BTreeSet<&'a RefEntityUid> {
    let mut reached: BTreeSet<&'a RefEntityUid> = BTreeSet::new();
    if let Some(rec) = find_entity(entities, start) {
        for p in &rec.parents {
            reached.insert(p);
        }
    }
    loop {
        let mut added = false;
        let current: Vec<&'a RefEntityUid> = reached.iter().copied().collect();
        for node in current {
            if let Some(rec) = find_entity(entities, node) {
                for p in &rec.parents {
                    if reached.insert(p) {
                        added = true;
                    }
                }
            }
        }
        if !added {
            break;
        }
    }
    reached
}

fn ref_in_hierarchy(
    entities: &[RefEntityRecord],
    candidate: &RefEntityUid,
    ancestor: &RefEntityUid,
) -> bool {
    if candidate == ancestor {
        return true;
    }
    strict_ancestors(entities, candidate).contains(ancestor)
}

fn check_scope(
    constraint: &RefScopeConstraint,
    is_action: bool,
    schema: &RefSchema,
) -> Result<(), RefDenyReason> {
    let uid = match constraint {
        RefScopeConstraint::Any => return Ok(()),
        RefScopeConstraint::Equals(u) | RefScopeConstraint::In(u) => u,
    };
    if !uid_ok(uid) {
        return Err(RefDenyReason::Validation);
    }
    if is_action {
        if uid.entity_type != REF_ACTION_ENTITY_TYPE || !schema.actions.contains_key(&uid.id) {
            return Err(RefDenyReason::Validation);
        }
    } else if !schema.entity_types.contains_key(&uid.entity_type) {
        return Err(RefDenyReason::Validation);
    }
    Ok(())
}

fn measure_expr_iterative(root: &RefExpr) -> Result<(usize, usize), RefDenyReason> {
    let mut work = vec![(root, 1usize)];
    let mut count = 0usize;
    let mut deepest = 0usize;
    while let Some((node, depth)) = work.pop() {
        count = count.saturating_add(1);
        deepest = deepest.max(depth);
        match node {
            RefExpr::ExtensionCall { .. } => {
                return Err(RefDenyReason::UnsupportedLanguageFeature);
            }
            RefExpr::Bool(_)
            | RefExpr::Int(_)
            | RefExpr::String(_)
            | RefExpr::Entity(_)
            | RefExpr::Principal
            | RefExpr::Action
            | RefExpr::Resource
            | RefExpr::ContextAttr(_) => {}
            RefExpr::GetAttr { target, .. } | RefExpr::HasAttr { target, .. } => {
                work.push((target, depth.saturating_add(1)));
            }
            RefExpr::Not(inner) => work.push((inner, depth.saturating_add(1))),
            RefExpr::In { lhs, rhs }
            | RefExpr::Eq { lhs, rhs }
            | RefExpr::And { lhs, rhs }
            | RefExpr::Or { lhs, rhs } => {
                work.push((lhs, depth.saturating_add(1)));
                work.push((rhs, depth.saturating_add(1)));
            }
        }
    }
    Ok((count, deepest))
}

fn check_admissibility(
    input: &RefAuthzInput,
    canonical_input_bytes: Option<usize>,
) -> Result<(), RefDenyReason> {
    // (a) Schema, request, policy, entity, cross-tenant parent, cycle, and context validation.
    for (et_name, es) in &input.schema.entity_types {
        if !token_ok(et_name) {
            return Err(RefDenyReason::Validation);
        }
        for p in &es.allowed_parent_types {
            if !input.schema.entity_types.contains_key(p) {
                return Err(RefDenyReason::Validation);
            }
        }
        for (a, ty) in &es.attrs {
            if !token_ok(a) {
                return Err(RefDenyReason::Validation);
            }
            if let RefAttrType::EntityRef(t) = ty
                && !input.schema.entity_types.contains_key(t)
            {
                return Err(RefDenyReason::Validation);
            }
        }
    }

    for (act_name, ac) in &input.schema.actions {
        if !token_ok(act_name) {
            return Err(RefDenyReason::Validation);
        }
        for pt in &ac.principal_types {
            if !input.schema.entity_types.contains_key(pt) {
                return Err(RefDenyReason::Validation);
            }
        }
        for rt in &ac.resource_types {
            if !input.schema.entity_types.contains_key(rt) {
                return Err(RefDenyReason::Validation);
            }
        }
        for (k, ty) in ac.required_context.iter().chain(ac.optional_context.iter()) {
            if !token_ok(k) {
                return Err(RefDenyReason::Validation);
            }
            if let RefAttrType::EntityRef(t) = ty
                && !input.schema.entity_types.contains_key(t)
            {
                return Err(RefDenyReason::Validation);
            }
        }
        for rk in ac.required_context.keys() {
            if ac.optional_context.contains_key(rk) {
                return Err(RefDenyReason::Validation);
            }
        }
    }

    if !uid_ok(&input.request.principal)
        || !uid_ok(&input.request.action)
        || !uid_ok(&input.request.resource)
    {
        return Err(RefDenyReason::Validation);
    }
    if input.request.action.entity_type != REF_ACTION_ENTITY_TYPE {
        return Err(RefDenyReason::Validation);
    }
    let Some(action_schema) = input.schema.actions.get(&input.request.action.id) else {
        return Err(RefDenyReason::Validation);
    };
    if !action_schema
        .principal_types
        .contains(&input.request.principal.entity_type)
        || !action_schema
            .resource_types
            .contains(&input.request.resource.entity_type)
    {
        return Err(RefDenyReason::Validation);
    }

    let mut seen_policies = BTreeSet::new();
    for pol in &input.policies {
        if !token_ok(&pol.id) || !seen_policies.insert(pol.id.as_str()) {
            return Err(RefDenyReason::Validation);
        }
        check_scope(&pol.principal, false, &input.schema)?;
        check_scope(&pol.action, true, &input.schema)?;
        check_scope(&pol.resource, false, &input.schema)?;
    }

    let mut seen_entities = BTreeSet::new();
    for ent in &input.entities {
        if !uid_ok(&ent.uid) || !seen_entities.insert(&ent.uid) {
            return Err(RefDenyReason::Validation);
        }
        let Some(es) = input.schema.entity_types.get(&ent.uid.entity_type) else {
            return Err(RefDenyReason::Validation);
        };
        for (k, v) in &ent.attrs {
            let Some(ty) = es.attrs.get(k) else {
                return Err(RefDenyReason::Validation);
            };
            if !value_matches_type(v, ty) {
                return Err(RefDenyReason::Validation);
            }
            if let RefValue::Entity(u) = v
                && !uid_ok(u)
            {
                return Err(RefDenyReason::Validation);
            }
        }
        for p in &ent.parents {
            if !uid_ok(p) || !es.allowed_parent_types.contains(&p.entity_type) {
                return Err(RefDenyReason::Validation);
            }
        }
    }

    // Cross-tenant parent edge refusal.
    for ent in &input.entities {
        for p in &ent.parents {
            if let Some(parent_rec) = find_entity(&input.entities, p)
                && parent_rec.tenant != ent.tenant
            {
                return Err(RefDenyReason::Validation);
            }
        }
    }

    // Cycle refusal via naive fixpoint reachability: an entity is in a cycle iff it reaches itself.
    for ent in &input.entities {
        if strict_ancestors(&input.entities, &ent.uid).contains(&ent.uid) {
            return Err(RefDenyReason::Validation);
        }
    }

    // Caller-invented or mistyped context attributes.
    for (k, v) in &input.request.context {
        let Some(ty) = action_schema
            .required_context
            .get(k)
            .or_else(|| action_schema.optional_context.get(k))
        else {
            return Err(RefDenyReason::Validation);
        };
        if !value_matches_type(v, ty) {
            return Err(RefDenyReason::Validation);
        }
        if let RefValue::Entity(u) = v
            && !uid_ok(u)
        {
            return Err(RefDenyReason::Validation);
        }
    }

    // (b) Incomplete entity closure and missing required context.
    if find_entity(&input.entities, &input.request.principal).is_none()
        || find_entity(&input.entities, &input.request.resource).is_none()
    {
        return Err(RefDenyReason::IncompleteEntityClosure);
    }
    for ent in &input.entities {
        for p in &ent.parents {
            if find_entity(&input.entities, p).is_none() {
                return Err(RefDenyReason::IncompleteEntityClosure);
            }
        }
        for v in ent.attrs.values() {
            if let RefValue::Entity(u) = v
                && find_entity(&input.entities, u).is_none()
            {
                return Err(RefDenyReason::IncompleteEntityClosure);
            }
        }
    }
    for v in input.request.context.values() {
        if let RefValue::Entity(u) = v
            && find_entity(&input.entities, u).is_none()
        {
            return Err(RefDenyReason::IncompleteEntityClosure);
        }
    }
    for rk in action_schema.required_context.keys() {
        if !input.request.context.contains_key(rk) {
            return Err(RefDenyReason::IncompleteContext);
        }
    }

    // (c) Stale snapshot revisions.
    if input.revisions.actual_policy_digest != input.revisions.expected_policy_digest
        || input.revisions.actual_schema_digest != input.revisions.expected_schema_digest
    {
        return Err(RefDenyReason::StaleSnapshot);
    }

    // (d) Unsupported language features (before budget checks).
    let mut total_nodes = 0usize;
    let mut max_depth = 0usize;
    for pol in &input.policies {
        if let Some(cond) = &pol.condition {
            let (n, d) = measure_expr_iterative(cond)?;
            total_nodes = total_nodes.saturating_add(n);
            max_depth = max_depth.max(d);
        }
    }

    // (e) Budget checks.
    let effective_depth = input
        .budget
        .max_nesting_depth
        .min(REF_HARD_MAX_NESTING_DEPTH);
    let bytes_over = canonical_input_bytes.is_none_or(|len| len > input.budget.max_input_bytes);
    if bytes_over
        || input.policies.len() > input.budget.max_policies
        || input.entities.len() > input.budget.max_entities
        || total_nodes > input.budget.max_ast_nodes
        || max_depth > effective_depth
    {
        return Err(RefDenyReason::BudgetExhausted);
    }

    Ok(())
}

fn eval_expr(
    expr: &RefExpr,
    req: &RefRequest,
    entities: &[RefEntityRecord],
) -> Result<RefValue, ()> {
    match expr {
        RefExpr::Bool(b) => Ok(RefValue::Bool(*b)),
        RefExpr::Int(i) => Ok(RefValue::Int(*i)),
        RefExpr::String(s) => Ok(RefValue::String(s.clone())),
        RefExpr::Entity(u) => Ok(RefValue::Entity(u.clone())),
        RefExpr::Principal => Ok(RefValue::Entity(req.principal.clone())),
        RefExpr::Action => Ok(RefValue::Entity(req.action.clone())),
        RefExpr::Resource => Ok(RefValue::Entity(req.resource.clone())),
        RefExpr::ContextAttr(k) => req.context.get(k).cloned().ok_or(()),
        RefExpr::GetAttr { target, attr } => {
            let RefValue::Entity(u) = eval_expr(target, req, entities)? else {
                return Err(());
            };
            let rec = find_entity(entities, &u).ok_or(())?;
            rec.attrs.get(attr).cloned().ok_or(())
        }
        RefExpr::HasAttr { target, attr } => {
            let RefValue::Entity(u) = eval_expr(target, req, entities)? else {
                return Err(());
            };
            let rec = find_entity(entities, &u).ok_or(())?;
            Ok(RefValue::Bool(rec.attrs.contains_key(attr)))
        }
        RefExpr::In { lhs, rhs } => {
            let RefValue::Entity(lu) = eval_expr(lhs, req, entities)? else {
                return Err(());
            };
            let RefValue::Entity(ru) = eval_expr(rhs, req, entities)? else {
                return Err(());
            };
            Ok(RefValue::Bool(ref_in_hierarchy(entities, &lu, &ru)))
        }
        RefExpr::Eq { lhs, rhs } => {
            let lv = eval_expr(lhs, req, entities)?;
            let rv = eval_expr(rhs, req, entities)?;
            Ok(RefValue::Bool(lv == rv))
        }
        RefExpr::Not(inner) => match eval_expr(inner, req, entities)? {
            RefValue::Bool(b) => Ok(RefValue::Bool(!b)),
            _ => Err(()),
        },
        RefExpr::And { lhs, rhs } => {
            let RefValue::Bool(lb) = eval_expr(lhs, req, entities)? else {
                return Err(());
            };
            if !lb {
                return Ok(RefValue::Bool(false));
            }
            let RefValue::Bool(rb) = eval_expr(rhs, req, entities)? else {
                return Err(());
            };
            Ok(RefValue::Bool(rb))
        }
        RefExpr::Or { lhs, rhs } => {
            let RefValue::Bool(lb) = eval_expr(lhs, req, entities)? else {
                return Err(());
            };
            if lb {
                return Ok(RefValue::Bool(true));
            }
            let RefValue::Bool(rb) = eval_expr(rhs, req, entities)? else {
                return Err(());
            };
            Ok(RefValue::Bool(rb))
        }
        RefExpr::ExtensionCall { .. } => Err(()),
    }
}

fn scope_ok(
    constraint: &RefScopeConstraint,
    target: &RefEntityUid,
    entities: &[RefEntityRecord],
) -> bool {
    match constraint {
        RefScopeConstraint::Any => true,
        RefScopeConstraint::Equals(u) => target == u,
        RefScopeConstraint::In(u) => ref_in_hierarchy(entities, target, u),
    }
}

/// Evaluate `input` with the independent reference oracle.
///
/// `canonical_input_bytes` passes the serialized input byte count (or `None` on overflow)
/// so the budget gate can be cross-checked without duplicating MCJ-1 serialization.
#[must_use]
pub fn evaluate(input: &RefAuthzInput, canonical_input_bytes: Option<usize>) -> RefDecisionRecord {
    let principal_tenant = find_entity(&input.entities, &input.request.principal)
        .map_or_else(|| REF_NIL_TENANT_UUID.to_owned(), |e| e.tenant.clone());
    let resource_tenant = find_entity(&input.entities, &input.request.resource)
        .map_or_else(|| REF_NIL_TENANT_UUID.to_owned(), |e| e.tenant.clone());
    let tenant_equal = principal_tenant == resource_tenant;

    if let Err(reason) = check_admissibility(input, canonical_input_bytes) {
        return RefDecisionRecord {
            decision: RefDecision::Deny,
            deny_reason: Some(reason),
            vector: RefFiveTermVector {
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
        };
    }

    let mut permits = BTreeSet::new();
    let mut forbids = BTreeSet::new();
    let mut diagnostics = BTreeSet::new();

    for pol in &input.policies {
        let in_scope = scope_ok(&pol.principal, &input.request.principal, &input.entities)
            && scope_ok(&pol.action, &input.request.action, &input.entities)
            && scope_ok(&pol.resource, &input.request.resource, &input.entities);
        if !in_scope {
            continue;
        }
        let matched = match &pol.condition {
            None => Ok(true),
            Some(cond) => match eval_expr(cond, &input.request, &input.entities) {
                Ok(RefValue::Bool(b)) => Ok(b),
                _ => Err(()),
            },
        };
        match matched {
            Ok(true) => match pol.effect {
                RefPolicyEffect::Permit => {
                    permits.insert(pol.id.clone());
                }
                RefPolicyEffect::Forbid => {
                    forbids.insert(pol.id.clone());
                }
            },
            Ok(false) => {}
            Err(()) => {
                diagnostics.insert(pol.id.clone());
            }
        }
    }

    let vector = RefFiveTermVector {
        diagnostics_empty: diagnostics.is_empty(),
        permit_matched: !permits.is_empty(),
        forbid_absent: forbids.is_empty(),
        tenant_equal,
        input_admissible: true,
    };
    let determining_policy_ids = if forbids.is_empty() { permits } else { forbids };
    let allow = vector.diagnostics_empty
        && vector.permit_matched
        && vector.forbid_absent
        && vector.tenant_equal
        && vector.input_admissible;

    let (decision, deny_reason) = if allow {
        (RefDecision::Allow, None)
    } else if !vector.diagnostics_empty {
        (RefDecision::Deny, Some(RefDenyReason::DiagnosticError))
    } else if !vector.forbid_absent {
        (RefDecision::Deny, Some(RefDenyReason::ForbidOverride))
    } else if !vector.tenant_equal {
        (RefDecision::Deny, Some(RefDenyReason::TenantMismatch))
    } else {
        (RefDecision::Deny, Some(RefDenyReason::DefaultDeny))
    };

    RefDecisionRecord {
        decision,
        deny_reason,
        vector,
        principal_tenant,
        resource_tenant,
        determining_policy_ids,
        diagnostic_policy_ids: diagnostics,
    }
}

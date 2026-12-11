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

/// Absolute hard cap on canonical input bytes enforced by the reference oracle.
pub const REF_HARD_MAX_INPUT_BYTES: usize = 256 * 1024;

/// Absolute hard cap on policies per snapshot enforced by the reference oracle.
pub const REF_HARD_MAX_POLICIES: usize = 128;

/// Absolute hard cap on entities per snapshot enforced by the reference oracle.
pub const REF_HARD_MAX_ENTITIES: usize = 512;

/// Absolute hard cap on cumulative AST nodes enforced by the reference oracle.
pub const REF_HARD_MAX_AST_NODES: usize = 2048;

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
#[derive(Debug)]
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

enum RefExprCloneFrame<'a> {
    Visit(&'a RefExpr),
    BuildGetAttr(&'a str),
    BuildHasAttr(&'a str),
    BuildIn,
    BuildEq,
    BuildNot,
    BuildAnd,
    BuildOr,
    BuildExt { name: &'a str, arg_count: usize },
}

impl Clone for RefExpr {
    fn clone(&self) -> Self {
        let mut work: Vec<RefExprCloneFrame<'_>> = vec![RefExprCloneFrame::Visit(self)];
        let mut out: Vec<Self> = Vec::new();
        while let Some(frame) = work.pop() {
            match frame {
                RefExprCloneFrame::Visit(node) => match node {
                    Self::Bool(b) => out.push(Self::Bool(*b)),
                    Self::Int(n) => out.push(Self::Int(*n)),
                    Self::String(s) => out.push(Self::String(s.clone())),
                    Self::Entity(u) => out.push(Self::Entity(u.clone())),
                    Self::Principal => out.push(Self::Principal),
                    Self::Action => out.push(Self::Action),
                    Self::Resource => out.push(Self::Resource),
                    Self::ContextAttr(k) => out.push(Self::ContextAttr(k.clone())),
                    Self::GetAttr { target, attr } => {
                        work.push(RefExprCloneFrame::BuildGetAttr(attr.as_str()));
                        work.push(RefExprCloneFrame::Visit(target));
                    }
                    Self::HasAttr { target, attr } => {
                        work.push(RefExprCloneFrame::BuildHasAttr(attr.as_str()));
                        work.push(RefExprCloneFrame::Visit(target));
                    }
                    Self::In { lhs, rhs } => {
                        work.push(RefExprCloneFrame::BuildIn);
                        work.push(RefExprCloneFrame::Visit(rhs));
                        work.push(RefExprCloneFrame::Visit(lhs));
                    }
                    Self::Eq { lhs, rhs } => {
                        work.push(RefExprCloneFrame::BuildEq);
                        work.push(RefExprCloneFrame::Visit(rhs));
                        work.push(RefExprCloneFrame::Visit(lhs));
                    }
                    Self::Not(inner) => {
                        work.push(RefExprCloneFrame::BuildNot);
                        work.push(RefExprCloneFrame::Visit(inner));
                    }
                    Self::And { lhs, rhs } => {
                        work.push(RefExprCloneFrame::BuildAnd);
                        work.push(RefExprCloneFrame::Visit(rhs));
                        work.push(RefExprCloneFrame::Visit(lhs));
                    }
                    Self::Or { lhs, rhs } => {
                        work.push(RefExprCloneFrame::BuildOr);
                        work.push(RefExprCloneFrame::Visit(rhs));
                        work.push(RefExprCloneFrame::Visit(lhs));
                    }
                    Self::ExtensionCall { name, args } => {
                        work.push(RefExprCloneFrame::BuildExt {
                            name: name.as_str(),
                            arg_count: args.len(),
                        });
                        for arg in args.iter().rev() {
                            work.push(RefExprCloneFrame::Visit(arg));
                        }
                    }
                },
                RefExprCloneFrame::BuildGetAttr(attr) => {
                    let target = Box::new(out.pop().unwrap_or(Self::Bool(false)));
                    out.push(Self::GetAttr {
                        target,
                        attr: attr.to_owned(),
                    });
                }
                RefExprCloneFrame::BuildHasAttr(attr) => {
                    let target = Box::new(out.pop().unwrap_or(Self::Bool(false)));
                    out.push(Self::HasAttr {
                        target,
                        attr: attr.to_owned(),
                    });
                }
                RefExprCloneFrame::BuildIn => {
                    let rhs = Box::new(out.pop().unwrap_or(Self::Bool(false)));
                    let lhs = Box::new(out.pop().unwrap_or(Self::Bool(false)));
                    out.push(Self::In { lhs, rhs });
                }
                RefExprCloneFrame::BuildEq => {
                    let rhs = Box::new(out.pop().unwrap_or(Self::Bool(false)));
                    let lhs = Box::new(out.pop().unwrap_or(Self::Bool(false)));
                    out.push(Self::Eq { lhs, rhs });
                }
                RefExprCloneFrame::BuildNot => {
                    let inner = Box::new(out.pop().unwrap_or(Self::Bool(false)));
                    out.push(Self::Not(inner));
                }
                RefExprCloneFrame::BuildAnd => {
                    let rhs = Box::new(out.pop().unwrap_or(Self::Bool(false)));
                    let lhs = Box::new(out.pop().unwrap_or(Self::Bool(false)));
                    out.push(Self::And { lhs, rhs });
                }
                RefExprCloneFrame::BuildOr => {
                    let rhs = Box::new(out.pop().unwrap_or(Self::Bool(false)));
                    let lhs = Box::new(out.pop().unwrap_or(Self::Bool(false)));
                    out.push(Self::Or { lhs, rhs });
                }
                RefExprCloneFrame::BuildExt { name, arg_count } => {
                    let start = out.len().saturating_sub(arg_count);
                    let args = out.split_off(start);
                    out.push(Self::ExtensionCall {
                        name: name.to_owned(),
                        args,
                    });
                }
            }
        }
        out.pop().unwrap_or(Self::Bool(false))
    }
}

impl PartialEq for RefExpr {
    fn eq(&self, other: &Self) -> bool {
        let mut stack: Vec<(&Self, &Self)> = vec![(self, other)];
        while let Some((lhs, rhs)) = stack.pop() {
            match (lhs, rhs) {
                (Self::Bool(a), Self::Bool(b)) if a == b => {}
                (Self::Int(a), Self::Int(b)) if a == b => {}
                (Self::String(a), Self::String(b)) if a == b => {}
                (Self::Entity(a), Self::Entity(b)) if a == b => {}
                (Self::Principal, Self::Principal)
                | (Self::Action, Self::Action)
                | (Self::Resource, Self::Resource) => {}
                (Self::ContextAttr(a), Self::ContextAttr(b)) if a == b => {}
                (
                    Self::GetAttr {
                        target: t1,
                        attr: a1,
                    },
                    Self::GetAttr {
                        target: t2,
                        attr: a2,
                    },
                )
                | (
                    Self::HasAttr {
                        target: t1,
                        attr: a1,
                    },
                    Self::HasAttr {
                        target: t2,
                        attr: a2,
                    },
                ) if a1 == a2 => {
                    stack.push((t1, t2));
                }
                (Self::Not(a), Self::Not(b)) => stack.push((a, b)),
                (Self::In { lhs: l1, rhs: r1 }, Self::In { lhs: l2, rhs: r2 })
                | (Self::Eq { lhs: l1, rhs: r1 }, Self::Eq { lhs: l2, rhs: r2 })
                | (Self::And { lhs: l1, rhs: r1 }, Self::And { lhs: l2, rhs: r2 })
                | (Self::Or { lhs: l1, rhs: r1 }, Self::Or { lhs: l2, rhs: r2 }) => {
                    stack.push((r1, r2));
                    stack.push((l1, l2));
                }
                (
                    Self::ExtensionCall { name: n1, args: a1 },
                    Self::ExtensionCall { name: n2, args: a2 },
                ) if n1 == n2 && a1.len() == a2.len() => {
                    for (x, y) in a1.iter().zip(a2.iter()).rev() {
                        stack.push((x, y));
                    }
                }
                _ => return false,
            }
        }
        true
    }
}

impl Eq for RefExpr {}

impl Drop for RefExpr {
    fn drop(&mut self) {
        let mut stack: Vec<Self> = Vec::new();
        let push_children = |node: &mut Self, work: &mut Vec<Self>| match node {
            Self::GetAttr { target, .. } | Self::HasAttr { target, .. } => {
                let child = std::mem::replace(target.as_mut(), Self::Bool(false));
                work.push(child);
            }
            Self::In { lhs, rhs }
            | Self::Eq { lhs, rhs }
            | Self::And { lhs, rhs }
            | Self::Or { lhs, rhs } => {
                let l = std::mem::replace(lhs.as_mut(), Self::Bool(false));
                let r = std::mem::replace(rhs.as_mut(), Self::Bool(false));
                work.push(l);
                work.push(r);
            }
            Self::Not(inner) => {
                let child = std::mem::replace(inner.as_mut(), Self::Bool(false));
                work.push(child);
            }
            Self::ExtensionCall { args, .. } => {
                work.extend(std::mem::take(args));
            }
            Self::Bool(_)
            | Self::Int(_)
            | Self::String(_)
            | Self::Entity(_)
            | Self::Principal
            | Self::Action
            | Self::Resource
            | Self::ContextAttr(_) => {}
        };
        push_children(self, &mut stack);
        while let Some(mut node) = stack.pop() {
            push_children(&mut node, &mut stack);
        }
    }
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

/// Reference expected freshness revision digests (raw 32-byte arrays).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefSnapshotRevisions {
    /// Expected policy-set digest.
    pub expected_policy_digest: [u8; 32],
    /// Expected schema digest.
    pub expected_schema_digest: [u8; 32],
}

/// Externally derived actual policy-set and schema snapshot digests passed to [`evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefDerivedDigests {
    /// Actual derived policy-set digest, or `None` when canonicalization/hashing exceeded bounds.
    pub actual_policy_digest: Option<[u8; 32]>,
    /// Actual derived schema digest, or `None` when canonicalization/hashing exceeded bounds.
    pub actual_schema_digest: Option<[u8; 32]>,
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

fn find_unique_entity_tenant(entities: &[RefEntityRecord], uid: &RefEntityUid) -> String {
    let mut found: Option<&str> = None;
    for entity in entities {
        if entity.uid == *uid {
            match found {
                None => found = Some(entity.tenant.as_str()),
                Some(prev) if prev == entity.tenant => {}
                Some(_) => return REF_NIL_TENANT_UUID.to_owned(),
            }
        }
    }
    found.unwrap_or(REF_NIL_TENANT_UUID).to_owned()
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

fn check_extensions_and_measure(policies: &[RefPolicy]) -> Result<(usize, usize), RefDenyReason> {
    let mut total_nodes = 0usize;
    let mut max_depth = 0usize;
    for pol in policies {
        if let Some(cond) = &pol.condition {
            let (n, d) = measure_expr_iterative(cond)?;
            total_nodes = total_nodes.saturating_add(n);
            max_depth = max_depth.max(d);
        }
    }
    Ok((total_nodes, max_depth))
}

fn check_admissibility(
    input: &RefAuthzInput,
    canonical_input_bytes: Option<usize>,
    derived_digests: RefDerivedDigests,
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

    // (c) Stale snapshot revisions verified against externally derived actual digests.
    match derived_digests.actual_schema_digest {
        Some(actual) if actual != input.revisions.expected_schema_digest => {
            return Err(RefDenyReason::StaleSnapshot);
        }
        None => {
            let _ = check_extensions_and_measure(&input.policies)?;
            return Err(RefDenyReason::BudgetExhausted);
        }
        Some(_) => {}
    }
    match derived_digests.actual_policy_digest {
        Some(actual) if actual != input.revisions.expected_policy_digest => {
            return Err(RefDenyReason::StaleSnapshot);
        }
        None => {
            let _ = check_extensions_and_measure(&input.policies)?;
            return Err(RefDenyReason::BudgetExhausted);
        }
        Some(_) => {}
    }

    // (d) Unsupported language features (before budget checks).
    let (total_nodes, max_depth) = check_extensions_and_measure(&input.policies)?;

    // (e) Budget checks clamped across all five hard ceilings.
    let eff_bytes = input.budget.max_input_bytes.min(REF_HARD_MAX_INPUT_BYTES);
    let eff_policies = input.budget.max_policies.min(REF_HARD_MAX_POLICIES);
    let eff_entities = input.budget.max_entities.min(REF_HARD_MAX_ENTITIES);
    let eff_nodes = input.budget.max_ast_nodes.min(REF_HARD_MAX_AST_NODES);
    let eff_depth = input
        .budget
        .max_nesting_depth
        .min(REF_HARD_MAX_NESTING_DEPTH);
    let bytes_over = canonical_input_bytes.is_none_or(|len| len > eff_bytes);
    if bytes_over
        || input.policies.len() > eff_policies
        || input.entities.len() > eff_entities
        || total_nodes > eff_nodes
        || max_depth > eff_depth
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
/// and `derived_digests` passes the derived policy/schema snapshot digests so the freshness
/// and budget gates can be cross-checked without duplicating MCJ-1 serialization or SHA-256.
#[must_use]
pub fn evaluate(
    input: &RefAuthzInput,
    canonical_input_bytes: Option<usize>,
    derived_digests: RefDerivedDigests,
) -> RefDecisionRecord {
    let principal_tenant = find_unique_entity_tenant(&input.entities, &input.request.principal);
    let resource_tenant = find_unique_entity_tenant(&input.entities, &input.request.resource);
    let tenant_equal = principal_tenant == resource_tenant;

    if let Err(reason) = check_admissibility(input, canonical_input_bytes, derived_digests) {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn uid(ty: &str, id: &str) -> RefEntityUid {
        RefEntityUid {
            entity_type: ty.to_owned(),
            id: id.to_owned(),
        }
    }

    fn base_input() -> RefAuthzInput {
        let mut entity_types = BTreeMap::new();
        entity_types.insert(
            "User".to_owned(),
            RefEntitySchema {
                attrs: BTreeMap::from([("active".to_owned(), RefAttrType::Bool)]),
                allowed_parent_types: BTreeSet::new(),
            },
        );
        entity_types.insert(
            "Plan".to_owned(),
            RefEntitySchema {
                attrs: BTreeMap::new(),
                allowed_parent_types: BTreeSet::new(),
            },
        );
        let mut actions = BTreeMap::new();
        actions.insert(
            "validate".to_owned(),
            RefActionSchema {
                principal_types: BTreeSet::from(["User".to_owned()]),
                resource_types: BTreeSet::from(["Plan".to_owned()]),
                required_context: BTreeMap::from([("mfa".to_owned(), RefAttrType::Bool)]),
                optional_context: BTreeMap::new(),
            },
        );
        RefAuthzInput {
            schema: RefSchema {
                entity_types,
                actions,
            },
            entities: vec![
                RefEntityRecord {
                    uid: uid("User", "alice"),
                    tenant: "0193a8b2-7c4d-7e01-8a9b-0123456789ab".to_owned(),
                    parents: BTreeSet::new(),
                    attrs: BTreeMap::from([("active".to_owned(), RefValue::Bool(true))]),
                },
                RefEntityRecord {
                    uid: uid("Plan", "p1"),
                    tenant: "0193a8b2-7c4d-7e01-8a9b-0123456789ab".to_owned(),
                    parents: BTreeSet::new(),
                    attrs: BTreeMap::new(),
                },
            ],
            policies: vec![RefPolicy {
                id: "p-allow".to_owned(),
                effect: RefPolicyEffect::Permit,
                principal: RefScopeConstraint::Any,
                action: RefScopeConstraint::Equals(uid("Action", "validate")),
                resource: RefScopeConstraint::Any,
                condition: Some(RefExpr::ContextAttr("mfa".to_owned())),
            }],
            request: RefRequest {
                principal: uid("User", "alice"),
                action: uid("Action", "validate"),
                resource: uid("Plan", "p1"),
                context: BTreeMap::from([("mfa".to_owned(), RefValue::Bool(true))]),
            },
            revisions: RefSnapshotRevisions {
                expected_policy_digest: [0x11; 32],
                expected_schema_digest: [0x22; 32],
            },
            budget: RefBudget {
                max_input_bytes: REF_HARD_MAX_INPUT_BYTES,
                max_policies: REF_HARD_MAX_POLICIES,
                max_entities: REF_HARD_MAX_ENTITIES,
                max_ast_nodes: REF_HARD_MAX_AST_NODES,
                max_nesting_depth: REF_HARD_MAX_NESTING_DEPTH,
            },
        }
    }

    fn matching_digests() -> RefDerivedDigests {
        RefDerivedDigests {
            actual_policy_digest: Some([0x11; 32]),
            actual_schema_digest: Some([0x22; 32]),
        }
    }

    #[test]
    fn ref_expr_clone_eq_and_iterative_drop_cover_all_variants_and_deep_trees() {
        let variants = [
            RefExpr::Bool(false),
            RefExpr::Bool(true),
            RefExpr::Int(1),
            RefExpr::Int(2),
            RefExpr::String("a".to_owned()),
            RefExpr::String("b".to_owned()),
            RefExpr::Entity(uid("User", "a")),
            RefExpr::Entity(uid("User", "b")),
            RefExpr::Principal,
            RefExpr::Action,
            RefExpr::Resource,
            RefExpr::ContextAttr("a".to_owned()),
            RefExpr::ContextAttr("b".to_owned()),
            RefExpr::GetAttr {
                target: Box::new(RefExpr::Principal),
                attr: "a".to_owned(),
            },
            RefExpr::GetAttr {
                target: Box::new(RefExpr::Resource),
                attr: "a".to_owned(),
            },
            RefExpr::GetAttr {
                target: Box::new(RefExpr::Principal),
                attr: "b".to_owned(),
            },
            RefExpr::HasAttr {
                target: Box::new(RefExpr::Principal),
                attr: "a".to_owned(),
            },
            RefExpr::HasAttr {
                target: Box::new(RefExpr::Resource),
                attr: "a".to_owned(),
            },
            RefExpr::HasAttr {
                target: Box::new(RefExpr::Principal),
                attr: "b".to_owned(),
            },
            RefExpr::In {
                lhs: Box::new(RefExpr::Principal),
                rhs: Box::new(RefExpr::Action),
            },
            RefExpr::In {
                lhs: Box::new(RefExpr::Principal),
                rhs: Box::new(RefExpr::Resource),
            },
            RefExpr::In {
                lhs: Box::new(RefExpr::Resource),
                rhs: Box::new(RefExpr::Action),
            },
            RefExpr::Eq {
                lhs: Box::new(RefExpr::Bool(false)),
                rhs: Box::new(RefExpr::Bool(true)),
            },
            RefExpr::Eq {
                lhs: Box::new(RefExpr::Bool(true)),
                rhs: Box::new(RefExpr::Bool(false)),
            },
            RefExpr::Not(Box::new(RefExpr::Bool(false))),
            RefExpr::Not(Box::new(RefExpr::Bool(true))),
            RefExpr::And {
                lhs: Box::new(RefExpr::Bool(false)),
                rhs: Box::new(RefExpr::Bool(true)),
            },
            RefExpr::And {
                lhs: Box::new(RefExpr::Bool(true)),
                rhs: Box::new(RefExpr::Bool(false)),
            },
            RefExpr::Or {
                lhs: Box::new(RefExpr::Bool(false)),
                rhs: Box::new(RefExpr::Bool(true)),
            },
            RefExpr::Or {
                lhs: Box::new(RefExpr::Bool(true)),
                rhs: Box::new(RefExpr::Bool(false)),
            },
            RefExpr::ExtensionCall {
                name: "ext_a".to_owned(),
                args: vec![RefExpr::Bool(false)],
            },
            RefExpr::ExtensionCall {
                name: "ext_a".to_owned(),
                args: vec![RefExpr::Bool(true)],
            },
            RefExpr::ExtensionCall {
                name: "ext_a".to_owned(),
                args: vec![RefExpr::Bool(false), RefExpr::Bool(true)],
            },
            RefExpr::ExtensionCall {
                name: "ext_b".to_owned(),
                args: vec![RefExpr::Bool(false)],
            },
        ];
        for (i, a) in variants.iter().enumerate() {
            assert_eq!(a, &a.clone(), "clone mismatch at {i}");
            for (j, b) in variants.iter().enumerate() {
                assert_eq!(a == b, i == j, "eq mismatch at ({i}, {j})");
            }
        }

        // Deep tree exercises iterative clone, eq, measure, and drop without stack overflow.
        let mut deep_a = RefExpr::Bool(true);
        let mut deep_b = RefExpr::Bool(false);
        for _ in 0..20_000 {
            deep_a = RefExpr::Not(Box::new(deep_a));
            deep_b = RefExpr::Not(Box::new(deep_b));
        }
        let cloned = deep_a.clone();
        assert_eq!(cloned, deep_a);
        assert_ne!(cloned, deep_b);
        assert_eq!(measure_expr_iterative(&deep_a), Ok((20_001, 20_001)));
    }

    #[test]
    fn unique_tenant_measurement_freshness_and_budget_boundaries() {
        let base = base_input();
        let ok = evaluate(&base, Some(REF_HARD_MAX_INPUT_BYTES), matching_digests());
        assert_eq!(ok.decision, RefDecision::Allow);
        assert_eq!(ok.principal_tenant, "0193a8b2-7c4d-7e01-8a9b-0123456789ab");

        // Duplicate same-tenant preserves tenant; conflicting tenant returns nil sentinel; missing returns nil sentinel.
        let mut dup_same = base.clone();
        dup_same.entities.push(dup_same.entities[0].clone());
        let r_same = evaluate(&dup_same, Some(100), matching_digests());
        assert_eq!(r_same.deny_reason, Some(RefDenyReason::Validation));
        assert_eq!(r_same.principal_tenant, dup_same.entities[0].tenant);

        let mut dup_conflict = base.clone();
        let mut conflict = dup_conflict.entities[0].clone();
        conflict.tenant = "0193a8b2-7c4d-7e01-8a9b-0123456789ac".to_owned();
        dup_conflict.entities.push(conflict);
        let r_conflict = evaluate(&dup_conflict, Some(100), matching_digests());
        assert_eq!(r_conflict.deny_reason, Some(RefDenyReason::Validation));
        assert_eq!(r_conflict.principal_tenant, REF_NIL_TENANT_UUID);
        assert_eq!(
            find_unique_entity_tenant(&base.entities, &uid("User", "missing")),
            REF_NIL_TENANT_UUID
        );

        // Freshness mismatch and None digest ordering (extensions still take precedence over budget).
        let stale_schema = evaluate(
            &base,
            Some(100),
            RefDerivedDigests {
                actual_schema_digest: Some([0x99; 32]),
                actual_policy_digest: Some([0x11; 32]),
            },
        );
        assert_eq!(stale_schema.deny_reason, Some(RefDenyReason::StaleSnapshot));
        let stale_policy = evaluate(
            &base,
            Some(100),
            RefDerivedDigests {
                actual_schema_digest: Some([0x22; 32]),
                actual_policy_digest: Some([0x99; 32]),
            },
        );
        assert_eq!(stale_policy.deny_reason, Some(RefDenyReason::StaleSnapshot));
        let none_schema = evaluate(
            &base,
            Some(100),
            RefDerivedDigests {
                actual_schema_digest: None,
                actual_policy_digest: Some([0x11; 32]),
            },
        );
        assert_eq!(
            none_schema.deny_reason,
            Some(RefDenyReason::BudgetExhausted)
        );
        let none_policy = evaluate(
            &base,
            Some(100),
            RefDerivedDigests {
                actual_schema_digest: Some([0x22; 32]),
                actual_policy_digest: None,
            },
        );
        assert_eq!(
            none_policy.deny_reason,
            Some(RefDenyReason::BudgetExhausted)
        );

        let mut with_ext = base.clone();
        with_ext.policies[0].condition = Some(RefExpr::ExtensionCall {
            name: "ip".to_owned(),
            args: vec![],
        });
        assert_eq!(
            evaluate(
                &with_ext,
                Some(100),
                RefDerivedDigests {
                    actual_schema_digest: None,
                    actual_policy_digest: Some([0x11; 32]),
                }
            )
            .deny_reason,
            Some(RefDenyReason::UnsupportedLanguageFeature)
        );
        assert_eq!(
            evaluate(
                &with_ext,
                Some(100),
                RefDerivedDigests {
                    actual_schema_digest: Some([0x22; 32]),
                    actual_policy_digest: None,
                }
            )
            .deny_reason,
            Some(RefDenyReason::UnsupportedLanguageFeature)
        );

        // Exact budget boundaries + hard-cap clamping (bytes, policies, entities, nodes, depth).
        let mut clamped = base.clone();
        clamped.budget = RefBudget {
            max_input_bytes: usize::MAX,
            max_policies: usize::MAX,
            max_entities: usize::MAX,
            max_ast_nodes: usize::MAX,
            max_nesting_depth: usize::MAX,
        };
        assert_eq!(
            evaluate(&clamped, Some(REF_HARD_MAX_INPUT_BYTES), matching_digests()).decision,
            RefDecision::Allow
        );
        assert_eq!(
            evaluate(
                &clamped,
                Some(REF_HARD_MAX_INPUT_BYTES + 1),
                matching_digests()
            )
            .deny_reason,
            Some(RefDenyReason::BudgetExhausted)
        );
        assert_eq!(
            evaluate(&clamped, None, matching_digests()).deny_reason,
            Some(RefDenyReason::BudgetExhausted)
        );

        // Exact policy/entity/node/depth boundaries (both equal -> Allow and +1 -> BudgetExhausted).
        let mut exact = base.clone();
        exact.policies[0].condition = Some(RefExpr::And {
            lhs: Box::new(RefExpr::GetAttr {
                target: Box::new(RefExpr::Principal),
                attr: "active".to_owned(),
            }),
            rhs: Box::new(RefExpr::HasAttr {
                target: Box::new(RefExpr::Principal),
                attr: "active".to_owned(),
            }),
        });
        // Node count: And(1) + GetAttr(1) + Principal(1) + HasAttr(1) + Principal(1) = 5; depth = 3.
        assert_eq!(check_extensions_and_measure(&exact.policies), Ok((5, 3)));
        exact.budget = RefBudget {
            max_input_bytes: 100,
            max_policies: 1,
            max_entities: 2,
            max_ast_nodes: 5,
            max_nesting_depth: 3,
        };
        assert_eq!(
            evaluate(&exact, Some(100), matching_digests()).decision,
            RefDecision::Allow
        );

        let mut over_pol = exact.clone();
        over_pol.budget.max_policies = 0;
        assert_eq!(
            evaluate(&over_pol, Some(100), matching_digests()).deny_reason,
            Some(RefDenyReason::BudgetExhausted)
        );

        let mut over_ent = exact.clone();
        over_ent.budget.max_entities = 1;
        assert_eq!(
            evaluate(&over_ent, Some(100), matching_digests()).deny_reason,
            Some(RefDenyReason::BudgetExhausted)
        );

        let mut over_nodes = exact.clone();
        over_nodes.budget.max_ast_nodes = 4;
        assert_eq!(
            evaluate(&over_nodes, Some(100), matching_digests()).deny_reason,
            Some(RefDenyReason::BudgetExhausted)
        );

        let mut over_depth = exact.clone();
        over_depth.budget.max_nesting_depth = 2;
        assert_eq!(
            evaluate(&over_depth, Some(100), matching_digests()).deny_reason,
            Some(RefDenyReason::BudgetExhausted)
        );

        // Hard caps on policies, entities, nodes, and depth cannot be bypassed by oversized budget.
        let mut hard_pol = clamped.clone();
        hard_pol.policies = (0..=REF_HARD_MAX_POLICIES)
            .map(|i| RefPolicy {
                id: format!("p-{i}"),
                effect: RefPolicyEffect::Permit,
                principal: RefScopeConstraint::Any,
                action: RefScopeConstraint::Any,
                resource: RefScopeConstraint::Any,
                condition: None,
            })
            .collect();
        assert_eq!(
            evaluate(&hard_pol, Some(100), matching_digests()).deny_reason,
            Some(RefDenyReason::BudgetExhausted)
        );

        let mut hard_ent = clamped.clone();
        for i in 0..REF_HARD_MAX_ENTITIES {
            hard_ent.entities.push(RefEntityRecord {
                uid: uid("Plan", &format!("extra-{i}")),
                tenant: "0193a8b2-7c4d-7e01-8a9b-0123456789ab".to_owned(),
                parents: BTreeSet::new(),
                attrs: BTreeMap::new(),
            });
        }
        assert_eq!(
            evaluate(&hard_ent, Some(100), matching_digests()).deny_reason,
            Some(RefDenyReason::BudgetExhausted)
        );

        let mut hard_depth = clamped.clone();
        let mut chain = RefExpr::Bool(true);
        for _ in 0..REF_HARD_MAX_NESTING_DEPTH {
            chain = RefExpr::Not(Box::new(chain));
        }
        hard_depth.policies[0].condition = Some(chain);
        assert_eq!(
            evaluate(&hard_depth, Some(100), matching_digests()).deny_reason,
            Some(RefDenyReason::BudgetExhausted)
        );

        let mut hard_nodes = clamped;
        // Keep depth <= 60 while exceeding 2048 nodes via a balanced binary tree (depth 12, nodes 4095).
        let mut balanced = RefExpr::Bool(true);
        for _ in 0..11 {
            balanced = RefExpr::And {
                lhs: Box::new(balanced.clone()),
                rhs: Box::new(balanced),
            };
        }
        hard_nodes.policies[0].condition = Some(balanced);
        assert_eq!(
            evaluate(&hard_nodes, Some(100), matching_digests()).deny_reason,
            Some(RefDenyReason::BudgetExhausted)
        );

        // Measure all binary operators to cover measure_expr_iterative branches.
        let all_ops = RefExpr::Or {
            lhs: Box::new(RefExpr::Eq {
                lhs: Box::new(RefExpr::In {
                    lhs: Box::new(RefExpr::Principal),
                    rhs: Box::new(RefExpr::Resource),
                }),
                rhs: Box::new(RefExpr::Bool(true)),
            }),
            rhs: Box::new(RefExpr::Not(Box::new(RefExpr::Bool(false)))),
        };
        assert_eq!(measure_expr_iterative(&all_ops), Ok((8, 4)));
        assert_eq!(REF_HARD_MAX_INPUT_BYTES, 262_144);
    }
}

//! Typed authorization policy, schema, entity, request, budget, and MCJ-1 JSON codec models.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::TenantId;
use munio_contracts::mcj1::{self, JsonValue, Mcj1Error};

/// Default ceiling for canonical MCJ-1 authorization input bytes (256 KiB).
pub const DEFAULT_MAX_INPUT_BYTES: usize = 256 * 1024;

/// Default ceiling for policies per authorization snapshot.
pub const DEFAULT_MAX_POLICIES: usize = 128;

/// Default ceiling for entities per authorization snapshot.
pub const DEFAULT_MAX_ENTITIES: usize = 512;

/// Default ceiling for cumulative expression AST nodes across all policies.
pub const DEFAULT_MAX_AST_NODES: usize = 2048;

/// Default ceiling for expression AST nesting depth.
pub const DEFAULT_MAX_NESTING_DEPTH: usize = 16;

/// Absolute hard cap on canonical MCJ-1 authorization input bytes (256 KiB).
pub const HARD_MAX_INPUT_BYTES: usize = DEFAULT_MAX_INPUT_BYTES;

/// Absolute hard cap on policies per authorization snapshot.
pub const HARD_MAX_POLICIES: usize = DEFAULT_MAX_POLICIES;

/// Absolute hard cap on entities per authorization snapshot.
pub const HARD_MAX_ENTITIES: usize = DEFAULT_MAX_ENTITIES;

/// Absolute hard cap on cumulative expression AST nodes across all policies.
pub const HARD_MAX_AST_NODES: usize = DEFAULT_MAX_AST_NODES;

/// Absolute hard cap on expression AST nesting depth (`MCJ1_MAX_DEPTH - 4`) so every admitted
/// authorization snapshot fits within canonical MCJ-1 JSON nesting bounds (`64`) including the
/// outer snapshot/policy envelope and leaf entity objects.
pub const HARD_MAX_NESTING_DEPTH: usize = 60;

/// Resource ceilings enforced during pre-evaluation admissibility checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvalBudget {
    /// Maximum canonical MCJ-1 input length in bytes (clamped at [`HARD_MAX_INPUT_BYTES`]).
    pub max_input_bytes: usize,
    /// Maximum number of policies in a snapshot (clamped at [`HARD_MAX_POLICIES`]).
    pub max_policies: usize,
    /// Maximum number of entity records in a snapshot (clamped at [`HARD_MAX_ENTITIES`]).
    pub max_entities: usize,
    /// Maximum cumulative AST nodes across all policy conditions (clamped at [`HARD_MAX_AST_NODES`]).
    pub max_ast_nodes: usize,
    /// Maximum nesting depth of any policy condition AST (clamped at [`HARD_MAX_NESTING_DEPTH`]).
    pub max_nesting_depth: usize,
}

impl EvalBudget {
    /// Return a copy of this budget with all five dimensions clamped to their `HARD_MAX_*` caps.
    #[must_use]
    pub fn clamped(self) -> Self {
        Self {
            max_input_bytes: self.max_input_bytes.min(HARD_MAX_INPUT_BYTES),
            max_policies: self.max_policies.min(HARD_MAX_POLICIES),
            max_entities: self.max_entities.min(HARD_MAX_ENTITIES),
            max_ast_nodes: self.max_ast_nodes.min(HARD_MAX_AST_NODES),
            max_nesting_depth: self.max_nesting_depth.min(HARD_MAX_NESTING_DEPTH),
        }
    }
}

impl Default for EvalBudget {
    fn default() -> Self {
        Self {
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_policies: DEFAULT_MAX_POLICIES,
            max_entities: DEFAULT_MAX_ENTITIES,
            max_ast_nodes: DEFAULT_MAX_AST_NODES,
            max_nesting_depth: DEFAULT_MAX_NESTING_DEPTH,
        }
    }
}

/// Unique entity reference (`type::id`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntityUid {
    /// Entity type name (for example `User`, `Group`, `Action`, `Plan`).
    pub entity_type: String,
    /// Entity identifier within `entity_type`.
    pub id: String,
}

impl EntityUid {
    /// Construct a new [`EntityUid`].
    #[must_use]
    pub fn new(entity_type: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            entity_type: entity_type.into(),
            id: id.into(),
        }
    }
}

/// Admitted static attribute types for entities and request context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttrType {
    /// Boolean scalar.
    Bool,
    /// 53-bit MCJ-1 safe signed integer.
    Int,
    /// UTF-8 string.
    String,
    /// Reference to an entity of the named entity type.
    EntityRef(String),
}

/// Typed runtime value for entity attributes, request context, and expression evaluation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Value {
    /// Boolean scalar.
    Bool(bool),
    /// Signed integer scalar.
    Int(i64),
    /// UTF-8 string scalar.
    String(String),
    /// Entity UID value.
    Entity(EntityUid),
}

impl Value {
    /// Return `true` iff this value matches the expected static [`AttrType`].
    #[must_use]
    pub fn matches_type(&self, expected: &AttrType) -> bool {
        match (self, expected) {
            (Self::Bool(_), AttrType::Bool)
            | (Self::Int(_), AttrType::Int)
            | (Self::String(_), AttrType::String) => true,
            (Self::Entity(uid), AttrType::EntityRef(expected_type)) => {
                uid.entity_type == *expected_type
            }
            _ => false,
        }
    }
}

/// Declared schema for a single entity type.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EntitySchema {
    /// Declared attribute names and their static types.
    pub attrs: BTreeMap<String, AttrType>,
    /// Entity types that may appear as direct parents of this entity type.
    pub allowed_parent_types: BTreeSet<String>,
}

/// Declared schema for a single action identifier (`Action::<id>`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ActionSchema {
    /// Permitted principal entity types.
    pub principal_types: BTreeSet<String>,
    /// Permitted resource entity types.
    pub resource_types: BTreeSet<String>,
    /// Context attributes that must be present on every request for this action.
    pub required_context: BTreeMap<String, AttrType>,
    /// Context attributes that may optionally appear on a request for this action.
    pub optional_context: BTreeMap<String, AttrType>,
}

/// Complete authorization schema for entities and actions.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuthzSchema {
    /// Map from entity type name to its schema definition.
    pub entity_types: BTreeMap<String, EntitySchema>,
    /// Map from action ID (`Action::<id>`) to its schema definition.
    pub actions: BTreeMap<String, ActionSchema>,
}

/// Concrete entity snapshot in the authorization entity store.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct EntityRecord {
    /// Unique identifier of this entity.
    pub uid: EntityUid,
    /// Owning tenant identifier.
    pub tenant: TenantId,
    /// Direct parent entities in the hierarchy graph.
    pub parents: BTreeSet<EntityUid>,
    /// Entity attribute map.
    pub attrs: BTreeMap<String, Value>,
}

/// Policy effect (`permit` or `forbid`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PolicyEffect {
    /// Grants access when matched (unless overridden by a `forbid` or diagnostic).
    Permit,
    /// Denies access unconditionally when matched.
    Forbid,
}

/// Scope head constraint on `principal`, `action`, or `resource`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ScopeConstraint {
    /// Matches any value in the scope slot.
    Any,
    /// Matches only the exact [`EntityUid`].
    Equals(EntityUid),
    /// Matches any entity equal to or transitively descending from the [`EntityUid`].
    In(EntityUid),
}

/// Policy condition expression AST.
#[derive(Debug)]
pub enum Expr {
    /// Boolean literal.
    Bool(bool),
    /// Signed integer literal.
    Int(i64),
    /// UTF-8 string literal.
    String(String),
    /// Entity UID literal.
    Entity(EntityUid),
    /// Request principal variable.
    Principal,
    /// Request action variable.
    Action,
    /// Request resource variable.
    Resource,
    /// Request context attribute lookup (`context.<attr>`).
    ContextAttr(String),
    /// Entity attribute lookup (`<target>.<attr>`).
    GetAttr {
        /// Target expression evaluating to an entity.
        target: Box<Expr>,
        /// Attribute name to look up.
        attr: String,
    },
    /// Entity attribute presence test (`<target> has <attr>`).
    HasAttr {
        /// Target expression evaluating to an entity.
        target: Box<Expr>,
        /// Attribute name to check.
        attr: String,
    },
    /// Reflexive-transitive hierarchy membership (`<lhs> in <rhs>`).
    In {
        /// Candidate descendant entity expression.
        lhs: Box<Expr>,
        /// Candidate ancestor entity expression.
        rhs: Box<Expr>,
    },
    /// Equality test (`<lhs> == <rhs>`). Cross-type equality evaluates to `false`.
    Eq {
        /// Left-hand operand.
        lhs: Box<Expr>,
        /// Right-hand operand.
        rhs: Box<Expr>,
    },
    /// Logical negation (`!<expr>`).
    Not(Box<Expr>),
    /// Short-circuiting logical conjunction (`<lhs> && <rhs>`).
    And {
        /// Left-hand boolean operand.
        lhs: Box<Expr>,
        /// Right-hand boolean operand (not evaluated if `lhs` is `false`).
        rhs: Box<Expr>,
    },
    /// Short-circuiting logical disjunction (`<lhs> || <rhs>`).
    Or {
        /// Left-hand boolean operand.
        lhs: Box<Expr>,
        /// Right-hand boolean operand (not evaluated if `lhs` is `true`).
        rhs: Box<Expr>,
    },
    /// Extension function call (for example `ip`, `decimal`, `datetime`), refused by admissibility.
    ExtensionCall {
        /// Extension function name.
        name: String,
        /// Extension function argument expressions.
        args: Vec<Expr>,
    },
}

impl Expr {
    const fn discriminant(&self) -> u8 {
        match self {
            Self::Bool(_) => 0,
            Self::Int(_) => 1,
            Self::String(_) => 2,
            Self::Entity(_) => 3,
            Self::Principal => 4,
            Self::Action => 5,
            Self::Resource => 6,
            Self::ContextAttr(_) => 7,
            Self::GetAttr { .. } => 8,
            Self::HasAttr { .. } => 9,
            Self::In { .. } => 10,
            Self::Eq { .. } => 11,
            Self::Not(_) => 12,
            Self::And { .. } => 13,
            Self::Or { .. } => 14,
            Self::ExtensionCall { .. } => 15,
        }
    }
}

enum ExprCloneFrame<'a> {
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

impl Clone for Expr {
    fn clone(&self) -> Self {
        let mut work: Vec<ExprCloneFrame<'_>> = vec![ExprCloneFrame::Visit(self)];
        let mut out: Vec<Self> = Vec::new();
        while let Some(frame) = work.pop() {
            match frame {
                ExprCloneFrame::Visit(node) => match node {
                    Self::Bool(b) => out.push(Self::Bool(*b)),
                    Self::Int(n) => out.push(Self::Int(*n)),
                    Self::String(s) => out.push(Self::String(s.clone())),
                    Self::Entity(u) => out.push(Self::Entity(u.clone())),
                    Self::Principal => out.push(Self::Principal),
                    Self::Action => out.push(Self::Action),
                    Self::Resource => out.push(Self::Resource),
                    Self::ContextAttr(k) => out.push(Self::ContextAttr(k.clone())),
                    Self::GetAttr { target, attr } => {
                        work.push(ExprCloneFrame::BuildGetAttr(attr.as_str()));
                        work.push(ExprCloneFrame::Visit(target));
                    }
                    Self::HasAttr { target, attr } => {
                        work.push(ExprCloneFrame::BuildHasAttr(attr.as_str()));
                        work.push(ExprCloneFrame::Visit(target));
                    }
                    Self::In { lhs, rhs } => {
                        work.push(ExprCloneFrame::BuildIn);
                        work.push(ExprCloneFrame::Visit(rhs));
                        work.push(ExprCloneFrame::Visit(lhs));
                    }
                    Self::Eq { lhs, rhs } => {
                        work.push(ExprCloneFrame::BuildEq);
                        work.push(ExprCloneFrame::Visit(rhs));
                        work.push(ExprCloneFrame::Visit(lhs));
                    }
                    Self::Not(inner) => {
                        work.push(ExprCloneFrame::BuildNot);
                        work.push(ExprCloneFrame::Visit(inner));
                    }
                    Self::And { lhs, rhs } => {
                        work.push(ExprCloneFrame::BuildAnd);
                        work.push(ExprCloneFrame::Visit(rhs));
                        work.push(ExprCloneFrame::Visit(lhs));
                    }
                    Self::Or { lhs, rhs } => {
                        work.push(ExprCloneFrame::BuildOr);
                        work.push(ExprCloneFrame::Visit(rhs));
                        work.push(ExprCloneFrame::Visit(lhs));
                    }
                    Self::ExtensionCall { name, args } => {
                        work.push(ExprCloneFrame::BuildExt {
                            name: name.as_str(),
                            arg_count: args.len(),
                        });
                        for arg in args.iter().rev() {
                            work.push(ExprCloneFrame::Visit(arg));
                        }
                    }
                },
                ExprCloneFrame::BuildGetAttr(attr) => {
                    let target = Box::new(out.pop().unwrap_or(Self::Bool(false)));
                    out.push(Self::GetAttr {
                        target,
                        attr: attr.to_owned(),
                    });
                }
                ExprCloneFrame::BuildHasAttr(attr) => {
                    let target = Box::new(out.pop().unwrap_or(Self::Bool(false)));
                    out.push(Self::HasAttr {
                        target,
                        attr: attr.to_owned(),
                    });
                }
                ExprCloneFrame::BuildIn => {
                    let rhs = Box::new(out.pop().unwrap_or(Self::Bool(false)));
                    let lhs = Box::new(out.pop().unwrap_or(Self::Bool(false)));
                    out.push(Self::In { lhs, rhs });
                }
                ExprCloneFrame::BuildEq => {
                    let rhs = Box::new(out.pop().unwrap_or(Self::Bool(false)));
                    let lhs = Box::new(out.pop().unwrap_or(Self::Bool(false)));
                    out.push(Self::Eq { lhs, rhs });
                }
                ExprCloneFrame::BuildNot => {
                    let inner = Box::new(out.pop().unwrap_or(Self::Bool(false)));
                    out.push(Self::Not(inner));
                }
                ExprCloneFrame::BuildAnd => {
                    let rhs = Box::new(out.pop().unwrap_or(Self::Bool(false)));
                    let lhs = Box::new(out.pop().unwrap_or(Self::Bool(false)));
                    out.push(Self::And { lhs, rhs });
                }
                ExprCloneFrame::BuildOr => {
                    let rhs = Box::new(out.pop().unwrap_or(Self::Bool(false)));
                    let lhs = Box::new(out.pop().unwrap_or(Self::Bool(false)));
                    out.push(Self::Or { lhs, rhs });
                }
                ExprCloneFrame::BuildExt { name, arg_count } => {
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

impl Drop for Expr {
    fn drop(&mut self) {
        let mut stack: Vec<Self> = Vec::new();
        let drain_children = |expr: &mut Self, work: &mut Vec<Self>| match expr {
            Self::GetAttr { target, .. } | Self::HasAttr { target, .. } => {
                work.push(std::mem::replace(target.as_mut(), Self::Bool(false)));
            }
            Self::Not(inner) => {
                work.push(std::mem::replace(inner.as_mut(), Self::Bool(false)));
            }
            Self::In { lhs, rhs }
            | Self::Eq { lhs, rhs }
            | Self::And { lhs, rhs }
            | Self::Or { lhs, rhs } => {
                work.push(std::mem::replace(rhs.as_mut(), Self::Bool(false)));
                work.push(std::mem::replace(lhs.as_mut(), Self::Bool(false)));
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
        drain_children(self, &mut stack);
        while let Some(mut node) = stack.pop() {
            drain_children(&mut node, &mut stack);
        }
    }
}

impl Ord for Expr {
    fn cmp(&self, other: &Self) -> Ordering {
        let mut stack: Vec<(&Self, &Self)> = vec![(self, other)];
        while let Some((lhs, rhs)) = stack.pop() {
            let ord = lhs.discriminant().cmp(&rhs.discriminant());
            if ord != Ordering::Equal {
                return ord;
            }
            match (lhs, rhs) {
                (Self::Bool(a), Self::Bool(b)) => {
                    let c = a.cmp(b);
                    if c != Ordering::Equal {
                        return c;
                    }
                }
                (Self::Int(a), Self::Int(b)) => {
                    let c = a.cmp(b);
                    if c != Ordering::Equal {
                        return c;
                    }
                }
                (Self::String(a), Self::String(b))
                | (Self::ContextAttr(a), Self::ContextAttr(b)) => {
                    let c = a.cmp(b);
                    if c != Ordering::Equal {
                        return c;
                    }
                }
                (Self::Entity(a), Self::Entity(b)) => {
                    let c = a.cmp(b);
                    if c != Ordering::Equal {
                        return c;
                    }
                }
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
                ) => {
                    let c = a1.cmp(a2);
                    if c != Ordering::Equal {
                        return c;
                    }
                    stack.push((t1, t2));
                }
                (Self::Not(a), Self::Not(b)) => {
                    stack.push((a, b));
                }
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
                ) => {
                    let c = n1.cmp(n2).then_with(|| a1.len().cmp(&a2.len()));
                    if c != Ordering::Equal {
                        return c;
                    }
                    for (x, y) in a1.iter().zip(a2.iter()).rev() {
                        stack.push((x, y));
                    }
                }
                _ => {}
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for Expr {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Expr {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Expr {}

/// Single authorization policy statement.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Policy {
    /// Stable unique policy identifier.
    pub id: String,
    /// Policy effect (`permit` or `forbid`).
    pub effect: PolicyEffect,
    /// Principal scope constraint.
    pub principal: ScopeConstraint,
    /// Action scope constraint.
    pub action: ScopeConstraint,
    /// Resource scope constraint.
    pub resource: ScopeConstraint,
    /// Optional `when` condition expression.
    pub condition: Option<Expr>,
}

/// Expected policy-set and schema snapshot digests against which the evaluator verifies
/// the actual canonical policy-set and schema digests derived from the input snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotRevisions {
    /// Policy-set digest expected by the trusted snapshot table (domain-separated SHA-256).
    pub expected_policy_digest: Sha256Digest,
    /// Schema digest expected by the trusted snapshot table (domain-separated SHA-256).
    pub expected_schema_digest: Sha256Digest,
}

/// Concrete authorization request tuple and context attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthzRequest {
    /// Acting principal entity UID.
    pub principal: EntityUid,
    /// Requested action entity UID (`Action::<id>`).
    pub action: EntityUid,
    /// Target resource entity UID.
    pub resource: EntityUid,
    /// Request context attributes.
    pub context: BTreeMap<String, Value>,
}

/// Complete, self-contained authorization evaluation input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthzInput {
    /// Schema governing entities, actions, and context.
    pub schema: AuthzSchema,
    /// Ordered policy list evaluated over the request.
    pub policies: Vec<Policy>,
    /// Entity store snapshot.
    pub entities: Vec<EntityRecord>,
    /// Request to authorize.
    pub request: AuthzRequest,
    /// Snapshot freshness revision digests.
    pub revisions: SnapshotRevisions,
    /// Evaluation resource budget.
    pub budget: EvalBudget,
}

/// Error returned when decoding an [`AuthzInput`] from MCJ-1 JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthzCodecError {
    /// Underlying MCJ-1 parse or canonicalization error.
    Mcj1(Mcj1Error),
    /// Missing required field on an object.
    MissingField(&'static str),
    /// Unexpected unknown field on a closed-schema object.
    UnknownField(String),
    /// Field had an unexpected JSON type or invalid domain value.
    InvalidField(&'static str),
}

impl fmt::Display for AuthzCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mcj1(err) => write!(f, "authz codec: {err}"),
            Self::MissingField(field) => write!(f, "authz codec: missing field `{field}`"),
            Self::UnknownField(field) => write!(f, "authz codec: unknown field `{field}`"),
            Self::InvalidField(field) => write!(f, "authz codec: invalid value for `{field}`"),
        }
    }
}

impl std::error::Error for AuthzCodecError {}

impl From<Mcj1Error> for AuthzCodecError {
    fn from(value: Mcj1Error) -> Self {
        Self::Mcj1(value)
    }
}

fn usize_to_json(val: usize) -> Result<JsonValue, Mcj1Error> {
    let n = i64::try_from(val).map_err(|_| Mcj1Error::IntegerOutOfRange)?;
    if n > mcj1::MCJ1_MAX_SAFE_INT {
        return Err(Mcj1Error::IntegerOutOfRange);
    }
    Ok(JsonValue::Int(n))
}

fn json_to_usize(val: &JsonValue, field: &'static str) -> Result<usize, AuthzCodecError> {
    let JsonValue::Int(n) = val else {
        return Err(AuthzCodecError::InvalidField(field));
    };
    usize::try_from(*n).map_err(|_| AuthzCodecError::InvalidField(field))
}

fn req_obj<'a>(
    val: &'a JsonValue,
    field: &'static str,
) -> Result<&'a BTreeMap<String, JsonValue>, AuthzCodecError> {
    match val {
        JsonValue::Object(map) => Ok(map),
        _ => Err(AuthzCodecError::InvalidField(field)),
    }
}

fn req_field<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    field: &'static str,
) -> Result<&'a JsonValue, AuthzCodecError> {
    map.get(field).ok_or(AuthzCodecError::MissingField(field))
}

fn req_str<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    field: &'static str,
) -> Result<&'a str, AuthzCodecError> {
    match req_field(map, field)? {
        JsonValue::String(s) => Ok(s.as_str()),
        _ => Err(AuthzCodecError::InvalidField(field)),
    }
}

fn req_arr<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    field: &'static str,
) -> Result<&'a [JsonValue], AuthzCodecError> {
    match req_field(map, field)? {
        JsonValue::Array(items) => Ok(items.as_slice()),
        _ => Err(AuthzCodecError::InvalidField(field)),
    }
}

fn reject_unknown_keys(
    map: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
) -> Result<(), AuthzCodecError> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(AuthzCodecError::UnknownField(key.clone()));
        }
    }
    Ok(())
}

fn parse_string_set(
    map: &BTreeMap<String, JsonValue>,
    field: &'static str,
) -> Result<BTreeSet<String>, AuthzCodecError> {
    let items = req_arr(map, field)?;
    let mut set = BTreeSet::new();
    for item in items {
        let JsonValue::String(s) = item else {
            return Err(AuthzCodecError::InvalidField(field));
        };
        if !set.insert(s.clone()) {
            return Err(AuthzCodecError::InvalidField(field));
        }
    }
    Ok(set)
}

fn encode_string_set(set: &BTreeSet<String>) -> JsonValue {
    JsonValue::Array(set.iter().cloned().map(JsonValue::String).collect())
}

impl EntityUid {
    /// Encode to canonical JSON object.
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        obj.insert("id".to_owned(), JsonValue::String(self.id.clone()));
        obj.insert(
            "type".to_owned(),
            JsonValue::String(self.entity_type.clone()),
        );
        JsonValue::Object(obj)
    }

    fn from_json_value(val: &JsonValue, field: &'static str) -> Result<Self, AuthzCodecError> {
        let map = req_obj(val, field)?;
        reject_unknown_keys(map, &["type", "id"])?;
        Ok(Self {
            entity_type: req_str(map, "type")?.to_owned(),
            id: req_str(map, "id")?.to_owned(),
        })
    }
}

impl AttrType {
    /// Encode to canonical JSON object.
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        match self {
            Self::Bool => {
                obj.insert("kind".to_owned(), JsonValue::String("bool".to_owned()));
            }
            Self::Int => {
                obj.insert("kind".to_owned(), JsonValue::String("int".to_owned()));
            }
            Self::String => {
                obj.insert("kind".to_owned(), JsonValue::String("string".to_owned()));
            }
            Self::EntityRef(t) => {
                obj.insert("kind".to_owned(), JsonValue::String("entity".to_owned()));
                obj.insert("entity_type".to_owned(), JsonValue::String(t.clone()));
            }
        }
        JsonValue::Object(obj)
    }

    fn from_json_value(val: &JsonValue) -> Result<Self, AuthzCodecError> {
        let map = req_obj(val, "attr_type")?;
        match req_str(map, "kind")? {
            "bool" => {
                reject_unknown_keys(map, &["kind"])?;
                Ok(Self::Bool)
            }
            "int" => {
                reject_unknown_keys(map, &["kind"])?;
                Ok(Self::Int)
            }
            "string" => {
                reject_unknown_keys(map, &["kind"])?;
                Ok(Self::String)
            }
            "entity" => {
                reject_unknown_keys(map, &["kind", "entity_type"])?;
                Ok(Self::EntityRef(req_str(map, "entity_type")?.to_owned()))
            }
            _ => Err(AuthzCodecError::InvalidField("kind")),
        }
    }
}

impl Value {
    /// Encode to canonical JSON object.
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        match self {
            Self::Bool(b) => {
                obj.insert("kind".to_owned(), JsonValue::String("bool".to_owned()));
                obj.insert("value".to_owned(), JsonValue::Bool(*b));
            }
            Self::Int(n) => {
                obj.insert("kind".to_owned(), JsonValue::String("int".to_owned()));
                obj.insert("value".to_owned(), JsonValue::Int(*n));
            }
            Self::String(s) => {
                obj.insert("kind".to_owned(), JsonValue::String("string".to_owned()));
                obj.insert("value".to_owned(), JsonValue::String(s.clone()));
            }
            Self::Entity(uid) => {
                obj.insert("kind".to_owned(), JsonValue::String("entity".to_owned()));
                obj.insert("value".to_owned(), uid.to_json_value());
            }
        }
        JsonValue::Object(obj)
    }

    fn from_json_value(val: &JsonValue) -> Result<Self, AuthzCodecError> {
        let map = req_obj(val, "value")?;
        reject_unknown_keys(map, &["kind", "value"])?;
        let kind = req_str(map, "kind")?;
        let raw = req_field(map, "value")?;
        match (kind, raw) {
            ("bool", JsonValue::Bool(b)) => Ok(Self::Bool(*b)),
            ("int", JsonValue::Int(n)) => Ok(Self::Int(*n)),
            ("string", JsonValue::String(s)) => Ok(Self::String(s.clone())),
            ("entity", entity_val) => Ok(Self::Entity(EntityUid::from_json_value(
                entity_val, "value",
            )?)),
            _ => Err(AuthzCodecError::InvalidField("value")),
        }
    }
}

impl ScopeConstraint {
    /// Encode to canonical JSON object.
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        match self {
            Self::Any => {
                obj.insert("op".to_owned(), JsonValue::String("any".to_owned()));
            }
            Self::Equals(uid) => {
                obj.insert("op".to_owned(), JsonValue::String("eq".to_owned()));
                obj.insert("entity".to_owned(), uid.to_json_value());
            }
            Self::In(uid) => {
                obj.insert("op".to_owned(), JsonValue::String("in".to_owned()));
                obj.insert("entity".to_owned(), uid.to_json_value());
            }
        }
        JsonValue::Object(obj)
    }

    fn from_json_value(val: &JsonValue, field: &'static str) -> Result<Self, AuthzCodecError> {
        let map = req_obj(val, field)?;
        match req_str(map, "op")? {
            "any" => {
                reject_unknown_keys(map, &["op"])?;
                Ok(Self::Any)
            }
            "eq" => {
                reject_unknown_keys(map, &["op", "entity"])?;
                Ok(Self::Equals(EntityUid::from_json_value(
                    req_field(map, "entity")?,
                    "entity",
                )?))
            }
            "in" => {
                reject_unknown_keys(map, &["op", "entity"])?;
                Ok(Self::In(EntityUid::from_json_value(
                    req_field(map, "entity")?,
                    "entity",
                )?))
            }
            _ => Err(AuthzCodecError::InvalidField("op")),
        }
    }
}

enum ExprEncodeFrame<'a> {
    Visit(&'a Expr, usize),
    BuildUnary {
        op: &'static str,
        field: &'static str,
    },
    BuildTargetAttr {
        op: &'static str,
        attr: &'a str,
    },
    BuildBinary {
        op: &'static str,
    },
    BuildExt {
        name: &'a str,
        arg_count: usize,
    },
}

enum ExprDecodeFrame<'a> {
    Visit(&'a JsonValue),
    BuildNot,
    BuildTargetAttr { is_get: bool, attr: String },
    BuildBinary { op: &'static str },
    BuildExt { name: String, arg_count: usize },
}

impl Expr {
    /// Iteratively encode to a canonical JSON object while enforcing `max_depth` and `max_nodes`.
    ///
    /// # Errors
    ///
    /// Returns [`Mcj1Error::MaxDepthExceeded`] if expression nesting exceeds `max_depth`, or
    /// [`Mcj1Error::LimitExceeded`] if expression node count exceeds `max_nodes`.
    pub fn try_to_json_value(
        &self,
        max_depth: usize,
        max_nodes: usize,
    ) -> Result<JsonValue, Mcj1Error> {
        let mut remaining_nodes = max_nodes;
        self.try_to_json_value_bounded(max_depth, &mut remaining_nodes)
    }

    pub(crate) fn try_to_json_value_bounded(
        &self,
        max_depth: usize,
        remaining_nodes: &mut usize,
    ) -> Result<JsonValue, Mcj1Error> {
        let mut work: Vec<ExprEncodeFrame<'_>> = vec![ExprEncodeFrame::Visit(self, 1)];
        let mut values: Vec<JsonValue> = Vec::new();

        while let Some(frame) = work.pop() {
            match frame {
                ExprEncodeFrame::Visit(expr, depth) => {
                    if depth > max_depth {
                        return Err(Mcj1Error::MaxDepthExceeded);
                    }
                    if *remaining_nodes == 0 {
                        return Err(Mcj1Error::LimitExceeded { limit: "max_nodes" });
                    }
                    *remaining_nodes -= 1;

                    match expr {
                        Self::Bool(b) => {
                            let mut obj = BTreeMap::new();
                            obj.insert("op".to_owned(), JsonValue::String("bool".to_owned()));
                            obj.insert("value".to_owned(), JsonValue::Bool(*b));
                            values.push(JsonValue::Object(obj));
                        }
                        Self::Int(n) => {
                            let mut obj = BTreeMap::new();
                            obj.insert("op".to_owned(), JsonValue::String("int".to_owned()));
                            obj.insert("value".to_owned(), JsonValue::Int(*n));
                            values.push(JsonValue::Object(obj));
                        }
                        Self::String(s) => {
                            let mut obj = BTreeMap::new();
                            obj.insert("op".to_owned(), JsonValue::String("string".to_owned()));
                            obj.insert("value".to_owned(), JsonValue::String(s.clone()));
                            values.push(JsonValue::Object(obj));
                        }
                        Self::Entity(uid) => {
                            let mut obj = BTreeMap::new();
                            obj.insert("op".to_owned(), JsonValue::String("entity".to_owned()));
                            obj.insert("value".to_owned(), uid.to_json_value());
                            values.push(JsonValue::Object(obj));
                        }
                        Self::Principal => {
                            let mut obj = BTreeMap::new();
                            obj.insert("op".to_owned(), JsonValue::String("principal".to_owned()));
                            values.push(JsonValue::Object(obj));
                        }
                        Self::Action => {
                            let mut obj = BTreeMap::new();
                            obj.insert("op".to_owned(), JsonValue::String("action".to_owned()));
                            values.push(JsonValue::Object(obj));
                        }
                        Self::Resource => {
                            let mut obj = BTreeMap::new();
                            obj.insert("op".to_owned(), JsonValue::String("resource".to_owned()));
                            values.push(JsonValue::Object(obj));
                        }
                        Self::ContextAttr(attr) => {
                            let mut obj = BTreeMap::new();
                            obj.insert(
                                "op".to_owned(),
                                JsonValue::String("context_attr".to_owned()),
                            );
                            obj.insert("attr".to_owned(), JsonValue::String(attr.clone()));
                            values.push(JsonValue::Object(obj));
                        }
                        Self::GetAttr { target, attr } => {
                            work.push(ExprEncodeFrame::BuildTargetAttr {
                                op: "get_attr",
                                attr: attr.as_str(),
                            });
                            work.push(ExprEncodeFrame::Visit(target, depth.saturating_add(1)));
                        }
                        Self::HasAttr { target, attr } => {
                            work.push(ExprEncodeFrame::BuildTargetAttr {
                                op: "has_attr",
                                attr: attr.as_str(),
                            });
                            work.push(ExprEncodeFrame::Visit(target, depth.saturating_add(1)));
                        }
                        Self::Not(inner) => {
                            work.push(ExprEncodeFrame::BuildUnary {
                                op: "not",
                                field: "expr",
                            });
                            work.push(ExprEncodeFrame::Visit(inner, depth.saturating_add(1)));
                        }
                        Self::In { lhs, rhs } => {
                            let next = depth.saturating_add(1);
                            work.push(ExprEncodeFrame::BuildBinary { op: "in" });
                            work.push(ExprEncodeFrame::Visit(rhs, next));
                            work.push(ExprEncodeFrame::Visit(lhs, next));
                        }
                        Self::Eq { lhs, rhs } => {
                            let next = depth.saturating_add(1);
                            work.push(ExprEncodeFrame::BuildBinary { op: "eq" });
                            work.push(ExprEncodeFrame::Visit(rhs, next));
                            work.push(ExprEncodeFrame::Visit(lhs, next));
                        }
                        Self::And { lhs, rhs } => {
                            let next = depth.saturating_add(1);
                            work.push(ExprEncodeFrame::BuildBinary { op: "and" });
                            work.push(ExprEncodeFrame::Visit(rhs, next));
                            work.push(ExprEncodeFrame::Visit(lhs, next));
                        }
                        Self::Or { lhs, rhs } => {
                            let next = depth.saturating_add(1);
                            work.push(ExprEncodeFrame::BuildBinary { op: "or" });
                            work.push(ExprEncodeFrame::Visit(rhs, next));
                            work.push(ExprEncodeFrame::Visit(lhs, next));
                        }
                        Self::ExtensionCall { name, args } => {
                            let next = depth.saturating_add(1);
                            work.push(ExprEncodeFrame::BuildExt {
                                name: name.as_str(),
                                arg_count: args.len(),
                            });
                            for arg in args.iter().rev() {
                                work.push(ExprEncodeFrame::Visit(arg, next));
                            }
                        }
                    }
                }
                ExprEncodeFrame::BuildUnary { op, field } => {
                    let inner = values
                        .pop()
                        .ok_or(Mcj1Error::LimitExceeded { limit: "max_nodes" })?;
                    let mut obj = BTreeMap::new();
                    obj.insert("op".to_owned(), JsonValue::String(op.to_owned()));
                    obj.insert(field.to_owned(), inner);
                    values.push(JsonValue::Object(obj));
                }
                ExprEncodeFrame::BuildTargetAttr { op, attr } => {
                    let target = values
                        .pop()
                        .ok_or(Mcj1Error::LimitExceeded { limit: "max_nodes" })?;
                    let mut obj = BTreeMap::new();
                    obj.insert("op".to_owned(), JsonValue::String(op.to_owned()));
                    obj.insert("target".to_owned(), target);
                    obj.insert("attr".to_owned(), JsonValue::String(attr.to_owned()));
                    values.push(JsonValue::Object(obj));
                }
                ExprEncodeFrame::BuildBinary { op } => {
                    let rhs = values
                        .pop()
                        .ok_or(Mcj1Error::LimitExceeded { limit: "max_nodes" })?;
                    let lhs = values
                        .pop()
                        .ok_or(Mcj1Error::LimitExceeded { limit: "max_nodes" })?;
                    let mut obj = BTreeMap::new();
                    obj.insert("op".to_owned(), JsonValue::String(op.to_owned()));
                    obj.insert("lhs".to_owned(), lhs);
                    obj.insert("rhs".to_owned(), rhs);
                    values.push(JsonValue::Object(obj));
                }
                ExprEncodeFrame::BuildExt { name, arg_count } => {
                    let start = values
                        .len()
                        .checked_sub(arg_count)
                        .ok_or(Mcj1Error::LimitExceeded { limit: "max_nodes" })?;
                    let args = values.split_off(start);
                    let mut obj = BTreeMap::new();
                    obj.insert("op".to_owned(), JsonValue::String("ext".to_owned()));
                    obj.insert("name".to_owned(), JsonValue::String(name.to_owned()));
                    obj.insert("args".to_owned(), JsonValue::Array(args));
                    values.push(JsonValue::Object(obj));
                }
            }
        }

        values
            .pop()
            .ok_or(Mcj1Error::LimitExceeded { limit: "max_nodes" })
    }

    fn from_json_value(val: &JsonValue) -> Result<Self, AuthzCodecError> {
        let mut work: Vec<ExprDecodeFrame<'_>> = vec![ExprDecodeFrame::Visit(val)];
        let mut exprs: Vec<Self> = Vec::new();

        while let Some(frame) = work.pop() {
            match frame {
                ExprDecodeFrame::Visit(raw) => {
                    let map = req_obj(raw, "condition")?;
                    match req_str(map, "op")? {
                        "bool" => {
                            reject_unknown_keys(map, &["op", "value"])?;
                            let JsonValue::Bool(b) = req_field(map, "value")? else {
                                return Err(AuthzCodecError::InvalidField("value"));
                            };
                            exprs.push(Self::Bool(*b));
                        }
                        "int" => {
                            reject_unknown_keys(map, &["op", "value"])?;
                            let JsonValue::Int(n) = req_field(map, "value")? else {
                                return Err(AuthzCodecError::InvalidField("value"));
                            };
                            exprs.push(Self::Int(*n));
                        }
                        "string" => {
                            reject_unknown_keys(map, &["op", "value"])?;
                            exprs.push(Self::String(req_str(map, "value")?.to_owned()));
                        }
                        "entity" => {
                            reject_unknown_keys(map, &["op", "value"])?;
                            exprs.push(Self::Entity(EntityUid::from_json_value(
                                req_field(map, "value")?,
                                "value",
                            )?));
                        }
                        "principal" => {
                            reject_unknown_keys(map, &["op"])?;
                            exprs.push(Self::Principal);
                        }
                        "action" => {
                            reject_unknown_keys(map, &["op"])?;
                            exprs.push(Self::Action);
                        }
                        "resource" => {
                            reject_unknown_keys(map, &["op"])?;
                            exprs.push(Self::Resource);
                        }
                        "context_attr" => {
                            reject_unknown_keys(map, &["op", "attr"])?;
                            exprs.push(Self::ContextAttr(req_str(map, "attr")?.to_owned()));
                        }
                        "get_attr" => {
                            reject_unknown_keys(map, &["op", "target", "attr"])?;
                            let target = req_field(map, "target")?;
                            let attr = req_str(map, "attr")?.to_owned();
                            work.push(ExprDecodeFrame::BuildTargetAttr { is_get: true, attr });
                            work.push(ExprDecodeFrame::Visit(target));
                        }
                        "has_attr" => {
                            reject_unknown_keys(map, &["op", "target", "attr"])?;
                            let target = req_field(map, "target")?;
                            let attr = req_str(map, "attr")?.to_owned();
                            work.push(ExprDecodeFrame::BuildTargetAttr {
                                is_get: false,
                                attr,
                            });
                            work.push(ExprDecodeFrame::Visit(target));
                        }
                        "in" => {
                            reject_unknown_keys(map, &["op", "lhs", "rhs"])?;
                            let lhs = req_field(map, "lhs")?;
                            let rhs = req_field(map, "rhs")?;
                            work.push(ExprDecodeFrame::BuildBinary { op: "in" });
                            work.push(ExprDecodeFrame::Visit(rhs));
                            work.push(ExprDecodeFrame::Visit(lhs));
                        }
                        "eq" => {
                            reject_unknown_keys(map, &["op", "lhs", "rhs"])?;
                            let lhs = req_field(map, "lhs")?;
                            let rhs = req_field(map, "rhs")?;
                            work.push(ExprDecodeFrame::BuildBinary { op: "eq" });
                            work.push(ExprDecodeFrame::Visit(rhs));
                            work.push(ExprDecodeFrame::Visit(lhs));
                        }
                        "not" => {
                            reject_unknown_keys(map, &["op", "expr"])?;
                            let inner = req_field(map, "expr")?;
                            work.push(ExprDecodeFrame::BuildNot);
                            work.push(ExprDecodeFrame::Visit(inner));
                        }
                        "and" => {
                            reject_unknown_keys(map, &["op", "lhs", "rhs"])?;
                            let lhs = req_field(map, "lhs")?;
                            let rhs = req_field(map, "rhs")?;
                            work.push(ExprDecodeFrame::BuildBinary { op: "and" });
                            work.push(ExprDecodeFrame::Visit(rhs));
                            work.push(ExprDecodeFrame::Visit(lhs));
                        }
                        "or" => {
                            reject_unknown_keys(map, &["op", "lhs", "rhs"])?;
                            let lhs = req_field(map, "lhs")?;
                            let rhs = req_field(map, "rhs")?;
                            work.push(ExprDecodeFrame::BuildBinary { op: "or" });
                            work.push(ExprDecodeFrame::Visit(rhs));
                            work.push(ExprDecodeFrame::Visit(lhs));
                        }
                        "ext" => {
                            reject_unknown_keys(map, &["op", "name", "args"])?;
                            let name = req_str(map, "name")?.to_owned();
                            let args = req_arr(map, "args")?;
                            work.push(ExprDecodeFrame::BuildExt {
                                name,
                                arg_count: args.len(),
                            });
                            for arg in args.iter().rev() {
                                work.push(ExprDecodeFrame::Visit(arg));
                            }
                        }
                        _ => return Err(AuthzCodecError::InvalidField("op")),
                    }
                }
                ExprDecodeFrame::BuildNot => {
                    let inner = exprs
                        .pop()
                        .ok_or(AuthzCodecError::InvalidField("condition"))?;
                    exprs.push(Self::Not(Box::new(inner)));
                }
                ExprDecodeFrame::BuildTargetAttr { is_get, attr } => {
                    let target = exprs
                        .pop()
                        .ok_or(AuthzCodecError::InvalidField("condition"))?;
                    if is_get {
                        exprs.push(Self::GetAttr {
                            target: Box::new(target),
                            attr,
                        });
                    } else {
                        exprs.push(Self::HasAttr {
                            target: Box::new(target),
                            attr,
                        });
                    }
                }
                ExprDecodeFrame::BuildBinary { op } => {
                    let rhs = exprs
                        .pop()
                        .ok_or(AuthzCodecError::InvalidField("condition"))?;
                    let lhs = exprs
                        .pop()
                        .ok_or(AuthzCodecError::InvalidField("condition"))?;
                    let node = match op {
                        "in" => Self::In {
                            lhs: Box::new(lhs),
                            rhs: Box::new(rhs),
                        },
                        "eq" => Self::Eq {
                            lhs: Box::new(lhs),
                            rhs: Box::new(rhs),
                        },
                        "and" => Self::And {
                            lhs: Box::new(lhs),
                            rhs: Box::new(rhs),
                        },
                        "or" => Self::Or {
                            lhs: Box::new(lhs),
                            rhs: Box::new(rhs),
                        },
                        _ => return Err(AuthzCodecError::InvalidField("op")),
                    };
                    exprs.push(node);
                }
                ExprDecodeFrame::BuildExt { name, arg_count } => {
                    let start = exprs
                        .len()
                        .checked_sub(arg_count)
                        .ok_or(AuthzCodecError::InvalidField("condition"))?;
                    let args = exprs.split_off(start);
                    exprs.push(Self::ExtensionCall { name, args });
                }
            }
        }

        exprs
            .pop()
            .ok_or(AuthzCodecError::InvalidField("condition"))
    }
}

fn encode_attr_type_map(map: &BTreeMap<String, AttrType>) -> JsonValue {
    let mut obj = BTreeMap::new();
    for (k, v) in map {
        obj.insert(k.clone(), v.to_json_value());
    }
    JsonValue::Object(obj)
}

fn decode_attr_type_map(
    map: &BTreeMap<String, JsonValue>,
    field: &'static str,
) -> Result<BTreeMap<String, AttrType>, AuthzCodecError> {
    let raw = req_obj(req_field(map, field)?, field)?;
    let mut out = BTreeMap::new();
    for (k, v) in raw {
        out.insert(k.clone(), AttrType::from_json_value(v)?);
    }
    Ok(out)
}

fn encode_value_map(map: &BTreeMap<String, Value>) -> JsonValue {
    let mut obj = BTreeMap::new();
    for (k, v) in map {
        obj.insert(k.clone(), v.to_json_value());
    }
    JsonValue::Object(obj)
}

fn decode_value_map(
    map: &BTreeMap<String, JsonValue>,
    field: &'static str,
) -> Result<BTreeMap<String, Value>, AuthzCodecError> {
    let raw = req_obj(req_field(map, field)?, field)?;
    let mut out = BTreeMap::new();
    for (k, v) in raw {
        out.insert(k.clone(), Value::from_json_value(v)?);
    }
    Ok(out)
}

impl AuthzSchema {
    /// Encode the schema into a canonical [`JsonValue::Object`].
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut entity_types = BTreeMap::new();
        for (name, es) in &self.entity_types {
            let mut es_obj = BTreeMap::new();
            es_obj.insert("attrs".to_owned(), encode_attr_type_map(&es.attrs));
            es_obj.insert(
                "allowed_parent_types".to_owned(),
                encode_string_set(&es.allowed_parent_types),
            );
            entity_types.insert(name.clone(), JsonValue::Object(es_obj));
        }

        let mut actions = BTreeMap::new();
        for (name, ac) in &self.actions {
            let mut ac_obj = BTreeMap::new();
            ac_obj.insert(
                "principal_types".to_owned(),
                encode_string_set(&ac.principal_types),
            );
            ac_obj.insert(
                "resource_types".to_owned(),
                encode_string_set(&ac.resource_types),
            );
            ac_obj.insert(
                "required_context".to_owned(),
                encode_attr_type_map(&ac.required_context),
            );
            ac_obj.insert(
                "optional_context".to_owned(),
                encode_attr_type_map(&ac.optional_context),
            );
            actions.insert(name.clone(), JsonValue::Object(ac_obj));
        }

        let mut schema_obj = BTreeMap::new();
        schema_obj.insert("entity_types".to_owned(), JsonValue::Object(entity_types));
        schema_obj.insert("actions".to_owned(), JsonValue::Object(actions));
        JsonValue::Object(schema_obj)
    }

    /// Serialize the schema into canonical MCJ-1 JSON text.
    ///
    /// # Errors
    ///
    /// Returns [`Mcj1Error`] if canonicalization exceeds MCJ-1 bounds.
    pub fn to_canonical_json(&self) -> Result<String, Mcj1Error> {
        self.to_json_value().to_canonical_string()
    }
}

fn encode_policies_json_value(policies: &[Policy]) -> Result<JsonValue, Mcj1Error> {
    if policies.len() > HARD_MAX_POLICIES {
        return Err(Mcj1Error::LimitExceeded {
            limit: "max_policies",
        });
    }
    let mut sorted_policies: Vec<&Policy> = policies.iter().collect();
    sorted_policies.sort();
    let mut remaining_nodes = HARD_MAX_AST_NODES;
    let mut encoded = Vec::with_capacity(sorted_policies.len());
    for p in sorted_policies {
        let mut po = BTreeMap::new();
        po.insert("id".to_owned(), JsonValue::String(p.id.clone()));
        po.insert(
            "effect".to_owned(),
            JsonValue::String(
                match p.effect {
                    PolicyEffect::Permit => "permit",
                    PolicyEffect::Forbid => "forbid",
                }
                .to_owned(),
            ),
        );
        po.insert("principal".to_owned(), p.principal.to_json_value());
        po.insert("action".to_owned(), p.action.to_json_value());
        po.insert("resource".to_owned(), p.resource.to_json_value());
        let condition = match &p.condition {
            Some(expr) => {
                expr.try_to_json_value_bounded(HARD_MAX_NESTING_DEPTH, &mut remaining_nodes)?
            }
            None => JsonValue::Null,
        };
        po.insert("condition".to_owned(), condition);
        encoded.push(JsonValue::Object(po));
    }
    Ok(JsonValue::Array(encoded))
}

/// Serialize a policy set into canonical, order-independent MCJ-1 JSON text within hard bounds.
///
/// # Errors
///
/// Returns [`Mcj1Error`] if policy count, cumulative AST node count, expression depth, or MCJ-1
/// serialization bounds are exceeded.
pub fn canonical_policies_json(policies: &[Policy]) -> Result<String, Mcj1Error> {
    encode_policies_json_value(policies)?.to_canonical_string()
}

impl AuthzInput {
    /// Encode the complete authorization input into a canonical [`JsonValue::Object`] within
    /// hard bounds.
    ///
    /// # Errors
    ///
    /// Returns [`Mcj1Error`] if policies, entities, expression depth/nodes, or budget integers
    /// exceed hard or MCJ-1 safe-integer bounds.
    pub fn to_json_value(&self) -> Result<JsonValue, Mcj1Error> {
        if self.entities.len() > HARD_MAX_ENTITIES {
            return Err(Mcj1Error::LimitExceeded {
                limit: "max_entities",
            });
        }

        let schema_val = self.schema.to_json_value();
        let policies_val = encode_policies_json_value(&self.policies)?;

        let mut sorted_entities: Vec<&EntityRecord> = self.entities.iter().collect();
        sorted_entities.sort();
        let entities = sorted_entities
            .into_iter()
            .map(|e| {
                let mut eo = BTreeMap::new();
                eo.insert("uid".to_owned(), e.uid.to_json_value());
                eo.insert(
                    "tenant".to_owned(),
                    JsonValue::String(e.tenant.as_str().to_owned()),
                );
                eo.insert(
                    "parents".to_owned(),
                    JsonValue::Array(e.parents.iter().map(EntityUid::to_json_value).collect()),
                );
                eo.insert("attrs".to_owned(), encode_value_map(&e.attrs));
                JsonValue::Object(eo)
            })
            .collect();

        let mut req_map = BTreeMap::new();
        req_map.insert(
            "principal".to_owned(),
            self.request.principal.to_json_value(),
        );
        req_map.insert("action".to_owned(), self.request.action.to_json_value());
        req_map.insert("resource".to_owned(), self.request.resource.to_json_value());
        req_map.insert(
            "context".to_owned(),
            encode_value_map(&self.request.context),
        );

        let mut rev_map = BTreeMap::new();
        rev_map.insert(
            "expected_policy_digest".to_owned(),
            JsonValue::String(self.revisions.expected_policy_digest.to_hex()),
        );
        rev_map.insert(
            "expected_schema_digest".to_owned(),
            JsonValue::String(self.revisions.expected_schema_digest.to_hex()),
        );

        let mut budget_map = BTreeMap::new();
        budget_map.insert(
            "max_input_bytes".to_owned(),
            usize_to_json(self.budget.max_input_bytes)?,
        );
        budget_map.insert(
            "max_policies".to_owned(),
            usize_to_json(self.budget.max_policies)?,
        );
        budget_map.insert(
            "max_entities".to_owned(),
            usize_to_json(self.budget.max_entities)?,
        );
        budget_map.insert(
            "max_ast_nodes".to_owned(),
            usize_to_json(self.budget.max_ast_nodes)?,
        );
        budget_map.insert(
            "max_nesting_depth".to_owned(),
            usize_to_json(self.budget.max_nesting_depth)?,
        );

        let mut root = BTreeMap::new();
        root.insert("schema".to_owned(), schema_val);
        root.insert("policies".to_owned(), policies_val);
        root.insert("entities".to_owned(), JsonValue::Array(entities));
        root.insert("request".to_owned(), JsonValue::Object(req_map));
        root.insert("revisions".to_owned(), JsonValue::Object(rev_map));
        root.insert("budget".to_owned(), JsonValue::Object(budget_map));
        Ok(JsonValue::Object(root))
    }

    /// Serialize this input into canonical MCJ-1 JSON text.
    ///
    /// # Errors
    ///
    /// Returns [`Mcj1Error`] if canonicalization exceeds hard or MCJ-1 bounds.
    pub fn to_canonical_json(&self) -> Result<String, Mcj1Error> {
        self.to_json_value()?.to_canonical_string()
    }

    /// Parse a closed-schema [`AuthzInput`] from strict MCJ-1 JSON text.
    ///
    /// # Errors
    ///
    /// Returns [`AuthzCodecError`] on malformed MCJ-1 JSON, missing fields, unknown fields,
    /// invalid digests/tenants, or wrong field types.
    pub fn from_json_str(raw: &str) -> Result<Self, AuthzCodecError> {
        let parsed = mcj1::parse(raw)?;
        let root = req_obj(&parsed, "root")?;
        reject_unknown_keys(
            root,
            &[
                "schema",
                "policies",
                "entities",
                "request",
                "revisions",
                "budget",
            ],
        )?;

        let schema_map = req_obj(req_field(root, "schema")?, "schema")?;
        reject_unknown_keys(schema_map, &["entity_types", "actions"])?;

        let raw_et = req_obj(req_field(schema_map, "entity_types")?, "entity_types")?;
        let mut entity_types = BTreeMap::new();
        for (name, v) in raw_et {
            let es_map = req_obj(v, "entity_schema")?;
            reject_unknown_keys(es_map, &["attrs", "allowed_parent_types"])?;
            entity_types.insert(
                name.clone(),
                EntitySchema {
                    attrs: decode_attr_type_map(es_map, "attrs")?,
                    allowed_parent_types: parse_string_set(es_map, "allowed_parent_types")?,
                },
            );
        }

        let raw_actions = req_obj(req_field(schema_map, "actions")?, "actions")?;
        let mut actions = BTreeMap::new();
        for (name, v) in raw_actions {
            let ac_map = req_obj(v, "action_schema")?;
            reject_unknown_keys(
                ac_map,
                &[
                    "principal_types",
                    "resource_types",
                    "required_context",
                    "optional_context",
                ],
            )?;
            actions.insert(
                name.clone(),
                ActionSchema {
                    principal_types: parse_string_set(ac_map, "principal_types")?,
                    resource_types: parse_string_set(ac_map, "resource_types")?,
                    required_context: decode_attr_type_map(ac_map, "required_context")?,
                    optional_context: decode_attr_type_map(ac_map, "optional_context")?,
                },
            );
        }

        let mut policies = Vec::new();
        for item in req_arr(root, "policies")? {
            let pm = req_obj(item, "policy")?;
            reject_unknown_keys(
                pm,
                &[
                    "id",
                    "effect",
                    "principal",
                    "action",
                    "resource",
                    "condition",
                ],
            )?;
            let effect = match req_str(pm, "effect")? {
                "permit" => PolicyEffect::Permit,
                "forbid" => PolicyEffect::Forbid,
                _ => return Err(AuthzCodecError::InvalidField("effect")),
            };
            let condition = match req_field(pm, "condition")? {
                JsonValue::Null => None,
                other => Some(Expr::from_json_value(other)?),
            };
            policies.push(Policy {
                id: req_str(pm, "id")?.to_owned(),
                effect,
                principal: ScopeConstraint::from_json_value(
                    req_field(pm, "principal")?,
                    "principal",
                )?,
                action: ScopeConstraint::from_json_value(req_field(pm, "action")?, "action")?,
                resource: ScopeConstraint::from_json_value(req_field(pm, "resource")?, "resource")?,
                condition,
            });
        }

        let mut entities = Vec::new();
        for item in req_arr(root, "entities")? {
            let em = req_obj(item, "entity")?;
            reject_unknown_keys(em, &["uid", "tenant", "parents", "attrs"])?;
            let uid = EntityUid::from_json_value(req_field(em, "uid")?, "uid")?;
            let tenant = TenantId::parse(req_str(em, "tenant")?)
                .map_err(|_| AuthzCodecError::InvalidField("tenant"))?;
            let mut parents = BTreeSet::new();
            for p in req_arr(em, "parents")? {
                let p_uid = EntityUid::from_json_value(p, "parents")?;
                if !parents.insert(p_uid) {
                    return Err(AuthzCodecError::InvalidField("parents"));
                }
            }
            entities.push(EntityRecord {
                uid,
                tenant,
                parents,
                attrs: decode_value_map(em, "attrs")?,
            });
        }

        let req_map = req_obj(req_field(root, "request")?, "request")?;
        reject_unknown_keys(req_map, &["principal", "action", "resource", "context"])?;
        let request = AuthzRequest {
            principal: EntityUid::from_json_value(req_field(req_map, "principal")?, "principal")?,
            action: EntityUid::from_json_value(req_field(req_map, "action")?, "action")?,
            resource: EntityUid::from_json_value(req_field(req_map, "resource")?, "resource")?,
            context: decode_value_map(req_map, "context")?,
        };

        let rev_map = req_obj(req_field(root, "revisions")?, "revisions")?;
        reject_unknown_keys(
            rev_map,
            &["expected_policy_digest", "expected_schema_digest"],
        )?;
        let revisions = SnapshotRevisions {
            expected_policy_digest: Sha256Digest::from_hex(req_str(
                rev_map,
                "expected_policy_digest",
            )?)
            .map_err(|_| AuthzCodecError::InvalidField("expected_policy_digest"))?,
            expected_schema_digest: Sha256Digest::from_hex(req_str(
                rev_map,
                "expected_schema_digest",
            )?)
            .map_err(|_| AuthzCodecError::InvalidField("expected_schema_digest"))?,
        };

        let budget_map = req_obj(req_field(root, "budget")?, "budget")?;
        reject_unknown_keys(
            budget_map,
            &[
                "max_input_bytes",
                "max_policies",
                "max_entities",
                "max_ast_nodes",
                "max_nesting_depth",
            ],
        )?;
        let max_input_bytes =
            json_to_usize(req_field(budget_map, "max_input_bytes")?, "max_input_bytes")?;
        if max_input_bytes > HARD_MAX_INPUT_BYTES {
            return Err(AuthzCodecError::InvalidField("max_input_bytes"));
        }
        let max_policies = json_to_usize(req_field(budget_map, "max_policies")?, "max_policies")?;
        if max_policies > HARD_MAX_POLICIES {
            return Err(AuthzCodecError::InvalidField("max_policies"));
        }
        let max_entities = json_to_usize(req_field(budget_map, "max_entities")?, "max_entities")?;
        if max_entities > HARD_MAX_ENTITIES {
            return Err(AuthzCodecError::InvalidField("max_entities"));
        }
        let max_ast_nodes =
            json_to_usize(req_field(budget_map, "max_ast_nodes")?, "max_ast_nodes")?;
        if max_ast_nodes > HARD_MAX_AST_NODES {
            return Err(AuthzCodecError::InvalidField("max_ast_nodes"));
        }
        let max_nesting_depth = json_to_usize(
            req_field(budget_map, "max_nesting_depth")?,
            "max_nesting_depth",
        )?;
        if max_nesting_depth > HARD_MAX_NESTING_DEPTH {
            return Err(AuthzCodecError::InvalidField("max_nesting_depth"));
        }
        let budget = EvalBudget {
            max_input_bytes,
            max_policies,
            max_entities,
            max_ast_nodes,
            max_nesting_depth,
        };

        Ok(Self {
            schema: AuthzSchema {
                entity_types,
                actions,
            },
            policies,
            entities,
            request,
            revisions,
            budget,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_input() -> Result<AuthzInput, Box<dyn std::error::Error>> {
        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let digest = Sha256Digest::from_bytes([0x33; 32]);

        let mut entity_types = BTreeMap::new();
        entity_types.insert(
            "User".to_owned(),
            EntitySchema {
                attrs: BTreeMap::from([
                    ("active".to_owned(), AttrType::Bool),
                    ("rank".to_owned(), AttrType::Int),
                    ("role".to_owned(), AttrType::String),
                    ("manager".to_owned(), AttrType::EntityRef("User".to_owned())),
                ]),
                allowed_parent_types: BTreeSet::from(["Group".to_owned()]),
            },
        );
        entity_types.insert("Group".to_owned(), EntitySchema::default());
        entity_types.insert("Plan".to_owned(), EntitySchema::default());

        let actions = BTreeMap::from([(
            "validate".to_owned(),
            ActionSchema {
                principal_types: BTreeSet::from(["User".to_owned()]),
                resource_types: BTreeSet::from(["Plan".to_owned()]),
                required_context: BTreeMap::from([("env".to_owned(), AttrType::String)]),
                optional_context: BTreeMap::from([("ticket".to_owned(), AttrType::Int)]),
            },
        )]);

        let cond = Expr::And {
            lhs: Box::new(Expr::Or {
                lhs: Box::new(Expr::Not(Box::new(Expr::Bool(false)))),
                rhs: Box::new(Expr::Eq {
                    lhs: Box::new(Expr::Int(1)),
                    rhs: Box::new(Expr::String("x".to_owned())),
                }),
            }),
            rhs: Box::new(Expr::And {
                lhs: Box::new(Expr::HasAttr {
                    target: Box::new(Expr::Principal),
                    attr: "active".to_owned(),
                }),
                rhs: Box::new(Expr::And {
                    lhs: Box::new(Expr::Eq {
                        lhs: Box::new(Expr::GetAttr {
                            target: Box::new(Expr::Principal),
                            attr: "active".to_owned(),
                        }),
                        rhs: Box::new(Expr::Bool(true)),
                    }),
                    rhs: Box::new(Expr::And {
                        lhs: Box::new(Expr::In {
                            lhs: Box::new(Expr::Principal),
                            rhs: Box::new(Expr::Entity(EntityUid::new("Group", "ops"))),
                        }),
                        rhs: Box::new(Expr::And {
                            lhs: Box::new(Expr::Eq {
                                lhs: Box::new(Expr::ContextAttr("env".to_owned())),
                                rhs: Box::new(Expr::String("prod".to_owned())),
                            }),
                            rhs: Box::new(Expr::Eq {
                                lhs: Box::new(Expr::Action),
                                rhs: Box::new(Expr::Resource),
                            }),
                        }),
                    }),
                }),
            }),
        };

        let policies = vec![
            Policy {
                id: "p-allow".to_owned(),
                effect: PolicyEffect::Permit,
                principal: ScopeConstraint::In(EntityUid::new("Group", "ops")),
                action: ScopeConstraint::Equals(EntityUid::new("Action", "validate")),
                resource: ScopeConstraint::Any,
                condition: Some(cond),
            },
            Policy {
                id: "p-forbid".to_owned(),
                effect: PolicyEffect::Forbid,
                principal: ScopeConstraint::Any,
                action: ScopeConstraint::Any,
                resource: ScopeConstraint::Equals(EntityUid::new("Plan", "p1")),
                condition: Some(Expr::ExtensionCall {
                    name: "ip".to_owned(),
                    args: vec![Expr::String("127.0.0.1".to_owned())],
                }),
            },
            Policy {
                id: "p-unconditional".to_owned(),
                effect: PolicyEffect::Permit,
                principal: ScopeConstraint::Any,
                action: ScopeConstraint::Any,
                resource: ScopeConstraint::Any,
                condition: None,
            },
        ];

        let entities = vec![
            EntityRecord {
                uid: EntityUid::new("Group", "ops"),
                tenant: tenant.clone(),
                parents: BTreeSet::new(),
                attrs: BTreeMap::new(),
            },
            EntityRecord {
                uid: EntityUid::new("Plan", "p1"),
                tenant: tenant.clone(),
                parents: BTreeSet::new(),
                attrs: BTreeMap::new(),
            },
            EntityRecord {
                uid: EntityUid::new("User", "alice"),
                tenant,
                parents: BTreeSet::from([EntityUid::new("Group", "ops")]),
                attrs: BTreeMap::from([
                    ("active".to_owned(), Value::Bool(true)),
                    ("rank".to_owned(), Value::Int(7)),
                    ("role".to_owned(), Value::String("lead".to_owned())),
                    (
                        "manager".to_owned(),
                        Value::Entity(EntityUid::new("User", "alice")),
                    ),
                ]),
            },
        ];

        Ok(AuthzInput {
            schema: AuthzSchema {
                entity_types,
                actions,
            },
            policies,
            entities,
            request: AuthzRequest {
                principal: EntityUid::new("User", "alice"),
                action: EntityUid::new("Action", "validate"),
                resource: EntityUid::new("Plan", "p1"),
                context: BTreeMap::from([
                    ("env".to_owned(), Value::String("prod".to_owned())),
                    ("ticket".to_owned(), Value::Int(42)),
                ]),
            },
            revisions: SnapshotRevisions {
                expected_policy_digest: digest,
                expected_schema_digest: digest,
            },
            budget: EvalBudget::default(),
        })
    }

    #[test]
    fn canonical_json_round_trip_and_value_type_matching() -> Result<(), Box<dyn std::error::Error>>
    {
        let input = sample_input()?;
        let canonical = input.to_canonical_json()?;
        let decoded = AuthzInput::from_json_str(&canonical)?;
        assert_eq!(decoded, input);
        assert_eq!(decoded.to_canonical_json()?, canonical);

        let mut permuted = input.clone();
        permuted.policies.reverse();
        permuted.entities.reverse();
        assert_eq!(permuted.to_canonical_json()?, canonical);

        assert!(Value::Bool(true).matches_type(&AttrType::Bool));
        assert!(!Value::Bool(true).matches_type(&AttrType::Int));
        assert!(Value::Int(1).matches_type(&AttrType::Int));
        assert!(!Value::Int(1).matches_type(&AttrType::String));
        assert!(Value::String("a".to_owned()).matches_type(&AttrType::String));
        assert!(!Value::String("a".to_owned()).matches_type(&AttrType::Bool));
        assert!(
            Value::Entity(EntityUid::new("User", "a"))
                .matches_type(&AttrType::EntityRef("User".to_owned()))
        );
        assert!(
            !Value::Entity(EntityUid::new("Group", "a"))
                .matches_type(&AttrType::EntityRef("User".to_owned()))
        );
        assert!(!Value::Int(1).matches_type(&AttrType::EntityRef("User".to_owned())));
        Ok(())
    }

    #[test]
    fn codec_rejects_malformed_unknown_missing_and_invalid_fields()
    -> Result<(), Box<dyn std::error::Error>> {
        let input = sample_input()?;
        let valid_json = input.to_canonical_json()?;

        assert!(matches!(
            AuthzInput::from_json_str("not json"),
            Err(AuthzCodecError::Mcj1(_))
        ));
        assert_eq!(
            AuthzInput::from_json_str("[]"),
            Err(AuthzCodecError::InvalidField("root"))
        );
        assert_eq!(
            AuthzInput::from_json_str("{}"),
            Err(AuthzCodecError::MissingField("schema"))
        );

        // Unknown root field.
        let with_extra = valid_json.replacen('{', r#"{"extra":1,"#, 1);
        assert_eq!(
            AuthzInput::from_json_str(&with_extra),
            Err(AuthzCodecError::UnknownField("extra".to_owned()))
        );

        // Duplicate string set entry rejected.
        let dup_parent_type = valid_json.replace(
            r#""allowed_parent_types":["Group"]"#,
            r#""allowed_parent_types":["Group","Group"]"#,
        );
        assert_eq!(
            AuthzInput::from_json_str(&dup_parent_type),
            Err(AuthzCodecError::InvalidField("allowed_parent_types"))
        );

        // Non-string in string set rejected.
        let bad_parent_type = valid_json.replace(
            r#""allowed_parent_types":["Group"]"#,
            r#""allowed_parent_types":[1]"#,
        );
        assert_eq!(
            AuthzInput::from_json_str(&bad_parent_type),
            Err(AuthzCodecError::InvalidField("allowed_parent_types"))
        );

        // Duplicate parent entity UID rejected.
        let dup_parent = valid_json.replace(
            r#""parents":[{"id":"ops","type":"Group"}]"#,
            r#""parents":[{"id":"ops","type":"Group"},{"id":"ops","type":"Group"}]"#,
        );
        assert_eq!(
            AuthzInput::from_json_str(&dup_parent),
            Err(AuthzCodecError::InvalidField("parents"))
        );

        // Invalid effect, scope op, expr op, attr kind, value kind, tenant, digest, negative budget.
        for (from, to, expected_field) in [
            (r#""effect":"permit""#, r#""effect":"allow""#, "effect"),
            (r#""op":"any""#, r#""op":"bogus""#, "op"),
            (r#""op":"ext""#, r#""op":"unknown_expr""#, "op"),
            (
                r#""kind":"bool","value":true"#,
                r#""kind":"bool","value":1"#,
                "value",
            ),
            (
                r#""op":"bool","value":false"#,
                r#""op":"bool","value":1"#,
                "value",
            ),
            (
                r#""op":"int","value":1"#,
                r#""op":"int","value":"1""#,
                "value",
            ),
            (r#""kind":"bool"}"#, r#""kind":"float"}"#, "kind"),
            (
                r#""tenant":"0193a8b2-7c4d-7e01-8a9b-0123456789ab""#,
                r#""tenant":"bad-uuid""#,
                "tenant",
            ),
            (
                r#""expected_policy_digest":"3333333333333333333333333333333333333333333333333333333333333333""#,
                r#""expected_policy_digest":"zz""#,
                "expected_policy_digest",
            ),
            (
                r#""expected_schema_digest":"3333333333333333333333333333333333333333333333333333333333333333""#,
                r#""expected_schema_digest":"zz""#,
                "expected_schema_digest",
            ),
            (
                r#""max_input_bytes":262144"#,
                r#""max_input_bytes":262145"#,
                "max_input_bytes",
            ),
            (
                r#""max_policies":128"#,
                r#""max_policies":129"#,
                "max_policies",
            ),
            (
                r#""max_policies":128"#,
                r#""max_policies":-1"#,
                "max_policies",
            ),
            (
                r#""max_entities":512"#,
                r#""max_entities":513"#,
                "max_entities",
            ),
            (
                r#""max_entities":512"#,
                r#""max_entities":"512""#,
                "max_entities",
            ),
            (
                r#""max_ast_nodes":2048"#,
                r#""max_ast_nodes":2049"#,
                "max_ast_nodes",
            ),
            (
                r#""max_nesting_depth":16"#,
                r#""max_nesting_depth":61"#,
                "max_nesting_depth",
            ),
        ] {
            let mutated = valid_json.replacen(from, to, 1);
            assert_eq!(
                AuthzInput::from_json_str(&mutated),
                Err(AuthzCodecError::InvalidField(expected_field)),
                "replacement `{from}` -> `{to}` must fail on `{expected_field}`"
            );
        }

        // Legacy self-asserted actual_*_digest keys are rejected as unknown fields.
        let with_legacy_actual = valid_json.replacen(
            r#""expected_policy_digest":"#,
            r#""actual_policy_digest":"3333333333333333333333333333333333333333333333333333333333333333","expected_policy_digest":"#,
            1,
        );
        assert_eq!(
            AuthzInput::from_json_str(&with_legacy_actual),
            Err(AuthzCodecError::UnknownField(
                "actual_policy_digest".to_owned()
            ))
        );

        // Display strings are non-empty for all codec error variants.
        for err in [
            AuthzCodecError::Mcj1(Mcj1Error::TrailingData),
            AuthzCodecError::MissingField("x"),
            AuthzCodecError::UnknownField("y".to_owned()),
            AuthzCodecError::InvalidField("z"),
        ] {
            assert!(!err.to_string().is_empty());
        }
        Ok(())
    }

    #[test]
    fn expr_iterative_drop_ord_and_bounded_encoding_resist_deep_asts_and_budget_overflow()
    -> Result<(), Box<dyn std::error::Error>> {
        // Deep AST (20_000 nested Not nodes): Drop, Ord, Eq, and bounded encode must not overflow stack.
        let mut deep_a = Expr::Bool(true);
        let mut deep_b = Expr::Bool(false);
        for _ in 0..20_000 {
            deep_a = Expr::Not(Box::new(deep_a));
            deep_b = Expr::Not(Box::new(deep_b));
        }
        let cloned_a = deep_a.clone();
        assert_eq!(cloned_a, deep_a);
        assert_ne!(cloned_a, deep_b);
        assert_ne!(deep_a, deep_b);
        assert_eq!(deep_a.cmp(&deep_b), Ordering::Greater);
        assert_eq!(deep_b.cmp(&deep_a), Ordering::Less);
        assert_eq!(
            deep_a.try_to_json_value(HARD_MAX_NESTING_DEPTH, HARD_MAX_AST_NODES),
            Err(Mcj1Error::MaxDepthExceeded)
        );
        // Node budget rejection on flat expression.
        let flat = Expr::And {
            lhs: Box::new(Expr::Bool(true)),
            rhs: Box::new(Expr::Bool(false)),
        };
        assert_eq!(
            flat.try_to_json_value(10, 2),
            Err(Mcj1Error::LimitExceeded { limit: "max_nodes" })
        );
        assert!(flat.try_to_json_value(10, 3).is_ok());

        // Budget integer beyond MCJ1_MAX_SAFE_INT fails canonicalization instead of saturating.
        let mut input = sample_input()?;
        input.budget.max_input_bytes = usize::MAX;
        assert_eq!(input.to_canonical_json(), Err(Mcj1Error::IntegerOutOfRange));

        // EvalBudget::clamped enforces all 5 hard ceilings.
        let clamped = EvalBudget {
            max_input_bytes: usize::MAX,
            max_policies: usize::MAX,
            max_entities: usize::MAX,
            max_ast_nodes: usize::MAX,
            max_nesting_depth: usize::MAX,
        }
        .clamped();
        assert_eq!(clamped.max_input_bytes, HARD_MAX_INPUT_BYTES);
        assert_eq!(clamped.max_policies, HARD_MAX_POLICIES);
        assert_eq!(clamped.max_entities, HARD_MAX_ENTITIES);
        assert_eq!(clamped.max_ast_nodes, HARD_MAX_AST_NODES);
        assert_eq!(clamped.max_nesting_depth, HARD_MAX_NESTING_DEPTH);

        // Policy-set and schema canonical JSON helpers are order-independent and bound-checked.
        let base = sample_input()?;
        let mut rev_pols = base.policies.clone();
        rev_pols.reverse();
        assert_eq!(
            canonical_policies_json(&base.policies)?,
            canonical_policies_json(&rev_pols)?
        );
        assert!(!base.schema.to_canonical_json()?.is_empty());

        let mut simple_pol = base.policies[0].clone();
        simple_pol.condition = None;
        let too_many_policies = vec![simple_pol.clone(); HARD_MAX_POLICIES + 1];
        assert_eq!(
            canonical_policies_json(&too_many_policies),
            Err(Mcj1Error::LimitExceeded {
                limit: "max_policies",
            })
        );
        let exact_max_policies = vec![simple_pol; HARD_MAX_POLICIES];
        assert!(canonical_policies_json(&exact_max_policies).is_ok());

        let mut exact_max_entities = base.clone();
        exact_max_entities.entities =
            vec![exact_max_entities.entities[0].clone(); HARD_MAX_ENTITIES];
        assert!(exact_max_entities.to_json_value().is_ok());

        let mut too_many_entities = base.clone();
        too_many_entities.entities =
            vec![too_many_entities.entities[0].clone(); HARD_MAX_ENTITIES + 1];
        assert_eq!(
            too_many_entities.to_json_value(),
            Err(Mcj1Error::LimitExceeded {
                limit: "max_entities",
            })
        );

        // Exact depth boundary on Expr::try_to_json_value (depth == max_depth Ok, +1 Err).
        let depth3 = Expr::Not(Box::new(Expr::Not(Box::new(Expr::Bool(true)))));
        assert!(depth3.try_to_json_value(3, 10).is_ok());
        assert_eq!(
            depth3.try_to_json_value(2, 10),
            Err(Mcj1Error::MaxDepthExceeded)
        );

        // Exact usize_to_json boundary at MCJ1_MAX_SAFE_INT and MCJ1_MAX_SAFE_INT + 1.
        let safe_max = usize::try_from(munio_contracts::mcj1::MCJ1_MAX_SAFE_INT)?;
        let mut at_safe = base.clone();
        at_safe.budget.max_input_bytes = safe_max;
        assert!(at_safe.to_canonical_json().is_ok());
        at_safe.budget.max_input_bytes = safe_max + 1;
        assert_eq!(
            at_safe.to_canonical_json(),
            Err(Mcj1Error::IntegerOutOfRange)
        );

        // Exact max_nesting_depth boundary on AuthzInput::from_json_str (== 60 Ok, 61 Err).
        let valid_json = base.to_canonical_json()?;
        let exact_depth_json = valid_json.replacen(
            r#""max_nesting_depth":16"#,
            &format!(r#""max_nesting_depth":{HARD_MAX_NESTING_DEPTH}"#),
            1,
        );
        assert_eq!(
            AuthzInput::from_json_str(&exact_depth_json)?
                .budget
                .max_nesting_depth,
            HARD_MAX_NESTING_DEPTH
        );

        // Total order (`Ord`, `PartialOrd`, `Eq`, and `Expr::discriminant`) across all 16 variants.
        let ordered_variants = [
            Expr::Bool(false),
            Expr::Bool(true),
            Expr::Int(1),
            Expr::Int(2),
            Expr::String("a".to_owned()),
            Expr::String("b".to_owned()),
            Expr::Entity(EntityUid::new("User", "a")),
            Expr::Entity(EntityUid::new("User", "b")),
            Expr::Principal,
            Expr::Action,
            Expr::Resource,
            Expr::ContextAttr("a".to_owned()),
            Expr::ContextAttr("b".to_owned()),
            Expr::GetAttr {
                target: Box::new(Expr::Principal),
                attr: "a".to_owned(),
            },
            Expr::GetAttr {
                target: Box::new(Expr::Resource),
                attr: "a".to_owned(),
            },
            Expr::GetAttr {
                target: Box::new(Expr::Principal),
                attr: "b".to_owned(),
            },
            Expr::HasAttr {
                target: Box::new(Expr::Principal),
                attr: "a".to_owned(),
            },
            Expr::HasAttr {
                target: Box::new(Expr::Resource),
                attr: "a".to_owned(),
            },
            Expr::HasAttr {
                target: Box::new(Expr::Principal),
                attr: "b".to_owned(),
            },
            Expr::In {
                lhs: Box::new(Expr::Principal),
                rhs: Box::new(Expr::Action),
            },
            Expr::In {
                lhs: Box::new(Expr::Principal),
                rhs: Box::new(Expr::Resource),
            },
            Expr::In {
                lhs: Box::new(Expr::Resource),
                rhs: Box::new(Expr::Action),
            },
            Expr::Eq {
                lhs: Box::new(Expr::Bool(false)),
                rhs: Box::new(Expr::Bool(false)),
            },
            Expr::Eq {
                lhs: Box::new(Expr::Bool(false)),
                rhs: Box::new(Expr::Bool(true)),
            },
            Expr::Not(Box::new(Expr::Bool(false))),
            Expr::Not(Box::new(Expr::Bool(true))),
            Expr::And {
                lhs: Box::new(Expr::Bool(false)),
                rhs: Box::new(Expr::Bool(true)),
            },
            Expr::And {
                lhs: Box::new(Expr::Bool(true)),
                rhs: Box::new(Expr::Bool(false)),
            },
            Expr::Or {
                lhs: Box::new(Expr::Bool(false)),
                rhs: Box::new(Expr::Bool(true)),
            },
            Expr::Or {
                lhs: Box::new(Expr::Bool(true)),
                rhs: Box::new(Expr::Bool(false)),
            },
            Expr::ExtensionCall {
                name: "ext_a".to_owned(),
                args: vec![Expr::Bool(false)],
            },
            Expr::ExtensionCall {
                name: "ext_a".to_owned(),
                args: vec![Expr::Bool(true)],
            },
            Expr::ExtensionCall {
                name: "ext_a".to_owned(),
                args: vec![Expr::Bool(false), Expr::Bool(false)],
            },
            Expr::ExtensionCall {
                name: "ext_b".to_owned(),
                args: vec![],
            },
        ];
        for (i, a) in ordered_variants.iter().enumerate() {
            assert_eq!(a.cmp(a), Ordering::Equal);
            assert_eq!(a.partial_cmp(a), Some(Ordering::Equal));
            assert_eq!(a, &a.clone());
            for (j, b) in ordered_variants.iter().enumerate() {
                let expected = i.cmp(&j);
                assert_eq!(a.cmp(b), expected, "pair ({i}, {j})");
                assert_eq!(a.partial_cmp(b), Some(expected), "partial pair ({i}, {j})");
            }
        }
        Ok(())
    }
}

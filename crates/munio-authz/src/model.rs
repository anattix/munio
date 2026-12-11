//! Typed authorization policy, schema, entity, request, budget, and MCJ-1 JSON codec models.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::{TenantId, format_escaped_bounded};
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

enum ExprCloneParent<'a> {
    GetAttr(&'a str),
    HasAttr(&'a str),
    InLhs(&'a Expr),
    InRhs(Expr),
    EqLhs(&'a Expr),
    EqRhs(Expr),
    Not,
    AndLhs(&'a Expr),
    AndRhs(Expr),
    OrLhs(&'a Expr),
    OrRhs(Expr),
    Ext {
        name: &'a str,
        done: Vec<Expr>,
        rest: core::slice::Iter<'a, Expr>,
    },
}

impl Clone for Expr {
    fn clone(&self) -> Self {
        let mut cur: &Self = self;
        let mut parents: Vec<ExprCloneParent<'_>> = Vec::new();
        'descend: loop {
            let mut val = match cur {
                Self::Bool(b) => Self::Bool(*b),
                Self::Int(n) => Self::Int(*n),
                Self::String(s) => Self::String(s.clone()),
                Self::Entity(u) => Self::Entity(u.clone()),
                Self::Principal => Self::Principal,
                Self::Action => Self::Action,
                Self::Resource => Self::Resource,
                Self::ContextAttr(k) => Self::ContextAttr(k.clone()),
                Self::GetAttr { target, attr } => {
                    parents.push(ExprCloneParent::GetAttr(attr.as_str()));
                    cur = target;
                    continue 'descend;
                }
                Self::HasAttr { target, attr } => {
                    parents.push(ExprCloneParent::HasAttr(attr.as_str()));
                    cur = target;
                    continue 'descend;
                }
                Self::In { lhs, rhs } => {
                    parents.push(ExprCloneParent::InLhs(rhs));
                    cur = lhs;
                    continue 'descend;
                }
                Self::Eq { lhs, rhs } => {
                    parents.push(ExprCloneParent::EqLhs(rhs));
                    cur = lhs;
                    continue 'descend;
                }
                Self::Not(inner) => {
                    parents.push(ExprCloneParent::Not);
                    cur = inner;
                    continue 'descend;
                }
                Self::And { lhs, rhs } => {
                    parents.push(ExprCloneParent::AndLhs(rhs));
                    cur = lhs;
                    continue 'descend;
                }
                Self::Or { lhs, rhs } => {
                    parents.push(ExprCloneParent::OrLhs(rhs));
                    cur = lhs;
                    continue 'descend;
                }
                Self::ExtensionCall { name, args } => {
                    let mut rest = args.iter();
                    if let Some(first) = rest.next() {
                        parents.push(ExprCloneParent::Ext {
                            name: name.as_str(),
                            done: Vec::with_capacity(args.len()),
                            rest,
                        });
                        cur = first;
                        continue 'descend;
                    }
                    Self::ExtensionCall {
                        name: name.clone(),
                        args: Vec::new(),
                    }
                }
            };

            loop {
                let Some(parent) = parents.pop() else {
                    return val;
                };
                match parent {
                    ExprCloneParent::GetAttr(attr) => {
                        val = Self::GetAttr {
                            target: Box::new(val),
                            attr: attr.to_owned(),
                        };
                    }
                    ExprCloneParent::HasAttr(attr) => {
                        val = Self::HasAttr {
                            target: Box::new(val),
                            attr: attr.to_owned(),
                        };
                    }
                    ExprCloneParent::InLhs(rhs) => {
                        parents.push(ExprCloneParent::InRhs(val));
                        cur = rhs;
                        continue 'descend;
                    }
                    ExprCloneParent::InRhs(lhs) => {
                        val = Self::In {
                            lhs: Box::new(lhs),
                            rhs: Box::new(val),
                        };
                    }
                    ExprCloneParent::EqLhs(rhs) => {
                        parents.push(ExprCloneParent::EqRhs(val));
                        cur = rhs;
                        continue 'descend;
                    }
                    ExprCloneParent::EqRhs(lhs) => {
                        val = Self::Eq {
                            lhs: Box::new(lhs),
                            rhs: Box::new(val),
                        };
                    }
                    ExprCloneParent::Not => {
                        val = Self::Not(Box::new(val));
                    }
                    ExprCloneParent::AndLhs(rhs) => {
                        parents.push(ExprCloneParent::AndRhs(val));
                        cur = rhs;
                        continue 'descend;
                    }
                    ExprCloneParent::AndRhs(lhs) => {
                        val = Self::And {
                            lhs: Box::new(lhs),
                            rhs: Box::new(val),
                        };
                    }
                    ExprCloneParent::OrLhs(rhs) => {
                        parents.push(ExprCloneParent::OrRhs(val));
                        cur = rhs;
                        continue 'descend;
                    }
                    ExprCloneParent::OrRhs(lhs) => {
                        val = Self::Or {
                            lhs: Box::new(lhs),
                            rhs: Box::new(val),
                        };
                    }
                    ExprCloneParent::Ext {
                        name,
                        mut done,
                        mut rest,
                    } => {
                        done.push(val);
                        if let Some(next) = rest.next() {
                            parents.push(ExprCloneParent::Ext { name, done, rest });
                            cur = next;
                            continue 'descend;
                        }
                        val = Self::ExtensionCall {
                            name: name.to_owned(),
                            args: done,
                        };
                    }
                }
            }
        }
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

/// Expected policy-set, schema, and entity-store snapshot digests against which the evaluator
/// verifies the actual canonical digests derived from the input snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotRevisions {
    /// Policy-set digest expected by the trusted snapshot table (domain-separated SHA-256).
    pub expected_policy_digest: Sha256Digest,
    /// Schema digest expected by the trusted snapshot table (domain-separated SHA-256).
    pub expected_schema_digest: Sha256Digest,
    /// Entity-store snapshot digest expected by the trusted snapshot table (domain-separated SHA-256).
    pub expected_entities_digest: Sha256Digest,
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
            Self::UnknownField(field) => write!(
                f,
                "authz codec: unknown field `{}`",
                format_escaped_bounded(field, 128)
            ),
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
            return Err(AuthzCodecError::UnknownField(format_escaped_bounded(
                key, 128,
            )));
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

    /// Serialize the schema into canonical MCJ-1 JSON text while enforcing an explicit output
    /// byte ceiling without allocating an intermediate JSON value tree.
    ///
    /// # Errors
    ///
    /// Returns [`Mcj1Error`] if canonicalization exceeds `max_bytes` or MCJ-1 bounds.
    pub fn to_canonical_json_bounded(&self, max_bytes: usize) -> Result<String, Mcj1Error> {
        let mut writer = BoundedMcj1Writer::new(max_bytes);
        writer.write_schema(self, 0)?;
        Ok(writer.into_string())
    }

    /// Serialize the schema into canonical MCJ-1 JSON text.
    ///
    /// # Errors
    ///
    /// Returns [`Mcj1Error`] if canonicalization exceeds MCJ-1 bounds.
    pub fn to_canonical_json(&self) -> Result<String, Mcj1Error> {
        self.to_canonical_json_bounded(usize::MAX)
    }
}

const fn hex_nibble(n: u8) -> u8 {
    let low = n & 0x0f;
    if low < 10 {
        b'0' + low
    } else {
        b'a' + (low - 10)
    }
}

const fn validate_safe_int(n: i64) -> Result<i64, Mcj1Error> {
    if n < mcj1::MCJ1_MIN_SAFE_INT || n > mcj1::MCJ1_MAX_SAFE_INT {
        Err(Mcj1Error::IntegerOutOfRange)
    } else {
        Ok(n)
    }
}

fn validate_usize_safe(val: usize) -> Result<i64, Mcj1Error> {
    let n = i64::try_from(val).map_err(|_| Mcj1Error::IntegerOutOfRange)?;
    validate_safe_int(n)
}

enum ExprStreamFrame<'a> {
    Visit {
        expr: &'a Expr,
        expr_depth: usize,
        json_depth: usize,
    },
    Comma,
    CommaKey(&'static str),
    CommaKeyStr {
        key: &'static str,
        val: &'a str,
        json_depth: usize,
    },
    EndObject,
    EndArray,
}

/// Streaming MCJ-1 serializer that enforces `max_output_bytes`, `MCJ1_MAX_DEPTH`,
/// `MCJ1_MAX_NODES`, `MCJ1_MAX_STRING_BYTES`, and safe 53-bit integer bounds on the fly without
/// materializing an intermediate [`JsonValue`] tree.
struct BoundedMcj1Writer {
    out: String,
    max_output_bytes: usize,
    node_count: usize,
    string_bytes: usize,
}

impl BoundedMcj1Writer {
    const fn new(max_output_bytes: usize) -> Self {
        Self {
            out: String::new(),
            max_output_bytes,
            node_count: 0,
            string_bytes: 0,
        }
    }

    fn into_string(self) -> String {
        self.out
    }

    fn push_str(&mut self, s: &str) -> Result<(), Mcj1Error> {
        let next_len = self.out.len().saturating_add(s.len());
        if next_len > self.max_output_bytes {
            return Err(Mcj1Error::LimitExceeded {
                limit: "max_input_bytes",
            });
        }
        self.out.push_str(s);
        Ok(())
    }

    fn push_char(&mut self, ch: char) -> Result<(), Mcj1Error> {
        let mut buf = [0u8; 4];
        self.push_str(ch.encode_utf8(&mut buf))
    }

    fn account_node(&mut self) -> Result<(), Mcj1Error> {
        self.node_count = self.node_count.saturating_add(1);
        if self.node_count > mcj1::MCJ1_MAX_NODES {
            return Err(Mcj1Error::LimitExceeded { limit: "max_nodes" });
        }
        Ok(())
    }

    fn account_string_bytes(&mut self, added: usize) -> Result<(), Mcj1Error> {
        let next = self.string_bytes.saturating_add(added);
        if next > mcj1::MCJ1_MAX_STRING_BYTES {
            return Err(Mcj1Error::LimitExceeded {
                limit: "max_string_bytes",
            });
        }
        self.string_bytes = next;
        Ok(())
    }

    const fn check_depth(depth: usize) -> Result<(), Mcj1Error> {
        if depth > mcj1::MCJ1_MAX_DEPTH {
            Err(Mcj1Error::MaxDepthExceeded)
        } else {
            Ok(())
        }
    }

    fn write_escaped_str(&mut self, s: &str) -> Result<(), Mcj1Error> {
        self.push_char('"')?;
        for ch in s.chars() {
            match ch {
                '"' => self.push_str("\\\"")?,
                '\\' => self.push_str("\\\\")?,
                '\u{0008}' => self.push_str("\\b")?,
                '\u{000C}' => self.push_str("\\f")?,
                '\n' => self.push_str("\\n")?,
                '\r' => self.push_str("\\r")?,
                '\t' => self.push_str("\\t")?,
                c if (c as u32) < 0x20 => {
                    let code = c as u8;
                    let esc = [
                        b'\\',
                        b'u',
                        b'0',
                        b'0',
                        hex_nibble(code >> 4),
                        hex_nibble(code),
                    ];
                    let esc_str =
                        std::str::from_utf8(&esc).map_err(|_| Mcj1Error::UnescapedControlChar)?;
                    self.push_str(esc_str)?;
                }
                c => self.push_char(c)?,
            }
        }
        self.push_char('"')
    }

    fn write_key(&mut self, key: &str, comma: bool) -> Result<(), Mcj1Error> {
        if comma {
            self.push_char(',')?;
        }
        self.account_string_bytes(key.len())?;
        self.write_escaped_str(key)?;
        self.push_char(':')
    }

    fn write_null(&mut self, depth: usize) -> Result<(), Mcj1Error> {
        Self::check_depth(depth)?;
        self.account_node()?;
        self.push_str("null")
    }

    fn write_bool(&mut self, val: bool, depth: usize) -> Result<(), Mcj1Error> {
        Self::check_depth(depth)?;
        self.account_node()?;
        self.push_str(if val { "true" } else { "false" })
    }

    fn write_int(&mut self, val: i64, depth: usize) -> Result<(), Mcj1Error> {
        Self::check_depth(depth)?;
        self.account_node()?;
        let checked = validate_safe_int(val)?;
        self.push_str(&checked.to_string())
    }

    fn write_string(&mut self, val: &str, depth: usize) -> Result<(), Mcj1Error> {
        Self::check_depth(depth)?;
        self.account_node()?;
        self.account_string_bytes(val.len())?;
        self.write_escaped_str(val)
    }

    fn open_object(&mut self, depth: usize) -> Result<(), Mcj1Error> {
        Self::check_depth(depth)?;
        self.account_node()?;
        Self::check_depth(depth.saturating_add(1))?;
        self.push_char('{')
    }

    fn open_array(&mut self, depth: usize) -> Result<(), Mcj1Error> {
        Self::check_depth(depth)?;
        self.account_node()?;
        Self::check_depth(depth.saturating_add(1))?;
        self.push_char('[')
    }

    fn write_string_set(&mut self, set: &BTreeSet<String>, depth: usize) -> Result<(), Mcj1Error> {
        self.open_array(depth)?;
        let child_depth = depth.saturating_add(1);
        for (idx, item) in set.iter().enumerate() {
            if idx > 0 {
                self.push_char(',')?;
            }
            self.write_string(item, child_depth)?;
        }
        self.push_char(']')
    }

    fn write_entity_uid(&mut self, uid: &EntityUid, depth: usize) -> Result<(), Mcj1Error> {
        self.open_object(depth)?;
        let child_depth = depth.saturating_add(1);
        self.write_key("id", false)?;
        self.write_string(&uid.id, child_depth)?;
        self.write_key("type", true)?;
        self.write_string(&uid.entity_type, child_depth)?;
        self.push_char('}')
    }

    fn write_attr_type(&mut self, ty: &AttrType, depth: usize) -> Result<(), Mcj1Error> {
        self.open_object(depth)?;
        let child_depth = depth.saturating_add(1);
        match ty {
            AttrType::Bool => {
                self.write_key("kind", false)?;
                self.write_string("bool", child_depth)?;
            }
            AttrType::Int => {
                self.write_key("kind", false)?;
                self.write_string("int", child_depth)?;
            }
            AttrType::String => {
                self.write_key("kind", false)?;
                self.write_string("string", child_depth)?;
            }
            AttrType::EntityRef(et) => {
                self.write_key("entity_type", false)?;
                self.write_string(et, child_depth)?;
                self.write_key("kind", true)?;
                self.write_string("entity", child_depth)?;
            }
        }
        self.push_char('}')
    }

    fn write_attr_type_map(
        &mut self,
        map: &BTreeMap<String, AttrType>,
        depth: usize,
    ) -> Result<(), Mcj1Error> {
        self.open_object(depth)?;
        let child_depth = depth.saturating_add(1);
        let mut entries: Vec<(&String, &AttrType)> = map.iter().collect();
        entries.sort_by(|(a, _), (b, _)| mcj1::cmp_utf16_code_units(a, b));
        for (idx, (k, v)) in entries.into_iter().enumerate() {
            self.write_key(k, idx > 0)?;
            self.write_attr_type(v, child_depth)?;
        }
        self.push_char('}')
    }

    fn write_value(&mut self, val: &Value, depth: usize) -> Result<(), Mcj1Error> {
        self.open_object(depth)?;
        let child_depth = depth.saturating_add(1);
        match val {
            Value::Bool(b) => {
                self.write_key("kind", false)?;
                self.write_string("bool", child_depth)?;
                self.write_key("value", true)?;
                self.write_bool(*b, child_depth)?;
            }
            Value::Int(n) => {
                self.write_key("kind", false)?;
                self.write_string("int", child_depth)?;
                self.write_key("value", true)?;
                self.write_int(*n, child_depth)?;
            }
            Value::String(s) => {
                self.write_key("kind", false)?;
                self.write_string("string", child_depth)?;
                self.write_key("value", true)?;
                self.write_string(s, child_depth)?;
            }
            Value::Entity(uid) => {
                self.write_key("kind", false)?;
                self.write_string("entity", child_depth)?;
                self.write_key("value", true)?;
                self.write_entity_uid(uid, child_depth)?;
            }
        }
        self.push_char('}')
    }

    fn write_value_map(
        &mut self,
        map: &BTreeMap<String, Value>,
        depth: usize,
    ) -> Result<(), Mcj1Error> {
        self.open_object(depth)?;
        let child_depth = depth.saturating_add(1);
        let mut entries: Vec<(&String, &Value)> = map.iter().collect();
        entries.sort_by(|(a, _), (b, _)| mcj1::cmp_utf16_code_units(a, b));
        for (idx, (k, v)) in entries.into_iter().enumerate() {
            self.write_key(k, idx > 0)?;
            self.write_value(v, child_depth)?;
        }
        self.push_char('}')
    }

    fn write_scope(&mut self, scope: &ScopeConstraint, depth: usize) -> Result<(), Mcj1Error> {
        self.open_object(depth)?;
        let child_depth = depth.saturating_add(1);
        match scope {
            ScopeConstraint::Any => {
                self.write_key("op", false)?;
                self.write_string("any", child_depth)?;
            }
            ScopeConstraint::Equals(uid) => {
                self.write_key("entity", false)?;
                self.write_entity_uid(uid, child_depth)?;
                self.write_key("op", true)?;
                self.write_string("eq", child_depth)?;
            }
            ScopeConstraint::In(uid) => {
                self.write_key("entity", false)?;
                self.write_entity_uid(uid, child_depth)?;
                self.write_key("op", true)?;
                self.write_string("in", child_depth)?;
            }
        }
        self.push_char('}')
    }

    fn write_schema(&mut self, schema: &AuthzSchema, depth: usize) -> Result<(), Mcj1Error> {
        self.open_object(depth)?;
        let child_depth = depth.saturating_add(1);

        // "actions"
        self.write_key("actions", false)?;
        self.open_object(child_depth)?;
        let act_depth = child_depth.saturating_add(1);
        let act_field_depth = act_depth.saturating_add(1);
        let mut actions: Vec<(&String, &ActionSchema)> = schema.actions.iter().collect();
        actions.sort_by(|(a, _), (b, _)| mcj1::cmp_utf16_code_units(a, b));
        for (idx, (name, ac)) in actions.into_iter().enumerate() {
            self.write_key(name, idx > 0)?;
            self.open_object(act_depth)?;
            self.write_key("optional_context", false)?;
            self.write_attr_type_map(&ac.optional_context, act_field_depth)?;
            self.write_key("principal_types", true)?;
            self.write_string_set(&ac.principal_types, act_field_depth)?;
            self.write_key("required_context", true)?;
            self.write_attr_type_map(&ac.required_context, act_field_depth)?;
            self.write_key("resource_types", true)?;
            self.write_string_set(&ac.resource_types, act_field_depth)?;
            self.push_char('}')?;
        }
        self.push_char('}')?;

        // "entity_types"
        self.write_key("entity_types", true)?;
        self.open_object(child_depth)?;
        let et_depth = child_depth.saturating_add(1);
        let et_field_depth = et_depth.saturating_add(1);
        let mut entity_types: Vec<(&String, &EntitySchema)> = schema.entity_types.iter().collect();
        entity_types.sort_by(|(a, _), (b, _)| mcj1::cmp_utf16_code_units(a, b));
        for (idx, (name, es)) in entity_types.into_iter().enumerate() {
            self.write_key(name, idx > 0)?;
            self.open_object(et_depth)?;
            self.write_key("allowed_parent_types", false)?;
            self.write_string_set(&es.allowed_parent_types, et_field_depth)?;
            self.write_key("attrs", true)?;
            self.write_attr_type_map(&es.attrs, et_field_depth)?;
            self.push_char('}')?;
        }
        self.push_char('}')?;

        self.push_char('}')
    }

    fn write_expr_leaf(&mut self, expr: &Expr, json_depth: usize) -> Result<bool, Mcj1Error> {
        let child_depth = json_depth.saturating_add(1);
        match expr {
            Expr::Bool(b) => {
                self.open_object(json_depth)?;
                self.write_key("op", false)?;
                self.write_string("bool", child_depth)?;
                self.write_key("value", true)?;
                self.write_bool(*b, child_depth)?;
                self.push_char('}')?;
                Ok(true)
            }
            Expr::Int(n) => {
                self.open_object(json_depth)?;
                self.write_key("op", false)?;
                self.write_string("int", child_depth)?;
                self.write_key("value", true)?;
                self.write_int(*n, child_depth)?;
                self.push_char('}')?;
                Ok(true)
            }
            Expr::String(s) => {
                self.open_object(json_depth)?;
                self.write_key("op", false)?;
                self.write_string("string", child_depth)?;
                self.write_key("value", true)?;
                self.write_string(s, child_depth)?;
                self.push_char('}')?;
                Ok(true)
            }
            Expr::Entity(uid) => {
                self.open_object(json_depth)?;
                self.write_key("op", false)?;
                self.write_string("entity", child_depth)?;
                self.write_key("value", true)?;
                self.write_entity_uid(uid, child_depth)?;
                self.push_char('}')?;
                Ok(true)
            }
            Expr::Principal => {
                self.open_object(json_depth)?;
                self.write_key("op", false)?;
                self.write_string("principal", child_depth)?;
                self.push_char('}')?;
                Ok(true)
            }
            Expr::Action => {
                self.open_object(json_depth)?;
                self.write_key("op", false)?;
                self.write_string("action", child_depth)?;
                self.push_char('}')?;
                Ok(true)
            }
            Expr::Resource => {
                self.open_object(json_depth)?;
                self.write_key("op", false)?;
                self.write_string("resource", child_depth)?;
                self.push_char('}')?;
                Ok(true)
            }
            Expr::ContextAttr(attr) => {
                self.open_object(json_depth)?;
                self.write_key("attr", false)?;
                self.write_string(attr, child_depth)?;
                self.write_key("op", true)?;
                self.write_string("context_attr", child_depth)?;
                self.push_char('}')?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn write_expr(
        &mut self,
        root: &Expr,
        start_json_depth: usize,
        max_expr_depth: usize,
        remaining_ast_nodes: &mut usize,
    ) -> Result<(), Mcj1Error> {
        let mut work = vec![ExprStreamFrame::Visit {
            expr: root,
            expr_depth: 1,
            json_depth: start_json_depth,
        }];

        while let Some(frame) = work.pop() {
            match frame {
                ExprStreamFrame::Comma => self.push_char(',')?,
                ExprStreamFrame::CommaKey(key) => self.write_key(key, true)?,
                ExprStreamFrame::CommaKeyStr {
                    key,
                    val,
                    json_depth,
                } => {
                    self.write_key(key, true)?;
                    self.write_string(val, json_depth)?;
                }
                ExprStreamFrame::EndObject => self.push_char('}')?,
                ExprStreamFrame::EndArray => self.push_char(']')?,
                ExprStreamFrame::Visit {
                    expr,
                    expr_depth,
                    json_depth,
                } => {
                    if expr_depth > max_expr_depth {
                        return Err(Mcj1Error::MaxDepthExceeded);
                    }
                    if *remaining_ast_nodes == 0 {
                        return Err(Mcj1Error::LimitExceeded { limit: "max_nodes" });
                    }
                    *remaining_ast_nodes -= 1;

                    if self.write_expr_leaf(expr, json_depth)? {
                        continue;
                    }

                    let next_expr_depth = expr_depth.saturating_add(1);
                    let child_json_depth = json_depth.saturating_add(1);
                    match expr {
                        Expr::GetAttr { target, attr } | Expr::HasAttr { target, attr } => {
                            let op = if matches!(expr, Expr::GetAttr { .. }) {
                                "get_attr"
                            } else {
                                "has_attr"
                            };
                            self.open_object(json_depth)?;
                            self.write_key("attr", false)?;
                            self.write_string(attr, child_json_depth)?;
                            self.write_key("op", true)?;
                            self.write_string(op, child_json_depth)?;
                            self.write_key("target", true)?;
                            work.push(ExprStreamFrame::EndObject);
                            work.push(ExprStreamFrame::Visit {
                                expr: target,
                                expr_depth: next_expr_depth,
                                json_depth: child_json_depth,
                            });
                        }
                        Expr::Not(inner) => {
                            self.open_object(json_depth)?;
                            self.write_key("expr", false)?;
                            work.push(ExprStreamFrame::EndObject);
                            work.push(ExprStreamFrame::CommaKeyStr {
                                key: "op",
                                val: "not",
                                json_depth: child_json_depth,
                            });
                            work.push(ExprStreamFrame::Visit {
                                expr: inner,
                                expr_depth: next_expr_depth,
                                json_depth: child_json_depth,
                            });
                        }
                        Expr::In { lhs, rhs }
                        | Expr::Eq { lhs, rhs }
                        | Expr::And { lhs, rhs }
                        | Expr::Or { lhs, rhs } => {
                            let op = match expr {
                                Expr::In { .. } => "in",
                                Expr::Eq { .. } => "eq",
                                Expr::And { .. } => "and",
                                _ => "or",
                            };
                            self.open_object(json_depth)?;
                            self.write_key("lhs", false)?;
                            work.push(ExprStreamFrame::EndObject);
                            work.push(ExprStreamFrame::Visit {
                                expr: rhs,
                                expr_depth: next_expr_depth,
                                json_depth: child_json_depth,
                            });
                            work.push(ExprStreamFrame::CommaKey("rhs"));
                            work.push(ExprStreamFrame::CommaKeyStr {
                                key: "op",
                                val: op,
                                json_depth: child_json_depth,
                            });
                            work.push(ExprStreamFrame::Visit {
                                expr: lhs,
                                expr_depth: next_expr_depth,
                                json_depth: child_json_depth,
                            });
                        }
                        Expr::ExtensionCall { name, args } => {
                            let arg_json_depth = child_json_depth.saturating_add(1);
                            self.open_object(json_depth)?;
                            self.write_key("args", false)?;
                            self.open_array(child_json_depth)?;
                            work.push(ExprStreamFrame::EndObject);
                            work.push(ExprStreamFrame::CommaKeyStr {
                                key: "op",
                                val: "ext",
                                json_depth: child_json_depth,
                            });
                            work.push(ExprStreamFrame::CommaKeyStr {
                                key: "name",
                                val: name,
                                json_depth: child_json_depth,
                            });
                            work.push(ExprStreamFrame::EndArray);
                            for (idx, arg) in args.iter().enumerate().rev() {
                                work.push(ExprStreamFrame::Visit {
                                    expr: arg,
                                    expr_depth: next_expr_depth,
                                    json_depth: arg_json_depth,
                                });
                                if idx > 0 {
                                    work.push(ExprStreamFrame::Comma);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        Ok(())
    }

    fn write_policies(&mut self, policies: &[Policy], depth: usize) -> Result<(), Mcj1Error> {
        if policies.len() > HARD_MAX_POLICIES {
            return Err(Mcj1Error::LimitExceeded {
                limit: "max_policies",
            });
        }
        let mut sorted: Vec<&Policy> = policies.iter().collect();
        sorted.sort();
        let mut remaining_ast_nodes = HARD_MAX_AST_NODES;

        self.open_array(depth)?;
        let item_depth = depth.saturating_add(1);
        let field_depth = item_depth.saturating_add(1);
        for (idx, p) in sorted.into_iter().enumerate() {
            if idx > 0 {
                self.push_char(',')?;
            }
            self.open_object(item_depth)?;
            self.write_key("action", false)?;
            self.write_scope(&p.action, field_depth)?;
            self.write_key("condition", true)?;
            match &p.condition {
                Some(expr) => self.write_expr(
                    expr,
                    field_depth,
                    HARD_MAX_NESTING_DEPTH,
                    &mut remaining_ast_nodes,
                )?,
                None => self.write_null(field_depth)?,
            }
            self.write_key("effect", true)?;
            self.write_string(
                match p.effect {
                    PolicyEffect::Permit => "permit",
                    PolicyEffect::Forbid => "forbid",
                },
                field_depth,
            )?;
            self.write_key("id", true)?;
            self.write_string(&p.id, field_depth)?;
            self.write_key("principal", true)?;
            self.write_scope(&p.principal, field_depth)?;
            self.write_key("resource", true)?;
            self.write_scope(&p.resource, field_depth)?;
            self.push_char('}')?;
        }
        self.push_char(']')
    }

    fn write_entities(&mut self, entities: &[EntityRecord], depth: usize) -> Result<(), Mcj1Error> {
        if entities.len() > HARD_MAX_ENTITIES {
            return Err(Mcj1Error::LimitExceeded {
                limit: "max_entities",
            });
        }
        let mut sorted: Vec<&EntityRecord> = entities.iter().collect();
        sorted.sort();

        self.open_array(depth)?;
        let item_depth = depth.saturating_add(1);
        let field_depth = item_depth.saturating_add(1);
        let parent_depth = field_depth.saturating_add(1);
        for (idx, e) in sorted.into_iter().enumerate() {
            if idx > 0 {
                self.push_char(',')?;
            }
            self.open_object(item_depth)?;
            self.write_key("attrs", false)?;
            self.write_value_map(&e.attrs, field_depth)?;
            self.write_key("parents", true)?;
            self.open_array(field_depth)?;
            for (p_idx, parent) in e.parents.iter().enumerate() {
                if p_idx > 0 {
                    self.push_char(',')?;
                }
                self.write_entity_uid(parent, parent_depth)?;
            }
            self.push_char(']')?;
            self.write_key("tenant", true)?;
            self.write_string(e.tenant.as_str(), field_depth)?;
            self.write_key("uid", true)?;
            self.write_entity_uid(&e.uid, field_depth)?;
            self.push_char('}')?;
        }
        self.push_char(']')
    }

    fn write_input(&mut self, input: &AuthzInput) -> Result<(), Mcj1Error> {
        self.open_object(0)?;

        // "budget"
        self.write_key("budget", false)?;
        self.open_object(1)?;
        self.write_key("max_ast_nodes", false)?;
        self.write_int(validate_usize_safe(input.budget.max_ast_nodes)?, 2)?;
        self.write_key("max_entities", true)?;
        self.write_int(validate_usize_safe(input.budget.max_entities)?, 2)?;
        self.write_key("max_input_bytes", true)?;
        self.write_int(validate_usize_safe(input.budget.max_input_bytes)?, 2)?;
        self.write_key("max_nesting_depth", true)?;
        self.write_int(validate_usize_safe(input.budget.max_nesting_depth)?, 2)?;
        self.write_key("max_policies", true)?;
        self.write_int(validate_usize_safe(input.budget.max_policies)?, 2)?;
        self.push_char('}')?;

        // "entities"
        self.write_key("entities", true)?;
        self.write_entities(&input.entities, 1)?;

        // "policies"
        self.write_key("policies", true)?;
        self.write_policies(&input.policies, 1)?;

        // "request"
        self.write_key("request", true)?;
        self.open_object(1)?;
        self.write_key("action", false)?;
        self.write_entity_uid(&input.request.action, 2)?;
        self.write_key("context", true)?;
        self.write_value_map(&input.request.context, 2)?;
        self.write_key("principal", true)?;
        self.write_entity_uid(&input.request.principal, 2)?;
        self.write_key("resource", true)?;
        self.write_entity_uid(&input.request.resource, 2)?;
        self.push_char('}')?;

        // "revisions"
        self.write_key("revisions", true)?;
        self.open_object(1)?;
        self.write_key("expected_entities_digest", false)?;
        self.write_string(&input.revisions.expected_entities_digest.to_hex(), 2)?;
        self.write_key("expected_policy_digest", true)?;
        self.write_string(&input.revisions.expected_policy_digest.to_hex(), 2)?;
        self.write_key("expected_schema_digest", true)?;
        self.write_string(&input.revisions.expected_schema_digest.to_hex(), 2)?;
        self.push_char('}')?;

        // "schema"
        self.write_key("schema", true)?;
        self.write_schema(&input.schema, 1)?;

        self.push_char('}')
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

/// Serialize a policy set into canonical, order-independent MCJ-1 JSON text while enforcing
/// `max_bytes` and hard bounds without allocating an intermediate JSON value tree.
///
/// # Errors
///
/// Returns [`Mcj1Error`] if `max_bytes`, policy count, cumulative AST node count, expression
/// depth, or MCJ-1 serialization bounds are exceeded.
pub fn canonical_policies_json_bounded(
    policies: &[Policy],
    max_bytes: usize,
) -> Result<String, Mcj1Error> {
    let mut writer = BoundedMcj1Writer::new(max_bytes);
    writer.write_policies(policies, 0)?;
    Ok(writer.into_string())
}

/// Serialize a policy set into canonical, order-independent MCJ-1 JSON text within hard bounds.
///
/// # Errors
///
/// Returns [`Mcj1Error`] if policy count, cumulative AST node count, expression depth, or MCJ-1
/// serialization bounds are exceeded.
pub fn canonical_policies_json(policies: &[Policy]) -> Result<String, Mcj1Error> {
    canonical_policies_json_bounded(policies, usize::MAX)
}

/// Serialize an entity-store snapshot into canonical, order-independent MCJ-1 JSON text while
/// enforcing `max_bytes` and [`HARD_MAX_ENTITIES`] without allocating an intermediate JSON tree.
///
/// # Errors
///
/// Returns [`Mcj1Error`] if `max_bytes`, entity count, or MCJ-1 serialization bounds are exceeded.
pub fn canonical_entities_json_bounded(
    entities: &[EntityRecord],
    max_bytes: usize,
) -> Result<String, Mcj1Error> {
    let mut writer = BoundedMcj1Writer::new(max_bytes);
    writer.write_entities(entities, 0)?;
    Ok(writer.into_string())
}

/// Serialize an entity-store snapshot into canonical, order-independent MCJ-1 JSON text within
/// hard bounds.
///
/// # Errors
///
/// Returns [`Mcj1Error`] if entity count or MCJ-1 serialization bounds are exceeded.
pub fn canonical_entities_json(entities: &[EntityRecord]) -> Result<String, Mcj1Error> {
    canonical_entities_json_bounded(entities, usize::MAX)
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
            "expected_entities_digest".to_owned(),
            JsonValue::String(self.revisions.expected_entities_digest.to_hex()),
        );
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

    /// Serialize this input into canonical MCJ-1 JSON text while enforcing an explicit output byte
    /// ceiling without materializing an intermediate [`JsonValue`] tree.
    ///
    /// # Errors
    ///
    /// Returns [`Mcj1Error`] if canonicalization exceeds `max_bytes`, hard bounds, or MCJ-1
    /// bounds.
    pub fn to_canonical_json_bounded(&self, max_bytes: usize) -> Result<String, Mcj1Error> {
        let mut writer = BoundedMcj1Writer::new(max_bytes);
        writer.write_input(self)?;
        Ok(writer.into_string())
    }

    /// Serialize this input into canonical MCJ-1 JSON text.
    ///
    /// # Errors
    ///
    /// Returns [`Mcj1Error`] if canonicalization exceeds hard or MCJ-1 bounds.
    pub fn to_canonical_json(&self) -> Result<String, Mcj1Error> {
        self.to_canonical_json_bounded(usize::MAX)
    }

    /// Parse a closed-schema [`AuthzInput`] from strict MCJ-1 JSON text.
    ///
    /// # Security
    ///
    /// `from_json_str` decodes [`AuthzInput::revisions`] from the same untrusted JSON document.
    /// Before calling [`crate::evaluate`] or [`crate::admissibility::check_admissibility`], callers MUST replace
    /// `input.revisions` with independently trusted expected digests (for example from signed
    /// policy metadata or explicit CLI/CI pins); otherwise the `StaleSnapshot` check compares the
    /// snapshot against self-supplied digests.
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
            &[
                "expected_entities_digest",
                "expected_policy_digest",
                "expected_schema_digest",
            ],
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
            expected_entities_digest: Sha256Digest::from_hex(req_str(
                rev_map,
                "expected_entities_digest",
            )?)
            .map_err(|_| AuthzCodecError::InvalidField("expected_entities_digest"))?,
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
                expected_entities_digest: digest,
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
                r#""expected_entities_digest":"3333333333333333333333333333333333333333333333333333333333333333""#,
                r#""expected_entities_digest":"zz""#,
                "expected_entities_digest",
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

        // Display strings are non-empty for all codec error variants, and unknown fields escape
        // control characters and bound output length.
        for err in [
            AuthzCodecError::Mcj1(Mcj1Error::TrailingData),
            AuthzCodecError::MissingField("x"),
            AuthzCodecError::UnknownField("y".to_owned()),
            AuthzCodecError::InvalidField("z"),
        ] {
            assert!(!err.to_string().is_empty());
        }

        // Control-character and overlong unknown field names are escaped and bounded.
        let with_ctrl_unknown = valid_json.replacen('{', r#"{"bad\n\r\u001b[31mfield":1,"#, 1);
        let ctrl_err = match AuthzInput::from_json_str(&with_ctrl_unknown) {
            Err(err) => err,
            Ok(_) => return Err("control-char unknown key must fail".into()),
        };
        let ctrl_display = ctrl_err.to_string();
        assert!(!ctrl_display.contains('\n'));
        assert!(!ctrl_display.contains('\r'));
        assert!(!ctrl_display.contains('\x1b'));
        assert!(ctrl_display.contains("\\n"));
        assert!(ctrl_display.contains("\\r"));

        let long_key = "k".repeat(200);
        let with_long_unknown = valid_json.replacen('{', &format!(r#"{{"{long_key}":1,"#), 1);
        let long_err = match AuthzInput::from_json_str(&with_long_unknown) {
            Err(err) => err,
            Ok(_) => return Err("overlong unknown key must fail".into()),
        };
        assert!(long_err.to_string().contains("[truncated]"));

        // Manually constructed UnknownField also escapes and bounds in Display.
        let raw_ctrl = AuthzCodecError::UnknownField("a\nb\x1bc".to_owned());
        assert!(!raw_ctrl.to_string().contains('\n'));
        assert!(!raw_ctrl.to_string().contains('\x1b'));
        Ok(())
    }

    #[test]
    fn streaming_canonicalizer_matches_json_value_and_bounds_oversized_inputs()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut input = sample_input()?;
        // Include non-ASCII keys where UTF-8 vs UTF-16 order differs (U+E000 vs U+1F600) and
        // control characters inside string values to verify exact MCJ-1 equivalence.
        input.request.context.insert(
            "\u{E000}".to_owned(),
            Value::String("a\"b\\c\n\r\t\u{0008}\u{000C}\u{0001}\u{001F}".to_owned()),
        );
        input
            .request
            .context
            .insert("\u{1F600}".to_owned(), Value::String("emoji".to_owned()));

        let via_stream = input.to_canonical_json()?;
        let via_tree = input.to_json_value()?.to_canonical_string()?;
        assert_eq!(via_stream, via_tree);

        let schema_stream = input.schema.to_canonical_json()?;
        let schema_tree = input.schema.to_json_value().to_canonical_string()?;
        assert_eq!(schema_stream, schema_tree);

        let entities_stream = canonical_entities_json(&input.entities)?;
        let mut rev_entities = input.entities.clone();
        rev_entities.reverse();
        assert_eq!(entities_stream, canonical_entities_json(&rev_entities)?);

        // Exact output byte bound on to_canonical_json_bounded: len Ok, len - 1 Err.
        let exact_len = via_stream.len();
        assert_eq!(input.to_canonical_json_bounded(exact_len)?, via_stream);
        assert_eq!(
            input.to_canonical_json_bounded(exact_len.saturating_sub(1)),
            Err(Mcj1Error::LimitExceeded {
                limit: "max_input_bytes",
            })
        );

        // Oversized in-memory attribute (> 256 KiB, <= 1 MiB) fails early on `max_input_bytes`.
        let mut over_input = sample_input()?;
        over_input.entities[2].attrs.insert(
            "role".to_owned(),
            Value::String("x".repeat(HARD_MAX_INPUT_BYTES + 1024)),
        );
        assert_eq!(
            over_input.to_canonical_json_bounded(HARD_MAX_INPUT_BYTES),
            Err(Mcj1Error::LimitExceeded {
                limit: "max_input_bytes",
            })
        );
        assert_eq!(
            canonical_entities_json_bounded(&over_input.entities, HARD_MAX_INPUT_BYTES),
            Err(Mcj1Error::LimitExceeded {
                limit: "max_input_bytes",
            })
        );

        // Multi-MiB in-memory attribute (> 1 MiB) fails early on `max_string_bytes` before allocation.
        let mut huge = sample_input()?;
        huge.entities[2].attrs.insert(
            "role".to_owned(),
            Value::String("x".repeat(4 * 1024 * 1024)),
        );
        assert_eq!(
            huge.to_canonical_json_bounded(HARD_MAX_INPUT_BYTES),
            Err(Mcj1Error::LimitExceeded {
                limit: "max_string_bytes",
            })
        );
        assert_eq!(
            canonical_entities_json_bounded(&huge.entities, HARD_MAX_INPUT_BYTES),
            Err(Mcj1Error::LimitExceeded {
                limit: "max_string_bytes",
            })
        );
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

    #[test]
    fn bounded_mcj1_writer_enforces_exact_boundaries_and_delimiters()
    -> Result<(), Box<dyn std::error::Error>> {
        // hex_nibble exact boundary at nibble == 10 (0x0a -> 'a', not ':') and space (0x20).
        assert_eq!(hex_nibble(0x0a), b'a');
        let mut w_esc = BoundedMcj1Writer::new(usize::MAX);
        w_esc.write_escaped_str("\u{001a} ")?;
        assert_eq!(w_esc.into_string(), "\"\\u001a \"");

        // validate_safe_int exact lower boundary and strictly below.
        assert_eq!(
            validate_safe_int(mcj1::MCJ1_MIN_SAFE_INT),
            Ok(mcj1::MCJ1_MIN_SAFE_INT)
        );
        assert_eq!(
            validate_safe_int(mcj1::MCJ1_MIN_SAFE_INT - 1),
            Err(Mcj1Error::IntegerOutOfRange)
        );
        assert_eq!(
            validate_safe_int(mcj1::MCJ1_MIN_SAFE_INT - 2),
            Err(Mcj1Error::IntegerOutOfRange)
        );

        // account_node exact limit, +1, and +2.
        let mut w_nodes = BoundedMcj1Writer::new(usize::MAX);
        for _ in 0..mcj1::MCJ1_MAX_NODES {
            w_nodes.account_node()?;
        }
        assert_eq!(
            w_nodes.account_node(),
            Err(Mcj1Error::LimitExceeded { limit: "max_nodes" })
        );
        assert_eq!(
            w_nodes.account_node(),
            Err(Mcj1Error::LimitExceeded { limit: "max_nodes" })
        );

        // account_string_bytes exact limit and +1.
        let mut w_bytes = BoundedMcj1Writer::new(usize::MAX);
        w_bytes.account_string_bytes(mcj1::MCJ1_MAX_STRING_BYTES)?;
        assert_eq!(
            w_bytes.account_string_bytes(1),
            Err(Mcj1Error::LimitExceeded {
                limit: "max_string_bytes"
            })
        );

        // check_depth exact limit, +1, and +2.
        assert_eq!(BoundedMcj1Writer::check_depth(mcj1::MCJ1_MAX_DEPTH), Ok(()));
        assert_eq!(
            BoundedMcj1Writer::check_depth(mcj1::MCJ1_MAX_DEPTH + 1),
            Err(Mcj1Error::MaxDepthExceeded)
        );
        assert_eq!(
            BoundedMcj1Writer::check_depth(mcj1::MCJ1_MAX_DEPTH + 2),
            Err(Mcj1Error::MaxDepthExceeded)
        );

        // write_string_set with 2 entries produces valid comma-delimited JSON array.
        let mut w_set = BoundedMcj1Writer::new(usize::MAX);
        let mut set = BTreeSet::new();
        set.insert("a".to_owned());
        set.insert("b".to_owned());
        w_set.write_string_set(&set, 0)?;
        assert_eq!(w_set.into_string(), r#"["a","b"]"#);

        // write_schema with 2 actions produces valid comma-delimited JSON.
        let mut schema = AuthzSchema::default();
        schema
            .entity_types
            .insert("User".to_owned(), EntitySchema::default());
        schema
            .entity_types
            .insert("Plan".to_owned(), EntitySchema::default());
        for action_name in ["apply", "validate"] {
            let mut ac = ActionSchema::default();
            ac.principal_types.insert("User".to_owned());
            ac.resource_types.insert("Plan".to_owned());
            schema.actions.insert(action_name.to_owned(), ac);
        }
        let mut w_schema = BoundedMcj1Writer::new(usize::MAX);
        w_schema.write_schema(&schema, 0)?;
        let schema_json = w_schema.into_string();
        assert!(schema_json.contains(r#""apply":{"#));
        assert!(schema_json.contains(r#"},"validate":{"#));
        let _ = mcj1::parse(&schema_json)?;

        // write_expr exact depth boundary (max_expr_depth = 2 accepts depth 2; max_expr_depth = 0
        // rejects depth 1), exact AST node budget countdown, and multi-arg ExtensionCall commas.
        let depth2_expr = Expr::Not(Box::new(Expr::Bool(true)));
        let mut rem_ok = 2;
        let mut w_expr = BoundedMcj1Writer::new(usize::MAX);
        w_expr.write_expr(&depth2_expr, 0, 2, &mut rem_ok)?;
        assert_eq!(rem_ok, 0);
        let _ = mcj1::parse(&w_expr.into_string())?;

        let mut rem_zero_depth = 4;
        let mut w_zero_depth = BoundedMcj1Writer::new(usize::MAX);
        assert_eq!(
            w_zero_depth.write_expr(&Expr::Bool(true), 0, 0, &mut rem_zero_depth),
            Err(Mcj1Error::MaxDepthExceeded)
        );

        let three_nodes = Expr::And {
            lhs: Box::new(Expr::Bool(true)),
            rhs: Box::new(Expr::Bool(false)),
        };
        let mut rem_short = 2;
        let mut w_short = BoundedMcj1Writer::new(usize::MAX);
        assert_eq!(
            w_short.write_expr(&three_nodes, 0, 4, &mut rem_short),
            Err(Mcj1Error::LimitExceeded { limit: "max_nodes" })
        );
        let mut rem_exact = 3;
        let mut w_exact = BoundedMcj1Writer::new(usize::MAX);
        w_exact.write_expr(&three_nodes, 0, 4, &mut rem_exact)?;
        assert_eq!(rem_exact, 0);
        let _ = mcj1::parse(&w_exact.into_string())?;

        let ext_two_args = Expr::ExtensionCall {
            name: "starts_with".to_owned(),
            args: vec![Expr::String("abc".to_owned()), Expr::String("a".to_owned())],
        };
        let mut rem_ext = 4;
        let mut w_ext = BoundedMcj1Writer::new(usize::MAX);
        w_ext.write_expr(&ext_two_args, 0, 4, &mut rem_ext)?;
        let ext_json = w_ext.into_string();
        assert!(ext_json.contains(r#""value":"abc"},{"op":"string","value":"a""#));
        let _ = mcj1::parse(&ext_json)?;

        // write_entities: multi-parent comma separator + exact HARD_MAX_ENTITIES vs +1/+2.
        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let mut parents = BTreeSet::new();
        parents.insert(EntityUid::new("Group", "g1"));
        parents.insert(EntityUid::new("Group", "g2"));
        let multi_parent = EntityRecord {
            uid: EntityUid::new("User", "alice"),
            tenant: tenant.clone(),
            parents,
            attrs: BTreeMap::new(),
        };
        let mut w_parents = BoundedMcj1Writer::new(usize::MAX);
        w_parents.write_entities(&[multi_parent], 0)?;
        let parents_json = w_parents.into_string();
        assert!(parents_json.contains(r#""id":"g1","type":"Group"},{"id":"g2","type":"Group""#));
        let _ = mcj1::parse(&parents_json)?;

        let exact_entities: Vec<EntityRecord> = (0..HARD_MAX_ENTITIES)
            .map(|i| EntityRecord {
                uid: EntityUid::new("Plan", format!("p{i}")),
                tenant: tenant.clone(),
                parents: BTreeSet::new(),
                attrs: BTreeMap::new(),
            })
            .collect();
        let mut w_ent_exact = BoundedMcj1Writer::new(usize::MAX);
        w_ent_exact.write_entities(&exact_entities, 0)?;

        let mut over1 = exact_entities;
        over1.push(EntityRecord {
            uid: EntityUid::new("Plan", "extra-1"),
            tenant: tenant.clone(),
            parents: BTreeSet::new(),
            attrs: BTreeMap::new(),
        });
        let mut w_ent_over1 = BoundedMcj1Writer::new(usize::MAX);
        assert_eq!(
            w_ent_over1.write_entities(&over1, 0),
            Err(Mcj1Error::LimitExceeded {
                limit: "max_entities"
            })
        );

        over1.push(EntityRecord {
            uid: EntityUid::new("Plan", "extra-2"),
            tenant,
            parents: BTreeSet::new(),
            attrs: BTreeMap::new(),
        });
        let mut w_ent_over2 = BoundedMcj1Writer::new(usize::MAX);
        assert_eq!(
            w_ent_over2.write_entities(&over1, 0),
            Err(Mcj1Error::LimitExceeded {
                limit: "max_entities"
            })
        );

        // usize_to_json exact MCJ1_MAX_SAFE_INT boundary (exact accepted, +1/+2/MAX rejected).
        if let Ok(max_safe) = usize::try_from(mcj1::MCJ1_MAX_SAFE_INT) {
            assert_eq!(
                usize_to_json(max_safe)?,
                JsonValue::Int(mcj1::MCJ1_MAX_SAFE_INT)
            );
            assert_eq!(
                usize_to_json(max_safe + 1),
                Err(Mcj1Error::IntegerOutOfRange)
            );
            assert_eq!(
                usize_to_json(max_safe + 2),
                Err(Mcj1Error::IntegerOutOfRange)
            );
        }
        assert_eq!(usize_to_json(usize::MAX), Err(Mcj1Error::IntegerOutOfRange));

        // encode_policies_json_value exact HARD_MAX_POLICIES boundary (exact accepted, +1/+2 rejected).
        let mut policies: Vec<Policy> = (0..HARD_MAX_POLICIES)
            .map(|i| Policy {
                id: format!("pol-{i}"),
                effect: PolicyEffect::Permit,
                principal: ScopeConstraint::Any,
                action: ScopeConstraint::Any,
                resource: ScopeConstraint::Any,
                condition: None,
            })
            .collect();
        let encoded_exact = encode_policies_json_value(&policies)?;
        assert!(
            matches!(encoded_exact, JsonValue::Array(items) if items.len() == HARD_MAX_POLICIES)
        );

        policies.push(Policy {
            id: "pol-over-1".to_owned(),
            effect: PolicyEffect::Permit,
            principal: ScopeConstraint::Any,
            action: ScopeConstraint::Any,
            resource: ScopeConstraint::Any,
            condition: None,
        });
        assert_eq!(
            encode_policies_json_value(&policies),
            Err(Mcj1Error::LimitExceeded {
                limit: "max_policies"
            })
        );

        policies.push(Policy {
            id: "pol-over-2".to_owned(),
            effect: PolicyEffect::Permit,
            principal: ScopeConstraint::Any,
            action: ScopeConstraint::Any,
            resource: ScopeConstraint::Any,
            condition: None,
        });
        assert_eq!(
            encode_policies_json_value(&policies),
            Err(Mcj1Error::LimitExceeded {
                limit: "max_policies"
            })
        );
        Ok(())
    }

    #[test]
    fn expr_iterative_clone_preserves_equality_and_ordering_for_deep_and_broad_trees()
    -> Result<(), Mcj1Error> {
        let broad_args: Vec<Expr> = (0..64)
            .map(|i| match i % 8 {
                0 => Expr::Bool(i % 16 == 0),
                1 => Expr::Int(i64::from(i)),
                2 => Expr::String(format!("s-{i}")),
                3 => Expr::Entity(EntityUid::new("Group", format!("g-{i}"))),
                4 => Expr::Principal,
                5 => Expr::Action,
                6 => Expr::Resource,
                _ => Expr::ContextAttr(format!("ctx-{i}")),
            })
            .collect();
        let broad = Expr::ExtensionCall {
            name: "wide".to_owned(),
            args: broad_args,
        };
        let empty_ext = Expr::ExtensionCall {
            name: "empty".to_owned(),
            args: Vec::new(),
        };
        let composite = Expr::Or {
            lhs: Box::new(Expr::And {
                lhs: Box::new(Expr::In {
                    lhs: Box::new(Expr::GetAttr {
                        target: Box::new(Expr::Principal),
                        attr: "team".to_owned(),
                    }),
                    rhs: Box::new(broad.clone()),
                }),
                rhs: Box::new(Expr::Eq {
                    lhs: Box::new(Expr::HasAttr {
                        target: Box::new(Expr::Resource),
                        attr: "owner".to_owned(),
                    }),
                    rhs: Box::new(Expr::Not(Box::new(empty_ext.clone()))),
                }),
            }),
            rhs: Box::new(broad),
        };

        let mut deep = composite;
        for step in 0..512 {
            deep = match step % 4 {
                0 => Expr::Not(Box::new(deep)),
                1 => Expr::And {
                    lhs: Box::new(deep),
                    rhs: Box::new(Expr::Bool(true)),
                },
                2 => Expr::Or {
                    lhs: Box::new(Expr::Int(i64::from(step))),
                    rhs: Box::new(deep),
                },
                _ => Expr::GetAttr {
                    target: Box::new(deep),
                    attr: format!("a{step}"),
                },
            };
        }

        let cloned = deep.clone();
        assert_eq!(cloned, deep);
        assert_eq!(cloned.cmp(&deep), core::cmp::Ordering::Equal);
        assert_eq!(empty_ext.clone(), empty_ext);
        assert_eq!(
            empty_ext.clone().cmp(&empty_ext),
            core::cmp::Ordering::Equal
        );

        let mut different = cloned.clone();
        different = Expr::Not(Box::new(different));
        assert_ne!(different, deep);
        assert_ne!(different.cmp(&deep), core::cmp::Ordering::Equal);
        Ok(())
    }
}

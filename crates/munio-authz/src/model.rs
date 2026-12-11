//! Typed authorization policy, schema, entity, request, budget, and MCJ-1 JSON codec models.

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

/// Absolute hard cap on expression AST nesting depth (`MCJ1_MAX_DEPTH - 4`) so every admitted
/// authorization snapshot fits within canonical MCJ-1 JSON nesting bounds (`64`) including the
/// outer snapshot/policy envelope and leaf entity objects.
pub const HARD_MAX_NESTING_DEPTH: usize = 60;

/// Resource ceilings enforced during pre-evaluation admissibility checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvalBudget {
    /// Maximum canonical MCJ-1 input length in bytes.
    pub max_input_bytes: usize,
    /// Maximum number of policies in a snapshot.
    pub max_policies: usize,
    /// Maximum number of entity records in a snapshot.
    pub max_entities: usize,
    /// Maximum cumulative AST nodes across all policy conditions.
    pub max_ast_nodes: usize,
    /// Maximum nesting depth of any policy condition AST (clamped at [`HARD_MAX_NESTING_DEPTH`]).
    pub max_nesting_depth: usize,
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
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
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

/// Expected vs observed policy-set and schema revision digests for freshness checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotRevisions {
    /// Policy-set digest expected by the current snapshot table.
    pub expected_policy_digest: Sha256Digest,
    /// Policy-set digest carried by the authorization input.
    pub actual_policy_digest: Sha256Digest,
    /// Schema digest expected by the current snapshot table.
    pub expected_schema_digest: Sha256Digest,
    /// Schema digest carried by the authorization input.
    pub actual_schema_digest: Sha256Digest,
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

fn usize_to_json(val: usize) -> JsonValue {
    JsonValue::Int(i64::try_from(val).unwrap_or(mcj1::MCJ1_MAX_SAFE_INT))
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

impl Expr {
    /// Encode to canonical JSON object.
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = BTreeMap::new();
        match self {
            Self::Bool(b) => {
                obj.insert("op".to_owned(), JsonValue::String("bool".to_owned()));
                obj.insert("value".to_owned(), JsonValue::Bool(*b));
            }
            Self::Int(n) => {
                obj.insert("op".to_owned(), JsonValue::String("int".to_owned()));
                obj.insert("value".to_owned(), JsonValue::Int(*n));
            }
            Self::String(s) => {
                obj.insert("op".to_owned(), JsonValue::String("string".to_owned()));
                obj.insert("value".to_owned(), JsonValue::String(s.clone()));
            }
            Self::Entity(uid) => {
                obj.insert("op".to_owned(), JsonValue::String("entity".to_owned()));
                obj.insert("value".to_owned(), uid.to_json_value());
            }
            Self::Principal => {
                obj.insert("op".to_owned(), JsonValue::String("principal".to_owned()));
            }
            Self::Action => {
                obj.insert("op".to_owned(), JsonValue::String("action".to_owned()));
            }
            Self::Resource => {
                obj.insert("op".to_owned(), JsonValue::String("resource".to_owned()));
            }
            Self::ContextAttr(attr) => {
                obj.insert(
                    "op".to_owned(),
                    JsonValue::String("context_attr".to_owned()),
                );
                obj.insert("attr".to_owned(), JsonValue::String(attr.clone()));
            }
            Self::GetAttr { target, attr } => {
                obj.insert("op".to_owned(), JsonValue::String("get_attr".to_owned()));
                obj.insert("target".to_owned(), target.to_json_value());
                obj.insert("attr".to_owned(), JsonValue::String(attr.clone()));
            }
            Self::HasAttr { target, attr } => {
                obj.insert("op".to_owned(), JsonValue::String("has_attr".to_owned()));
                obj.insert("target".to_owned(), target.to_json_value());
                obj.insert("attr".to_owned(), JsonValue::String(attr.clone()));
            }
            Self::In { lhs, rhs } => {
                obj.insert("op".to_owned(), JsonValue::String("in".to_owned()));
                obj.insert("lhs".to_owned(), lhs.to_json_value());
                obj.insert("rhs".to_owned(), rhs.to_json_value());
            }
            Self::Eq { lhs, rhs } => {
                obj.insert("op".to_owned(), JsonValue::String("eq".to_owned()));
                obj.insert("lhs".to_owned(), lhs.to_json_value());
                obj.insert("rhs".to_owned(), rhs.to_json_value());
            }
            Self::Not(inner) => {
                obj.insert("op".to_owned(), JsonValue::String("not".to_owned()));
                obj.insert("expr".to_owned(), inner.to_json_value());
            }
            Self::And { lhs, rhs } => {
                obj.insert("op".to_owned(), JsonValue::String("and".to_owned()));
                obj.insert("lhs".to_owned(), lhs.to_json_value());
                obj.insert("rhs".to_owned(), rhs.to_json_value());
            }
            Self::Or { lhs, rhs } => {
                obj.insert("op".to_owned(), JsonValue::String("or".to_owned()));
                obj.insert("lhs".to_owned(), lhs.to_json_value());
                obj.insert("rhs".to_owned(), rhs.to_json_value());
            }
            Self::ExtensionCall { name, args } => {
                obj.insert("op".to_owned(), JsonValue::String("ext".to_owned()));
                obj.insert("name".to_owned(), JsonValue::String(name.clone()));
                obj.insert(
                    "args".to_owned(),
                    JsonValue::Array(args.iter().map(Self::to_json_value).collect()),
                );
            }
        }
        JsonValue::Object(obj)
    }

    fn from_json_value(val: &JsonValue) -> Result<Self, AuthzCodecError> {
        let map = req_obj(val, "condition")?;
        match req_str(map, "op")? {
            "bool" => {
                reject_unknown_keys(map, &["op", "value"])?;
                let JsonValue::Bool(b) = req_field(map, "value")? else {
                    return Err(AuthzCodecError::InvalidField("value"));
                };
                Ok(Self::Bool(*b))
            }
            "int" => {
                reject_unknown_keys(map, &["op", "value"])?;
                let JsonValue::Int(n) = req_field(map, "value")? else {
                    return Err(AuthzCodecError::InvalidField("value"));
                };
                Ok(Self::Int(*n))
            }
            "string" => {
                reject_unknown_keys(map, &["op", "value"])?;
                Ok(Self::String(req_str(map, "value")?.to_owned()))
            }
            "entity" => {
                reject_unknown_keys(map, &["op", "value"])?;
                Ok(Self::Entity(EntityUid::from_json_value(
                    req_field(map, "value")?,
                    "value",
                )?))
            }
            "principal" => {
                reject_unknown_keys(map, &["op"])?;
                Ok(Self::Principal)
            }
            "action" => {
                reject_unknown_keys(map, &["op"])?;
                Ok(Self::Action)
            }
            "resource" => {
                reject_unknown_keys(map, &["op"])?;
                Ok(Self::Resource)
            }
            "context_attr" => {
                reject_unknown_keys(map, &["op", "attr"])?;
                Ok(Self::ContextAttr(req_str(map, "attr")?.to_owned()))
            }
            "get_attr" => {
                reject_unknown_keys(map, &["op", "target", "attr"])?;
                Ok(Self::GetAttr {
                    target: Box::new(Self::from_json_value(req_field(map, "target")?)?),
                    attr: req_str(map, "attr")?.to_owned(),
                })
            }
            "has_attr" => {
                reject_unknown_keys(map, &["op", "target", "attr"])?;
                Ok(Self::HasAttr {
                    target: Box::new(Self::from_json_value(req_field(map, "target")?)?),
                    attr: req_str(map, "attr")?.to_owned(),
                })
            }
            "in" => {
                reject_unknown_keys(map, &["op", "lhs", "rhs"])?;
                Ok(Self::In {
                    lhs: Box::new(Self::from_json_value(req_field(map, "lhs")?)?),
                    rhs: Box::new(Self::from_json_value(req_field(map, "rhs")?)?),
                })
            }
            "eq" => {
                reject_unknown_keys(map, &["op", "lhs", "rhs"])?;
                Ok(Self::Eq {
                    lhs: Box::new(Self::from_json_value(req_field(map, "lhs")?)?),
                    rhs: Box::new(Self::from_json_value(req_field(map, "rhs")?)?),
                })
            }
            "not" => {
                reject_unknown_keys(map, &["op", "expr"])?;
                Ok(Self::Not(Box::new(Self::from_json_value(req_field(
                    map, "expr",
                )?)?)))
            }
            "and" => {
                reject_unknown_keys(map, &["op", "lhs", "rhs"])?;
                Ok(Self::And {
                    lhs: Box::new(Self::from_json_value(req_field(map, "lhs")?)?),
                    rhs: Box::new(Self::from_json_value(req_field(map, "rhs")?)?),
                })
            }
            "or" => {
                reject_unknown_keys(map, &["op", "lhs", "rhs"])?;
                Ok(Self::Or {
                    lhs: Box::new(Self::from_json_value(req_field(map, "lhs")?)?),
                    rhs: Box::new(Self::from_json_value(req_field(map, "rhs")?)?),
                })
            }
            "ext" => {
                reject_unknown_keys(map, &["op", "name", "args"])?;
                let name = req_str(map, "name")?.to_owned();
                let mut args = Vec::new();
                for arg in req_arr(map, "args")? {
                    args.push(Self::from_json_value(arg)?);
                }
                Ok(Self::ExtensionCall { name, args })
            }
            _ => Err(AuthzCodecError::InvalidField("op")),
        }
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

impl AuthzInput {
    /// Encode the complete authorization input into a canonical [`JsonValue::Object`].
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
        let mut entity_types = BTreeMap::new();
        for (name, es) in &self.schema.entity_types {
            let mut es_obj = BTreeMap::new();
            es_obj.insert("attrs".to_owned(), encode_attr_type_map(&es.attrs));
            es_obj.insert(
                "allowed_parent_types".to_owned(),
                encode_string_set(&es.allowed_parent_types),
            );
            entity_types.insert(name.clone(), JsonValue::Object(es_obj));
        }

        let mut actions = BTreeMap::new();
        for (name, ac) in &self.schema.actions {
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

        let mut sorted_policies: Vec<&Policy> = self.policies.iter().collect();
        sorted_policies.sort();
        let policies = sorted_policies
            .into_iter()
            .map(|p| {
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
                po.insert(
                    "condition".to_owned(),
                    match &p.condition {
                        Some(expr) => expr.to_json_value(),
                        None => JsonValue::Null,
                    },
                );
                JsonValue::Object(po)
            })
            .collect();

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
            "actual_policy_digest".to_owned(),
            JsonValue::String(self.revisions.actual_policy_digest.to_hex()),
        );
        rev_map.insert(
            "expected_schema_digest".to_owned(),
            JsonValue::String(self.revisions.expected_schema_digest.to_hex()),
        );
        rev_map.insert(
            "actual_schema_digest".to_owned(),
            JsonValue::String(self.revisions.actual_schema_digest.to_hex()),
        );

        let mut budget_map = BTreeMap::new();
        budget_map.insert(
            "max_input_bytes".to_owned(),
            usize_to_json(self.budget.max_input_bytes),
        );
        budget_map.insert(
            "max_policies".to_owned(),
            usize_to_json(self.budget.max_policies),
        );
        budget_map.insert(
            "max_entities".to_owned(),
            usize_to_json(self.budget.max_entities),
        );
        budget_map.insert(
            "max_ast_nodes".to_owned(),
            usize_to_json(self.budget.max_ast_nodes),
        );
        budget_map.insert(
            "max_nesting_depth".to_owned(),
            usize_to_json(self.budget.max_nesting_depth),
        );

        let mut root = BTreeMap::new();
        root.insert("schema".to_owned(), JsonValue::Object(schema_obj));
        root.insert("policies".to_owned(), JsonValue::Array(policies));
        root.insert("entities".to_owned(), JsonValue::Array(entities));
        root.insert("request".to_owned(), JsonValue::Object(req_map));
        root.insert("revisions".to_owned(), JsonValue::Object(rev_map));
        root.insert("budget".to_owned(), JsonValue::Object(budget_map));
        JsonValue::Object(root)
    }

    /// Serialize this input into canonical MCJ-1 JSON text.
    ///
    /// # Errors
    ///
    /// Returns [`Mcj1Error`] if canonicalization exceeds MCJ-1 bounds.
    pub fn to_canonical_json(&self) -> Result<String, Mcj1Error> {
        self.to_json_value().to_canonical_string()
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
            &[
                "expected_policy_digest",
                "actual_policy_digest",
                "expected_schema_digest",
                "actual_schema_digest",
            ],
        )?;
        let revisions = SnapshotRevisions {
            expected_policy_digest: Sha256Digest::from_hex(req_str(
                rev_map,
                "expected_policy_digest",
            )?)
            .map_err(|_| AuthzCodecError::InvalidField("expected_policy_digest"))?,
            actual_policy_digest: Sha256Digest::from_hex(req_str(rev_map, "actual_policy_digest")?)
                .map_err(|_| AuthzCodecError::InvalidField("actual_policy_digest"))?,
            expected_schema_digest: Sha256Digest::from_hex(req_str(
                rev_map,
                "expected_schema_digest",
            )?)
            .map_err(|_| AuthzCodecError::InvalidField("expected_schema_digest"))?,
            actual_schema_digest: Sha256Digest::from_hex(req_str(rev_map, "actual_schema_digest")?)
                .map_err(|_| AuthzCodecError::InvalidField("actual_schema_digest"))?,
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
        let budget = EvalBudget {
            max_input_bytes: json_to_usize(
                req_field(budget_map, "max_input_bytes")?,
                "max_input_bytes",
            )?,
            max_policies: json_to_usize(req_field(budget_map, "max_policies")?, "max_policies")?,
            max_entities: json_to_usize(req_field(budget_map, "max_entities")?, "max_entities")?,
            max_ast_nodes: json_to_usize(req_field(budget_map, "max_ast_nodes")?, "max_ast_nodes")?,
            max_nesting_depth: json_to_usize(
                req_field(budget_map, "max_nesting_depth")?,
                "max_nesting_depth",
            )?,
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
                actual_policy_digest: digest,
                expected_schema_digest: digest,
                actual_schema_digest: digest,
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
                r#""actual_policy_digest":"3333333333333333333333333333333333333333333333333333333333333333""#,
                r#""actual_policy_digest":"zz""#,
                "actual_policy_digest",
            ),
            (
                r#""expected_schema_digest":"3333333333333333333333333333333333333333333333333333333333333333""#,
                r#""expected_schema_digest":"zz""#,
                "expected_schema_digest",
            ),
            (
                r#""actual_schema_digest":"3333333333333333333333333333333333333333333333333333333333333333""#,
                r#""actual_schema_digest":"zz""#,
                "actual_schema_digest",
            ),
            (
                r#""max_policies":128"#,
                r#""max_policies":-1"#,
                "max_policies",
            ),
            (
                r#""max_entities":512"#,
                r#""max_entities":"512""#,
                "max_entities",
            ),
        ] {
            let mutated = valid_json.replacen(from, to, 1);
            assert_eq!(
                AuthzInput::from_json_str(&mutated),
                Err(AuthzCodecError::InvalidField(expected_field)),
                "replacement `{from}` -> `{to}` must fail on `{expected_field}`"
            );
        }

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
}

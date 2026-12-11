//! Independent, zero-dependency reference authorization evaluator for differential testing.
//!
//! `munio-authz-ref` deliberately shares no types or code with `munio-authz` or
//! `munio-contracts`. It uses straightforward, unoptimized algorithms (linear entity lookups,
//! explicit fixpoint reachability, and simple recursive AST evaluation bounded by the hard
//! nesting cap) so differential tests against `munio-authz` expose semantic or boundary drift.
//!
//! # Security
//!
//! This crate is **strictly test-only** (`publish = false`) and contains a standalone reference
//! SHA-256 implementation (`RefSha256`) intended solely for offline differential verification.
//! It MUST NEVER be added to `[dependencies]` or `[build-dependencies]` of any production crate
//! (enforced by `cargo xtask policy-check`).

#![forbid(unsafe_code)]

use std::cmp::Ordering;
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

/// Canonical lowercase nil tenant UUID refused as an entity tenant.
pub const REF_NIL_TENANT_UUID: &str = "00000000-0000-0000-0000-000000000000";

/// Domain separation tag for canonical authorization input hashing.
pub const REF_DOMAIN_AUTHZ_INPUT_SHA256: &[u8] = b"munio:authz:input:mcj1:sha256:v1\0";

/// Domain separation tag for canonical policy-set snapshot hashing.
pub const REF_DOMAIN_AUTHZ_POLICY_SNAPSHOT_SHA256: &[u8] =
    b"munio:authz:policy-snapshot:mcj1:sha256:v1\0";

/// Domain separation tag for canonical schema snapshot hashing.
pub const REF_DOMAIN_AUTHZ_SCHEMA_SNAPSHOT_SHA256: &[u8] =
    b"munio:authz:schema-snapshot:mcj1:sha256:v1\0";

/// Domain separation tag for canonical entity-store snapshot hashing.
pub const REF_DOMAIN_AUTHZ_ENTITIES_SNAPSHOT_SHA256: &[u8] =
    b"munio:authz:entities-snapshot:mcj1:sha256:v1\0";

const REF_MCJ1_MAX_DEPTH: usize = 64;
const REF_MCJ1_MAX_NODES: usize = 65_536;
const REF_MCJ1_MAX_STRING_BYTES: usize = 1024 * 1024;
const REF_MCJ1_MIN_SAFE_INT: i64 = -9_007_199_254_740_991;
const REF_MCJ1_MAX_SAFE_INT: i64 = 9_007_199_254_740_991;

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
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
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
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RefPolicyEffect {
    /// Permit policy.
    Permit,
    /// Forbid policy.
    Forbid,
}

/// Reference scope head constraint.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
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

impl RefExpr {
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

impl Eq for RefExpr {}

impl PartialOrd for RefExpr {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for RefExpr {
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
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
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
    /// Expected entity-store digest.
    pub expected_entities_digest: [u8; 32],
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
    /// Acting principal tenant string, or `None` when absent, nil, or ambiguous.
    pub principal_tenant: Option<String>,
    /// Target resource tenant string, or `None` when absent, nil, or ambiguous.
    pub resource_tenant: Option<String>,
    /// Sorted determining policy IDs.
    pub determining_policy_ids: BTreeSet<String>,
    /// Sorted diagnostic policy IDs.
    pub diagnostic_policy_ids: BTreeSet<String>,
}

// =========================================================================
// Independent FIPS 180-4 SHA-256 implementation (zero external dependencies)
// =========================================================================

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

struct RefSha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl RefSha256 {
    const fn new() -> Self {
        Self {
            state: [
                0x6a09_e667,
                0xbb67_ae85,
                0x3c6e_f372,
                0xa54f_f53a,
                0x510e_527f,
                0x9b05_688c,
                0x1f83_d9ab,
                0x5be0_cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        let (chunks, _) = block.as_chunks::<4>();
        for (slot, chunk) in w.iter_mut().take(16).zip(chunks) {
            *slot = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    fn update(&mut self, data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);
        let mut offset = 0usize;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            offset += take;
            if self.buf_len == 64 {
                let block = self.buf;
                Self::compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        while offset + 64 <= data.len() {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[offset..offset + 64]);
            Self::compress(&mut self.state, &block);
            offset += 64;
        }
        if offset < data.len() {
            let rem = data.len() - offset;
            self.buf[..rem].copy_from_slice(&data[offset..]);
            self.buf_len = rem;
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            Self::compress(&mut self.state, &block);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        Self::compress(&mut self.state, &block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            let bytes = word.to_be_bytes();
            out[i * 4..i * 4 + 4].copy_from_slice(&bytes);
        }
        out
    }
}

/// Compute a domain-separated SHA-256 digest (`SHA-256(domain || payload)`) independently of
/// `munio-crypto`.
#[must_use]
pub fn ref_sha256_domain(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hasher = RefSha256::new();
    hasher.update(domain);
    hasher.update(payload);
    hasher.finalize()
}

// =========================================================================
// Independent streaming bounded MCJ-1 canonical serializer
// =========================================================================

const fn hex_nibble(n: u8) -> u8 {
    match n & 0x0F {
        0..=9 => b'0' + (n & 0x0F),
        v => b'a' + (v - 10),
    }
}

fn hex_encode_32(bytes: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(char::from(hex_nibble(b >> 4)));
        out.push(char::from(hex_nibble(b)));
    }
    out
}

fn cmp_utf16(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

fn validate_safe_int(n: i64) -> Result<i64, ()> {
    if !(REF_MCJ1_MIN_SAFE_INT..=REF_MCJ1_MAX_SAFE_INT).contains(&n) {
        Err(())
    } else {
        Ok(n)
    }
}

fn validate_usize_safe(val: usize) -> Result<i64, ()> {
    let n = i64::try_from(val).map_err(|_| ())?;
    validate_safe_int(n)
}

enum RefExprStreamFrame<'a> {
    Visit {
        expr: &'a RefExpr,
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

struct RefMcj1Writer {
    out: String,
    max_output_bytes: usize,
    node_count: usize,
    string_bytes: usize,
}

impl RefMcj1Writer {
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

    fn push_str(&mut self, s: &str) -> Result<(), ()> {
        let next = self.out.len().saturating_add(s.len());
        if next > self.max_output_bytes {
            return Err(());
        }
        self.out.push_str(s);
        Ok(())
    }

    fn push_char(&mut self, ch: char) -> Result<(), ()> {
        let mut buf = [0u8; 4];
        self.push_str(ch.encode_utf8(&mut buf))
    }

    fn account_node(&mut self) -> Result<(), ()> {
        self.node_count = self.node_count.saturating_add(1);
        if self.node_count > REF_MCJ1_MAX_NODES {
            return Err(());
        }
        Ok(())
    }

    fn account_string_bytes(&mut self, added: usize) -> Result<(), ()> {
        let next = self.string_bytes.saturating_add(added);
        if next > REF_MCJ1_MAX_STRING_BYTES {
            return Err(());
        }
        self.string_bytes = next;
        Ok(())
    }

    const fn check_depth(depth: usize) -> Result<(), ()> {
        if depth > REF_MCJ1_MAX_DEPTH {
            Err(())
        } else {
            Ok(())
        }
    }

    fn write_escaped_str(&mut self, s: &str) -> Result<(), ()> {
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
                c if u32::from(c) < 0x20 => {
                    let code = u8::try_from(u32::from(c)).map_err(|_| ())?;
                    let esc = [
                        b'\\',
                        b'u',
                        b'0',
                        b'0',
                        hex_nibble(code >> 4),
                        hex_nibble(code),
                    ];
                    let esc_str = std::str::from_utf8(&esc).map_err(|_| ())?;
                    self.push_str(esc_str)?;
                }
                c => self.push_char(c)?,
            }
        }
        self.push_char('"')
    }

    fn write_key(&mut self, key: &str, comma: bool) -> Result<(), ()> {
        if comma {
            self.push_char(',')?;
        }
        self.account_string_bytes(key.len())?;
        self.write_escaped_str(key)?;
        self.push_char(':')
    }

    fn write_null(&mut self, depth: usize) -> Result<(), ()> {
        Self::check_depth(depth)?;
        self.account_node()?;
        self.push_str("null")
    }

    fn write_bool(&mut self, val: bool, depth: usize) -> Result<(), ()> {
        Self::check_depth(depth)?;
        self.account_node()?;
        self.push_str(if val { "true" } else { "false" })
    }

    fn write_int(&mut self, val: i64, depth: usize) -> Result<(), ()> {
        Self::check_depth(depth)?;
        self.account_node()?;
        let checked = validate_safe_int(val)?;
        self.push_str(&checked.to_string())
    }

    fn write_string(&mut self, val: &str, depth: usize) -> Result<(), ()> {
        Self::check_depth(depth)?;
        self.account_node()?;
        self.account_string_bytes(val.len())?;
        self.write_escaped_str(val)
    }

    fn open_object(&mut self, depth: usize) -> Result<(), ()> {
        Self::check_depth(depth)?;
        self.account_node()?;
        Self::check_depth(depth.saturating_add(1))?;
        self.push_char('{')
    }

    fn open_array(&mut self, depth: usize) -> Result<(), ()> {
        Self::check_depth(depth)?;
        self.account_node()?;
        Self::check_depth(depth.saturating_add(1))?;
        self.push_char('[')
    }

    fn write_string_set(&mut self, set: &BTreeSet<String>, depth: usize) -> Result<(), ()> {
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

    fn write_entity_uid(&mut self, uid: &RefEntityUid, depth: usize) -> Result<(), ()> {
        self.open_object(depth)?;
        let child_depth = depth.saturating_add(1);
        self.write_key("id", false)?;
        self.write_string(&uid.id, child_depth)?;
        self.write_key("type", true)?;
        self.write_string(&uid.entity_type, child_depth)?;
        self.push_char('}')
    }

    fn write_attr_type(&mut self, ty: &RefAttrType, depth: usize) -> Result<(), ()> {
        self.open_object(depth)?;
        let child_depth = depth.saturating_add(1);
        match ty {
            RefAttrType::Bool => {
                self.write_key("kind", false)?;
                self.write_string("bool", child_depth)?;
            }
            RefAttrType::Int => {
                self.write_key("kind", false)?;
                self.write_string("int", child_depth)?;
            }
            RefAttrType::String => {
                self.write_key("kind", false)?;
                self.write_string("string", child_depth)?;
            }
            RefAttrType::EntityRef(et) => {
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
        map: &BTreeMap<String, RefAttrType>,
        depth: usize,
    ) -> Result<(), ()> {
        self.open_object(depth)?;
        let child_depth = depth.saturating_add(1);
        let mut entries: Vec<(&String, &RefAttrType)> = map.iter().collect();
        entries.sort_by(|(a, _), (b, _)| cmp_utf16(a, b));
        for (idx, (k, v)) in entries.into_iter().enumerate() {
            self.write_key(k, idx > 0)?;
            self.write_attr_type(v, child_depth)?;
        }
        self.push_char('}')
    }

    fn write_value(&mut self, val: &RefValue, depth: usize) -> Result<(), ()> {
        self.open_object(depth)?;
        let child_depth = depth.saturating_add(1);
        match val {
            RefValue::Bool(b) => {
                self.write_key("kind", false)?;
                self.write_string("bool", child_depth)?;
                self.write_key("value", true)?;
                self.write_bool(*b, child_depth)?;
            }
            RefValue::Int(n) => {
                self.write_key("kind", false)?;
                self.write_string("int", child_depth)?;
                self.write_key("value", true)?;
                self.write_int(*n, child_depth)?;
            }
            RefValue::String(s) => {
                self.write_key("kind", false)?;
                self.write_string("string", child_depth)?;
                self.write_key("value", true)?;
                self.write_string(s, child_depth)?;
            }
            RefValue::Entity(uid) => {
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
        map: &BTreeMap<String, RefValue>,
        depth: usize,
    ) -> Result<(), ()> {
        self.open_object(depth)?;
        let child_depth = depth.saturating_add(1);
        let mut entries: Vec<(&String, &RefValue)> = map.iter().collect();
        entries.sort_by(|(a, _), (b, _)| cmp_utf16(a, b));
        for (idx, (k, v)) in entries.into_iter().enumerate() {
            self.write_key(k, idx > 0)?;
            self.write_value(v, child_depth)?;
        }
        self.push_char('}')
    }

    fn write_scope(&mut self, scope: &RefScopeConstraint, depth: usize) -> Result<(), ()> {
        self.open_object(depth)?;
        let child_depth = depth.saturating_add(1);
        match scope {
            RefScopeConstraint::Any => {
                self.write_key("op", false)?;
                self.write_string("any", child_depth)?;
            }
            RefScopeConstraint::Equals(uid) => {
                self.write_key("entity", false)?;
                self.write_entity_uid(uid, child_depth)?;
                self.write_key("op", true)?;
                self.write_string("eq", child_depth)?;
            }
            RefScopeConstraint::In(uid) => {
                self.write_key("entity", false)?;
                self.write_entity_uid(uid, child_depth)?;
                self.write_key("op", true)?;
                self.write_string("in", child_depth)?;
            }
        }
        self.push_char('}')
    }

    fn write_schema(&mut self, schema: &RefSchema, depth: usize) -> Result<(), ()> {
        self.open_object(depth)?;
        let child_depth = depth.saturating_add(1);

        self.write_key("actions", false)?;
        self.open_object(child_depth)?;
        let act_depth = child_depth.saturating_add(1);
        let act_field_depth = act_depth.saturating_add(1);
        let mut actions: Vec<(&String, &RefActionSchema)> = schema.actions.iter().collect();
        actions.sort_by(|(a, _), (b, _)| cmp_utf16(a, b));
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

        self.write_key("entity_types", true)?;
        self.open_object(child_depth)?;
        let et_depth = child_depth.saturating_add(1);
        let et_field_depth = et_depth.saturating_add(1);
        let mut entity_types: Vec<(&String, &RefEntitySchema)> =
            schema.entity_types.iter().collect();
        entity_types.sort_by(|(a, _), (b, _)| cmp_utf16(a, b));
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

    fn write_expr_leaf(&mut self, expr: &RefExpr, json_depth: usize) -> Result<bool, ()> {
        let child_depth = json_depth.saturating_add(1);
        match expr {
            RefExpr::Bool(b) => {
                self.open_object(json_depth)?;
                self.write_key("op", false)?;
                self.write_string("bool", child_depth)?;
                self.write_key("value", true)?;
                self.write_bool(*b, child_depth)?;
                self.push_char('}')?;
                Ok(true)
            }
            RefExpr::Int(n) => {
                self.open_object(json_depth)?;
                self.write_key("op", false)?;
                self.write_string("int", child_depth)?;
                self.write_key("value", true)?;
                self.write_int(*n, child_depth)?;
                self.push_char('}')?;
                Ok(true)
            }
            RefExpr::String(s) => {
                self.open_object(json_depth)?;
                self.write_key("op", false)?;
                self.write_string("string", child_depth)?;
                self.write_key("value", true)?;
                self.write_string(s, child_depth)?;
                self.push_char('}')?;
                Ok(true)
            }
            RefExpr::Entity(uid) => {
                self.open_object(json_depth)?;
                self.write_key("op", false)?;
                self.write_string("entity", child_depth)?;
                self.write_key("value", true)?;
                self.write_entity_uid(uid, child_depth)?;
                self.push_char('}')?;
                Ok(true)
            }
            RefExpr::Principal => {
                self.open_object(json_depth)?;
                self.write_key("op", false)?;
                self.write_string("principal", child_depth)?;
                self.push_char('}')?;
                Ok(true)
            }
            RefExpr::Action => {
                self.open_object(json_depth)?;
                self.write_key("op", false)?;
                self.write_string("action", child_depth)?;
                self.push_char('}')?;
                Ok(true)
            }
            RefExpr::Resource => {
                self.open_object(json_depth)?;
                self.write_key("op", false)?;
                self.write_string("resource", child_depth)?;
                self.push_char('}')?;
                Ok(true)
            }
            RefExpr::ContextAttr(attr) => {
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
        root: &RefExpr,
        start_json_depth: usize,
        max_expr_depth: usize,
        remaining_ast_nodes: &mut usize,
    ) -> Result<(), ()> {
        let mut work = vec![RefExprStreamFrame::Visit {
            expr: root,
            expr_depth: 1,
            json_depth: start_json_depth,
        }];
        while let Some(frame) = work.pop() {
            match frame {
                RefExprStreamFrame::Comma => self.push_char(',')?,
                RefExprStreamFrame::CommaKey(key) => self.write_key(key, true)?,
                RefExprStreamFrame::CommaKeyStr {
                    key,
                    val,
                    json_depth,
                } => {
                    self.write_key(key, true)?;
                    self.write_string(val, json_depth)?;
                }
                RefExprStreamFrame::EndObject => self.push_char('}')?,
                RefExprStreamFrame::EndArray => self.push_char(']')?,
                RefExprStreamFrame::Visit {
                    expr,
                    expr_depth,
                    json_depth,
                } => {
                    if expr_depth > max_expr_depth || *remaining_ast_nodes == 0 {
                        return Err(());
                    }
                    *remaining_ast_nodes -= 1;

                    if self.write_expr_leaf(expr, json_depth)? {
                        continue;
                    }

                    let next_expr_depth = expr_depth.saturating_add(1);
                    let child_json_depth = json_depth.saturating_add(1);
                    match expr {
                        RefExpr::GetAttr { target, attr } | RefExpr::HasAttr { target, attr } => {
                            let op = if matches!(expr, RefExpr::GetAttr { .. }) {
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
                            work.push(RefExprStreamFrame::EndObject);
                            work.push(RefExprStreamFrame::Visit {
                                expr: target,
                                expr_depth: next_expr_depth,
                                json_depth: child_json_depth,
                            });
                        }
                        RefExpr::Not(inner) => {
                            self.open_object(json_depth)?;
                            self.write_key("expr", false)?;
                            work.push(RefExprStreamFrame::EndObject);
                            work.push(RefExprStreamFrame::CommaKeyStr {
                                key: "op",
                                val: "not",
                                json_depth: child_json_depth,
                            });
                            work.push(RefExprStreamFrame::Visit {
                                expr: inner,
                                expr_depth: next_expr_depth,
                                json_depth: child_json_depth,
                            });
                        }
                        RefExpr::In { lhs, rhs }
                        | RefExpr::Eq { lhs, rhs }
                        | RefExpr::And { lhs, rhs }
                        | RefExpr::Or { lhs, rhs } => {
                            let op = match expr {
                                RefExpr::In { .. } => "in",
                                RefExpr::Eq { .. } => "eq",
                                RefExpr::And { .. } => "and",
                                _ => "or",
                            };
                            self.open_object(json_depth)?;
                            self.write_key("lhs", false)?;
                            work.push(RefExprStreamFrame::EndObject);
                            work.push(RefExprStreamFrame::Visit {
                                expr: rhs,
                                expr_depth: next_expr_depth,
                                json_depth: child_json_depth,
                            });
                            work.push(RefExprStreamFrame::CommaKey("rhs"));
                            work.push(RefExprStreamFrame::CommaKeyStr {
                                key: "op",
                                val: op,
                                json_depth: child_json_depth,
                            });
                            work.push(RefExprStreamFrame::Visit {
                                expr: lhs,
                                expr_depth: next_expr_depth,
                                json_depth: child_json_depth,
                            });
                        }
                        RefExpr::ExtensionCall { name, args } => {
                            let arg_json_depth = child_json_depth.saturating_add(1);
                            self.open_object(json_depth)?;
                            self.write_key("args", false)?;
                            self.open_array(child_json_depth)?;
                            work.push(RefExprStreamFrame::EndObject);
                            work.push(RefExprStreamFrame::CommaKeyStr {
                                key: "op",
                                val: "ext",
                                json_depth: child_json_depth,
                            });
                            work.push(RefExprStreamFrame::CommaKeyStr {
                                key: "name",
                                val: name,
                                json_depth: child_json_depth,
                            });
                            work.push(RefExprStreamFrame::EndArray);
                            for (idx, arg) in args.iter().enumerate().rev() {
                                work.push(RefExprStreamFrame::Visit {
                                    expr: arg,
                                    expr_depth: next_expr_depth,
                                    json_depth: arg_json_depth,
                                });
                                if idx > 0 {
                                    work.push(RefExprStreamFrame::Comma);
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

    fn write_policies(&mut self, policies: &[RefPolicy], depth: usize) -> Result<(), ()> {
        if policies.len() > REF_HARD_MAX_POLICIES {
            return Err(());
        }
        let mut sorted: Vec<&RefPolicy> = policies.iter().collect();
        sorted.sort();
        let mut remaining_ast_nodes = REF_HARD_MAX_AST_NODES;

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
                    REF_HARD_MAX_NESTING_DEPTH,
                    &mut remaining_ast_nodes,
                )?,
                None => self.write_null(field_depth)?,
            }
            self.write_key("effect", true)?;
            self.write_string(
                match p.effect {
                    RefPolicyEffect::Permit => "permit",
                    RefPolicyEffect::Forbid => "forbid",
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

    fn write_entities(&mut self, entities: &[RefEntityRecord], depth: usize) -> Result<(), ()> {
        if entities.len() > REF_HARD_MAX_ENTITIES {
            return Err(());
        }
        let mut sorted: Vec<&RefEntityRecord> = entities.iter().collect();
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
            self.write_string(&e.tenant, field_depth)?;
            self.write_key("uid", true)?;
            self.write_entity_uid(&e.uid, field_depth)?;
            self.push_char('}')?;
        }
        self.push_char(']')
    }

    fn write_input(&mut self, input: &RefAuthzInput) -> Result<(), ()> {
        if input.entities.len() > REF_HARD_MAX_ENTITIES {
            return Err(());
        }
        self.open_object(0)?;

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

        self.write_key("entities", true)?;
        self.write_entities(&input.entities, 1)?;

        self.write_key("policies", true)?;
        self.write_policies(&input.policies, 1)?;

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

        self.write_key("revisions", true)?;
        self.open_object(1)?;
        self.write_key("expected_entities_digest", false)?;
        self.write_string(&hex_encode_32(&input.revisions.expected_entities_digest), 2)?;
        self.write_key("expected_policy_digest", true)?;
        self.write_string(&hex_encode_32(&input.revisions.expected_policy_digest), 2)?;
        self.write_key("expected_schema_digest", true)?;
        self.write_string(&hex_encode_32(&input.revisions.expected_schema_digest), 2)?;
        self.push_char('}')?;

        self.write_key("schema", true)?;
        self.write_schema(&input.schema, 1)?;

        self.push_char('}')
    }
}

/// Serialize `schema` as canonical MCJ-1 JSON bounded to `max_bytes`.
#[must_use]
pub fn ref_canonical_schema_json_bounded(schema: &RefSchema, max_bytes: usize) -> Option<String> {
    let mut writer = RefMcj1Writer::new(max_bytes);
    writer.write_schema(schema, 0).ok()?;
    Some(writer.into_string())
}

/// Serialize `policies` as canonical MCJ-1 JSON bounded to `max_bytes`.
#[must_use]
pub fn ref_canonical_policies_json_bounded(
    policies: &[RefPolicy],
    max_bytes: usize,
) -> Option<String> {
    let mut writer = RefMcj1Writer::new(max_bytes);
    writer.write_policies(policies, 0).ok()?;
    Some(writer.into_string())
}

/// Serialize `entities` as canonical MCJ-1 JSON bounded to `max_bytes`.
#[must_use]
pub fn ref_canonical_entities_json_bounded(
    entities: &[RefEntityRecord],
    max_bytes: usize,
) -> Option<String> {
    let mut writer = RefMcj1Writer::new(max_bytes);
    writer.write_entities(entities, 0).ok()?;
    Some(writer.into_string())
}

/// Serialize `input` as canonical MCJ-1 JSON bounded to `max_bytes`.
#[must_use]
pub fn ref_canonical_input_json_bounded(input: &RefAuthzInput, max_bytes: usize) -> Option<String> {
    let mut writer = RefMcj1Writer::new(max_bytes);
    writer.write_input(input).ok()?;
    Some(writer.into_string())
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

fn find_unique_entity_tenant(entities: &[RefEntityRecord], uid: &RefEntityUid) -> Option<String> {
    let mut found: Option<&str> = None;
    for entity in entities {
        if entity.uid == *uid {
            if entity.tenant == REF_NIL_TENANT_UUID {
                return None;
            }
            match found {
                None => found = Some(entity.tenant.as_str()),
                Some(prev) if prev == entity.tenant => {}
                Some(_) => return None,
            }
        }
    }
    found.map(str::to_owned)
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

fn ref_validate_expr_entity_literals(
    root: &RefExpr,
    schema: &RefSchema,
) -> Result<(), RefDenyReason> {
    let mut stack: Vec<&RefExpr> = vec![root];
    while let Some(expr) = stack.pop() {
        match expr {
            RefExpr::Entity(uid) => {
                if !uid_ok(uid) {
                    return Err(RefDenyReason::Validation);
                }
                if uid.entity_type == REF_ACTION_ENTITY_TYPE {
                    if !schema.actions.contains_key(&uid.id) {
                        return Err(RefDenyReason::Validation);
                    }
                } else if !schema.entity_types.contains_key(&uid.entity_type) {
                    return Err(RefDenyReason::Validation);
                }
            }
            RefExpr::GetAttr { target, .. } | RefExpr::HasAttr { target, .. } => {
                stack.push(target);
            }
            RefExpr::Not(inner) => stack.push(inner),
            RefExpr::In { lhs, rhs }
            | RefExpr::Eq { lhs, rhs }
            | RefExpr::And { lhs, rhs }
            | RefExpr::Or { lhs, rhs } => {
                stack.push(rhs);
                stack.push(lhs);
            }
            RefExpr::ExtensionCall { args, .. } => {
                for arg in args {
                    stack.push(arg);
                }
            }
            RefExpr::Bool(_)
            | RefExpr::Int(_)
            | RefExpr::String(_)
            | RefExpr::Principal
            | RefExpr::Action
            | RefExpr::Resource
            | RefExpr::ContextAttr(_) => {}
        }
    }
    Ok(())
}

fn ref_scope_entity_absent(constraint: &RefScopeConstraint, entities: &[RefEntityRecord]) -> bool {
    match constraint {
        RefScopeConstraint::Any => false,
        RefScopeConstraint::Equals(u) | RefScopeConstraint::In(u) => {
            find_entity(entities, u).is_none()
        }
    }
}

fn ref_expr_has_absent_stored_entity_literal(root: &RefExpr, entities: &[RefEntityRecord]) -> bool {
    let mut stack: Vec<&RefExpr> = vec![root];
    while let Some(expr) = stack.pop() {
        match expr {
            RefExpr::Entity(uid) => {
                if uid.entity_type != REF_ACTION_ENTITY_TYPE && find_entity(entities, uid).is_none()
                {
                    return true;
                }
            }
            RefExpr::GetAttr { target, .. } | RefExpr::HasAttr { target, .. } => {
                stack.push(target);
            }
            RefExpr::Not(inner) => stack.push(inner),
            RefExpr::In { lhs, rhs }
            | RefExpr::Eq { lhs, rhs }
            | RefExpr::And { lhs, rhs }
            | RefExpr::Or { lhs, rhs } => {
                stack.push(rhs);
                stack.push(lhs);
            }
            RefExpr::ExtensionCall { args, .. } => {
                for arg in args {
                    stack.push(arg);
                }
            }
            RefExpr::Bool(_)
            | RefExpr::Int(_)
            | RefExpr::String(_)
            | RefExpr::Principal
            | RefExpr::Action
            | RefExpr::Resource
            | RefExpr::ContextAttr(_) => {}
        }
    }
    false
}

fn ref_scope_has_cross_tenant_entity_literal(
    constraint: &RefScopeConstraint,
    principal_tenant: &str,
    request_resource: &RefEntityUid,
    entities: &[RefEntityRecord],
) -> bool {
    let uid = match constraint {
        RefScopeConstraint::Any => return false,
        RefScopeConstraint::Equals(u) | RefScopeConstraint::In(u) => u,
    };
    uid != request_resource
        && find_entity(entities, uid)
            .is_some_and(|target_rec| target_rec.tenant != principal_tenant)
}

fn ref_expr_has_cross_tenant_entity_literal(
    root: &RefExpr,
    principal_tenant: &str,
    request_resource: &RefEntityUid,
    entities: &[RefEntityRecord],
) -> bool {
    let mut stack: Vec<&RefExpr> = vec![root];
    while let Some(expr) = stack.pop() {
        match expr {
            RefExpr::Entity(uid) => {
                if uid != request_resource
                    && let Some(target_rec) = find_entity(entities, uid)
                    && target_rec.tenant != principal_tenant
                {
                    return true;
                }
            }
            RefExpr::GetAttr { target, .. } | RefExpr::HasAttr { target, .. } => {
                stack.push(target);
            }
            RefExpr::Not(inner) => stack.push(inner),
            RefExpr::In { lhs, rhs }
            | RefExpr::Eq { lhs, rhs }
            | RefExpr::And { lhs, rhs }
            | RefExpr::Or { lhs, rhs } => {
                stack.push(rhs);
                stack.push(lhs);
            }
            RefExpr::ExtensionCall { args, .. } => {
                for arg in args {
                    stack.push(arg);
                }
            }
            RefExpr::Bool(_)
            | RefExpr::Int(_)
            | RefExpr::String(_)
            | RefExpr::Principal
            | RefExpr::Action
            | RefExpr::Resource
            | RefExpr::ContextAttr(_) => {}
        }
    }
    false
}

fn check_admissibility(input: &RefAuthzInput) -> Result<&str, RefDenyReason> {
    // (a) Schema, request, policy, entity, cross-tenant parent, cycle, and context validation.
    for (et_name, es) in &input.schema.entity_types {
        if !token_ok(et_name) || et_name == REF_ACTION_ENTITY_TYPE {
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
        if let Some(cond) = &pol.condition {
            ref_validate_expr_entity_literals(cond, &input.schema)?;
        }
    }

    let mut seen_entities = BTreeSet::new();
    for ent in &input.entities {
        if !uid_ok(&ent.uid) || ent.tenant == REF_NIL_TENANT_UUID || !seen_entities.insert(&ent.uid)
        {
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

    // Cross-tenant parent edge and entity-attribute reference refusal.
    for ent in &input.entities {
        for p in &ent.parents {
            if let Some(parent_rec) = find_entity(&input.entities, p)
                && parent_rec.tenant != ent.tenant
            {
                return Err(RefDenyReason::Validation);
            }
        }
        for v in ent.attrs.values() {
            if let RefValue::Entity(u) = v
                && let Some(target_rec) = find_entity(&input.entities, u)
                && target_rec.tenant != ent.tenant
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

    // Cross-tenant entity references in request context and policy entity literals relative to
    // the principal's tenant (excluding `request.resource`).
    if let Some(principal_rec) = find_entity(&input.entities, &input.request.principal) {
        for v in input.request.context.values() {
            if let RefValue::Entity(u) = v
                && let Some(target_rec) = find_entity(&input.entities, u)
                && target_rec.tenant != principal_rec.tenant
            {
                return Err(RefDenyReason::Validation);
            }
        }
        for pol in &input.policies {
            if ref_scope_has_cross_tenant_entity_literal(
                &pol.principal,
                &principal_rec.tenant,
                &input.request.resource,
                &input.entities,
            ) || ref_scope_has_cross_tenant_entity_literal(
                &pol.resource,
                &principal_rec.tenant,
                &input.request.resource,
                &input.entities,
            ) {
                return Err(RefDenyReason::Validation);
            }
            if let Some(cond) = &pol.condition
                && ref_expr_has_cross_tenant_entity_literal(
                    cond,
                    &principal_rec.tenant,
                    &input.request.resource,
                    &input.entities,
                )
            {
                return Err(RefDenyReason::Validation);
            }
        }
    }

    // (b) Incomplete entity closure and missing required context.
    let Some(principal_rec) = find_entity(&input.entities, &input.request.principal) else {
        return Err(RefDenyReason::IncompleteEntityClosure);
    };
    if find_entity(&input.entities, &input.request.resource).is_none() {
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
    for pol in &input.policies {
        if ref_scope_entity_absent(&pol.principal, &input.entities)
            || ref_scope_entity_absent(&pol.resource, &input.entities)
        {
            return Err(RefDenyReason::IncompleteEntityClosure);
        }
        if let Some(cond) = &pol.condition
            && ref_expr_has_absent_stored_entity_literal(cond, &input.entities)
        {
            return Err(RefDenyReason::IncompleteEntityClosure);
        }
    }
    for rk in action_schema.required_context.keys() {
        if !input.request.context.contains_key(rk) {
            return Err(RefDenyReason::IncompleteContext);
        }
    }

    // (c) Stale snapshot revisions verified directly via independent MCJ-1 + FIPS 180-4 SHA-256.
    // Defer component canonicalization budget failures until all independently boundable snapshot
    // digests have been verified, preserving `StaleSnapshot > UnsupportedLanguageFeature > BudgetExhausted`.
    let mut snapshot_budget_exceeded = false;

    match ref_canonical_schema_json_bounded(&input.schema, REF_HARD_MAX_INPUT_BYTES) {
        Some(schema_json) => {
            if ref_sha256_domain(
                REF_DOMAIN_AUTHZ_SCHEMA_SNAPSHOT_SHA256,
                schema_json.as_bytes(),
            ) != input.revisions.expected_schema_digest
            {
                return Err(RefDenyReason::StaleSnapshot);
            }
        }
        None => snapshot_budget_exceeded = true,
    }

    match ref_canonical_policies_json_bounded(&input.policies, REF_HARD_MAX_INPUT_BYTES) {
        Some(policies_json) => {
            if ref_sha256_domain(
                REF_DOMAIN_AUTHZ_POLICY_SNAPSHOT_SHA256,
                policies_json.as_bytes(),
            ) != input.revisions.expected_policy_digest
            {
                return Err(RefDenyReason::StaleSnapshot);
            }
        }
        None => snapshot_budget_exceeded = true,
    }

    match ref_canonical_entities_json_bounded(&input.entities, REF_HARD_MAX_INPUT_BYTES) {
        Some(entities_json) => {
            if ref_sha256_domain(
                REF_DOMAIN_AUTHZ_ENTITIES_SNAPSHOT_SHA256,
                entities_json.as_bytes(),
            ) != input.revisions.expected_entities_digest
            {
                return Err(RefDenyReason::StaleSnapshot);
            }
        }
        None => snapshot_budget_exceeded = true,
    }

    // (d) Unsupported language features (before budget checks).
    let (total_nodes, max_depth) = check_extensions_and_measure(&input.policies)?;

    // (e) Budget checks clamped across all five hard ceilings plus bounded canonicalization.
    if snapshot_budget_exceeded {
        return Err(RefDenyReason::BudgetExhausted);
    }
    let eff_bytes = input.budget.max_input_bytes.min(REF_HARD_MAX_INPUT_BYTES);
    let eff_policies = input.budget.max_policies.min(REF_HARD_MAX_POLICIES);
    let eff_entities = input.budget.max_entities.min(REF_HARD_MAX_ENTITIES);
    let eff_nodes = input.budget.max_ast_nodes.min(REF_HARD_MAX_AST_NODES);
    let eff_depth = input
        .budget
        .max_nesting_depth
        .min(REF_HARD_MAX_NESTING_DEPTH);
    if input.policies.len() > eff_policies
        || input.entities.len() > eff_entities
        || total_nodes > eff_nodes
        || max_depth > eff_depth
    {
        return Err(RefDenyReason::BudgetExhausted);
    }
    if ref_canonical_input_json_bounded(input, eff_bytes).is_none() {
        return Err(RefDenyReason::BudgetExhausted);
    }

    Ok(principal_rec.tenant.as_str())
}

fn eval_expr(
    expr: &RefExpr,
    req: &RefRequest,
    entities: &[RefEntityRecord],
    principal_tenant: &str,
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
            let RefValue::Entity(u) = eval_expr(target, req, entities, principal_tenant)? else {
                return Err(());
            };
            let rec = find_entity(entities, &u).ok_or(())?;
            if rec.tenant != principal_tenant {
                return Err(());
            }
            rec.attrs.get(attr).cloned().ok_or(())
        }
        RefExpr::HasAttr { target, attr } => {
            let RefValue::Entity(u) = eval_expr(target, req, entities, principal_tenant)? else {
                return Err(());
            };
            let rec = find_entity(entities, &u).ok_or(())?;
            if rec.tenant != principal_tenant {
                return Err(());
            }
            Ok(RefValue::Bool(rec.attrs.contains_key(attr)))
        }
        RefExpr::In { lhs, rhs } => {
            let RefValue::Entity(lu) = eval_expr(lhs, req, entities, principal_tenant)? else {
                return Err(());
            };
            let RefValue::Entity(ru) = eval_expr(rhs, req, entities, principal_tenant)? else {
                return Err(());
            };
            Ok(RefValue::Bool(ref_in_hierarchy(entities, &lu, &ru)))
        }
        RefExpr::Eq { lhs, rhs } => {
            let lv = eval_expr(lhs, req, entities, principal_tenant)?;
            let rv = eval_expr(rhs, req, entities, principal_tenant)?;
            Ok(RefValue::Bool(lv == rv))
        }
        RefExpr::Not(inner) => match eval_expr(inner, req, entities, principal_tenant)? {
            RefValue::Bool(b) => Ok(RefValue::Bool(!b)),
            _ => Err(()),
        },
        RefExpr::And { lhs, rhs } => {
            let RefValue::Bool(lb) = eval_expr(lhs, req, entities, principal_tenant)? else {
                return Err(());
            };
            if !lb {
                return Ok(RefValue::Bool(false));
            }
            let RefValue::Bool(rb) = eval_expr(rhs, req, entities, principal_tenant)? else {
                return Err(());
            };
            Ok(RefValue::Bool(rb))
        }
        RefExpr::Or { lhs, rhs } => {
            let RefValue::Bool(lb) = eval_expr(lhs, req, entities, principal_tenant)? else {
                return Err(());
            };
            if lb {
                return Ok(RefValue::Bool(true));
            }
            let RefValue::Bool(rb) = eval_expr(rhs, req, entities, principal_tenant)? else {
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

/// Evaluate `input` with the independent zero-dependency reference oracle.
///
/// Snapshot freshness digests and canonical input byte bounds are derived directly inside the
/// oracle using its own streaming MCJ-1 encoder and FIPS 180-4 SHA-256 implementation.
#[must_use]
pub fn evaluate(input: &RefAuthzInput) -> RefDecisionRecord {
    let principal_tenant = find_unique_entity_tenant(&input.entities, &input.request.principal);
    let resource_tenant = find_unique_entity_tenant(&input.entities, &input.request.resource);
    let tenant_equal = matches!(
        (&principal_tenant, &resource_tenant),
        (Some(p), Some(r)) if p == r
    );

    let admitted_principal_tenant = match check_admissibility(input) {
        Ok(pt) => pt,
        Err(reason) => {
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
    };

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
            Some(cond) => {
                match eval_expr(
                    cond,
                    &input.request,
                    &input.entities,
                    admitted_principal_tenant,
                ) {
                    Ok(RefValue::Bool(b)) => Ok(b),
                    _ => Err(()),
                }
            }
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

    fn sync_ref_revisions(input: &mut RefAuthzInput) {
        if let Some(s) = ref_canonical_schema_json_bounded(&input.schema, REF_HARD_MAX_INPUT_BYTES)
        {
            input.revisions.expected_schema_digest =
                ref_sha256_domain(REF_DOMAIN_AUTHZ_SCHEMA_SNAPSHOT_SHA256, s.as_bytes());
        }
        if let Some(p) =
            ref_canonical_policies_json_bounded(&input.policies, REF_HARD_MAX_INPUT_BYTES)
        {
            input.revisions.expected_policy_digest =
                ref_sha256_domain(REF_DOMAIN_AUTHZ_POLICY_SNAPSHOT_SHA256, p.as_bytes());
        }
        if let Some(e) =
            ref_canonical_entities_json_bounded(&input.entities, REF_HARD_MAX_INPUT_BYTES)
        {
            input.revisions.expected_entities_digest =
                ref_sha256_domain(REF_DOMAIN_AUTHZ_ENTITIES_SNAPSHOT_SHA256, e.as_bytes());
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
        let mut input = RefAuthzInput {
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
                expected_policy_digest: [0u8; 32],
                expected_schema_digest: [0u8; 32],
                expected_entities_digest: [0u8; 32],
            },
            budget: RefBudget {
                max_input_bytes: REF_HARD_MAX_INPUT_BYTES,
                max_policies: REF_HARD_MAX_POLICIES,
                max_entities: REF_HARD_MAX_ENTITIES,
                max_ast_nodes: REF_HARD_MAX_AST_NODES,
                max_nesting_depth: REF_HARD_MAX_NESTING_DEPTH,
            },
        };
        sync_ref_revisions(&mut input);
        input
    }

    #[test]
    fn ref_sha256_matches_nist_fips_180_4_kats() {
        assert_eq!(
            hex_encode_32(&ref_sha256_domain(b"", b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_encode_32(&ref_sha256_domain(b"", b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_encode_32(&ref_sha256_domain(
                b"abcdbcdecdefdefgefghfghighijhijk",
                b"ijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            hex_encode_32(&ref_sha256_domain(REF_DOMAIN_AUTHZ_INPUT_SHA256, b"")),
            "8d0b2d9a24894e585685206e5c22d7fc500dcffc8e3f7780b58f6a8a7d7e818c"
        );
        assert_eq!(
            hex_encode_32(&ref_sha256_domain(
                REF_DOMAIN_AUTHZ_ENTITIES_SNAPSHOT_SHA256,
                b"abc"
            )),
            "498966b08a31dc065209826cf2a2212db5bde5c4f97f862eaef709fb3552cd8d"
        );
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
        let ok = evaluate(&base);
        assert_eq!(ok.decision, RefDecision::Allow);
        assert_eq!(
            ok.principal_tenant.as_deref(),
            Some("0193a8b2-7c4d-7e01-8a9b-0123456789ab")
        );

        // Duplicate same-tenant preserves tenant; conflicting tenant or nil or missing returns None.
        let mut dup_same = base.clone();
        dup_same.entities.push(dup_same.entities[0].clone());
        let r_same = evaluate(&dup_same);
        assert_eq!(r_same.deny_reason, Some(RefDenyReason::Validation));
        assert_eq!(
            r_same.principal_tenant.as_deref(),
            Some(dup_same.entities[0].tenant.as_str())
        );

        let mut dup_conflict = base.clone();
        let mut conflict = dup_conflict.entities[0].clone();
        conflict.tenant = "0193a8b2-7c4d-7e01-8a9b-0123456789ac".to_owned();
        dup_conflict.entities.push(conflict);
        let r_conflict = evaluate(&dup_conflict);
        assert_eq!(r_conflict.deny_reason, Some(RefDenyReason::Validation));
        assert_eq!(r_conflict.principal_tenant, None);
        assert_eq!(
            find_unique_entity_tenant(&base.entities, &uid("User", "missing")),
            None
        );

        let mut nil_tenant = base.clone();
        nil_tenant.entities[0].tenant = REF_NIL_TENANT_UUID.to_owned();
        let r_nil = evaluate(&nil_tenant);
        assert_eq!(r_nil.deny_reason, Some(RefDenyReason::Validation));
        assert_eq!(r_nil.principal_tenant, None);
        assert!(!r_nil.vector.tenant_equal);

        // Freshness mismatch across schema, policies, and entities.
        let mut stale_schema = base.clone();
        stale_schema.revisions.expected_schema_digest = [0x99; 32];
        assert_eq!(
            evaluate(&stale_schema).deny_reason,
            Some(RefDenyReason::StaleSnapshot)
        );
        let mut stale_policy = base.clone();
        stale_policy.revisions.expected_policy_digest = [0x99; 32];
        assert_eq!(
            evaluate(&stale_policy).deny_reason,
            Some(RefDenyReason::StaleSnapshot)
        );
        let mut stale_entities = base.clone();
        stale_entities.revisions.expected_entities_digest = [0x99; 32];
        assert_eq!(
            evaluate(&stale_entities).deny_reason,
            Some(RefDenyReason::StaleSnapshot)
        );

        // Policy canonicalization overflow still gives UnsupportedLanguageFeature precedence.
        let mut with_ext_over = base.clone();
        with_ext_over.policies = (0..=REF_HARD_MAX_POLICIES)
            .map(|i| RefPolicy {
                id: format!("p-{i}"),
                effect: RefPolicyEffect::Permit,
                principal: RefScopeConstraint::Any,
                action: RefScopeConstraint::Any,
                resource: RefScopeConstraint::Any,
                condition: if i == 0 {
                    Some(RefExpr::ExtensionCall {
                        name: "ip".to_owned(),
                        args: vec![],
                    })
                } else {
                    None
                },
            })
            .collect();
        assert_eq!(
            evaluate(&with_ext_over).deny_reason,
            Some(RefDenyReason::UnsupportedLanguageFeature)
        );

        // Exact policy/entity/node/depth/input-bytes boundaries.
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
        sync_ref_revisions(&mut exact);
        assert_eq!(check_extensions_and_measure(&exact.policies), Ok((5, 3)));
        let exact_bytes = ref_canonical_input_json_bounded(&exact, REF_HARD_MAX_INPUT_BYTES)
            .map_or(0, |s| s.len());
        exact.budget = RefBudget {
            max_input_bytes: exact_bytes,
            max_policies: 1,
            max_entities: 2,
            max_ast_nodes: 5,
            max_nesting_depth: 3,
        };
        // Re-measure after setting exact_bytes (digits in budget field may shrink/grow).
        let final_bytes = ref_canonical_input_json_bounded(&exact, REF_HARD_MAX_INPUT_BYTES)
            .map_or(0, |s| s.len());
        exact.budget.max_input_bytes = final_bytes;
        assert_eq!(evaluate(&exact).decision, RefDecision::Allow);

        let mut over_bytes = exact.clone();
        over_bytes.budget.max_input_bytes = final_bytes - 1;
        assert_eq!(
            evaluate(&over_bytes).deny_reason,
            Some(RefDenyReason::BudgetExhausted)
        );

        let mut over_pol = exact.clone();
        over_pol.budget.max_policies = 0;
        assert_eq!(
            evaluate(&over_pol).deny_reason,
            Some(RefDenyReason::BudgetExhausted)
        );

        let mut over_ent = exact.clone();
        over_ent.budget.max_entities = 1;
        assert_eq!(
            evaluate(&over_ent).deny_reason,
            Some(RefDenyReason::BudgetExhausted)
        );

        let mut over_nodes = exact.clone();
        over_nodes.budget.max_ast_nodes = 4;
        assert_eq!(
            evaluate(&over_nodes).deny_reason,
            Some(RefDenyReason::BudgetExhausted)
        );

        let mut over_depth = exact.clone();
        over_depth.budget.max_nesting_depth = 2;
        assert_eq!(
            evaluate(&over_depth).deny_reason,
            Some(RefDenyReason::BudgetExhausted)
        );

        // Hard caps on policies, entities, nodes, and depth cannot be bypassed by oversized budget.
        let mut clamped = base.clone();
        clamped.budget = RefBudget {
            max_input_bytes: usize::MAX,
            max_policies: usize::MAX,
            max_entities: usize::MAX,
            max_ast_nodes: usize::MAX,
            max_nesting_depth: usize::MAX,
        };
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
            evaluate(&hard_pol).deny_reason,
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
            evaluate(&hard_ent).deny_reason,
            Some(RefDenyReason::BudgetExhausted)
        );

        let mut hard_depth = clamped.clone();
        let mut chain = RefExpr::Bool(true);
        for _ in 0..REF_HARD_MAX_NESTING_DEPTH {
            chain = RefExpr::Not(Box::new(chain));
        }
        hard_depth.policies[0].condition = Some(chain);
        assert_eq!(
            evaluate(&hard_depth).deny_reason,
            Some(RefDenyReason::BudgetExhausted)
        );

        let mut hard_nodes = clamped;
        let mut balanced = RefExpr::Bool(true);
        for _ in 0..11 {
            balanced = RefExpr::And {
                lhs: Box::new(balanced.clone()),
                rhs: Box::new(balanced),
            };
        }
        hard_nodes.policies[0].condition = Some(balanced);
        assert_eq!(
            evaluate(&hard_nodes).deny_reason,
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

    #[test]
    fn check_admissibility_distinguishes_same_tenant_and_cross_tenant_entity_references() {
        let mut base = base_input();
        let t_a = "0193a8b2-7c4d-7e01-8a9b-0123456789ab".to_owned();
        let t_b = "0193a8b2-7c4d-7e01-8a9b-fedcba987654".to_owned();

        // Add entity-ref attribute on Plan and optional entity-ref context on validate.
        if let Some(plan_schema) = base.schema.entity_types.get_mut("Plan") {
            plan_schema.attrs.insert(
                "owner".to_owned(),
                RefAttrType::EntityRef("User".to_owned()),
            );
        }
        if let Some(act_schema) = base.schema.actions.get_mut("validate") {
            act_schema.optional_context.insert(
                "delegate".to_owned(),
                RefAttrType::EntityRef("User".to_owned()),
            );
        }
        // Add same-tenant peer User::bob and cross-tenant User::mallory.
        base.entities.push(RefEntityRecord {
            uid: uid("User", "bob"),
            tenant: t_a,
            parents: BTreeSet::new(),
            attrs: BTreeMap::new(),
        });
        base.entities.push(RefEntityRecord {
            uid: uid("User", "mallory"),
            tenant: t_b,
            parents: BTreeSet::new(),
            attrs: BTreeMap::new(),
        });

        // 1. Same-tenant entity attr, context entity ref, and policy entity literal are admissible.
        let mut same_tenant = base.clone();
        if let Some(plan_rec) = same_tenant
            .entities
            .iter_mut()
            .find(|e| e.uid == uid("Plan", "p1"))
        {
            plan_rec
                .attrs
                .insert("owner".to_owned(), RefValue::Entity(uid("User", "bob")));
        }
        same_tenant
            .request
            .context
            .insert("delegate".to_owned(), RefValue::Entity(uid("User", "bob")));
        same_tenant.policies[0].condition = Some(RefExpr::Eq {
            lhs: Box::new(RefExpr::Entity(uid("User", "bob"))),
            rhs: Box::new(RefExpr::Entity(uid("Plan", "p1"))),
        });
        sync_ref_revisions(&mut same_tenant);
        assert!(check_admissibility(&same_tenant).is_ok());

        // 2. Cross-tenant entity attr reference -> Validation deny.
        let mut xtenant_attr = base.clone();
        if let Some(plan_rec) = xtenant_attr
            .entities
            .iter_mut()
            .find(|e| e.uid == uid("Plan", "p1"))
        {
            plan_rec
                .attrs
                .insert("owner".to_owned(), RefValue::Entity(uid("User", "mallory")));
        }
        sync_ref_revisions(&mut xtenant_attr);
        assert_eq!(
            check_admissibility(&xtenant_attr),
            Err(RefDenyReason::Validation)
        );

        // 3. Cross-tenant context entity reference -> Validation deny.
        let mut xtenant_ctx = base.clone();
        xtenant_ctx.request.context.insert(
            "delegate".to_owned(),
            RefValue::Entity(uid("User", "mallory")),
        );
        sync_ref_revisions(&mut xtenant_ctx);
        assert_eq!(
            check_admissibility(&xtenant_ctx),
            Err(RefDenyReason::Validation)
        );

        // 4. Cross-tenant policy entity literal (distinct from request.resource) -> Validation deny.
        let mut xtenant_pol = base;
        xtenant_pol.policies[0].condition = Some(RefExpr::Eq {
            lhs: Box::new(RefExpr::Principal),
            rhs: Box::new(RefExpr::Entity(uid("User", "mallory"))),
        });
        sync_ref_revisions(&mut xtenant_pol);
        assert_eq!(
            check_admissibility(&xtenant_pol),
            Err(RefDenyReason::Validation)
        );
    }

    #[test]
    fn check_admissibility_enforces_policy_entity_closure_and_action_separation() {
        // 1. Reserved "Action" in schema.entity_types -> Validation.
        let mut reserved = base_input();
        reserved.schema.entity_types.insert(
            "Action".to_owned(),
            RefEntitySchema {
                attrs: BTreeMap::new(),
                allowed_parent_types: BTreeSet::new(),
            },
        );
        assert_eq!(
            check_admissibility(&reserved),
            Err(RefDenyReason::Validation)
        );

        // 2. Present stored entity literal AND schema-backed Action literal -> admitted.
        let mut valid_literals = base_input();
        valid_literals.policies[0].condition = Some(RefExpr::And {
            lhs: Box::new(RefExpr::Eq {
                lhs: Box::new(RefExpr::Principal),
                rhs: Box::new(RefExpr::Entity(uid("User", "alice"))),
            }),
            rhs: Box::new(RefExpr::Eq {
                lhs: Box::new(RefExpr::Action),
                rhs: Box::new(RefExpr::Entity(uid("Action", "validate"))),
            }),
        });
        sync_ref_revisions(&mut valid_literals);
        assert!(check_admissibility(&valid_literals).is_ok());

        // 3. Unknown entity type, unknown Action ID, and invalid UID token in condition -> Validation.
        for bad_uid in [
            uid("UnknownType", "x"),
            uid("Action", "no-such-action"),
            uid("User", "bad space"),
        ] {
            let mut bad = base_input();
            bad.policies[0].condition = Some(RefExpr::Eq {
                lhs: Box::new(RefExpr::Principal),
                rhs: Box::new(RefExpr::Entity(bad_uid)),
            });
            assert_eq!(check_admissibility(&bad), Err(RefDenyReason::Validation));
        }

        // 4. Absent principal scope (with present resource scope) -> IncompleteEntityClosure.
        let mut absent_p = base_input();
        absent_p.policies[0].principal = RefScopeConstraint::Equals(uid("User", "ghost"));
        absent_p.policies[0].resource = RefScopeConstraint::Equals(uid("Plan", "p1"));
        assert_eq!(
            check_admissibility(&absent_p),
            Err(RefDenyReason::IncompleteEntityClosure)
        );

        // 5. Absent resource scope (with present principal scope) -> IncompleteEntityClosure.
        let mut absent_r = base_input();
        absent_r.policies[0].principal = RefScopeConstraint::Equals(uid("User", "alice"));
        absent_r.policies[0].resource = RefScopeConstraint::Equals(uid("Plan", "ghost-plan"));
        assert_eq!(
            check_admissibility(&absent_r),
            Err(RefDenyReason::IncompleteEntityClosure)
        );

        // 6. Absent stored entity literal in condition -> IncompleteEntityClosure.
        let mut absent_cond = base_input();
        absent_cond.policies[0].condition = Some(RefExpr::Eq {
            lhs: Box::new(RefExpr::Principal),
            rhs: Box::new(RefExpr::Entity(uid("User", "ghost-cond"))),
        });
        assert_eq!(
            check_admissibility(&absent_cond),
            Err(RefDenyReason::IncompleteEntityClosure)
        );
    }
}

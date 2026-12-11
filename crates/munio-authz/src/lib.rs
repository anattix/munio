//! Embedded fail-closed authorization policy decision point (PDP) for Munio.
//!
//! `munio-authz` depends exclusively on `munio-contracts` and uses a caller-supplied
//! domain-separated SHA-256 hash function so the policy decision point remains decoupled from
//! concrete cryptographic backends and third-party policy runtimes.
//!
//! Pre-evaluation admissibility gates fail closed in strict deterministic priority:
//! 1. Validation (schema, entity hierarchy, attribute types, cross-tenant parent edges, cycles,
//!    and caller-invented context attributes)
//! 2. Incomplete entity closure / incomplete required context
//! 3. Stale policy, schema, or entity-store snapshot revisions
//! 4. Unsupported language features (such as extension calls outside the admitted subset)
//! 5. Budget exhaustion (canonical input bytes, policy count, entity count, AST nodes, nesting depth)
//!
//! Post-evaluation strengthening denies whenever any evaluation diagnostic occurs, any
//! `forbid` policy matches, principal and resource tenants differ, or zero `permit` policies match.

#![forbid(unsafe_code)]

pub mod admissibility;
pub mod evaluator;
pub mod model;

pub use evaluator::{EVALUATOR_REVISION, NativePolicyEvaluator, PolicyEvaluator, evaluate};
pub use model::{
    ActionSchema, AttrType, AuthzCodecError, AuthzInput, AuthzRequest, AuthzSchema,
    DEFAULT_MAX_AST_NODES, DEFAULT_MAX_ENTITIES, DEFAULT_MAX_INPUT_BYTES,
    DEFAULT_MAX_NESTING_DEPTH, DEFAULT_MAX_POLICIES, EntityRecord, EntitySchema, EntityUid,
    EvalBudget, Expr, HARD_MAX_AST_NODES, HARD_MAX_ENTITIES, HARD_MAX_INPUT_BYTES,
    HARD_MAX_NESTING_DEPTH, HARD_MAX_POLICIES, Policy, PolicyEffect, ScopeConstraint,
    SnapshotRevisions, Value, canonical_entities_json, canonical_entities_json_bounded,
    canonical_policies_json, canonical_policies_json_bounded,
};

//! Single-tenant acyclic policy scope hierarchy and assignment resolution.
//!
//! Enforces strict tenant isolation, container-vs-leaf hierarchy rules, cycle and depth limits,
//! `block_inheritance` boundary computation, and fail-closed three-valued Kleene predicate
//! filtering.

use std::collections::{BTreeMap, BTreeSet};

use munio_contracts::digest::{
    DOMAIN_POLICY_ASSIGNMENT_SET_SHA256_TAG, DOMAIN_POLICY_SCOPE_TREE_SHA256_TAG, Sha256Digest,
};
use munio_contracts::ids::{TenantId, is_canonical_identifier};
use munio_contracts::mcj1::JsonValue;
use munio_crypto::digest::try_sha256_domain;
use munio_kernel::merge::PrecedenceKey;

use crate::document::{AttributeValue, TargetPredicate, TriBool};
use crate::error::PolicyError;

/// Maximum number of scope nodes admitted in a single [`ScopeTree`].
pub const MAX_SCOPE_NODES: usize = 1024;

/// Maximum ancestor depth admitted in a [`ScopeTree`] (`0` = tenant root).
pub const MAX_SCOPE_DEPTH: u32 = 16;

/// Maximum policy assignments evaluated in a single [`ScopeTree::resolve_assignments`] call.
pub const MAX_POLICY_ASSIGNMENTS: usize = 4096;

/// Structural category of a scope node inside a tenant hierarchy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ScopeKind {
    /// Root tenant scope (unique per tree, depth `0`, no parent).
    Tenant,
    /// Organizational unit directly or indirectly beneath a tenant.
    Organization,
    /// Physical or logical site container.
    Site,
    /// Department container.
    Department,
    /// Fine-grained unit container.
    Unit,
    /// Leaf device target (cannot parent child scopes).
    Device,
    /// Leaf user target (cannot parent child scopes).
    User,
}

impl ScopeKind {
    /// Canonical wire label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tenant => "tenant",
            Self::Organization => "organization",
            Self::Site => "site",
            Self::Department => "department",
            Self::Unit => "unit",
            Self::Device => "device",
            Self::User => "user",
        }
    }

    /// Return `true` if this scope kind can parent child scope nodes.
    #[must_use]
    pub const fn is_container(self) -> bool {
        matches!(
            self,
            Self::Tenant | Self::Organization | Self::Site | Self::Department | Self::Unit
        )
    }

    /// Return `true` if this scope kind represents a leaf evaluation target (`Device` or `User`).
    #[must_use]
    pub const fn is_target_leaf(self) -> bool {
        matches!(self, Self::Device | Self::User)
    }

    /// Structural rank in the scope hierarchy (`Tenant = 0`, `Organization = 1`, `Site = 2`,
    /// `Department = 3`, `Unit = 4`, `Device | User = 5`).
    ///
    /// Container parents must satisfy `parent.hierarchy_rank() <= child.hierarchy_rank()`,
    /// rejecting upward rank inversions (such as `Unit -> Organization`) while permitting skipped
    /// intermediate tiers and same-kind sub-container nesting up to [`MAX_SCOPE_DEPTH`].
    #[must_use]
    pub const fn hierarchy_rank(self) -> u8 {
        match self {
            Self::Tenant => 0,
            Self::Organization => 1,
            Self::Site => 2,
            Self::Department => 3,
            Self::Unit => 4,
            Self::Device | Self::User => 5,
        }
    }
}

/// Node in a single-tenant policy scope hierarchy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeNode {
    /// Unique canonical scope identifier within the tenant.
    pub scope_id: String,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Structural scope kind.
    pub kind: ScopeKind,
    /// Optional parent scope identifier (`None` exclusively for the `Tenant` root).
    pub parent_id: Option<String>,
    /// When `true`, blocks non-enforced ancestor assignments from shallower scopes (`depth < self`).
    pub block_inheritance: bool,
}

/// Ancestor entry along the validated root-to-target path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeAncestor {
    /// Canonical scope identifier.
    pub scope_id: String,
    /// Structural scope kind.
    pub kind: ScopeKind,
    /// Depth from tenant root (`0` = tenant root).
    pub depth: u32,
    /// Whether this scope blocks non-enforced inheritance from shallower ancestors.
    pub block_inheritance: bool,
}

/// Validated, single-tenant, cycle-free scope tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeTree {
    tenant_id: TenantId,
    root_id: String,
    nodes: BTreeMap<String, ScopeNode>,
    depths: BTreeMap<String, u32>,
}

impl ScopeTree {
    /// Construct and validate a single-tenant [`ScopeTree`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::CrossTenantViolation`] if any node belongs to another tenant,
    /// [`PolicyError::BoundExceeded`] if `nodes.len() > MAX_SCOPE_NODES`, or
    /// [`PolicyError::InvalidScopeTree`] / [`PolicyError::InvalidIdentifier`] on missing root,
    /// duplicate IDs, non-container parents, upward container-kind rank inversions, cycles, or
    /// depth overflow.
    pub fn new(tenant_id: TenantId, nodes: Vec<ScopeNode>) -> Result<Self, PolicyError> {
        if tenant_id.is_nil() {
            return Err(PolicyError::InvalidIdentifier {
                field: "tenant_id",
                value: tenant_id.as_str().to_owned(),
            });
        }
        if nodes.is_empty() {
            return Err(PolicyError::InvalidScopeTree(
                "scope tree must contain a tenant root node".to_owned(),
            ));
        }
        if nodes.len() > MAX_SCOPE_NODES {
            return Err(PolicyError::BoundExceeded {
                collection: "scope_nodes",
                max: MAX_SCOPE_NODES,
                found: nodes.len(),
            });
        }

        let mut map = BTreeMap::new();
        let mut root_id: Option<String> = None;

        for node in nodes {
            if node.tenant_id != tenant_id {
                return Err(PolicyError::CrossTenantViolation);
            }
            if !is_canonical_identifier(&node.scope_id) {
                return Err(PolicyError::InvalidIdentifier {
                    field: "scope_id",
                    value: node.scope_id,
                });
            }
            if let Some(parent) = &node.parent_id
                && !is_canonical_identifier(parent)
            {
                return Err(PolicyError::InvalidIdentifier {
                    field: "parent_id",
                    value: parent.clone(),
                });
            }
            if node.kind == ScopeKind::Tenant {
                if node.parent_id.is_some() {
                    return Err(PolicyError::InvalidScopeTree(
                        "tenant root scope cannot declare a parent_id".to_owned(),
                    ));
                }
                if root_id.is_some() {
                    return Err(PolicyError::InvalidScopeTree(
                        "scope tree cannot contain multiple tenant root nodes".to_owned(),
                    ));
                }
                root_id = Some(node.scope_id.clone());
            } else if node.parent_id.is_none() {
                return Err(PolicyError::InvalidScopeTree(format!(
                    "non-root scope `{}` must declare a parent_id",
                    node.scope_id
                )));
            }
            if map.contains_key(&node.scope_id) {
                return Err(PolicyError::InvalidScopeTree(format!(
                    "duplicate scope_id `{}`",
                    node.scope_id
                )));
            }
            map.insert(node.scope_id.clone(), node);
        }

        let Some(root_id) = root_id else {
            return Err(PolicyError::InvalidScopeTree(
                "scope tree is missing a tenant root node".to_owned(),
            ));
        };

        // Validate every parent link, container constraint, acyclicity, and max depth.
        let mut depths = BTreeMap::new();
        for scope_id in map.keys() {
            let mut visited = BTreeSet::new();
            let mut cursor = scope_id.as_str();
            let mut depth_hops = 0_u32;

            loop {
                if !visited.insert(cursor) {
                    return Err(PolicyError::InvalidScopeTree(format!(
                        "cycle detected involving scope `{cursor}`"
                    )));
                }
                let Some(node) = map.get(cursor) else {
                    return Err(PolicyError::InvalidScopeTree(format!(
                        "unknown parent scope `{cursor}`"
                    )));
                };
                match &node.parent_id {
                    None => {
                        if node.scope_id != root_id {
                            return Err(PolicyError::InvalidScopeTree(format!(
                                "orphan scope `{}` does not descend from tenant root",
                                node.scope_id
                            )));
                        }
                        break;
                    }
                    Some(parent_id) => {
                        let Some(parent_node) = map.get(parent_id) else {
                            return Err(PolicyError::InvalidScopeTree(format!(
                                "scope `{}` references unknown parent `{parent_id}`",
                                node.scope_id
                            )));
                        };
                        if !parent_node.kind.is_container() {
                            return Err(PolicyError::InvalidScopeTree(format!(
                                "leaf scope `{parent_id}` cannot parent child `{}`",
                                node.scope_id
                            )));
                        }
                        if parent_node.kind.hierarchy_rank() > node.kind.hierarchy_rank() {
                            return Err(PolicyError::InvalidScopeTree(format!(
                                "scope `{}` (`{}`) cannot descend from narrower container `{parent_id}` (`{}`)",
                                node.scope_id,
                                node.kind.as_str(),
                                parent_node.kind.as_str(),
                            )));
                        }
                        depth_hops = depth_hops.checked_add(1).ok_or_else(|| {
                            PolicyError::InvalidScopeTree(
                                "scope depth arithmetic overflow".to_owned(),
                            )
                        })?;
                        if depth_hops > MAX_SCOPE_DEPTH {
                            return Err(PolicyError::InvalidScopeTree(format!(
                                "scope `{scope_id}` exceeds maximum depth {MAX_SCOPE_DEPTH}"
                            )));
                        }
                        cursor = parent_id.as_str();
                    }
                }
            }
            depths.insert(scope_id.clone(), depth_hops);
        }

        Ok(Self {
            tenant_id,
            root_id,
            nodes: map,
            depths,
        })
    }

    /// Return the owning [`TenantId`] of this tree.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Return the canonical scope identifier of the tenant root.
    #[must_use]
    pub fn root_id(&self) -> &str {
        &self.root_id
    }

    /// Look up a validated node by canonical scope identifier.
    #[must_use]
    pub fn get(&self, scope_id: &str) -> Option<&ScopeNode> {
        self.nodes.get(scope_id)
    }

    /// Return the depth of `scope_id` (`0` for tenant root).
    #[must_use]
    pub fn depth_of(&self, scope_id: &str) -> Option<u32> {
        self.depths.get(scope_id).copied()
    }

    /// Compute the deterministic domain-separated SHA-256 digest of this validated [`ScopeTree`]
    /// under [`DOMAIN_POLICY_SCOPE_TREE_SHA256_TAG`].
    ///
    /// Commits `tenant_id`, `root_id`, and every scope node (`scope_id`, `kind`, `parent_id`,
    /// `block_inheritance`) in canonical `BTreeMap` order so signed authorizations can bind to an
    /// exact immutable scope-tree topology.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::Mcj1`] or [`PolicyError::Digest`] if canonical encoding or hashing
    /// fails.
    pub fn canonical_digest(&self) -> Result<Sha256Digest, PolicyError> {
        let mut nodes_json = Vec::with_capacity(self.nodes.len());
        for node in self.nodes.values() {
            let mut n_obj = BTreeMap::new();
            n_obj.insert(
                "scope_id".to_owned(),
                JsonValue::String(node.scope_id.clone()),
            );
            n_obj.insert(
                "kind".to_owned(),
                JsonValue::String(node.kind.as_str().to_owned()),
            );
            n_obj.insert(
                "parent_id".to_owned(),
                match &node.parent_id {
                    Some(parent) => JsonValue::String(parent.clone()),
                    None => JsonValue::Null,
                },
            );
            n_obj.insert(
                "block_inheritance".to_owned(),
                JsonValue::Bool(node.block_inheritance),
            );
            nodes_json.push(JsonValue::Object(n_obj));
        }
        let mut root = BTreeMap::new();
        root.insert(
            "tenant_id".to_owned(),
            JsonValue::String(self.tenant_id.as_str().to_owned()),
        );
        root.insert(
            "root_id".to_owned(),
            JsonValue::String(self.root_id.clone()),
        );
        root.insert("nodes".to_owned(), JsonValue::Array(nodes_json));
        let canonical = JsonValue::Object(root)
            .to_canonical_string()
            .map_err(PolicyError::Mcj1)?;
        try_sha256_domain(DOMAIN_POLICY_SCOPE_TREE_SHA256_TAG, canonical.as_bytes())
            .map_err(PolicyError::Digest)
    }

    /// Return the ancestor path from the tenant root (`depth == 0`) down to `target_scope_id`
    /// inclusive, in strict ascending depth order.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidScopeTree`] if `target_scope_id` is not present in the tree.
    pub fn ancestor_path(&self, target_scope_id: &str) -> Result<Vec<ScopeAncestor>, PolicyError> {
        let mut reverse_path = Vec::new();
        let mut cursor = target_scope_id;
        loop {
            let Some(node) = self.nodes.get(cursor) else {
                return Err(PolicyError::InvalidScopeTree(format!(
                    "target scope `{target_scope_id}` does not exist in tenant scope tree"
                )));
            };
            let Some(&depth) = self.depths.get(cursor) else {
                return Err(PolicyError::InvalidScopeTree(format!(
                    "scope `{cursor}` is missing precomputed depth in tenant scope tree"
                )));
            };
            reverse_path.push(ScopeAncestor {
                scope_id: node.scope_id.clone(),
                kind: node.kind,
                depth,
                block_inheritance: node.block_inheritance,
            });
            match &node.parent_id {
                Some(parent_id) => cursor = parent_id.as_str(),
                None => break,
            }
        }
        reverse_path.reverse();
        Ok(reverse_path)
    }

    /// Compute the deepest `block_inheritance` boundary depth along the ancestor path to
    /// `target_scope_id`.
    ///
    /// A `block_inheritance` flag at depth `b` blocks non-enforced contributions from strictly
    /// shallower scopes (`scope_depth < b`).
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidScopeTree`] if `target_scope_id` is not present in the tree.
    pub fn deepest_block_inheritance_depth(
        &self,
        target_scope_id: &str,
    ) -> Result<Option<u32>, PolicyError> {
        let path = self.ancestor_path(target_scope_id)?;
        let mut deepest = None;
        for ancestor in path {
            if ancestor.block_inheritance {
                deepest = Some(ancestor.depth);
            }
        }
        Ok(deepest)
    }

    /// Resolve all assignments applicable to `target_scope_id`, checking tenant boundaries,
    /// ancestor reachability, and three-valued Kleene target predicates.
    ///
    /// Every assignment excluded during scope and predicate evaluation (outside the ancestor path,
    /// `PredicateFalse`, or `PredicateUnknown`) is recorded in [`ScopeResolution::skipped`] with an
    /// exact [`AssignmentSkipReason`] for full auditability. Non-enforced ancestor assignments that
    /// fall above [`ScopeResolution::block_inheritance_depth`] remain in
    /// [`ScopeResolution::matched`] so that the merge engine evaluates `block_inheritance` uniformly
    /// per setting and records [`munio_kernel::merge::EliminationReason::BlockedInheritance`]
    /// provenance.
    ///
    /// # Security Semantics of [`AssignmentSkipReason::PredicateUnknown`]
    ///
    /// A target predicate evaluating to [`TriBool::Unknown`] is fail-closed with respect to
    /// *matching* that assignment (the assignment is excluded and recorded with
    /// [`AssignmentSkipReason::PredicateUnknown`]). However, excluding a restrictive assignment
    /// (such as a `deny-overrides`, `intersection`, or `most-restrictive` policy) when other
    /// assignments still apply can weaken the resulting configuration. Callers that enforce
    /// restrictive baselines can inspect [`ScopeResolution::unknown_predicate_assignments`] or
    /// enable strict compiler rejection for unknown restrictive assignments.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::CrossTenantViolation`] if any assignment belongs to another tenant,
    /// [`PolicyError::InvalidIdentifier`] / [`PolicyError::InvalidScopeTree`] for malformed or
    /// unknown scopes, or [`PolicyError::InvalidPredicate`] if a predicate fails schema validation.
    pub fn resolve_assignments(
        &self,
        target_scope_id: &str,
        assignments: &[PolicyAssignment],
        pinned_schema_attributes: &BTreeSet<String>,
        target_facts: &BTreeMap<String, AttributeValue>,
    ) -> Result<ScopeResolution, PolicyError> {
        if assignments.len() > MAX_POLICY_ASSIGNMENTS {
            return Err(PolicyError::BoundExceeded {
                collection: "assignments",
                max: MAX_POLICY_ASSIGNMENTS,
                found: assignments.len(),
            });
        }
        let ancestor_path = self.ancestor_path(target_scope_id)?;
        let mut depth_by_scope = BTreeMap::new();
        let mut block_depth = None;
        for anc in &ancestor_path {
            depth_by_scope.insert(anc.scope_id.as_str(), anc.depth);
            if anc.block_inheritance {
                block_depth = Some(anc.depth);
            }
        }

        let mut matched = Vec::new();
        let mut skipped = Vec::new();
        let mut seen_assignment_ids = BTreeSet::new();

        for assignment in assignments {
            if assignment.tenant_id != self.tenant_id {
                return Err(PolicyError::CrossTenantViolation);
            }
            if !is_canonical_identifier(&assignment.assignment_id) {
                return Err(PolicyError::InvalidIdentifier {
                    field: "assignment_id",
                    value: assignment.assignment_id.clone(),
                });
            }
            if !is_canonical_identifier(&assignment.policy_id) {
                return Err(PolicyError::InvalidIdentifier {
                    field: "policy_id",
                    value: assignment.policy_id.clone(),
                });
            }
            if assignment.policy_revision == 0 {
                return Err(PolicyError::InvalidDocument(format!(
                    "assignment `{}` policy_revision must be >= 1",
                    assignment.assignment_id
                )));
            }
            if !seen_assignment_ids.insert(assignment.assignment_id.as_str()) {
                return Err(PolicyError::InvalidScopeTree(format!(
                    "duplicate assignment_id `{}`",
                    assignment.assignment_id
                )));
            }
            if !self.nodes.contains_key(&assignment.scope_id) {
                return Err(PolicyError::InvalidScopeTree(format!(
                    "assignment `{}` targets unknown scope `{}`",
                    assignment.assignment_id, assignment.scope_id
                )));
            }
            if let Some(predicate) = &assignment.target_predicate {
                predicate.validate(pinned_schema_attributes)?;
            }

            let Some(&scope_depth) = depth_by_scope.get(assignment.scope_id.as_str()) else {
                skipped.push(SkippedAssignment {
                    assignment_id: assignment.assignment_id.clone(),
                    scope_id: assignment.scope_id.clone(),
                    reason: AssignmentSkipReason::NotInAncestorPath,
                });
                continue;
            };

            if let Some(predicate) = &assignment.target_predicate {
                match predicate.evaluate(pinned_schema_attributes, target_facts)? {
                    TriBool::True => {}
                    TriBool::False => {
                        skipped.push(SkippedAssignment {
                            assignment_id: assignment.assignment_id.clone(),
                            scope_id: assignment.scope_id.clone(),
                            reason: AssignmentSkipReason::PredicateFalse,
                        });
                        continue;
                    }
                    TriBool::Unknown => {
                        skipped.push(SkippedAssignment {
                            assignment_id: assignment.assignment_id.clone(),
                            scope_id: assignment.scope_id.clone(),
                            reason: AssignmentSkipReason::PredicateUnknown,
                        });
                        continue;
                    }
                }
            }

            matched.push(ResolvedAssignment {
                precedence: PrecedenceKey {
                    scope_depth,
                    link_order: assignment.link_order,
                    assignment_id: assignment.assignment_id.clone(),
                },
                scope_id: assignment.scope_id.clone(),
                enforced: assignment.enforced,
                policy_id: assignment.policy_id.clone(),
                policy_revision: assignment.policy_revision,
            });
        }

        // Canonical deterministic ordering by precedence key.
        matched.sort_by(|a, b| a.precedence.cmp(&b.precedence));
        skipped.sort_by(|a, b| a.assignment_id.cmp(&b.assignment_id));

        Ok(ScopeResolution {
            target_scope_id: target_scope_id.to_owned(),
            ancestor_path,
            block_inheritance_depth: block_depth,
            matched,
            skipped,
        })
    }
}

/// Assignment linking a pinned [`crate::document::PolicyRevision`] to a scope node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyAssignment {
    /// Stable canonical assignment identifier.
    pub assignment_id: String,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Target scope node in the tenant [`ScopeTree`].
    pub scope_id: String,
    /// Explicit integer link order at `scope_id`.
    pub link_order: i64,
    /// Whether this assignment is enforced (survives `block_inheritance` boundaries and eliminates
    /// non-enforced contributions at the same scope or deeper (`scope_depth >= d`), while
    /// preserving non-enforced strict ancestors (`scope_depth < d`)).
    pub enforced: bool,
    /// Target policy identifier.
    pub policy_id: String,
    /// Pinned policy revision number (`>= 1`).
    pub policy_revision: u64,
    /// Optional bounded three-valued Kleene target predicate.
    pub target_predicate: Option<TargetPredicate>,
}

/// Compute a deterministic, permutation-invariant, domain-separated SHA-256 digest of a tenant's
/// complete [`PolicyAssignment`] set under [`DOMAIN_POLICY_ASSIGNMENT_SET_SHA256_TAG`].
///
/// Covers `assignment_id`, `tenant_id`, `policy_id`, `policy_revision`, `scope_id`, `link_order`,
/// `enforced`, and `target_predicate` for every assignment, sorted canonically by `assignment_id`.
///
/// # Errors
///
/// Returns [`PolicyError::InvalidIdentifier`] on nil `tenant_id` or non-canonical identifiers,
/// [`PolicyError::CrossTenantViolation`] if any assignment belongs to another tenant,
/// [`PolicyError::BoundExceeded`] if `assignments.len() > MAX_POLICY_ASSIGNMENTS`,
/// [`PolicyError::InvalidScopeTree`] on duplicate `assignment_id` or `policy_revision == 0`,
/// [`PolicyError::InvalidPredicate`] on over-bound predicates, or [`PolicyError::Mcj1`] /
/// [`PolicyError::Digest`] on canonicalization/digest errors.
pub fn canonical_assignment_set_digest(
    tenant_id: &TenantId,
    assignments: &[PolicyAssignment],
) -> Result<Sha256Digest, PolicyError> {
    if tenant_id.is_nil() {
        return Err(PolicyError::InvalidIdentifier {
            field: "tenant_id",
            value: tenant_id.as_str().to_owned(),
        });
    }
    if assignments.len() > MAX_POLICY_ASSIGNMENTS {
        return Err(PolicyError::BoundExceeded {
            collection: "policy_assignments",
            max: MAX_POLICY_ASSIGNMENTS,
            found: assignments.len(),
        });
    }

    let mut by_id: BTreeMap<&str, &PolicyAssignment> = BTreeMap::new();
    for assignment in assignments {
        if assignment.tenant_id.is_nil() {
            return Err(PolicyError::InvalidIdentifier {
                field: "assignment.tenant_id",
                value: assignment.tenant_id.as_str().to_owned(),
            });
        }
        if assignment.tenant_id != *tenant_id {
            return Err(PolicyError::CrossTenantViolation);
        }
        if !is_canonical_identifier(&assignment.assignment_id) {
            return Err(PolicyError::InvalidIdentifier {
                field: "assignment_id",
                value: assignment.assignment_id.clone(),
            });
        }
        if !is_canonical_identifier(&assignment.scope_id) {
            return Err(PolicyError::InvalidIdentifier {
                field: "assignment.scope_id",
                value: assignment.scope_id.clone(),
            });
        }
        if !is_canonical_identifier(&assignment.policy_id) {
            return Err(PolicyError::InvalidIdentifier {
                field: "assignment.policy_id",
                value: assignment.policy_id.clone(),
            });
        }
        if assignment.policy_revision == 0 {
            return Err(PolicyError::InvalidScopeTree(format!(
                "assignment `{}` references invalid policy_revision 0",
                assignment.assignment_id
            )));
        }
        if by_id
            .insert(assignment.assignment_id.as_str(), assignment)
            .is_some()
        {
            return Err(PolicyError::InvalidScopeTree(format!(
                "duplicate assignment_id `{}`",
                assignment.assignment_id
            )));
        }
    }

    let mut encoded = Vec::with_capacity(by_id.len());
    for assignment in by_id.into_values() {
        let mut entry = BTreeMap::new();
        entry.insert(
            "assignment_id".to_owned(),
            JsonValue::String(assignment.assignment_id.clone()),
        );
        entry.insert(
            "tenant_id".to_owned(),
            JsonValue::String(assignment.tenant_id.as_str().to_owned()),
        );
        entry.insert(
            "policy_id".to_owned(),
            JsonValue::String(assignment.policy_id.clone()),
        );
        entry.insert(
            "policy_revision".to_owned(),
            JsonValue::String(assignment.policy_revision.to_string()),
        );
        entry.insert(
            "scope_id".to_owned(),
            JsonValue::String(assignment.scope_id.clone()),
        );
        entry.insert(
            "link_order".to_owned(),
            JsonValue::String(assignment.link_order.to_string()),
        );
        entry.insert("enforced".to_owned(), JsonValue::Bool(assignment.enforced));
        entry.insert(
            "target_predicate".to_owned(),
            match &assignment.target_predicate {
                Some(pred) => pred.to_json_value()?,
                None => JsonValue::Null,
            },
        );
        encoded.push(JsonValue::Object(entry));
    }

    let mut root = BTreeMap::new();
    root.insert(
        "tenant_id".to_owned(),
        JsonValue::String(tenant_id.as_str().to_owned()),
    );
    root.insert("assignments".to_owned(), JsonValue::Array(encoded));
    let canonical = JsonValue::Object(root)
        .to_canonical_string()
        .map_err(PolicyError::Mcj1)?;
    try_sha256_domain(
        DOMAIN_POLICY_ASSIGNMENT_SET_SHA256_TAG,
        canonical.as_bytes(),
    )
    .map_err(PolicyError::Digest)
}

/// Reason an assignment did not apply to the evaluated target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum AssignmentSkipReason {
    /// Assignment's scope is not an ancestor of (nor equal to) the target scope.
    NotInAncestorPath,
    /// Target predicate evaluated definitively to `False`.
    PredicateFalse,
    /// Target predicate evaluated to `Unknown` (fail-closed for matching this assignment; note
    /// that skipping a restrictive assignment such as `deny-overrides`, `intersection`, or
    /// `most-restrictive` can weaken the effective configuration when other assignments still
    /// apply).
    PredicateUnknown,
}

/// Diagnostic entry for an assignment excluded during scope/predicate resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedAssignment {
    /// Assignment identifier.
    pub assignment_id: String,
    /// Scope node to which the assignment was linked.
    pub scope_id: String,
    /// Exact exclusion reason.
    pub reason: AssignmentSkipReason,
}

/// Assignment matched against a target's ancestor path and predicate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAssignment {
    /// Canonical `(scope_depth, link_order, assignment_id)` precedence key.
    pub precedence: PrecedenceKey<String>,
    /// Scope node to which the assignment was linked.
    pub scope_id: String,
    /// Whether this assignment is marked enforced.
    pub enforced: bool,
    /// Pinned policy identifier.
    pub policy_id: String,
    /// Pinned policy revision number.
    pub policy_revision: u64,
}

/// Complete deterministic outcome of scope and predicate resolution for a target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeResolution {
    /// Evaluated target scope identifier.
    pub target_scope_id: String,
    /// Ancestor path from tenant root to target inclusive.
    pub ancestor_path: Vec<ScopeAncestor>,
    /// Deepest `block_inheritance` boundary depth along `ancestor_path`, if any.
    pub block_inheritance_depth: Option<u32>,
    /// Matched assignments sorted canonically by precedence key.
    pub matched: Vec<ResolvedAssignment>,
    /// Non-matching assignments with exact exclusion reasons.
    pub skipped: Vec<SkippedAssignment>,
}

impl ScopeResolution {
    /// Return all skipped assignments whose target predicate evaluated to [`TriBool::Unknown`].
    #[must_use]
    pub fn unknown_predicate_assignments(&self) -> Vec<&SkippedAssignment> {
        self.skipped
            .iter()
            .filter(|entry| entry.reason == AssignmentSkipReason::PredicateUnknown)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tenant_a() -> TenantId {
        match TenantId::parse("11111111-1111-4111-8111-111111111111") {
            Ok(id) => id,
            Err(err) => {
                assert!(err.to_string().is_empty(), "valid UUID must parse");
                TenantId::nil()
            }
        }
    }

    fn tenant_b() -> TenantId {
        match TenantId::parse("22222222-2222-4222-8222-222222222222") {
            Ok(id) => id,
            Err(err) => {
                assert!(err.to_string().is_empty(), "valid UUID must parse");
                TenantId::nil()
            }
        }
    }

    fn sample_tree() -> Result<ScopeTree, PolicyError> {
        let tid = tenant_a();
        ScopeTree::new(
            tid.clone(),
            vec![
                ScopeNode {
                    scope_id: "tenant-root".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Tenant,
                    parent_id: None,
                    block_inheritance: false,
                },
                ScopeNode {
                    scope_id: "org-clinical".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Organization,
                    parent_id: Some("tenant-root".to_owned()),
                    block_inheritance: false,
                },
                ScopeNode {
                    scope_id: "site-paris".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Site,
                    parent_id: Some("org-clinical".to_owned()),
                    block_inheritance: true,
                },
                ScopeNode {
                    scope_id: "dept-icu".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Department,
                    parent_id: Some("site-paris".to_owned()),
                    block_inheritance: false,
                },
                ScopeNode {
                    scope_id: "dev-workstation-01".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Device,
                    parent_id: Some("dept-icu".to_owned()),
                    block_inheritance: false,
                },
                ScopeNode {
                    scope_id: "site-lyon".to_owned(),
                    tenant_id: tid,
                    kind: ScopeKind::Site,
                    parent_id: Some("org-clinical".to_owned()),
                    block_inheritance: false,
                },
            ],
        )
    }

    #[test]
    fn scope_tree_builds_ancestor_path_and_block_depth() {
        let tree = match sample_tree() {
            Ok(t) => t,
            Err(err) => {
                assert!(err.to_string().is_empty(), "sample tree must succeed");
                return;
            }
        };
        assert_eq!(tree.root_id(), "tenant-root");
        assert_eq!(tree.tenant_id(), &tenant_a());
        assert_eq!(tree.depth_of("dev-workstation-01"), Some(4));
        assert!(tree.get("site-paris").is_some());
        assert_eq!(
            tree.deepest_block_inheritance_depth("dev-workstation-01"),
            Ok(Some(2))
        );
        let path = match tree.ancestor_path("dev-workstation-01") {
            Ok(p) => p,
            Err(err) => {
                assert!(err.to_string().is_empty(), "ancestor path must resolve");
                return;
            }
        };
        let ids: Vec<&str> = path.iter().map(|a| a.scope_id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "tenant-root",
                "org-clinical",
                "site-paris",
                "dept-icu",
                "dev-workstation-01"
            ]
        );
    }

    #[test]
    fn scope_tree_rejects_cycles_cross_tenant_and_leaf_parents() {
        let tid = tenant_a();
        // Cross-tenant node
        let cross = ScopeTree::new(
            tid.clone(),
            vec![
                ScopeNode {
                    scope_id: "root".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Tenant,
                    parent_id: None,
                    block_inheritance: false,
                },
                ScopeNode {
                    scope_id: "bad-org".to_owned(),
                    tenant_id: tenant_b(),
                    kind: ScopeKind::Organization,
                    parent_id: Some("root".to_owned()),
                    block_inheritance: false,
                },
            ],
        );
        assert_eq!(cross, Err(PolicyError::CrossTenantViolation));

        // Cycle
        let cycle = ScopeTree::new(
            tid.clone(),
            vec![
                ScopeNode {
                    scope_id: "root".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Tenant,
                    parent_id: None,
                    block_inheritance: false,
                },
                ScopeNode {
                    scope_id: "a".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Unit,
                    parent_id: Some("b".to_owned()),
                    block_inheritance: false,
                },
                ScopeNode {
                    scope_id: "b".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Unit,
                    parent_id: Some("a".to_owned()),
                    block_inheritance: false,
                },
            ],
        );
        assert!(matches!(cycle, Err(PolicyError::InvalidScopeTree(_))));

        // Leaf parenting child
        let leaf_parent = ScopeTree::new(
            tid.clone(),
            vec![
                ScopeNode {
                    scope_id: "root".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Tenant,
                    parent_id: None,
                    block_inheritance: false,
                },
                ScopeNode {
                    scope_id: "dev-1".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Device,
                    parent_id: Some("root".to_owned()),
                    block_inheritance: false,
                },
                ScopeNode {
                    scope_id: "user-1".to_owned(),
                    tenant_id: tid,
                    kind: ScopeKind::User,
                    parent_id: Some("dev-1".to_owned()),
                    block_inheritance: false,
                },
            ],
        );
        assert!(matches!(leaf_parent, Err(PolicyError::InvalidScopeTree(_))));
    }

    #[test]
    fn scope_resolution_filters_ancestors_and_kleene_predicates() {
        let tree = match sample_tree() {
            Ok(t) => t,
            Err(err) => {
                assert!(err.to_string().is_empty(), "sample tree must succeed");
                return;
            }
        };
        let tid = tenant_a();
        let schema: BTreeSet<String> = ["os.family".to_owned(), "clinical.zone".to_owned()]
            .into_iter()
            .collect();
        let mut facts = BTreeMap::new();
        facts.insert(
            "os.family".to_owned(),
            AttributeValue::Text("linux".to_owned()),
        );
        // clinical.zone intentionally omitted -> evaluates to Unknown

        let assignments = vec![
            PolicyAssignment {
                assignment_id: "asg-root".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "tenant-root".to_owned(),
                link_order: 10,
                enforced: true,
                policy_id: "pol-baseline".to_owned(),
                policy_revision: 1,
                target_predicate: Some(TargetPredicate::Eq {
                    attribute: "os.family".to_owned(),
                    expected: AttributeValue::Text("linux".to_owned()),
                }),
            },
            PolicyAssignment {
                assignment_id: "asg-other-site".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-lyon".to_owned(),
                link_order: 1,
                enforced: false,
                policy_id: "pol-lyon".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
            PolicyAssignment {
                assignment_id: "asg-windows-only".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "dept-icu".to_owned(),
                link_order: 1,
                enforced: false,
                policy_id: "pol-win".to_owned(),
                policy_revision: 1,
                target_predicate: Some(TargetPredicate::Eq {
                    attribute: "os.family".to_owned(),
                    expected: AttributeValue::Text("windows".to_owned()),
                }),
            },
            PolicyAssignment {
                assignment_id: "asg-unknown-fact".to_owned(),
                tenant_id: tid,
                scope_id: "dept-icu".to_owned(),
                link_order: 2,
                enforced: false,
                policy_id: "pol-clinical".to_owned(),
                policy_revision: 1,
                target_predicate: Some(TargetPredicate::Eq {
                    attribute: "clinical.zone".to_owned(),
                    expected: AttributeValue::Text("icu".to_owned()),
                }),
            },
        ];

        let resolved =
            match tree.resolve_assignments("dev-workstation-01", &assignments, &schema, &facts) {
                Ok(r) => r,
                Err(err) => {
                    assert!(err.to_string().is_empty(), "resolution must succeed");
                    return;
                }
            };
        assert_eq!(resolved.block_inheritance_depth, Some(2));
        assert_eq!(resolved.matched.len(), 1);
        assert_eq!(resolved.matched[0].precedence.assignment_id, "asg-root");
        assert_eq!(resolved.skipped.len(), 3);
        assert_eq!(
            resolved.skipped[0].reason,
            AssignmentSkipReason::NotInAncestorPath
        );
        assert_eq!(
            resolved.skipped[1].reason,
            AssignmentSkipReason::PredicateUnknown
        );
        assert_eq!(
            resolved.skipped[2].reason,
            AssignmentSkipReason::PredicateFalse
        );
    }

    #[test]
    fn scope_kind_helpers_cover_variants() {
        assert_eq!(ScopeKind::Tenant.as_str(), "tenant");
        assert_eq!(ScopeKind::Organization.as_str(), "organization");
        assert_eq!(ScopeKind::Site.as_str(), "site");
        assert_eq!(ScopeKind::Department.as_str(), "department");
        assert_eq!(ScopeKind::Unit.as_str(), "unit");
        assert_eq!(ScopeKind::Device.as_str(), "device");
        assert_eq!(ScopeKind::User.as_str(), "user");
        assert!(ScopeKind::Unit.is_container());
        assert!(!ScopeKind::Device.is_container());
        assert!(ScopeKind::Device.is_target_leaf());
        assert!(ScopeKind::User.is_target_leaf());
        assert!(!ScopeKind::Site.is_target_leaf());
    }

    #[test]
    fn scope_resolution_enforces_assignment_count_bound() -> Result<(), Box<dyn std::error::Error>>
    {
        let tree = sample_tree()?;
        let tid = tenant_a();
        let assignments: Vec<PolicyAssignment> = (0..=MAX_POLICY_ASSIGNMENTS)
            .map(|i| PolicyAssignment {
                assignment_id: format!("asg-{i}"),
                tenant_id: tid.clone(),
                scope_id: "tenant-root".to_owned(),
                link_order: 1,
                enforced: false,
                policy_id: "pol-base".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            })
            .collect();
        let res = tree.resolve_assignments(
            "dev-workstation-01",
            &assignments,
            &BTreeSet::new(),
            &BTreeMap::new(),
        );
        assert!(matches!(
            res,
            Err(PolicyError::BoundExceeded {
                collection: "assignments",
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn scope_tree_validation_rejects_malformed_inputs_and_depth_overflow() {
        let tid = tenant_a();
        let root = ScopeNode {
            scope_id: "root".to_owned(),
            tenant_id: tid.clone(),
            kind: ScopeKind::Tenant,
            parent_id: None,
            block_inheritance: false,
        };

        // Nil tenant
        assert!(matches!(
            ScopeTree::new(TenantId::nil(), vec![root.clone()]),
            Err(PolicyError::InvalidIdentifier {
                field: "tenant_id",
                ..
            })
        ));

        // Empty nodes
        assert!(matches!(
            ScopeTree::new(tid.clone(), Vec::new()),
            Err(PolicyError::InvalidScopeTree(_))
        ));

        // Exceeding MAX_SCOPE_NODES
        let mut too_many = vec![root.clone()];
        for i in 0..MAX_SCOPE_NODES {
            too_many.push(ScopeNode {
                scope_id: format!("unit-{i}"),
                tenant_id: tid.clone(),
                kind: ScopeKind::Unit,
                parent_id: Some("root".to_owned()),
                block_inheritance: false,
            });
        }
        assert!(matches!(
            ScopeTree::new(tid.clone(), too_many),
            Err(PolicyError::BoundExceeded {
                collection: "scope_nodes",
                ..
            })
        ));

        // Invalid scope_id
        assert!(matches!(
            ScopeTree::new(
                tid.clone(),
                vec![ScopeNode {
                    scope_id: "BAD SCOPE".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Tenant,
                    parent_id: None,
                    block_inheritance: false,
                }]
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "scope_id",
                ..
            })
        ));

        // Invalid parent_id
        assert!(matches!(
            ScopeTree::new(
                tid.clone(),
                vec![
                    root.clone(),
                    ScopeNode {
                        scope_id: "org-1".to_owned(),
                        tenant_id: tid.clone(),
                        kind: ScopeKind::Organization,
                        parent_id: Some("BAD PARENT".to_owned()),
                        block_inheritance: false,
                    }
                ]
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "parent_id",
                ..
            })
        ));

        // Tenant root with parent_id
        assert!(matches!(
            ScopeTree::new(
                tid.clone(),
                vec![ScopeNode {
                    scope_id: "root".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Tenant,
                    parent_id: Some("other".to_owned()),
                    block_inheritance: false,
                }]
            ),
            Err(PolicyError::InvalidScopeTree(_))
        ));

        // Multiple tenant roots
        assert!(matches!(
            ScopeTree::new(
                tid.clone(),
                vec![
                    root.clone(),
                    ScopeNode {
                        scope_id: "root-2".to_owned(),
                        tenant_id: tid.clone(),
                        kind: ScopeKind::Tenant,
                        parent_id: None,
                        block_inheritance: false,
                    }
                ]
            ),
            Err(PolicyError::InvalidScopeTree(_))
        ));

        // Non-root without parent_id
        assert!(matches!(
            ScopeTree::new(
                tid.clone(),
                vec![
                    root.clone(),
                    ScopeNode {
                        scope_id: "orphan-org".to_owned(),
                        tenant_id: tid.clone(),
                        kind: ScopeKind::Organization,
                        parent_id: None,
                        block_inheritance: false,
                    }
                ]
            ),
            Err(PolicyError::InvalidScopeTree(_))
        ));

        // Duplicate scope_id
        assert!(matches!(
            ScopeTree::new(
                tid.clone(),
                vec![
                    root.clone(),
                    ScopeNode {
                        scope_id: "org-1".to_owned(),
                        tenant_id: tid.clone(),
                        kind: ScopeKind::Organization,
                        parent_id: Some("root".to_owned()),
                        block_inheritance: false,
                    },
                    ScopeNode {
                        scope_id: "org-1".to_owned(),
                        tenant_id: tid.clone(),
                        kind: ScopeKind::Site,
                        parent_id: Some("root".to_owned()),
                        block_inheritance: false,
                    },
                ]
            ),
            Err(PolicyError::InvalidScopeTree(_))
        ));

        // Missing tenant root
        assert!(matches!(
            ScopeTree::new(
                tid.clone(),
                vec![ScopeNode {
                    scope_id: "org-only".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Organization,
                    parent_id: Some("missing-root".to_owned()),
                    block_inheritance: false,
                }]
            ),
            Err(PolicyError::InvalidScopeTree(_))
        ));

        // Unknown parent_id reference
        assert!(matches!(
            ScopeTree::new(
                tid.clone(),
                vec![
                    root.clone(),
                    ScopeNode {
                        scope_id: "org-1".to_owned(),
                        tenant_id: tid.clone(),
                        kind: ScopeKind::Organization,
                        parent_id: Some("does-not-exist".to_owned()),
                        block_inheritance: false,
                    }
                ]
            ),
            Err(PolicyError::InvalidScopeTree(_))
        ));

        // Depth strictly exceeding MAX_SCOPE_DEPTH
        let mut deep_nodes = vec![root];
        let mut prev = "root".to_owned();
        for i in 1..=(MAX_SCOPE_DEPTH + 1) {
            let id = format!("lvl-{i}");
            deep_nodes.push(ScopeNode {
                scope_id: id.clone(),
                tenant_id: tid.clone(),
                kind: ScopeKind::Unit,
                parent_id: Some(prev),
                block_inheritance: false,
            });
            prev = id;
        }
        assert!(matches!(
            ScopeTree::new(tid, deep_nodes),
            Err(PolicyError::InvalidScopeTree(_))
        ));
    }

    #[test]
    fn scope_resolution_rejects_unknown_targets_and_invalid_assignments()
    -> Result<(), Box<dyn std::error::Error>> {
        let tree = sample_tree()?;
        let tid = tenant_a();
        let empty_schema = BTreeSet::new();
        let empty_facts = BTreeMap::new();

        // Unknown target in ancestor_path, deepest_block_inheritance_depth, resolve_assignments
        assert!(matches!(
            tree.ancestor_path("unknown-target"),
            Err(PolicyError::InvalidScopeTree(_))
        ));
        assert!(matches!(
            tree.deepest_block_inheritance_depth("unknown-target"),
            Err(PolicyError::InvalidScopeTree(_))
        ));
        assert!(matches!(
            tree.resolve_assignments("unknown-target", &[], &empty_schema, &empty_facts),
            Err(PolicyError::InvalidScopeTree(_))
        ));

        let base = PolicyAssignment {
            assignment_id: "asg-1".to_owned(),
            tenant_id: tid,
            scope_id: "tenant-root".to_owned(),
            link_order: 1,
            enforced: false,
            policy_id: "pol-base".to_owned(),
            policy_revision: 1,
            target_predicate: None,
        };

        // Cross-tenant assignment
        let cross = PolicyAssignment {
            tenant_id: tenant_b(),
            ..base.clone()
        };
        assert_eq!(
            tree.resolve_assignments("dev-workstation-01", &[cross], &empty_schema, &empty_facts),
            Err(PolicyError::CrossTenantViolation)
        );

        // Invalid assignment_id
        let bad_asg_id = PolicyAssignment {
            assignment_id: "BAD ASG".to_owned(),
            ..base.clone()
        };
        assert!(matches!(
            tree.resolve_assignments(
                "dev-workstation-01",
                &[bad_asg_id],
                &empty_schema,
                &empty_facts
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "assignment_id",
                ..
            })
        ));

        // Invalid policy_id
        let bad_pol_id = PolicyAssignment {
            policy_id: "BAD POL".to_owned(),
            ..base.clone()
        };
        assert!(matches!(
            tree.resolve_assignments(
                "dev-workstation-01",
                &[bad_pol_id],
                &empty_schema,
                &empty_facts
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "policy_id",
                ..
            })
        ));

        // Revision 0 rejected
        let zero_rev = PolicyAssignment {
            policy_revision: 0,
            ..base.clone()
        };
        assert!(matches!(
            tree.resolve_assignments(
                "dev-workstation-01",
                &[zero_rev],
                &empty_schema,
                &empty_facts
            ),
            Err(PolicyError::InvalidDocument(_))
        ));

        // Duplicate assignment_id
        assert!(matches!(
            tree.resolve_assignments(
                "dev-workstation-01",
                &[base.clone(), base.clone()],
                &empty_schema,
                &empty_facts
            ),
            Err(PolicyError::InvalidScopeTree(_))
        ));

        // Unknown target scope in assignment
        let unknown_scope = PolicyAssignment {
            scope_id: "nonexistent-scope".to_owned(),
            ..base.clone()
        };
        assert!(matches!(
            tree.resolve_assignments(
                "dev-workstation-01",
                &[unknown_scope],
                &empty_schema,
                &empty_facts
            ),
            Err(PolicyError::InvalidScopeTree(_))
        ));

        // Invalid predicate propagates InvalidPredicate (including on off-path assignments).
        let bad_pred = PolicyAssignment {
            target_predicate: Some(TargetPredicate::Eq {
                attribute: "unpinned.attr".to_owned(),
                expected: AttributeValue::Bool(true),
            }),
            ..base.clone()
        };
        assert!(matches!(
            tree.resolve_assignments(
                "dev-workstation-01",
                &[bad_pred],
                &empty_schema,
                &empty_facts
            ),
            Err(PolicyError::InvalidPredicate(_))
        ));
        let bad_off_path_pred = PolicyAssignment {
            scope_id: "site-lyon".to_owned(),
            target_predicate: Some(TargetPredicate::Eq {
                attribute: "unpinned.off_path".to_owned(),
                expected: AttributeValue::Bool(true),
            }),
            ..base
        };
        assert!(matches!(
            tree.resolve_assignments(
                "dev-workstation-01",
                &[bad_off_path_pred],
                &empty_schema,
                &empty_facts
            ),
            Err(PolicyError::InvalidPredicate(_))
        ));

        // Exact MAX_POLICY_ASSIGNMENTS succeeds.
        let exact_assignments: Vec<PolicyAssignment> = (0..MAX_POLICY_ASSIGNMENTS)
            .map(|idx| PolicyAssignment {
                assignment_id: format!("assign-max-{idx:04}"),
                tenant_id: tenant_a(),
                scope_id: "tenant-root".to_owned(),
                link_order: i64::try_from(idx).unwrap_or(0),
                enforced: false,
                policy_id: "pol-base".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            })
            .collect();
        let exact_res = tree.resolve_assignments(
            "dev-workstation-01",
            &exact_assignments,
            &empty_schema,
            &empty_facts,
        )?;
        assert_eq!(exact_res.matched.len(), MAX_POLICY_ASSIGNMENTS);
        Ok(())
    }

    #[test]
    fn scope_tree_enforces_monotonic_container_kind_hierarchy_rank()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();

        assert_eq!(ScopeKind::Tenant.hierarchy_rank(), 0);
        assert_eq!(ScopeKind::Organization.hierarchy_rank(), 1);
        assert_eq!(ScopeKind::Site.hierarchy_rank(), 2);
        assert_eq!(ScopeKind::Department.hierarchy_rank(), 3);
        assert_eq!(ScopeKind::Unit.hierarchy_rank(), 4);
        assert_eq!(ScopeKind::Device.hierarchy_rank(), 5);
        assert_eq!(ScopeKind::User.hierarchy_rank(), 5);

        // Upward container-kind inversions must fail closed.
        let inverted_chains = [
            (ScopeKind::Unit, ScopeKind::Organization),
            (ScopeKind::Unit, ScopeKind::Site),
            (ScopeKind::Unit, ScopeKind::Department),
            (ScopeKind::Department, ScopeKind::Site),
            (ScopeKind::Department, ScopeKind::Organization),
            (ScopeKind::Site, ScopeKind::Organization),
        ];
        for (parent_kind, child_kind) in inverted_chains {
            let err = ScopeTree::new(
                tid.clone(),
                vec![
                    ScopeNode {
                        scope_id: "root".to_owned(),
                        tenant_id: tid.clone(),
                        kind: ScopeKind::Tenant,
                        parent_id: None,
                        block_inheritance: false,
                    },
                    ScopeNode {
                        scope_id: "parent-node".to_owned(),
                        tenant_id: tid.clone(),
                        kind: parent_kind,
                        parent_id: Some("root".to_owned()),
                        block_inheritance: false,
                    },
                    ScopeNode {
                        scope_id: "child-node".to_owned(),
                        tenant_id: tid.clone(),
                        kind: child_kind,
                        parent_id: Some("parent-node".to_owned()),
                        block_inheritance: false,
                    },
                ],
            );
            assert!(
                matches!(err, Err(PolicyError::InvalidScopeTree(_))),
                "expected rank inversion `{}` -> `{}` to be rejected",
                parent_kind.as_str(),
                child_kind.as_str(),
            );
        }

        // Valid monotonic hierarchy allowing skipped tiers and same-kind sub-container nesting.
        let valid = ScopeTree::new(
            tid.clone(),
            vec![
                ScopeNode {
                    scope_id: "root".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Tenant,
                    parent_id: None,
                    block_inheritance: false,
                },
                ScopeNode {
                    scope_id: "site-eu".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Site,
                    parent_id: Some("root".to_owned()),
                    block_inheritance: false,
                },
                ScopeNode {
                    scope_id: "unit-a".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Unit,
                    parent_id: Some("site-eu".to_owned()),
                    block_inheritance: false,
                },
                ScopeNode {
                    scope_id: "unit-b".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Unit,
                    parent_id: Some("unit-a".to_owned()),
                    block_inheritance: false,
                },
                ScopeNode {
                    scope_id: "dev-1".to_owned(),
                    tenant_id: tid,
                    kind: ScopeKind::Device,
                    parent_id: Some("unit-b".to_owned()),
                    block_inheritance: false,
                },
            ],
        )?;
        assert_eq!(valid.depth_of("dev-1"), Some(4));
        Ok(())
    }

    #[test]
    fn canonical_assignment_set_digest_enforces_exact_max_assignments_bound()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let make_assignment = |idx: usize| PolicyAssignment {
            assignment_id: format!("asgn-{idx:04}"),
            tenant_id: tid.clone(),
            policy_id: format!("pol-{idx:04}"),
            policy_revision: 1,
            scope_id: "root".to_owned(),
            link_order: idx as i64,
            enforced: false,
            target_predicate: None,
        };

        let at_limit: Vec<PolicyAssignment> =
            (0..MAX_POLICY_ASSIGNMENTS).map(make_assignment).collect();
        assert!(canonical_assignment_set_digest(&tid, &at_limit).is_ok());

        let mut over_limit = at_limit;
        over_limit.push(make_assignment(MAX_POLICY_ASSIGNMENTS));
        assert!(matches!(
            canonical_assignment_set_digest(&tid, &over_limit),
            Err(PolicyError::BoundExceeded {
                collection: "policy_assignments",
                max,
                found,
            }) if max == MAX_POLICY_ASSIGNMENTS && found == MAX_POLICY_ASSIGNMENTS + 1
        ));
        Ok(())
    }

    #[test]
    fn canonical_assignment_set_digest_rejects_all_invalid_inputs_and_binds_predicates()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let other_tid = TenantId::parse("22222222-2222-4222-8222-222222222222")?;
        let base = PolicyAssignment {
            assignment_id: "asgn-0001".to_owned(),
            tenant_id: tid.clone(),
            policy_id: "pol-0001".to_owned(),
            policy_revision: 1,
            scope_id: "root".to_owned(),
            link_order: 10,
            enforced: false,
            target_predicate: Some(TargetPredicate::Eq {
                attribute: "host.os".to_owned(),
                expected: AttributeValue::Text("linux".to_owned()),
            }),
        };

        // Order-independent digest for valid assignments with predicates.
        let mut second = base.clone();
        second.assignment_id = "asgn-0002".to_owned();
        second.target_predicate = None;
        let d_ab = canonical_assignment_set_digest(&tid, &[base.clone(), second.clone()])?;
        let d_ba = canonical_assignment_set_digest(&tid, &[second, base.clone()])?;
        assert_eq!(d_ab, d_ba);

        // Nil top-level tenant.
        assert!(matches!(
            canonical_assignment_set_digest(&TenantId::nil(), std::slice::from_ref(&base)),
            Err(PolicyError::InvalidIdentifier {
                field: "tenant_id",
                ..
            })
        ));
        // Nil assignment tenant.
        let mut nil_asgn = base.clone();
        nil_asgn.tenant_id = TenantId::nil();
        assert!(matches!(
            canonical_assignment_set_digest(&tid, &[nil_asgn]),
            Err(PolicyError::InvalidIdentifier {
                field: "assignment.tenant_id",
                ..
            })
        ));
        // Cross-tenant assignment.
        let mut cross = base.clone();
        cross.tenant_id = other_tid;
        assert!(matches!(
            canonical_assignment_set_digest(&tid, &[cross]),
            Err(PolicyError::CrossTenantViolation)
        ));
        // Non-canonical assignment_id, scope_id, policy_id.
        let mut bad_id = base.clone();
        bad_id.assignment_id = "BAD ID".to_owned();
        assert!(matches!(
            canonical_assignment_set_digest(&tid, &[bad_id]),
            Err(PolicyError::InvalidIdentifier {
                field: "assignment_id",
                ..
            })
        ));
        let mut bad_scope = base.clone();
        bad_scope.scope_id = "BAD SCOPE".to_owned();
        assert!(matches!(
            canonical_assignment_set_digest(&tid, &[bad_scope]),
            Err(PolicyError::InvalidIdentifier {
                field: "assignment.scope_id",
                ..
            })
        ));
        let mut bad_pol = base.clone();
        bad_pol.policy_id = "BAD POL".to_owned();
        assert!(matches!(
            canonical_assignment_set_digest(&tid, &[bad_pol]),
            Err(PolicyError::InvalidIdentifier {
                field: "assignment.policy_id",
                ..
            })
        ));
        // Zero policy_revision.
        let mut zero_rev = base.clone();
        zero_rev.policy_revision = 0;
        assert!(matches!(
            canonical_assignment_set_digest(&tid, &[zero_rev]),
            Err(PolicyError::InvalidScopeTree(ref msg)) if msg.contains("policy_revision 0")
        ));
        // Duplicate assignment_id.
        assert!(matches!(
            canonical_assignment_set_digest(&tid, &[base.clone(), base]),
            Err(PolicyError::InvalidScopeTree(ref msg)) if msg.contains("duplicate assignment_id")
        ));
        Ok(())
    }
}

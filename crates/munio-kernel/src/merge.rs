//! Pure `#![no_std]` GPO-class policy scope inheritance and merge algebra.
//!
//! Every policy setting declares exactly one [`MergeOperator`]. There is no silent global
//! last-writer fallback and no arbitrary lexical ordering for incomparable restrictive values.
//!
//! # Security and Determinism Invariants
//!
//! - **Permutation invariance:** Contributions are canonically sorted by
//!   `(scope_depth, link_order, assignment_id)` before evaluation; duplicate precedence keys fail
//!   closed with [`MergeError::DuplicatePrecedence`].
//! - **Inheritance and enforcement:** A `block_inheritance` boundary eliminates non-enforced
//!   ancestor contributions (`scope_depth < block_depth`), while an `enforced` contribution at
//!   depth `d` survives `block_inheritance` boundaries and preserves non-enforced strict ancestors
//!   (`scope_depth < d`). Downstream override semantics follow each operator's authority class:
//!   - **Non-restrictive / value-selecting operators** ([`ordered_last_writer`], [`union`],
//!     [`first_root_exclusive`]) enforce **shallowest-enforced-depth authority**: once an ancestor
//!     marks a contribution `enforced` at depth `d`, it eliminates **all** strictly deeper
//!     contributions (`scope_depth > d`, whether enforced or non-enforced) and all non-enforced
//!     peers at depth `d` with [`EliminationReason::OverriddenByEnforced`]. Consequently, a
//!     delegated descendant cannot inject union allow-list members, hijack an exclusive root, or
//!     conflict with an ancestor-enforced value simply by marking its own assignment `enforced`.
//!     Peer `enforced` contributions at the exact same shallowest depth `d` remain active, so
//!     conflicting same-depth enforced values fail closed with [`MergeError::EnforcedConflict`],
//!     competing same-depth enforced roots fail closed with [`MergeError::CompetingExclusiveRoot`],
//!     and same-depth enforced union contributions combine deterministically.
//!   - **Restrictive / monotone-tightening operators** ([`deny_overrides`], [`intersection`],
//!     [`most_restrictive`]) preserve deeper `enforced` contributions alongside the shallowest
//!     enforced ancestor while eliminating non-enforced contributions at `scope_depth >= d` with
//!     [`EliminationReason::OverriddenByEnforced`]. An enforced descendant can therefore further
//!     tighten an enforced ancestor (e.g., an enforced descendant `Deny` overriding an enforced
//!     ancestor `Allow`, or an enforced descendant narrowing an `intersection` / `most_restrictive`
//!     bound), while an enforced descendant can never weaken a non-enforced ancestor restriction.
//! - **Context separation:** Device and user setting contexts cannot be mixed in a single merge
//!   evaluation ([`MergeError::ContextMismatch`]). Device security restrictions dominate user
//!   entitlements via [`evaluate_entitlement_with_device_restriction`].
//! - **Validated partial orders:** [`PartialOrder::new`] verifies reflexivity, antisymmetry, and
//!   transitivity up front so [`most_restrictive`] rejects incomparable values without inventing
//!   unrequested values or falling back to numeric/lexical ordering.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use core::fmt;

/// Maximum number of contributions accepted in a single merge evaluation.
pub const MAX_MERGE_CONTRIBUTIONS: usize = 64;

/// Maximum finite domain cardinality supported by [`PartialOrder`].
pub const MAX_PARTIAL_ORDER_DOMAIN: usize = 32;

/// Maximum element count permitted in a single set contribution for [`intersection`] / [`union`].
pub const MAX_SET_ELEMENTS: usize = 256;

/// Declared per-setting merge operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum MergeOperator {
    /// Select the last compatible value in canonical `(scope_depth, link_order, assignment_id)` order.
    OrderedLastWriter,
    /// Deny if any active contribution denies; monotone under adding denials.
    DenyOverrides,
    /// Intersect typed allowed sets into a sorted, deduplicated subset of every active input.
    Intersection,
    /// Union typed sets into a sorted, deduplicated superset of every active input.
    Union,
    /// Admit a single exclusive root owner and reject any competing root.
    FirstRootExclusive,
    /// Select the unique minimum (most restrictive) input under a declared [`PartialOrder`].
    MostRestrictive,
}

impl MergeOperator {
    /// Return the canonical wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OrderedLastWriter => "ordered-last-writer",
            Self::DenyOverrides => "deny-overrides",
            Self::Intersection => "intersection",
            Self::Union => "union",
            Self::FirstRootExclusive => "first-root-exclusive",
            Self::MostRestrictive => "most-restrictive",
        }
    }

    /// Parse a canonical merge operator identifier.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "ordered-last-writer" => Some(Self::OrderedLastWriter),
            "deny-overrides" => Some(Self::DenyOverrides),
            "intersection" => Some(Self::Intersection),
            "union" => Some(Self::Union),
            "first-root-exclusive" => Some(Self::FirstRootExclusive),
            "most-restrictive" => Some(Self::MostRestrictive),
            _ => None,
        }
    }

    /// Return `true` if this operator enforces a monotone security restriction whose silent
    /// omission (for example due to an uncertain target predicate) could weaken effective posture.
    ///
    /// Exhaustively matches every variant without a wildcard arm so adding a new operator requires
    /// explicit restrictiveness classification at compile time.
    #[must_use]
    pub const fn is_restrictive(self) -> bool {
        match self {
            Self::DenyOverrides | Self::Intersection | Self::MostRestrictive => true,
            Self::OrderedLastWriter | Self::Union | Self::FirstRootExclusive => false,
        }
    }
}

/// Execution context bound into a setting's type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum SettingContext {
    /// Machine / device-scoped setting.
    Device,
    /// Interactive user-session setting.
    User,
}

impl SettingContext {
    /// Return the canonical wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Device => "device",
            Self::User => "user",
        }
    }

    /// Parse a canonical setting context identifier.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "device" => Some(Self::Device),
            "user" => Some(Self::User),
            _ => None,
        }
    }
}

/// Binary authorization/entitlement effect evaluated by [`deny_overrides`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum EffectDecision {
    /// Explicitly allow the target setting or entitlement.
    Allow,
    /// Explicitly deny the target setting or entitlement.
    Deny,
}

impl EffectDecision {
    /// Return the canonical wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }

    /// Parse a canonical effect decision identifier.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "allow" => Some(Self::Allow),
            "deny" => Some(Self::Deny),
            _ => None,
        }
    }
}

/// Canonical total-order precedence key for an assignment contribution.
///
/// Ordering is strictly ancestor-to-descendant (`scope_depth` ascending), then `link_order`
/// ascending, then `assignment_id` ascending.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrecedenceKey<K> {
    /// Depth in the tenant scope tree (`0` = tenant root, increasing toward leaves).
    pub scope_depth: u32,
    /// Declared integer link order at the assignment's scope node.
    pub link_order: i64,
    /// Stable unique assignment identifier breaking ties at identical `(scope_depth, link_order)`.
    pub assignment_id: K,
}

/// Reason a contribution did not become part of the effective winning set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum EliminationReason {
    /// Eliminated by a descendant `block_inheritance` boundary because the ancestor was not enforced.
    BlockedInheritance,
    /// Eliminated because an enforced contribution at the same or shallower scope took precedence
    /// over this contribution (non-enforced contributions at `scope_depth >= min_enforced_depth`,
    /// plus strictly deeper enforced contributions at `scope_depth > min_enforced_depth` under
    /// non-restrictive operators [`ordered_last_writer`], [`union`], and [`first_root_exclusive`]).
    OverriddenByEnforced,
    /// Superseded by a later compatible contribution in canonical precedence order.
    SupersededByHigherPrecedence,
    /// Superseded by an explicit `Deny` contribution under [`MergeOperator::DenyOverrides`].
    SupersededByDeny,
    /// Superseded by a strictly more restrictive value under [`MergeOperator::MostRestrictive`].
    SupersededByMoreRestrictive,
}

/// Provenance entry recording a single eliminated contribution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EliminatedContribution<K> {
    /// Precedence key of the eliminated contribution.
    pub key: PrecedenceKey<K>,
    /// Whether the eliminated contribution was marked `enforced`.
    pub enforced: bool,
    /// Exact reason the contribution was eliminated.
    pub reason: EliminationReason,
}

/// Single typed policy contribution entering the merge algebra.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contribution<K, V> {
    /// Canonical precedence key.
    pub key: PrecedenceKey<K>,
    /// Declared device or user setting context.
    pub context: SettingContext,
    /// Whether the contribution is marked enforced (survives `block_inheritance` boundaries and
    /// eliminates non-enforced contributions at the same scope or deeper (`scope_depth >= d`),
    /// while preserving non-enforced strict ancestors (`scope_depth < d`)).
    pub enforced: bool,
    /// Contributed value.
    pub value: V,
}

/// Contribution for [`first_root_exclusive`] carrying an explicit root owner identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExclusiveRootContribution<K, R, V> {
    /// Canonical precedence key.
    pub key: PrecedenceKey<K>,
    /// Declared device or user setting context.
    pub context: SettingContext,
    /// Whether the contribution is marked enforced.
    pub enforced: bool,
    /// Exclusive settings root owner identifier.
    pub root_owner: R,
    /// Contributed value.
    pub value: V,
}

/// Deterministic merge result retaining winning precedence keys and eliminated provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeOutcome<K, V> {
    /// Effective merged value.
    pub effective: V,
    /// Canonical precedence keys of all active contributions that produced `effective`.
    pub winning_keys: Vec<PrecedenceKey<K>>,
    /// Eliminated contributions with exact reasons.
    pub eliminated: Vec<EliminatedContribution<K>>,
}

/// Deterministic result of [`first_root_exclusive`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExclusiveRootOutcome<K, R, V> {
    /// Sole admitted root owner.
    pub root_owner: R,
    /// Effective value owned by `root_owner`.
    pub effective: V,
    /// Canonical precedence keys of active contributions belonging to `root_owner`.
    pub winning_keys: Vec<PrecedenceKey<K>>,
    /// Eliminated contributions with exact reasons.
    pub eliminated: Vec<EliminatedContribution<K>>,
}

/// Result of applying inheritance blocking and enforcement precedence to raw contributions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InheritanceFilterResult<K, V> {
    /// Sorted active contributions remaining after inheritance and enforcement filtering.
    pub active: Vec<Contribution<K, V>>,
    /// Contributions eliminated during inheritance and enforcement filtering.
    pub eliminated: Vec<EliminatedContribution<K>>,
}

/// Deterministic error returned by policy merge algebra operations.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MergeError {
    /// No active contributions remained to evaluate.
    EmptyContributions,
    /// Contribution count exceeded [`MAX_MERGE_CONTRIBUTIONS`].
    TooManyContributions {
        /// Maximum admitted contributions.
        max: usize,
        /// Observed contribution count.
        found: usize,
    },
    /// Two contributions shared an identical `(scope_depth, link_order, assignment_id)` key.
    DuplicatePrecedence,
    /// Multiple enforced contributions disagreed on their effective value.
    EnforcedConflict,
    /// Multiple distinct root owners competed under [`MergeOperator::FirstRootExclusive`].
    CompetingExclusiveRoot,
    /// A single exclusive root emitted conflicting values across assignments.
    ConflictingRootValue,
    /// A contribution's [`SettingContext`] did not match the setting's declared context.
    ContextMismatch {
        /// Expected setting context.
        expected: SettingContext,
        /// Observed contribution context.
        found: SettingContext,
    },
    /// Declared partial order failed domain bounds, reflexivity, antisymmetry, or transitivity.
    InvalidPartialOrder,
    /// A contribution carried a rank value outside `0..domain_size`.
    ValueOutOfDomain {
        /// Declared partial-order domain cardinality.
        domain_size: usize,
        /// Rejected rank value.
        value: u8,
    },
    /// Active contributions had no common lower bound among inputs under the partial order.
    IncomparableValues,
    /// A set contribution exceeded [`MAX_SET_ELEMENTS`].
    SetTooLarge {
        /// Maximum admitted set cardinality.
        max: usize,
        /// Observed set cardinality.
        found: usize,
    },
}

impl fmt::Display for MergeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyContributions => {
                f.write_str("merge: no active contributions available to evaluate")
            }
            Self::TooManyContributions { max, found } => {
                write!(f, "merge: contribution count {found} exceeds maximum {max}")
            }
            Self::DuplicatePrecedence => f.write_str(
                "merge: duplicate precedence key (scope_depth, link_order, assignment_id)",
            ),
            Self::EnforcedConflict => {
                f.write_str("merge: conflicting enforced contributions cannot be resolved silently")
            }
            Self::CompetingExclusiveRoot => {
                f.write_str("merge: competing roots rejected by first-root-exclusive operator")
            }
            Self::ConflictingRootValue => {
                f.write_str("merge: exclusive root emitted conflicting values")
            }
            Self::ContextMismatch { expected, found } => write!(
                f,
                "merge: setting context mismatch (expected {}, found {})",
                expected.as_str(),
                found.as_str()
            ),
            Self::InvalidPartialOrder => f.write_str(
                "merge: partial order failed reflexivity, antisymmetry, or transitivity",
            ),
            Self::ValueOutOfDomain { domain_size, value } => write!(
                f,
                "merge: value {value} is outside partial-order domain 0..{domain_size}"
            ),
            Self::IncomparableValues => {
                f.write_str("merge: inputs are incomparable under the declared partial order")
            }
            Self::SetTooLarge { max, found } => {
                write!(f, "merge: set size {found} exceeds maximum {max}")
            }
        }
    }
}

impl core::error::Error for MergeError {}

/// Validated finite partial order (`<=`, where `a <= b` means `a` is at least as restrictive as
/// `b`) over domain `0..domain_size`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialOrder {
    domain_size: usize,
    /// Bitmask adjacency rows: bit `b` of `le_rows[a]` is `1` iff `a <= b`.
    le_rows: [u32; MAX_PARTIAL_ORDER_DOMAIN],
}

impl PartialOrder {
    /// Construct and validate a finite partial order from a bitmask matrix.
    ///
    /// `le_rows.len()` must lie in `1..=MAX_PARTIAL_ORDER_DOMAIN`. Bit `b` of `le_rows[a]` is `1`
    /// iff element `a` is less than or equal to (at least as restrictive as) element `b`.
    ///
    /// # Errors
    ///
    /// Returns [`MergeError::InvalidPartialOrder`] if `le_rows` is empty, exceeds
    /// [`MAX_PARTIAL_ORDER_DOMAIN`], sets bits outside `0..domain_size`, or violates reflexivity,
    /// antisymmetry, or transitivity.
    pub fn new(le_rows: &[u32]) -> Result<Self, MergeError> {
        let domain_size = le_rows.len();
        if domain_size == 0 || domain_size > MAX_PARTIAL_ORDER_DOMAIN {
            return Err(MergeError::InvalidPartialOrder);
        }
        let valid_mask: u32 = if domain_size == 32 {
            u32::MAX
        } else {
            (1_u32 << domain_size) - 1
        };

        let mut rows = [0_u32; MAX_PARTIAL_ORDER_DOMAIN];
        for (i, &row) in le_rows.iter().enumerate() {
            // Reject stray bits beyond domain_size.
            if (row & !valid_mask) != 0 {
                return Err(MergeError::InvalidPartialOrder);
            }
            // Reflexivity: i <= i.
            if (row & (1_u32 << i)) == 0 {
                return Err(MergeError::InvalidPartialOrder);
            }
            rows[i] = row;
        }

        // Antisymmetry: (a <= b && b <= a) => a == b.
        for a in 0..domain_size {
            for b in (a + 1)..domain_size {
                let a_le_b = (rows[a] & (1_u32 << b)) != 0;
                let b_le_a = (rows[b] & (1_u32 << a)) != 0;
                if a_le_b && b_le_a {
                    return Err(MergeError::InvalidPartialOrder);
                }
            }
        }

        // Transitivity: (a <= b && b <= c) => a <= c.
        for a in 0..domain_size {
            for b in 0..domain_size {
                if (rows[a] & (1_u32 << b)) != 0 && (rows[b] & !rows[a]) != 0 {
                    return Err(MergeError::InvalidPartialOrder);
                }
            }
        }

        Ok(Self {
            domain_size,
            le_rows: rows,
        })
    }

    /// Return the domain cardinality `1..=MAX_PARTIAL_ORDER_DOMAIN`.
    #[must_use]
    pub const fn domain_size(&self) -> usize {
        self.domain_size
    }

    /// Return `true` iff both `a` and `b` are in `0..self.domain_size()` and `a <= b`.
    #[must_use]
    pub const fn is_le(&self, a: u8, b: u8) -> bool {
        let ai = a as usize;
        let bi = b as usize;
        if ai >= self.domain_size || bi >= self.domain_size {
            return false;
        }
        (self.le_rows[ai] & (1_u32 << bi)) != 0
    }
}

trait MergeEntry<K> {
    fn key(&self) -> &PrecedenceKey<K>;
    fn context(&self) -> SettingContext;
    fn enforced(&self) -> bool;
}

impl<K, V> MergeEntry<K> for Contribution<K, V> {
    fn key(&self) -> &PrecedenceKey<K> {
        &self.key
    }

    fn context(&self) -> SettingContext {
        self.context
    }

    fn enforced(&self) -> bool {
        self.enforced
    }
}

impl<K, R, V> MergeEntry<K> for ExclusiveRootContribution<K, R, V> {
    fn key(&self) -> &PrecedenceKey<K> {
        &self.key
    }

    fn context(&self) -> SettingContext {
        self.context
    }

    fn enforced(&self) -> bool {
        self.enforced
    }
}

/// Authority rule governing whether strictly deeper `enforced` contributions survive beneath a
/// shallower `enforced` ancestor at `min_enforced_depth`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnforcedDepthRule {
    /// Non-restrictive operators ([`ordered_last_writer`], [`union`], [`first_root_exclusive`]):
    /// the shallowest enforced ancestor locks enforcement authority for its subtree, eliminating
    /// all strictly deeper contributions (`scope_depth > min_enforced_depth`, enforced or not) as
    /// well as non-enforced peers at `min_enforced_depth`.
    ShallowestOnly,
    /// Restrictive operators ([`deny_overrides`], [`intersection`], [`most_restrictive`]): deeper
    /// enforced contributions survive alongside shallower enforced ancestors so delegated scopes
    /// can tighten restrictions monotonically without weakening ancestor rules.
    AllowDeeperEnforced,
}

struct FilteredIndices {
    active: [u8; MAX_MERGE_CONTRIBUTIONS],
    active_len: usize,
    eliminated_idx: [u8; MAX_MERGE_CONTRIBUTIONS],
    eliminated_reason: [EliminationReason; MAX_MERGE_CONTRIBUTIONS],
    eliminated_len: usize,
}

impl FilteredIndices {
    fn push_eliminated(&mut self, idx: u8, reason: EliminationReason) {
        if let (Some(idx_slot), Some(reason_slot)) = (
            self.eliminated_idx.get_mut(self.eliminated_len),
            self.eliminated_reason.get_mut(self.eliminated_len),
        ) {
            *idx_slot = idx;
            *reason_slot = reason;
            self.eliminated_len += 1;
        }
    }

    fn materialize_eliminated<K: Ord + Clone, E: MergeEntry<K>>(
        &self,
        contributions: &[E],
    ) -> Vec<EliminatedContribution<K>> {
        self.eliminated_idx[..self.eliminated_len]
            .iter()
            .zip(&self.eliminated_reason[..self.eliminated_len])
            .map(|(&idx, &reason)| {
                let contrib = &contributions[usize::from(idx)];
                EliminatedContribution {
                    key: contrib.key().clone(),
                    enforced: contrib.enforced(),
                    reason,
                }
            })
            .collect()
    }
}

/// Materialize winning precedence keys from a bounded stack index buffer in one exact-size
/// allocation (zero `Vec::push` realloc paths).
fn materialize_keys<K: Ord + Clone, E: MergeEntry<K>>(
    contributions: &[E],
    indices: &[u8],
) -> Vec<PrecedenceKey<K>> {
    indices
        .iter()
        .map(|&idx| contributions[usize::from(idx)].key().clone())
        .collect()
}

/// Internal zero-allocation filtering helper returning active and eliminated input indices on the
/// stack in canonical precedence order.
fn filter_effective_indices<K: Ord + Clone, E: MergeEntry<K>>(
    contributions: &[E],
    expected_context: SettingContext,
    block_inheritance_depth: Option<u32>,
    enforced_depth_rule: EnforcedDepthRule,
) -> Result<FilteredIndices, MergeError> {
    let len = contributions.len();
    if len == 0 {
        return Err(MergeError::EmptyContributions);
    }
    if len > MAX_MERGE_CONTRIBUTIONS {
        return Err(MergeError::TooManyContributions {
            max: MAX_MERGE_CONTRIBUTIONS,
            found: len,
        });
    }

    let mut order = [0_u8; MAX_MERGE_CONTRIBUTIONS];
    let mut min_enforced_depth: Option<u32> = None;
    for (idx, contrib) in contributions.iter().enumerate() {
        if contrib.context() != expected_context {
            return Err(MergeError::ContextMismatch {
                expected: expected_context,
                found: contrib.context(),
            });
        }
        if contrib.enforced() {
            let depth = contrib.key().scope_depth;
            min_enforced_depth = Some(min_enforced_depth.map_or(depth, |cur| cur.min(depth)));
        }
        order[idx] = u8::try_from(idx).map_err(|_| MergeError::TooManyContributions {
            max: MAX_MERGE_CONTRIBUTIONS,
            found: len,
        })?;
    }

    // Bounded insertion sort (`len <= MAX_MERGE_CONTRIBUTIONS = 64`): deterministic total order,
    // rejects duplicate precedence keys inline so ordering is strictly total and permutation-invariant.
    for i in 1..len {
        for j in (1..=i).rev() {
            match contributions[usize::from(order[j - 1])]
                .key()
                .cmp(contributions[usize::from(order[j])].key())
            {
                core::cmp::Ordering::Greater => order.swap(j - 1, j),
                core::cmp::Ordering::Equal => return Err(MergeError::DuplicatePrecedence),
                core::cmp::Ordering::Less => break,
            }
        }
    }

    let mut filtered = FilteredIndices {
        active: [0_u8; MAX_MERGE_CONTRIBUTIONS],
        active_len: 0,
        eliminated_idx: [0_u8; MAX_MERGE_CONTRIBUTIONS],
        eliminated_reason: [EliminationReason::BlockedInheritance; MAX_MERGE_CONTRIBUTIONS],
        eliminated_len: 0,
    };

    for &idx in &order[..len] {
        let contrib = &contributions[usize::from(idx)];
        let blocked = match block_inheritance_depth {
            Some(block_depth) => !contrib.enforced() && contrib.key().scope_depth < block_depth,
            None => false,
        };
        let overridden_by_enforced = match min_enforced_depth {
            Some(enforced_depth) => match enforced_depth_rule {
                EnforcedDepthRule::ShallowestOnly => {
                    contrib.key().scope_depth > enforced_depth
                        || (!contrib.enforced() && contrib.key().scope_depth == enforced_depth)
                }
                EnforcedDepthRule::AllowDeeperEnforced => {
                    !contrib.enforced() && contrib.key().scope_depth >= enforced_depth
                }
            },
            None => false,
        };
        if blocked {
            filtered.push_eliminated(idx, EliminationReason::BlockedInheritance);
        } else if overridden_by_enforced {
            filtered.push_eliminated(idx, EliminationReason::OverriddenByEnforced);
        } else {
            filtered.active[filtered.active_len] = idx;
            filtered.active_len += 1;
        }
    }

    if filtered.active_len == 0 {
        return Err(MergeError::EmptyContributions);
    }

    Ok(filtered)
}

/// Sort contributions canonically, reject duplicate precedence keys or context mismatches,
/// apply `block_inheritance_depth`, and enforce the operator-specific ancestor-override rule.
///
/// Restrictive operators ([`MergeOperator::DenyOverrides`], [`MergeOperator::Intersection`],
/// [`MergeOperator::MostRestrictive`]) retain deeper `enforced` contributions so descendants can
/// tighten an enforced ancestor; non-restrictive operators ([`MergeOperator::OrderedLastWriter`],
/// [`MergeOperator::Union`], [`MergeOperator::FirstRootExclusive`]) enforce shallowest-enforced-depth
/// authority and eliminate all strictly deeper contributions.
///
/// # Errors
///
/// Returns [`MergeError`] on empty input, bound violation, context mismatch, duplicate precedence
/// key, or when no active contribution survives filtering.
pub fn filter_effective_contributions<K: Ord + Clone, V: Clone>(
    contributions: &[Contribution<K, V>],
    expected_context: SettingContext,
    block_inheritance_depth: Option<u32>,
    operator: MergeOperator,
) -> Result<InheritanceFilterResult<K, V>, MergeError> {
    let enforced_rule = if operator.is_restrictive() {
        EnforcedDepthRule::AllowDeeperEnforced
    } else {
        EnforcedDepthRule::ShallowestOnly
    };
    let filtered = filter_effective_indices(
        contributions,
        expected_context,
        block_inheritance_depth,
        enforced_rule,
    )?;
    let active = filtered.active[..filtered.active_len]
        .iter()
        .map(|&idx| contributions[usize::from(idx)].clone())
        .collect();
    let eliminated = filtered.materialize_eliminated(contributions);
    Ok(InheritanceFilterResult { active, eliminated })
}

/// Evaluate [`MergeOperator::OrderedLastWriter`].
///
/// The result is independent of input permutation once sorted by
/// `(scope_depth, link_order, assignment_id)`. An `enforced` contribution at the shallowest
/// enforced depth `d` survives `block_inheritance_depth`, preserves non-enforced strict ancestors
/// (`scope_depth < d`), and eliminates both non-enforced peers at depth `d` and all strictly
/// deeper contributions (`scope_depth > d`, whether enforced or non-enforced) with
/// [`EliminationReason::OverriddenByEnforced`]. When any enforced contribution is active, all
/// surviving peer enforced contributions at depth `d` must agree on value (failing closed with
/// [`MergeError::EnforcedConflict`] otherwise) and any shallower non-enforced ancestors are
/// recorded as [`EliminationReason::SupersededByHigherPrecedence`].
///
/// # Errors
///
/// Returns [`MergeError`] if filtering fails or if same-depth enforced contributions disagree on
/// value.
pub fn ordered_last_writer<K: Ord + Clone, V: Eq + Clone>(
    contributions: &[Contribution<K, V>],
    expected_context: SettingContext,
    block_inheritance_depth: Option<u32>,
) -> Result<MergeOutcome<K, V>, MergeError> {
    let mut filtered = filter_effective_indices(
        contributions,
        expected_context,
        block_inheritance_depth,
        EnforcedDepthRule::ShallowestOnly,
    )?;
    let active_len = filtered.active_len;

    // Because `filter_effective_indices` eliminates every non-enforced entry with
    // `scope_depth >= min_enforced_depth`, any active enforced entries form a contiguous suffix
    // strictly deeper than any surviving non-enforced ancestors.
    let first_enforced = filtered.active[..active_len]
        .iter()
        .copied()
        .find(|&idx| contributions[usize::from(idx)].enforced);
    if let Some(first_idx) = first_enforced {
        let reference = &contributions[usize::from(first_idx)].value;
        let mut winning_idx = [0_u8; MAX_MERGE_CONTRIBUTIONS];
        let mut winning_len = 0_usize;
        for pos in 0..active_len {
            let idx = filtered.active[pos];
            let contrib = &contributions[usize::from(idx)];
            if contrib.enforced {
                if &contrib.value != reference {
                    return Err(MergeError::EnforcedConflict);
                }
                winning_idx[winning_len] = idx;
                winning_len += 1;
            } else {
                filtered.push_eliminated(idx, EliminationReason::SupersededByHigherPrecedence);
            }
        }
        return Ok(MergeOutcome {
            effective: reference.clone(),
            winning_keys: materialize_keys(contributions, &winning_idx[..winning_len]),
            eliminated: filtered.materialize_eliminated(contributions),
        });
    }

    let winner_pos = active_len
        .checked_sub(1)
        .ok_or(MergeError::EmptyContributions)?;
    let winner_idx = filtered.active[winner_pos];
    for pos in 0..winner_pos {
        let idx = filtered.active[pos];
        filtered.push_eliminated(idx, EliminationReason::SupersededByHigherPrecedence);
    }
    let winner = &contributions[usize::from(winner_idx)];

    Ok(MergeOutcome {
        effective: winner.value.clone(),
        winning_keys: alloc::vec![winner.key.clone()],
        eliminated: filtered.materialize_eliminated(contributions),
    })
}

/// Evaluate [`MergeOperator::DenyOverrides`].
///
/// Any active [`EffectDecision::Deny`] contribution yields [`EffectDecision::Deny`]. Adding a
/// deny contribution to the active set can never flip the outcome to [`EffectDecision::Allow`].
///
/// # Enforcement Precedence
///
/// Inheritance filtering runs before operator evaluation: an `enforced` contribution at depth `d`
/// survives `block_inheritance_depth` and eliminates non-enforced contributions at the same scope
/// or deeper (`scope_depth >= d`) with [`EliminationReason::OverriddenByEnforced`], while
/// preserving non-enforced strict ancestors (`scope_depth < d`). Consequently:
/// - an enforced ancestor `Allow` overrides a non-enforced descendant `Deny` (yielding `Allow`),
///   whereas an enforced descendant `Deny` still overrides an enforced ancestor `Allow`; and
/// - an enforced descendant `Allow` **never** eliminates or weakens a non-enforced ancestor `Deny`
///   (yielding `Deny`, unless the ancestor was explicitly cut off by `block_inheritance_depth`).
///
/// # Errors
///
/// Returns [`MergeError`] if inheritance filtering fails.
pub fn deny_overrides<K: Ord + Clone>(
    contributions: &[Contribution<K, EffectDecision>],
    expected_context: SettingContext,
    block_inheritance_depth: Option<u32>,
) -> Result<MergeOutcome<K, EffectDecision>, MergeError> {
    let mut filtered = filter_effective_indices(
        contributions,
        expected_context,
        block_inheritance_depth,
        EnforcedDepthRule::AllowDeeperEnforced,
    )?;
    let active_len = filtered.active_len;

    let has_deny = filtered.active[..active_len]
        .iter()
        .any(|&idx| contributions[usize::from(idx)].value == EffectDecision::Deny);
    if has_deny {
        let mut winning_idx = [0_u8; MAX_MERGE_CONTRIBUTIONS];
        let mut winning_len = 0_usize;
        for pos in 0..active_len {
            let idx = filtered.active[pos];
            if contributions[usize::from(idx)].value == EffectDecision::Deny {
                winning_idx[winning_len] = idx;
                winning_len += 1;
            } else {
                filtered.push_eliminated(idx, EliminationReason::SupersededByDeny);
            }
        }
        Ok(MergeOutcome {
            effective: EffectDecision::Deny,
            winning_keys: materialize_keys(contributions, &winning_idx[..winning_len]),
            eliminated: filtered.materialize_eliminated(contributions),
        })
    } else {
        Ok(MergeOutcome {
            effective: EffectDecision::Allow,
            winning_keys: materialize_keys(contributions, &filtered.active[..active_len]),
            eliminated: filtered.materialize_eliminated(contributions),
        })
    }
}

/// Evaluate a user-context entitlement constrained by a device-context security restriction.
///
/// Device security restrictions strictly constrain user assignments: if `device_restriction` is
/// [`EffectDecision::Deny`], the effective decision is [`EffectDecision::Deny`] regardless of
/// user-level grants — including when `user_contributions` is empty or fully eliminated by
/// `block_inheritance_depth`. Structural input errors in `user_contributions` (such as
/// [`MergeError::ContextMismatch`], [`MergeError::TooManyContributions`], or
/// [`MergeError::DuplicatePrecedence`]) still fail closed with `Err(...)`.
///
/// # Errors
///
/// Returns [`MergeError`] on structural validation errors in `user_contributions`, or
/// [`MergeError::EmptyContributions`] when `device_restriction` is [`EffectDecision::Allow`] and
/// no active user contribution survives filtering.
pub fn evaluate_entitlement_with_device_restriction<K: Ord + Clone>(
    device_restriction: EffectDecision,
    user_contributions: &[Contribution<K, EffectDecision>],
    block_inheritance_depth: Option<u32>,
) -> Result<EffectDecision, MergeError> {
    match deny_overrides(
        user_contributions,
        SettingContext::User,
        block_inheritance_depth,
    ) {
        Ok(user_outcome) => match device_restriction {
            EffectDecision::Allow => Ok(user_outcome.effective),
            EffectDecision::Deny => Ok(EffectDecision::Deny),
        },
        Err(MergeError::EmptyContributions) if device_restriction == EffectDecision::Deny => {
            Ok(EffectDecision::Deny)
        }
        Err(err) => Err(err),
    }
}

/// Intersect two strictly sorted slices in linear time without extra hashing or tree balancing.
fn intersect_two_sorted<T: Ord + Clone>(a: &[T], b: &[T]) -> Vec<T> {
    let mut out = Vec::with_capacity(a.len().min(b.len()));
    let mut ra = a;
    let mut rb = b;
    while let (Some((av, ta)), Some((bv, tb))) = (ra.split_first(), rb.split_first()) {
        match av.cmp(bv) {
            core::cmp::Ordering::Less => {
                ra = ta;
            }
            core::cmp::Ordering::Greater => {
                rb = tb;
            }
            core::cmp::Ordering::Equal => {
                out.push(av.clone());
                ra = ta;
                rb = tb;
            }
        }
    }
    out
}

/// Union two strictly sorted slices in linear time, failing closed if the union exceeds
/// `max_elements`.
fn union_two_sorted<T: Ord + Clone>(
    a: &[T],
    b: &[T],
    max_elements: usize,
) -> Result<Vec<T>, MergeError> {
    let cap = a.len().saturating_add(b.len()).min(max_elements);
    let mut out = Vec::with_capacity(cap);
    let mut ra = a;
    let mut rb = b;
    loop {
        let next = match (ra.split_first(), rb.split_first()) {
            (Some((av, ta)), Some((bv, tb))) => match av.cmp(bv) {
                core::cmp::Ordering::Less => {
                    ra = ta;
                    av
                }
                core::cmp::Ordering::Greater => {
                    rb = tb;
                    bv
                }
                core::cmp::Ordering::Equal => {
                    ra = ta;
                    rb = tb;
                    av
                }
            },
            (Some((av, ta)), None) => {
                ra = ta;
                av
            }
            (None, Some((bv, tb))) => {
                rb = tb;
                bv
            }
            (None, None) => break,
        };
        if out.len() >= max_elements {
            return Err(MergeError::SetTooLarge {
                max: max_elements,
                found: out.len().saturating_add(1),
            });
        }
        out.push(next.clone());
    }
    Ok(out)
}

trait SortedSetView<T: Ord + Clone> {
    fn set_len(&self) -> usize;
    fn to_sorted_vec(&self) -> Vec<T>;
    fn with_sorted_slice<R>(&self, f: impl FnOnce(&[T]) -> R) -> R;
}

impl<T: Ord + Clone> SortedSetView<T> for BTreeSet<T> {
    fn set_len(&self) -> usize {
        self.len()
    }

    fn to_sorted_vec(&self) -> Vec<T> {
        self.iter().cloned().collect()
    }

    fn with_sorted_slice<R>(&self, f: impl FnOnce(&[T]) -> R) -> R {
        let buf = self.to_sorted_vec();
        f(&buf)
    }
}

#[cfg(any(kani, test))]
impl<T: Ord + Clone> SortedSetView<T> for &[T] {
    fn set_len(&self) -> usize {
        self.len()
    }

    fn to_sorted_vec(&self) -> Vec<T> {
        self.to_vec()
    }

    fn with_sorted_slice<R>(&self, f: impl FnOnce(&[T]) -> R) -> R {
        f(self)
    }
}

fn intersection_core<K: Ord + Clone, T: Ord + Clone, S: SortedSetView<T>>(
    contributions: &[Contribution<K, S>],
    expected_context: SettingContext,
    block_inheritance_depth: Option<u32>,
) -> Result<MergeOutcome<K, Vec<T>>, MergeError> {
    let mut max_oversized: Option<usize> = None;
    for contrib in contributions {
        let len = contrib.value.set_len();
        if len > MAX_SET_ELEMENTS {
            max_oversized = Some(max_oversized.map_or(len, |cur| cur.max(len)));
        }
    }
    if let Some(found) = max_oversized {
        return Err(MergeError::SetTooLarge {
            max: MAX_SET_ELEMENTS,
            found,
        });
    }
    let filtered = filter_effective_indices(
        contributions,
        expected_context,
        block_inheritance_depth,
        EnforcedDepthRule::AllowDeeperEnforced,
    )?;
    let active_slice = &filtered.active[..filtered.active_len];

    let (&first_idx, rest_indices) = active_slice
        .split_first()
        .ok_or(MergeError::EmptyContributions)?;
    let first = &contributions[usize::from(first_idx)];
    let mut acc: Vec<T> = first.value.to_sorted_vec();

    let max_rest = contributions.len().saturating_sub(1);
    for pos in 0..max_rest {
        let Some(&idx) = rest_indices.get(pos) else {
            break;
        };
        let contrib = &contributions[usize::from(idx)];
        acc = contrib
            .value
            .with_sorted_slice(|next| intersect_two_sorted(&acc, next));
    }

    Ok(MergeOutcome {
        effective: acc,
        winning_keys: materialize_keys(contributions, active_slice),
        eliminated: filtered.materialize_eliminated(contributions),
    })
}

fn union_core<K: Ord + Clone, T: Ord + Clone, S: SortedSetView<T>>(
    contributions: &[Contribution<K, S>],
    expected_context: SettingContext,
    block_inheritance_depth: Option<u32>,
) -> Result<MergeOutcome<K, Vec<T>>, MergeError> {
    let mut max_oversized: Option<usize> = None;
    for contrib in contributions {
        let len = contrib.value.set_len();
        if len > MAX_SET_ELEMENTS {
            max_oversized = Some(max_oversized.map_or(len, |cur| cur.max(len)));
        }
    }
    if let Some(found) = max_oversized {
        return Err(MergeError::SetTooLarge {
            max: MAX_SET_ELEMENTS,
            found,
        });
    }
    let filtered = filter_effective_indices(
        contributions,
        expected_context,
        block_inheritance_depth,
        EnforcedDepthRule::ShallowestOnly,
    )?;
    let active_slice = &filtered.active[..filtered.active_len];

    let (&first_idx, rest_indices) = active_slice
        .split_first()
        .ok_or(MergeError::EmptyContributions)?;
    let first = &contributions[usize::from(first_idx)];
    let mut acc: Vec<T> = first.value.to_sorted_vec();

    let max_rest = contributions.len().saturating_sub(1);
    for pos in 0..max_rest {
        let Some(&idx) = rest_indices.get(pos) else {
            break;
        };
        let contrib = &contributions[usize::from(idx)];
        acc = contrib
            .value
            .with_sorted_slice(|next| union_two_sorted(&acc, next, MAX_SET_ELEMENTS))?;
    }

    Ok(MergeOutcome {
        effective: acc,
        winning_keys: materialize_keys(contributions, active_slice),
        eliminated: filtered.materialize_eliminated(contributions),
    })
}

/// Evaluate [`MergeOperator::Intersection`] over typed sorted sets.
///
/// The resulting set is sorted, deduplicated, and a subset of every active input set.
///
/// # Errors
///
/// Returns [`MergeError`] if filtering fails or if any input set exceeds [`MAX_SET_ELEMENTS`].
pub fn intersection<K: Ord + Clone, T: Ord + Clone>(
    contributions: &[Contribution<K, BTreeSet<T>>],
    expected_context: SettingContext,
    block_inheritance_depth: Option<u32>,
) -> Result<MergeOutcome<K, BTreeSet<T>>, MergeError> {
    let outcome = intersection_core(contributions, expected_context, block_inheritance_depth)?;
    Ok(MergeOutcome {
        effective: outcome.effective.into_iter().collect(),
        winning_keys: outcome.winning_keys,
        eliminated: outcome.eliminated,
    })
}

/// Evaluate [`MergeOperator::Union`] over typed sorted sets.
///
/// The resulting set is sorted, deduplicated, and a superset of every active input set.
///
/// # Errors
///
/// Returns [`MergeError`] if filtering fails or if any input or resulting set exceeds
/// [`MAX_SET_ELEMENTS`].
pub fn union<K: Ord + Clone, T: Ord + Clone>(
    contributions: &[Contribution<K, BTreeSet<T>>],
    expected_context: SettingContext,
    block_inheritance_depth: Option<u32>,
) -> Result<MergeOutcome<K, BTreeSet<T>>, MergeError> {
    let outcome = union_core(contributions, expected_context, block_inheritance_depth)?;
    Ok(MergeOutcome {
        effective: outcome.effective.into_iter().collect(),
        winning_keys: outcome.winning_keys,
        eliminated: outcome.eliminated,
    })
}

/// Evaluate [`MergeOperator::FirstRootExclusive`].
///
/// Admits exactly one distinct exclusive root owner among active contributions and returns its
/// value unchanged. Any competing root fails closed with [`MergeError::CompetingExclusiveRoot`];
/// conflicting values from the same root fail closed with [`MergeError::ConflictingRootValue`].
///
/// # Errors
///
/// Returns [`MergeError`] on filtering failure, competing roots, or conflicting root values.
pub fn first_root_exclusive<K: Ord + Clone, R: Eq + Clone, V: Eq + Clone>(
    contributions: &[ExclusiveRootContribution<K, R, V>],
    expected_context: SettingContext,
    block_inheritance_depth: Option<u32>,
) -> Result<ExclusiveRootOutcome<K, R, V>, MergeError> {
    let filtered = filter_effective_indices(
        contributions,
        expected_context,
        block_inheritance_depth,
        EnforcedDepthRule::ShallowestOnly,
    )?;
    let active_slice = &filtered.active[..filtered.active_len];

    let (&first_idx, rest_indices) = active_slice
        .split_first()
        .ok_or(MergeError::EmptyContributions)?;
    let first = &contributions[usize::from(first_idx)];

    for &idx in rest_indices {
        let contrib = &contributions[usize::from(idx)];
        if contrib.root_owner != first.root_owner {
            return Err(MergeError::CompetingExclusiveRoot);
        }
        if contrib.value != first.value {
            return Err(MergeError::ConflictingRootValue);
        }
    }

    Ok(ExclusiveRootOutcome {
        root_owner: first.root_owner.clone(),
        effective: first.value.clone(),
        winning_keys: materialize_keys(contributions, active_slice),
        eliminated: filtered.materialize_eliminated(contributions),
    })
}

/// Evaluate [`MergeOperator::MostRestrictive`] under a validated [`PartialOrder`].
///
/// Returns the unique active input value that is `<=` (at least as restrictive as) every active
/// input under `order`, or [`MergeError::IncomparableValues`] when no such lower bound exists
/// among the active inputs. Never falls back to numeric or lexical ordering.
///
/// # Errors
///
/// Returns [`MergeError`] on filtering failure, out-of-domain values, or incomparable inputs.
pub fn most_restrictive<K: Ord + Clone>(
    contributions: &[Contribution<K, u8>],
    expected_context: SettingContext,
    block_inheritance_depth: Option<u32>,
    order: &PartialOrder,
) -> Result<MergeOutcome<K, u8>, MergeError> {
    let mut min_out_of_domain: Option<u8> = None;
    for contrib in contributions {
        if (contrib.value as usize) >= order.domain_size() {
            min_out_of_domain =
                Some(min_out_of_domain.map_or(contrib.value, |cur| cur.min(contrib.value)));
        }
    }
    if let Some(value) = min_out_of_domain {
        return Err(MergeError::ValueOutOfDomain {
            domain_size: order.domain_size(),
            value,
        });
    }

    let mut filtered = filter_effective_indices(
        contributions,
        expected_context,
        block_inheritance_depth,
        EnforcedDepthRule::AllowDeeperEnforced,
    )?;
    let active_len = filtered.active_len;

    let mut candidate: Option<u8> = None;
    for &idx in &filtered.active[..active_len] {
        let v = contributions[usize::from(idx)].value;
        let is_lower_bound = filtered.active[..active_len]
            .iter()
            .all(|&other_idx| order.is_le(v, contributions[usize::from(other_idx)].value));
        if is_lower_bound {
            candidate = Some(v);
            break;
        }
    }

    let Some(effective) = candidate else {
        return Err(MergeError::IncomparableValues);
    };

    let mut winning_idx = [0_u8; MAX_MERGE_CONTRIBUTIONS];
    let mut winning_len = 0_usize;
    for pos in 0..active_len {
        let idx = filtered.active[pos];
        if contributions[usize::from(idx)].value == effective {
            winning_idx[winning_len] = idx;
            winning_len += 1;
        } else {
            filtered.push_eliminated(idx, EliminationReason::SupersededByMoreRestrictive);
        }
    }

    Ok(MergeOutcome {
        effective,
        winning_keys: materialize_keys(contributions, &winning_idx[..winning_len]),
        eliminated: filtered.materialize_eliminated(contributions),
    })
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn arbitrary_context() -> SettingContext {
        if kani::any() {
            SettingContext::Device
        } else {
            SettingContext::User
        }
    }

    fn arbitrary_effect() -> EffectDecision {
        if kani::any() {
            EffectDecision::Allow
        } else {
            EffectDecision::Deny
        }
    }

    /// Build a strictly sorted symbolic subset of `{0, 1, 2}` on the stack (zero heap allocs).
    fn arbitrary_sorted_subset_3() -> ([u8; 3], usize) {
        let mask: u8 = kani::any();
        let mut buf = [0_u8; 3];
        let mut len = 0;
        let mut v: u8 = 0;
        while v < 3 {
            if (mask & (1_u8 << v)) != 0 {
                buf[len] = v;
                len += 1;
            }
            v += 1;
        }
        (buf, len)
    }

    fn slice_contains_u8(slice: &[u8], target: u8) -> bool {
        let mut i = 0;
        while i < slice.len() {
            if slice[i] == target {
                return true;
            }
            i += 1;
        }
        false
    }

    #[kani::proof]
    #[kani::unwind(3)]
    fn kani_merge_ordered_last_writer() {
        let ctx = arbitrary_context();
        let d0_raw: u8 = kani::any();
        let d1_raw: u8 = kani::any();
        kani::assume(d0_raw < 4 && d1_raw < 4);
        let d0 = u32::from(d0_raw);
        let d1 = u32::from(d1_raw);

        let l0_raw: i8 = kani::any();
        let l1_raw: i8 = kani::any();
        kani::assume((-1..=1).contains(&l0_raw) && (-1..=1).contains(&l1_raw));
        let l0 = i64::from(l0_raw);
        let l1 = i64::from(l1_raw);

        let a0: u8 = kani::any();
        let a1: u8 = kani::any();
        kani::assume(a0 < 2 && a1 < 2);

        let e0: bool = kani::any();
        let e1: bool = kani::any();

        let v0: u8 = kani::any();
        let v1: u8 = kani::any();
        kani::assume(v0 < 3 && v1 < 3);

        let block_opt: Option<u32> = if kani::any() {
            let bd_raw: u8 = kani::any();
            kani::assume(bd_raw < 4);
            Some(u32::from(bd_raw))
        } else {
            None
        };

        let c0 = Contribution {
            key: PrecedenceKey {
                scope_depth: d0,
                link_order: l0,
                assignment_id: a0,
            },
            context: ctx,
            enforced: e0,
            value: v0,
        };
        let c1 = Contribution {
            key: PrecedenceKey {
                scope_depth: d1,
                link_order: l1,
                assignment_id: a1,
            },
            context: ctx,
            enforced: e1,
            value: v1,
        };

        let reversed: bool = kani::any();
        let input = if reversed {
            [c1.clone(), c0.clone()]
        } else {
            [c0.clone(), c1.clone()]
        };
        let res = ordered_last_writer(&input, ctx, block_opt);

        // Structurally distinct two-pass authority oracle (independent of `reversed` and distinct
        // from `ordered_last_writer`'s single-pass filtering):
        //   Pass 1: apply inheritance blocking (`!enforced && scope_depth < block_depth`).
        //   Pass 2: compute the shallowest enforced depth among surviving entries, filter out
        //           deeper entries and same-depth non-enforced entries, then select the winner(s).
        if c0.key == c1.key {
            assert_eq!(res, Err(MergeError::DuplicatePrecedence));
            return;
        }
        let pair = [c0, c1];
        let mut after_block = [false; 2];
        let mut idx = 0;
        while idx < 2 {
            let is_blocked = match block_opt {
                Some(bd) => !pair[idx].enforced && pair[idx].key.scope_depth < bd,
                None => false,
            };
            after_block[idx] = !is_blocked;
            idx += 1;
        }

        let mut min_enf_depth: Option<u32> = None;
        let mut idx = 0;
        while idx < 2 {
            if after_block[idx] && pair[idx].enforced {
                let d = pair[idx].key.scope_depth;
                min_enf_depth = match min_enf_depth {
                    Some(cur) if cur <= d => Some(cur),
                    _ => Some(d),
                };
            }
            idx += 1;
        }

        let mut survivors = [false; 2];
        let mut survivor_count: usize = 0;
        let mut idx = 0;
        while idx < 2 {
            if after_block[idx] {
                let kept = match min_enf_depth {
                    Some(ed) => {
                        pair[idx].key.scope_depth < ed
                            || (pair[idx].enforced && pair[idx].key.scope_depth == ed)
                    }
                    None => true,
                };
                if kept {
                    survivors[idx] = true;
                    survivor_count += 1;
                }
            }
            idx += 1;
        }

        if survivor_count == 0 {
            assert_eq!(res, Err(MergeError::EmptyContributions));
        } else if let Some(ed) = min_enf_depth {
            // Among survivors, enforced entries at `ed` have highest precedence over any
            // non-enforced ancestor at `< ed`; multiple enforced entries at `ed` must agree.
            let mut enf_count: usize = 0;
            let mut enf_val: Option<u8> = None;
            let mut conflict = false;
            let mut idx = 0;
            while idx < 2 {
                if survivors[idx] && pair[idx].enforced && pair[idx].key.scope_depth == ed {
                    enf_count += 1;
                    match enf_val {
                        None => enf_val = Some(pair[idx].value),
                        Some(v) if v != pair[idx].value => conflict = true,
                        Some(_) => {}
                    }
                }
                idx += 1;
            }
            if conflict {
                assert_eq!(res, Err(MergeError::EnforcedConflict));
            } else if let (Ok(outcome), Some(expected_val)) = (&res, enf_val) {
                assert_eq!(outcome.effective, expected_val);
                assert_eq!(outcome.winning_keys.len(), enf_count);
                assert_eq!(outcome.eliminated.len(), 2 - enf_count);
            } else {
                assert!(false);
            }
        } else {
            // No surviving enforced entry: pick the surviving entry with maximum PrecedenceKey.
            let win_idx = if survivors[0] && survivors[1] {
                if pair[0].key > pair[1].key { 0 } else { 1 }
            } else if survivors[0] {
                0
            } else {
                1
            };
            if let Ok(outcome) = &res {
                assert_eq!(outcome.effective, pair[win_idx].value);
                assert_eq!(outcome.winning_keys.len(), 1);
                assert_eq!(outcome.winning_keys[0], pair[win_idx].key);
                assert_eq!(outcome.eliminated.len(), 1);
            } else {
                assert!(false);
            }
        }
        kani::cover!(
            pair[0].enforced
                && pair[1].enforced
                && pair[0].key.scope_depth != pair[1].key.scope_depth
                && pair[0].value != pair[1].value,
            "ordered_last_writer_shallow_enforced_overrides_deeper_enforced"
        );
        kani::cover!(
            survivors[0]
                && survivors[1]
                && pair[0].enforced != pair[1].enforced
                && pair[0].key.scope_depth != pair[1].key.scope_depth,
            "ordered_last_writer_non_enforced_ancestor_preserved_until_merge"
        );

        // Enforced ancestor survival across block_inheritance.
        if e0
            && !e1
            && let Some(bd) = block_opt
            && d0 < bd
        {
            if let Ok(outcome) = &res {
                assert_eq!(outcome.effective, v0);
                kani::cover!(true, "enforced_ancestor_survives_block_inheritance");
            }
        }

        if let Ok(outcome) = &res {
            if !e0 && !e1 {
                kani::cover!(
                    outcome.effective == v0 || outcome.effective == v1,
                    "ordered_last_writer_non_enforced_ok"
                );
            }
        }
        kani::cover!(
            matches!(res, Err(MergeError::EnforcedConflict)),
            "ordered_last_writer_enforced_conflict"
        );
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn kani_merge_ordered_last_writer_three_contributions() {
        let ctx = SettingContext::Device;
        // Ancestor (`scope_depth = 0`) plus two deeper peers (`scope_depth = 1`): exercises
        // the exact 3-contribution contiguous-enforced-suffix partition (`[non-enforced ancestor]`
        // + `[peer enforced suffix]`), peer enforced agreement/conflict, shallow enforced
        // overriding both deeper enforced peers, 3 active non-enforced contributions,
        // `block_inheritance_depth`, and forward/reversed input permutation invariance.
        let d0: u8 = 0;
        let d1: u8 = 1;
        let d2: u8 = 1;

        let e0: bool = kani::any();
        let e1: bool = kani::any();
        let e2: bool = kani::any();

        let v0: u8 = u8::from(kani::any::<bool>());
        let v1: u8 = u8::from(kani::any::<bool>());
        let v2: u8 = u8::from(kani::any::<bool>());

        let block_opt = arbitrary_block_depth_2();
        let reversed: bool = kani::any();

        let cs = [
            Contribution {
                key: PrecedenceKey {
                    scope_depth: u32::from(d0),
                    link_order: 0,
                    assignment_id: 0_u8,
                },
                context: ctx,
                enforced: e0,
                value: v0,
            },
            Contribution {
                key: PrecedenceKey {
                    scope_depth: u32::from(d1),
                    link_order: 0,
                    assignment_id: 1_u8,
                },
                context: ctx,
                enforced: e1,
                value: v1,
            },
            Contribution {
                key: PrecedenceKey {
                    scope_depth: u32::from(d2),
                    link_order: 0,
                    assignment_id: 2_u8,
                },
                context: ctx,
                enforced: e2,
                value: v2,
            },
        ];

        let input = if reversed {
            [cs[2].clone(), cs[1].clone(), cs[0].clone()]
        } else {
            [cs[0].clone(), cs[1].clone(), cs[2].clone()]
        };
        let res = ordered_last_writer(&input, ctx, block_opt);

        // Structurally distinct two-pass authority oracle over the 3 contributions:
        //   Pass 1: filter non-enforced entries strictly above `block_opt`.
        //   Pass 2: compute shallowest enforced depth among Pass-1 survivors, separate enforced
        //           entries at that depth from non-enforced survivors, then resolve winners.
        let mut after_block = [false; 3];
        let mut i = 0;
        while i < 3 {
            let blocked = match block_opt {
                Some(bd) => !cs[i].enforced && cs[i].key.scope_depth < bd,
                None => false,
            };
            after_block[i] = !blocked;
            i += 1;
        }

        let mut min_enf_depth: Option<u32> = None;
        let mut i = 0;
        while i < 3 {
            if after_block[i] && cs[i].enforced {
                let dep = cs[i].key.scope_depth;
                min_enf_depth = match min_enf_depth {
                    Some(cur) if cur <= dep => Some(cur),
                    _ => Some(dep),
                };
            }
            i += 1;
        }

        let mut active_count: usize = 0;
        let mut enforced_at_min_count: usize = 0;
        let mut first_enf_val: Option<u8> = None;
        let mut enf_conflict = false;
        let mut non_enf_ancestor_count: usize = 0;
        let mut max_non_enf_idx: Option<usize> = None;

        let mut j = 0;
        while j < 3 {
            if after_block[j] {
                match min_enf_depth {
                    Some(ed) => {
                        if cs[j].enforced && cs[j].key.scope_depth == ed {
                            active_count += 1;
                            enforced_at_min_count += 1;
                            match first_enf_val {
                                None => first_enf_val = Some(cs[j].value),
                                Some(v) if v != cs[j].value => enf_conflict = true,
                                Some(_) => {}
                            }
                        } else if !cs[j].enforced && cs[j].key.scope_depth < ed {
                            active_count += 1;
                            non_enf_ancestor_count += 1;
                        }
                    }
                    None => {
                        active_count += 1;
                        max_non_enf_idx = Some(match max_non_enf_idx {
                            None => j,
                            Some(cur) if cs[j].key > cs[cur].key => j,
                            Some(cur) => cur,
                        });
                    }
                }
            }
            j += 1;
        }

        if active_count == 0 {
            assert_eq!(res, Err(MergeError::EmptyContributions));
            kani::cover!(true, "olw3_all_blocked");
        } else if enforced_at_min_count > 0 {
            if enf_conflict {
                assert_eq!(res, Err(MergeError::EnforcedConflict));
                kani::cover!(
                    non_enf_ancestor_count == 1 && enforced_at_min_count == 2,
                    "olw3_two_peer_enforced_conflict_over_ancestor"
                );
            } else if let (Ok(outcome), Some(expected_val)) = (&res, first_enf_val) {
                assert_eq!(outcome.effective, expected_val);
                assert_eq!(outcome.winning_keys.len(), enforced_at_min_count);
                assert_eq!(outcome.eliminated.len(), 3 - enforced_at_min_count);
                kani::cover!(
                    non_enf_ancestor_count == 1 && enforced_at_min_count == 2,
                    "olw3_two_peer_enforced_agree_over_ancestor"
                );
                kani::cover!(
                    min_enf_depth == Some(0)
                        && (e0 as u8 + e1 as u8 + e2 as u8) >= 2
                        && enforced_at_min_count == 1,
                    "olw3_shallow_enforced_overrides_deeper_enforced"
                );
            } else {
                assert!(false);
            }
        } else if let (Ok(outcome), Some(win_idx)) = (&res, max_non_enf_idx) {
            assert_eq!(outcome.effective, cs[win_idx].value);
            assert_eq!(outcome.winning_keys.len(), 1);
            assert_eq!(outcome.winning_keys[0], cs[win_idx].key);
            assert_eq!(outcome.eliminated.len(), 2);
            kani::cover!(active_count == 3, "olw3_non_enforced_three_active");
        } else {
            assert!(false);
        }
    }

    fn arbitrary_block_depth_2() -> Option<u32> {
        if kani::any() {
            let raw: u8 = kani::any();
            kani::assume(raw < 3);
            Some(u32::from(raw))
        } else {
            None
        }
    }

    /// Build a strictly sorted symbolic subset of `{0, 1}` on the stack with its 2-bit mask.
    fn arbitrary_sorted_subset_2() -> ([u8; 2], usize, u8) {
        let mask: u8 = kani::any();
        kani::assume(mask < 4);
        let mut buf = [0_u8; 2];
        let mut len = 0;
        if (mask & 1) != 0 {
            buf[len] = 0;
            len += 1;
        }
        if (mask & 2) != 0 {
            buf[len] = 1;
            len += 1;
        }
        (buf, len, mask)
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn kani_merge_deny_overrides() {
        let ctx = arbitrary_context();
        let e0 = arbitrary_effect();
        let e1 = arbitrary_effect();
        let enf0: bool = kani::any();
        let enf1: bool = kani::any();
        let block_opt = arbitrary_block_depth_2();

        let c0 = Contribution {
            key: PrecedenceKey {
                scope_depth: 0,
                link_order: 0,
                assignment_id: 0_u8,
            },
            context: ctx,
            enforced: enf0,
            value: e0,
        };
        let c1 = Contribution {
            key: PrecedenceKey {
                scope_depth: 1,
                link_order: 0,
                assignment_id: 1_u8,
            },
            context: ctx,
            enforced: enf1,
            value: e1,
        };

        let reversed: bool = kani::any();
        let add_enforced_deny: bool = kani::any();

        if add_enforced_deny {
            // Monotonicity: adding an active (enforced) Deny contribution always yields Deny
            // regardless of input ordering.
            let c_deny = Contribution {
                key: PrecedenceKey {
                    scope_depth: 2,
                    link_order: 0,
                    assignment_id: 2_u8,
                },
                context: ctx,
                enforced: true,
                value: EffectDecision::Deny,
            };
            let with_deny = if reversed {
                [c_deny, c1, c0]
            } else {
                [c0, c1, c_deny]
            };
            let after = deny_overrides(&with_deny, ctx, block_opt);
            assert!(matches!(
                after,
                Ok(MergeOutcome {
                    effective: EffectDecision::Deny,
                    ..
                })
            ));
            kani::cover!(true, "deny_overrides_monotonic_with_enforced_deny");
            return;
        }

        // Canonical oracle independent of `reversed` proves both exact functional semantics
        // and permutation invariance across `[c0, c1]` vs `[c1, c0]`.
        let input = if reversed { [c1, c0] } else { [c0, c1] };
        let res = deny_overrides(&input, ctx, block_opt);

        let min_enf_depth: Option<u32> = if enf0 {
            Some(0)
        } else if enf1 {
            Some(1)
        } else {
            None
        };
        let a0 = !matches!(block_opt, Some(bd) if !enf0 && 0 < bd)
            && !matches!(min_enf_depth, Some(ed) if !enf0 && 0 >= ed);
        let a1 = !matches!(block_opt, Some(bd) if !enf1 && 1 < bd)
            && !matches!(min_enf_depth, Some(ed) if !enf1 && 1 >= ed);

        if !a0 && !a1 {
            assert_eq!(res, Err(MergeError::EmptyContributions));
            kani::cover!(true, "deny_overrides_all_blocked");
        } else if let Ok(outcome) = &res {
            let d0 = a0 && e0 == EffectDecision::Deny;
            let d1 = a1 && e1 == EffectDecision::Deny;
            let expected = if d0 || d1 {
                EffectDecision::Deny
            } else {
                EffectDecision::Allow
            };
            let expected_winners = if expected == EffectDecision::Deny {
                usize::from(d0) + usize::from(d1)
            } else {
                usize::from(a0) + usize::from(a1)
            };
            assert_eq!(outcome.effective, expected);
            assert_eq!(outcome.winning_keys.len(), expected_winners);
            assert_eq!(outcome.eliminated.len(), 2 - expected_winners);
            if !enf0 && e0 == EffectDecision::Deny && enf1 && e1 == EffectDecision::Allow && a0 {
                assert_eq!(outcome.effective, EffectDecision::Deny);
                kani::cover!(
                    true,
                    "enforced_descendant_allow_cannot_weaken_ancestor_deny"
                );
            }
            kani::cover!(
                outcome.effective == EffectDecision::Allow,
                "deny_overrides_allow"
            );
            kani::cover!(
                outcome.effective == EffectDecision::Deny,
                "deny_overrides_deny"
            );
        } else {
            assert!(false);
        }
    }

    /// Proves [`deny_overrides`] over symbolic depths (including same-depth peers) and proves
    /// fixed-enforced-set monotonicity when adding a non-enforced `Deny` contribution:
    ///
    /// 1. Same-depth enforced `Allow` eliminates a same-depth non-enforced `Deny` (because
    ///    enforced filtering at `min_enforced_depth` eliminates all non-enforced contributions at
    ///    `scope_depth >= min_enforced_depth`), whereas a same-depth enforced `Deny` still wins
    ///    over a same-depth enforced `Allow`.
    /// 2. With a fixed enforced set, adding a non-enforced `Deny` at symbolic depth `d2` never
    ///    weakens a `Deny` outcome into `Allow`, and whenever that added non-enforced `Deny` is
    ///    active (not blocked by `block_opt` and strictly shallower than `min_enforced_depth`) the
    ///    merged decision is strictly `Deny`.
    #[kani::proof]
    #[kani::unwind(5)]
    fn kani_merge_deny_overrides_same_depth_and_non_enforced_monotonicity() {
        let ctx = arbitrary_context();
        let d0_raw: u8 = kani::any();
        let d1_raw: u8 = kani::any();
        let d2_raw: u8 = kani::any();
        kani::assume(d0_raw < 3 && d1_raw < 3 && d2_raw < 3);
        let d0 = u32::from(d0_raw);
        let d1 = u32::from(d1_raw);
        let d2 = u32::from(d2_raw);

        let e0 = arbitrary_effect();
        let e1 = arbitrary_effect();
        let enf0: bool = kani::any();
        let enf1: bool = kani::any();
        let block_opt = arbitrary_block_depth_2();
        let reversed: bool = kani::any();

        let c0 = Contribution {
            key: PrecedenceKey {
                scope_depth: d0,
                link_order: 0,
                assignment_id: 0_u8,
            },
            context: ctx,
            enforced: enf0,
            value: e0,
        };
        let c1 = Contribution {
            key: PrecedenceKey {
                scope_depth: d1,
                link_order: 1,
                assignment_id: 1_u8,
            },
            context: ctx,
            enforced: enf1,
            value: e1,
        };
        let c_added_non_enf_deny = Contribution {
            key: PrecedenceKey {
                scope_depth: d2,
                link_order: 2,
                assignment_id: 2_u8,
            },
            context: ctx,
            enforced: false,
            value: EffectDecision::Deny,
        };

        let base_input = if reversed {
            [c1.clone(), c0.clone()]
        } else {
            [c0.clone(), c1.clone()]
        };
        let base_res = deny_overrides(&base_input, ctx, block_opt);

        let with_added_input = if reversed {
            [c_added_non_enf_deny, c1, c0]
        } else {
            [c0, c1, c_added_non_enf_deny]
        };
        let after_res = deny_overrides(&with_added_input, ctx, block_opt);

        // Compute the minimum enforced depth of the fixed enforced set `{c0, c1}`.
        let min_enf_depth: Option<u32> = match (enf0, enf1) {
            (true, true) => Some(if d0 <= d1 { d0 } else { d1 }),
            (true, false) => Some(d0),
            (false, true) => Some(d1),
            (false, false) => None,
        };

        let a0 = !matches!(block_opt, Some(bd) if !enf0 && d0 < bd)
            && !matches!(min_enf_depth, Some(ed) if !enf0 && d0 >= ed);
        let a1 = !matches!(block_opt, Some(bd) if !enf1 && d1 < bd)
            && !matches!(min_enf_depth, Some(ed) if !enf1 && d1 >= ed);
        let a2 = !matches!(block_opt, Some(bd) if d2 < bd)
            && !matches!(min_enf_depth, Some(ed) if d2 >= ed);

        // Part A: exact same-depth peer semantics on `base_res`.
        if d0 == d1 && enf0 && e0 == EffectDecision::Allow && !enf1 && e1 == EffectDecision::Deny {
            assert!(matches!(
                base_res,
                Ok(MergeOutcome {
                    effective: EffectDecision::Allow,
                    ..
                })
            ));
            kani::cover!(
                true,
                "same_depth_enforced_allow_eliminates_non_enforced_deny"
            );
        }
        if d0 == d1 && enf0 && e0 == EffectDecision::Allow && enf1 && e1 == EffectDecision::Deny {
            assert!(matches!(
                base_res,
                Ok(MergeOutcome {
                    effective: EffectDecision::Deny,
                    ..
                })
            ));
            kani::cover!(true, "same_depth_enforced_deny_overrides_enforced_allow");
        }

        // Part B: fixed-enforced-set monotonicity when adding non-enforced `Deny`.
        if a2 {
            assert!(matches!(
                after_res,
                Ok(MergeOutcome {
                    effective: EffectDecision::Deny,
                    ..
                })
            ));
            kani::cover!(
                matches!(
                    base_res,
                    Ok(MergeOutcome {
                        effective: EffectDecision::Allow,
                        ..
                    })
                ),
                "added_active_non_enforced_deny_upgrades_allow_to_deny"
            );
            kani::cover!(
                !a0 && !a1,
                "added_active_non_enforced_deny_resolves_empty_base_to_deny"
            );
        } else {
            // An inactive (blocked or enforced-dominated) non-enforced Deny cannot alter the
            // effective decision of the fixed base set.
            match (&base_res, &after_res) {
                (Ok(b), Ok(a)) => assert_eq!(a.effective, b.effective),
                (Err(MergeError::EmptyContributions), Err(MergeError::EmptyContributions)) => {}
                _ => assert!(false),
            }
            kani::cover!(
                matches!(
                    base_res,
                    Ok(MergeOutcome {
                        effective: EffectDecision::Allow,
                        ..
                    })
                ) && min_enf_depth.is_some(),
                "dominated_non_enforced_deny_preserves_enforced_allow"
            );
        }

        // Global monotonicity: adding a non-enforced Deny NEVER downgrades Deny -> Allow.
        if matches!(
            base_res,
            Ok(MergeOutcome {
                effective: EffectDecision::Deny,
                ..
            })
        ) {
            assert!(matches!(
                after_res,
                Ok(MergeOutcome {
                    effective: EffectDecision::Deny,
                    ..
                })
            ));
            kani::cover!(true, "added_non_enforced_deny_never_downgrades_deny");
        }
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn kani_merge_intersection() {
        let (b0, l0) = arbitrary_sorted_subset_3();
        let (b1, l1) = arbitrary_sorted_subset_3();
        let s0 = &b0[..l0];
        let s1 = &b1[..l1];

        let ab = intersect_two_sorted(s0, s1);
        let mut v: u8 = 0;
        while v < 3 {
            let in_both = slice_contains_u8(s0, v) && slice_contains_u8(s1, v);
            assert_eq!(slice_contains_u8(&ab, v), in_both);
            v += 1;
        }
        let mut idx = 1;
        while idx < ab.len() {
            assert!(ab[idx - 1] < ab[idx]);
            idx += 1;
        }
        kani::cover!(!ab.is_empty(), "intersection_non_empty");
        kani::cover!(ab.is_empty(), "intersection_empty");
    }

    /// Proves `intersection_core` over the sorted-slice view (`&[u8]`); the public `BTreeSet`
    /// wrapper (`intersection`) delegates directly to `intersection_core` and is additionally
    /// cross-checked against `intersection_core` by differential tests in `mod tests`.
    #[kani::proof]
    #[kani::unwind(4)]
    fn kani_merge_intersection_core() {
        let ctx = arbitrary_context();
        let (b0, l0, m0) = arbitrary_sorted_subset_2();
        let (b1, l1, m1) = arbitrary_sorted_subset_2();
        let enf0: bool = kani::any();
        let enf1: bool = kani::any();
        let block_opt = arbitrary_block_depth_2();
        let reversed: bool = kani::any();

        let c0 = Contribution {
            key: PrecedenceKey {
                scope_depth: 0,
                link_order: 0,
                assignment_id: 0_u8,
            },
            context: ctx,
            enforced: enf0,
            value: &b0[..l0],
        };
        let c1 = Contribution {
            key: PrecedenceKey {
                scope_depth: 1,
                link_order: 0,
                assignment_id: 1_u8,
            },
            context: ctx,
            enforced: enf1,
            value: &b1[..l1],
        };

        // Canonical oracle independent of `reversed` proves both exact set semantics
        // and permutation invariance across `[c0, c1]` vs `[c1, c0]`.
        let input = if reversed { [c1, c0] } else { [c0, c1] };
        let res = intersection_core(&input, ctx, block_opt);

        let min_enf_depth: Option<u32> = if enf0 {
            Some(0)
        } else if enf1 {
            Some(1)
        } else {
            None
        };
        let a0 = !matches!(block_opt, Some(bd) if !enf0 && 0 < bd)
            && !matches!(min_enf_depth, Some(ed) if !enf0 && 0 >= ed);
        let a1 = !matches!(block_opt, Some(bd) if !enf1 && 1 < bd)
            && !matches!(min_enf_depth, Some(ed) if !enf1 && 1 >= ed);

        if !a0 && !a1 {
            assert_eq!(res, Err(MergeError::EmptyContributions));
            kani::cover!(true, "intersection_wrapper_all_blocked");
        } else if let Ok(outcome) = &res {
            let expected_mask = match (a0, a1) {
                (true, true) => m0 & m1,
                (true, false) => m0,
                (false, true) => m1,
                (false, false) => 0,
            };
            let expected_active = usize::from(a0) + usize::from(a1);
            assert_eq!(
                slice_contains_u8(&outcome.effective, 0),
                (expected_mask & 1) != 0
            );
            assert_eq!(
                slice_contains_u8(&outcome.effective, 1),
                (expected_mask & 2) != 0
            );
            assert_eq!(outcome.winning_keys.len(), expected_active);
            assert_eq!(outcome.eliminated.len(), 2 - expected_active);
            kani::cover!(expected_mask != 0, "intersection_wrapper_non_empty");
            kani::cover!(expected_mask == 0, "intersection_wrapper_empty");
        } else {
            assert!(false);
        }
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn kani_merge_union() {
        let (b0, l0) = arbitrary_sorted_subset_3();
        let (b1, l1) = arbitrary_sorted_subset_3();
        let s0 = &b0[..l0];
        let s1 = &b1[..l1];

        let ab = union_two_sorted(s0, s1, 3);
        assert!(ab.is_ok());
        if let Ok(res) = ab {
            let mut v: u8 = 0;
            while v < 3 {
                let in_any = slice_contains_u8(s0, v) || slice_contains_u8(s1, v);
                assert_eq!(slice_contains_u8(&res, v), in_any);
                v += 1;
            }
            let mut idx = 1;
            while idx < res.len() {
                assert!(res[idx - 1] < res[idx]);
                idx += 1;
            }
            kani::cover!(!res.is_empty(), "union_non_empty");
            kani::cover!(res.is_empty(), "union_empty");
        }
    }

    /// Proves `union_core` over the sorted-slice view (`&[u8]`) under shallowest-enforced-depth
    /// authority; the public `BTreeSet` wrapper (`union`) delegates directly to `union_core` and
    /// is additionally cross-checked against `union_core` by differential tests in `mod tests`.
    #[kani::proof]
    #[kani::unwind(4)]
    fn kani_merge_union_core() {
        let ctx = arbitrary_context();
        let (b0, l0, m0) = arbitrary_sorted_subset_2();
        let (b1, l1, m1) = arbitrary_sorted_subset_2();
        let enf0: bool = kani::any();
        let enf1: bool = kani::any();
        let block_opt = arbitrary_block_depth_2();
        let reversed: bool = kani::any();

        let c0 = Contribution {
            key: PrecedenceKey {
                scope_depth: 0,
                link_order: 0,
                assignment_id: 0_u8,
            },
            context: ctx,
            enforced: enf0,
            value: &b0[..l0],
        };
        let c1 = Contribution {
            key: PrecedenceKey {
                scope_depth: 1,
                link_order: 0,
                assignment_id: 1_u8,
            },
            context: ctx,
            enforced: enf1,
            value: &b1[..l1],
        };

        // Canonical oracle independent of `reversed` proves both exact set semantics
        // and permutation invariance across `[c0, c1]` vs `[c1, c0]`.
        let input = if reversed { [c1, c0] } else { [c0, c1] };
        let res = union_core(&input, ctx, block_opt);

        let min_enf_depth: Option<u32> = if enf0 {
            Some(0)
        } else if enf1 {
            Some(1)
        } else {
            None
        };
        let a0 = !matches!(block_opt, Some(bd) if !enf0 && 0 < bd)
            && !matches!(min_enf_depth, Some(ed) if !enf0 && ed == 0);
        let a1 = !matches!(block_opt, Some(bd) if !enf1 && 1 < bd)
            && !matches!(min_enf_depth, Some(ed) if 1 > ed || (!enf1 && 1 == ed));

        if !a0 && !a1 {
            assert_eq!(res, Err(MergeError::EmptyContributions));
            kani::cover!(true, "union_wrapper_all_blocked");
        } else if let Ok(outcome) = &res {
            let expected_mask = match (a0, a1) {
                (true, true) => m0 | m1,
                (true, false) => m0,
                (false, true) => m1,
                (false, false) => 0,
            };
            let expected_active = usize::from(a0) + usize::from(a1);
            assert_eq!(
                slice_contains_u8(&outcome.effective, 0),
                (expected_mask & 1) != 0
            );
            assert_eq!(
                slice_contains_u8(&outcome.effective, 1),
                (expected_mask & 2) != 0
            );
            assert_eq!(outcome.winning_keys.len(), expected_active);
            assert_eq!(outcome.eliminated.len(), 2 - expected_active);
            kani::cover!(
                enf0 && enf1 && a0 && !a1,
                "union_shallow_enforced_blocks_deeper_enforced"
            );
            kani::cover!(expected_mask != 0, "union_wrapper_non_empty");
            kani::cover!(expected_mask == 0, "union_wrapper_empty");
        } else {
            assert!(false);
        }
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn kani_merge_union_cap() {
        let (b0, l0) = arbitrary_sorted_subset_3();
        let (b1, l1) = arbitrary_sorted_subset_3();
        let s0 = &b0[..l0];
        let s1 = &b1[..l1];

        let mut union_count: usize = 0;
        let mut v: u8 = 0;
        while v < 3 {
            if slice_contains_u8(s0, v) || slice_contains_u8(s1, v) {
                union_count += 1;
            }
            v += 1;
        }

        let capped = union_two_sorted(s0, s1, 2);
        if union_count > 2 {
            assert!(matches!(
                capped,
                Err(MergeError::SetTooLarge { max: 2, .. })
            ));
            kani::cover!(true, "union_set_too_large");
        } else if let Ok(res) = capped {
            assert_eq!(res.len(), union_count);
            kani::cover!(true, "union_within_cap");
        } else {
            assert!(false);
        }
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn kani_merge_first_root_exclusive() {
        let ctx = arbitrary_context();
        let d0_raw: u8 = kani::any();
        let d1_raw: u8 = kani::any();
        let r0: u8 = kani::any();
        let r1: u8 = kani::any();
        let v0: u8 = kani::any();
        let v1: u8 = kani::any();
        kani::assume(d0_raw < 2 && d1_raw < 2 && r0 < 2 && r1 < 2 && v0 < 2 && v1 < 2);
        let d0 = u32::from(d0_raw);
        let d1 = u32::from(d1_raw);
        let enf0: bool = kani::any();
        let enf1: bool = kani::any();
        let block_opt = arbitrary_block_depth_2();
        let reversed: bool = kani::any();

        let c0 = ExclusiveRootContribution {
            key: PrecedenceKey {
                scope_depth: d0,
                link_order: 0,
                assignment_id: 0_u8,
            },
            context: ctx,
            enforced: enf0,
            root_owner: r0,
            value: v0,
        };
        let c1 = ExclusiveRootContribution {
            key: PrecedenceKey {
                scope_depth: d1,
                link_order: 0,
                assignment_id: 1_u8,
            },
            context: ctx,
            enforced: enf1,
            root_owner: r1,
            value: v1,
        };

        // Structurally distinct two-pass authority oracle independent of `reversed` covering
        // both cross-depth and competing same-depth enforced roots (`d0 == d1`, `enf0 && enf1`).
        let input = if reversed { [c1, c0] } else { [c0, c1] };
        let res = first_root_exclusive(&input, ctx, block_opt);

        let b0 = match block_opt {
            Some(bd) => !enf0 && d0 < bd,
            None => false,
        };
        let b1 = match block_opt {
            Some(bd) => !enf1 && d1 < bd,
            None => false,
        };
        let min_enf_depth: Option<u32> = match (!b0 && enf0, !b1 && enf1) {
            (true, true) => Some(if d0 <= d1 { d0 } else { d1 }),
            (true, false) => Some(d0),
            (false, true) => Some(d1),
            (false, false) => None,
        };
        let a0 = !b0
            && match min_enf_depth {
                Some(ed) => d0 < ed || (enf0 && d0 == ed),
                None => true,
            };
        let a1 = !b1
            && match min_enf_depth {
                Some(ed) => d1 < ed || (enf1 && d1 == ed),
                None => true,
            };

        match (a0, a1) {
            (false, false) => {
                assert_eq!(res, Err(MergeError::EmptyContributions));
                kani::cover!(true, "first_root_all_blocked");
            }
            (true, false) => {
                assert!(matches!(
                    &res,
                    Ok(ExclusiveRootOutcome {
                        root_owner,
                        effective,
                        winning_keys,
                        eliminated,
                    }) if *root_owner == r0
                        && *effective == v0
                        && winning_keys.len() == 1
                        && eliminated.len() == 1
                ));
                kani::cover!(
                    enf0 && enf1 && d0 < d1 && r0 != r1,
                    "first_root_shallow_enforced_overrides_deeper_enforced_root"
                );
                kani::cover!(true, "first_root_single_c0");
            }
            (false, true) => {
                assert!(matches!(
                    &res,
                    Ok(ExclusiveRootOutcome {
                        root_owner,
                        effective,
                        winning_keys,
                        eliminated,
                    }) if *root_owner == r1
                        && *effective == v1
                        && winning_keys.len() == 1
                        && eliminated.len() == 1
                ));
                kani::cover!(
                    enf0 && enf1 && d1 < d0 && r0 != r1,
                    "first_root_shallow_enforced_c1_overrides_deeper_enforced_c0"
                );
                kani::cover!(true, "first_root_single_c1");
            }
            (true, true) => {
                if r0 != r1 {
                    assert_eq!(res, Err(MergeError::CompetingExclusiveRoot));
                    kani::cover!(true, "competing_root_rejected");
                    kani::cover!(
                        d0 == d1 && enf0 && enf1,
                        "competing_same_depth_enforced_roots_rejected"
                    );
                } else if v0 != v1 {
                    assert_eq!(res, Err(MergeError::ConflictingRootValue));
                    kani::cover!(true, "conflicting_same_root_value_rejected");
                    kani::cover!(
                        d0 == d1 && enf0 && enf1,
                        "conflicting_same_depth_enforced_same_root_rejected"
                    );
                } else {
                    assert!(matches!(
                        &res,
                        Ok(ExclusiveRootOutcome {
                            root_owner,
                            effective,
                            winning_keys,
                            eliminated,
                        }) if *root_owner == r0
                            && *effective == v0
                            && winning_keys.len() == 2
                            && eliminated.is_empty()
                    ));
                    kani::cover!(true, "identical_root_accepted");
                }
            }
        }
    }

    /// Proves the exact acceptance biconditional of [`PartialOrder::new`] over all 3-element
    /// adjacency matrices across full `u32` rows (including all stray out-of-domain bits
    /// `3..=31`): `PartialOrder::new` returns `Ok` if and only if no stray bits are set and the
    /// relation is reflexive, antisymmetric, and transitive.
    #[kani::proof]
    #[kani::unwind(5)]
    fn kani_partial_order_constructor_biconditional_three_elements() {
        let r0: u32 = kani::any();
        let r1: u32 = kani::any();
        let r2: u32 = kani::any();

        let rows = [r0, r1, r2];
        let rel = |a: usize, b: usize| (rows[a] & (1_u32 << b)) != 0;

        let no_stray = (r0 & !0b111) == 0 && (r1 & !0b111) == 0 && (r2 & !0b111) == 0;
        let reflexive = rel(0, 0) && rel(1, 1) && rel(2, 2);
        let antisymmetric =
            !(rel(0, 1) && rel(1, 0)) && !(rel(0, 2) && rel(2, 0)) && !(rel(1, 2) && rel(2, 1));
        let mut transitive = true;
        let mut a = 0;
        while a < 3 {
            let mut b = 0;
            while b < 3 {
                let mut c = 0;
                while c < 3 {
                    if rel(a, b) && rel(b, c) && !rel(a, c) {
                        transitive = false;
                    }
                    c += 1;
                }
                b += 1;
            }
            a += 1;
        }

        let valid = no_stray && reflexive && antisymmetric && transitive;
        let res = PartialOrder::new(&rows);
        assert_eq!(res.is_ok(), valid);
        match res {
            Ok(po) => {
                assert_eq!(po.domain_size(), 3);
                let mut x: u8 = 0;
                while x < 3 {
                    let mut y: u8 = 0;
                    while y < 3 {
                        assert_eq!(po.is_le(x, y), rel(usize::from(x), usize::from(y)));
                        y += 1;
                    }
                    x += 1;
                }
                kani::cover!(true, "partial_order_3_accepted");
            }
            Err(err) => {
                assert_eq!(err, MergeError::InvalidPartialOrder);
                kani::cover!(!no_stray, "partial_order_3_rejected_stray_bits");
                kani::cover!(
                    (r0 | r1 | r2) >= (1_u32 << 16),
                    "partial_order_3_rejected_high_stray_bits"
                );
                kani::cover!(
                    no_stray && !reflexive,
                    "partial_order_3_rejected_reflexivity"
                );
                kani::cover!(
                    no_stray && reflexive && !antisymmetric,
                    "partial_order_3_rejected_antisymmetry"
                );
                kani::cover!(
                    no_stray && reflexive && antisymmetric && !transitive,
                    "partial_order_3_rejected_transitivity"
                );
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn kani_merge_most_restrictive() {
        let ctx = arbitrary_context();
        // Symbolic 3-element partial order (covers total chains, incomparable pairs, and V-posets).
        let r0: u32 = kani::any();
        let r1: u32 = kani::any();
        let r2: u32 = kani::any();
        kani::assume(r0 < 8 && r1 < 8 && r2 < 8);

        let Ok(order) = PartialOrder::new(&[r0, r1, r2]) else {
            return;
        };
        kani::cover!(true, "most_restrictive_valid_order");

        let v0: u8 = kani::any();
        let v1: u8 = kani::any();
        kani::assume(v0 < 3 && v1 < 3);
        let enf0: bool = kani::any();
        let enf1: bool = kani::any();
        let block_opt = arbitrary_block_depth_2();
        let reversed: bool = kani::any();

        let c0 = Contribution {
            key: PrecedenceKey {
                scope_depth: 0,
                link_order: 0,
                assignment_id: 0_u8,
            },
            context: ctx,
            enforced: enf0,
            value: v0,
        };
        let c1 = Contribution {
            key: PrecedenceKey {
                scope_depth: 1,
                link_order: 0,
                assignment_id: 1_u8,
            },
            context: ctx,
            enforced: enf1,
            value: v1,
        };

        // Canonical oracle independent of `reversed` proves both exact lower-bound semantics
        // and permutation invariance across `[c0, c1]` vs `[c1, c0]`.
        let input = if reversed { [c1, c0] } else { [c0, c1] };
        let res = most_restrictive(&input, ctx, block_opt, &order);

        let min_enf_depth: Option<u32> = if enf0 {
            Some(0)
        } else if enf1 {
            Some(1)
        } else {
            None
        };
        let a0 = !matches!(block_opt, Some(bd) if !enf0 && 0 < bd)
            && !matches!(min_enf_depth, Some(ed) if !enf0 && 0 >= ed);
        let a1 = !matches!(block_opt, Some(bd) if !enf1 && 1 < bd)
            && !matches!(min_enf_depth, Some(ed) if !enf1 && 1 >= ed);

        match (a0, a1) {
            (false, false) => {
                assert_eq!(res, Err(MergeError::EmptyContributions));
                kani::cover!(true, "most_restrictive_all_blocked");
            }
            (true, false) => {
                assert!(matches!(
                    &res,
                    Ok(MergeOutcome {
                        effective,
                        winning_keys,
                        eliminated,
                    }) if *effective == v0 && winning_keys.len() == 1 && eliminated.len() == 1
                ));
                kani::cover!(true, "most_restrictive_single_ancestor");
            }
            (false, true) => {
                assert!(matches!(
                    &res,
                    Ok(MergeOutcome {
                        effective,
                        winning_keys,
                        eliminated,
                    }) if *effective == v1 && winning_keys.len() == 1 && eliminated.len() == 1
                ));
                kani::cover!(true, "most_restrictive_single_descendant");
            }
            (true, true) => match res {
                Ok(outcome) => {
                    let m = outcome.effective;
                    assert!(m == v0 || m == v1);
                    assert!(order.is_le(m, v0));
                    assert!(order.is_le(m, v1));
                    let expected_winners = if v0 == v1 { 2 } else { 1 };
                    assert_eq!(outcome.winning_keys.len(), expected_winners);
                    assert_eq!(outcome.eliminated.len(), 2 - expected_winners);
                    kani::cover!(true, "most_restrictive_lower_bound_found");
                }
                Err(MergeError::IncomparableValues) => {
                    assert!(!order.is_le(v0, v1));
                    assert!(!order.is_le(v1, v0));
                    kani::cover!(true, "most_restrictive_incomparable_rejected");
                }
                Err(_) => {
                    assert!(false);
                }
            },
        }
    }

    /// Proves [`most_restrictive`] across three active contributions over all valid 3-element
    /// partial orders and all six input permutations: chooses the unique active input value that
    /// is `<=` every active input (including when two inputs are mutually incomparable and the
    /// third active input is their common lower bound), or returns
    /// [`MergeError::IncomparableValues`] (never synthesizing an unoffered lower bound from the
    /// poset).
    #[kani::proof]
    #[kani::unwind(5)]
    fn kani_merge_most_restrictive_three_active() {
        let ctx = arbitrary_context();
        let r0: u32 = kani::any();
        let r1: u32 = kani::any();
        let r2: u32 = kani::any();
        kani::assume(r0 < 8 && r1 < 8 && r2 < 8);

        let Ok(order) = PartialOrder::new(&[r0, r1, r2]) else {
            return;
        };

        let v0: u8 = kani::any();
        let v1: u8 = kani::any();
        let v2: u8 = kani::any();
        kani::assume(v0 < 3 && v1 < 3 && v2 < 3);

        let perm: u8 = kani::any();
        kani::assume(perm < 6);

        let c0 = Contribution {
            key: PrecedenceKey {
                scope_depth: 0,
                link_order: 0,
                assignment_id: 0_u8,
            },
            context: ctx,
            enforced: false,
            value: v0,
        };
        let c1 = Contribution {
            key: PrecedenceKey {
                scope_depth: 1,
                link_order: 0,
                assignment_id: 1_u8,
            },
            context: ctx,
            enforced: false,
            value: v1,
        };
        let c2 = Contribution {
            key: PrecedenceKey {
                scope_depth: 2,
                link_order: 0,
                assignment_id: 2_u8,
            },
            context: ctx,
            enforced: false,
            value: v2,
        };

        let input = match perm {
            0 => [c0, c1, c2],
            1 => [c0, c2, c1],
            2 => [c1, c0, c2],
            3 => [c1, c2, c0],
            4 => [c2, c0, c1],
            _ => [c2, c1, c0],
        };

        let res = most_restrictive(&input, ctx, None, &order);

        let v0_lb = order.is_le(v0, v1) && order.is_le(v0, v2);
        let v1_lb = order.is_le(v1, v0) && order.is_le(v1, v2);
        let v2_lb = order.is_le(v2, v0) && order.is_le(v2, v1);

        // Antisymmetry guarantees any lower bound among active inputs is unique.
        if v0_lb && v1_lb {
            assert_eq!(v0, v1);
        }
        if v0_lb && v2_lb {
            assert_eq!(v0, v2);
        }
        if v1_lb && v2_lb {
            assert_eq!(v1, v2);
        }

        let expected_opt = if v0_lb {
            Some(v0)
        } else if v1_lb {
            Some(v1)
        } else if v2_lb {
            Some(v2)
        } else {
            None
        };

        match expected_opt {
            Some(expected) => match res {
                Ok(outcome) => {
                    let m = outcome.effective;
                    assert_eq!(m, expected);
                    assert!(m == v0 || m == v1 || m == v2);
                    assert!(order.is_le(m, v0));
                    assert!(order.is_le(m, v1));
                    assert!(order.is_le(m, v2));
                    let expected_winners = usize::from(v0 == expected)
                        + usize::from(v1 == expected)
                        + usize::from(v2 == expected);
                    assert_eq!(outcome.winning_keys.len(), expected_winners);
                    assert_eq!(outcome.eliminated.len(), 3 - expected_winners);
                    kani::cover!(
                        v0 != v1 && !order.is_le(v0, v1) && !order.is_le(v1, v0) && v2 == expected,
                        "most_restrictive_3_incomparable_pair_with_active_common_min"
                    );
                    kani::cover!(
                        expected_winners == 2,
                        "most_restrictive_3_two_tied_min_winners"
                    );
                    kani::cover!(expected_winners == 3, "most_restrictive_3_all_tied");
                }
                Err(_) => {
                    assert!(false);
                }
            },
            None => {
                assert_eq!(res, Err(MergeError::IncomparableValues));
                let mut outside_common_lb = false;
                let mut x: u8 = 0;
                while x < 3 {
                    if x != v0
                        && x != v1
                        && x != v2
                        && order.is_le(x, v0)
                        && order.is_le(x, v1)
                        && order.is_le(x, v2)
                    {
                        outside_common_lb = true;
                    }
                    x += 1;
                }
                kani::cover!(
                    outside_common_lb,
                    "most_restrictive_3_never_invents_unoffered_lower_bound"
                );
                kani::cover!(
                    !outside_common_lb,
                    "most_restrictive_3_no_lower_bound_anywhere"
                );
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn kani_merge_device_restriction_dominance() {
        let device_restriction = arbitrary_effect();
        let block_opt = arbitrary_block_depth_2();
        let mode: u8 = kani::any();
        kani::assume(mode < 3);

        if mode == 0 {
            // Empty user contributions: device Deny still returns Ok(Deny); Allow returns EmptyContributions.
            let empty: [Contribution<u8, EffectDecision>; 0] = [];
            let res =
                evaluate_entitlement_with_device_restriction(device_restriction, &empty, block_opt);
            match device_restriction {
                EffectDecision::Deny => {
                    assert_eq!(res, Ok(EffectDecision::Deny));
                    kani::cover!(true, "device_deny_dominates_empty_user_contribs");
                }
                EffectDecision::Allow => {
                    assert_eq!(res, Err(MergeError::EmptyContributions));
                    kani::cover!(true, "device_allow_empty_user_contribs_err");
                }
            }
            return;
        }

        if mode == 1 {
            // Structural input error (Device context in user_contributions) must fail closed even
            // when device_restriction is Deny.
            let bad = [Contribution {
                key: PrecedenceKey {
                    scope_depth: 0,
                    link_order: 0,
                    assignment_id: 0_u8,
                },
                context: SettingContext::Device,
                enforced: kani::any(),
                value: arbitrary_effect(),
            }];
            let res =
                evaluate_entitlement_with_device_restriction(device_restriction, &bad, block_opt);
            assert_eq!(
                res,
                Err(MergeError::ContextMismatch {
                    expected: SettingContext::User,
                    found: SettingContext::Device,
                })
            );
            kani::cover!(true, "device_restriction_propagates_structural_error");
            return;
        }

        let e0 = arbitrary_effect();
        let e1 = arbitrary_effect();
        let enf0: bool = kani::any();
        let enf1: bool = kani::any();
        let reversed: bool = kani::any();

        let c0 = Contribution {
            key: PrecedenceKey {
                scope_depth: 0,
                link_order: 0,
                assignment_id: 0_u8,
            },
            context: SettingContext::User,
            enforced: enf0,
            value: e0,
        };
        let c1 = Contribution {
            key: PrecedenceKey {
                scope_depth: 1,
                link_order: 0,
                assignment_id: 1_u8,
            },
            context: SettingContext::User,
            enforced: enf1,
            value: e1,
        };
        let input = if reversed { [c1, c0] } else { [c0, c1] };
        let res =
            evaluate_entitlement_with_device_restriction(device_restriction, &input, block_opt);

        let min_enf_depth: Option<u32> = if enf0 {
            Some(0)
        } else if enf1 {
            Some(1)
        } else {
            None
        };
        let a0 = !matches!(block_opt, Some(bd) if !enf0 && 0 < bd)
            && !matches!(min_enf_depth, Some(ed) if !enf0 && 0 >= ed);
        let a1 = !matches!(block_opt, Some(bd) if !enf1 && 1 < bd)
            && !matches!(min_enf_depth, Some(ed) if !enf1 && 1 >= ed);

        match device_restriction {
            EffectDecision::Deny => {
                assert_eq!(res, Ok(EffectDecision::Deny));
                kani::cover!(!a0 && !a1, "device_deny_dominates_all_blocked_user");
                kani::cover!(a0 || a1, "device_deny_dominates_active_user");
            }
            EffectDecision::Allow => {
                if !a0 && !a1 {
                    assert_eq!(res, Err(MergeError::EmptyContributions));
                } else {
                    let expected = if (a0 && e0 == EffectDecision::Deny)
                        || (a1 && e1 == EffectDecision::Deny)
                    {
                        EffectDecision::Deny
                    } else {
                        EffectDecision::Allow
                    };
                    assert_eq!(res, Ok(expected));
                    kani::cover!(expected == EffectDecision::Allow, "device_allow_user_allow");
                    kani::cover!(expected == EffectDecision::Deny, "device_allow_user_deny");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::ToString;
    use alloc::vec;

    use super::*;

    fn key(scope_depth: u32, link_order: i64, id: &str) -> PrecedenceKey<alloc::string::String> {
        PrecedenceKey {
            scope_depth,
            link_order,
            assignment_id: id.to_string(),
        }
    }

    fn set_of(items: &[&str]) -> BTreeSet<alloc::string::String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn operator_context_and_effect_wire_roundtrip() {
        for (op, wire) in [
            (MergeOperator::OrderedLastWriter, "ordered-last-writer"),
            (MergeOperator::DenyOverrides, "deny-overrides"),
            (MergeOperator::Intersection, "intersection"),
            (MergeOperator::Union, "union"),
            (MergeOperator::FirstRootExclusive, "first-root-exclusive"),
            (MergeOperator::MostRestrictive, "most-restrictive"),
        ] {
            assert_eq!(op.as_str(), wire);
            assert_eq!(MergeOperator::parse(wire), Some(op));
        }
        assert_eq!(MergeOperator::parse("unknown"), None);

        for (ctx, wire) in [
            (SettingContext::Device, "device"),
            (SettingContext::User, "user"),
        ] {
            assert_eq!(ctx.as_str(), wire);
            assert_eq!(SettingContext::parse(wire), Some(ctx));
        }
        assert_eq!(SettingContext::parse("system"), None);

        for (eff, wire) in [
            (EffectDecision::Allow, "allow"),
            (EffectDecision::Deny, "deny"),
        ] {
            assert_eq!(eff.as_str(), wire);
            assert_eq!(EffectDecision::parse(wire), Some(eff));
        }
        assert_eq!(EffectDecision::parse("maybe"), None);
    }

    #[test]
    fn ordered_last_writer_is_permutation_invariant_and_honors_block_and_enforce() {
        let ancestor = Contribution {
            key: key(0, 1, "a-tenant"),
            context: SettingContext::Device,
            enforced: false,
            value: "v0",
        };
        let site = Contribution {
            key: key(2, 1, "b-site"),
            context: SettingContext::Device,
            enforced: false,
            value: "v1",
        };
        let site_later = Contribution {
            key: key(2, 2, "c-site"),
            context: SettingContext::Device,
            enforced: false,
            value: "v2",
        };

        let fwd = ordered_last_writer(
            &[ancestor.clone(), site.clone(), site_later.clone()],
            SettingContext::Device,
            None,
        );
        let rev = ordered_last_writer(
            &[site_later.clone(), ancestor.clone(), site.clone()],
            SettingContext::Device,
            None,
        );
        assert_eq!(fwd, rev);
        assert_eq!(
            fwd,
            Ok(MergeOutcome {
                effective: "v2",
                winning_keys: vec![key(2, 2, "c-site")],
                eliminated: vec![
                    EliminatedContribution {
                        key: key(0, 1, "a-tenant"),
                        enforced: false,
                        reason: EliminationReason::SupersededByHigherPrecedence,
                    },
                    EliminatedContribution {
                        key: key(2, 1, "b-site"),
                        enforced: false,
                        reason: EliminationReason::SupersededByHigherPrecedence,
                    },
                ],
            })
        );

        // Block inheritance at depth 2 removes non-enforced ancestor at depth 0.
        let blocked = ordered_last_writer(
            &[ancestor.clone(), site.clone()],
            SettingContext::Device,
            Some(2),
        );
        assert_eq!(
            blocked,
            Ok(MergeOutcome {
                effective: "v1",
                winning_keys: vec![key(2, 1, "b-site")],
                eliminated: vec![EliminatedContribution {
                    key: key(0, 1, "a-tenant"),
                    enforced: false,
                    reason: EliminationReason::BlockedInheritance,
                }],
            })
        );

        // Block inheritance eliminating all contributions fails closed.
        let all_blocked = ordered_last_writer(&[ancestor], SettingContext::Device, Some(2));
        assert_eq!(all_blocked, Err(MergeError::EmptyContributions));

        // Enforced ancestor survives block_inheritance and overrides descendant.
        let enforced_ancestor = Contribution {
            key: key(0, 1, "a-enforced"),
            context: SettingContext::Device,
            enforced: true,
            value: "locked",
        };
        let survived = ordered_last_writer(
            &[enforced_ancestor.clone(), site.clone()],
            SettingContext::Device,
            Some(2),
        );
        assert_eq!(
            survived,
            Ok(MergeOutcome {
                effective: "locked",
                winning_keys: vec![key(0, 1, "a-enforced")],
                eliminated: vec![EliminatedContribution {
                    key: key(2, 1, "b-site"),
                    enforced: false,
                    reason: EliminationReason::OverriddenByEnforced,
                }],
            })
        );

        // Same-depth enforced peers agree or fail closed; a strictly deeper enforced contribution
        // is overridden by the shallower enforced ancestor under shallowest-enforced authority.
        let matching_peer_enforced = Contribution {
            key: key(0, 2, "a-enforced-peer"),
            context: SettingContext::Device,
            enforced: true,
            value: "locked",
        };
        assert_eq!(
            ordered_last_writer(
                &[enforced_ancestor.clone(), matching_peer_enforced],
                SettingContext::Device,
                None,
            ),
            Ok(MergeOutcome {
                effective: "locked",
                winning_keys: vec![key(0, 1, "a-enforced"), key(0, 2, "a-enforced-peer")],
                eliminated: vec![],
            })
        );

        let conflicting_peer_enforced = Contribution {
            key: key(0, 2, "a-enforced-diff"),
            context: SettingContext::Device,
            enforced: true,
            value: "other",
        };
        assert_eq!(
            ordered_last_writer(
                &[enforced_ancestor.clone(), conflicting_peer_enforced],
                SettingContext::Device,
                None,
            ),
            Err(MergeError::EnforcedConflict)
        );

        let deeper_enforced = Contribution {
            key: key(1, 1, "b-enforced-diff"),
            context: SettingContext::Device,
            enforced: true,
            value: "other",
        };
        assert_eq!(
            ordered_last_writer(
                &[enforced_ancestor, deeper_enforced],
                SettingContext::Device,
                None,
            ),
            Ok(MergeOutcome {
                effective: "locked",
                winning_keys: vec![key(0, 1, "a-enforced")],
                eliminated: vec![EliminatedContribution {
                    key: key(1, 1, "b-enforced-diff"),
                    enforced: true,
                    reason: EliminationReason::OverriddenByEnforced,
                }],
            })
        );
    }

    #[test]
    fn filter_rejects_empty_oversized_context_mismatch_and_duplicate_keys() {
        let empty: [Contribution<u8, u8>; 0] = [];
        assert_eq!(
            ordered_last_writer(&empty, SettingContext::Device, None),
            Err(MergeError::EmptyContributions)
        );

        let too_many: Vec<Contribution<u32, u8>> = (0..=MAX_MERGE_CONTRIBUTIONS)
            .map(|i| Contribution {
                key: PrecedenceKey {
                    scope_depth: 0,
                    link_order: 0,
                    assignment_id: i as u32,
                },
                context: SettingContext::Device,
                enforced: false,
                value: 1,
            })
            .collect();
        assert_eq!(
            ordered_last_writer(&too_many, SettingContext::Device, None),
            Err(MergeError::TooManyContributions {
                max: MAX_MERGE_CONTRIBUTIONS,
                found: MAX_MERGE_CONTRIBUTIONS + 1,
            })
        );

        let wrong_ctx = Contribution {
            key: key(0, 0, "a"),
            context: SettingContext::User,
            enforced: false,
            value: 1_u8,
        };
        assert_eq!(
            ordered_last_writer(&[wrong_ctx], SettingContext::Device, None),
            Err(MergeError::ContextMismatch {
                expected: SettingContext::Device,
                found: SettingContext::User,
            })
        );

        let dup = Contribution {
            key: key(1, 5, "same"),
            context: SettingContext::Device,
            enforced: false,
            value: 1_u8,
        };
        assert_eq!(
            ordered_last_writer(&[dup.clone(), dup], SettingContext::Device, None),
            Err(MergeError::DuplicatePrecedence)
        );
    }

    #[test]
    fn deny_overrides_and_device_restriction_dominance() {
        let allow_c = Contribution {
            key: key(0, 0, "allow-1"),
            context: SettingContext::User,
            enforced: false,
            value: EffectDecision::Allow,
        };
        let deny_c = Contribution {
            key: key(1, 0, "deny-1"),
            context: SettingContext::User,
            enforced: false,
            value: EffectDecision::Deny,
        };

        assert_eq!(
            deny_overrides(core::slice::from_ref(&allow_c), SettingContext::User, None,),
            Ok(MergeOutcome {
                effective: EffectDecision::Allow,
                winning_keys: vec![key(0, 0, "allow-1")],
                eliminated: vec![],
            })
        );

        assert_eq!(
            deny_overrides(
                &[allow_c.clone(), deny_c.clone()],
                SettingContext::User,
                None
            ),
            Ok(MergeOutcome {
                effective: EffectDecision::Deny,
                winning_keys: vec![key(1, 0, "deny-1")],
                eliminated: vec![EliminatedContribution {
                    key: key(0, 0, "allow-1"),
                    enforced: false,
                    reason: EliminationReason::SupersededByDeny,
                }],
            })
        );

        assert_eq!(
            evaluate_entitlement_with_device_restriction(
                EffectDecision::Deny,
                core::slice::from_ref(&allow_c),
                None,
            ),
            Ok(EffectDecision::Deny)
        );
        assert_eq!(
            evaluate_entitlement_with_device_restriction(
                EffectDecision::Allow,
                core::slice::from_ref(&allow_c),
                None,
            ),
            Ok(EffectDecision::Allow)
        );
        assert_eq!(
            evaluate_entitlement_with_device_restriction(
                EffectDecision::Allow,
                &[allow_c, deny_c],
                None,
            ),
            Ok(EffectDecision::Deny)
        );
    }

    #[test]
    fn intersection_and_union_enforce_bounds_and_set_algebra() {
        let c1 = Contribution {
            key: key(0, 0, "s1"),
            context: SettingContext::Device,
            enforced: false,
            value: set_of(&["a", "b", "c"]),
        };
        let c2 = Contribution {
            key: key(1, 0, "s2"),
            context: SettingContext::Device,
            enforced: false,
            value: set_of(&["b", "c", "d"]),
        };

        let inter = intersection(&[c1.clone(), c2.clone()], SettingContext::Device, None);
        assert_eq!(
            inter,
            Ok(MergeOutcome {
                effective: set_of(&["b", "c"]),
                winning_keys: vec![key(0, 0, "s1"), key(1, 0, "s2")],
                eliminated: vec![],
            })
        );

        let uni = union(&[c1, c2], SettingContext::Device, None);
        assert_eq!(
            uni,
            Ok(MergeOutcome {
                effective: set_of(&["a", "b", "c", "d"]),
                winning_keys: vec![key(0, 0, "s1"), key(1, 0, "s2")],
                eliminated: vec![],
            })
        );

        // Oversized input set rejected.
        let huge: BTreeSet<u32> = (0..=(MAX_SET_ELEMENTS as u32)).collect();
        let huge_c = Contribution {
            key: key(0, 0, "huge"),
            context: SettingContext::Device,
            enforced: false,
            value: huge,
        };
        assert_eq!(
            intersection(core::slice::from_ref(&huge_c), SettingContext::Device, None,),
            Err(MergeError::SetTooLarge {
                max: MAX_SET_ELEMENTS,
                found: MAX_SET_ELEMENTS + 1,
            })
        );
        assert_eq!(
            union(&[huge_c], SettingContext::Device, None),
            Err(MergeError::SetTooLarge {
                max: MAX_SET_ELEMENTS,
                found: MAX_SET_ELEMENTS + 1,
            })
        );

        // Union exceeding MAX_SET_ELEMENTS across two valid sets rejected.
        let s_a: BTreeSet<u32> = (0..200).collect();
        let s_b: BTreeSet<u32> = (200..300).collect();
        let overflow_union = union(
            &[
                Contribution {
                    key: key(0, 0, "a"),
                    context: SettingContext::Device,
                    enforced: false,
                    value: s_a,
                },
                Contribution {
                    key: key(1, 0, "b"),
                    context: SettingContext::Device,
                    enforced: false,
                    value: s_b,
                },
            ],
            SettingContext::Device,
            None,
        );
        assert_eq!(
            overflow_union,
            Err(MergeError::SetTooLarge {
                max: MAX_SET_ELEMENTS,
                found: MAX_SET_ELEMENTS + 1,
            })
        );
    }

    #[test]
    fn first_root_exclusive_accepts_single_root_and_rejects_competing_or_conflicting() {
        let root_a_1 = ExclusiveRootContribution {
            key: key(0, 0, "r1"),
            context: SettingContext::Device,
            enforced: false,
            root_owner: "laps-root-alpha",
            value: 30_u32,
        };
        let root_a_2 = ExclusiveRootContribution {
            key: key(1, 0, "r2"),
            context: SettingContext::Device,
            enforced: false,
            root_owner: "laps-root-alpha",
            value: 30_u32,
        };
        let root_a_diff = ExclusiveRootContribution {
            key: key(1, 0, "r2"),
            context: SettingContext::Device,
            enforced: false,
            root_owner: "laps-root-alpha",
            value: 60_u32,
        };
        let root_b = ExclusiveRootContribution {
            key: key(1, 0, "r3"),
            context: SettingContext::Device,
            enforced: false,
            root_owner: "laps-root-beta",
            value: 30_u32,
        };

        assert_eq!(
            first_root_exclusive(&[root_a_1.clone(), root_a_2], SettingContext::Device, None),
            Ok(ExclusiveRootOutcome {
                root_owner: "laps-root-alpha",
                effective: 30_u32,
                winning_keys: vec![key(0, 0, "r1"), key(1, 0, "r2")],
                eliminated: vec![],
            })
        );

        assert_eq!(
            first_root_exclusive(&[root_a_1.clone(), root_b], SettingContext::Device, None),
            Err(MergeError::CompetingExclusiveRoot)
        );

        assert_eq!(
            first_root_exclusive(&[root_a_1, root_a_diff], SettingContext::Device, None),
            Err(MergeError::ConflictingRootValue)
        );
    }

    #[test]
    fn partial_order_validation_and_most_restrictive_semantics() {
        // Empty and >32 rejected.
        assert_eq!(PartialOrder::new(&[]), Err(MergeError::InvalidPartialOrder));
        assert_eq!(
            PartialOrder::new(&[1; MAX_PARTIAL_ORDER_DOMAIN + 1]),
            Err(MergeError::InvalidPartialOrder)
        );
        // Stray high bit rejected.
        assert_eq!(
            PartialOrder::new(&[0b101, 0b010]),
            Err(MergeError::InvalidPartialOrder)
        );
        // Non-reflexive rejected.
        assert_eq!(
            PartialOrder::new(&[0b00, 0b10]),
            Err(MergeError::InvalidPartialOrder)
        );
        // Non-antisymmetric (0 <= 1 and 1 <= 0) rejected.
        assert_eq!(
            PartialOrder::new(&[0b11, 0b11]),
            Err(MergeError::InvalidPartialOrder)
        );
        // Non-transitive (0 <= 1 and 1 <= 2, but not 0 <= 2) rejected.
        assert_eq!(
            PartialOrder::new(&[0b011, 0b110, 0b100]),
            Err(MergeError::InvalidPartialOrder)
        );

        // Diamond partial order:
        // 0 <= 1, 0 <= 2, 0 <= 3; 1 <= 3; 2 <= 3; 1 and 2 incomparable.
        let diamond_res = PartialOrder::new(&[0b1111, 0b1010, 0b1100, 0b1000]);
        assert!(diamond_res.is_ok());
        let Ok(diamond) = diamond_res else {
            return;
        };
        assert_eq!(diamond.domain_size(), 4);
        assert!(diamond.is_le(0, 3));
        assert!(!diamond.is_le(1, 2));
        assert!(!diamond.is_le(2, 1));
        assert!(!diamond.is_le(4, 0));
        assert!(!diamond.is_le(0, 4));

        // 32-element discrete identity partial order validates cleanly.
        let mut identity_32 = [0_u32; 32];
        for (i, row) in identity_32.iter_mut().enumerate() {
            *row = 1_u32 << i;
        }
        assert!(PartialOrder::new(&identity_32).is_ok());

        // Incomparable pair {1, 2} fails closed.
        let c1 = Contribution {
            key: key(0, 0, "a"),
            context: SettingContext::Device,
            enforced: false,
            value: 1_u8,
        };
        let c2 = Contribution {
            key: key(1, 0, "b"),
            context: SettingContext::Device,
            enforced: false,
            value: 2_u8,
        };
        assert_eq!(
            most_restrictive(
                &[c1.clone(), c2.clone()],
                SettingContext::Device,
                None,
                &diamond
            ),
            Err(MergeError::IncomparableValues)
        );

        // Adding 0 (lower bound of both 1 and 2) succeeds with 0.
        let c0 = Contribution {
            key: key(2, 0, "c"),
            context: SettingContext::Device,
            enforced: false,
            value: 0_u8,
        };
        let resolved = most_restrictive(&[c1, c2, c0], SettingContext::Device, None, &diamond);
        assert_eq!(
            resolved,
            Ok(MergeOutcome {
                effective: 0_u8,
                winning_keys: vec![key(2, 0, "c")],
                eliminated: vec![
                    EliminatedContribution {
                        key: key(0, 0, "a"),
                        enforced: false,
                        reason: EliminationReason::SupersededByMoreRestrictive,
                    },
                    EliminatedContribution {
                        key: key(1, 0, "b"),
                        enforced: false,
                        reason: EliminationReason::SupersededByMoreRestrictive,
                    },
                ],
            })
        );

        // Out-of-domain value rejected (both active and blocked-by-inheritance inputs).
        let oob = Contribution {
            key: key(0, 0, "oob"),
            context: SettingContext::Device,
            enforced: false,
            value: 4_u8,
        };
        assert_eq!(
            most_restrictive(
                core::slice::from_ref(&oob),
                SettingContext::Device,
                None,
                &diamond
            ),
            Err(MergeError::ValueOutOfDomain {
                domain_size: 4,
                value: 4,
            })
        );
        let valid_child = Contribution {
            key: key(2, 0, "valid-child"),
            context: SettingContext::Device,
            enforced: false,
            value: 1_u8,
        };
        assert_eq!(
            most_restrictive(
                &[oob, valid_child],
                SettingContext::Device,
                Some(1),
                &diamond
            ),
            Err(MergeError::ValueOutOfDomain {
                domain_size: 4,
                value: 4,
            })
        );
    }

    #[test]
    fn merge_error_display_messages_are_non_empty() {
        let errs = [
            MergeError::EmptyContributions,
            MergeError::TooManyContributions { max: 64, found: 65 },
            MergeError::DuplicatePrecedence,
            MergeError::EnforcedConflict,
            MergeError::CompetingExclusiveRoot,
            MergeError::ConflictingRootValue,
            MergeError::ContextMismatch {
                expected: SettingContext::Device,
                found: SettingContext::User,
            },
            MergeError::InvalidPartialOrder,
            MergeError::ValueOutOfDomain {
                domain_size: 4,
                value: 9,
            },
            MergeError::IncomparableValues,
            MergeError::SetTooLarge {
                max: 256,
                found: 257,
            },
        ];
        for err in errs {
            assert!(!err.to_string().is_empty());
        }
    }

    #[test]
    fn partial_order_is_le_and_max_contributions_exact_boundaries() {
        let order = PartialOrder::new(&[0b011, 0b010]).ok();
        assert!(order.is_some());
        if let Some(po) = order {
            assert!(po.is_le(0, 1));
            assert!(!po.is_le(1, 0));
            // Single out-of-range operand above MAX_PARTIAL_ORDER_DOMAIN (32) must return false
            // without indexing out of bounds or shifting by >= 32.
            assert!(!po.is_le(32, 0));
            assert!(!po.is_le(0, 32));
        }

        // Exact MAX_MERGE_CONTRIBUTIONS (64) succeeds while 65 fails closed.
        let mut exact_max = Vec::with_capacity(MAX_MERGE_CONTRIBUTIONS);
        for idx in 0..MAX_MERGE_CONTRIBUTIONS {
            let depth = u32::try_from(idx).unwrap_or(0);
            exact_max.push(Contribution {
                key: key(depth, 0, &format!("p-{idx:02}")),
                context: SettingContext::Device,
                enforced: false,
                value: idx,
            });
        }
        let filtered = filter_effective_contributions(
            &exact_max,
            SettingContext::Device,
            None,
            MergeOperator::OrderedLastWriter,
        );
        assert!(filtered.is_ok());
        if let Ok(res) = filtered {
            assert_eq!(res.active.len(), MAX_MERGE_CONTRIBUTIONS);
        }

        // Operator-specific enforced-depth filtering: non-restrictive operators eliminate deeper
        // enforced descendants, while restrictive operators preserve them.
        let nested_enforced = vec![
            Contribution {
                key: key(0, 0, "root-enforced"),
                context: SettingContext::Device,
                enforced: true,
                value: 1_usize,
            },
            Contribution {
                key: key(1, 0, "child-enforced"),
                context: SettingContext::Device,
                enforced: true,
                value: 2_usize,
            },
        ];
        for op in [
            MergeOperator::OrderedLastWriter,
            MergeOperator::Union,
            MergeOperator::FirstRootExclusive,
        ] {
            let res =
                filter_effective_contributions(&nested_enforced, SettingContext::Device, None, op);
            assert!(res.is_ok());
            if let Ok(filtered) = res {
                assert_eq!(filtered.active.len(), 1);
                assert_eq!(filtered.active[0].value, 1);
                assert_eq!(filtered.eliminated.len(), 1);
                assert_eq!(
                    filtered.eliminated[0].reason,
                    EliminationReason::OverriddenByEnforced
                );
            }
        }
        for op in [
            MergeOperator::DenyOverrides,
            MergeOperator::Intersection,
            MergeOperator::MostRestrictive,
        ] {
            let res =
                filter_effective_contributions(&nested_enforced, SettingContext::Device, None, op);
            assert!(res.is_ok());
            if let Ok(filtered) = res {
                assert_eq!(filtered.active.len(), 2);
                assert!(filtered.eliminated.is_empty());
            }
        }
    }

    #[test]
    fn set_intersection_and_union_exact_max_boundaries() {
        let exact_set: BTreeSet<usize> = (0..MAX_SET_ELEMENTS).collect();
        let exact_contrib = vec![Contribution {
            key: key(1, 0, "exact"),
            context: SettingContext::Device,
            enforced: false,
            value: exact_set.clone(),
        }];

        let inter_res = intersection(&exact_contrib, SettingContext::Device, None);
        assert!(inter_res.is_ok());
        if let Ok(outcome) = inter_res {
            assert_eq!(outcome.effective.len(), MAX_SET_ELEMENTS);
        }

        let union_res = union(&exact_contrib, SettingContext::Device, None);
        assert!(union_res.is_ok());
        if let Ok(outcome) = union_res {
            assert_eq!(outcome.effective.len(), MAX_SET_ELEMENTS);
        }

        // An oversized contribution blocked by inheritance must still be rejected upfront by
        // both `intersection` and `union` rather than slipping past the pre-filter length check.
        let oversized_set: BTreeSet<usize> = (0..=MAX_SET_ELEMENTS).collect();
        let blocked_oversized = vec![
            Contribution {
                key: key(0, 0, "parent-oversized"),
                context: SettingContext::Device,
                enforced: false,
                value: oversized_set,
            },
            Contribution {
                key: key(1, 0, "child-ok"),
                context: SettingContext::Device,
                enforced: false,
                value: exact_set,
            },
        ];
        assert_eq!(
            intersection(&blocked_oversized, SettingContext::Device, Some(1)),
            Err(MergeError::SetTooLarge {
                max: MAX_SET_ELEMENTS,
                found: MAX_SET_ELEMENTS + 1,
            })
        );
        assert_eq!(
            union(&blocked_oversized, SettingContext::Device, Some(1)),
            Err(MergeError::SetTooLarge {
                max: MAX_SET_ELEMENTS,
                found: MAX_SET_ELEMENTS + 1,
            })
        );
    }

    #[test]
    fn first_root_exclusive_honors_enforced_across_block_inheritance() {
        let enforced_parent = ExclusiveRootContribution {
            key: key(0, 1, "enforced-parent"),
            context: SettingContext::Device,
            enforced: true,
            root_owner: "root-a",
            value: "keep-me",
        };
        let unenforced_parent = ExclusiveRootContribution {
            key: key(0, 2, "unenforced-parent"),
            context: SettingContext::Device,
            enforced: false,
            root_owner: "root-b",
            value: "block-me",
        };
        let child = ExclusiveRootContribution {
            key: key(2, 1, "child"),
            context: SettingContext::Device,
            enforced: false,
            root_owner: "root-c",
            value: "child-loses-to-enforced",
        };

        let outcome = first_root_exclusive(
            &[enforced_parent, unenforced_parent, child],
            SettingContext::Device,
            Some(1),
        );
        assert!(matches!(
            &outcome,
            Ok(ExclusiveRootOutcome {
                root_owner: "root-a",
                effective: "keep-me",
                winning_keys,
                eliminated,
            }) if winning_keys == &[key(0, 1, "enforced-parent")]
                && eliminated.len() == 2
                && eliminated[0].key == key(0, 2, "unenforced-parent")
                && eliminated[0].reason == EliminationReason::BlockedInheritance
                && eliminated[1].key == key(2, 1, "child")
                && eliminated[1].reason == EliminationReason::OverriddenByEnforced
        ));

        // Without any enforced root, an unenforced parent below block_inheritance_depth is blocked
        // so the descendant root wins instead.
        let unenforced_only = ExclusiveRootContribution {
            key: key(0, 1, "unenforced-only"),
            context: SettingContext::Device,
            enforced: false,
            root_owner: "root-parent",
            value: "blocked",
        };
        let child_wins = ExclusiveRootContribution {
            key: key(2, 1, "child-wins"),
            context: SettingContext::Device,
            enforced: false,
            root_owner: "root-child",
            value: "winner",
        };
        let blocked_outcome = first_root_exclusive(
            &[unenforced_only, child_wins],
            SettingContext::Device,
            Some(1),
        );
        assert!(matches!(
            &blocked_outcome,
            Ok(ExclusiveRootOutcome {
                root_owner: "root-child",
                effective: "winner",
                winning_keys,
                eliminated,
            }) if winning_keys == &[key(2, 1, "child-wins")]
                && eliminated.len() == 1
                && eliminated[0].key == key(0, 1, "unenforced-only")
                && eliminated[0].reason == EliminationReason::BlockedInheritance
        ));
    }

    #[test]
    fn sorted_slice_view_intersection_and_union_core_behavior() {
        let s1: &[u8] = &[1, 2, 4];
        let s2: &[u8] = &[2, 3, 4];
        let contribs = [
            Contribution {
                key: key(0, 1, "a"),
                context: SettingContext::Device,
                enforced: false,
                value: s1,
            },
            Contribution {
                key: key(1, 1, "b"),
                context: SettingContext::Device,
                enforced: false,
                value: s2,
            },
        ];

        let inter = intersection_core(&contribs, SettingContext::Device, None);
        assert!(matches!(
            &inter,
            Ok(MergeOutcome { effective, .. }) if effective == &[2, 4]
        ));

        let uni = union_core(&contribs, SettingContext::Device, None);
        assert!(matches!(
            &uni,
            Ok(MergeOutcome { effective, .. }) if effective == &[1, 2, 3, 4]
        ));

        let oversized: Vec<usize> = (0..=MAX_SET_ELEMENTS).collect();
        let oversized_slice: &[usize] = &oversized;
        let oversized_contribs = [Contribution {
            key: key(0, 1, "big"),
            context: SettingContext::Device,
            enforced: false,
            value: oversized_slice,
        }];
        assert_eq!(
            intersection_core(&oversized_contribs, SettingContext::Device, None),
            Err(MergeError::SetTooLarge {
                max: MAX_SET_ELEMENTS,
                found: MAX_SET_ELEMENTS + 1,
            })
        );
        assert_eq!(
            union_core(&oversized_contribs, SettingContext::Device, None),
            Err(MergeError::SetTooLarge {
                max: MAX_SET_ELEMENTS,
                found: MAX_SET_ELEMENTS + 1,
            })
        );
    }

    #[test]
    fn mixed_enforcement_restrictive_operators_filter_non_enforced_before_merge() {
        // Enforced Allow + non-enforced Deny: enforcement filtering removes the non-enforced Deny
        // before deny_overrides evaluates the active set, yielding Allow with an explicit
        // OverriddenByEnforced trace entry.
        let enforced_allow = Contribution {
            key: key(0, 1, "enforced-allow"),
            context: SettingContext::Device,
            enforced: true,
            value: EffectDecision::Allow,
        };
        let unenforced_deny = Contribution {
            key: key(2, 1, "unenforced-deny"),
            context: SettingContext::Device,
            enforced: false,
            value: EffectDecision::Deny,
        };
        let allow_out = deny_overrides(
            &[enforced_allow.clone(), unenforced_deny.clone()],
            SettingContext::Device,
            None,
        );
        assert!(matches!(
            &allow_out,
            Ok(MergeOutcome {
                effective: EffectDecision::Allow,
                winning_keys,
                eliminated,
            }) if winning_keys == &[key(0, 1, "enforced-allow")]
                && eliminated.len() == 1
                && eliminated[0].key == key(2, 1, "unenforced-deny")
                && eliminated[0].reason == EliminationReason::OverriddenByEnforced
        ));

        // Adding an enforced Deny keeps both contributions in the active set, where Deny wins.
        let enforced_deny = Contribution {
            key: key(1, 1, "enforced-deny"),
            context: SettingContext::Device,
            enforced: true,
            value: EffectDecision::Deny,
        };
        let deny_out = deny_overrides(
            &[enforced_allow, unenforced_deny, enforced_deny],
            SettingContext::Device,
            None,
        );
        assert!(matches!(
            &deny_out,
            Ok(MergeOutcome {
                effective: EffectDecision::Deny,
                winning_keys,
                ..
            }) if winning_keys == &[key(1, 1, "enforced-deny")]
        ));

        // Reverse direction: a non-enforced ancestor Deny at depth 0 is NEVER weakened by an
        // enforced descendant Allow at depth 2.
        let ancestor_deny = Contribution {
            key: key(0, 1, "ancestor-deny"),
            context: SettingContext::Device,
            enforced: false,
            value: EffectDecision::Deny,
        };
        let descendant_enforced_allow = Contribution {
            key: key(2, 1, "descendant-enforced-allow"),
            context: SettingContext::Device,
            enforced: true,
            value: EffectDecision::Allow,
        };
        let preserved = deny_overrides(
            &[ancestor_deny, descendant_enforced_allow],
            SettingContext::Device,
            None,
        );
        assert!(matches!(
            &preserved,
            Ok(MergeOutcome {
                effective: EffectDecision::Deny,
                winning_keys,
                eliminated,
            }) if winning_keys == &[key(0, 1, "ancestor-deny")]
                && eliminated.len() == 1
                && eliminated[0].key == key(2, 1, "descendant-enforced-allow")
                && eliminated[0].reason == EliminationReason::SupersededByDeny
        ));

        // Under ordered_last_writer, a non-enforced ancestor survives filtering and is recorded as
        // SupersededByHigherPrecedence behind an enforced descendant; conflicting same-depth
        // enforced peers fail closed with EnforcedConflict, while a strictly deeper enforced
        // descendant is overridden by the shallower enforced ancestor.
        let anc_val = Contribution {
            key: key(0, 1, "anc-v"),
            context: SettingContext::Device,
            enforced: false,
            value: "ancestor",
        };
        let child_enf_1 = Contribution {
            key: key(1, 1, "child-enf-1"),
            context: SettingContext::Device,
            enforced: true,
            value: "locked",
        };
        let child_enf_peer = Contribution {
            key: key(1, 2, "child-enf-peer"),
            context: SettingContext::Device,
            enforced: true,
            value: "other",
        };
        let child_enf_deeper = Contribution {
            key: key(2, 1, "child-enf-deeper"),
            context: SettingContext::Device,
            enforced: true,
            value: "other",
        };
        let olw_preserved = ordered_last_writer(
            &[anc_val.clone(), child_enf_1.clone()],
            SettingContext::Device,
            None,
        );
        assert_eq!(
            olw_preserved,
            Ok(MergeOutcome {
                effective: "locked",
                winning_keys: vec![key(1, 1, "child-enf-1")],
                eliminated: vec![EliminatedContribution {
                    key: key(0, 1, "anc-v"),
                    enforced: false,
                    reason: EliminationReason::SupersededByHigherPrecedence,
                }],
            })
        );
        assert_eq!(
            ordered_last_writer(
                &[anc_val.clone(), child_enf_1.clone(), child_enf_peer],
                SettingContext::Device,
                None,
            ),
            Err(MergeError::EnforcedConflict)
        );
        assert_eq!(
            ordered_last_writer(
                &[anc_val, child_enf_1, child_enf_deeper],
                SettingContext::Device,
                None,
            ),
            Ok(MergeOutcome {
                effective: "locked",
                winning_keys: vec![key(1, 1, "child-enf-1")],
                eliminated: vec![
                    EliminatedContribution {
                        key: key(2, 1, "child-enf-deeper"),
                        enforced: true,
                        reason: EliminationReason::OverriddenByEnforced,
                    },
                    EliminatedContribution {
                        key: key(0, 1, "anc-v"),
                        enforced: false,
                        reason: EliminationReason::SupersededByHigherPrecedence,
                    },
                ],
            })
        );
    }

    #[test]
    fn device_deny_handles_empty_or_eliminated_user_inputs_and_propagates_structural_errors() {
        let empty: &[Contribution<&str, EffectDecision>] = &[];
        assert_eq!(
            evaluate_entitlement_with_device_restriction(EffectDecision::Deny, empty, None),
            Ok(EffectDecision::Deny)
        );
        assert_eq!(
            evaluate_entitlement_with_device_restriction(EffectDecision::Allow, empty, None),
            Err(MergeError::EmptyContributions)
        );

        let blocked_user = Contribution {
            key: key(0, 1, "blocked-allow"),
            context: SettingContext::User,
            enforced: false,
            value: EffectDecision::Allow,
        };
        assert_eq!(
            evaluate_entitlement_with_device_restriction(
                EffectDecision::Deny,
                core::slice::from_ref(&blocked_user),
                Some(1),
            ),
            Ok(EffectDecision::Deny)
        );
        assert_eq!(
            evaluate_entitlement_with_device_restriction(
                EffectDecision::Allow,
                core::slice::from_ref(&blocked_user),
                Some(1),
            ),
            Err(MergeError::EmptyContributions)
        );

        let wrong_ctx = Contribution {
            key: key(0, 1, "wrong-ctx"),
            context: SettingContext::Device,
            enforced: false,
            value: EffectDecision::Allow,
        };
        assert_eq!(
            evaluate_entitlement_with_device_restriction(
                EffectDecision::Deny,
                core::slice::from_ref(&wrong_ctx),
                None,
            ),
            Err(MergeError::ContextMismatch {
                expected: SettingContext::User,
                found: SettingContext::Device,
            })
        );
    }

    #[test]
    fn invalid_input_diagnostics_are_permutation_invariant() {
        let big_a: BTreeSet<u16> =
            (0..u16::try_from(MAX_SET_ELEMENTS + 1).unwrap_or(u16::MAX)).collect();
        let big_b: BTreeSet<u16> =
            (0..u16::try_from(MAX_SET_ELEMENTS + 3).unwrap_or(u16::MAX)).collect();
        let ca = Contribution {
            key: key(0, 1, "a"),
            context: SettingContext::Device,
            enforced: false,
            value: big_a,
        };
        let cb = Contribution {
            key: key(0, 2, "b"),
            context: SettingContext::Device,
            enforced: false,
            value: big_b,
        };
        let expected_set_err = Err(MergeError::SetTooLarge {
            max: MAX_SET_ELEMENTS,
            found: MAX_SET_ELEMENTS + 3,
        });
        assert_eq!(
            intersection_core(&[ca.clone(), cb.clone()], SettingContext::Device, None),
            expected_set_err
        );
        assert_eq!(
            intersection_core(&[cb.clone(), ca.clone()], SettingContext::Device, None),
            expected_set_err
        );
        assert_eq!(
            union_core(&[ca.clone(), cb.clone()], SettingContext::Device, None),
            expected_set_err
        );
        assert_eq!(
            union_core(&[cb, ca], SettingContext::Device, None),
            expected_set_err
        );

        let Ok(order) = PartialOrder::new(&[0b011, 0b010]) else {
            return;
        };
        let ood_hi = Contribution {
            key: key(0, 1, "hi"),
            context: SettingContext::Device,
            enforced: false,
            value: 9_u8,
        };
        let ood_lo = Contribution {
            key: key(0, 2, "lo"),
            context: SettingContext::Device,
            enforced: false,
            value: 4_u8,
        };
        let expected_ood_err = Err(MergeError::ValueOutOfDomain {
            domain_size: 2,
            value: 4,
        });
        assert_eq!(
            most_restrictive(
                &[ood_hi.clone(), ood_lo.clone()],
                SettingContext::Device,
                None,
                &order,
            ),
            expected_ood_err
        );
        assert_eq!(
            most_restrictive(&[ood_lo, ood_hi], SettingContext::Device, None, &order),
            expected_ood_err
        );
    }

    #[test]
    fn merge_operator_is_restrictive_classifies_all_variants() {
        assert!(MergeOperator::DenyOverrides.is_restrictive());
        assert!(MergeOperator::Intersection.is_restrictive());
        assert!(MergeOperator::MostRestrictive.is_restrictive());
        assert!(!MergeOperator::OrderedLastWriter.is_restrictive());
        assert!(!MergeOperator::Union.is_restrictive());
        assert!(!MergeOperator::FirstRootExclusive.is_restrictive());
    }

    #[test]
    fn nested_enforced_authority_rules_across_all_six_operators() {
        // 1. Union: shallow enforced ancestor locks allow-list; deeper enforced descendant cannot
        // inject extra members, while same-depth enforced peers still union.
        let u_root = Contribution {
            key: key(0, 1, "root-enf"),
            context: SettingContext::Device,
            enforced: true,
            value: BTreeSet::from(["ssh"]),
        };
        let u_peer = Contribution {
            key: key(0, 2, "peer-enf"),
            context: SettingContext::Device,
            enforced: true,
            value: BTreeSet::from(["https"]),
        };
        let u_deeper = Contribution {
            key: key(1, 1, "child-enf"),
            context: SettingContext::Device,
            enforced: true,
            value: BTreeSet::from(["telnet"]),
        };
        let u_cross = union(
            &[u_root.clone(), u_deeper.clone()],
            SettingContext::Device,
            None,
        );
        assert_eq!(
            u_cross,
            Ok(MergeOutcome {
                effective: BTreeSet::from(["ssh"]),
                winning_keys: vec![key(0, 1, "root-enf")],
                eliminated: vec![EliminatedContribution {
                    key: key(1, 1, "child-enf"),
                    enforced: true,
                    reason: EliminationReason::OverriddenByEnforced,
                }],
            })
        );
        let u_peer_res = union(&[u_root, u_peer, u_deeper], SettingContext::Device, None);
        assert_eq!(
            u_peer_res,
            Ok(MergeOutcome {
                effective: BTreeSet::from(["https", "ssh"]),
                winning_keys: vec![key(0, 1, "root-enf"), key(0, 2, "peer-enf")],
                eliminated: vec![EliminatedContribution {
                    key: key(1, 1, "child-enf"),
                    enforced: true,
                    reason: EliminationReason::OverriddenByEnforced,
                }],
            })
        );

        // 2. FirstRootExclusive: shallow enforced ancestor locks root ownership; deeper enforced
        // descendant cannot hijack or cause competing-root denial, while same-depth enforced peers
        // with different roots still fail closed.
        let r_root = ExclusiveRootContribution {
            key: key(0, 1, "root-enf"),
            context: SettingContext::Device,
            enforced: true,
            root_owner: "sec-team",
            value: "baseline",
        };
        let r_deeper = ExclusiveRootContribution {
            key: key(1, 1, "child-enf"),
            context: SettingContext::Device,
            enforced: true,
            root_owner: "delegated-team",
            value: "override",
        };
        let r_peer = ExclusiveRootContribution {
            key: key(0, 2, "peer-enf"),
            context: SettingContext::Device,
            enforced: true,
            root_owner: "other-root",
            value: "baseline",
        };
        assert_eq!(
            first_root_exclusive(&[r_root.clone(), r_deeper], SettingContext::Device, None,),
            Ok(ExclusiveRootOutcome {
                root_owner: "sec-team",
                effective: "baseline",
                winning_keys: vec![key(0, 1, "root-enf")],
                eliminated: vec![EliminatedContribution {
                    key: key(1, 1, "child-enf"),
                    enforced: true,
                    reason: EliminationReason::OverriddenByEnforced,
                }],
            })
        );
        assert_eq!(
            first_root_exclusive(&[r_root, r_peer], SettingContext::Device, None),
            Err(MergeError::CompetingExclusiveRoot)
        );

        // 3. Restrictive operators preserve deeper enforced tightening beneath a shallow enforced
        // ancestor: DenyOverrides, Intersection, and MostRestrictive.
        let d_allow = Contribution {
            key: key(0, 1, "root-enf-allow"),
            context: SettingContext::Device,
            enforced: true,
            value: EffectDecision::Allow,
        };
        let d_deny = Contribution {
            key: key(1, 1, "child-enf-deny"),
            context: SettingContext::Device,
            enforced: true,
            value: EffectDecision::Deny,
        };
        assert_eq!(
            deny_overrides(&[d_allow, d_deny], SettingContext::Device, None),
            Ok(MergeOutcome {
                effective: EffectDecision::Deny,
                winning_keys: vec![key(1, 1, "child-enf-deny")],
                eliminated: vec![EliminatedContribution {
                    key: key(0, 1, "root-enf-allow"),
                    enforced: true,
                    reason: EliminationReason::SupersededByDeny,
                }],
            })
        );

        let i_root = Contribution {
            key: key(0, 1, "root-enf"),
            context: SettingContext::Device,
            enforced: true,
            value: BTreeSet::from(["https", "ssh"]),
        };
        let i_child = Contribution {
            key: key(1, 1, "child-enf"),
            context: SettingContext::Device,
            enforced: true,
            value: BTreeSet::from(["https"]),
        };
        assert_eq!(
            intersection(&[i_root, i_child], SettingContext::Device, None),
            Ok(MergeOutcome {
                effective: BTreeSet::from(["https"]),
                winning_keys: vec![key(0, 1, "root-enf"), key(1, 1, "child-enf")],
                eliminated: vec![],
            })
        );

        // Differential check: public `BTreeSet` `intersection`/`union` wrappers match slice-based
        // `intersection_core`/`union_core` across all enforcement/block combinations.
        let s_a: &[u8] = &[0, 1];
        let s_b: &[u8] = &[1, 2];
        for enf_a in [false, true] {
            for enf_b in [false, true] {
                for block in [None, Some(0), Some(1), Some(2)] {
                    let slice_in = [
                        Contribution {
                            key: key(0, 0, "a"),
                            context: SettingContext::Device,
                            enforced: enf_a,
                            value: s_a,
                        },
                        Contribution {
                            key: key(1, 0, "b"),
                            context: SettingContext::Device,
                            enforced: enf_b,
                            value: s_b,
                        },
                    ];
                    let set_in = [
                        Contribution {
                            key: key(0, 0, "a"),
                            context: SettingContext::Device,
                            enforced: enf_a,
                            value: BTreeSet::from([0_u8, 1]),
                        },
                        Contribution {
                            key: key(1, 0, "b"),
                            context: SettingContext::Device,
                            enforced: enf_b,
                            value: BTreeSet::from([1_u8, 2]),
                        },
                    ];
                    let ic = intersection_core(&slice_in, SettingContext::Device, block);
                    let ib = intersection(&set_in, SettingContext::Device, block);
                    assert_eq!(
                        ic.map(|o| (o.effective, o.winning_keys, o.eliminated)),
                        ib.map(|o| (
                            o.effective.into_iter().collect::<Vec<_>>(),
                            o.winning_keys,
                            o.eliminated
                        ))
                    );
                    let uc = union_core(&slice_in, SettingContext::Device, block);
                    let ub = union(&set_in, SettingContext::Device, block);
                    assert_eq!(
                        uc.map(|o| (o.effective, o.winning_keys, o.eliminated)),
                        ub.map(|o| (
                            o.effective.into_iter().collect::<Vec<_>>(),
                            o.winning_keys,
                            o.eliminated
                        ))
                    );
                }
            }
        }

        // MostRestrictive: deeper enforced stricter rank still tightens a shallow enforced rank.
        let Ok(chain) = PartialOrder::new(&[0b011, 0b010]) else {
            return;
        };
        let mr_root = Contribution {
            key: key(0, 1, "root-enf-loose"),
            context: SettingContext::Device,
            enforced: true,
            value: 1_u8,
        };
        let mr_child = Contribution {
            key: key(1, 1, "child-enf-strict"),
            context: SettingContext::Device,
            enforced: true,
            value: 0_u8,
        };
        assert_eq!(
            most_restrictive(&[mr_root, mr_child], SettingContext::Device, None, &chain),
            Ok(MergeOutcome {
                effective: 0,
                winning_keys: vec![key(1, 1, "child-enf-strict")],
                eliminated: vec![EliminatedContribution {
                    key: key(0, 1, "root-enf-loose"),
                    enforced: true,
                    reason: EliminationReason::SupersededByMoreRestrictive,
                }],
            })
        );
    }
}

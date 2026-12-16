//! Differential oracle tests comparing `munio_kernel::merge` against an independent naive
//! specification across all six merge operators, permutations, inheritance boundaries, partial
//! orders, and device-vs-user entitlement arbitration.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use munio_kernel::merge::{
    Contribution, EffectDecision, ExclusiveRootContribution, MergeError, PartialOrder,
    PrecedenceKey, SettingContext, deny_overrides, evaluate_entitlement_with_device_restriction,
    first_root_exclusive, intersection, most_restrictive, ordered_last_writer, union,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// Deterministic splitmix64 PRNG so randomized differential sweeps are 100% reproducible.
struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        usize::try_from(self.next_u64() % u64::try_from(bound).unwrap_or(1)).unwrap_or(0)
    }
}

/// Generate all permutations of `items` (bounded to small lengths `<= 5`).
fn all_permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
    if items.len() <= 1 {
        return vec![items.to_vec()];
    }
    let mut out = Vec::new();
    for idx in 0..items.len() {
        let mut rest = Vec::with_capacity(items.len() - 1);
        rest.extend_from_slice(&items[..idx]);
        rest.extend_from_slice(&items[idx + 1..]);
        for mut tail in all_permutations(&rest) {
            let mut perm = Vec::with_capacity(items.len());
            perm.push(items[idx].clone());
            perm.append(&mut tail);
            out.push(perm);
        }
    }
    out
}

/// Independent reference specification for inheritance filtering.
fn oracle_filter<K: Ord + Clone, V: Clone>(
    contributions: &[Contribution<K, V>],
    expected_context: SettingContext,
    block_depth: Option<u32>,
    allow_deeper_enforced: bool,
) -> Result<Vec<Contribution<K, V>>, MergeError> {
    if contributions.is_empty() {
        return Err(MergeError::EmptyContributions);
    }
    for c in contributions {
        if c.context != expected_context {
            return Err(MergeError::ContextMismatch {
                expected: expected_context,
                found: c.context,
            });
        }
    }
    let mut sorted = contributions.to_vec();
    sorted.sort_by(|a, b| a.key.cmp(&b.key));
    for pair in sorted.windows(2) {
        if pair[0].key == pair[1].key {
            return Err(MergeError::DuplicatePrecedence);
        }
    }
    let after_block: Vec<Contribution<K, V>> = sorted
        .into_iter()
        .filter(|c| !matches!(block_depth, Some(depth) if !c.enforced && c.key.scope_depth < depth))
        .collect();
    if after_block.is_empty() {
        return Err(MergeError::EmptyContributions);
    }
    let min_enforced_depth = after_block
        .iter()
        .filter(|c| c.enforced)
        .map(|c| c.key.scope_depth)
        .min();
    let active: Vec<Contribution<K, V>> = match min_enforced_depth {
        Some(enforced_depth) => after_block
            .into_iter()
            .filter(|c| {
                if allow_deeper_enforced {
                    c.enforced || c.key.scope_depth < enforced_depth
                } else {
                    c.key.scope_depth < enforced_depth
                        || (c.enforced && c.key.scope_depth == enforced_depth)
                }
            })
            .collect(),
        None => after_block,
    };
    if active.is_empty() {
        return Err(MergeError::EmptyContributions);
    }
    Ok(active)
}

#[test]
fn differential_ordered_last_writer_matches_oracle_and_is_permutation_invariant() -> TestResult {
    let mut rng = SplitMix64::new(0x0102_0304_0506_0708);
    for case in 0..240_u32 {
        let len = 1 + rng.next_usize(4);
        let mut contribs = Vec::with_capacity(len);
        for i in 0..len {
            let depth = u32::try_from(rng.next_usize(4))?;
            let link_order = i64::try_from(rng.next_usize(3))? - 1;
            let enforced = rng.next_usize(4) == 0;
            let value = u16::try_from(rng.next_usize(4))?;
            contribs.push(Contribution {
                key: PrecedenceKey {
                    scope_depth: depth,
                    link_order,
                    assignment_id: format!("a-{case}-{i}"),
                },
                context: SettingContext::Device,
                enforced,
                value,
            });
        }
        let block_depth = match rng.next_usize(5) {
            0 => None,
            d => Some(u32::try_from(d - 1)?),
        };

        let expected = oracle_filter(&contribs, SettingContext::Device, block_depth, false)
            .and_then(|active| {
                let enforced: Vec<&Contribution<String, u16>> =
                    active.iter().filter(|c| c.enforced).collect();
                if let Some((first, rest)) = enforced.split_first() {
                    if rest.iter().all(|c| c.value == first.value) {
                        Ok(first.value)
                    } else {
                        Err(MergeError::EnforcedConflict)
                    }
                } else {
                    active
                        .last()
                        .map(|c| c.value)
                        .ok_or(MergeError::EmptyContributions)
                }
            });

        let canonical_outcome = ordered_last_writer(&contribs, SettingContext::Device, block_depth);
        assert_eq!(
            canonical_outcome
                .as_ref()
                .map(|o| o.effective)
                .map_err(Clone::clone),
            expected,
            "case {case} diverged from ordered_last_writer oracle"
        );

        for perm in all_permutations(&contribs) {
            let perm_outcome = ordered_last_writer(&perm, SettingContext::Device, block_depth);
            assert_eq!(
                perm_outcome, canonical_outcome,
                "case {case} broke permutation invariance"
            );
        }
    }
    Ok(())
}

#[test]
fn differential_deny_overrides_monotone_and_device_dominates_user() -> TestResult {
    let mut rng = SplitMix64::new(0x1122_3344_5566_7788);
    for case in 0..200_u32 {
        let len = 1 + rng.next_usize(4);
        let mut contribs = Vec::with_capacity(len);
        for i in 0..len {
            let depth = u32::try_from(rng.next_usize(4))?;
            let link_order = i64::try_from(rng.next_usize(3))?;
            let enforced = rng.next_usize(5) == 0;
            let value = if rng.next_usize(3) == 0 {
                EffectDecision::Deny
            } else {
                EffectDecision::Allow
            };
            contribs.push(Contribution {
                key: PrecedenceKey {
                    scope_depth: depth,
                    link_order,
                    assignment_id: format!("u-{case}-{i}"),
                },
                context: SettingContext::User,
                enforced,
                value,
            });
        }
        let block_depth = match rng.next_usize(5) {
            0 => None,
            d => Some(u32::try_from(d - 1)?),
        };

        let oracle_eff =
            oracle_filter(&contribs, SettingContext::User, block_depth, true).map(|active| {
                if active.iter().any(|c| c.value == EffectDecision::Deny) {
                    EffectDecision::Deny
                } else {
                    EffectDecision::Allow
                }
            });
        let actual = deny_overrides(&contribs, SettingContext::User, block_depth);
        assert_eq!(
            actual.as_ref().map(|o| o.effective).map_err(Clone::clone),
            oracle_eff
        );

        // Permutation invariance.
        for perm in all_permutations(&contribs) {
            assert_eq!(
                deny_overrides(&perm, SettingContext::User, block_depth),
                actual
            );
        }

        // Monotonicity: adding an enforced Deny never flips Deny -> Allow, and forces Deny.
        let mut with_deny = contribs.clone();
        with_deny.push(Contribution {
            key: PrecedenceKey {
                scope_depth: 0,
                link_order: 99,
                assignment_id: format!("deny-{case}"),
            },
            context: SettingContext::User,
            enforced: true,
            value: EffectDecision::Deny,
        });
        let deny_outcome = deny_overrides(&with_deny, SettingContext::User, block_depth)?;
        assert_eq!(deny_outcome.effective, EffectDecision::Deny);

        // Monotonicity (fixed enforced set): adding a non-enforced Deny at any depth `0..=3`
        // never downgrades Deny -> Allow; whenever the added non-enforced Deny is active (neither
        // blocked by `block_depth` nor dominated by an enforced contribution at `<= added_depth`),
        // it strictly yields `Deny`; otherwise it leaves the base effective decision unchanged.
        let min_enforced_depth = contribs
            .iter()
            .filter(|c| c.enforced)
            .map(|c| c.key.scope_depth)
            .min();
        for added_depth in 0..=3_u32 {
            let mut with_non_enf_deny = contribs.clone();
            with_non_enf_deny.push(Contribution {
                key: PrecedenceKey {
                    scope_depth: added_depth,
                    link_order: 98,
                    assignment_id: format!("non-enf-deny-{case}-{added_depth}"),
                },
                context: SettingContext::User,
                enforced: false,
                value: EffectDecision::Deny,
            });
            let after_non_enf =
                deny_overrides(&with_non_enf_deny, SettingContext::User, block_depth);
            let is_blocked = matches!(block_depth, Some(bd) if added_depth < bd);
            let is_enforced_dominated = matches!(min_enforced_depth, Some(ed) if added_depth >= ed);
            if !is_blocked && !is_enforced_dominated {
                let outcome = after_non_enf.as_ref().map_err(|err| err.to_string())?;
                assert_eq!(outcome.effective, EffectDecision::Deny);
            } else {
                assert_eq!(
                    after_non_enf
                        .as_ref()
                        .map(|o| o.effective)
                        .map_err(Clone::clone),
                    actual.as_ref().map(|o| o.effective).map_err(Clone::clone),
                    "inactive non-enforced Deny at depth {added_depth} altered effective decision"
                );
            }
            if matches!(
                actual.as_ref().map(|o| o.effective),
                Ok(EffectDecision::Deny)
            ) {
                let outcome = after_non_enf?;
                assert_eq!(outcome.effective, EffectDecision::Deny);
            }
        }

        // Device restriction dominance over user entitlements.
        let dev_denied = evaluate_entitlement_with_device_restriction(
            EffectDecision::Deny,
            &contribs,
            block_depth,
        );
        let dev_allowed = evaluate_entitlement_with_device_restriction(
            EffectDecision::Allow,
            &contribs,
            block_depth,
        );
        match oracle_eff {
            Ok(user_eff) => {
                assert_eq!(dev_denied, Ok(EffectDecision::Deny));
                assert_eq!(dev_allowed, Ok(user_eff));
            }
            Err(MergeError::EmptyContributions) => {
                assert_eq!(dev_denied, Ok(EffectDecision::Deny));
                assert_eq!(dev_allowed, Err(MergeError::EmptyContributions));
            }
            Err(err) => {
                assert_eq!(dev_denied, Err(err.clone()));
                assert_eq!(dev_allowed, Err(err));
            }
        }
    }
    Ok(())
}

/// Independent expected-result checks (not routed through `oracle_filter`) pinning exact
/// same-depth peer and cross-depth enforcement semantics for `deny_overrides`.
#[test]
fn deny_overrides_explicit_same_depth_enforced_allow_vs_non_enforced_deny() -> TestResult {
    let same_depth_enforced_allow = Contribution {
        key: PrecedenceKey {
            scope_depth: 2,
            link_order: 0,
            assignment_id: "peer-enforced-allow".to_owned(),
        },
        context: SettingContext::User,
        enforced: true,
        value: EffectDecision::Allow,
    };
    let same_depth_non_enforced_deny = Contribution {
        key: PrecedenceKey {
            scope_depth: 2,
            link_order: 1,
            assignment_id: "peer-non-enforced-deny".to_owned(),
        },
        context: SettingContext::User,
        enforced: false,
        value: EffectDecision::Deny,
    };
    let same_depth_enforced_deny = Contribution {
        key: PrecedenceKey {
            scope_depth: 2,
            link_order: 2,
            assignment_id: "peer-enforced-deny".to_owned(),
        },
        context: SettingContext::User,
        enforced: true,
        value: EffectDecision::Deny,
    };
    let ancestor_non_enforced_deny = Contribution {
        key: PrecedenceKey {
            scope_depth: 1,
            link_order: 0,
            assignment_id: "ancestor-non-enforced-deny".to_owned(),
        },
        context: SettingContext::User,
        enforced: false,
        value: EffectDecision::Deny,
    };

    // Same-depth enforced Allow eliminates a same-depth non-enforced Deny in either order.
    let pair = [
        same_depth_enforced_allow.clone(),
        same_depth_non_enforced_deny.clone(),
    ];
    for perm in all_permutations(&pair) {
        let outcome = deny_overrides(&perm, SettingContext::User, None)?;
        assert_eq!(outcome.effective, EffectDecision::Allow);
        assert_eq!(
            outcome.winning_keys,
            vec![same_depth_enforced_allow.key.clone()]
        );
        assert_eq!(outcome.eliminated.len(), 1);
    }

    // Same-depth enforced Deny still overrides same-depth enforced Allow in either order.
    let enforced_pair = [
        same_depth_enforced_allow.clone(),
        same_depth_enforced_deny.clone(),
    ];
    for perm in all_permutations(&enforced_pair) {
        let outcome = deny_overrides(&perm, SettingContext::User, None)?;
        assert_eq!(outcome.effective, EffectDecision::Deny);
        assert_eq!(
            outcome.winning_keys,
            vec![same_depth_enforced_deny.key.clone()]
        );
    }

    // Strict ancestor non-enforced Deny (depth 1 < min_enforced_depth 2) survives when unblocked
    // and overrides the deeper enforced Allow.
    let cross_depth = [
        ancestor_non_enforced_deny.clone(),
        same_depth_enforced_allow.clone(),
    ];
    for perm in all_permutations(&cross_depth) {
        let unblocked = deny_overrides(&perm, SettingContext::User, None)?;
        assert_eq!(unblocked.effective, EffectDecision::Deny);
        assert_eq!(
            unblocked.winning_keys,
            vec![ancestor_non_enforced_deny.key.clone()]
        );

        // Blocking inheritance at depth 2 eliminates the depth-1 non-enforced Deny, leaving Allow.
        let blocked = deny_overrides(&perm, SettingContext::User, Some(2))?;
        assert_eq!(blocked.effective, EffectDecision::Allow);
        assert_eq!(
            blocked.winning_keys,
            vec![same_depth_enforced_allow.key.clone()]
        );
    }

    Ok(())
}

#[test]
fn differential_intersection_and_union_match_set_algebra() -> TestResult {
    let mut rng = SplitMix64::new(0xAAAA_BBBB_CCCC_DDDD);
    for case in 0..160_u32 {
        let len = 1 + rng.next_usize(4);
        let mut contribs = Vec::with_capacity(len);
        for i in 0..len {
            let depth = u32::try_from(rng.next_usize(4))?;
            let enforced = rng.next_usize(5) == 0;
            let mut set = BTreeSet::new();
            for elem in 0..8_u8 {
                if rng.next_usize(2) == 0 {
                    set.insert(elem);
                }
            }
            contribs.push(Contribution {
                key: PrecedenceKey {
                    scope_depth: depth,
                    link_order: i64::try_from(i)?,
                    assignment_id: format!("s-{case}-{i}"),
                },
                context: SettingContext::Device,
                enforced,
                value: set,
            });
        }
        let block_depth = match rng.next_usize(5) {
            0 => None,
            d => Some(u32::try_from(d - 1)?),
        };

        let oracle_inter_active =
            oracle_filter(&contribs, SettingContext::Device, block_depth, true);
        let oracle_union_active =
            oracle_filter(&contribs, SettingContext::Device, block_depth, false);
        let actual_inter = intersection(&contribs, SettingContext::Device, block_depth);
        let actual_union = union(&contribs, SettingContext::Device, block_depth);

        match (oracle_inter_active, oracle_union_active) {
            (Ok(active_inter), Ok(active_union)) => {
                let mut ref_inter = BTreeSet::new();
                let mut ref_union = BTreeSet::new();
                for elem in 0..8_u8 {
                    if active_inter.iter().all(|c| c.value.contains(&elem)) {
                        ref_inter.insert(elem);
                    }
                    if active_union.iter().any(|c| c.value.contains(&elem)) {
                        ref_union.insert(elem);
                    }
                }
                let inter_out = actual_inter?;
                let union_out = actual_union?;
                assert_eq!(inter_out.effective, ref_inter);
                assert_eq!(union_out.effective, ref_union);
                for c in &active_inter {
                    assert!(inter_out.effective.is_subset(&c.value));
                }
                for c in &active_union {
                    assert!(c.value.is_subset(&union_out.effective));
                }
                for perm in all_permutations(&contribs) {
                    assert_eq!(
                        intersection(&perm, SettingContext::Device, block_depth)?,
                        inter_out
                    );
                    assert_eq!(
                        union(&perm, SettingContext::Device, block_depth)?,
                        union_out
                    );
                }
            }
            (Err(err_i), Err(err_u)) => {
                assert_eq!(actual_inter, Err(err_i));
                assert_eq!(actual_union, Err(err_u));
            }
            _ => return Err("intersection and union filtering error states diverged".into()),
        }
    }
    Ok(())
}

#[test]
fn differential_first_root_exclusive_matches_oracle_across_permutations() -> TestResult {
    let mut rng = SplitMix64::new(0xDEAD_BEEF_1234_5678);
    for case in 0..160_u32 {
        let len = 1 + rng.next_usize(4);
        let mut contribs = Vec::with_capacity(len);
        let mut wrapped = Vec::with_capacity(len);
        for i in 0..len {
            let depth = u32::try_from(rng.next_usize(3))?;
            let enforced = rng.next_usize(5) == 0;
            let root = format!("root-{}", rng.next_usize(2));
            let val = u8::try_from(rng.next_usize(2))?;
            let key = PrecedenceKey {
                scope_depth: depth,
                link_order: i64::try_from(i)?,
                assignment_id: format!("r-{case}-{i}"),
            };
            contribs.push(ExclusiveRootContribution {
                key: key.clone(),
                context: SettingContext::Device,
                enforced,
                root_owner: root.clone(),
                value: val,
            });
            wrapped.push(Contribution {
                key,
                context: SettingContext::Device,
                enforced,
                value: (root, val),
            });
        }
        let block_depth = match rng.next_usize(4) {
            0 => None,
            d => Some(u32::try_from(d - 1)?),
        };

        let expected = oracle_filter(&wrapped, SettingContext::Device, block_depth, false)
            .and_then(|active| {
                let (ref first_root, first_val) = active[0].value;
                for c in active.iter().skip(1) {
                    if &c.value.0 != first_root {
                        return Err(MergeError::CompetingExclusiveRoot);
                    }
                    if c.value.1 != first_val {
                        return Err(MergeError::ConflictingRootValue);
                    }
                }
                Ok((first_root.clone(), first_val))
            });

        let canonical = first_root_exclusive(&contribs, SettingContext::Device, block_depth);
        assert_eq!(
            canonical
                .as_ref()
                .map(|o| (o.root_owner.clone(), o.effective))
                .map_err(Clone::clone),
            expected
        );
        for perm in all_permutations(&contribs) {
            assert_eq!(
                first_root_exclusive(&perm, SettingContext::Device, block_depth),
                canonical
            );
        }
    }
    Ok(())
}

#[test]
fn differential_most_restrictive_across_all_poset_shapes() -> TestResult {
    // Diamond poset: 0 <= 1, 0 <= 2, 1 <= 3, 2 <= 3 (1 and 2 incomparable).
    let diamond = PartialOrder::new(&[0b1111, 0b1010, 0b1100, 0b1000])?;
    // Two disjoint chains: {0 <= 1} and {2 <= 3}.
    let disjoint = PartialOrder::new(&[0b0011, 0b0010, 0b1100, 0b1000])?;
    // Total chain: 0 <= 1 <= 2 <= 3.
    let chain = PartialOrder::new(&[0b1111, 0b1110, 0b1100, 0b1000])?;

    let mut rng = SplitMix64::new(0x5555_6666_7777_8888);
    for order in [&diamond, &disjoint, &chain] {
        for case in 0..120_u32 {
            let len = 1 + rng.next_usize(4);
            let mut contribs = Vec::with_capacity(len);
            for i in 0..len {
                let depth = u32::try_from(rng.next_usize(3))?;
                let enforced = rng.next_usize(5) == 0;
                let value = u8::try_from(rng.next_usize(4))?;
                contribs.push(Contribution {
                    key: PrecedenceKey {
                        scope_depth: depth,
                        link_order: i64::try_from(i)?,
                        assignment_id: format!("m-{case}-{i}"),
                    },
                    context: SettingContext::Device,
                    enforced,
                    value,
                });
            }
            let block_depth = match rng.next_usize(4) {
                0 => None,
                d => Some(u32::try_from(d - 1)?),
            };

            let expected = oracle_filter(&contribs, SettingContext::Device, block_depth, true)
                .and_then(|active| {
                    let mut mins = BTreeSet::new();
                    for cand in &active {
                        if active
                            .iter()
                            .all(|other| order.is_le(cand.value, other.value))
                        {
                            mins.insert(cand.value);
                        }
                    }
                    if mins.len() == 1 {
                        mins.into_iter()
                            .next()
                            .ok_or(MergeError::IncomparableValues)
                    } else {
                        Err(MergeError::IncomparableValues)
                    }
                });

            let canonical = most_restrictive(&contribs, SettingContext::Device, block_depth, order);
            assert_eq!(
                canonical
                    .as_ref()
                    .map(|o| o.effective)
                    .map_err(Clone::clone),
                expected
            );
            for perm in all_permutations(&contribs) {
                assert_eq!(
                    most_restrictive(&perm, SettingContext::Device, block_depth, order),
                    canonical
                );
            }
        }
    }
    Ok(())
}

#[test]
fn differential_duplicate_precedence_rejected_across_all_operators_and_permutations() -> TestResult
{
    let dup_key = PrecedenceKey {
        scope_depth: 1,
        link_order: 0,
        assignment_id: "dup-assign".to_owned(),
    };
    let other_key = PrecedenceKey {
        scope_depth: 0,
        link_order: 0,
        assignment_id: "anc-assign".to_owned(),
    };

    let olw_inputs = vec![
        Contribution {
            key: other_key.clone(),
            context: SettingContext::Device,
            enforced: false,
            value: 1_u16,
        },
        Contribution {
            key: dup_key.clone(),
            context: SettingContext::Device,
            enforced: false,
            value: 2_u16,
        },
        Contribution {
            key: dup_key.clone(),
            context: SettingContext::Device,
            enforced: true,
            value: 3_u16,
        },
    ];
    for perm in all_permutations(&olw_inputs) {
        assert_eq!(
            oracle_filter(&perm, SettingContext::Device, None, false),
            Err(MergeError::DuplicatePrecedence)
        );
        assert_eq!(
            ordered_last_writer(&perm, SettingContext::Device, None),
            Err(MergeError::DuplicatePrecedence)
        );
    }

    let deny_inputs = vec![
        Contribution {
            key: dup_key.clone(),
            context: SettingContext::User,
            enforced: false,
            value: EffectDecision::Allow,
        },
        Contribution {
            key: dup_key.clone(),
            context: SettingContext::User,
            enforced: true,
            value: EffectDecision::Deny,
        },
    ];
    for perm in all_permutations(&deny_inputs) {
        assert_eq!(
            deny_overrides(&perm, SettingContext::User, None),
            Err(MergeError::DuplicatePrecedence)
        );
        assert_eq!(
            evaluate_entitlement_with_device_restriction(EffectDecision::Deny, &perm, None),
            Err(MergeError::DuplicatePrecedence)
        );
    }

    let set_inputs = vec![
        Contribution {
            key: dup_key.clone(),
            context: SettingContext::Device,
            enforced: false,
            value: BTreeSet::from([1_u8, 2_u8]),
        },
        Contribution {
            key: dup_key.clone(),
            context: SettingContext::Device,
            enforced: false,
            value: BTreeSet::from([2_u8, 3_u8]),
        },
    ];
    for perm in all_permutations(&set_inputs) {
        assert_eq!(
            intersection(&perm, SettingContext::Device, None),
            Err(MergeError::DuplicatePrecedence)
        );
        assert_eq!(
            union(&perm, SettingContext::Device, None),
            Err(MergeError::DuplicatePrecedence)
        );
    }

    let root_inputs = vec![
        ExclusiveRootContribution {
            key: dup_key.clone(),
            context: SettingContext::Device,
            enforced: false,
            root_owner: "root-a".to_owned(),
            value: 1_u8,
        },
        ExclusiveRootContribution {
            key: dup_key.clone(),
            context: SettingContext::Device,
            enforced: true,
            root_owner: "root-a".to_owned(),
            value: 1_u8,
        },
    ];
    for perm in all_permutations(&root_inputs) {
        assert_eq!(
            first_root_exclusive(&perm, SettingContext::Device, None),
            Err(MergeError::DuplicatePrecedence)
        );
    }

    let order = PartialOrder::new(&[0b11, 0b10])?;
    let rank_inputs = vec![
        Contribution {
            key: dup_key.clone(),
            context: SettingContext::Device,
            enforced: false,
            value: 0_u8,
        },
        Contribution {
            key: dup_key,
            context: SettingContext::Device,
            enforced: true,
            value: 1_u8,
        },
    ];
    for perm in all_permutations(&rank_inputs) {
        assert_eq!(
            most_restrictive(&perm, SettingContext::Device, None, &order),
            Err(MergeError::DuplicatePrecedence)
        );
    }
    Ok(())
}

#[test]
fn differential_enforced_descendant_cannot_weaken_non_enforced_ancestor() -> TestResult {
    let order = PartialOrder::new(&[0b1111, 0b1110, 0b1100, 0b1000])?;

    for desc_depth in 1..=3_u32 {
        let anc_key = PrecedenceKey {
            scope_depth: 0,
            link_order: 0,
            assignment_id: "anc".to_owned(),
        };
        let desc_key = PrecedenceKey {
            scope_depth: desc_depth,
            link_order: 0,
            assignment_id: "desc-enforced".to_owned(),
        };

        // 1. deny_overrides: non-enforced ancestor Deny beats enforced descendant Allow.
        let deny_pair = vec![
            Contribution {
                key: anc_key.clone(),
                context: SettingContext::Device,
                enforced: false,
                value: EffectDecision::Deny,
            },
            Contribution {
                key: desc_key.clone(),
                context: SettingContext::Device,
                enforced: true,
                value: EffectDecision::Allow,
            },
        ];
        for perm in all_permutations(&deny_pair) {
            assert_eq!(
                deny_overrides(&perm, SettingContext::Device, None)?.effective,
                EffectDecision::Deny
            );
            // When block_inheritance explicitly cuts off depth 0, descendant Allow takes effect.
            assert_eq!(
                deny_overrides(&perm, SettingContext::Device, Some(1))?.effective,
                EffectDecision::Allow
            );
        }

        // 2. intersection: enforced descendant superset cannot widen non-enforced ancestor set.
        let inter_pair = vec![
            Contribution {
                key: anc_key.clone(),
                context: SettingContext::Device,
                enforced: false,
                value: BTreeSet::from([1_u8]),
            },
            Contribution {
                key: desc_key.clone(),
                context: SettingContext::Device,
                enforced: true,
                value: BTreeSet::from([1_u8, 2_u8, 3_u8]),
            },
        ];
        for perm in all_permutations(&inter_pair) {
            assert_eq!(
                intersection(&perm, SettingContext::Device, None)?.effective,
                BTreeSet::from([1_u8])
            );
        }

        // 3. most_restrictive: enforced descendant permissive rank cannot weaken ancestor rank 0.
        let rank_pair = vec![
            Contribution {
                key: anc_key.clone(),
                context: SettingContext::Device,
                enforced: false,
                value: 0_u8,
            },
            Contribution {
                key: desc_key.clone(),
                context: SettingContext::Device,
                enforced: true,
                value: 3_u8,
            },
        ];
        for perm in all_permutations(&rank_pair) {
            assert_eq!(
                most_restrictive(&perm, SettingContext::Device, None, &order)?.effective,
                0_u8
            );
        }

        // 4. first_root_exclusive: enforced descendant competing root cannot hijack ancestor root.
        let root_pair = vec![
            ExclusiveRootContribution {
                key: anc_key,
                context: SettingContext::Device,
                enforced: false,
                root_owner: "anc-root".to_owned(),
                value: 1_u8,
            },
            ExclusiveRootContribution {
                key: desc_key,
                context: SettingContext::Device,
                enforced: true,
                root_owner: "desc-root".to_owned(),
                value: 2_u8,
            },
        ];
        for perm in all_permutations(&root_pair) {
            assert_eq!(
                first_root_exclusive(&perm, SettingContext::Device, None),
                Err(MergeError::CompetingExclusiveRoot)
            );
        }
    }
    Ok(())
}

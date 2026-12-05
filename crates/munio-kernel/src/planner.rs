//! Deterministic plan compilation and validation (pure, IO-free, hash-free).

use alloc::collections::BTreeSet;
use alloc::string::String;

use munio_contracts::ids::is_canonical_identifier;
use munio_contracts::plan::{
    ActionKind, CompiledPlan, PLAN_SCHEMA_VERSION, PlanCodecError, PlanSnapshot,
};

use crate::KernelError;

/// Compile and normalize an explicit [`PlanSnapshot`] into canonical MCJ-1 bytes.
///
/// Actions are sorted deterministically by `(priority, action_id)`. Non-canonical identifiers,
/// duplicate `action_id` values, reserved `extra_fields` keys, and conflicting `converge` actions
/// on the same target are rejected consistently with [`validate_plan_bytes`].
///
/// # Errors
///
/// Returns [`KernelError`] if schema version, field invariants, action invariants,
/// or MCJ-1 bounds fail.
pub fn compile_plan(mut snapshot: PlanSnapshot) -> Result<CompiledPlan, KernelError> {
    if snapshot.schema_version != PLAN_SCHEMA_VERSION {
        return Err(KernelError::UnsupportedSchemaVersion {
            found: snapshot.schema_version,
        });
    }
    if !is_canonical_identifier(&snapshot.plan_id) {
        return Err(KernelError::PlanCodec(PlanCodecError::InvalidField(
            "plan_id",
        )));
    }
    if snapshot.actions.is_empty() {
        return Err(KernelError::EmptyActionList);
    }

    {
        let mut seen_ids: BTreeSet<&str> = BTreeSet::new();
        let mut converge_targets: BTreeSet<&str> = BTreeSet::new();
        for action in &snapshot.actions {
            if !is_canonical_identifier(&action.action_id) {
                return Err(KernelError::PlanCodec(PlanCodecError::InvalidField(
                    "action_id",
                )));
            }
            if !is_canonical_identifier(&action.target) {
                return Err(KernelError::PlanCodec(PlanCodecError::InvalidField(
                    "target",
                )));
            }
            if !seen_ids.insert(action.action_id.as_str()) {
                return Err(KernelError::DuplicateActionId(action.action_id.clone()));
            }
            if action.kind == ActionKind::Converge
                && !converge_targets.insert(action.target.as_str())
            {
                return Err(KernelError::ConflictingConvergeTarget(
                    action.target.clone(),
                ));
            }
        }
    }

    snapshot.actions.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.action_id.cmp(&b.action_id))
    });

    let canonical_str = snapshot
        .to_json_value()
        .map_err(KernelError::PlanCodec)?
        .to_canonical_string()
        .map_err(KernelError::Mcj1)?;

    Ok(CompiledPlan {
        snapshot,
        canonical_bytes: String::into_bytes(canonical_str),
    })
}

/// Parse, validate, and compile raw JSON plan bytes into a [`CompiledPlan`].
///
/// # Errors
///
/// Returns [`KernelError`] on invalid UTF-8, MCJ-1 violations, or plan invariant failures.
pub fn validate_plan_bytes(raw: &[u8]) -> Result<CompiledPlan, KernelError> {
    let text = core::str::from_utf8(raw).map_err(|_| KernelError::InvalidUtf8)?;
    let snapshot = PlanSnapshot::from_json_str(text).map_err(KernelError::PlanCodec)?;
    compile_plan(snapshot)
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;

    use munio_contracts::ids::{TenantId, TenantIdError};
    use munio_contracts::mcj1::JsonValue;
    use munio_contracts::plan::PlanAction;

    use super::*;

    #[test]
    fn compiles_and_sorts_actions_deterministically_while_preserving_unknown_fields()
    -> Result<(), KernelError> {
        let raw = br#"{
            "schema_version": 1,
            "tenant_id": "0193a8b2-7c4d-7e01-8a9b-0123456789ab",
            "plan_id": "plan-sort",
            "x_meta": "preserved",
            "actions": [
                {"action_id": "b", "target": "svc:nginx", "kind": "observe", "priority": 20},
                {"action_id": "c", "target": "svc:sshd", "kind": "verify", "priority": 10},
                {"action_id": "a", "target": "svc:sshd", "kind": "converge", "priority": 10}
            ]
        }"#;
        let plan = validate_plan_bytes(raw)?;
        let ids: alloc::vec::Vec<&str> = plan
            .snapshot
            .actions
            .iter()
            .map(|a| a.action_id.as_str())
            .collect();
        assert_eq!(ids, alloc::vec!["a", "c", "b"]);
        let text =
            core::str::from_utf8(&plan.canonical_bytes).map_err(|_| KernelError::InvalidUtf8)?;
        assert!(text.contains(r#""x_meta":"preserved""#));
        assert_eq!(validate_plan_bytes(&plan.canonical_bytes), Ok(plan));
        Ok(())
    }

    #[test]
    fn rejects_invalid_schema_empty_actions_duplicate_ids_and_conflicting_converge() {
        let bad_ver = br#"{"schema_version":2,"tenant_id":"0193a8b2-7c4d-7e01-8a9b-0123456789ab","plan_id":"p","actions":[{"action_id":"a","target":"t","kind":"observe","priority":1}]}"#;
        assert_eq!(
            validate_plan_bytes(bad_ver),
            Err(KernelError::UnsupportedSchemaVersion { found: 2 })
        );

        let empty = br#"{"schema_version":1,"tenant_id":"0193a8b2-7c4d-7e01-8a9b-0123456789ab","plan_id":"p","actions":[]}"#;
        assert_eq!(
            validate_plan_bytes(empty),
            Err(KernelError::EmptyActionList)
        );

        let dup_id = br#"{"schema_version":1,"tenant_id":"0193a8b2-7c4d-7e01-8a9b-0123456789ab","plan_id":"p","actions":[{"action_id":"a","target":"t1","kind":"observe","priority":1},{"action_id":"a","target":"t2","kind":"observe","priority":2}]}"#;
        assert_eq!(
            validate_plan_bytes(dup_id),
            Err(KernelError::DuplicateActionId(String::from("a")))
        );

        let conflict = br#"{"schema_version":1,"tenant_id":"0193a8b2-7c4d-7e01-8a9b-0123456789ab","plan_id":"p","actions":[{"action_id":"a1","target":"pkg:curl","kind":"converge","priority":1},{"action_id":"a2","target":"pkg:curl","kind":"converge","priority":2}]}"#;
        assert_eq!(
            validate_plan_bytes(conflict),
            Err(KernelError::ConflictingConvergeTarget(String::from(
                "pkg:curl"
            )))
        );

        // Non-canonical action_id and target variants (whitespace, uppercase) are refused.
        for bad_target in [
            br#"{"schema_version":1,"tenant_id":"0193a8b2-7c4d-7e01-8a9b-0123456789ab","plan_id":"p","actions":[{"action_id":"a1","target":"pkg:curl ","kind":"converge","priority":1}]}"#.as_slice(),
            br#"{"schema_version":1,"tenant_id":"0193a8b2-7c4d-7e01-8a9b-0123456789ab","plan_id":"p","actions":[{"action_id":"a1","target":"PKG:CURL","kind":"converge","priority":1}]}"#.as_slice(),
        ] {
            assert_eq!(
                validate_plan_bytes(bad_target),
                Err(KernelError::PlanCodec(PlanCodecError::InvalidField(
                    "target"
                )))
            );
        }

        let bad_action_id = br#"{"schema_version":1,"tenant_id":"0193a8b2-7c4d-7e01-8a9b-0123456789ab","plan_id":"p","actions":[{"action_id":"a ","target":"pkg:curl","kind":"observe","priority":1}]}"#;
        assert_eq!(
            validate_plan_bytes(bad_action_id),
            Err(KernelError::PlanCodec(PlanCodecError::InvalidField(
                "action_id"
            )))
        );

        assert_eq!(
            validate_plan_bytes(&[0xFF, 0xFE]),
            Err(KernelError::InvalidUtf8)
        );
    }

    #[test]
    fn typed_compile_plan_rejects_non_canonical_fields_and_reserved_extra_keys()
    -> Result<(), TenantIdError> {
        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let valid_action = PlanAction {
            action_id: String::from("a1"),
            target: String::from("pkg:curl"),
            kind: ActionKind::Observe,
            priority: 1,
            extra_fields: BTreeMap::new(),
        };

        let blank_plan_id = PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            tenant_id: tenant.clone(),
            plan_id: String::from("   "),
            actions: alloc::vec![valid_action.clone()],
            extra_fields: BTreeMap::new(),
        };
        assert_eq!(
            compile_plan(blank_plan_id),
            Err(KernelError::PlanCodec(PlanCodecError::InvalidField(
                "plan_id"
            )))
        );

        let non_canonical_action_id = PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            tenant_id: tenant.clone(),
            plan_id: String::from("plan-valid"),
            actions: alloc::vec![PlanAction {
                action_id: String::from("A1"),
                ..valid_action.clone()
            }],
            extra_fields: BTreeMap::new(),
        };
        assert_eq!(
            compile_plan(non_canonical_action_id),
            Err(KernelError::PlanCodec(PlanCodecError::InvalidField(
                "action_id"
            )))
        );

        let non_canonical_target = PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            tenant_id: tenant.clone(),
            plan_id: String::from("plan-valid"),
            actions: alloc::vec![PlanAction {
                target: String::from("pkg:curl "),
                ..valid_action.clone()
            }],
            extra_fields: BTreeMap::new(),
        };
        assert_eq!(
            compile_plan(non_canonical_target),
            Err(KernelError::PlanCodec(PlanCodecError::InvalidField(
                "target"
            )))
        );

        let mut reserved_extra = BTreeMap::new();
        reserved_extra.insert(
            String::from("tenant_id"),
            JsonValue::String(String::from("spoof")),
        );
        let reserved_plan = PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            tenant_id: tenant.clone(),
            plan_id: String::from("plan-valid"),
            actions: alloc::vec![valid_action.clone()],
            extra_fields: reserved_extra,
        };
        assert_eq!(
            compile_plan(reserved_plan),
            Err(KernelError::PlanCodec(PlanCodecError::ReservedExtraField(
                "tenant_id"
            )))
        );

        let valid_snapshot = PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            tenant_id: tenant.clone(),
            plan_id: String::from("plan-valid"),
            actions: alloc::vec![valid_action.clone()],
            extra_fields: BTreeMap::new(),
        };
        let compiled = compile_plan(valid_snapshot);
        assert!(compiled.is_ok());
        if let Ok(plan) = compiled {
            assert_eq!(validate_plan_bytes(&plan.canonical_bytes), Ok(plan));
        }

        // Typed-plan budget parity: compile_plan and validate_plan_bytes must agree on exact
        // MCJ1_MAX_NODES and MCJ1_MAX_STRING_BYTES limits and reject over-budget snapshots.
        let base_snapshot = PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            tenant_id: tenant.clone(),
            plan_id: String::from("plan-budget"),
            actions: alloc::vec![valid_action.clone()],
            extra_fields: BTreeMap::new(),
        };
        let base_compiled = compile_plan(base_snapshot.clone());
        assert!(base_compiled.is_ok());
        // Count baseline nodes (root object + 4 fields + actions[0] object + 4 action fields = 10)
        // plus 1 extra array value => fill up to exact MCJ1_MAX_NODES.
        let baseline_nodes = 10usize;
        let max_items = munio_contracts::mcj1::MCJ1_MAX_NODES - baseline_nodes - 1;
        let mut exact_nodes_extra = BTreeMap::new();
        exact_nodes_extra.insert(
            String::from("x_nodes"),
            JsonValue::Array(alloc::vec![JsonValue::Int(0); max_items]),
        );
        let exact_nodes_plan = PlanSnapshot {
            extra_fields: exact_nodes_extra,
            ..base_snapshot.clone()
        };
        let exact_nodes_compiled = compile_plan(exact_nodes_plan);
        assert!(exact_nodes_compiled.is_ok());
        if let Ok(plan) = exact_nodes_compiled {
            assert_eq!(validate_plan_bytes(&plan.canonical_bytes), Ok(plan));
        }

        let mut over_nodes_extra = BTreeMap::new();
        over_nodes_extra.insert(
            String::from("x_nodes"),
            JsonValue::Array(alloc::vec![JsonValue::Int(0); max_items + 1]),
        );
        let over_nodes_plan = PlanSnapshot {
            extra_fields: over_nodes_extra,
            ..base_snapshot.clone()
        };
        assert_eq!(
            compile_plan(over_nodes_plan),
            Err(KernelError::Mcj1(
                munio_contracts::mcj1::Mcj1Error::LimitExceeded { limit: "max_nodes" }
            ))
        );

        // Compute exact baseline string bytes across all keys and values of base_snapshot + key "x_pad".
        let baseline_str_bytes: usize = "schema_version".len()
            + "tenant_id".len()
            + tenant.as_str().len()
            + "plan_id".len()
            + "plan-budget".len()
            + "actions".len()
            + "action_id".len()
            + valid_action.action_id.len()
            + "target".len()
            + valid_action.target.len()
            + "kind".len()
            + valid_action.kind.as_str().len()
            + "priority".len()
            + "x_pad".len();
        let exact_pad_len = munio_contracts::mcj1::MCJ1_MAX_STRING_BYTES - baseline_str_bytes;

        let mut exact_str_extra = BTreeMap::new();
        exact_str_extra.insert(
            String::from("x_pad"),
            JsonValue::String("p".repeat(exact_pad_len)),
        );
        let exact_str_plan = PlanSnapshot {
            extra_fields: exact_str_extra,
            ..base_snapshot.clone()
        };
        let exact_str_compiled = compile_plan(exact_str_plan);
        assert!(exact_str_compiled.is_ok());
        if let Ok(plan) = exact_str_compiled {
            assert_eq!(validate_plan_bytes(&plan.canonical_bytes), Ok(plan));
        }

        let mut over_str_extra = BTreeMap::new();
        over_str_extra.insert(
            String::from("x_pad"),
            JsonValue::String("p".repeat(exact_pad_len + 1)),
        );
        let over_str_plan = PlanSnapshot {
            extra_fields: over_str_extra,
            ..base_snapshot
        };
        assert_eq!(
            compile_plan(over_str_plan),
            Err(KernelError::Mcj1(
                munio_contracts::mcj1::Mcj1Error::LimitExceeded {
                    limit: "max_string_bytes"
                }
            ))
        );
        Ok(())
    }
}

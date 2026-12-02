//! Deterministic plan compilation and validation (pure, IO-free, hash-free).

use alloc::collections::BTreeSet;
use alloc::string::String;

use munio_contracts::plan::{ActionKind, CompiledPlan, PLAN_SCHEMA_VERSION, PlanSnapshot};

use crate::KernelError;

/// Compile and normalize an explicit [`PlanSnapshot`] into canonical MCJ-1 bytes.
///
/// Actions are sorted deterministically by `(priority, action_id)`. Duplicate `action_id`
/// values and conflicting `converge` actions on the same target are rejected.
///
/// # Errors
///
/// Returns [`KernelError`] if schema version, action invariants, or MCJ-1 bounds fail.
pub fn compile_plan(snapshot: &PlanSnapshot) -> Result<CompiledPlan, KernelError> {
    if snapshot.schema_version != PLAN_SCHEMA_VERSION {
        return Err(KernelError::UnsupportedSchemaVersion {
            found: snapshot.schema_version,
        });
    }
    if snapshot.actions.is_empty() {
        return Err(KernelError::EmptyActionList);
    }

    let mut seen_ids: BTreeSet<&str> = BTreeSet::new();
    let mut converge_targets: BTreeSet<&str> = BTreeSet::new();
    for action in &snapshot.actions {
        if !seen_ids.insert(action.action_id.as_str()) {
            return Err(KernelError::DuplicateActionId(action.action_id.clone()));
        }
        if action.kind == ActionKind::Converge && !converge_targets.insert(action.target.as_str()) {
            return Err(KernelError::ConflictingConvergeTarget(
                action.target.clone(),
            ));
        }
    }

    let mut normalized = snapshot.clone();
    normalized.actions.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.action_id.cmp(&b.action_id))
    });

    let canonical_str = normalized
        .to_json_value()
        .to_canonical_string()
        .map_err(KernelError::Mcj1)?;

    Ok(CompiledPlan {
        snapshot: normalized,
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
    compile_plan(&snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_and_sorts_actions_deterministically_while_preserving_unknown_fields() {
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
        let compiled = validate_plan_bytes(raw);
        assert!(compiled.is_ok());
        if let Ok(plan) = compiled {
            let ids: alloc::vec::Vec<&str> = plan
                .snapshot
                .actions
                .iter()
                .map(|a| a.action_id.as_str())
                .collect();
            assert_eq!(ids, alloc::vec!["a", "c", "b"]);
            let text = core::str::from_utf8(&plan.canonical_bytes).unwrap_or("");
            assert!(text.contains(r#""x_meta":"preserved""#));
        }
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

        assert_eq!(
            validate_plan_bytes(&[0xFF, 0xFE]),
            Err(KernelError::InvalidUtf8)
        );
    }
}

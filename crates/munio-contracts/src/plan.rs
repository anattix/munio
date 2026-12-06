//! Canonical Plan document models with lossless unknown-field preservation.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use crate::ids::{TenantId, is_canonical_identifier};
use crate::mcj1::{JsonValue, Mcj1Error};

/// Reserved top-level keys on a canonical [`PlanSnapshot`].
const RESERVED_PLAN_KEYS: [&str; 4] = ["schema_version", "tenant_id", "plan_id", "actions"];

/// Reserved keys on a canonical [`PlanAction`].
const RESERVED_ACTION_KEYS: [&str; 4] = ["action_id", "target", "kind", "priority"];

/// Supported canonical plan schema version.
pub const PLAN_SCHEMA_VERSION: i64 = 1;

/// Action operation kind within a canonical plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum ActionKind {
    /// Read-only observation action.
    Observe,
    /// State-mutating convergence action.
    Converge,
    /// Verification or compliance assertion.
    Verify,
}

impl ActionKind {
    /// Return the canonical lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Converge => "converge",
            Self::Verify => "verify",
        }
    }

    /// Parse from the canonical wire string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "observe" => Some(Self::Observe),
            "converge" => Some(Self::Converge),
            "verify" => Some(Self::Verify),
            _ => None,
        }
    }
}

/// Single deterministic action entry in a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanAction {
    /// Unique identifier within the plan.
    pub action_id: String,
    /// Target resource identifier.
    pub target: String,
    /// Operation kind.
    pub kind: ActionKind,
    /// Deterministic execution priority (lower runs first).
    pub priority: i64,
    /// Additional forward-compatible fields preserved losslessly.
    pub extra_fields: BTreeMap<String, JsonValue>,
}

/// Explicit snapshot input passed into the planning kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanSnapshot {
    /// Schema version (`PLAN_SCHEMA_VERSION`).
    pub schema_version: i64,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Unique plan identifier.
    pub plan_id: String,
    /// Ordered or unordered list of desired actions.
    pub actions: Vec<PlanAction>,
    /// Unknown top-level fields preserved losslessly for forward compatibility.
    pub extra_fields: BTreeMap<String, JsonValue>,
}

/// Output of the pure planning kernel: normalized plan plus canonical MCJ-1 bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledPlan {
    /// Normalized plan snapshot (actions deterministically ordered).
    pub snapshot: PlanSnapshot,
    /// Canonical MCJ-1 UTF-8 bytes ready for hashing by `munio-crypto`.
    pub canonical_bytes: Vec<u8>,
}

/// Error returned when converting between [`JsonValue`] and [`PlanSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PlanCodecError {
    /// Underlying MCJ-1 syntax or canonicalization failure.
    Mcj1(Mcj1Error),
    /// Root JSON value was not an object.
    ExpectedObject,
    /// Required field missing or of wrong type.
    InvalidField(&'static str),
    /// Tenant identifier did not match canonical UUID format.
    InvalidTenantId,
    /// Reserved canonical field name appeared inside `extra_fields`.
    ReservedExtraField(&'static str),
}

impl fmt::Display for PlanCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mcj1(err) => write!(f, "{err}"),
            Self::ExpectedObject => f.write_str("plan root must be a JSON object"),
            Self::InvalidField(name) => write!(f, "plan field `{name}` is missing or invalid"),
            Self::InvalidTenantId => {
                f.write_str("plan `tenant_id` must be a canonical lowercase UUID")
            }
            Self::ReservedExtraField(name) => {
                write!(
                    f,
                    "plan `extra_fields` must not contain reserved key `{name}`"
                )
            }
        }
    }
}

impl core::error::Error for PlanCodecError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Mcj1(err) => Some(err),
            Self::ExpectedObject
            | Self::InvalidField(_)
            | Self::InvalidTenantId
            | Self::ReservedExtraField(_) => None,
        }
    }
}

impl PlanAction {
    /// Convert this action into an MCJ-1 [`JsonValue`] preserving all unknown fields.
    ///
    /// # Errors
    ///
    /// Returns [`PlanCodecError::InvalidField`] if `action_id` or `target` is not a canonical
    /// identifier, or [`PlanCodecError::ReservedExtraField`] if `extra_fields` contains any
    /// reserved action key (`action_id`, `target`, `kind`, `priority`).
    pub fn to_json_value(&self) -> Result<JsonValue, PlanCodecError> {
        if !is_canonical_identifier(&self.action_id) {
            return Err(PlanCodecError::InvalidField("action_id"));
        }
        if !is_canonical_identifier(&self.target) {
            return Err(PlanCodecError::InvalidField("target"));
        }
        for reserved in RESERVED_ACTION_KEYS {
            if self.extra_fields.contains_key(reserved) {
                return Err(PlanCodecError::ReservedExtraField(reserved));
            }
        }
        let mut map = self.extra_fields.clone();
        map.insert(
            "action_id".to_string(),
            JsonValue::String(self.action_id.clone()),
        );
        map.insert("target".to_string(), JsonValue::String(self.target.clone()));
        map.insert(
            "kind".to_string(),
            JsonValue::String(self.kind.as_str().to_string()),
        );
        map.insert("priority".to_string(), JsonValue::Int(self.priority));
        Ok(JsonValue::Object(map))
    }

    /// Decode an action from an owned MCJ-1 [`JsonValue`] without cloning unknown fields.
    ///
    /// # Errors
    ///
    /// Returns [`PlanCodecError`] if required fields are missing or have invalid types.
    pub fn from_json_value(value: JsonValue) -> Result<Self, PlanCodecError> {
        let JsonValue::Object(mut map) = value else {
            return Err(PlanCodecError::InvalidField("actions[]"));
        };
        let action_id = match map.remove("action_id") {
            Some(JsonValue::String(s)) if is_canonical_identifier(&s) => s,
            _ => return Err(PlanCodecError::InvalidField("action_id")),
        };
        let target = match map.remove("target") {
            Some(JsonValue::String(s)) if is_canonical_identifier(&s) => s,
            _ => return Err(PlanCodecError::InvalidField("target")),
        };
        let kind = match map.remove("kind") {
            Some(JsonValue::String(s)) => {
                ActionKind::parse(&s).ok_or(PlanCodecError::InvalidField("kind"))?
            }
            _ => return Err(PlanCodecError::InvalidField("kind")),
        };
        let priority = match map.remove("priority") {
            Some(JsonValue::Int(n)) => n,
            _ => return Err(PlanCodecError::InvalidField("priority")),
        };
        Ok(Self {
            action_id,
            target,
            kind,
            priority,
            extra_fields: map,
        })
    }
}

impl PlanSnapshot {
    /// Convert this plan snapshot into an MCJ-1 [`JsonValue`] preserving all unknown fields.
    ///
    /// # Errors
    ///
    /// Returns [`PlanCodecError::InvalidField`] if `plan_id` or any action `action_id`/`target`
    /// is not a canonical identifier, or [`PlanCodecError::ReservedExtraField`] if top-level or
    /// action `extra_fields` contains any reserved schema key.
    pub fn to_json_value(&self) -> Result<JsonValue, PlanCodecError> {
        if !is_canonical_identifier(&self.plan_id) {
            return Err(PlanCodecError::InvalidField("plan_id"));
        }
        for reserved in RESERVED_PLAN_KEYS {
            if self.extra_fields.contains_key(reserved) {
                return Err(PlanCodecError::ReservedExtraField(reserved));
            }
        }
        let mut encoded_actions = Vec::with_capacity(self.actions.len());
        for action in &self.actions {
            encoded_actions.push(action.to_json_value()?);
        }
        let mut map = self.extra_fields.clone();
        map.insert(
            "schema_version".to_string(),
            JsonValue::Int(self.schema_version),
        );
        map.insert(
            "tenant_id".to_string(),
            JsonValue::String(self.tenant_id.as_str().to_string()),
        );
        map.insert(
            "plan_id".to_string(),
            JsonValue::String(self.plan_id.clone()),
        );
        map.insert("actions".to_string(), JsonValue::Array(encoded_actions));
        Ok(JsonValue::Object(map))
    }

    /// Decode a [`PlanSnapshot`] from MCJ-1 JSON text without cloning unknown fields.
    ///
    /// # Errors
    ///
    /// Returns [`PlanCodecError`] if parsing or required-field validation fails.
    pub fn from_json_str(raw: &str) -> Result<Self, PlanCodecError> {
        let value = crate::mcj1::parse(raw).map_err(PlanCodecError::Mcj1)?;
        let JsonValue::Object(mut map) = value else {
            return Err(PlanCodecError::ExpectedObject);
        };
        let schema_version = match map.remove("schema_version") {
            Some(JsonValue::Int(v)) => v,
            _ => return Err(PlanCodecError::InvalidField("schema_version")),
        };
        let tenant_id = match map.remove("tenant_id") {
            Some(JsonValue::String(s)) => {
                TenantId::parse(&s).map_err(|_| PlanCodecError::InvalidTenantId)?
            }
            _ => return Err(PlanCodecError::InvalidField("tenant_id")),
        };
        let plan_id = match map.remove("plan_id") {
            Some(JsonValue::String(s)) if is_canonical_identifier(&s) => s,
            _ => return Err(PlanCodecError::InvalidField("plan_id")),
        };
        let actions = match map.remove("actions") {
            Some(JsonValue::Array(items)) => {
                let mut decoded = Vec::with_capacity(items.len());
                for item in items {
                    decoded.push(PlanAction::from_json_value(item)?);
                }
                decoded
            }
            _ => return Err(PlanCodecError::InvalidField("actions")),
        };
        Ok(Self {
            schema_version,
            tenant_id,
            plan_id,
            actions,
            extra_fields: map,
        })
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;

    #[test]
    fn plan_snapshot_preserves_unknown_fields_losslessly() -> Result<(), PlanCodecError> {
        let raw = r#"{
            "schema_version": 1,
            "tenant_id": "0193a8b2-7c4d-7e01-8a9b-0123456789ab",
            "plan_id": "plan-001",
            "future_extension": {"enabled": true, "rank": 42},
            "actions": [
                {
                    "action_id": "act-1",
                    "target": "pkg:openssh",
                    "kind": "observe",
                    "priority": 10,
                    "x_custom": "keep-me"
                }
            ]
        }"#;
        let snap = PlanSnapshot::from_json_str(raw)?;
        assert!(snap.extra_fields.contains_key("future_extension"));
        assert!(snap.actions[0].extra_fields.contains_key("x_custom"));
        let canonical = snap
            .to_json_value()?
            .to_canonical_string()
            .map_err(PlanCodecError::Mcj1)?;
        assert!(canonical.contains(r#""future_extension":{"enabled":true,"rank":42}"#));
        assert!(canonical.contains(r#""x_custom":"keep-me""#));
        assert_eq!(PlanSnapshot::from_json_str(&canonical), Ok(snap));
        Ok(())
    }

    #[test]
    fn rejects_reserved_keys_in_plan_and_action_extra_fields() -> Result<(), PlanCodecError> {
        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")
            .map_err(|_| PlanCodecError::InvalidTenantId)?;
        let base_action = PlanAction {
            action_id: "act-1".to_string(),
            target: "pkg:curl".to_string(),
            kind: ActionKind::Observe,
            priority: 1,
            extra_fields: BTreeMap::new(),
        };

        for reserved in RESERVED_PLAN_KEYS {
            let mut extra = BTreeMap::new();
            extra.insert(reserved.to_string(), JsonValue::Bool(true));
            let snap = PlanSnapshot {
                schema_version: PLAN_SCHEMA_VERSION,
                tenant_id: tenant.clone(),
                plan_id: "plan-1".to_string(),
                actions: alloc::vec![base_action.clone()],
                extra_fields: extra,
            };
            let err = snap.to_json_value();
            assert_eq!(err, Err(PlanCodecError::ReservedExtraField(reserved)));
            assert!(format!("{}", PlanCodecError::ReservedExtraField(reserved)).contains(reserved));
        }

        for reserved in RESERVED_ACTION_KEYS {
            let mut extra = BTreeMap::new();
            extra.insert(reserved.to_string(), JsonValue::Int(99));
            let mut action = base_action.clone();
            action.extra_fields = extra;
            let snap = PlanSnapshot {
                schema_version: PLAN_SCHEMA_VERSION,
                tenant_id: tenant.clone(),
                plan_id: "plan-1".to_string(),
                actions: alloc::vec![action],
                extra_fields: BTreeMap::new(),
            };
            assert_eq!(
                snap.to_json_value(),
                Err(PlanCodecError::ReservedExtraField(reserved))
            );
        }

        // Cover error Display and malformed plan/action decoding paths.
        assert_eq!(
            PlanSnapshot::from_json_str("[]"),
            Err(PlanCodecError::ExpectedObject)
        );
        assert_eq!(
            PlanSnapshot::from_json_str(r#"{"schema_version":1,"tenant_id":"bad"}"#),
            Err(PlanCodecError::InvalidTenantId)
        );
        assert_eq!(
            PlanSnapshot::from_json_str(
                r#"{"schema_version":1,"tenant_id":"0193a8b2-7c4d-7e01-8a9b-0123456789ab","plan_id":"BAD","actions":[]}"#
            ),
            Err(PlanCodecError::InvalidField("plan_id"))
        );
        assert_eq!(
            PlanSnapshot::from_json_str(
                r#"{"schema_version":1,"tenant_id":"0193a8b2-7c4d-7e01-8a9b-0123456789ab","plan_id":"p","actions":"nope"}"#
            ),
            Err(PlanCodecError::InvalidField("actions"))
        );
        assert_eq!(
            PlanAction::from_json_value(JsonValue::Null),
            Err(PlanCodecError::InvalidField("actions[]"))
        );
        assert_eq!(ActionKind::parse("observe"), Some(ActionKind::Observe));
        assert_eq!(ActionKind::parse("converge"), Some(ActionKind::Converge));
        assert_eq!(ActionKind::parse("verify"), Some(ActionKind::Verify));
        assert_eq!(ActionKind::parse("unknown"), None);
        assert_eq!(
            PlanSnapshot::from_json_str(
                r#"{"schema_version":1,"tenant_id":"0193a8b2-7c4d-7e01-8a9b-0123456789ab","plan_id":"p","actions":[{"action_id":"BAD","target":"t","kind":"observe","priority":1}]}"#
            ),
            Err(PlanCodecError::InvalidField("action_id"))
        );
        assert_eq!(
            PlanSnapshot::from_json_str(
                r#"{"schema_version":1,"tenant_id":"0193a8b2-7c4d-7e01-8a9b-0123456789ab","plan_id":"p","actions":[{"action_id":"a","target":"BAD","kind":"observe","priority":1}]}"#
            ),
            Err(PlanCodecError::InvalidField("target"))
        );
        assert_eq!(
            PlanSnapshot::from_json_str(
                r#"{"schema_version":1,"tenant_id":"0193a8b2-7c4d-7e01-8a9b-0123456789ab","plan_id":"p","actions":[{"action_id":"a","target":"t","kind":"bogus","priority":1}]}"#
            ),
            Err(PlanCodecError::InvalidField("kind"))
        );
        assert_eq!(
            PlanSnapshot::from_json_str(
                r#"{"schema_version":1,"tenant_id":"0193a8b2-7c4d-7e01-8a9b-0123456789ab","plan_id":"p","actions":[{"action_id":"a","target":"t","kind":"observe","priority":"x"}]}"#
            ),
            Err(PlanCodecError::InvalidField("priority"))
        );
        // Programmatically constructed non-canonical identifiers must be rejected on encode too.
        let mut bad_action_id = base_action.clone();
        bad_action_id.action_id = "BAD-ACTION".to_string();
        assert_eq!(
            bad_action_id.to_json_value(),
            Err(PlanCodecError::InvalidField("action_id"))
        );

        let mut bad_target = base_action.clone();
        bad_target.target = "pkg:curl ".to_string();
        assert_eq!(
            bad_target.to_json_value(),
            Err(PlanCodecError::InvalidField("target"))
        );

        let bad_plan_snap = PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            tenant_id: tenant.clone(),
            plan_id: "BAD-PLAN".to_string(),
            actions: alloc::vec![base_action.clone()],
            extra_fields: BTreeMap::new(),
        };
        assert_eq!(
            bad_plan_snap.to_json_value(),
            Err(PlanCodecError::InvalidField("plan_id"))
        );

        let wrapped = PlanCodecError::Mcj1(Mcj1Error::UnexpectedEof);
        assert!(core::error::Error::source(&wrapped).is_some());
        for err in [
            PlanCodecError::ExpectedObject,
            PlanCodecError::InvalidField("plan_id"),
            PlanCodecError::InvalidTenantId,
            PlanCodecError::ReservedExtraField("tenant_id"),
        ] {
            assert!(!format!("{err}").is_empty());
            assert!(core::error::Error::source(&err).is_none());
        }
        Ok(())
    }
}

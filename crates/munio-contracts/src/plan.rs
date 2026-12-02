//! Canonical Plan document models with lossless unknown-field preservation.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use crate::ids::TenantId;
use crate::mcj1::{JsonValue, Mcj1Error};

/// Supported canonical plan schema version.
pub const PLAN_SCHEMA_VERSION: i64 = 1;

/// Action operation kind within a canonical plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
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
pub enum PlanCodecError {
    /// Underlying MCJ-1 syntax or canonicalization failure.
    Mcj1(Mcj1Error),
    /// Root JSON value was not an object.
    ExpectedObject,
    /// Required field missing or of wrong type.
    InvalidField(&'static str),
    /// Tenant identifier did not match canonical UUID format.
    InvalidTenantId,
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
        }
    }
}

impl PlanAction {
    /// Convert this action into an MCJ-1 [`JsonValue`] preserving all unknown fields.
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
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
        JsonValue::Object(map)
    }

    /// Decode an action from an MCJ-1 [`JsonValue`], retaining unknown fields.
    ///
    /// # Errors
    ///
    /// Returns [`PlanCodecError`] if required fields are missing or have invalid types.
    pub fn from_json_value(value: &JsonValue) -> Result<Self, PlanCodecError> {
        let JsonValue::Object(map) = value else {
            return Err(PlanCodecError::InvalidField("actions[]"));
        };
        let action_id = match map.get("action_id") {
            Some(JsonValue::String(s)) if !s.trim().is_empty() => s.clone(),
            _ => return Err(PlanCodecError::InvalidField("action_id")),
        };
        let target = match map.get("target") {
            Some(JsonValue::String(s)) if !s.trim().is_empty() => s.clone(),
            _ => return Err(PlanCodecError::InvalidField("target")),
        };
        let kind = match map.get("kind") {
            Some(JsonValue::String(s)) => {
                ActionKind::parse(s).ok_or(PlanCodecError::InvalidField("kind"))?
            }
            _ => return Err(PlanCodecError::InvalidField("kind")),
        };
        let priority = match map.get("priority") {
            Some(JsonValue::Int(n)) => *n,
            _ => return Err(PlanCodecError::InvalidField("priority")),
        };
        let mut extra_fields = BTreeMap::new();
        for (k, v) in map {
            if !matches!(k.as_str(), "action_id" | "target" | "kind" | "priority") {
                extra_fields.insert(k.clone(), v.clone());
            }
        }
        Ok(Self {
            action_id,
            target,
            kind,
            priority,
            extra_fields,
        })
    }
}

impl PlanSnapshot {
    /// Convert this plan snapshot into an MCJ-1 [`JsonValue`] preserving all unknown fields.
    #[must_use]
    pub fn to_json_value(&self) -> JsonValue {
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
        map.insert(
            "actions".to_string(),
            JsonValue::Array(self.actions.iter().map(PlanAction::to_json_value).collect()),
        );
        JsonValue::Object(map)
    }

    /// Decode a [`PlanSnapshot`] from MCJ-1 JSON text, preserving unknown fields losslessly.
    ///
    /// # Errors
    ///
    /// Returns [`PlanCodecError`] if parsing or required-field validation fails.
    pub fn from_json_str(raw: &str) -> Result<Self, PlanCodecError> {
        let value = crate::mcj1::parse(raw).map_err(PlanCodecError::Mcj1)?;
        let JsonValue::Object(map) = value else {
            return Err(PlanCodecError::ExpectedObject);
        };
        let schema_version = match map.get("schema_version") {
            Some(JsonValue::Int(v)) => *v,
            _ => return Err(PlanCodecError::InvalidField("schema_version")),
        };
        let tenant_id = match map.get("tenant_id") {
            Some(JsonValue::String(s)) => {
                TenantId::parse(s).map_err(|_| PlanCodecError::InvalidTenantId)?
            }
            _ => return Err(PlanCodecError::InvalidField("tenant_id")),
        };
        let plan_id = match map.get("plan_id") {
            Some(JsonValue::String(s)) if !s.trim().is_empty() => s.clone(),
            _ => return Err(PlanCodecError::InvalidField("plan_id")),
        };
        let actions = match map.get("actions") {
            Some(JsonValue::Array(items)) => {
                let mut decoded = Vec::with_capacity(items.len());
                for item in items {
                    decoded.push(PlanAction::from_json_value(item)?);
                }
                decoded
            }
            _ => return Err(PlanCodecError::InvalidField("actions")),
        };
        let mut extra_fields = BTreeMap::new();
        for (k, v) in map {
            if !matches!(
                k.as_str(),
                "schema_version" | "tenant_id" | "plan_id" | "actions"
            ) {
                extra_fields.insert(k, v);
            }
        }
        Ok(Self {
            schema_version,
            tenant_id,
            plan_id,
            actions,
            extra_fields,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_snapshot_preserves_unknown_fields_losslessly() {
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
        let parsed = PlanSnapshot::from_json_str(raw);
        assert!(parsed.is_ok());
        if let Ok(snap) = parsed {
            assert!(snap.extra_fields.contains_key("future_extension"));
            assert!(snap.actions[0].extra_fields.contains_key("x_custom"));
            let recanon = snap.to_json_value().to_canonical_string();
            assert!(recanon.is_ok());
            if let Ok(s) = recanon {
                assert!(s.contains(r#""future_extension":{"enabled":true,"rank":42}"#));
                assert!(s.contains(r#""x_custom":"keep-me""#));
            }
        }
    }
}

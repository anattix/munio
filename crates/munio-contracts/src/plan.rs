//! Canonical Plan document models with lossless unknown-field preservation.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use crate::ids::{TenantId, is_canonical_identifier};
use crate::mcj1::{
    Budget, ByteCounter, CanonicalStringWriter, JsonValue, Mcj1Error, cmp_utf16_code_units,
    write_canonical_i64, write_canonical_string,
};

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
///
/// Both fields are private so a [`CompiledPlan`] cannot be constructed or mutated with bytes that
/// diverge from [`Self::snapshot`]'s normalized canonical MCJ-1 serialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledPlan {
    snapshot: PlanSnapshot,
    canonical_json: String,
}

impl CompiledPlan {
    /// Construct a normalized [`CompiledPlan`] by validating `snapshot`, sorting its actions
    /// deterministically by `(priority, action_id)`, and deriving canonical MCJ-1 UTF-8 bytes.
    ///
    /// This is the sole constructor for [`CompiledPlan`], guaranteeing that:
    /// - `snapshot.schema_version == PLAN_SCHEMA_VERSION`,
    /// - all required identifiers (`plan_id`, `action_id`, `target`) are canonical,
    /// - `actions` is non-empty, every `action_id` is unique, and no two `converge` actions target
    ///   the same resource,
    /// - `actions` are sorted deterministically by `(priority, action_id)`, and
    /// - [`Self::canonical_bytes`] and [`Self::canonical_json`] always equal the exact MCJ-1
    ///   canonical encoding of [`Self::snapshot`].
    ///
    /// # Errors
    ///
    /// Returns [`PlanCodecError`] if `snapshot.schema_version` is unsupported, required
    /// identifiers are non-canonical, `actions` is empty or contains duplicate `action_id` or
    /// conflicting `converge` targets, `extra_fields` contains a reserved key, or MCJ-1
    /// canonicalization fails.
    pub fn from_snapshot(snapshot: PlanSnapshot) -> Result<Self, PlanCodecError> {
        Self::from_snapshot_or_return(snapshot).map_err(|boxed| boxed.0)
    }

    /// Construct a normalized [`CompiledPlan`] via zero-clone direct MCJ-1 canonicalization,
    /// returning ownership of `snapshot` on error so security-sensitive callers can deterministically
    /// scrub every owned plaintext string and map entry across every failure path.
    ///
    /// # Errors
    ///
    /// Returns `Box<(PlanCodecError, PlanSnapshot)>` on any validation, normalization, or MCJ-1
    /// canonicalization failure, preserving ownership of `snapshot` without cloning.
    pub fn from_snapshot_or_return(
        mut snapshot: PlanSnapshot,
    ) -> Result<Self, Box<(PlanCodecError, PlanSnapshot)>> {
        if let Err(err) = snapshot.normalize_in_place() {
            return Err(Box::new((err, snapshot)));
        }
        match snapshot.to_canonical_string() {
            Ok(canonical_json) => Ok(Self {
                snapshot,
                canonical_json,
            }),
            Err(err) => Err(Box::new((err, snapshot))),
        }
    }

    /// Borrow the normalized [`PlanSnapshot`].
    #[must_use]
    pub fn snapshot(&self) -> &PlanSnapshot {
        &self.snapshot
    }

    /// Borrow the canonical MCJ-1 UTF-8 bytes derived from [`Self::snapshot`].
    #[must_use]
    pub fn canonical_bytes(&self) -> &[u8] {
        self.canonical_json.as_bytes()
    }

    /// Borrow the canonical MCJ-1 UTF-8 JSON representation derived from [`Self::snapshot`].
    #[must_use]
    pub fn canonical_json(&self) -> &str {
        &self.canonical_json
    }

    /// Consume this [`CompiledPlan`] and return its owned normalized [`PlanSnapshot`] and
    /// canonical MCJ-1 UTF-8 JSON string without cloning.
    #[must_use]
    pub fn into_parts(self) -> (PlanSnapshot, String) {
        (self.snapshot, self.canonical_json)
    }

    /// Consume this [`CompiledPlan`] and return its owned canonical MCJ-1 UTF-8 JSON string
    /// without cloning.
    #[must_use]
    pub fn into_canonical_json(self) -> String {
        self.canonical_json
    }
}

/// Error returned when converting between [`JsonValue`] and [`PlanSnapshot`], or normalizing a
/// [`CompiledPlan`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PlanCodecError {
    /// Underlying MCJ-1 syntax or canonicalization failure.
    Mcj1(Mcj1Error),
    /// Root JSON value was not an object.
    ExpectedObject,
    /// Required field missing or of wrong type.
    InvalidField(&'static str),
    /// Plan `schema_version` was not [`PLAN_SCHEMA_VERSION`].
    UnsupportedSchemaVersion {
        /// Unsupported schema version integer observed in the plan.
        found: i64,
    },
    /// Tenant identifier did not match canonical UUID format.
    InvalidTenantId,
    /// Reserved canonical field name appeared inside `extra_fields`.
    ReservedExtraField(&'static str),
    /// Plan contained zero actions.
    EmptyActionList,
    /// Two actions in the same plan shared the same `action_id`.
    DuplicateActionId(String),
    /// Two `converge` actions targeted the same resource.
    ConflictingConvergeTarget(String),
}

impl fmt::Display for PlanCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mcj1(err) => write!(f, "{err}"),
            Self::ExpectedObject => f.write_str("plan root must be a JSON object"),
            Self::InvalidField(name) => write!(f, "plan field `{name}` is missing or invalid"),
            Self::UnsupportedSchemaVersion { found } => write!(
                f,
                "unsupported plan schema_version {found}; expected {PLAN_SCHEMA_VERSION}"
            ),
            Self::InvalidTenantId => {
                f.write_str("plan `tenant_id` must be a canonical lowercase UUID")
            }
            Self::ReservedExtraField(name) => {
                write!(
                    f,
                    "plan `extra_fields` must not contain reserved key `{name}`"
                )
            }
            Self::EmptyActionList => f.write_str("plan must contain at least one action"),
            Self::DuplicateActionId(id) => write!(f, "duplicate action_id `{id}`"),
            Self::ConflictingConvergeTarget(target) => {
                write!(f, "conflicting converge actions on target `{target}`")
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
            | Self::UnsupportedSchemaVersion { .. }
            | Self::InvalidTenantId
            | Self::ReservedExtraField(_)
            | Self::EmptyActionList
            | Self::DuplicateActionId(_)
            | Self::ConflictingConvergeTarget(_) => None,
        }
    }
}

enum PlanFieldValue<'a> {
    Int(i64),
    Str(&'a str),
    Actions(&'a [PlanAction]),
    Json(&'a JsonValue),
}

enum ActionFieldValue<'a> {
    Int(i64),
    Str(&'a str),
    Json(&'a JsonValue),
}

impl PlanAction {
    fn write_canonical_to<W: CanonicalStringWriter>(
        &self,
        out: &mut W,
        budget: &mut Budget,
    ) -> Result<(), PlanCodecError> {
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
        budget.account_node().map_err(PlanCodecError::Mcj1)?;

        let mut entries: Vec<(&str, ActionFieldValue<'_>)> =
            Vec::with_capacity(self.extra_fields.len().saturating_add(4));
        entries.push(("action_id", ActionFieldValue::Str(&self.action_id)));
        entries.push(("target", ActionFieldValue::Str(&self.target)));
        entries.push(("kind", ActionFieldValue::Str(self.kind.as_str())));
        entries.push(("priority", ActionFieldValue::Int(self.priority)));
        for (k, v) in &self.extra_fields {
            entries.push((k.as_str(), ActionFieldValue::Json(v)));
        }
        entries.sort_by(|(a, _), (b, _)| cmp_utf16_code_units(a, b));

        out.push_char('{');
        for (idx, (k, val)) in entries.into_iter().enumerate() {
            if idx > 0 {
                out.push_char(',');
            }
            budget
                .account_string_bytes(k.len())
                .map_err(PlanCodecError::Mcj1)?;
            write_canonical_string(k, out);
            out.push_char(':');
            match val {
                ActionFieldValue::Str(s) => {
                    budget.account_node().map_err(PlanCodecError::Mcj1)?;
                    budget
                        .account_string_bytes(s.len())
                        .map_err(PlanCodecError::Mcj1)?;
                    write_canonical_string(s, out);
                }
                ActionFieldValue::Int(n) => {
                    budget.account_node().map_err(PlanCodecError::Mcj1)?;
                    write_canonical_i64(n, out).map_err(PlanCodecError::Mcj1)?;
                }
                ActionFieldValue::Json(v) => {
                    // PlanSnapshot root = depth 0, actions[] = depth 1, PlanAction = depth 2,
                    // so every action field value starts at depth 3.
                    v.write_canonical_to(out, 3, budget)
                        .map_err(PlanCodecError::Mcj1)?;
                }
            }
        }
        out.push_char('}');
        Ok(())
    }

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
    /// Validate plan and action invariants and sort `actions` deterministically by
    /// `(priority, action_id)`.
    ///
    /// Pure, IO-free, and hash-free normalization shared by [`CompiledPlan::from_snapshot`] and
    /// kernel compilation.
    ///
    /// # Errors
    ///
    /// Returns [`PlanCodecError`] if `schema_version` is unsupported, identifiers are
    /// non-canonical, `actions` is empty, an `action_id` is duplicated, or two `converge` actions
    /// target the same resource.
    pub fn normalize(mut self) -> Result<Self, PlanCodecError> {
        self.normalize_in_place()?;
        Ok(self)
    }

    /// Validate plan and action invariants and sort `actions` in place deterministically by
    /// `(priority, action_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`PlanCodecError`] if `schema_version` is unsupported, identifiers are
    /// non-canonical, `actions` is empty, an `action_id` is duplicated, or two `converge` actions
    /// target the same resource.
    pub fn normalize_in_place(&mut self) -> Result<(), PlanCodecError> {
        if self.schema_version != PLAN_SCHEMA_VERSION {
            return Err(PlanCodecError::UnsupportedSchemaVersion {
                found: self.schema_version,
            });
        }
        if !is_canonical_identifier(&self.plan_id) {
            return Err(PlanCodecError::InvalidField("plan_id"));
        }
        if self.actions.is_empty() {
            return Err(PlanCodecError::EmptyActionList);
        }

        {
            let mut seen_ids: BTreeSet<&str> = BTreeSet::new();
            let mut converge_targets: BTreeSet<&str> = BTreeSet::new();
            for action in &self.actions {
                if !is_canonical_identifier(&action.action_id) {
                    return Err(PlanCodecError::InvalidField("action_id"));
                }
                if !is_canonical_identifier(&action.target) {
                    return Err(PlanCodecError::InvalidField("target"));
                }
                if !seen_ids.insert(action.action_id.as_str()) {
                    return Err(PlanCodecError::DuplicateActionId(action.action_id.clone()));
                }
                if action.kind == ActionKind::Converge
                    && !converge_targets.insert(action.target.as_str())
                {
                    return Err(PlanCodecError::ConflictingConvergeTarget(
                        action.target.clone(),
                    ));
                }
            }
        }

        self.actions.sort_unstable_by(|a, b| {
            a.priority
                .cmp(&b.priority)
                .then_with(|| a.action_id.cmp(&b.action_id))
        });

        Ok(())
    }

    /// Serialize this plan snapshot directly into canonical MCJ-1 UTF-8 JSON without cloning
    /// intermediate [`JsonValue`] trees or reallocating the output buffer.
    ///
    /// Performs a sizing first pass that validates all schema and MCJ-1 budgets and computes the
    /// exact UTF-8 byte length without cloning intermediate [`JsonValue`] trees or allocating
    /// output text (using only temporary field-ordering vectors), then allocates a single
    /// exact-capacity [`String`] and writes canonical MCJ-1 directly into it.
    ///
    /// # Errors
    ///
    /// Returns [`PlanCodecError`] on unsupported `schema_version`, non-canonical identifiers,
    /// reserved keys inside `extra_fields`, or MCJ-1 depth/budget/integer violations.
    pub fn to_canonical_string(&self) -> Result<String, PlanCodecError> {
        let mut counter = ByteCounter(0);
        let mut count_budget = Budget::default();
        self.write_canonical_to(&mut counter, &mut count_budget)?;

        let mut out = String::with_capacity(counter.0);
        let mut write_budget = Budget::default();
        self.write_canonical_to(&mut out, &mut write_budget)?;
        Ok(out)
    }

    fn write_canonical_to<W: CanonicalStringWriter>(
        &self,
        out: &mut W,
        budget: &mut Budget,
    ) -> Result<(), PlanCodecError> {
        if self.schema_version != PLAN_SCHEMA_VERSION {
            return Err(PlanCodecError::UnsupportedSchemaVersion {
                found: self.schema_version,
            });
        }
        if !is_canonical_identifier(&self.plan_id) {
            return Err(PlanCodecError::InvalidField("plan_id"));
        }
        for reserved in RESERVED_PLAN_KEYS {
            if self.extra_fields.contains_key(reserved) {
                return Err(PlanCodecError::ReservedExtraField(reserved));
            }
        }
        budget.account_node().map_err(PlanCodecError::Mcj1)?;

        let mut entries: Vec<(&str, PlanFieldValue<'_>)> =
            Vec::with_capacity(self.extra_fields.len().saturating_add(4));
        entries.push(("schema_version", PlanFieldValue::Int(self.schema_version)));
        entries.push(("tenant_id", PlanFieldValue::Str(self.tenant_id.as_str())));
        entries.push(("plan_id", PlanFieldValue::Str(&self.plan_id)));
        entries.push(("actions", PlanFieldValue::Actions(&self.actions)));
        for (k, v) in &self.extra_fields {
            entries.push((k.as_str(), PlanFieldValue::Json(v)));
        }
        entries.sort_by(|(a, _), (b, _)| cmp_utf16_code_units(a, b));

        out.push_char('{');
        for (idx, (k, val)) in entries.into_iter().enumerate() {
            if idx > 0 {
                out.push_char(',');
            }
            budget
                .account_string_bytes(k.len())
                .map_err(PlanCodecError::Mcj1)?;
            write_canonical_string(k, out);
            out.push_char(':');
            match val {
                PlanFieldValue::Int(n) => {
                    budget.account_node().map_err(PlanCodecError::Mcj1)?;
                    write_canonical_i64(n, out).map_err(PlanCodecError::Mcj1)?;
                }
                PlanFieldValue::Str(s) => {
                    budget.account_node().map_err(PlanCodecError::Mcj1)?;
                    budget
                        .account_string_bytes(s.len())
                        .map_err(PlanCodecError::Mcj1)?;
                    write_canonical_string(s, out);
                }
                PlanFieldValue::Actions(actions) => {
                    budget.account_node().map_err(PlanCodecError::Mcj1)?;
                    out.push_char('[');
                    for (action_idx, action) in actions.iter().enumerate() {
                        if action_idx > 0 {
                            out.push_char(',');
                        }
                        action.write_canonical_to(out, budget)?;
                    }
                    out.push_char(']');
                }
                PlanFieldValue::Json(v) => {
                    // PlanSnapshot root = depth 0, so top-level extra_fields start at depth 1.
                    v.write_canonical_to(out, 1, budget)
                        .map_err(PlanCodecError::Mcj1)?;
                }
            }
        }
        out.push_char('}');
        Ok(())
    }

    /// Convert this plan snapshot into an MCJ-1 [`JsonValue`] preserving all unknown fields.
    ///
    /// # Errors
    ///
    /// Returns [`PlanCodecError::UnsupportedSchemaVersion`] if `schema_version` is not
    /// [`PLAN_SCHEMA_VERSION`], [`PlanCodecError::InvalidField`] if `plan_id` or any action
    /// `action_id`/`target` is not a canonical identifier, or
    /// [`PlanCodecError::ReservedExtraField`] if top-level or action `extra_fields` contains any
    /// reserved schema key.
    pub fn to_json_value(&self) -> Result<JsonValue, PlanCodecError> {
        if self.schema_version != PLAN_SCHEMA_VERSION {
            return Err(PlanCodecError::UnsupportedSchemaVersion {
                found: self.schema_version,
            });
        }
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
        if schema_version != PLAN_SCHEMA_VERSION {
            return Err(PlanCodecError::UnsupportedSchemaVersion {
                found: schema_version,
            });
        }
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
            PlanCodecError::UnsupportedSchemaVersion { found: 2 },
            PlanCodecError::InvalidTenantId,
            PlanCodecError::ReservedExtraField("tenant_id"),
            PlanCodecError::EmptyActionList,
            PlanCodecError::DuplicateActionId("a1".to_string()),
            PlanCodecError::ConflictingConvergeTarget("pkg:curl".to_string()),
        ] {
            assert!(!format!("{err}").is_empty());
            assert!(core::error::Error::source(&err).is_none());
        }
        assert!(format!("{}", PlanCodecError::UnsupportedSchemaVersion { found: 2 }).contains("2"));
        assert!(format!("{}", PlanCodecError::DuplicateActionId("a1".to_string())).contains("a1"));
        assert!(
            format!(
                "{}",
                PlanCodecError::ConflictingConvergeTarget("pkg:curl".to_string())
            )
            .contains("pkg:curl")
        );
        Ok(())
    }

    #[test]
    fn from_json_str_and_to_json_value_reject_unsupported_schema_versions()
    -> Result<(), PlanCodecError> {
        for bad_version in [0i64, -1, 2, 99] {
            let raw = format!(
                r#"{{"schema_version":{bad_version},"tenant_id":"0193a8b2-7c4d-7e01-8a9b-0123456789ab","plan_id":"plan-001","actions":[]}}"#
            );
            assert_eq!(
                PlanSnapshot::from_json_str(&raw),
                Err(PlanCodecError::UnsupportedSchemaVersion { found: bad_version })
            );
        }

        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")
            .map_err(|_| PlanCodecError::InvalidTenantId)?;
        let bad_snap = PlanSnapshot {
            schema_version: 2,
            tenant_id: tenant,
            plan_id: "plan-001".to_string(),
            actions: Vec::new(),
            extra_fields: BTreeMap::new(),
        };
        assert_eq!(
            bad_snap.to_json_value(),
            Err(PlanCodecError::UnsupportedSchemaVersion { found: 2 })
        );
        assert_eq!(
            CompiledPlan::from_snapshot(bad_snap),
            Err(PlanCodecError::UnsupportedSchemaVersion { found: 2 })
        );
        Ok(())
    }

    #[test]
    fn compiled_plan_from_snapshot_normalizes_and_binds_canonical_bytes()
    -> Result<(), PlanCodecError> {
        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")
            .map_err(|_| PlanCodecError::InvalidTenantId)?;

        // Empty actions rejected.
        let empty = PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            tenant_id: tenant.clone(),
            plan_id: "plan-empty".to_string(),
            actions: Vec::new(),
            extra_fields: BTreeMap::new(),
        };
        assert_eq!(
            CompiledPlan::from_snapshot(empty),
            Err(PlanCodecError::EmptyActionList)
        );

        // Non-canonical plan_id, action_id, and target rejected directly.
        let base_action = PlanAction {
            action_id: "act-a".to_string(),
            target: "svc:sshd".to_string(),
            kind: ActionKind::Converge,
            priority: 10,
            extra_fields: BTreeMap::new(),
        };
        assert_eq!(
            CompiledPlan::from_snapshot(PlanSnapshot {
                schema_version: PLAN_SCHEMA_VERSION,
                tenant_id: tenant.clone(),
                plan_id: "BAD".to_string(),
                actions: alloc::vec![base_action.clone()],
                extra_fields: BTreeMap::new(),
            }),
            Err(PlanCodecError::InvalidField("plan_id"))
        );
        assert_eq!(
            CompiledPlan::from_snapshot(PlanSnapshot {
                schema_version: PLAN_SCHEMA_VERSION,
                tenant_id: tenant.clone(),
                plan_id: "plan-bad-aid".to_string(),
                actions: alloc::vec![PlanAction {
                    action_id: "BAD".to_string(),
                    ..base_action.clone()
                }],
                extra_fields: BTreeMap::new(),
            }),
            Err(PlanCodecError::InvalidField("action_id"))
        );
        assert_eq!(
            CompiledPlan::from_snapshot(PlanSnapshot {
                schema_version: PLAN_SCHEMA_VERSION,
                tenant_id: tenant.clone(),
                plan_id: "plan-bad-target".to_string(),
                actions: alloc::vec![PlanAction {
                    target: "BAD".to_string(),
                    ..base_action.clone()
                }],
                extra_fields: BTreeMap::new(),
            }),
            Err(PlanCodecError::InvalidField("target"))
        );

        // Duplicate action_id rejected.
        let dup_action = PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            tenant_id: tenant.clone(),
            plan_id: "plan-dup".to_string(),
            actions: alloc::vec![
                base_action.clone(),
                PlanAction {
                    target: "svc:nginx".to_string(),
                    kind: ActionKind::Observe,
                    priority: 20,
                    ..base_action.clone()
                },
            ],
            extra_fields: BTreeMap::new(),
        };
        assert_eq!(
            CompiledPlan::from_snapshot(dup_action),
            Err(PlanCodecError::DuplicateActionId("act-a".to_string()))
        );

        // Conflicting converge targets rejected.
        let conflict = PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            tenant_id: tenant.clone(),
            plan_id: "plan-conflict".to_string(),
            actions: alloc::vec![
                base_action.clone(),
                PlanAction {
                    action_id: "act-b".to_string(),
                    priority: 20,
                    ..base_action.clone()
                },
            ],
            extra_fields: BTreeMap::new(),
        };
        assert_eq!(
            CompiledPlan::from_snapshot(conflict),
            Err(PlanCodecError::ConflictingConvergeTarget(
                "svc:sshd".to_string()
            ))
        );

        // Unsorted actions (including observe + converge + verify on the same target) normalize
        // identically across permutations and round-trip losslessly.
        let raw_unsorted = r#"{
            "schema_version": 1,
            "tenant_id": "0193a8b2-7c4d-7e01-8a9b-0123456789ab",
            "plan_id": "plan-bind",
            "x_ext": {"k": "v"},
            "actions": [
                {"action_id": "act-b", "target": "pkg:curl", "kind": "observe", "priority": 20},
                {"action_id": "act-c", "target": "svc:sshd", "kind": "verify", "priority": 10},
                {"action_id": "act-a", "target": "svc:sshd", "kind": "converge", "priority": 10},
                {"action_id": "act-d", "target": "svc:sshd", "kind": "observe", "priority": 5}
            ]
        }"#;
        let raw_permuted = r#"{
            "schema_version": 1,
            "tenant_id": "0193a8b2-7c4d-7e01-8a9b-0123456789ab",
            "plan_id": "plan-bind",
            "x_ext": {"k": "v"},
            "actions": [
                {"action_id": "act-a", "target": "svc:sshd", "kind": "converge", "priority": 10},
                {"action_id": "act-d", "target": "svc:sshd", "kind": "observe", "priority": 5},
                {"action_id": "act-b", "target": "pkg:curl", "kind": "observe", "priority": 20},
                {"action_id": "act-c", "target": "svc:sshd", "kind": "verify", "priority": 10}
            ]
        }"#;
        let compiled_a = CompiledPlan::from_snapshot(PlanSnapshot::from_json_str(raw_unsorted)?)?;
        let compiled_b = CompiledPlan::from_snapshot(PlanSnapshot::from_json_str(raw_permuted)?)?;
        assert_eq!(compiled_a, compiled_b);

        let ordered_ids: Vec<&str> = compiled_a
            .snapshot()
            .actions
            .iter()
            .map(|a| a.action_id.as_str())
            .collect();
        assert_eq!(ordered_ids, alloc::vec!["act-d", "act-a", "act-c", "act-b"]);

        let expected_json = compiled_a
            .snapshot()
            .to_json_value()?
            .to_canonical_string()
            .map_err(PlanCodecError::Mcj1)?;
        assert_eq!(compiled_a.canonical_json(), expected_json);
        assert_eq!(compiled_a.canonical_bytes(), expected_json.as_bytes());

        // Round-trip canonical bytes back into CompiledPlan produces an identical value.
        let roundtrip =
            CompiledPlan::from_snapshot(PlanSnapshot::from_json_str(compiled_a.canonical_json())?)?;
        assert_eq!(roundtrip, compiled_a);

        // Consuming accessors return owned snapshot and canonical JSON without altering content.
        let expected_snap = compiled_a.snapshot().clone();
        let (owned_snap, owned_json) = compiled_a.into_parts();
        assert_eq!(owned_snap, expected_snap);
        assert_eq!(owned_json, expected_json);
        assert_eq!(compiled_b.into_canonical_json(), expected_json);
        Ok(())
    }

    #[test]
    fn plan_snapshot_direct_canonicalization_matches_json_value_and_preserves_snapshot_on_error()
    -> Result<(), PlanCodecError> {
        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")
            .map_err(|_| PlanCodecError::InvalidField("tenant_id"))?;
        let mut action_extra = BTreeMap::new();
        action_extra.insert(
            "z_note".to_string(),
            JsonValue::String("line1\n\"quoted\"\\tab\t".to_string()),
        );
        action_extra.insert("neg_count".to_string(), JsonValue::Int(-42));
        action_extra.insert("zero_count".to_string(), JsonValue::Int(0));
        let mut plan_extra = BTreeMap::new();
        plan_extra.insert("alpha".to_string(), JsonValue::Bool(true));
        plan_extra.insert("omega".to_string(), JsonValue::Null);

        let snap = PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            tenant_id: tenant.clone(),
            plan_id: "plan-direct-canon".to_string(),
            actions: alloc::vec![
                PlanAction {
                    action_id: "act-neg".to_string(),
                    target: "host-01".to_string(),
                    kind: ActionKind::Observe,
                    priority: -9_007_199_254_740_991,
                    extra_fields: action_extra,
                },
                PlanAction {
                    action_id: "act-pos".to_string(),
                    target: "host-02".to_string(),
                    kind: ActionKind::Converge,
                    priority: 9_007_199_254_740_991,
                    extra_fields: BTreeMap::new(),
                },
            ],
            extra_fields: plan_extra,
        };

        let direct = snap.to_canonical_string()?;
        let via_json = snap
            .to_json_value()?
            .to_canonical_string()
            .map_err(PlanCodecError::Mcj1)?;
        assert_eq!(direct, via_json);
        assert_eq!(direct.capacity(), direct.len());

        // Normalization error returns the caller's snapshot intact for scrub-on-drop ownership.
        let invalid_snap = PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            tenant_id: tenant.clone(),
            plan_id: String::new(),
            actions: snap.actions.clone(),
            extra_fields: BTreeMap::new(),
        };
        let invalid_err = CompiledPlan::from_snapshot_or_return(invalid_snap.clone());
        assert_eq!(
            invalid_err,
            Err(Box::new((
                PlanCodecError::InvalidField("plan_id"),
                invalid_snap
            )))
        );

        // Canonicalization error (priority outside IEEE-754 safe integer range) returns the
        // snapshot intact so callers can scrub every owned field before returning.
        let unsafe_int_snap = PlanSnapshot {
            schema_version: PLAN_SCHEMA_VERSION,
            tenant_id: tenant,
            plan_id: "plan-unsafe-int".to_string(),
            actions: alloc::vec![PlanAction {
                action_id: "act-huge".to_string(),
                target: "host-01".to_string(),
                kind: ActionKind::Observe,
                priority: i64::MAX,
                extra_fields: BTreeMap::new(),
            }],
            extra_fields: BTreeMap::new(),
        };
        let huge_err = CompiledPlan::from_snapshot_or_return(unsafe_int_snap.clone());
        assert!(huge_err.is_err());
        if let Err(boxed_huge) = huge_err {
            let (huge_code, returned_huge) = *boxed_huge;
            assert!(matches!(huge_code, PlanCodecError::Mcj1(_)));
            assert!(!huge_code.to_string().is_empty());
            assert_eq!(returned_huge, unsafe_int_snap);
        }

        // Direct `to_canonical_string` and `normalize` validation paths.
        let normalized = snap.clone().normalize()?;
        assert_eq!(normalized.to_canonical_string()?, direct);

        let mut bad_ver = snap.clone();
        bad_ver.schema_version = 99;
        assert_eq!(
            bad_ver.to_canonical_string(),
            Err(PlanCodecError::UnsupportedSchemaVersion { found: 99 })
        );

        let mut bad_pid = snap.clone();
        bad_pid.plan_id = "BAD PLAN".to_string();
        assert_eq!(
            bad_pid.to_canonical_string(),
            Err(PlanCodecError::InvalidField("plan_id"))
        );

        let mut bad_aid = snap.clone();
        bad_aid.actions[0].action_id = "BAD ACTION".to_string();
        assert_eq!(
            bad_aid.to_canonical_string(),
            Err(PlanCodecError::InvalidField("action_id"))
        );

        let mut bad_tgt = snap.clone();
        bad_tgt.actions[0].target = "BAD TARGET".to_string();
        assert_eq!(
            bad_tgt.to_canonical_string(),
            Err(PlanCodecError::InvalidField("target"))
        );

        let mut bad_act_extra = snap.clone();
        bad_act_extra.actions[0]
            .extra_fields
            .insert("kind".to_string(), JsonValue::String("verify".to_string()));
        assert_eq!(
            bad_act_extra.to_canonical_string(),
            Err(PlanCodecError::ReservedExtraField("kind"))
        );

        // Depth parity between direct streaming `to_canonical_string` and `to_json_value`
        // at the exact MCJ-1 depth boundary for both plan-level and action-level extra_fields.
        let nest = |layers: usize| -> JsonValue {
            let mut val = JsonValue::Int(1);
            for _ in 0..layers {
                val = JsonValue::Array(alloc::vec![val]);
            }
            val
        };
        let mut plan_max_depth = snap.clone();
        plan_max_depth
            .extra_fields
            .insert("deep".to_string(), nest(crate::mcj1::MCJ1_MAX_DEPTH - 1));
        assert_eq!(
            plan_max_depth.to_canonical_string()?,
            plan_max_depth
                .to_json_value()?
                .to_canonical_string()
                .map_err(PlanCodecError::Mcj1)?
        );
        let mut plan_over_depth = snap.clone();
        plan_over_depth
            .extra_fields
            .insert("deep".to_string(), nest(crate::mcj1::MCJ1_MAX_DEPTH));
        assert!(matches!(
            plan_over_depth.to_canonical_string(),
            Err(PlanCodecError::Mcj1(Mcj1Error::MaxDepthExceeded))
        ));

        let mut action_max_depth = snap.clone();
        action_max_depth.actions[0]
            .extra_fields
            .insert("deep".to_string(), nest(crate::mcj1::MCJ1_MAX_DEPTH - 3));
        assert_eq!(
            action_max_depth.to_canonical_string()?,
            action_max_depth
                .to_json_value()?
                .to_canonical_string()
                .map_err(PlanCodecError::Mcj1)?
        );
        let mut action_over_depth = snap;
        action_over_depth.actions[0]
            .extra_fields
            .insert("deep".to_string(), nest(crate::mcj1::MCJ1_MAX_DEPTH - 2));
        assert!(matches!(
            action_over_depth.to_canonical_string(),
            Err(PlanCodecError::Mcj1(Mcj1Error::MaxDepthExceeded))
        ));
        Ok(())
    }
}

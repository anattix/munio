//! Pinned OCSF 1.10.0 evidence projections and coverage/loss manifests.
//!
//! Only profiles with a ratified OCSF 1.10.0 mapping are projected (`compliance-assessment` -> 2003,
//! `inventory-observation` -> 5001 for device/asset subjects, `vulnerability-finding` -> 2002).
//! Whole execution receipts and attestation appraisals remain native signed records without
//! inventing OCSF class numbers.
//!
//! Projected events conform to the pinned OCSF 1.10.0 schema for `compliance_finding` (2003),
//! `inventory_info` (5001), and `vulnerability_finding` (2002). Native Munio fields that do not
//! map 1:1 to standard OCSF attributes are preserved under the standard OCSF `unmapped` object
//! and documented in [`OcsfCoverageManifest`].

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use munio_contracts::mcj1::{JsonValue, MCJ1_MAX_DEPTH, MCJ1_MAX_NODES, MCJ1_MAX_STRING_BYTES};

use crate::OCSF_SCHEMA_VERSION;
use crate::verifier::{
    AuthenticatedEvidence, EvidenceProfile, SchemaValidatedEvidence, parse_rfc3339_epoch_millis,
};

/// OCSF category UID for Findings (`2002`, `2003`).
const OCSF_CATEGORY_FINDINGS: i64 = 2;

/// OCSF category UID for Discovery (`5001`).
const OCSF_CATEGORY_DISCOVERY: i64 = 5;

/// OCSF finding activity ID: Create (`1`).
const OCSF_ACTIVITY_CREATE: i64 = 1;

/// OCSF discovery activity ID: Collect (`2`).
const OCSF_ACTIVITY_COLLECT: i64 = 2;

/// OCSF severity ID: Unknown (`0`).
const OCSF_SEVERITY_UNKNOWN: i64 = 0;

/// OCSF finding triage lifecycle status ID: New (`1`), independent of compliance result status.
const OCSF_FINDING_STATUS_NEW: i64 = 1;

/// OCSF device type ID: Unknown (`0`).
const OCSF_DEVICE_TYPE_UNKNOWN: i64 = 0;

/// Maximum nested container depth permitted inside any single value preserved under `event.unmapped`.
///
/// Leaves explicit headroom below [`MCJ1_MAX_DEPTH`] so both standalone OCSF events (`event -> unmapped -> key`)
/// and CLI-wrapped projections (`root -> ocsf_projection -> event -> unmapped -> key`) always serialize
/// within [`MCJ1_MAX_DEPTH`], including the sentinel truncation object itself.
const UNMAPPED_MAX_SUBTREE_DEPTH: usize = MCJ1_MAX_DEPTH - 6;

/// Standard `native_only_reason` emitted when an OCSF projection degrades to stay within an MCJ-1 budget.
const BUDGET_DEGRADED_NATIVE_ONLY_REASON: &str =
    "OCSF projection exceeded MCJ-1 response budget; native evidence remains authoritative";

/// Error returned by [`OcsfProjection::fit_within_budget`] when the supplied MCJ-1 budget is
/// smaller than the smallest native-only projection representation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OcsfBudgetError {
    /// Minimum MCJ-1 budget required by the degraded native-only projection.
    pub required: JsonBudgetUsage,
    /// Caller-supplied node limit that could not be met.
    pub max_nodes: usize,
    /// Caller-supplied string-byte limit that could not be met.
    pub max_string_bytes: usize,
}

impl core::fmt::Display for OcsfBudgetError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "OCSF projection requires at least {} nodes and {} string bytes, exceeding budget ({} nodes, {} string bytes)",
            self.required.nodes, self.required.string_bytes, self.max_nodes, self.max_string_bytes
        )
    }
}

impl core::error::Error for OcsfBudgetError {}

/// Product metadata embedded into OCSF `metadata.product`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OcsfProductMetadata {
    /// Producer product name (`metadata.product.name`).
    pub name: String,
    /// Producer vendor name (`metadata.product.vendor_name`).
    pub vendor_name: String,
    /// Producer version (`metadata.product.version`).
    pub version: String,
}

impl Default for OcsfProductMetadata {
    fn default() -> Self {
        Self {
            name: "Munio".to_string(),
            vendor_name: "Anattix".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }
}

/// Coverage and loss manifest documenting projected, dual-mapped, preserved-in-unmapped,
/// and native-only fields.
///
/// For every projected event, `projected_fields`, `projected_and_preserved_fields`,
/// `unmapped_preserved_fields`, and `unprojected_native_fields` form a pairwise-disjoint,
/// complete partition of the input record's top-level JSON keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OcsfCoverageManifest {
    /// Pinned OCSF schema version (`"1.10.0"`).
    pub ocsf_version: &'static str,
    /// Munio evidence profile name.
    pub profile: &'static str,
    /// Projected OCSF class UID, or `None` when the record remains native-only.
    pub class_uid: Option<u16>,
    /// Native top-level fields mapped exclusively into standard OCSF attributes.
    pub projected_fields: Vec<&'static str>,
    /// Native top-level fields both projected into standard OCSF attributes and preserved under `event.unmapped`.
    pub projected_and_preserved_fields: Vec<&'static str>,
    /// Native top-level fields preserved exclusively under `event.unmapped` without a standard OCSF slot.
    pub unmapped_preserved_fields: Vec<&'static str>,
    /// Native top-level fields omitted from OCSF (retained in the signed native record).
    pub unprojected_native_fields: Vec<String>,
    /// Count of native top-level field names omitted from `unprojected_native_fields` to fit a tight MCJ-1 budget.
    pub unprojected_native_fields_omitted: usize,
    /// Native top-level fields whose `event.unmapped` copy was truncated for MCJ-1 depth or budget headroom.
    pub truncated_unmapped_fields: Vec<&'static str>,
    /// Explanation when no OCSF class is emitted.
    pub native_only_reason: Option<&'static str>,
}

/// Exact MCJ-1 structural budget consumed by a [`JsonValue`] tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonBudgetUsage {
    /// Total JSON value nodes counted against [`MCJ1_MAX_NODES`].
    pub nodes: usize,
    /// Cumulative UTF-8 string bytes across keys and string values counted against [`MCJ1_MAX_STRING_BYTES`].
    pub string_bytes: usize,
}

impl JsonBudgetUsage {
    /// Check whether this usage fits within the supplied node and string-byte limits.
    #[must_use]
    pub const fn fits(self, max_nodes: usize, max_string_bytes: usize) -> bool {
        self.nodes <= max_nodes && self.string_bytes <= max_string_bytes
    }
}

/// Measure the exact MCJ-1 node count and cumulative UTF-8 string bytes of a JSON object map
/// (counting the object container itself as 1 node).
#[must_use]
pub fn measure_object_budget(entries: &BTreeMap<String, JsonValue>) -> JsonBudgetUsage {
    let mut nodes = 1usize;
    let mut string_bytes = 0usize;
    for (k, v) in entries {
        string_bytes = string_bytes.saturating_add(k.len());
        let sub = measure_json_budget(v);
        nodes = nodes.saturating_add(sub.nodes);
        string_bytes = string_bytes.saturating_add(sub.string_bytes);
    }
    JsonBudgetUsage {
        nodes,
        string_bytes,
    }
}

/// Measure the exact MCJ-1 node count and cumulative UTF-8 string bytes of `value`.
///
/// Matches [`JsonValue::to_canonical_string`] accounting: every [`JsonValue`] counts as 1 node,
/// every [`JsonValue::String`] adds `s.len()` bytes, and every object entry adds `key.len()`
/// bytes plus the recursive usage of its value.
#[must_use]
pub fn measure_json_budget(value: &JsonValue) -> JsonBudgetUsage {
    match value {
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Int(_) => JsonBudgetUsage {
            nodes: 1,
            string_bytes: 0,
        },
        JsonValue::String(s) => JsonBudgetUsage {
            nodes: 1,
            string_bytes: s.len(),
        },
        JsonValue::Array(items) => {
            let mut nodes = 1usize;
            let mut string_bytes = 0usize;
            for item in items {
                let sub = measure_json_budget(item);
                nodes = nodes.saturating_add(sub.nodes);
                string_bytes = string_bytes.saturating_add(sub.string_bytes);
            }
            JsonBudgetUsage {
                nodes,
                string_bytes,
            }
        }
        JsonValue::Object(entries) => measure_object_budget(entries),
    }
}

/// Map a compliance `status_id` to its canonical OCSF 1.10.0 caption.
///
/// Per the pinned OCSF 1.10.0 `compliance` and `check` schemas:
/// `0` = `"Unknown"`, `1` = `"Pass"`, `2` = `"Warning"`, `3` = `"Fail"`, and `99` = `"Other"`
/// (OCSF defines ID `99` as `"Other"` for source-defined status values).
#[must_use]
pub const fn ocsf_compliance_status_caption(status_id: i64) -> Option<&'static str> {
    match status_id {
        0 => Some("Unknown"),
        1 => Some("Pass"),
        2 => Some("Warning"),
        3 => Some("Fail"),
        99 => Some("Other"),
        _ => None,
    }
}

/// Output of projecting a [`SchemaValidatedEvidence`] record to pinned OCSF 1.10.0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OcsfProjection {
    /// Pinned OCSF schema version (`"1.10.0"`).
    pub ocsf_version: &'static str,
    /// Projected OCSF JSON object when a ratified mapping applies.
    pub event: Option<JsonValue>,
    /// Deterministic coverage and loss manifest for auditability.
    pub manifest: OcsfCoverageManifest,
}

impl OcsfProjection {
    /// Render this projection and its coverage manifest as a canonical JSON object.
    #[must_use]
    pub fn to_json_object(&self) -> JsonValue {
        let mut ocsf_obj = BTreeMap::new();
        ocsf_obj.insert(
            "ocsf_version".to_string(),
            JsonValue::String(self.ocsf_version.to_string()),
        );
        ocsf_obj.insert(
            "class_uid".to_string(),
            match self.manifest.class_uid {
                Some(uid) => JsonValue::Int(i64::from(uid)),
                None => JsonValue::Null,
            },
        );
        ocsf_obj.insert(
            "event".to_string(),
            self.event.clone().unwrap_or(JsonValue::Null),
        );
        ocsf_obj.insert(
            "projected_fields".to_string(),
            JsonValue::Array(
                self.manifest
                    .projected_fields
                    .iter()
                    .map(|s| JsonValue::String((*s).to_string()))
                    .collect(),
            ),
        );
        ocsf_obj.insert(
            "projected_and_preserved_fields".to_string(),
            JsonValue::Array(
                self.manifest
                    .projected_and_preserved_fields
                    .iter()
                    .map(|s| JsonValue::String((*s).to_string()))
                    .collect(),
            ),
        );
        ocsf_obj.insert(
            "unmapped_preserved_fields".to_string(),
            JsonValue::Array(
                self.manifest
                    .unmapped_preserved_fields
                    .iter()
                    .map(|s| JsonValue::String((*s).to_string()))
                    .collect(),
            ),
        );
        ocsf_obj.insert(
            "unprojected_native_fields".to_string(),
            JsonValue::Array(
                self.manifest
                    .unprojected_native_fields
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        if self.manifest.unprojected_native_fields_omitted > 0 {
            ocsf_obj.insert(
                "unprojected_native_fields_truncated".to_string(),
                JsonValue::Bool(true),
            );
            ocsf_obj.insert(
                "unprojected_native_fields_omitted".to_string(),
                JsonValue::Int(
                    i64::try_from(self.manifest.unprojected_native_fields_omitted)
                        .unwrap_or(i64::MAX),
                ),
            );
        }
        ocsf_obj.insert(
            "truncated_unmapped_fields".to_string(),
            JsonValue::Array(
                self.manifest
                    .truncated_unmapped_fields
                    .iter()
                    .map(|s| JsonValue::String((*s).to_string()))
                    .collect(),
            ),
        );
        if let Some(reason) = self.manifest.native_only_reason {
            ocsf_obj.insert(
                "native_only_reason".to_string(),
                JsonValue::String(reason.to_string()),
            );
        }
        JsonValue::Object(ocsf_obj)
    }

    /// Return the MCJ-1 budget required by this projection's smallest degraded `native_only`
    /// representation (omitting all `unprojected_native_fields` entries when non-empty).
    ///
    /// Callers embedding this projection inside an outer MCJ-1 object can reserve this budget up
    /// front so that [`Self::fit_within_budget`] is guaranteed to succeed.
    #[must_use]
    pub fn minimal_native_only_budget(&self) -> JsonBudgetUsage {
        let mut minimal = self.clone();
        if minimal.event.is_some() {
            minimal.degrade_to_native_only(BUDGET_DEGRADED_NATIVE_ONLY_REASON);
        }
        let dropped = minimal.manifest.unprojected_native_fields.len();
        minimal.manifest.unprojected_native_fields.clear();
        minimal.manifest.unprojected_native_fields_omitted = minimal
            .manifest
            .unprojected_native_fields_omitted
            .saturating_add(dropped);
        measure_json_budget(&minimal.to_json_object())
    }

    /// Deterministically bound this projection so [`Self::to_json_object`] fits within
    /// `(max_nodes, max_string_bytes)` under MCJ-1 accounting.
    ///
    /// Preserved optional entries under `event.unmapped` are replaced with a compact truncation
    /// sentinel (largest savings first, deterministic key tie-break) and recorded in
    /// `manifest.truncated_unmapped_fields`, without ever dropping `munio_verification_state`.
    /// If the projection still exceeds the budget after all
    /// optional `unmapped` entries are truncated, tail entries of `unprojected_native_fields` are
    /// first omitted (linearly, preserving the projected event whenever doing so fits the budget).
    /// Only if the event still exceeds the budget does the projection degrade cleanly to a bounded
    /// `native_only` projection with an explicit `native_only_reason`, again omitting tail
    /// `unprojected_native_fields` entries linearly while recording
    /// `unprojected_native_fields_omitted` (serialized with `unprojected_native_fields_truncated: true`).
    ///
    /// # Errors
    ///
    /// Returns [`OcsfBudgetError`] if even the minimal `native_only` projection cannot fit within
    /// `(max_nodes, max_string_bytes)`.
    pub fn fit_within_budget(
        &mut self,
        max_nodes: usize,
        max_string_bytes: usize,
    ) -> Result<(), OcsfBudgetError> {
        let sentinel = budget_truncation_sentinel();
        let sentinel_usage = measure_json_budget(&sentinel);

        while self.event.is_some() {
            let usage = measure_json_budget(&self.to_json_object());
            let over_nodes = usage.nodes > max_nodes;
            let over_bytes = usage.string_bytes > max_string_bytes;
            if !over_nodes && !over_bytes {
                return Ok(());
            }

            let best_key = self.select_largest_unmapped_candidate(sentinel_usage, over_nodes);

            if let Some(key) = best_key
                && let Some(JsonValue::Object(ev)) = self.event.as_mut()
                && let Some(JsonValue::Object(unmapped)) = ev.get_mut("unmapped")
            {
                unmapped.insert(key.to_string(), sentinel.clone());
                if !self.manifest.truncated_unmapped_fields.contains(&key) {
                    self.manifest.truncated_unmapped_fields.push(key);
                    self.manifest.truncated_unmapped_fields.sort_unstable();
                }
                continue;
            }

            // Before discarding the projected event, check whether omitting tail entries from
            // `unprojected_native_fields` alone satisfies the budget.
            if self
                .trim_unprojected_fields_linear(usage, max_nodes, max_string_bytes, false)
                .is_ok()
            {
                return Ok(());
            }

            self.degrade_to_native_only(BUDGET_DEGRADED_NATIVE_ONLY_REASON);
            break;
        }

        let usage = measure_json_budget(&self.to_json_object());
        self.trim_unprojected_fields_linear(usage, max_nodes, max_string_bytes, true)
            .map_err(|required| OcsfBudgetError {
                required,
                max_nodes,
                max_string_bytes,
            })
    }

    fn trim_unprojected_fields_linear(
        &mut self,
        usage: JsonBudgetUsage,
        max_nodes: usize,
        max_string_bytes: usize,
        commit_on_fail: bool,
    ) -> Result<(), JsonBudgetUsage> {
        if usage.fits(max_nodes, max_string_bytes) {
            return Ok(());
        }
        let initial_len = self.manifest.unprojected_native_fields.len();
        if initial_len == 0 {
            return Err(usage);
        }

        let mut cand = usage;
        if self.manifest.unprojected_native_fields_omitted == 0 {
            // Transitioning from 0 -> >0 omitted entries adds two outer manifest keys:
            // `"unprojected_native_fields_truncated": true` and
            // `"unprojected_native_fields_omitted": <int>`.
            cand.nodes = cand.nodes.saturating_add(2);
            cand.string_bytes = cand
                .string_bytes
                .saturating_add("unprojected_native_fields_truncated".len())
                .saturating_add("unprojected_native_fields_omitted".len());
        }

        for (dropped_idx, field) in self
            .manifest
            .unprojected_native_fields
            .iter()
            .rev()
            .enumerate()
        {
            let drop_count = dropped_idx + 1;
            cand.nodes = cand.nodes.saturating_sub(1);
            cand.string_bytes = cand.string_bytes.saturating_sub(field.len());
            if cand.fits(max_nodes, max_string_bytes) {
                self.manifest
                    .unprojected_native_fields
                    .truncate(initial_len - drop_count);
                self.manifest.unprojected_native_fields_omitted = self
                    .manifest
                    .unprojected_native_fields_omitted
                    .saturating_add(drop_count);
                return Ok(());
            }
        }

        if commit_on_fail {
            self.manifest.unprojected_native_fields.clear();
            self.manifest.unprojected_native_fields_omitted = self
                .manifest
                .unprojected_native_fields_omitted
                .saturating_add(initial_len);
        }
        Err(cand)
    }

    fn select_largest_unmapped_candidate(
        &self,
        sentinel_usage: JsonBudgetUsage,
        prioritize_nodes: bool,
    ) -> Option<&'static str> {
        let Some(JsonValue::Object(ev)) = self.event.as_ref() else {
            return None;
        };
        let Some(JsonValue::Object(unmapped)) = ev.get("unmapped") else {
            return None;
        };

        self.manifest
            .projected_and_preserved_fields
            .iter()
            .chain(self.manifest.unmapped_preserved_fields.iter())
            .filter_map(|&key| {
                let val = unmapped.get(key)?;
                if is_truncation_sentinel(val) {
                    return None;
                }
                let val_usage = measure_json_budget(val);
                let saves_nodes = val_usage.nodes.saturating_sub(sentinel_usage.nodes);
                let saves_bytes = val_usage
                    .string_bytes
                    .saturating_sub(sentinel_usage.string_bytes);
                let (primary, secondary) = if prioritize_nodes {
                    (saves_nodes, saves_bytes)
                } else {
                    (saves_bytes, saves_nodes)
                };
                if primary == 0 {
                    return None;
                }
                Some((key, primary, secondary))
            })
            .max_by_key(|&(key, primary, secondary)| (primary, secondary, core::cmp::Reverse(key)))
            .map(|(k, _, _)| k)
    }

    fn degrade_to_native_only(&mut self, reason: &'static str) {
        let mut all_native: BTreeSet<String> = BTreeSet::new();
        for &k in &self.manifest.projected_fields {
            all_native.insert(k.to_string());
        }
        for &k in &self.manifest.projected_and_preserved_fields {
            all_native.insert(k.to_string());
        }
        for &k in &self.manifest.unmapped_preserved_fields {
            all_native.insert(k.to_string());
        }
        for k in &self.manifest.unprojected_native_fields {
            all_native.insert(k.clone());
        }
        self.event = None;
        self.manifest.class_uid = None;
        self.manifest.projected_fields.clear();
        self.manifest.projected_and_preserved_fields.clear();
        self.manifest.unmapped_preserved_fields.clear();
        self.manifest.truncated_unmapped_fields.clear();
        self.manifest.unprojected_native_fields = all_native.into_iter().collect();
        self.manifest.native_only_reason = Some(reason);
    }
}

/// Determine the record-level initial OCSF 1.10.0 class UID eligibility for a parsed evidence record.
///
/// This is the single source of truth shared between [`crate::verifier`] metadata and
/// [`project_to_ocsf`], ensuring `SchemaValidatedEvidence::ocsf_class_uid` matches the initial
/// `OcsfCoverageManifest::class_uid` prior to any response-budget degradation via
/// [`OcsfProjection::fit_within_budget`] (which clears `manifest.class_uid` to `None` when
/// degrading to `native_only`).
#[must_use]
pub fn eligible_ocsf_class_uid(profile: EvidenceProfile, record: &JsonValue) -> Option<u16> {
    let JsonValue::Object(map) = record else {
        return None;
    };
    extract_observation_time(map)?;

    match profile {
        EvidenceProfile::ComplianceAssessment => Some(2003),
        EvidenceProfile::InventoryObservation => {
            let (kind, id) = extract_subject_kind_and_id(map)?;
            if (kind == "device" || kind == "asset") && !id.is_empty() {
                Some(5001)
            } else {
                None
            }
        }
        EvidenceProfile::VulnerabilityFinding => {
            if has_vulnerability_identifiers(map) {
                Some(2002)
            } else {
                None
            }
        }
        EvidenceProfile::ExecutionReceipt | EvidenceProfile::AttestationAppraisal => None,
    }
}

/// Project a [`SchemaValidatedEvidence`] record into pinned OCSF 1.10.0 with default product
/// metadata and a deterministic coverage/loss manifest.
///
/// Every emitted OCSF event records `unmapped.munio_verification_state` so forwarding the event
/// standalone never drops whether signatures were cryptographically authenticated.
#[must_use]
pub fn project_to_ocsf(evidence: &SchemaValidatedEvidence) -> OcsfProjection {
    project_to_ocsf_with_product(evidence, &OcsfProductMetadata::default())
}

/// Project a [`SchemaValidatedEvidence`] record into pinned OCSF 1.10.0 with caller-supplied
/// product metadata and a deterministic coverage/loss manifest.
#[must_use]
pub fn project_to_ocsf_with_product(
    evidence: &SchemaValidatedEvidence,
    product: &OcsfProductMetadata,
) -> OcsfProjection {
    project_inner(evidence, product)
}

/// Project a cryptographically [`AuthenticatedEvidence`] record into pinned OCSF 1.10.0 with
/// default product metadata.
///
/// Emits `unmapped.munio_verification_state = "authenticated"`.
#[must_use]
pub fn project_authenticated_to_ocsf(evidence: &AuthenticatedEvidence) -> OcsfProjection {
    project_authenticated_to_ocsf_with_product(evidence, &OcsfProductMetadata::default())
}

/// Project a cryptographically [`AuthenticatedEvidence`] record into pinned OCSF 1.10.0 with
/// caller-supplied product metadata.
#[must_use]
pub fn project_authenticated_to_ocsf_with_product(
    evidence: &AuthenticatedEvidence,
    product: &OcsfProductMetadata,
) -> OcsfProjection {
    project_inner(evidence.evidence(), product)
}

fn project_inner(
    evidence: &SchemaValidatedEvidence,
    product: &OcsfProductMetadata,
) -> OcsfProjection {
    let top_keys: Vec<String> = match evidence.record() {
        JsonValue::Object(map) => map.keys().cloned().collect(),
        _ => Vec::new(),
    };

    let mut proj = match evidence.profile() {
        EvidenceProfile::ComplianceAssessment => project_compliance(evidence, &top_keys, product),
        EvidenceProfile::InventoryObservation => project_inventory(evidence, &top_keys, product),
        EvidenceProfile::VulnerabilityFinding => {
            project_vulnerability(evidence, &top_keys, product)
        }
        EvidenceProfile::ExecutionReceipt => native_only(
            evidence.profile(),
            &top_keys,
            "execution-receipt remains a signed native record; no ratified OCSF class",
        ),
        EvidenceProfile::AttestationAppraisal => native_only(
            evidence.profile(),
            &top_keys,
            "attestation-appraisal remains a signed native record; no ratified OCSF class",
        ),
    };
    let fit = proj.fit_within_budget(MCJ1_MAX_NODES, MCJ1_MAX_STRING_BYTES);
    debug_assert!(
        fit.is_ok(),
        "minimal native-only OCSF projection must always fit within global MCJ-1 limits"
    );
    if fit.is_err() {
        // Unreachable under global MCJ-1 limits (verified against worst-case
        // `minimal_native_only_budget()`); `fit_within_budget` has already degraded `proj`
        // to its minimal native-only form.
        proj.manifest.native_only_reason = Some(BUDGET_DEGRADED_NATIVE_ONLY_REASON);
    }
    proj
}

fn native_only(
    profile: EvidenceProfile,
    top_keys: &[String],
    reason: &'static str,
) -> OcsfProjection {
    OcsfProjection {
        ocsf_version: OCSF_SCHEMA_VERSION,
        event: None,
        manifest: OcsfCoverageManifest {
            ocsf_version: OCSF_SCHEMA_VERSION,
            profile: profile.as_str(),
            class_uid: None,
            projected_fields: Vec::new(),
            projected_and_preserved_fields: Vec::new(),
            unmapped_preserved_fields: Vec::new(),
            unprojected_native_fields: top_keys.to_vec(),
            unprojected_native_fields_omitted: 0,
            truncated_unmapped_fields: Vec::new(),
            native_only_reason: Some(reason),
        },
    }
}

fn truncation_sentinel() -> JsonValue {
    let mut marker = BTreeMap::new();
    marker.insert("_munio_truncated".to_string(), JsonValue::Bool(true));
    marker.insert(
        "reason".to_string(),
        JsonValue::String("mcj1_depth_headroom".to_string()),
    );
    JsonValue::Object(marker)
}

fn budget_truncation_sentinel() -> JsonValue {
    let mut marker = BTreeMap::new();
    marker.insert("_munio_truncated".to_string(), JsonValue::Bool(true));
    marker.insert(
        "reason".to_string(),
        JsonValue::String("mcj1_budget_limit".to_string()),
    );
    JsonValue::Object(marker)
}

fn is_truncation_sentinel(value: &JsonValue) -> bool {
    matches!(
        value,
        JsonValue::Object(map)
            if map.len() == 2
                && map.get("_munio_truncated") == Some(&JsonValue::Bool(true))
                && matches!(map.get("reason"), Some(JsonValue::String(_)))
    )
}

fn truncate_for_unmapped(value: &JsonValue, remaining_containers: usize) -> (JsonValue, bool) {
    match value {
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Int(_) | JsonValue::String(_) => {
            (value.clone(), false)
        }
        JsonValue::Array(items) => {
            if remaining_containers == 0 {
                return (truncation_sentinel(), true);
            }
            let mut truncated = false;
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let (v, t) = truncate_for_unmapped(item, remaining_containers - 1);
                truncated |= t;
                out.push(v);
            }
            (JsonValue::Array(out), truncated)
        }
        JsonValue::Object(entries) => {
            if remaining_containers == 0 {
                return (truncation_sentinel(), true);
            }
            let mut truncated = false;
            let mut out = BTreeMap::new();
            for (k, v) in entries {
                let (nv, t) = truncate_for_unmapped(v, remaining_containers - 1);
                truncated |= t;
                out.insert(k.clone(), nv);
            }
            (JsonValue::Object(out), truncated)
        }
    }
}

fn preserve_in_unmapped(
    unmapped: &mut BTreeMap<String, JsonValue>,
    unmapped_keys: &mut BTreeSet<&'static str>,
    truncated_fields: &mut BTreeSet<&'static str>,
    key: &'static str,
    value: &JsonValue,
) {
    let (bounded, was_truncated) = truncate_for_unmapped(value, UNMAPPED_MAX_SUBTREE_DEPTH);
    unmapped.insert(key.to_string(), bounded);
    unmapped_keys.insert(key);
    if was_truncated {
        truncated_fields.insert(key);
    }
}

fn build_manifest_partition(
    map: &BTreeMap<String, JsonValue>,
    top_keys: &[String],
    mapped_keys: &BTreeSet<&'static str>,
    unmapped_keys: &BTreeSet<&'static str>,
) -> (
    Vec<&'static str>,
    Vec<&'static str>,
    Vec<&'static str>,
    Vec<String>,
) {
    let projected_only: Vec<&'static str> = mapped_keys
        .iter()
        .copied()
        .filter(|k| map.contains_key(*k) && !unmapped_keys.contains(k))
        .collect();
    let projected_and_preserved: Vec<&'static str> = mapped_keys
        .iter()
        .copied()
        .filter(|k| map.contains_key(*k) && unmapped_keys.contains(k))
        .collect();
    let unmapped_only: Vec<&'static str> = unmapped_keys
        .iter()
        .copied()
        .filter(|k| map.contains_key(*k) && !mapped_keys.contains(k))
        .collect();
    let unprojected: Vec<String> = top_keys
        .iter()
        .filter(|k| {
            let s = k.as_str();
            !mapped_keys.contains(s) && !unmapped_keys.contains(s)
        })
        .cloned()
        .collect();
    (
        projected_only,
        projected_and_preserved,
        unmapped_only,
        unprojected,
    )
}

fn insert_verification_metadata(
    unmapped: &mut BTreeMap<String, JsonValue>,
    evidence: &SchemaValidatedEvidence,
) {
    unmapped.insert(
        "munio_verification_state".to_string(),
        JsonValue::String(evidence.signature_verification().as_str().to_string()),
    );
}

fn extract_observation_time(map: &BTreeMap<String, JsonValue>) -> Option<(i64, &str)> {
    let JsonValue::Object(obs) = map.get("observation")? else {
        return None;
    };
    let JsonValue::String(collected_at) = obs.get("collected_at")? else {
        return None;
    };
    let epoch_ms = parse_rfc3339_epoch_millis(collected_at)?;
    Some((epoch_ms, collected_at.as_str()))
}

fn extract_subject_kind_and_id(map: &BTreeMap<String, JsonValue>) -> Option<(&str, &str)> {
    let JsonValue::Object(subj) = map.get("subject")? else {
        return None;
    };
    let JsonValue::String(kind) = subj.get("kind")? else {
        return None;
    };
    let JsonValue::String(id) = subj.get("id")? else {
        return None;
    };
    Some((kind.as_str(), id.as_str()))
}

fn has_vulnerability_identifiers(map: &BTreeMap<String, JsonValue>) -> bool {
    if let Some(JsonValue::Array(aliases)) = map.get("vulnerability_aliases")
        && aliases
            .iter()
            .any(|item| matches!(item, JsonValue::String(s) if !s.is_empty()))
    {
        return true;
    }
    if let Some(JsonValue::Object(source)) = map.get("advisory_source")
        && let Some(JsonValue::String(doc_id)) = source.get("document_id")
        && !doc_id.is_empty()
    {
        return true;
    }
    false
}

fn base_ocsf_event(
    category_uid: i64,
    class_uid: i64,
    activity_id: i64,
    time_ms: i64,
    original_time: &str,
    evidence: &SchemaValidatedEvidence,
    product: &OcsfProductMetadata,
) -> BTreeMap<String, JsonValue> {
    let mut prod = BTreeMap::new();
    prod.insert("name".to_string(), JsonValue::String(product.name.clone()));
    prod.insert(
        "vendor_name".to_string(),
        JsonValue::String(product.vendor_name.clone()),
    );
    prod.insert(
        "version".to_string(),
        JsonValue::String(product.version.clone()),
    );

    let mut meta = BTreeMap::new();
    meta.insert(
        "version".to_string(),
        JsonValue::String(OCSF_SCHEMA_VERSION.to_string()),
    );
    meta.insert("product".to_string(), JsonValue::Object(prod));
    meta.insert(
        "uid".to_string(),
        JsonValue::String(evidence.record_id().to_string()),
    );
    meta.insert(
        "tenant_uid".to_string(),
        JsonValue::String(evidence.tenant_id().to_string()),
    );
    meta.insert(
        "original_time".to_string(),
        JsonValue::String(original_time.to_string()),
    );

    let mut event = BTreeMap::new();
    event.insert("category_uid".to_string(), JsonValue::Int(category_uid));
    event.insert("class_uid".to_string(), JsonValue::Int(class_uid));
    event.insert("activity_id".to_string(), JsonValue::Int(activity_id));
    event.insert(
        "type_uid".to_string(),
        JsonValue::Int(class_uid * 100 + activity_id),
    );
    event.insert(
        "severity_id".to_string(),
        JsonValue::Int(OCSF_SEVERITY_UNKNOWN),
    );
    event.insert("time".to_string(), JsonValue::Int(time_ms));
    event.insert("metadata".to_string(), JsonValue::Object(meta));
    event
}

fn build_finding_info(record_id: &str, title: &str, created_time_ms: i64) -> JsonValue {
    let mut info = BTreeMap::new();
    info.insert("uid".to_string(), JsonValue::String(record_id.to_string()));
    info.insert("title".to_string(), JsonValue::String(title.to_string()));
    info.insert("created_time".to_string(), JsonValue::Int(created_time_ms));
    JsonValue::Object(info)
}

fn project_compliance(
    evidence: &SchemaValidatedEvidence,
    top_keys: &[String],
    product: &OcsfProductMetadata,
) -> OcsfProjection {
    let JsonValue::Object(map) = evidence.record() else {
        return native_only(
            evidence.profile(),
            top_keys,
            "evidence record is not a JSON object; cannot project to OCSF 2003",
        );
    };
    let Some((time_ms, original_time)) = extract_observation_time(map) else {
        return native_only(
            evidence.profile(),
            top_keys,
            "missing valid RFC 3339 observation.collected_at; cannot project to OCSF 2003",
        );
    };

    let mut event = base_ocsf_event(
        OCSF_CATEGORY_FINDINGS,
        2003,
        OCSF_ACTIVITY_CREATE,
        time_ms,
        original_time,
        evidence,
        product,
    );
    // Top-level finding status_id is independent triage lifecycle (1 = New), never compliance result.
    event.insert(
        "status_id".to_string(),
        JsonValue::Int(OCSF_FINDING_STATUS_NEW),
    );

    let mut compliance = BTreeMap::new();
    let mut unmapped = BTreeMap::new();
    let mut mapped_keys = BTreeSet::from(["observation", "record_id", "tenant_id"]);
    let mut unmapped_keys = BTreeSet::new();
    let mut truncated_fields = BTreeSet::new();
    let mut title: &str = "Compliance assessment";

    let mut result_status_id: Option<i64> = None;
    let mut result_status_label: Option<&'static str> = None;
    if let Some(JsonValue::Object(result)) = map.get("result")
        && let Some(JsonValue::Int(cid)) = result.get("status_id")
    {
        mapped_keys.insert("result");
        result_status_id = Some(*cid);
        compliance.insert("status_id".to_string(), JsonValue::Int(*cid));
        if let Some(label) = ocsf_compliance_status_caption(*cid) {
            result_status_label = Some(label);
            compliance.insert("status".to_string(), JsonValue::String(label.to_string()));
        }
    }

    let mut standards_list: Vec<String> = Vec::new();
    if let Some(mappings) = map.get("mappings") {
        let mut mappings_contributed = false;
        if let JsonValue::Array(items) = mappings {
            let mut standards = BTreeSet::new();
            let mut primary_control: Option<String> = None;
            for item in items {
                if let JsonValue::Object(entry) = item {
                    if let Some(JsonValue::String(fw)) = entry.get("framework")
                        && !fw.is_empty()
                    {
                        standards.insert(fw.clone());
                    }
                    if primary_control.is_none()
                        && let Some(JsonValue::String(ctrl)) = entry.get("control_id")
                        && !ctrl.is_empty()
                    {
                        primary_control = Some(ctrl.clone());
                    }
                }
            }
            if let Some(control) = primary_control {
                compliance.insert("control".to_string(), JsonValue::String(control));
                mappings_contributed = true;
            }
            if !standards.is_empty() {
                standards_list = standards.into_iter().collect();
                compliance.insert(
                    "standards".to_string(),
                    JsonValue::Array(
                        standards_list
                            .iter()
                            .cloned()
                            .map(JsonValue::String)
                            .collect(),
                    ),
                );
                mappings_contributed = true;
            }
        }
        if mappings_contributed {
            mapped_keys.insert("mappings");
        }
        preserve_in_unmapped(
            &mut unmapped,
            &mut unmapped_keys,
            &mut truncated_fields,
            "mappings",
            mappings,
        );
    }

    if let Some(check) = map.get("check") {
        if let JsonValue::Object(chk) = check
            && let Some(JsonValue::String(check_id)) = chk.get("check_id")
            && !check_id.is_empty()
        {
            mapped_keys.insert("check");
            title = check_id.as_str();
            let mut check_obj = BTreeMap::new();
            check_obj.insert("uid".to_string(), JsonValue::String(check_id.clone()));
            check_obj.insert("name".to_string(), JsonValue::String(check_id.clone()));
            if let Some(JsonValue::String(pack_version)) = chk.get("pack_version")
                && !pack_version.is_empty()
            {
                check_obj.insert(
                    "version".to_string(),
                    JsonValue::String(pack_version.clone()),
                );
            }
            if let Some(cid) = result_status_id {
                check_obj.insert("status_id".to_string(), JsonValue::Int(cid));
            }
            if let Some(label) = result_status_label {
                check_obj.insert("status".to_string(), JsonValue::String(label.to_string()));
            }
            if !standards_list.is_empty() {
                check_obj.insert(
                    "standards".to_string(),
                    JsonValue::Array(
                        standards_list
                            .iter()
                            .cloned()
                            .map(JsonValue::String)
                            .collect(),
                    ),
                );
            }
            compliance.insert(
                "checks".to_string(),
                JsonValue::Array(vec![JsonValue::Object(check_obj)]),
            );
        }
        preserve_in_unmapped(
            &mut unmapped,
            &mut unmapped_keys,
            &mut truncated_fields,
            "check",
            check,
        );
    }

    if let Some(observation) = map.get("observation") {
        preserve_in_unmapped(
            &mut unmapped,
            &mut unmapped_keys,
            &mut truncated_fields,
            "observation",
            observation,
        );
    }
    if let Some(result_val) = map.get("result") {
        preserve_in_unmapped(
            &mut unmapped,
            &mut unmapped_keys,
            &mut truncated_fields,
            "result",
            result_val,
        );
    }
    if let Some(policy_rev) = map.get("policy_revision_digest") {
        preserve_in_unmapped(
            &mut unmapped,
            &mut unmapped_keys,
            &mut truncated_fields,
            "policy_revision_digest",
            policy_rev,
        );
    }
    if let Some(subject) = map.get("subject") {
        preserve_in_unmapped(
            &mut unmapped,
            &mut unmapped_keys,
            &mut truncated_fields,
            "subject",
            subject,
        );
    }
    insert_verification_metadata(&mut unmapped, evidence);

    event.insert(
        "finding_info".to_string(),
        build_finding_info(evidence.record_id(), title, time_ms),
    );
    event.insert("compliance".to_string(), JsonValue::Object(compliance));
    event.insert("unmapped".to_string(), JsonValue::Object(unmapped));

    let (projected, projected_and_preserved, unmapped_preserved, unprojected) =
        build_manifest_partition(map, top_keys, &mapped_keys, &unmapped_keys);
    OcsfProjection {
        ocsf_version: OCSF_SCHEMA_VERSION,
        event: Some(JsonValue::Object(event)),
        manifest: OcsfCoverageManifest {
            ocsf_version: OCSF_SCHEMA_VERSION,
            profile: evidence.profile().as_str(),
            class_uid: Some(2003),
            projected_fields: projected,
            projected_and_preserved_fields: projected_and_preserved,
            unmapped_preserved_fields: unmapped_preserved,
            unprojected_native_fields: unprojected,
            unprojected_native_fields_omitted: 0,
            truncated_unmapped_fields: truncated_fields.into_iter().collect(),
            native_only_reason: None,
        },
    }
}

fn project_inventory(
    evidence: &SchemaValidatedEvidence,
    top_keys: &[String],
    product: &OcsfProductMetadata,
) -> OcsfProjection {
    let JsonValue::Object(map) = evidence.record() else {
        return native_only(
            evidence.profile(),
            top_keys,
            "evidence record is not a JSON object; cannot project to OCSF 5001",
        );
    };
    let Some((time_ms, original_time)) = extract_observation_time(map) else {
        return native_only(
            evidence.profile(),
            top_keys,
            "missing valid RFC 3339 observation.collected_at; cannot project to OCSF 5001",
        );
    };

    // OCSF 5001 applies to actual device/asset facts with a non-empty subject.id.
    let Some((subject_kind, subject_id)) = extract_subject_kind_and_id(map) else {
        return native_only(
            evidence.profile(),
            top_keys,
            "OCSF 5001 projects device/asset subjects with a subject.id; non-device inventory remains native",
        );
    };
    if (subject_kind != "device" && subject_kind != "asset") || subject_id.is_empty() {
        return native_only(
            evidence.profile(),
            top_keys,
            "OCSF 5001 projects device/asset subjects only; non-device inventory remains native",
        );
    }

    let mut event = base_ocsf_event(
        OCSF_CATEGORY_DISCOVERY,
        5001,
        OCSF_ACTIVITY_COLLECT,
        time_ms,
        original_time,
        evidence,
        product,
    );

    let mut device = BTreeMap::new();
    device.insert(
        "type_id".to_string(),
        JsonValue::Int(OCSF_DEVICE_TYPE_UNKNOWN),
    );
    device.insert("uid".to_string(), JsonValue::String(subject_id.to_string()));
    if let Some(JsonValue::Object(subj)) = map.get("subject") {
        if let Some(JsonValue::String(name)) = subj.get("name")
            && !name.is_empty()
        {
            device.insert("name".to_string(), JsonValue::String(name.clone()));
        }
        if let Some(JsonValue::String(hostname)) = subj.get("hostname")
            && !hostname.is_empty()
        {
            device.insert("hostname".to_string(), JsonValue::String(hostname.clone()));
        }
    }
    event.insert("device".to_string(), JsonValue::Object(device));

    let mut unmapped = BTreeMap::new();
    let mapped_keys = BTreeSet::from(["observation", "record_id", "subject", "tenant_id"]);
    let mut unmapped_keys = BTreeSet::new();
    let mut truncated_fields = BTreeSet::new();
    if let Some(observation) = map.get("observation") {
        preserve_in_unmapped(
            &mut unmapped,
            &mut unmapped_keys,
            &mut truncated_fields,
            "observation",
            observation,
        );
    }
    if let Some(subject) = map.get("subject") {
        preserve_in_unmapped(
            &mut unmapped,
            &mut unmapped_keys,
            &mut truncated_fields,
            "subject",
            subject,
        );
    }
    if let Some(digest) = map.get("snapshot_digest") {
        preserve_in_unmapped(
            &mut unmapped,
            &mut unmapped_keys,
            &mut truncated_fields,
            "snapshot_digest",
            digest,
        );
    }
    if let Some(inv_ver) = map.get("inventory_schema_version") {
        preserve_in_unmapped(
            &mut unmapped,
            &mut unmapped_keys,
            &mut truncated_fields,
            "inventory_schema_version",
            inv_ver,
        );
    }
    insert_verification_metadata(&mut unmapped, evidence);
    event.insert("unmapped".to_string(), JsonValue::Object(unmapped));

    let (projected, projected_and_preserved, unmapped_preserved, unprojected) =
        build_manifest_partition(map, top_keys, &mapped_keys, &unmapped_keys);
    OcsfProjection {
        ocsf_version: OCSF_SCHEMA_VERSION,
        event: Some(JsonValue::Object(event)),
        manifest: OcsfCoverageManifest {
            ocsf_version: OCSF_SCHEMA_VERSION,
            profile: evidence.profile().as_str(),
            class_uid: Some(5001),
            projected_fields: projected,
            projected_and_preserved_fields: projected_and_preserved,
            unmapped_preserved_fields: unmapped_preserved,
            unprojected_native_fields: unprojected,
            unprojected_native_fields_omitted: 0,
            truncated_unmapped_fields: truncated_fields.into_iter().collect(),
            native_only_reason: None,
        },
    }
}

fn is_valid_cve_id(alias: &str) -> bool {
    let bytes = alias.as_bytes();
    if bytes.len() < 13 {
        return false;
    }
    bytes[..4].eq_ignore_ascii_case(b"CVE-")
        && bytes[4..8].iter().all(u8::is_ascii_digit)
        && bytes[8] == b'-'
        && bytes[9..].iter().all(u8::is_ascii_digit)
}

fn is_valid_cwe_id(alias: &str) -> bool {
    let bytes = alias.as_bytes();
    if bytes.len() < 5 {
        return false;
    }
    bytes[..4].eq_ignore_ascii_case(b"CWE-") && bytes[4..].iter().all(u8::is_ascii_digit)
}

fn vulnerability_entry_from_alias(alias: &str) -> JsonValue {
    let (key, uid) = if is_valid_cve_id(alias) {
        ("cve", alias.to_ascii_uppercase())
    } else if is_valid_cwe_id(alias) {
        ("cwe", alias.to_ascii_uppercase())
    } else {
        ("advisory", alias.to_string())
    };
    let mut inner = BTreeMap::new();
    inner.insert("uid".to_string(), JsonValue::String(uid));
    let mut vuln = BTreeMap::new();
    vuln.insert(key.to_string(), JsonValue::Object(inner));
    JsonValue::Object(vuln)
}

fn project_vulnerability(
    evidence: &SchemaValidatedEvidence,
    top_keys: &[String],
    product: &OcsfProductMetadata,
) -> OcsfProjection {
    let JsonValue::Object(map) = evidence.record() else {
        return native_only(
            evidence.profile(),
            top_keys,
            "evidence record is not a JSON object; cannot project to OCSF 2002",
        );
    };
    let Some((time_ms, original_time)) = extract_observation_time(map) else {
        return native_only(
            evidence.profile(),
            top_keys,
            "missing valid RFC 3339 observation.collected_at; cannot project to OCSF 2002",
        );
    };

    let mut vulnerabilities = Vec::new();
    let mut title: Option<&str> = None;
    let mut used_advisory_fallback = false;

    if let Some(JsonValue::Array(aliases)) = map.get("vulnerability_aliases") {
        for item in aliases {
            if let JsonValue::String(alias) = item
                && !alias.is_empty()
            {
                if title.is_none() {
                    title = Some(alias.as_str());
                }
                vulnerabilities.push(vulnerability_entry_from_alias(alias));
            }
        }
    }

    if vulnerabilities.is_empty()
        && let Some(JsonValue::Object(source)) = map.get("advisory_source")
        && let Some(JsonValue::String(doc_id)) = source.get("document_id")
        && !doc_id.is_empty()
    {
        used_advisory_fallback = true;
        title = Some(doc_id.as_str());
        let mut adv = BTreeMap::new();
        adv.insert("uid".to_string(), JsonValue::String(doc_id.clone()));
        let mut vuln = BTreeMap::new();
        vuln.insert("advisory".to_string(), JsonValue::Object(adv));
        vulnerabilities.push(JsonValue::Object(vuln));
    }

    if vulnerabilities.is_empty() {
        return native_only(
            evidence.profile(),
            top_keys,
            "vulnerability-finding lacks CVE/CWE/advisory identifiers; cannot project to OCSF 2002",
        );
    }

    let mut event = base_ocsf_event(
        OCSF_CATEGORY_FINDINGS,
        2002,
        OCSF_ACTIVITY_CREATE,
        time_ms,
        original_time,
        evidence,
        product,
    );
    event.insert(
        "status_id".to_string(),
        JsonValue::Int(OCSF_FINDING_STATUS_NEW),
    );
    event.insert(
        "finding_info".to_string(),
        build_finding_info(
            evidence.record_id(),
            title.unwrap_or("Vulnerability finding"),
            time_ms,
        ),
    );
    event.insert(
        "vulnerabilities".to_string(),
        JsonValue::Array(vulnerabilities),
    );

    let mut unmapped = BTreeMap::new();
    let mut mapped_keys = BTreeSet::from(["observation", "record_id", "tenant_id"]);
    if used_advisory_fallback {
        mapped_keys.insert("advisory_source");
    } else {
        mapped_keys.insert("vulnerability_aliases");
    }
    let mut unmapped_keys = BTreeSet::new();
    let mut truncated_fields = BTreeSet::new();
    if let Some(observation) = map.get("observation") {
        preserve_in_unmapped(
            &mut unmapped,
            &mut unmapped_keys,
            &mut truncated_fields,
            "observation",
            observation,
        );
    }
    if let Some(source) = map.get("advisory_source") {
        preserve_in_unmapped(
            &mut unmapped,
            &mut unmapped_keys,
            &mut truncated_fields,
            "advisory_source",
            source,
        );
    }
    if let Some(subject) = map.get("subject") {
        preserve_in_unmapped(
            &mut unmapped,
            &mut unmapped_keys,
            &mut truncated_fields,
            "subject",
            subject,
        );
    }
    insert_verification_metadata(&mut unmapped, evidence);
    event.insert("unmapped".to_string(), JsonValue::Object(unmapped));

    let (projected, projected_and_preserved, unmapped_preserved, unprojected) =
        build_manifest_partition(map, top_keys, &mapped_keys, &unmapped_keys);
    OcsfProjection {
        ocsf_version: OCSF_SCHEMA_VERSION,
        event: Some(JsonValue::Object(event)),
        manifest: OcsfCoverageManifest {
            ocsf_version: OCSF_SCHEMA_VERSION,
            profile: evidence.profile().as_str(),
            class_uid: Some(2002),
            projected_fields: projected,
            projected_and_preserved_fields: projected_and_preserved,
            unmapped_preserved_fields: unmapped_preserved,
            unprojected_native_fields: unprojected,
            unprojected_native_fields_omitted: 0,
            truncated_unmapped_fields: truncated_fields.into_iter().collect(),
            native_only_reason: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;
    use alloc::string::ToString;
    use alloc::vec;

    use munio_contracts::mcj1::{JsonValue, MCJ1_MAX_DEPTH};

    use super::*;

    fn make_validated(profile: EvidenceProfile, record: JsonValue) -> SchemaValidatedEvidence {
        SchemaValidatedEvidence::new_for_test(profile, record)
    }

    fn assert_disjoint_complete_partition(record: &JsonValue, manifest: &OcsfCoverageManifest) {
        let JsonValue::Object(map) = record else {
            return;
        };
        let expected: BTreeSet<String> = map.keys().cloned().collect();
        let proj: BTreeSet<String> = manifest
            .projected_fields
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let both: BTreeSet<String> = manifest
            .projected_and_preserved_fields
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let unmap: BTreeSet<String> = manifest
            .unmapped_preserved_fields
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let unproj: BTreeSet<String> = manifest.unprojected_native_fields.iter().cloned().collect();
        assert!(proj.is_disjoint(&both), "projected vs dual-mapped overlap");
        assert!(proj.is_disjoint(&unmap), "projected vs unmapped overlap");
        assert!(
            proj.is_disjoint(&unproj),
            "projected vs unprojected overlap"
        );
        assert!(both.is_disjoint(&unmap), "dual-mapped vs unmapped overlap");
        assert!(
            both.is_disjoint(&unproj),
            "dual-mapped vs unprojected overlap"
        );
        assert!(
            unmap.is_disjoint(&unproj),
            "unmapped vs unprojected overlap"
        );
        let mut union = BTreeSet::new();
        union.extend(proj);
        union.extend(both);
        union.extend(unmap);
        union.extend(unproj);
        assert_eq!(union, expected);
    }

    fn valid_obs() -> JsonValue {
        let mut obs = BTreeMap::new();
        obs.insert("method".to_string(), JsonValue::String("agent".to_string()));
        obs.insert(
            "collected_at".to_string(),
            JsonValue::String("2026-12-01T00:00:00Z".to_string()),
        );
        JsonValue::Object(obs)
    }

    #[test]
    fn compliance_inventory_vulnerability_and_native_only_projections_are_exact() {
        // Compliance assessment with result/check/mappings/policy_revision_digest/subject.
        let mut res = BTreeMap::new();
        res.insert("status_id".to_string(), JsonValue::Int(1));
        let mut chk = BTreeMap::new();
        chk.insert(
            "check_id".to_string(),
            JsonValue::String("chk-1".to_string()),
        );
        chk.insert(
            "pack_version".to_string(),
            JsonValue::String("0.2.0".to_string()),
        );
        let mut map_entry = BTreeMap::new();
        map_entry.insert(
            "framework".to_string(),
            JsonValue::String("CIS".to_string()),
        );
        map_entry.insert(
            "control_id".to_string(),
            JsonValue::String("1.1".to_string()),
        );
        let mut subj = BTreeMap::new();
        subj.insert("kind".to_string(), JsonValue::String("asset".to_string()));
        subj.insert("id".to_string(), JsonValue::String("asset-1".to_string()));

        let mut rec = BTreeMap::new();
        rec.insert(
            "record_id".to_string(),
            JsonValue::String("rec-1".to_string()),
        );
        rec.insert(
            "tenant_id".to_string(),
            JsonValue::String("tenant-1".to_string()),
        );
        rec.insert("observation".to_string(), valid_obs());
        rec.insert("result".to_string(), JsonValue::Object(res));
        rec.insert("check".to_string(), JsonValue::Object(chk));
        rec.insert(
            "mappings".to_string(),
            JsonValue::Array(vec![JsonValue::Object(map_entry)]),
        );
        rec.insert(
            "policy_revision_digest".to_string(),
            JsonValue::String("pol-1".to_string()),
        );
        rec.insert("subject".to_string(), JsonValue::Object(subj));
        rec.insert(
            "signature".to_string(),
            JsonValue::String("sig".to_string()),
        );

        let comp_ev = make_validated(
            EvidenceProfile::ComplianceAssessment,
            JsonValue::Object(rec),
        );
        assert_eq!(comp_ev.ocsf_class_uid(), Some(2003));
        let comp = project_to_ocsf(&comp_ev);
        assert_eq!(comp.manifest.class_uid, Some(2003));
        assert_eq!(
            comp.manifest.projected_and_preserved_fields,
            vec!["check", "mappings", "observation", "result"]
        );
        assert_eq!(
            comp.manifest.unmapped_preserved_fields,
            vec!["policy_revision_digest", "subject"]
        );
        assert_eq!(
            comp.manifest.unprojected_native_fields,
            vec!["signature".to_string()]
        );
        assert!(comp.manifest.truncated_unmapped_fields.is_empty());
        assert_disjoint_complete_partition(comp_ev.record(), &comp.manifest);
        let Some(JsonValue::Object(ev)) = comp.event else {
            return;
        };
        assert_eq!(ev.get("class_uid"), Some(&JsonValue::Int(2003)));
        assert_eq!(ev.get("category_uid"), Some(&JsonValue::Int(2)));
        assert_eq!(ev.get("activity_id"), Some(&JsonValue::Int(1)));
        assert_eq!(ev.get("type_uid"), Some(&JsonValue::Int(200301)));
        assert_eq!(ev.get("severity_id"), Some(&JsonValue::Int(0)));
        assert_eq!(ev.get("status_id"), Some(&JsonValue::Int(1)));
        assert!(ev.contains_key("time"));
        assert!(ev.contains_key("finding_info"));
        if let Some(JsonValue::Object(unm)) = ev.get("unmapped") {
            assert_eq!(
                unm.get("munio_verification_state"),
                Some(&JsonValue::String("unverified_schema_only".to_string()))
            );
            assert!(unm.contains_key("policy_revision_digest"));
            assert!(unm.contains_key("subject"));
        } else {
            return;
        }
        if let Some(JsonValue::Object(c)) = ev.get("compliance") {
            assert_eq!(
                c.get("status"),
                Some(&JsonValue::String("Pass".to_string()))
            );
            assert_eq!(c.get("status_id"), Some(&JsonValue::Int(1)));
            let mut expected_check = BTreeMap::new();
            expected_check.insert("uid".to_string(), JsonValue::String("chk-1".to_string()));
            expected_check.insert("name".to_string(), JsonValue::String("chk-1".to_string()));
            expected_check.insert(
                "version".to_string(),
                JsonValue::String("0.2.0".to_string()),
            );
            expected_check.insert("status_id".to_string(), JsonValue::Int(1));
            expected_check.insert("status".to_string(), JsonValue::String("Pass".to_string()));
            expected_check.insert(
                "standards".to_string(),
                JsonValue::Array(vec![JsonValue::String("CIS".to_string())]),
            );
            assert_eq!(
                c.get("checks"),
                Some(&JsonValue::Array(vec![JsonValue::Object(expected_check)]))
            );
            assert_eq!(
                c.get("control"),
                Some(&JsonValue::String("1.1".to_string()))
            );
            assert_eq!(
                c.get("standards"),
                Some(&JsonValue::Array(vec![JsonValue::String(
                    "CIS".to_string()
                )]))
            );
            assert!(!c.contains_key("check"));
            assert!(!c.contains_key("controls"));
        }

        // Inventory with device subject + name/hostname -> 5001.
        let mut subj_dev = BTreeMap::new();
        subj_dev.insert("kind".to_string(), JsonValue::String("device".to_string()));
        subj_dev.insert("id".to_string(), JsonValue::String("dev-1".to_string()));
        subj_dev.insert("name".to_string(), JsonValue::String("ward-01".to_string()));
        subj_dev.insert(
            "hostname".to_string(),
            JsonValue::String("ward-01.local".to_string()),
        );
        let mut inv_rec = BTreeMap::new();
        inv_rec.insert("observation".to_string(), valid_obs());
        inv_rec.insert("subject".to_string(), JsonValue::Object(subj_dev));
        inv_rec.insert(
            "snapshot_digest".to_string(),
            JsonValue::String("sha256:abc".to_string()),
        );
        inv_rec.insert(
            "inventory_schema_version".to_string(),
            JsonValue::String("0.2".to_string()),
        );
        let inv_ev = make_validated(
            EvidenceProfile::InventoryObservation,
            JsonValue::Object(inv_rec),
        );
        assert_eq!(inv_ev.ocsf_class_uid(), Some(5001));
        let inv_dev = project_to_ocsf(&inv_ev);
        assert_eq!(inv_dev.manifest.class_uid, Some(5001));
        assert_eq!(
            inv_dev.manifest.projected_and_preserved_fields,
            vec!["observation", "subject"]
        );
        assert_eq!(
            inv_dev.manifest.unmapped_preserved_fields,
            vec!["inventory_schema_version", "snapshot_digest"]
        );
        assert!(inv_dev.manifest.truncated_unmapped_fields.is_empty());
        assert_disjoint_complete_partition(inv_ev.record(), &inv_dev.manifest);
        if let Some(JsonValue::Object(ev)) = inv_dev.event {
            assert_eq!(ev.get("type_uid"), Some(&JsonValue::Int(500102)));
            assert!(!ev.contains_key("snapshot_digest"));
            assert!(ev.contains_key("unmapped"));
            if let Some(JsonValue::Object(dev)) = ev.get("device") {
                assert_eq!(dev.get("type_id"), Some(&JsonValue::Int(0)));
                assert_eq!(
                    dev.get("uid"),
                    Some(&JsonValue::String("dev-1".to_string()))
                );
                assert_eq!(
                    dev.get("name"),
                    Some(&JsonValue::String("ward-01".to_string()))
                );
                assert_eq!(
                    dev.get("hostname"),
                    Some(&JsonValue::String("ward-01.local".to_string()))
                );
            }
        }

        // Inventory with non-device subject -> native-only (and eligible_ocsf_class_uid == None).
        let mut subj_svc = BTreeMap::new();
        subj_svc.insert("kind".to_string(), JsonValue::String("service".to_string()));
        subj_svc.insert("id".to_string(), JsonValue::String("svc-1".to_string()));
        let mut inv_svc_rec = BTreeMap::new();
        inv_svc_rec.insert("observation".to_string(), valid_obs());
        inv_svc_rec.insert("subject".to_string(), JsonValue::Object(subj_svc));
        let inv_svc_ev = make_validated(
            EvidenceProfile::InventoryObservation,
            JsonValue::Object(inv_svc_rec),
        );
        assert_eq!(inv_svc_ev.ocsf_class_uid(), None);
        let inv_svc = project_to_ocsf(&inv_svc_ev);
        assert_eq!(inv_svc.manifest.class_uid, None);
        assert!(inv_svc.event.is_none());
        assert!(inv_svc.manifest.native_only_reason.is_some());
        assert_disjoint_complete_partition(inv_svc_ev.record(), &inv_svc.manifest);

        // Inventory with malformed / missing observation or subject -> native-only without panicking.
        for bad_val in [
            JsonValue::Null,
            JsonValue::Object(BTreeMap::new()),
            {
                let mut m = BTreeMap::new();
                m.insert("observation".to_string(), valid_obs());
                m.insert("subject".to_string(), JsonValue::Null);
                JsonValue::Object(m)
            },
            {
                let mut bad_kind = BTreeMap::new();
                bad_kind.insert("kind".to_string(), JsonValue::Int(7));
                bad_kind.insert("id".to_string(), JsonValue::String("x".to_string()));
                let mut m = BTreeMap::new();
                m.insert("observation".to_string(), valid_obs());
                m.insert("subject".to_string(), JsonValue::Object(bad_kind));
                JsonValue::Object(m)
            },
            {
                let mut empty_id = BTreeMap::new();
                empty_id.insert("kind".to_string(), JsonValue::String("device".to_string()));
                empty_id.insert("id".to_string(), JsonValue::String(String::new()));
                let mut m = BTreeMap::new();
                m.insert("observation".to_string(), valid_obs());
                m.insert("subject".to_string(), JsonValue::Object(empty_id));
                JsonValue::Object(m)
            },
        ] {
            let ev = make_validated(EvidenceProfile::InventoryObservation, bad_val);
            assert_eq!(ev.ocsf_class_uid(), None);
            assert_eq!(project_to_ocsf(&ev).manifest.class_uid, None);
        }

        // Vulnerability finding with CVE, CWE, and GHSA aliases -> 2002.
        let mut vuln_src = BTreeMap::new();
        vuln_src.insert(
            "document_id".to_string(),
            JsonValue::String("ADV-1".to_string()),
        );
        let mut vuln_rec = BTreeMap::new();
        vuln_rec.insert("observation".to_string(), valid_obs());
        vuln_rec.insert(
            "vulnerability_aliases".to_string(),
            JsonValue::Array(vec![
                JsonValue::String("CVE-2026-0001".to_string()),
                JsonValue::String("CWE-79".to_string()),
                JsonValue::String("GHSA-1234-5678".to_string()),
            ]),
        );
        vuln_rec.insert("advisory_source".to_string(), JsonValue::Object(vuln_src));
        let vuln_ev = make_validated(
            EvidenceProfile::VulnerabilityFinding,
            JsonValue::Object(vuln_rec),
        );
        assert_eq!(vuln_ev.ocsf_class_uid(), Some(2002));
        let vuln = project_to_ocsf(&vuln_ev);
        assert_eq!(vuln.manifest.class_uid, Some(2002));
        assert_eq!(
            vuln.manifest.unmapped_preserved_fields,
            vec!["advisory_source"]
        );
        assert_disjoint_complete_partition(vuln_ev.record(), &vuln.manifest);
        if let Some(JsonValue::Object(ev)) = vuln.event {
            assert_eq!(ev.get("type_uid"), Some(&JsonValue::Int(200201)));
            assert!(!ev.contains_key("advisory_source"));
            assert!(ev.contains_key("unmapped"));
            if let Some(JsonValue::Array(items)) = ev.get("vulnerabilities") {
                assert_eq!(items.len(), 3);
            }
        }

        // Minimal vulnerability finding without advisory_source or subject still retains verification state under `unmapped`.
        let mut min_vuln_rec = BTreeMap::new();
        min_vuln_rec.insert("observation".to_string(), valid_obs());
        min_vuln_rec.insert(
            "vulnerability_aliases".to_string(),
            JsonValue::Array(vec![JsonValue::String("CVE-2026-0001".to_string())]),
        );
        let min_vuln_ev = make_validated(
            EvidenceProfile::VulnerabilityFinding,
            JsonValue::Object(min_vuln_rec),
        );
        let min_vuln_proj = project_to_ocsf(&min_vuln_ev);
        assert_disjoint_complete_partition(min_vuln_ev.record(), &min_vuln_proj.manifest);
        if let Some(JsonValue::Object(ev)) = min_vuln_proj.event
            && let Some(JsonValue::Object(unm)) = ev.get("unmapped")
        {
            assert_eq!(
                unm.get("munio_verification_state"),
                Some(&JsonValue::String("unverified_schema_only".to_string()))
            );
            assert!(!unm.contains_key("advisory_source"));
            assert!(!unm.contains_key("subject"));
        }

        // Vulnerability finding with empty aliases falls back to advisory_source.document_id
        // and carries advisory_source under `unmapped`.
        let mut fallback_src = BTreeMap::new();
        fallback_src.insert(
            "document_id".to_string(),
            JsonValue::String("CSAF-2026-99".to_string()),
        );
        let mut fallback_rec = BTreeMap::new();
        fallback_rec.insert("observation".to_string(), valid_obs());
        fallback_rec.insert(
            "vulnerability_aliases".to_string(),
            JsonValue::Array(vec![]),
        );
        fallback_rec.insert(
            "advisory_source".to_string(),
            JsonValue::Object(fallback_src),
        );
        let fallback_ev = make_validated(
            EvidenceProfile::VulnerabilityFinding,
            JsonValue::Object(fallback_rec),
        );
        assert_eq!(fallback_ev.ocsf_class_uid(), Some(2002));
        let fallback_proj = project_to_ocsf(&fallback_ev);
        assert_eq!(fallback_proj.manifest.class_uid, Some(2002));
        assert_eq!(
            fallback_proj.manifest.projected_and_preserved_fields,
            vec!["advisory_source", "observation"]
        );
        assert_eq!(
            fallback_proj.manifest.unprojected_native_fields,
            vec!["vulnerability_aliases".to_string()]
        );
        assert!(
            !fallback_proj
                .manifest
                .projected_fields
                .contains(&"vulnerability_aliases")
        );
        assert_disjoint_complete_partition(fallback_ev.record(), &fallback_proj.manifest);
        if let Some(JsonValue::Object(ev)) = fallback_proj.event {
            assert!(ev.contains_key("unmapped"));
        }

        // Vulnerability finding without any identifier or without valid observation -> native-only.
        let empty_vuln = make_validated(
            EvidenceProfile::VulnerabilityFinding,
            JsonValue::Object(BTreeMap::new()),
        );
        assert_eq!(empty_vuln.ocsf_class_uid(), None);
        assert_eq!(project_to_ocsf(&empty_vuln).manifest.class_uid, None);

        let mut no_id_vuln_map = BTreeMap::new();
        no_id_vuln_map.insert("observation".to_string(), valid_obs());
        no_id_vuln_map.insert(
            "vulnerability_aliases".to_string(),
            JsonValue::Array(vec![]),
        );
        let no_id_vuln = make_validated(
            EvidenceProfile::VulnerabilityFinding,
            JsonValue::Object(no_id_vuln_map),
        );
        assert_eq!(no_id_vuln.ocsf_class_uid(), None);
        assert_eq!(project_to_ocsf(&no_id_vuln).manifest.class_uid, None);

        // Compliance without object or without valid observation -> native-only.
        let non_obj_comp = make_validated(EvidenceProfile::ComplianceAssessment, JsonValue::Null);
        assert_eq!(non_obj_comp.ocsf_class_uid(), None);
        assert_eq!(project_to_ocsf(&non_obj_comp).manifest.class_uid, None);

        let no_obs_comp = make_validated(
            EvidenceProfile::ComplianceAssessment,
            JsonValue::Object(BTreeMap::new()),
        );
        assert_eq!(no_obs_comp.ocsf_class_uid(), None);
        assert_eq!(project_to_ocsf(&no_obs_comp).manifest.class_uid, None);

        let non_obj_vuln = make_validated(EvidenceProfile::VulnerabilityFinding, JsonValue::Null);
        assert_eq!(project_to_ocsf(&non_obj_vuln).manifest.class_uid, None);

        // Minimal compliance with observation only -> 2003 with default title and verification state.
        let mut min_comp_map = BTreeMap::new();
        min_comp_map.insert("observation".to_string(), valid_obs());
        let min_comp_ev = make_validated(
            EvidenceProfile::ComplianceAssessment,
            JsonValue::Object(min_comp_map),
        );
        assert_eq!(min_comp_ev.ocsf_class_uid(), Some(2003));
        assert_eq!(project_to_ocsf(&min_comp_ev).manifest.class_uid, Some(2003));

        // Minimal inventory with asset subject -> 5001.
        let mut min_inv_subj = BTreeMap::new();
        min_inv_subj.insert("kind".to_string(), JsonValue::String("asset".to_string()));
        min_inv_subj.insert("id".to_string(), JsonValue::String("asset-2".to_string()));
        let mut min_inv = BTreeMap::new();
        min_inv.insert("observation".to_string(), valid_obs());
        min_inv.insert("subject".to_string(), JsonValue::Object(min_inv_subj));
        let min_inv_ev = make_validated(
            EvidenceProfile::InventoryObservation,
            JsonValue::Object(min_inv),
        );
        assert_eq!(min_inv_ev.ocsf_class_uid(), Some(5001));
        assert_eq!(project_to_ocsf(&min_inv_ev).manifest.class_uid, Some(5001));

        // Native-only profiles return None.
        let mut obs_only = BTreeMap::new();
        obs_only.insert("observation".to_string(), valid_obs());
        for native_profile in [
            EvidenceProfile::ExecutionReceipt,
            EvidenceProfile::AttestationAppraisal,
        ] {
            let ev = make_validated(native_profile, JsonValue::Object(obs_only.clone()));
            assert_eq!(ev.ocsf_class_uid(), None);
            let proj = project_to_ocsf(&ev);
            assert_eq!(proj.manifest.class_uid, None);
            assert!(proj.event.is_none());
            assert!(proj.manifest.native_only_reason.is_some());
            assert_disjoint_complete_partition(ev.record(), &proj.manifest);
        }
    }

    #[test]
    fn cve_and_cwe_alias_classification_is_case_insensitive_and_strict() {
        for (alias, expected_key, expected_uid) in [
            ("CVE-2026-0001", "cve", "CVE-2026-0001"),
            ("cve-2026-12345", "cve", "CVE-2026-12345"),
            ("Cve-1999-0001", "cve", "CVE-1999-0001"),
            ("CVE-2026-123", "advisory", "CVE-2026-123"),
            ("cve-2026-123", "advisory", "cve-2026-123"),
            ("CVE-garbage", "advisory", "CVE-garbage"),
            ("CVE-2026-abcd", "advisory", "CVE-2026-abcd"),
            ("CVE-20ab-0001", "advisory", "CVE-20ab-0001"),
            ("CVE-2026_0001", "advisory", "CVE-2026_0001"),
            ("CWE-7", "cwe", "CWE-7"),
            ("CWE-79", "cwe", "CWE-79"),
            ("cwe-1234", "cwe", "CWE-1234"),
            ("CwE-89", "cwe", "CWE-89"),
            ("CWE-", "advisory", "CWE-"),
            ("CWE-abc", "advisory", "CWE-abc"),
            ("CWE-79a", "advisory", "CWE-79a"),
            ("GHSA-1234-5678", "advisory", "GHSA-1234-5678"),
            ("ghsa-abcd-efgh", "advisory", "ghsa-abcd-efgh"),
        ] {
            let entry = vulnerability_entry_from_alias(alias);
            assert!(
                matches!(entry, JsonValue::Object(_)),
                "expected object for alias {alias}"
            );
            if let JsonValue::Object(obj) = entry {
                assert!(
                    obj.contains_key(expected_key),
                    "alias `{alias}` must classify under `{expected_key}`, got {obj:?}"
                );
                assert_eq!(obj.len(), 1);
                if let Some(JsonValue::Object(inner)) = obj.get(expected_key) {
                    assert_eq!(
                        inner.get("uid"),
                        Some(&JsonValue::String(expected_uid.to_string())),
                        "alias `{alias}` must emit uid `{expected_uid}`"
                    );
                } else {
                    assert!(
                        matches!(obj.get(expected_key), Some(JsonValue::Object(_))),
                        "expected nested object for `{expected_key}`"
                    );
                }
            }
        }
    }

    #[test]
    fn unmapped_depth_headroom_truncates_max_depth_inputs_without_failing_mcj1_encoding() {
        // Build an array/object nested to exact MCJ1_MAX_DEPTH - 2 inside `subject`
        // (so the full evidence object is at exact MCJ1_MAX_DEPTH = 64).
        let mut deep_leaf = JsonValue::String("deep".to_string());
        for i in 0..(MCJ1_MAX_DEPTH - 2) {
            if i % 2 == 0 {
                let mut m = BTreeMap::new();
                m.insert("n".to_string(), deep_leaf);
                deep_leaf = JsonValue::Object(m);
            } else {
                deep_leaf = JsonValue::Array(vec![deep_leaf]);
            }
        }
        let mut subj = BTreeMap::new();
        subj.insert("kind".to_string(), JsonValue::String("device".to_string()));
        subj.insert("id".to_string(), JsonValue::String("dev-deep".to_string()));
        subj.insert("extra".to_string(), deep_leaf);

        let mut rec = BTreeMap::new();
        rec.insert("observation".to_string(), valid_obs());
        rec.insert("subject".to_string(), JsonValue::Object(subj));
        let full_val = JsonValue::Object(rec);
        // Confirm the input itself is valid MCJ-1 at the boundary.
        assert!(full_val.to_canonical_string().is_ok());

        let ev = make_validated(EvidenceProfile::InventoryObservation, full_val);
        let proj = project_to_ocsf(&ev);
        assert_eq!(proj.manifest.truncated_unmapped_fields, vec!["subject"]);
        assert!(proj.event.is_some());
        if let Some(event) = proj.event {
            // Standalone serialization succeeds.
            assert!(event.to_canonical_string().is_ok());
            // CLI-wrapped serialization (`root -> ocsf_projection -> event`) also succeeds!
            let mut ocsf_wrapper = BTreeMap::new();
            ocsf_wrapper.insert("event".to_string(), event);
            let mut cli_root = BTreeMap::new();
            cli_root.insert(
                "ocsf_projection".to_string(),
                JsonValue::Object(ocsf_wrapper),
            );
            assert!(JsonValue::Object(cli_root).to_canonical_string().is_ok());
        }

        // A moderately nested (depth 20) input is preserved verbatim with zero truncation.
        let mut mid = JsonValue::String("ok".to_string());
        for _ in 0..20 {
            let mut m = BTreeMap::new();
            m.insert("k".to_string(), mid);
            mid = JsonValue::Object(m);
        }
        let mut subj_mid = BTreeMap::new();
        subj_mid.insert("kind".to_string(), JsonValue::String("device".to_string()));
        subj_mid.insert("id".to_string(), JsonValue::String("dev-mid".to_string()));
        subj_mid.insert("extra".to_string(), mid);
        let mut rec_mid = BTreeMap::new();
        rec_mid.insert("observation".to_string(), valid_obs());
        rec_mid.insert("subject".to_string(), JsonValue::Object(subj_mid));
        let ev_mid = make_validated(
            EvidenceProfile::InventoryObservation,
            JsonValue::Object(rec_mid),
        );
        let proj_mid = project_to_ocsf(&ev_mid);
        assert!(proj_mid.manifest.truncated_unmapped_fields.is_empty());
    }

    #[test]
    fn ocsf_compliance_status_captions_cover_all_supported_ids() {
        assert_eq!(ocsf_compliance_status_caption(0), Some("Unknown"));
        assert_eq!(ocsf_compliance_status_caption(1), Some("Pass"));
        assert_eq!(ocsf_compliance_status_caption(2), Some("Warning"));
        assert_eq!(ocsf_compliance_status_caption(3), Some("Fail"));
        assert_eq!(ocsf_compliance_status_caption(99), Some("Other"));
        assert_eq!(ocsf_compliance_status_caption(4), None);
        assert_eq!(ocsf_compliance_status_caption(-1), None);
    }

    #[test]
    fn fit_within_budget_truncates_unmapped_and_degrades_deterministically() {
        let make_valid_compliance_record = |record_id: &str,
                                            tenant_id: &str,
                                            subject_extras: Vec<(&str, JsonValue)>,
                                            check_extras: Vec<(&str, JsonValue)>|
         -> SchemaValidatedEvidence {
            let mut authority = BTreeMap::new();
            authority.insert(
                "source".to_string(),
                JsonValue::String("server".to_string()),
            );
            authority.insert(
                "executed_via".to_string(),
                JsonValue::String("server-agent".to_string()),
            );
            authority.insert(
                "origin".to_string(),
                JsonValue::String("native".to_string()),
            );
            authority.insert("import_ref".to_string(), JsonValue::Null);

            let mut sig = BTreeMap::new();
            sig.insert(
                "signer".to_string(),
                JsonValue::String("agent-01".to_string()),
            );
            sig.insert(
                "algorithm".to_string(),
                JsonValue::String("ml-dsa-65".to_string()),
            );
            sig.insert(
                "digest".to_string(),
                JsonValue::String(
                    "sha256:1111111111111111111111111111111111111111111111111111111111111111"
                        .to_string(),
                ),
            );

            let mut subj = BTreeMap::new();
            subj.insert("kind".to_string(), JsonValue::String("asset".to_string()));
            subj.insert("id".to_string(), JsonValue::String("a-1".to_string()));
            for (k, v) in subject_extras {
                subj.insert(k.to_string(), v);
            }

            let mut res = BTreeMap::new();
            res.insert("status".to_string(), JsonValue::String("fail".to_string()));
            res.insert("status_id".to_string(), JsonValue::Int(3));

            let mut chk = BTreeMap::new();
            chk.insert(
                "check_id".to_string(),
                JsonValue::String("chk-1".to_string()),
            );
            chk.insert(
                "pack_id".to_string(),
                JsonValue::String("pack-1".to_string()),
            );
            chk.insert(
                "pack_version".to_string(),
                JsonValue::String("0.2.0".to_string()),
            );
            for (k, v) in check_extras {
                chk.insert(k.to_string(), v);
            }

            let mut rec = BTreeMap::new();
            rec.insert(
                "schema_version".to_string(),
                JsonValue::String("0.2".to_string()),
            );
            rec.insert(
                "record_id".to_string(),
                JsonValue::String(record_id.to_string()),
            );
            rec.insert(
                "tenant_id".to_string(),
                JsonValue::String(tenant_id.to_string()),
            );
            rec.insert("authority".to_string(), JsonValue::Object(authority));
            rec.insert("critical_extensions".to_string(), JsonValue::Array(vec![]));
            rec.insert("signature".to_string(), JsonValue::Object(sig));
            rec.insert("subject".to_string(), JsonValue::Object(subj));
            rec.insert(
                "profile".to_string(),
                JsonValue::String("compliance-assessment".to_string()),
            );
            rec.insert("observation".to_string(), valid_obs());
            rec.insert("result".to_string(), JsonValue::Object(res));
            rec.insert(
                "policy_revision_digest".to_string(),
                JsonValue::String(
                    "sha256:2222222222222222222222222222222222222222222222222222222222222222"
                        .to_string(),
                ),
            );
            rec.insert("check".to_string(), JsonValue::Object(chk));
            rec.insert("mappings".to_string(), JsonValue::Array(vec![]));

            let raw_ok = JsonValue::Object(rec).to_canonical_string();
            assert_eq!(raw_ok.as_ref().err(), None);
            let raw = raw_ok.unwrap_or_default();
            let validated = crate::verifier::validate_evidence_schema_bytes(raw.as_bytes());
            assert_eq!(validated.as_ref().err(), None);
            validated.unwrap_or_else(|_| {
                make_validated(EvidenceProfile::ComplianceAssessment, JsonValue::Null)
            })
        };

        // Build a schema-valid canonical 0.2 compliance record with two large preserved unmapped
        // fields (`subject` with a 400-byte extra member and `check` with a 60-element array).
        let ev = make_valid_compliance_record(
            "rec-b",
            "ten-b",
            vec![("blob", JsonValue::String("x".repeat(400)))],
            vec![(
                "items",
                JsonValue::Array((0..60).map(JsonValue::Int).collect()),
            )],
        );

        // 1. Tight string-byte budget truncates `subject` (400-byte blob) while keeping event intact.
        let mut proj_str = project_to_ocsf(&ev);
        let full_usage = measure_json_budget(&proj_str.to_json_object());
        let target_str = full_usage.string_bytes - 200;
        assert!(
            proj_str
                .fit_within_budget(full_usage.nodes + 100, target_str)
                .is_ok()
        );
        assert!(proj_str.event.is_some());
        assert_eq!(proj_str.manifest.class_uid, Some(2003));
        assert_eq!(proj_str.manifest.truncated_unmapped_fields, vec!["subject"]);
        let post_str = measure_json_budget(&proj_str.to_json_object());
        assert!(post_str.fits(full_usage.nodes + 100, target_str));
        assert_disjoint_complete_partition(ev.record(), &proj_str.manifest);
        if let Some(JsonValue::Object(ev_obj)) = &proj_str.event
            && let Some(JsonValue::Object(unm)) = ev_obj.get("unmapped")
        {
            assert!(unm.contains_key("munio_verification_state"));
            assert!(unm.get("subject").is_some_and(is_truncation_sentinel));
            assert!(!unm.get("check").is_some_and(is_truncation_sentinel));
        }

        // 2. Tight node budget truncates `check` (60-element array) while keeping `subject` intact.
        let mut proj_nodes = project_to_ocsf(&ev);
        let target_nodes = full_usage.nodes - 30;
        assert!(
            proj_nodes
                .fit_within_budget(target_nodes, full_usage.string_bytes + 1000)
                .is_ok()
        );
        assert!(proj_nodes.event.is_some());
        assert_eq!(proj_nodes.manifest.truncated_unmapped_fields, vec!["check"]);
        let post_nodes = measure_json_budget(&proj_nodes.to_json_object());
        assert!(post_nodes.fits(target_nodes, full_usage.string_bytes + 1000));
        if let Some(JsonValue::Object(ev_obj)) = &proj_nodes.event
            && let Some(JsonValue::Object(unm)) = ev_obj.get("unmapped")
        {
            assert!(unm.get("check").is_some_and(is_truncation_sentinel));
            assert!(!unm.get("subject").is_some_and(is_truncation_sentinel));
        }

        // 3. Equal-savings tie-break picks lexicographically smaller key
        //    (`check` before `subject`) when both preserved unmapped entries have identical
        //    `(nodes, string_bytes)` budgets on a schema-valid canonical 0.2 record.
        //    Base budgets:
        //      check:   4 nodes (object + 3 strings), 43 string bytes
        //      subject: 3 nodes (object + 2 strings), 14 string bytes
        //    Adding 1 extra member (`p`, 300B -> +1 node, +301B) to `check` yields 5 nodes, 344B.
        //    Adding 2 extra members (`p1`, 0B -> +1 node, +2B; `p2`, 326B -> +1 node, +328B) to
        //    `subject` yields 5 nodes, 344B.
        let tie_ev = make_valid_compliance_record(
            "rec-tie",
            "ten-tie",
            vec![
                ("p1", JsonValue::String(String::new())),
                ("p2", JsonValue::String("b".repeat(326))),
            ],
            vec![("p", JsonValue::String("a".repeat(300)))],
        );
        let mut proj_tie = project_to_ocsf(&tie_ev);
        if let Some(JsonValue::Object(ev_obj)) = &proj_tie.event
            && let Some(JsonValue::Object(unm)) = ev_obj.get("unmapped")
        {
            let chk_u = unm.get("check").map(measure_json_budget);
            let sub_u = unm.get("subject").map(measure_json_budget);
            assert!(chk_u.is_some());
            assert_eq!(chk_u, sub_u);
        }
        let tie_usage = measure_json_budget(&proj_tie.to_json_object());
        assert!(
            proj_tie
                .fit_within_budget(tie_usage.nodes + 100, tie_usage.string_bytes - 100)
                .is_ok()
        );
        assert_eq!(proj_tie.manifest.truncated_unmapped_fields, vec!["check"]);

        // 4. Budget smaller than base OCSF event degrades cleanly to native_only with full key set.
        let mut proj_degrade = project_to_ocsf(&ev);
        assert!(proj_degrade.fit_within_budget(40, 600).is_ok());
        assert!(proj_degrade.event.is_none());
        assert_eq!(proj_degrade.manifest.class_uid, None);
        assert!(proj_degrade.manifest.native_only_reason.is_some());
        assert!(proj_degrade.manifest.truncated_unmapped_fields.is_empty());
        assert_eq!(proj_degrade.manifest.unprojected_native_fields_omitted, 0);
        assert_disjoint_complete_partition(ev.record(), &proj_degrade.manifest);
        let degraded_json = proj_degrade.to_json_object();
        assert!(measure_json_budget(&degraded_json).fits(40, 600));
        if let JsonValue::Object(ref map) = degraded_json {
            assert!(!map.contains_key("unprojected_native_fields_truncated"));
            assert!(!map.contains_key("unprojected_native_fields_omitted"));
        }

        // 5. Tight budget trims `unprojected_native_fields` from the tail and emits explicit
        //    omission metadata; exact `minimal_native_only_budget()` succeeds while 1 node or
        //    1 byte below returns `Err(OcsfBudgetError)`.
        let mut long_key_rec = BTreeMap::new();
        long_key_rec.insert("observation".to_string(), valid_obs());
        for i in 0..8usize {
            long_key_rec.insert(
                alloc::format!("x_long_unprojected_field_{i:02}_padding_extra_name"),
                JsonValue::Int(1),
            );
        }
        let long_key_ev = make_validated(
            EvidenceProfile::ComplianceAssessment,
            JsonValue::Object(long_key_rec),
        );
        let base_long = project_to_ocsf(&long_key_ev);
        let min_budget = base_long.minimal_native_only_budget();

        let mut proj_exact_min = base_long.clone();
        assert_eq!(
            proj_exact_min.fit_within_budget(min_budget.nodes, min_budget.string_bytes),
            Ok(())
        );
        assert!(proj_exact_min.event.is_none());
        assert_eq!(proj_exact_min.manifest.unprojected_native_fields_omitted, 9);
        assert!(proj_exact_min.manifest.unprojected_native_fields.is_empty());
        let exact_min_json = proj_exact_min.to_json_object();
        assert!(
            measure_json_budget(&exact_min_json).fits(min_budget.nodes, min_budget.string_bytes)
        );
        if let JsonValue::Object(ref map) = exact_min_json {
            assert_eq!(
                map.get("unprojected_native_fields_truncated"),
                Some(&JsonValue::Bool(true))
            );
            assert_eq!(
                map.get("unprojected_native_fields_omitted"),
                Some(&JsonValue::Int(9))
            );
        }

        // Partial omission (mid-budget between minimal and full native_only) retains a prefix
        // and records the exact omitted count.
        let mut proj_partial_omit = base_long.clone();
        assert_eq!(
            proj_partial_omit
                .fit_within_budget(min_budget.nodes + 3, min_budget.string_bytes + 200),
            Ok(())
        );
        assert!(proj_partial_omit.event.is_none());
        assert!(
            !proj_partial_omit
                .manifest
                .unprojected_native_fields
                .is_empty()
        );
        assert!(proj_partial_omit.manifest.unprojected_native_fields_omitted > 0);
        assert_eq!(
            proj_partial_omit.manifest.unprojected_native_fields.len()
                + proj_partial_omit.manifest.unprojected_native_fields_omitted,
            9
        );
        assert!(
            measure_json_budget(&proj_partial_omit.to_json_object())
                .fits(min_budget.nodes + 3, min_budget.string_bytes + 200)
        );

        // Below-minimal budgets (1 node short or 1 byte short) fail closed with `OcsfBudgetError`.
        let mut proj_too_few_nodes = base_long.clone();
        let err_nodes =
            proj_too_few_nodes.fit_within_budget(min_budget.nodes - 1, min_budget.string_bytes);
        assert_eq!(
            err_nodes,
            Err(OcsfBudgetError {
                required: min_budget,
                max_nodes: min_budget.nodes - 1,
                max_string_bytes: min_budget.string_bytes,
            })
        );
        if let Err(e) = err_nodes {
            let rendered = alloc::format!("{e}");
            assert!(rendered.contains("OCSF projection requires at least"));
        }

        let mut proj_too_few_bytes = base_long;
        let err_bytes =
            proj_too_few_bytes.fit_within_budget(min_budget.nodes, min_budget.string_bytes - 1);
        assert_eq!(
            err_bytes,
            Err(OcsfBudgetError {
                required: min_budget,
                max_nodes: min_budget.nodes,
                max_string_bytes: min_budget.string_bytes - 1,
            })
        );

        // Native-only profile with zero unprojected fields has minimal budget equal to its own size.
        let empty_native_ev = make_validated(
            EvidenceProfile::ExecutionReceipt,
            JsonValue::Object(BTreeMap::new()),
        );
        let empty_native_proj = project_to_ocsf(&empty_native_ev);
        let empty_min = empty_native_proj.minimal_native_only_budget();
        assert_eq!(
            empty_min,
            measure_json_budget(&empty_native_proj.to_json_object())
        );

        // 6. Exact-boundary checks:
        //    (a) Exact budget match (`nodes == max_nodes && string_bytes == max_string_bytes`)
        //        performs zero truncation and keeps the full event intact.
        let mut proj_exact = project_to_ocsf(&ev);
        assert!(
            proj_exact
                .fit_within_budget(full_usage.nodes, full_usage.string_bytes)
                .is_ok()
        );
        assert!(proj_exact.event.is_some());
        assert!(proj_exact.manifest.truncated_unmapped_fields.is_empty());

        //    (b) When `nodes <= max_nodes` and only `string_bytes` exceeds budget, a node-only
        //        candidate (`check` with short valid metadata + 60-int `items` array: 65 nodes,
        //        35 string bytes <= 39-byte sentinel, so `saves_bytes == 0`) is NOT eligible;
        //        once byte-saving candidates are exhausted, projection degrades cleanly to
        //        `native_only`.
        let sentinel_usage = measure_json_budget(&budget_truncation_sentinel());
        let nodes_only_ev = make_valid_compliance_record(
            "rec-no",
            "ten-no",
            vec![],
            vec![
                ("check_id", JsonValue::String("c".to_string())),
                ("pack_id", JsonValue::String("p".to_string())),
                ("pack_version", JsonValue::String("1".to_string())),
                (
                    "items",
                    JsonValue::Array((0..60).map(JsonValue::Int).collect()),
                ),
            ],
        );
        let mut proj_no = project_to_ocsf(&nodes_only_ev);
        let mut checked_chk = false;
        if let Some(JsonValue::Object(ev_obj)) = proj_no.event.as_ref()
            && let Some(JsonValue::Object(unmapped)) = ev_obj.get("unmapped")
            && let Some(chk_val) = unmapped.get("check")
        {
            let chk_usage = measure_json_budget(chk_val);
            assert!(chk_usage.nodes > sentinel_usage.nodes);
            assert!(chk_usage.string_bytes <= sentinel_usage.string_bytes);
            checked_chk = true;
        }
        assert!(
            checked_chk,
            "expected projected compliance event with unmapped.check"
        );
        let no_usage = measure_json_budget(&proj_no.to_json_object());
        // With only `policy_revision_digest` (71B -> 39B, saves 32B) and `observation` (43B -> 39B,
        // saves 4B) able to save string bytes, check that `check` is never selected when only
        // string bytes exceed the budget, and that a budget exceeding those byte savings plus
        // unprojected-field trimming degrades cleanly to `native_only`.
        let mut proj_no_probe = proj_no.clone();
        if let Some(JsonValue::Object(ev_obj)) = proj_no_probe.event.as_mut()
            && let Some(JsonValue::Object(unmapped)) = ev_obj.get_mut("unmapped")
        {
            unmapped.insert(
                "policy_revision_digest".to_string(),
                budget_truncation_sentinel(),
            );
            unmapped.insert("observation".to_string(), budget_truncation_sentinel());
        }
        assert_eq!(
            proj_no_probe.select_largest_unmapped_candidate(sentinel_usage, false),
            None
        );
        assert_eq!(
            proj_no_probe.select_largest_unmapped_candidate(sentinel_usage, true),
            Some("check")
        );
        let no_min = proj_no.minimal_native_only_budget();
        let no_target_bytes = no_usage.string_bytes - 150;
        assert!(no_target_bytes >= no_min.string_bytes);
        assert!(
            proj_no
                .fit_within_budget(no_usage.nodes, no_target_bytes)
                .is_ok()
        );
        assert!(proj_no.event.is_none());
        assert!(proj_no.manifest.truncated_unmapped_fields.is_empty());

        //    (c) When `string_bytes <= max_string_bytes` and only `nodes` exceeds budget, a
        //        byte-only candidate (`subject`: 3-node object with a 200-byte valid `id`,
        //        `saves_nodes == 0`, `saves_bytes > 0`) is NOT eligible; once node-saving
        //        candidates are exhausted, projection degrades cleanly to `native_only`.
        let bytes_only_ev = make_valid_compliance_record(
            "rec-bo",
            "ten-bo",
            vec![("id", JsonValue::String("z".repeat(200)))],
            vec![],
        );
        let mut proj_bo = project_to_ocsf(&bytes_only_ev);
        let mut checked_subj = false;
        if let Some(JsonValue::Object(ev_obj)) = proj_bo.event.as_ref()
            && let Some(JsonValue::Object(unmapped)) = ev_obj.get("unmapped")
            && let Some(subj_val) = unmapped.get("subject")
        {
            let subj_usage = measure_json_budget(subj_val);
            assert!(subj_usage.nodes <= sentinel_usage.nodes);
            assert!(subj_usage.string_bytes > sentinel_usage.string_bytes);
            checked_subj = true;
        }
        assert!(
            checked_subj,
            "expected projected compliance event with unmapped.subject"
        );
        let mut proj_bo_probe = proj_bo.clone();
        if let Some(JsonValue::Object(ev_obj)) = proj_bo_probe.event.as_mut()
            && let Some(JsonValue::Object(unmapped)) = ev_obj.get_mut("unmapped")
        {
            unmapped.insert("check".to_string(), budget_truncation_sentinel());
        }
        assert_eq!(
            proj_bo_probe.select_largest_unmapped_candidate(sentinel_usage, true),
            None
        );
        assert_eq!(
            proj_bo_probe.select_largest_unmapped_candidate(sentinel_usage, false),
            Some("subject")
        );
        let bo_usage = measure_json_budget(&proj_bo.to_json_object());
        let bo_min = proj_bo.minimal_native_only_budget();
        let bo_target_nodes = bo_usage.nodes - 10;
        assert!(bo_target_nodes >= bo_min.nodes);
        assert!(
            proj_bo
                .fit_within_budget(bo_target_nodes, bo_usage.string_bytes)
                .is_ok()
        );
        assert!(proj_bo.event.is_none());
        assert!(proj_bo.manifest.truncated_unmapped_fields.is_empty());
    }

    #[test]
    fn observation_and_result_details_are_preserved_and_participate_in_budget_truncation() {
        // Compliance assessment with rich observation (method, value, custom extension) and
        // rich result (status_id, custom extension).
        let mut rich_obs = BTreeMap::new();
        rich_obs.insert("method".to_string(), JsonValue::String("agent".to_string()));
        rich_obs.insert(
            "collected_at".to_string(),
            JsonValue::String("2026-12-01T00:00:00Z".to_string()),
        );
        rich_obs.insert("value".to_string(), JsonValue::String("v".repeat(320)));
        rich_obs.insert(
            "x_collector_probe".to_string(),
            JsonValue::String("systemd-unit-check".to_string()),
        );

        let mut rich_res = BTreeMap::new();
        rich_res.insert("status_id".to_string(), JsonValue::Int(3));
        rich_res.insert(
            "x_remediation_hint".to_string(),
            JsonValue::String("h".repeat(260)),
        );

        let mut comp_rec = BTreeMap::new();
        comp_rec.insert(
            "record_id".to_string(),
            JsonValue::String("rec-obs-res".to_string()),
        );
        comp_rec.insert(
            "tenant_id".to_string(),
            JsonValue::String("ten-obs-res".to_string()),
        );
        comp_rec.insert(
            "observation".to_string(),
            JsonValue::Object(rich_obs.clone()),
        );
        comp_rec.insert("result".to_string(), JsonValue::Object(rich_res));

        let comp_ev = make_validated(
            EvidenceProfile::ComplianceAssessment,
            JsonValue::Object(comp_rec),
        );
        let mut comp_proj = project_to_ocsf(&comp_ev);
        assert_eq!(
            comp_proj.manifest.projected_and_preserved_fields,
            vec!["observation", "result"]
        );
        assert_disjoint_complete_partition(comp_ev.record(), &comp_proj.manifest);
        if let Some(JsonValue::Object(ref ev)) = comp_proj.event
            && let Some(JsonValue::Object(unm)) = ev.get("unmapped")
        {
            assert!(matches!(unm.get("observation"), Some(JsonValue::Object(_))));
            if let Some(JsonValue::Object(obs_unm)) = unm.get("observation") {
                assert_eq!(
                    obs_unm.get("method"),
                    Some(&JsonValue::String("agent".to_string()))
                );
                assert_eq!(
                    obs_unm.get("value"),
                    Some(&JsonValue::String("v".repeat(320)))
                );
                assert_eq!(
                    obs_unm.get("x_collector_probe"),
                    Some(&JsonValue::String("systemd-unit-check".to_string()))
                );
            }
            if let Some(JsonValue::Object(res_unm)) = unm.get("result") {
                assert_eq!(res_unm.get("status_id"), Some(&JsonValue::Int(3)));
                assert_eq!(
                    res_unm.get("x_remediation_hint"),
                    Some(&JsonValue::String("h".repeat(260)))
                );
            }
        }

        // Tightening byte budget truncates `observation` first (largest), then `result`, while
        // keeping the projected OCSF event intact and tracking both in `truncated_unmapped_fields`.
        let full_usage = measure_json_budget(&comp_proj.to_json_object());
        assert_eq!(
            comp_proj.fit_within_budget(full_usage.nodes + 100, full_usage.string_bytes - 200),
            Ok(())
        );
        assert!(comp_proj.event.is_some());
        assert_eq!(
            comp_proj.manifest.truncated_unmapped_fields,
            vec!["observation"]
        );
        assert_eq!(
            comp_proj.fit_within_budget(full_usage.nodes + 100, full_usage.string_bytes - 450),
            Ok(())
        );
        assert!(comp_proj.event.is_some());
        assert_eq!(
            comp_proj.manifest.truncated_unmapped_fields,
            vec!["observation", "result"]
        );

        // Inventory (5001) preserves `observation` under `unmapped` and reports it as dual-mapped.
        let mut inv_subj = BTreeMap::new();
        inv_subj.insert("kind".to_string(), JsonValue::String("device".to_string()));
        inv_subj.insert("id".to_string(), JsonValue::String("dev-obs".to_string()));
        let mut inv_rec = BTreeMap::new();
        inv_rec.insert(
            "observation".to_string(),
            JsonValue::Object(rich_obs.clone()),
        );
        inv_rec.insert("subject".to_string(), JsonValue::Object(inv_subj));
        let inv_ev = make_validated(
            EvidenceProfile::InventoryObservation,
            JsonValue::Object(inv_rec),
        );
        let mut inv_proj = project_to_ocsf(&inv_ev);
        assert_eq!(
            inv_proj.manifest.projected_and_preserved_fields,
            vec!["observation", "subject"]
        );
        if let Some(JsonValue::Object(ref ev)) = inv_proj.event
            && let Some(JsonValue::Object(unm)) = ev.get("unmapped")
            && let Some(JsonValue::Object(obs_unm)) = unm.get("observation")
        {
            assert_eq!(
                obs_unm.get("x_collector_probe"),
                Some(&JsonValue::String("systemd-unit-check".to_string()))
            );
        }
        let inv_usage = measure_json_budget(&inv_proj.to_json_object());
        assert_eq!(
            inv_proj.fit_within_budget(inv_usage.nodes + 100, inv_usage.string_bytes - 200),
            Ok(())
        );
        assert!(inv_proj.event.is_some());
        assert_eq!(
            inv_proj.manifest.truncated_unmapped_fields,
            vec!["observation"]
        );

        // Vulnerability (2002) preserves `observation` under `unmapped` and reports it as dual-mapped.
        let mut vuln_rec = BTreeMap::new();
        vuln_rec.insert("observation".to_string(), JsonValue::Object(rich_obs));
        vuln_rec.insert(
            "vulnerability_aliases".to_string(),
            JsonValue::Array(vec![JsonValue::String("cve-2026-4242".to_string())]),
        );
        let vuln_ev = make_validated(
            EvidenceProfile::VulnerabilityFinding,
            JsonValue::Object(vuln_rec),
        );
        let mut vuln_proj = project_to_ocsf(&vuln_ev);
        assert_eq!(
            vuln_proj.manifest.projected_and_preserved_fields,
            vec!["observation"]
        );
        if let Some(JsonValue::Object(ref ev)) = vuln_proj.event
            && let Some(JsonValue::Object(unm)) = ev.get("unmapped")
            && let Some(JsonValue::Object(obs_unm)) = unm.get("observation")
        {
            assert_eq!(
                obs_unm.get("x_collector_probe"),
                Some(&JsonValue::String("systemd-unit-check".to_string()))
            );
        }
        let vuln_usage = measure_json_budget(&vuln_proj.to_json_object());
        assert_eq!(
            vuln_proj.fit_within_budget(vuln_usage.nodes + 100, vuln_usage.string_bytes - 200),
            Ok(())
        );
        assert!(vuln_proj.event.is_some());
        assert_eq!(
            vuln_proj.manifest.truncated_unmapped_fields,
            vec!["observation"]
        );
    }

    #[test]
    fn minimal_native_only_budget_fits_global_mcj1_limits_for_all_profiles() {
        let mut populated = BTreeMap::new();
        populated.insert("observation".to_string(), valid_obs());
        populated.insert(
            "extra_native_field".to_string(),
            JsonValue::String("x".to_string()),
        );
        for profile in [
            EvidenceProfile::ComplianceAssessment,
            EvidenceProfile::InventoryObservation,
            EvidenceProfile::VulnerabilityFinding,
            EvidenceProfile::ExecutionReceipt,
            EvidenceProfile::AttestationAppraisal,
        ] {
            let ev = make_validated(profile, JsonValue::Object(populated.clone()));
            let proj = project_to_ocsf(&ev);
            let min = proj.minimal_native_only_budget();
            assert!(
                min.fits(MCJ1_MAX_NODES, MCJ1_MAX_STRING_BYTES),
                "minimal native-only budget {min:?} for {profile:?} must fit global MCJ-1 limits"
            );
        }
    }

    #[test]
    fn fit_within_budget_trims_unprojected_fields_before_degrading_event() {
        let mut rec = BTreeMap::new();
        rec.insert("observation".to_string(), valid_obs());
        for i in 0..80usize {
            rec.insert(
                alloc::format!("x_extra_field_{i:04}"),
                JsonValue::String("v".to_string()),
            );
        }
        let ev = make_validated(
            EvidenceProfile::ComplianceAssessment,
            JsonValue::Object(rec),
        );
        let mut proj = project_to_ocsf(&ev);
        assert_eq!(proj.manifest.class_uid, Some(2003));
        assert!(proj.event.is_some());
        assert_eq!(proj.manifest.unprojected_native_fields.len(), 80);

        let full_usage = measure_json_budget(&proj.to_json_object());
        // Tight enough that keeping all 80 unprojected field names fails even after any unmapped
        // truncation, yet generous enough to retain the projected OCSF event once tail field names
        // are omitted.
        let target_nodes = full_usage.nodes - 30;
        let target_bytes = full_usage.string_bytes;
        assert_eq!(proj.fit_within_budget(target_nodes, target_bytes), Ok(()));
        assert!(
            proj.event.is_some(),
            "projected OCSF event must be preserved when trimming unprojected_native_fields suffices"
        );
        assert_eq!(proj.manifest.class_uid, Some(2003));
        assert!(proj.manifest.native_only_reason.is_none());
        assert!(proj.manifest.unprojected_native_fields_omitted > 0);
        assert_eq!(
            proj.manifest.unprojected_native_fields.len()
                + proj.manifest.unprojected_native_fields_omitted,
            80
        );
        let fitted_usage = measure_json_budget(&proj.to_json_object());
        assert!(fitted_usage.fits(target_nodes, target_bytes));

        // Second tighter pass where `unprojected_native_fields_omitted` is already > 0 and still
        // retains the event (verifies incremental accounting without double-counting the 2 metadata keys).
        let tighter_nodes = fitted_usage.nodes - 10;
        assert_eq!(proj.fit_within_budget(tighter_nodes, target_bytes), Ok(()));
        assert!(proj.event.is_some());
        assert_eq!(
            proj.manifest.unprojected_native_fields.len()
                + proj.manifest.unprojected_native_fields_omitted,
            80
        );
        let second_usage = measure_json_budget(&proj.to_json_object());
        assert!(second_usage.fits(tighter_nodes, target_bytes));
        assert_eq!(second_usage.nodes, tighter_nodes);

        // Third pass tighter than the event itself forces native-only degradation while preserving
        // previously omitted field counts accurately.
        let min_budget = proj.minimal_native_only_budget();
        assert_eq!(
            proj.fit_within_budget(min_budget.nodes, min_budget.string_bytes),
            Ok(())
        );
        assert!(proj.event.is_none());
        assert_eq!(proj.manifest.class_uid, None);
        assert_eq!(
            proj.manifest.native_only_reason,
            Some(BUDGET_DEGRADED_NATIVE_ONLY_REASON)
        );
        assert!(proj.manifest.unprojected_native_fields.is_empty());
        assert_eq!(proj.manifest.unprojected_native_fields_omitted, 81);
        assert_eq!(measure_json_budget(&proj.to_json_object()), min_budget);
    }

    #[test]
    fn fit_within_budget_linear_trimming_handles_large_unprojected_field_sets() {
        let mut rec = BTreeMap::new();
        rec.insert("observation".to_string(), valid_obs());
        for i in 0..4_000usize {
            rec.insert(
                alloc::format!("x_bulk_field_{i:05}"),
                JsonValue::String("x".to_string()),
            );
        }
        let ev = make_validated(EvidenceProfile::ExecutionReceipt, JsonValue::Object(rec));
        let mut proj = project_to_ocsf(&ev);
        assert!(proj.event.is_none());
        assert_eq!(proj.manifest.unprojected_native_fields.len(), 4_001);

        let min_budget = proj.minimal_native_only_budget();
        // Allow keeping roughly 500 field names under node cap and verify exact budget parity.
        let node_cap = min_budget.nodes + 500;
        let byte_cap = min_budget.string_bytes + 1_000_000;
        assert_eq!(proj.fit_within_budget(node_cap, byte_cap), Ok(()));
        assert_eq!(proj.manifest.unprojected_native_fields.len(), 500);
        assert_eq!(proj.manifest.unprojected_native_fields_omitted, 3_501);
        let actual = measure_json_budget(&proj.to_json_object());
        assert_eq!(actual.nodes, node_cap);
        assert!(actual.fits(node_cap, byte_cap));

        // Now enforce a byte cap tighter than current usage and verify exact byte-driven trimming.
        let tight_bytes = actual.string_bytes - 1_800;
        assert_eq!(proj.fit_within_budget(node_cap, tight_bytes), Ok(()));
        let after_bytes = measure_json_budget(&proj.to_json_object());
        assert!(after_bytes.fits(node_cap, tight_bytes));
        assert_eq!(
            proj.manifest.unprojected_native_fields.len()
                + proj.manifest.unprojected_native_fields_omitted,
            4_001
        );

        // Budget one byte below minimal fails closed and reports exact `required` matching serialized object.
        assert_eq!(
            proj.fit_within_budget(min_budget.nodes, min_budget.string_bytes - 1),
            Err(OcsfBudgetError {
                required: min_budget,
                max_nodes: min_budget.nodes,
                max_string_bytes: min_budget.string_bytes - 1,
            })
        );
        assert_eq!(measure_json_budget(&proj.to_json_object()), min_budget);
    }

    #[test]
    fn fit_within_budget_unprojected_trim_failure_preserves_full_native_list_on_degrade() {
        let mut rec = BTreeMap::new();
        rec.insert("observation".to_string(), valid_obs());
        rec.insert("x_keep_a".to_string(), JsonValue::String("a".to_string()));
        rec.insert("x_keep_b".to_string(), JsonValue::String("b".to_string()));
        let ev = make_validated(
            EvidenceProfile::ComplianceAssessment,
            JsonValue::Object(rec),
        );
        let mut proj = project_to_ocsf(&ev);

        // Compute the exact budget needed by the degraded native-only projection WITH all native
        // field names retained (no field names omitted).
        let mut degraded_probe = proj.clone();
        degraded_probe.degrade_to_native_only(BUDGET_DEGRADED_NATIVE_ONLY_REASON);
        let degraded_full = measure_json_budget(&degraded_probe.to_json_object());

        // Fitting to `degraded_full` cannot fit the OCSF event even if all unprojected fields are
        // trimmed, so it must degrade to native-only WITHOUT having prematurely dropped `x_keep_*`.
        assert_eq!(
            proj.fit_within_budget(degraded_full.nodes, degraded_full.string_bytes),
            Ok(())
        );
        assert!(proj.event.is_none());
        assert_eq!(proj.manifest.class_uid, None);
        assert_eq!(proj.manifest.unprojected_native_fields_omitted, 0);
        assert!(
            proj.manifest
                .unprojected_native_fields
                .iter()
                .any(|f| f == "x_keep_a")
        );
        assert!(
            proj.manifest
                .unprojected_native_fields
                .iter()
                .any(|f| f == "x_keep_b")
        );
    }
}

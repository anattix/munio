//! Patch campaign aggregate with nested ordered rings and waves, copy-by-value ring templates,
//! pause/halt epoch advancement, disconnected pause-receipt cryptographic verification,
//! workload/cluster/power guards, clinical/OT safety gating, endpoint execution deduplication,
//! and Evidence 0.2 / OCSF 1.10.0 reporting.

mod admission;
mod archive;
mod evidence;
mod ledger;
mod pause;
mod revision;

use std::collections::{BTreeMap, BTreeSet};

use munio_contracts::digest::{
    DOMAIN_PATCH_COHORT_SHA256_TAG, DOMAIN_PATCH_PINNED_TIMEZONE_RULES_SHA256_TAG,
    DOMAIN_PATCH_WINDOW_REGISTRY_SHA256_TAG, Sha256Digest,
};
use munio_contracts::ids::is_canonical_identifier;
use munio_contracts::mcj1::JsonValue;
use munio_crypto::digest::{Sha256DomainHasher, try_sha256_domain};
use munio_crypto::verify::CoSignatureEnvelope;
use munio_evidence::base64::encode_standard;
use munio_kernel::window::{
    PinnedTimezoneRules, SelectedInstant, WindowError, validate_timezone_id,
};

use crate::error::PatchError;

pub use self::admission::{
    ActiveHoursWindow, EndpointAdmissionRequest, EndpointAdmissionTicket, EndpointPowerState,
    ExecutionEnvironment, MaintenanceWindowRegistry, PowerWakePolicy, RebootAction,
    RebootDeadlinePolicy, check_power_wake_guard, evaluate_reboot_action,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::archive::{
    DEFAULT_MAX_IN_MEMORY_ANCHOR_FLOORS, InMemoryDurableRetiredFloorAnchor,
    MAX_IN_MEMORY_ANCHOR_CHECKPOINT_HISTORY_PER_TENANT, MAX_IN_MEMORY_ANCHOR_SEAL_BATCH,
};
pub use self::archive::{
    DurableFloorAnchorCheckpoint, DurableRetiredFloorAnchor, ExportedTenantFloors,
    FloorAnchorMigrationFence, FloorAnchorMigrationState, MAX_FLOOR_ANCHOR_ID_BYTES,
    MAX_FLOOR_ANCHOR_MIGRATION_BATCH, RetiredCampaignArchive, RetiredCampaignMarker,
    RetiredMarkersSnapshot, WatermarkPersistenceOutcome, compute_floor_anchor_history_digest,
    compute_floor_anchor_state_digest, validate_floor_anchor_id,
};
pub use self::evidence::{
    ComplianceEvidenceMetadata, EmittedComplianceEvidence, LedgerEndpointRollupLookup,
    LedgerExecutionLookup, build_patch_compliance_evidence_signing_payload,
    build_patch_compliance_rollup_evidence_signing_payload, emit_patch_compliance_evidence,
    emit_patch_compliance_evidence_from_ledger, emit_patch_compliance_rollup_evidence_from_ledger,
};
pub use self::ledger::{
    DeliveryOutcome, EndpointExecutionLedger, EndpointExecutionRecord, EndpointExecutionState,
    UnstartedEndpointStatus,
};
pub use self::pause::{
    EffectivePauseStatus, PauseConfirmationInput, PauseReceipt, VerifiedPauseReceipt,
    encode_pause_receipt_payload,
};
pub use self::revision::{
    CampaignRevision, CampaignRevisionSpec, CampaignRing, CampaignState, CampaignWave,
    RingBuildSpec, RingState, RingTemplate,
};

/// Default maximum number of deduplicated execution entries retained in [`EndpointExecutionLedger`].
pub const DEFAULT_MAX_EXECUTION_LEDGER_ENTRIES: usize = 65_536;

/// Default maximum number of active execution entries retained per tenant in
/// [`EndpointExecutionLedger`].
pub const DEFAULT_MAX_EXECUTION_LEDGER_ENTRIES_PER_TENANT: usize = 4_096;

/// Default maximum number of distinct retired campaign high-water-mark entries retained per
/// tenant in [`EndpointExecutionLedger`] to prevent reconstructed retired revisions from
/// re-entering execution after [`EndpointExecutionLedger::prune_retired_campaign`].
pub const DEFAULT_MAX_RETIRED_CAMPAIGNS_PER_TENANT: usize = 16_384;

/// Default maximum total number of distinct retired campaign high-water-mark entries retained
/// across all tenants in [`EndpointExecutionLedger`].
pub const DEFAULT_MAX_RETIRED_CAMPAIGNS_GLOBAL: usize = 262_144;

/// Default maximum number of active campaign authority entries retained per tenant in
/// [`EndpointExecutionLedger`].
pub const DEFAULT_MAX_CAMPAIGN_AUTHORITIES_PER_TENANT: usize = 16_384;

/// Default maximum total number of active campaign authority entries retained across all tenants
/// in [`EndpointExecutionLedger`].
pub const DEFAULT_MAX_CAMPAIGN_AUTHORITIES_GLOBAL: usize = 262_144;

/// Default maximum number of distinct tenants with pinned [`DurableFloorAnchorCheckpoint`]
/// entries retained in [`EndpointExecutionLedger`].
pub const DEFAULT_MAX_ANCHORED_TENANTS: usize = 65_536;

/// Default maximum number of distinct verified campaign continuity floors cached per tenant
/// across [`EndpointExecutionLedger`] durable-anchor baselines and verified snapshots.
pub const DEFAULT_MAX_ANCHOR_FLOORS_PER_TENANT: usize = DEFAULT_MAX_RETIRED_CAMPAIGNS_PER_TENANT;

/// Maximum byte length permitted for [`CampaignRevision::campaign_id`] so campaign identifiers
/// remain compact and canonical across execution records and Evidence 0.2 `check_id` digests.
pub const MAX_CAMPAIGN_ID_BYTES: usize = 112;

/// Validate that a campaign identifier is non-empty, within [`MAX_CAMPAIGN_ID_BYTES`], and
/// composed exclusively of canonical ASCII token characters (`A-Z`, `a-z`, `0-9`, `-`, `_`, `.`)
/// so downstream Evidence 0.2 `check_id` composition is always unambiguous and ASCII-graphic.
///
/// # Errors
///
/// Returns [`PatchError::InvalidField`] (`field: "campaign_id"`) if `campaign_id` is empty,
/// exceeds [`MAX_CAMPAIGN_ID_BYTES`], or contains whitespace, delimiters (`:`, `/`), or
/// non-ASCII bytes.
pub fn validate_campaign_id(campaign_id: &str) -> Result<(), PatchError> {
    if campaign_id.is_empty()
        || campaign_id.len() > MAX_CAMPAIGN_ID_BYTES
        || !campaign_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(PatchError::InvalidField {
            field: "campaign_id",
        });
    }
    Ok(())
}

/// Maximum byte length permitted for endpoint identifiers in pinned cohorts, window registries,
/// admission requests, pause receipts, execution records, and compliance evidence.
///
/// Bounded to `249` bytes so derived `device:{endpoint_id}` scopes (`7 + 249 = 256`) always
/// satisfy the 256-byte canonical identifier contract enforced by the window kernel.
pub const MAX_EXECUTION_ENDPOINT_ID_BYTES: usize = 249;

/// Return `true` iff `endpoint_id` is a valid canonical campaign endpoint identifier
/// (`1..=249` lowercase ASCII canonical identifier bytes).
#[must_use]
pub fn is_valid_campaign_endpoint_id(endpoint_id: &str) -> bool {
    endpoint_id.len() <= MAX_EXECUTION_ENDPOINT_ID_BYTES && is_canonical_identifier(endpoint_id)
}

/// Return `true` iff `scope` satisfies the kernel maintenance-window target scope contract
/// (`"*"` or a canonical lowercase ASCII identifier of at most 256 bytes).
#[must_use]
pub fn is_valid_window_target_scope(scope: &str) -> bool {
    scope == "*" || is_canonical_identifier(scope)
}

/// Maximum byte length permitted for caller-supplied execution idempotency keys.
pub const MAX_EXECUTION_IDEMPOTENCY_KEY_BYTES: usize = 256;

/// Maximum allowable clock-skew backdating of `start_utc_secs` relative to trusted `now_secs`
/// during endpoint admission (5 minutes).
pub const MAX_ADMISSION_START_BACKDATE_SKEW_SECS: i64 = 300;

/// Minimum byte length required for pause/halt challenge nonces.
///
/// Structural validation enforces printable-ASCII length and character-diversity bounds only and
/// cannot prove cryptographic entropy; callers are responsible for generating nonces from a
/// cryptographically secure random number generator (for example, at least 128 bits of random
/// bytes encoded as 32 lowercase hexadecimal characters).
pub const MIN_CHALLENGE_NONCE_CHARS: usize = 32;

/// Maximum byte length permitted for pause/halt challenge nonces.
pub const MAX_CHALLENGE_NONCE_CHARS: usize = 128;

/// Maximum number of consumed pause/halt challenge nonces retained in FIFO order per
/// [`CampaignRevision`]. Older-epoch entries beyond this bound are pruned once the campaign epoch
/// advances (making older-epoch receipts independently rejected by epoch binding).
pub const MAX_RETAINED_CHALLENGE_NONCES: usize = 256;

/// Maximum number of rings permitted in a single [`CampaignRevision`].
pub const MAX_CAMPAIGN_RINGS: usize = 64;

/// Maximum number of waves permitted within a single [`CampaignRing`].
pub const MAX_WAVES_PER_RING: usize = 256;

/// Maximum total number of waves permitted across all rings of a [`CampaignRevision`].
pub const MAX_TOTAL_CAMPAIGN_WAVES: usize = 1_024;

/// Maximum total number of distinct endpoints permitted across all cohorts of a
/// [`CampaignRevision`].
pub const MAX_ENDPOINTS_PER_CAMPAIGN: usize = 65_536;

/// Maximum byte length permitted for [`MaintenanceWindowRegistry::window_revision_id`] and
/// [`RingTemplate::default_window_revision_id`].
pub const MAX_WINDOW_REVISION_ID_BYTES: usize = 256;

/// Maximum number of scoped maintenance windows permitted in a single
/// [`MaintenanceWindowRegistry`] snapshot.
pub const MAX_WINDOW_REGISTRY_WINDOWS: usize = 1_024;

/// Maximum number of endpoints permitted in
/// [`MaintenanceWindowRegistry::endpoint_scope_memberships`].
pub const MAX_WINDOW_REGISTRY_ENDPOINTS: usize = 4_096;

/// Maximum number of target scopes permitted for a single endpoint in
/// [`MaintenanceWindowRegistry::endpoint_scope_memberships`] or
/// [`EndpointAdmissionRequest::endpoint_scopes`].
pub const MAX_WINDOW_REGISTRY_SCOPES_PER_ENDPOINT: usize = 64;

/// Maximum cumulative number of `(endpoint, scope)` membership entries permitted across all
/// endpoints in [`MaintenanceWindowRegistry::endpoint_scope_memberships`].
pub const MAX_WINDOW_REGISTRY_TOTAL_SCOPE_MEMBERSHIPS: usize = 16_384;

/// Maximum number of pinned IANA timezone rule digests permitted in
/// [`MaintenanceWindowRegistry::pinned_timezone_digests`].
pub const MAX_WINDOW_REGISTRY_PINNED_TIMEZONES: usize = 512;

const MIN_CHALLENGE_NONCE_DISTINCT_BYTES: usize = 8;

/// Validate that a caller-supplied pause or halt challenge nonce satisfies structural length,
/// printable-ASCII, and character-diversity bounds.
///
/// This helper checks wire-format hygiene only (`32..=128` printable ASCII graphic bytes with at
/// least 8 distinct bytes) and **cannot** verify random entropy. Callers MUST generate nonces
/// using a cryptographically secure random number generator (CSPRNG) before passing them to
/// pause/halt APIs; epoch binding provides independent replay containment across campaign epochs.
///
/// # Errors
///
/// Returns [`PatchError::WeakChallengeNonce`] if `nonce` is shorter than
/// [`MIN_CHALLENGE_NONCE_CHARS`], longer than [`MAX_CHALLENGE_NONCE_CHARS`], contains non-graphic
/// or whitespace bytes, or contains fewer than 8 distinct ASCII characters.
pub fn validate_challenge_nonce(nonce: &str) -> Result<(), PatchError> {
    if nonce.len() < MIN_CHALLENGE_NONCE_CHARS || nonce.len() > MAX_CHALLENGE_NONCE_CHARS {
        return Err(PatchError::WeakChallengeNonce);
    }
    let mut seen = [false; 128];
    let mut distinct = 0usize;
    for b in nonce.bytes() {
        if !b.is_ascii_graphic() {
            return Err(PatchError::WeakChallengeNonce);
        }
        let idx = usize::from(b);
        if !seen[idx] {
            seen[idx] = true;
            distinct += 1;
        }
    }
    if distinct < MIN_CHALLENGE_NONCE_DISTINCT_BYTES {
        return Err(PatchError::WeakChallengeNonce);
    }
    Ok(())
}

/// Compute the deterministic canonical MCJ-1 SHA-256 digest of a pinned endpoint cohort.
///
/// # Errors
///
/// Returns [`PatchError::InvalidField`] if the cohort is empty or contains any blank endpoint ID,
/// or [`PatchError::Mcj1`] / [`PatchError::Digest`] if encoding or hashing fails.
pub fn compute_cohort_digest(cohort: &BTreeSet<String>) -> Result<Sha256Digest, PatchError> {
    if cohort.is_empty() || cohort.iter().any(|ep| !is_valid_campaign_endpoint_id(ep)) {
        return Err(PatchError::InvalidField {
            field: "pinned_cohort",
        });
    }
    let mut root = BTreeMap::new();
    root.insert(
        String::from("schema"),
        JsonValue::String(String::from("munio.patch.cohort.v1")),
    );
    root.insert(
        String::from("endpoints"),
        JsonValue::Array(cohort.iter().cloned().map(JsonValue::String).collect()),
    );
    let canonical = JsonValue::Object(root).to_canonical_string()?;
    Ok(try_sha256_domain(
        DOMAIN_PATCH_COHORT_SHA256_TAG,
        canonical.as_bytes(),
    )?)
}

/// Compute the deterministic canonical MCJ-1 domain-separated SHA-256 digest of a validated
/// [`PinnedTimezoneRules`] bundle (excluding the self-declared `timezone_rules_digest` field).
///
/// # Errors
///
/// Returns [`PatchError::Window`] if `rules` fails structural validation, or
/// [`PatchError::Mcj1`] / [`PatchError::Digest`] if canonical encoding or hashing fails.
pub fn compute_pinned_timezone_rules_digest(
    rules: &PinnedTimezoneRules,
) -> Result<Sha256Digest, PatchError> {
    rules.validate()?;
    let transitions = rules
        .transitions
        .iter()
        .map(|tr| {
            let mut obj = BTreeMap::new();
            obj.insert(
                String::from("utc_epoch_secs"),
                JsonValue::String(tr.utc_epoch_secs.to_string()),
            );
            obj.insert(
                String::from("offset_before_secs"),
                JsonValue::Int(i64::from(tr.offset_before_secs)),
            );
            obj.insert(
                String::from("offset_after_secs"),
                JsonValue::Int(i64::from(tr.offset_after_secs)),
            );
            JsonValue::Object(obj)
        })
        .collect();
    let mut root = BTreeMap::new();
    root.insert(
        String::from("schema"),
        JsonValue::String(String::from("munio.patch.pinned-timezone-rules.v1")),
    );
    root.insert(
        String::from("timezone_id"),
        JsonValue::String(rules.timezone_id.clone()),
    );
    root.insert(
        String::from("base_offset_secs"),
        JsonValue::Int(i64::from(rules.base_offset_secs)),
    );
    root.insert(String::from("transitions"), JsonValue::Array(transitions));
    let canonical = JsonValue::Object(root).to_canonical_string()?;
    Ok(try_sha256_domain(
        DOMAIN_PATCH_PINNED_TIMEZONE_RULES_SHA256_TAG,
        canonical.as_bytes(),
    )?)
}

/// Verify that `rules` is structurally valid and that its computed digest matches BOTH
/// `rules.timezone_rules_digest` AND the independently trusted `expected_digest` (for example
/// pinned inside a signed campaign or [`MaintenanceWindowRegistry`]).
///
/// # Errors
///
/// Returns [`PatchError::Window`] on malformed timezone rules or
/// [`PatchError::TimezoneRulesDigestMismatch`] if the computed digest disagrees with either
/// `rules.timezone_rules_digest` or `expected_digest`.
pub fn verify_pinned_timezone_rules(
    rules: &PinnedTimezoneRules,
    expected_digest: &Sha256Digest,
) -> Result<(), PatchError> {
    let computed = compute_pinned_timezone_rules_digest(rules)?;
    if computed != rules.timezone_rules_digest || computed != *expected_digest {
        return Err(PatchError::TimezoneRulesDigestMismatch);
    }
    Ok(())
}

/// Verify `rules` against both its embedded digest and an independently trusted `expected_digest`,
/// then resolve `local_wall_instants` to UTC instants.
///
/// # Errors
///
/// Returns [`PatchError::TimezoneRulesDigestMismatch`] if `rules.timezone_rules_digest` or
/// `expected_digest` does not match the validated ruleset, or [`PatchError::Window`] on validation,
/// bound enforcement, or timestamp overflow.
pub fn resolve_pinned_window_instants(
    local_wall_instants: &[i64],
    rules: &PinnedTimezoneRules,
    expected_digest: &Sha256Digest,
) -> Result<Vec<SelectedInstant>, PatchError> {
    verify_pinned_timezone_rules(rules, expected_digest)?;
    Ok(rules.select_instants(local_wall_instants)?)
}

/// Compute the deterministic canonical MCJ-1 SHA-256 digest of a [`MaintenanceWindowRegistry`]
/// snapshot after validating tenant ownership, non-blank scopes, and half-open intervals.
///
/// # Errors
///
/// Returns [`PatchError::InvalidField`], [`PatchError::WindowRegistryBudgetExceeded`],
/// [`PatchError::TenantMismatch`], [`PatchError::WindowScopeMismatch`], [`PatchError::Window`],
/// [`PatchError::Mcj1`], or [`PatchError::Digest`].
pub fn compute_window_registry_digest(
    registry: &MaintenanceWindowRegistry,
) -> Result<Sha256Digest, PatchError> {
    registry.validate_bounds()?;
    let mut normalized: Vec<(&str, i64, i64, String)> = Vec::with_capacity(registry.windows.len());
    for win in &registry.windows {
        if win.scope.tenant_id != registry.tenant_id {
            return Err(PatchError::TenantMismatch);
        }
        if !is_valid_window_target_scope(&win.scope.target_scope) {
            return Err(PatchError::WindowScopeMismatch);
        }
        if win.interval.start_utc >= win.interval.end_utc {
            return Err(PatchError::Window(WindowError::InvalidWindowInterval));
        }
        normalized.push((
            win.scope.target_scope.as_str(),
            win.interval.start_utc,
            win.interval.end_utc,
            win.gate_policy_digest.to_hex(),
        ));
    }
    normalized.sort();

    let windows_json = normalized
        .into_iter()
        .map(|(scope, start_utc, end_utc, gate_hex)| {
            let mut obj = BTreeMap::new();
            obj.insert(
                String::from("target_scope"),
                JsonValue::String(scope.to_owned()),
            );
            obj.insert(
                String::from("start_utc"),
                JsonValue::String(start_utc.to_string()),
            );
            obj.insert(
                String::from("end_utc"),
                JsonValue::String(end_utc.to_string()),
            );
            obj.insert(
                String::from("gate_policy_digest"),
                JsonValue::String(gate_hex),
            );
            JsonValue::Object(obj)
        })
        .collect();

    let mut memberships_json = BTreeMap::new();
    for (endpoint_id, scopes) in &registry.endpoint_scope_memberships {
        if !is_valid_campaign_endpoint_id(endpoint_id)
            || scopes.is_empty()
            || scopes.iter().any(|s| !is_valid_window_target_scope(s))
        {
            return Err(PatchError::InvalidField {
                field: "endpoint_scope_memberships",
            });
        }
        memberships_json.insert(
            endpoint_id.clone(),
            JsonValue::Array(scopes.iter().cloned().map(JsonValue::String).collect()),
        );
    }

    let mut pinned_tz_json = BTreeMap::new();
    for (timezone_id, digest) in &registry.pinned_timezone_digests {
        validate_timezone_id(timezone_id)?;
        pinned_tz_json.insert(timezone_id.clone(), JsonValue::String(digest.to_hex()));
    }

    let mut root = BTreeMap::new();
    root.insert(
        String::from("schema"),
        JsonValue::String(String::from("munio.patch.window-registry.v1")),
    );
    root.insert(
        String::from("tenant_id"),
        JsonValue::String(registry.tenant_id.as_str().to_owned()),
    );
    root.insert(
        String::from("window_revision_id"),
        JsonValue::String(registry.window_revision_id.clone()),
    );
    root.insert(String::from("windows"), JsonValue::Array(windows_json));
    root.insert(
        String::from("endpoint_scope_memberships"),
        JsonValue::Object(memberships_json),
    );
    root.insert(
        String::from("pinned_timezone_digests"),
        JsonValue::Object(pinned_tz_json),
    );
    let canonical = JsonValue::Object(root).to_canonical_string()?;
    Ok(try_sha256_domain(
        DOMAIN_PATCH_WINDOW_REGISTRY_SHA256_TAG,
        canonical.as_bytes(),
    )?)
}

/// Encode a [`CoSignatureEnvelope`] into its deterministic canonical MCJ-1 signature artifact
/// bytes so Evidence `0.2` `signature.digest` and inline `signature.value` commit to the actual
/// cryptographic signature artifact rather than the unsigned subject digest.
///
/// # Errors
///
/// Returns [`PatchError::InvalidField`] if the envelope has no components or any component has
/// empty fields, or [`PatchError::Mcj1`] if canonical encoding fails.
pub fn encode_cosignature_artifact(envelope: &CoSignatureEnvelope) -> Result<Vec<u8>, PatchError> {
    if envelope.components.is_empty() {
        return Err(PatchError::InvalidField {
            field: "signature_envelope",
        });
    }
    let mut components_json = Vec::with_capacity(envelope.components.len());
    for comp in &envelope.components {
        if comp.algorithm.trim().is_empty()
            || comp.key_id.trim().is_empty()
            || comp.signature.is_empty()
        {
            return Err(PatchError::InvalidField {
                field: "signature_envelope",
            });
        }
        let mut obj = BTreeMap::new();
        obj.insert(
            String::from("algorithm"),
            JsonValue::String(comp.algorithm.clone()),
        );
        obj.insert(
            String::from("key_id"),
            JsonValue::String(comp.key_id.clone()),
        );
        obj.insert(
            String::from("signature_b64"),
            JsonValue::String(encode_standard(&comp.signature)),
        );
        components_json.push(JsonValue::Object(obj));
    }

    let mut root = BTreeMap::new();
    root.insert(
        String::from("schema"),
        JsonValue::String(String::from("munio.crypto.cosignature-artifact.v1")),
    );
    root.insert(
        String::from("domain"),
        JsonValue::String(envelope.domain.as_str().to_owned()),
    );
    root.insert(
        String::from("suite"),
        JsonValue::String(envelope.suite.as_str().to_owned()),
    );
    root.insert(
        String::from("subject_sha256"),
        JsonValue::String(envelope.subject_sha256.to_hex()),
    );
    root.insert(
        String::from("subject_sha512"),
        JsonValue::String(envelope.subject_sha512.to_hex()),
    );
    root.insert(
        String::from("components"),
        JsonValue::Array(components_json),
    );
    Ok(JsonValue::Object(root).to_canonical_string()?.into_bytes())
}

pub(super) fn update_len_prefixed_chunk(
    hasher: &mut Sha256DomainHasher,
    chunk: &[u8],
) -> Result<(), PatchError> {
    let len = u64::try_from(chunk.len()).map_err(|_| PatchError::InvalidField {
        field: "campaign_structure",
    })?;
    hasher.try_update(&len.to_be_bytes())?;
    hasher.try_update(chunk)?;
    Ok(())
}

pub(super) fn update_mcj1_chunk(
    hasher: &mut Sha256DomainHasher,
    root: BTreeMap<String, JsonValue>,
) -> Result<(), PatchError> {
    let canonical = JsonValue::Object(root).to_canonical_string()?;
    update_len_prefixed_chunk(hasher, canonical.as_bytes())
}

#[cfg(test)]
mod tests;

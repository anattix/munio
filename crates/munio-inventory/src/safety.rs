//! Device safety profiles, safety assertion reconciliation, narrow override validation, and
//! delegation to the pure `munio-kernel::device_safety` positive-allow predicate.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use munio_contracts::digest::{DomainTag, Sha256Digest};
use munio_contracts::ids::{PrincipalId, TenantId};
use munio_contracts::mcj1::{JsonValue, MCJ1_MAX_SAFE_INT};
use munio_crypto::digest::Sha256DomainHasher;
use munio_kernel::device_safety::{
    ActionIntrusion, DeviceCriticality, SafetyDecision, SafetyEvaluationInput, SafetyProperty,
    SafetyValue, TargetSelection, evaluate_device_safety,
};

use crate::error::InventoryError;
use crate::identity::{AssetId, validate_canonical_token, validate_printable_bounded};
use crate::verifier::{InventoryVerifierContext, VerifierContextId};

/// Domain-separation prefix for canonical MCJ-1 [`DeviceSafetyProfile`] SHA-256 digests.
pub const DOMAIN_SAFETY_PROFILE_SHA256: &[u8] = b"munio:inventory:safety-profile:mcj1:sha256:v1\0";

/// Domain-separation prefix for canonical MCJ-1 tenant safety-authority set SHA-256 digests.
pub const DOMAIN_SAFETY_AUTHORITIES_SHA256: &[u8] =
    b"munio:inventory:safety-authorities:mcj1:sha256:v1\0";

/// Maximum permitted assertion freshness window (24 hours in seconds).
pub const MAX_ASSERTION_AGE_SECS: u64 = 86_400;

/// Maximum permitted safety assertion validity window (`expires_at_unix - observed_at_unix`,
/// 24 hours in seconds) so no admitted safety assertion or veto can persist indefinitely.
pub const MAX_SAFETY_ASSERTION_TTL_SECS: u64 = 86_400;

/// Maximum permitted override validity window (24 hours in seconds).
pub const MAX_OVERRIDE_TTL_SECS: u64 = 86_400;

/// Maximum permitted validity window for safety-profile and tenant-authority adjudications
/// (24 hours in seconds).
pub const MAX_ADJUDICATION_TTL_SECS: u64 = 86_400;

/// Maximum permitted validity window for control-plane execution-gate and redundancy-reservation
/// witnesses (1 hour in seconds).
pub const MAX_GATE_WITNESS_TTL_SECS: u64 = 3_600;

/// Maximum permitted additional assertion sources per device safety profile.
pub const MAX_ADDITIONAL_SOURCES: usize = 32;

/// Maximum permitted authorized override approvers per device safety profile.
pub const MAX_AUTHORIZED_OVERRIDE_APPROVERS: usize = 32;

/// Maximum permitted authorized assertion issuers per property or additional source.
pub const MAX_AUTHORIZED_ASSERTION_ISSUERS: usize = 32;

/// Maximum permitted action identifiers in a profile allowlist or vendor-exclusion list.
pub const MAX_PROFILE_ACTIONS: usize = 256;

/// Supported transport or observation path for a managed asset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ManagementPath {
    /// Enrolled local endpoint agent.
    Agent,
    /// Agentless Windows Remote Management transport.
    WinRm,
    /// Agentless SSH transport.
    Ssh,
    /// Vendor-supplied management API.
    VendorApi,
    /// Passive network or telemetry observation.
    PassiveNetwork,
    /// Offline signed bundle exchange.
    OfflineBundle,
}

impl ManagementPath {
    /// Canonical lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::WinRm => "winrm",
            Self::Ssh => "ssh",
            Self::VendorApi => "vendor-api",
            Self::PassiveNetwork => "passive-network",
            Self::OfflineBundle => "offline-bundle",
        }
    }

    /// Parse a canonical lowercase wire management path.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "agent" => Some(Self::Agent),
            "winrm" => Some(Self::WinRm),
            "ssh" => Some(Self::Ssh),
            "vendor-api" => Some(Self::VendorApi),
            "passive-network" => Some(Self::PassiveNetwork),
            "offline-bundle" => Some(Self::OfflineBundle),
            _ => None,
        }
    }
}

impl fmt::Display for ManagementPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Explicit issuer and property policy for a required additional safety assertion source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdditionalSourcePolicy {
    /// Non-empty set of principals authorized to report verified assertions for this source.
    pub authorized_issuers: BTreeSet<PrincipalId>,
    /// Non-empty set of [`SafetyProperty`] kinds that this source is authorized to attest and
    /// satisfy during reconciliation.
    pub permitted_properties: BTreeSet<SafetyProperty>,
}

/// Asset safety classification, ownership, vendor path constraints, and required assertion sources.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceSafetyProfile {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Target asset identifier.
    pub asset_id: AssetId,
    /// Asset criticality class.
    pub criticality: DeviceCriticality,
    /// Accountable clinical, OT, or service owner authorized to assert `active-use` and
    /// `patient-in-care` safety states.
    pub accountable_owner: PrincipalId,
    /// Additional principals explicitly authorized to approve narrow [`SafetyOverride`] grants
    /// alongside [`Self::accountable_owner`].
    ///
    /// Override approval requires separation of duties from both the requester and every principal
    /// whose `Safe` assertion satisfies [`SafetyProperty::ActiveUse`] or
    /// [`SafetyProperty::PatientInCare`], so passive-only assets require an independent approver
    /// in this set whenever [`Self::accountable_owner`] attests those properties.
    pub authorized_override_approvers: BTreeSet<PrincipalId>,
    /// Principals explicitly authorized to assert `Safe` [`SafetyProperty::ServiceHealth`] states.
    pub authorized_service_health_issuers: BTreeSet<PrincipalId>,
    /// Principals explicitly authorized to assert `Safe` [`SafetyProperty::Redundancy`] states.
    pub authorized_redundancy_issuers: BTreeSet<PrincipalId>,
    /// Management paths explicitly supported for this asset.
    pub supported_paths: BTreeSet<ManagementPath>,
    /// Canonical action identifiers permitted for intrusive execution (when all safety gates pass).
    pub permitted_intrusive_actions: BTreeSet<String>,
    /// Canonical action identifiers explicitly excluded by vendor guidance (always takes priority).
    pub vendor_excluded_actions: BTreeSet<String>,
    /// Maximum tolerated assertion age in seconds (`1..=86_400`).
    pub max_assertion_age_secs: u64,
    /// Additional external assertion source IDs mapped to their authorized issuers and permitted
    /// safety properties.
    pub required_additional_sources: BTreeMap<String, AdditionalSourcePolicy>,
}

impl DeviceSafetyProfile {
    /// Validate tenant binding, bounds, and canonical action/source tokens.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`], [`InventoryError::InvalidField`], or
    /// [`InventoryError::LimitExceeded`] when the profile violates structural invariants.
    pub fn validate(&self) -> Result<(), InventoryError> {
        if self.tenant_id.is_nil() {
            return Err(InventoryError::NilTenant);
        }
        if self.supported_paths.is_empty() {
            return Err(InventoryError::InvalidField {
                field: "safety_profile.supported_paths",
                detail: "at least one management path must be declared",
            });
        }
        if self.max_assertion_age_secs == 0 || self.max_assertion_age_secs > MAX_ASSERTION_AGE_SECS
        {
            return Err(InventoryError::InvalidField {
                field: "safety_profile.max_assertion_age_secs",
                detail: "must be within 1..=86400 seconds",
            });
        }
        if self.permitted_intrusive_actions.len() > MAX_PROFILE_ACTIONS {
            return Err(InventoryError::LimitExceeded {
                limit: "safety_profile.permitted_intrusive_actions",
                max: MAX_PROFILE_ACTIONS,
                found: self.permitted_intrusive_actions.len(),
            });
        }
        if self.vendor_excluded_actions.len() > MAX_PROFILE_ACTIONS {
            return Err(InventoryError::LimitExceeded {
                limit: "safety_profile.vendor_excluded_actions",
                max: MAX_PROFILE_ACTIONS,
                found: self.vendor_excluded_actions.len(),
            });
        }
        if self.required_additional_sources.len() > MAX_ADDITIONAL_SOURCES {
            return Err(InventoryError::LimitExceeded {
                limit: "safety_profile.required_additional_sources",
                max: MAX_ADDITIONAL_SOURCES,
                found: self.required_additional_sources.len(),
            });
        }
        if self.authorized_override_approvers.len() > MAX_AUTHORIZED_OVERRIDE_APPROVERS {
            return Err(InventoryError::LimitExceeded {
                limit: "safety_profile.authorized_override_approvers",
                max: MAX_AUTHORIZED_OVERRIDE_APPROVERS,
                found: self.authorized_override_approvers.len(),
            });
        }
        if self.authorized_service_health_issuers.len() > MAX_AUTHORIZED_ASSERTION_ISSUERS {
            return Err(InventoryError::LimitExceeded {
                limit: "safety_profile.authorized_service_health_issuers",
                max: MAX_AUTHORIZED_ASSERTION_ISSUERS,
                found: self.authorized_service_health_issuers.len(),
            });
        }
        if self.authorized_redundancy_issuers.len() > MAX_AUTHORIZED_ASSERTION_ISSUERS {
            return Err(InventoryError::LimitExceeded {
                limit: "safety_profile.authorized_redundancy_issuers",
                max: MAX_AUTHORIZED_ASSERTION_ISSUERS,
                found: self.authorized_redundancy_issuers.len(),
            });
        }
        for action in &self.permitted_intrusive_actions {
            validate_canonical_token(action, "safety_profile.permitted_intrusive_actions")?;
        }
        for action in &self.vendor_excluded_actions {
            validate_canonical_token(action, "safety_profile.vendor_excluded_actions")?;
        }
        for (source, policy) in &self.required_additional_sources {
            validate_canonical_token(source, "safety_profile.required_additional_sources")?;
            if policy.authorized_issuers.is_empty() {
                return Err(InventoryError::InvalidField {
                    field: "safety_profile.required_additional_sources",
                    detail: "each required additional source must declare at least one authorized issuer",
                });
            }
            if policy.authorized_issuers.len() > MAX_AUTHORIZED_ASSERTION_ISSUERS {
                return Err(InventoryError::LimitExceeded {
                    limit: "safety_profile.required_additional_sources.issuers",
                    max: MAX_AUTHORIZED_ASSERTION_ISSUERS,
                    found: policy.authorized_issuers.len(),
                });
            }
            if policy.permitted_properties.is_empty() {
                return Err(InventoryError::InvalidField {
                    field: "safety_profile.required_additional_sources",
                    detail: "each required additional source must declare at least one permitted property",
                });
            }
        }
        Ok(())
    }

    /// Return `true` only when `approver` is explicitly authorized to approve a narrow
    /// [`SafetyOverride`] for this asset (either the accountable owner or a declared approver).
    #[must_use]
    pub fn is_authorized_override_approver(&self, approver: &PrincipalId) -> bool {
        approver == &self.accountable_owner || self.authorized_override_approvers.contains(approver)
    }

    /// Return `true` only when `issuer` is explicitly authorized to attest `Safe` for `property`.
    #[must_use]
    pub fn is_authorized_property_issuer(
        &self,
        property: SafetyProperty,
        issuer: &PrincipalId,
    ) -> bool {
        match property {
            SafetyProperty::ActiveUse | SafetyProperty::PatientInCare => {
                issuer == &self.accountable_owner
            }
            SafetyProperty::ServiceHealth => {
                self.authorized_service_health_issuers.contains(issuer)
            }
            SafetyProperty::Redundancy => self.authorized_redundancy_issuers.contains(issuer),
        }
    }

    /// Return `true` only when this asset may participate in generic group, ward, or subnet
    /// scans or campaigns (`Unknown`, `ClinicalLifeCritical`, `OtControl`, and `VendorManaged`
    /// are always excluded).
    #[must_use]
    pub const fn is_eligible_for_broad_campaign(&self) -> bool {
        !self.criticality.is_passive_only_default()
    }

    /// Return `true` when `path` and `action_id` are explicitly supported and not vendor-excluded.
    #[must_use]
    pub fn is_action_supported(
        &self,
        intrusion: ActionIntrusion,
        path: ManagementPath,
        action_id: &str,
    ) -> bool {
        if !self.supported_paths.contains(&path) {
            return false;
        }
        if self.vendor_excluded_actions.contains(action_id) {
            return false;
        }
        match intrusion {
            ActionIntrusion::PassiveObserve => true,
            ActionIntrusion::Intrusive => self.permitted_intrusive_actions.contains(action_id),
        }
    }

    /// Compute the deterministic domain-separated SHA-256 digest over the canonical MCJ-1
    /// representation of all safety-relevant fields of this profile.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::InvalidField`] if an integer field exceeds the MCJ-1 safe
    /// integer range or canonical serialization exceeds MCJ-1 limits.
    pub fn canonical_digest(&self) -> Result<Sha256Digest, InventoryError> {
        const fn digest_err(detail: &'static str) -> InventoryError {
            InventoryError::InvalidField {
                field: "safety_profile.canonical_digest",
                detail,
            }
        }
        let max_age_i64 = i64::try_from(self.max_assertion_age_secs)
            .ok()
            .filter(|&v| v <= MCJ1_MAX_SAFE_INT)
            .ok_or(InventoryError::InvalidField {
                field: "safety_profile.max_assertion_age_secs",
                detail: "max_assertion_age_secs exceeds canonical MCJ-1 safe integer range (<= 2^53 - 1)",
            })?;

        let encode_principals = |set: &BTreeSet<PrincipalId>| -> JsonValue {
            let mut items: Vec<String> = set.iter().map(|p| p.as_str().to_owned()).collect();
            items.sort();
            JsonValue::Array(items.into_iter().map(JsonValue::String).collect())
        };

        let mut additional_sources = BTreeMap::new();
        for (source_id, policy) in &self.required_additional_sources {
            let mut props: Vec<String> = policy
                .permitted_properties
                .iter()
                .map(|p| p.as_str().to_owned())
                .collect();
            props.sort();
            let mut source_obj = BTreeMap::new();
            source_obj.insert(
                "authorized_issuers".to_owned(),
                encode_principals(&policy.authorized_issuers),
            );
            source_obj.insert(
                "permitted_properties".to_owned(),
                JsonValue::Array(props.into_iter().map(JsonValue::String).collect()),
            );
            additional_sources.insert(source_id.clone(), JsonValue::Object(source_obj));
        }

        let mut paths: Vec<String> = self
            .supported_paths
            .iter()
            .map(|p| p.as_str().to_owned())
            .collect();
        paths.sort();

        let mut payload = BTreeMap::new();
        payload.insert(
            "tenant_id".to_owned(),
            JsonValue::String(self.tenant_id.as_str().to_owned()),
        );
        payload.insert(
            "asset_id".to_owned(),
            JsonValue::String(self.asset_id.as_str().to_owned()),
        );
        payload.insert(
            "criticality".to_owned(),
            JsonValue::String(self.criticality.as_str().to_owned()),
        );
        payload.insert(
            "accountable_owner".to_owned(),
            JsonValue::String(self.accountable_owner.as_str().to_owned()),
        );
        payload.insert(
            "authorized_override_approvers".to_owned(),
            encode_principals(&self.authorized_override_approvers),
        );
        payload.insert(
            "authorized_service_health_issuers".to_owned(),
            encode_principals(&self.authorized_service_health_issuers),
        );
        payload.insert(
            "authorized_redundancy_issuers".to_owned(),
            encode_principals(&self.authorized_redundancy_issuers),
        );
        payload.insert(
            "supported_paths".to_owned(),
            JsonValue::Array(paths.into_iter().map(JsonValue::String).collect()),
        );
        payload.insert(
            "permitted_intrusive_actions".to_owned(),
            JsonValue::Array(
                self.permitted_intrusive_actions
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        payload.insert(
            "vendor_excluded_actions".to_owned(),
            JsonValue::Array(
                self.vendor_excluded_actions
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        payload.insert(
            "max_assertion_age_secs".to_owned(),
            JsonValue::Int(max_age_i64),
        );
        payload.insert(
            "required_additional_sources".to_owned(),
            JsonValue::Object(additional_sources),
        );

        let canonical = JsonValue::Object(payload)
            .to_canonical_string()
            .map_err(|_| digest_err("safety profile exceeds canonical MCJ-1 limits"))?;
        let domain = DomainTag::new(DOMAIN_SAFETY_PROFILE_SHA256)
            .map_err(|_| digest_err("invalid safety profile digest domain tag"))?;
        let mut hasher = Sha256DomainHasher::try_new(domain)
            .map_err(|_| digest_err("safety profile digest initialization failed"))?;
        let len = u64::try_from(canonical.len())
            .map_err(|_| digest_err("safety profile canonical length exceeds u64"))?;
        hasher
            .try_update(&len.to_be_bytes())
            .and_then(|()| hasher.try_update(canonical.as_bytes()))
            .map_err(|_| digest_err("safety profile exceeds SHA-256 input limit"))?;
        hasher
            .try_finalize()
            .map_err(|_| digest_err("safety profile digest finalization failed"))
    }
}

/// Return `true` when changing criticality from `previous` to `proposed` is NOT a strictly
/// monotonic tightening transition and therefore requires verified independent adjudication.
///
/// Tightening transitions that require no adjudication are:
/// - leaving criticality unchanged,
/// - escalating any class to fail-closed [`DeviceCriticality::Unknown`], and
/// - escalating from a non-passive-only class to any passive-only class.
///
/// Leaving `Unknown`, leaving a passive-only class, or switching between distinct named classes
/// always requires verified adjudication.
#[must_use]
pub const fn criticality_change_requires_adjudication(
    previous: DeviceCriticality,
    proposed: DeviceCriticality,
) -> bool {
    if previous as u8 == proposed as u8 {
        return false;
    }
    if matches!(proposed, DeviceCriticality::Unknown) {
        return false;
    }
    if !previous.is_passive_only_default() && proposed.is_passive_only_default() {
        return false;
    }
    true
}

/// Return `true` when applying `proposed` over `existing` requires a tenant-level safety
/// authority rather than a per-asset `authorized_override_approvers` member.
///
/// Tenant-level authority is mandatory for initial profile creation, any criticality transition
/// requiring adjudication, or any change to governance principals (`accountable_owner` or
/// `authorized_override_approvers`).
#[must_use]
pub fn safety_profile_update_requires_tenant_authority(
    existing: Option<&DeviceSafetyProfile>,
    proposed: &DeviceSafetyProfile,
) -> bool {
    let Some(prev) = existing else {
        return true;
    };
    criticality_change_requires_adjudication(prev.criticality, proposed.criticality)
        || prev.accountable_owner != proposed.accountable_owner
        || prev.authorized_override_approvers != proposed.authorized_override_approvers
}

/// Return `true` when applying `proposed` over `existing` initializes a new device safety profile
/// or relaxes any safety-governing field (criticality, governance principals, vendor exclusions,
/// permitted intrusive actions, supported paths, authorized assertion issuers, freshness window,
/// or required additional assertion sources).
///
/// Only strictly monotonic tightening mutations over an already-adjudicated profile (for example
/// escalating criticality into passive-only or `Unknown`, adding vendor exclusions, narrowing
/// permitted intrusive actions or paths, tightening `max_assertion_age_secs`, removing authorized
/// assertion issuers, or adding required additional sources) may proceed without fresh
/// adjudication.
#[must_use]
pub fn safety_profile_update_requires_adjudication(
    existing: Option<&DeviceSafetyProfile>,
    proposed: &DeviceSafetyProfile,
) -> bool {
    let Some(prev) = existing else {
        // Initial profile creation establishes accountable_owner and authorized_override_approvers
        // and must always be verified by a tenant safety authority to prevent unreviewed bootstrap.
        return true;
    };
    if safety_profile_update_requires_tenant_authority(Some(prev), proposed) {
        return true;
    }
    if !prev
        .vendor_excluded_actions
        .is_subset(&proposed.vendor_excluded_actions)
    {
        return true;
    }
    if !proposed
        .permitted_intrusive_actions
        .is_subset(&prev.permitted_intrusive_actions)
    {
        return true;
    }
    if !proposed.supported_paths.is_subset(&prev.supported_paths) {
        return true;
    }
    if !proposed
        .authorized_service_health_issuers
        .is_subset(&prev.authorized_service_health_issuers)
    {
        return true;
    }
    if !proposed
        .authorized_redundancy_issuers
        .is_subset(&prev.authorized_redundancy_issuers)
    {
        return true;
    }
    if proposed.max_assertion_age_secs > prev.max_assertion_age_secs {
        return true;
    }
    prev.required_additional_sources
        .iter()
        .any(|(source, prev_policy)| {
            proposed
                .required_additional_sources
                .get(source)
                .is_none_or(|prop_policy| {
                    !prop_policy
                        .authorized_issuers
                        .is_subset(&prev_policy.authorized_issuers)
                        || !prop_policy
                            .permitted_properties
                            .is_subset(&prev_policy.permitted_properties)
                })
        })
}

/// Compute the deterministic domain-separated canonical MCJ-1 SHA-256 digest of a tenant's
/// authorized safety-authority principal set.
///
/// # Errors
///
/// Returns [`InventoryError::NilTenant`] if `tenant_id` is nil, or
/// [`InventoryError::InvalidField`] if canonical serialization or domain hashing fails.
pub fn canonical_safety_authorities_digest(
    tenant_id: &TenantId,
    authorities: &BTreeSet<PrincipalId>,
) -> Result<Sha256Digest, InventoryError> {
    if tenant_id.is_nil() {
        return Err(InventoryError::NilTenant);
    }
    let digest_err = |detail: &'static str| InventoryError::InvalidField {
        field: "tenant_safety_authorities.digest",
        detail,
    };
    let mut payload = BTreeMap::new();
    payload.insert(
        "tenant_id".to_owned(),
        JsonValue::String(tenant_id.as_str().to_owned()),
    );
    payload.insert(
        "authorities".to_owned(),
        JsonValue::Array(
            authorities
                .iter()
                .map(|principal| JsonValue::String(principal.as_str().to_owned()))
                .collect(),
        ),
    );
    let canonical = JsonValue::Object(payload)
        .to_canonical_string()
        .map_err(|_| digest_err("safety authority set exceeds canonical MCJ-1 limits"))?;
    let domain = DomainTag::new(DOMAIN_SAFETY_AUTHORITIES_SHA256)
        .map_err(|_| digest_err("invalid safety authority digest domain tag"))?;
    let mut hasher = Sha256DomainHasher::try_new(domain)
        .map_err(|_| digest_err("safety authority digest initialization failed"))?;
    let payload_len = u64::try_from(canonical.len())
        .map_err(|_| digest_err("safety authority payload length exceeds u64"))?;
    hasher
        .try_update(&payload_len.to_be_bytes())
        .and_then(|()| hasher.try_update(canonical.as_bytes()))
        .map_err(|_| digest_err("safety authority digest input exceeds SHA-256 limit"))?;
    hasher
        .try_finalize()
        .map_err(|_| digest_err("safety authority digest finalization failed"))
}

/// Return `true` iff an adjudication with validity window `[issued_at_unix, expires_at_unix)` is
/// active at `now_unix` and respects [`MAX_ADJUDICATION_TTL_SECS`].
#[must_use]
pub(crate) const fn adjudication_window_valid(
    issued_at_unix: u64,
    expires_at_unix: u64,
    now_unix: u64,
) -> bool {
    issued_at_unix <= now_unix
        && now_unix < expires_at_unix
        && expires_at_unix - issued_at_unix <= MAX_ADJUDICATION_TTL_SECS
}

/// Cryptographic verification port enforced when admitting [`SafetyProfileAdjudication`] records
/// across the safety-profile governance boundary.
///
/// # Composition Contract
///
/// Implementations are trusted composition-root ports selected once during application
/// construction and MUST NOT be caller-selectable across untrusted boundaries.
pub trait SafetyProfileAdjudicationVerifier: Send + Sync {
    /// Verify the cryptographic signature or authenticated approval binding for `adjudication`
    /// referenced by `auth_evidence_ref`.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::UnauthenticatedIngest`] (or a more specific [`InventoryError`])
    /// if the adjudication cannot be cryptographically authenticated.
    fn verify_safety_profile_adjudication(
        &self,
        adjudication: &SafetyProfileAdjudication,
        auth_evidence_ref: &str,
    ) -> Result<(), InventoryError>;
}

/// Bound one-shot operator adjudication payload required for initial creation or any
/// safety-relaxing [`DeviceSafetyProfile`] transition.
///
/// Adjudications bind to a unique `approval_id`, the exact predecessor revision and canonical
/// digest, a bounded validity window (`[issued_at_unix, expires_at_unix)`), and the canonical
/// proposed profile digest. They must be verified into [`VerifiedSafetyProfileAdjudication`] via
/// [`VerifiedSafetyProfileAdjudication::verify`] before repository admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafetyProfileAdjudication {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Target asset identifier whose safety posture is being adjudicated.
    pub asset_id: AssetId,
    /// Unique canonical approval identifier consumed atomically on admission to prevent replay.
    pub approval_id: String,
    /// Monotonic safety-profile revision before the transition (`0` for initial creation).
    pub previous_profile_revision: u64,
    /// Canonical MCJ-1 SHA-256 digest of the previous profile (`None` for initial creation).
    pub previous_profile_digest: Option<Sha256Digest>,
    /// Asset criticality before the transition (`DeviceCriticality::Unknown` if unprofiled).
    pub previous_criticality: DeviceCriticality,
    /// Proposed criticality after the transition.
    pub proposed_criticality: DeviceCriticality,
    /// Canonical MCJ-1 SHA-256 digest of the exact proposed [`DeviceSafetyProfile`].
    pub proposed_profile_digest: Sha256Digest,
    /// Authenticated requesting principal bound to this adjudication (must differ from `approver`).
    pub requested_by: PrincipalId,
    /// Adjudicating principal approving the transition (must be authorized and differ from
    /// `requested_by`).
    pub approver: PrincipalId,
    /// Issuance timestamp (Unix seconds).
    pub issued_at_unix: u64,
    /// Exclusive expiration timestamp (Unix seconds, bounded by [`MAX_ADJUDICATION_TTL_SECS`]).
    pub expires_at_unix: u64,
    /// Bounded justification recorded alongside the audit entry and domain event.
    pub justification: String,
}

/// Move-only type-state wrapper proving a [`SafetyProfileAdjudication`] passed
/// [`SafetyProfileAdjudicationVerifier`] cryptographic verification and structural validation at
/// the governance boundary.
///
/// Intentionally does not implement `Clone` so each verified approval is consumed once by value.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedSafetyProfileAdjudication {
    adjudication: SafetyProfileAdjudication,
    auth_evidence_ref: String,
    verifier_context_id: VerifierContextId,
}

impl VerifiedSafetyProfileAdjudication {
    /// Verify `adjudication` via `verifiers`, returning a move-only
    /// [`VerifiedSafetyProfileAdjudication`] proof only when `auth_evidence_ref` and `approval_id`
    /// are canonical tokens, revision/digest pairing and TTL bounds hold, and `verifiers`'s
    /// [`SafetyProfileAdjudicationVerifier`] accepts the adjudication.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`], [`InventoryError::InvalidField`], or
    /// [`InventoryError::UnauthenticatedIngest`] (or another verifier error) when structural
    /// validation or cryptographic verification fails.
    pub fn verify(
        adjudication: SafetyProfileAdjudication,
        auth_evidence_ref: impl Into<String>,
        verifiers: &InventoryVerifierContext,
    ) -> Result<Self, InventoryError> {
        let auth_evidence_ref = auth_evidence_ref.into();
        validate_canonical_token(
            &auth_evidence_ref,
            "safety_profile_adjudication.auth_evidence_ref",
        )?;
        if adjudication.tenant_id.is_nil() {
            return Err(InventoryError::NilTenant);
        }
        validate_canonical_token(
            &adjudication.approval_id,
            "safety_profile_adjudication.approval_id",
        )?;
        if (adjudication.previous_profile_revision == 0)
            != adjudication.previous_profile_digest.is_none()
        {
            return Err(InventoryError::InvalidField {
                field: "safety_profile_adjudication.previous_profile_revision",
                detail: "revision 0 requires None previous_profile_digest and revision > 0 requires Some digest",
            });
        }
        if adjudication.expires_at_unix <= adjudication.issued_at_unix
            || adjudication.expires_at_unix - adjudication.issued_at_unix
                > MAX_ADJUDICATION_TTL_SECS
        {
            return Err(InventoryError::InvalidField {
                field: "safety_profile_adjudication.expires_at_unix",
                detail: "validity window must be positive and <= 86400 seconds",
            });
        }
        validate_printable_bounded(
            &adjudication.justification,
            "safety_profile_adjudication.justification",
        )?;
        if adjudication.approver == adjudication.requested_by {
            return Err(InventoryError::AdjudicationConflict(
                "safety profile adjudication approver must differ from requested_by",
            ));
        }
        verifiers
            .safety_profile_adjudication_verifier()
            .verify_safety_profile_adjudication(&adjudication, &auth_evidence_ref)?;
        Ok(Self {
            adjudication,
            auth_evidence_ref,
            verifier_context_id: verifiers.id(),
        })
    }

    #[must_use]
    pub(crate) const fn verifier_context_id(&self) -> VerifierContextId {
        self.verifier_context_id
    }

    /// Borrow the verified [`SafetyProfileAdjudication`].
    #[must_use]
    pub const fn adjudication(&self) -> &SafetyProfileAdjudication {
        &self.adjudication
    }

    /// Borrow the canonical authentication evidence reference token.
    #[must_use]
    pub fn auth_evidence_ref(&self) -> &str {
        &self.auth_evidence_ref
    }
}

/// Cryptographic verification port enforced when admitting
/// [`TenantSafetyAuthorityAdjudication`] records that mutate a tenant's safety-authority set.
///
/// # Composition Contract
///
/// Implementations are trusted composition-root ports selected once during application
/// construction and MUST NOT be caller-selectable across untrusted boundaries.
pub trait TenantSafetyAuthorityAdjudicationVerifier: Send + Sync {
    /// Verify the cryptographic signature or authenticated approval binding for `adjudication`
    /// referenced by `auth_evidence_ref`.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::UnauthenticatedIngest`] (or a more specific [`InventoryError`])
    /// if the adjudication cannot be cryptographically authenticated.
    fn verify_tenant_safety_authority_adjudication(
        &self,
        adjudication: &TenantSafetyAuthorityAdjudication,
        auth_evidence_ref: &str,
    ) -> Result<(), InventoryError>;
}

/// Bound one-shot adjudication payload required for any post-bootstrap mutation of a tenant's
/// authorized safety-authority principal set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantSafetyAuthorityAdjudication {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Unique canonical approval identifier consumed atomically on admission to prevent replay.
    pub approval_id: String,
    /// Current monotonic revision of the tenant's safety-authority set before the change.
    pub previous_authorities_revision: u64,
    /// Canonical MCJ-1 SHA-256 digest of the tenant's current safety-authority set.
    pub previous_authorities_digest: Sha256Digest,
    /// Canonical MCJ-1 SHA-256 digest of the exact proposed safety-authority set.
    pub proposed_authorities_digest: Sha256Digest,
    /// Authenticated requesting principal bound to this adjudication (must differ from `approver`).
    pub requested_by: PrincipalId,
    /// Current tenant safety authority approving this change (must differ from `requested_by`).
    pub approver: PrincipalId,
    /// Issuance timestamp (Unix seconds).
    pub issued_at_unix: u64,
    /// Exclusive expiration timestamp (Unix seconds, bounded by [`MAX_ADJUDICATION_TTL_SECS`]).
    pub expires_at_unix: u64,
    /// Bounded justification recorded alongside the governance audit trail and domain event.
    pub justification: String,
}

/// Move-only type-state wrapper proving a [`TenantSafetyAuthorityAdjudication`] passed
/// [`TenantSafetyAuthorityAdjudicationVerifier`] verification at the governance boundary.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedTenantSafetyAuthorityAdjudication {
    adjudication: TenantSafetyAuthorityAdjudication,
    auth_evidence_ref: String,
    verifier_context_id: VerifierContextId,
}

impl VerifiedTenantSafetyAuthorityAdjudication {
    /// Verify `adjudication` via `verifiers`, returning a move-only
    /// [`VerifiedTenantSafetyAuthorityAdjudication`] proof.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`], [`InventoryError::InvalidField`], or
    /// [`InventoryError::UnauthenticatedIngest`] (or another verifier error) when validation or
    /// cryptographic verification fails.
    pub fn verify(
        adjudication: TenantSafetyAuthorityAdjudication,
        auth_evidence_ref: impl Into<String>,
        verifiers: &InventoryVerifierContext,
    ) -> Result<Self, InventoryError> {
        let auth_evidence_ref = auth_evidence_ref.into();
        validate_canonical_token(
            &auth_evidence_ref,
            "tenant_safety_authority_adjudication.auth_evidence_ref",
        )?;
        if adjudication.tenant_id.is_nil() {
            return Err(InventoryError::NilTenant);
        }
        validate_canonical_token(
            &adjudication.approval_id,
            "tenant_safety_authority_adjudication.approval_id",
        )?;
        if adjudication.expires_at_unix <= adjudication.issued_at_unix
            || adjudication.expires_at_unix - adjudication.issued_at_unix
                > MAX_ADJUDICATION_TTL_SECS
        {
            return Err(InventoryError::InvalidField {
                field: "tenant_safety_authority_adjudication.expires_at_unix",
                detail: "validity window must be positive and <= 86400 seconds",
            });
        }
        validate_printable_bounded(
            &adjudication.justification,
            "tenant_safety_authority_adjudication.justification",
        )?;
        if adjudication.approver == adjudication.requested_by {
            return Err(InventoryError::AdjudicationConflict(
                "tenant safety authority adjudication approver must differ from requested_by",
            ));
        }
        verifiers
            .tenant_safety_authority_adjudication_verifier()
            .verify_tenant_safety_authority_adjudication(&adjudication, &auth_evidence_ref)?;
        Ok(Self {
            adjudication,
            auth_evidence_ref,
            verifier_context_id: verifiers.id(),
        })
    }

    #[must_use]
    pub(crate) const fn verifier_context_id(&self) -> VerifierContextId {
        self.verifier_context_id
    }

    /// Borrow the verified [`TenantSafetyAuthorityAdjudication`].
    #[must_use]
    pub const fn adjudication(&self) -> &TenantSafetyAuthorityAdjudication {
        &self.adjudication
    }

    /// Borrow the canonical authentication evidence reference token.
    #[must_use]
    pub fn auth_evidence_ref(&self) -> &str {
        &self.auth_evidence_ref
    }
}

/// Cryptographic verification port enforced when admitting
/// [`QuarantineClearanceAdjudication`] records at the governance boundary.
///
/// # Composition Contract
///
/// Implementations are trusted composition-root ports selected once during application
/// construction and MUST NOT be caller-selectable across untrusted boundaries.
pub trait QuarantineClearanceAdjudicationVerifier: Send + Sync {
    /// Verify the cryptographic signature or authenticated approval binding for `adjudication`
    /// referenced by `auth_evidence_ref`.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::UnauthenticatedIngest`] (or a more specific [`InventoryError`])
    /// if the adjudication cannot be cryptographically authenticated.
    fn verify_quarantine_clearance_adjudication(
        &self,
        adjudication: &QuarantineClearanceAdjudication,
        auth_evidence_ref: &str,
    ) -> Result<(), InventoryError>;
}

/// Independent governance adjudication approving clearance of an asset's quarantine state.
///
/// Must be verified into [`VerifiedQuarantineClearanceAdjudication`] via
/// [`VerifiedQuarantineClearanceAdjudication::verify`] before submission to
/// `InventoryRepository::clear_quarantine`. The approver must be a current tenant safety
/// authority distinct from the requesting actor, and `acknowledged_quarantine_peers` must
/// exactly match the asset's live unresolved quarantine peers at clearance time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineClearanceAdjudication {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Quarantined asset identifier being cleared.
    pub asset_id: AssetId,
    /// Unique canonical approval identifier enforced single-use by the repository.
    pub approval_id: String,
    /// Exact set of live unresolved quarantine collision peers explicitly reviewed and
    /// acknowledged by the approving safety authority (empty when no live peers remain).
    pub acknowledged_quarantine_peers: BTreeSet<AssetId>,
    /// Authenticated requesting principal bound to this adjudication (must differ from `approver`).
    pub requested_by: PrincipalId,
    /// Current tenant safety authority approving this clearance (must differ from `requested_by`).
    pub approver: PrincipalId,
    /// Issuance timestamp (Unix seconds).
    pub issued_at_unix: u64,
    /// Exclusive expiration timestamp (Unix seconds, bounded by [`MAX_ADJUDICATION_TTL_SECS`]).
    pub expires_at_unix: u64,
    /// Bounded justification recorded alongside the audit trail and domain event.
    pub justification: String,
}

/// Move-only type-state wrapper proving a [`QuarantineClearanceAdjudication`] passed
/// [`QuarantineClearanceAdjudicationVerifier`] verification at the governance boundary.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedQuarantineClearanceAdjudication {
    adjudication: QuarantineClearanceAdjudication,
    auth_evidence_ref: String,
    verifier_context_id: VerifierContextId,
}

impl VerifiedQuarantineClearanceAdjudication {
    /// Verify `adjudication` via `verifiers`, returning a move-only
    /// [`VerifiedQuarantineClearanceAdjudication`] proof.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`], [`InventoryError::InvalidField`], or
    /// [`InventoryError::UnauthenticatedIngest`] (or another verifier error) when validation or
    /// cryptographic verification fails.
    pub fn verify(
        adjudication: QuarantineClearanceAdjudication,
        auth_evidence_ref: impl Into<String>,
        verifiers: &InventoryVerifierContext,
    ) -> Result<Self, InventoryError> {
        let auth_evidence_ref = auth_evidence_ref.into();
        validate_canonical_token(
            &auth_evidence_ref,
            "quarantine_clearance_adjudication.auth_evidence_ref",
        )?;
        if adjudication.tenant_id.is_nil() {
            return Err(InventoryError::NilTenant);
        }
        validate_canonical_token(
            &adjudication.approval_id,
            "quarantine_clearance_adjudication.approval_id",
        )?;
        if adjudication.expires_at_unix <= adjudication.issued_at_unix
            || adjudication.expires_at_unix - adjudication.issued_at_unix
                > MAX_ADJUDICATION_TTL_SECS
        {
            return Err(InventoryError::InvalidField {
                field: "quarantine_clearance_adjudication.expires_at_unix",
                detail: "validity window must be positive and <= 86400 seconds",
            });
        }
        validate_printable_bounded(
            &adjudication.justification,
            "quarantine_clearance_adjudication.justification",
        )?;
        if adjudication.approver == adjudication.requested_by {
            return Err(InventoryError::AdjudicationConflict(
                "quarantine clearance adjudication approver must differ from requested_by",
            ));
        }
        verifiers
            .quarantine_clearance_adjudication_verifier()
            .verify_quarantine_clearance_adjudication(&adjudication, &auth_evidence_ref)?;
        Ok(Self {
            adjudication,
            auth_evidence_ref,
            verifier_context_id: verifiers.id(),
        })
    }

    #[must_use]
    pub(crate) const fn verifier_context_id(&self) -> VerifierContextId {
        self.verifier_context_id
    }

    /// Borrow the verified [`QuarantineClearanceAdjudication`].
    #[must_use]
    pub const fn adjudication(&self) -> &QuarantineClearanceAdjudication {
        &self.adjudication
    }

    /// Borrow the canonical authentication evidence reference token.
    #[must_use]
    pub fn auth_evidence_ref(&self) -> &str {
        &self.auth_evidence_ref
    }
}

/// Cryptographic verification port enforced when admitting [`MergeAdjudication`] records that
/// authorize merging quarantined asset identities.
///
/// # Composition Contract
///
/// Implementations are trusted composition-root ports selected once during application
/// construction and MUST NOT be caller-selectable across untrusted boundaries.
pub trait MergeAdjudicationVerifier: Send + Sync {
    /// Verify the cryptographic signature or authenticated approval binding for `adjudication`
    /// referenced by `auth_evidence_ref`.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::UnauthenticatedIngest`] (or a more specific [`InventoryError`])
    /// if the adjudication cannot be cryptographically authenticated.
    fn verify_merge_adjudication(
        &self,
        adjudication: &MergeAdjudication,
        auth_evidence_ref: &str,
    ) -> Result<(), InventoryError>;
}

/// Independent governance adjudication approving a merge involving one or more quarantined asset
/// identities.
///
/// Must be verified into a move-only [`VerifiedMergeAdjudication`] via
/// [`VerifiedMergeAdjudication::verify`] before submission in `MergeAdjudicationRequest`.
/// The approver must be a current tenant safety authority distinct from `requested_by`, and the
/// adjudication binds the exact tenant, survivor, retired identities, currently quarantined
/// involved assets, and union of their live quarantine peers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeAdjudication {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Canonical surviving asset identifier.
    pub survivor_asset_id: AssetId,
    /// Exact non-empty set of retired asset identifiers merged into `survivor_asset_id`.
    pub retired_asset_ids: BTreeSet<AssetId>,
    /// Unique canonical approval identifier enforced single-use by the repository.
    pub approval_id: String,
    /// Exact set of involved assets (from `{survivor} ∪ retired`) currently in
    /// `AssetLifecycleState::Quarantined` at merge time.
    pub acknowledged_quarantined_assets: BTreeSet<AssetId>,
    /// Exact union of live unresolved quarantine peers across all involved quarantined assets.
    pub acknowledged_quarantine_peers: BTreeSet<AssetId>,
    /// Authenticated requesting principal bound to this adjudication (must differ from `approver`).
    pub requested_by: PrincipalId,
    /// Current tenant safety authority approving this merge (must differ from `requested_by`).
    pub approver: PrincipalId,
    /// Issuance timestamp (Unix seconds).
    pub issued_at_unix: u64,
    /// Exclusive expiration timestamp (Unix seconds, bounded by [`MAX_ADJUDICATION_TTL_SECS`]).
    pub expires_at_unix: u64,
    /// Bounded justification recorded alongside the audit trail and domain event.
    pub justification: String,
}

/// Move-only type-state wrapper proving a [`MergeAdjudication`] passed
/// [`MergeAdjudicationVerifier`] verification at the governance boundary.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedMergeAdjudication {
    adjudication: MergeAdjudication,
    auth_evidence_ref: String,
    verifier_context_id: VerifierContextId,
}

impl VerifiedMergeAdjudication {
    /// Verify `adjudication` via `verifiers`, returning a move-only [`VerifiedMergeAdjudication`]
    /// proof.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`], [`InventoryError::InvalidField`],
    /// [`InventoryError::AdjudicationConflict`], or [`InventoryError::UnauthenticatedIngest`]
    /// (or another verifier error) when validation or cryptographic verification fails.
    pub fn verify(
        adjudication: MergeAdjudication,
        auth_evidence_ref: impl Into<String>,
        verifiers: &InventoryVerifierContext,
    ) -> Result<Self, InventoryError> {
        let auth_evidence_ref = auth_evidence_ref.into();
        validate_canonical_token(&auth_evidence_ref, "merge_adjudication.auth_evidence_ref")?;
        if adjudication.tenant_id.is_nil() {
            return Err(InventoryError::NilTenant);
        }
        validate_canonical_token(&adjudication.approval_id, "merge_adjudication.approval_id")?;
        if adjudication.retired_asset_ids.is_empty() {
            return Err(InventoryError::InvalidField {
                field: "merge_adjudication.retired_asset_ids",
                detail: "at least one retired asset identifier is required",
            });
        }
        if adjudication
            .retired_asset_ids
            .contains(&adjudication.survivor_asset_id)
        {
            return Err(InventoryError::InvalidField {
                field: "merge_adjudication.retired_asset_ids",
                detail: "survivor_asset_id must not appear in retired_asset_ids",
            });
        }
        if adjudication.expires_at_unix <= adjudication.issued_at_unix
            || adjudication.expires_at_unix - adjudication.issued_at_unix
                > MAX_ADJUDICATION_TTL_SECS
        {
            return Err(InventoryError::InvalidField {
                field: "merge_adjudication.expires_at_unix",
                detail: "validity window must be positive and <= 86400 seconds",
            });
        }
        validate_printable_bounded(
            &adjudication.justification,
            "merge_adjudication.justification",
        )?;
        if adjudication.approver == adjudication.requested_by {
            return Err(InventoryError::AdjudicationConflict(
                "merge adjudication approver must differ from requested_by",
            ));
        }
        verifiers
            .merge_adjudication_verifier()
            .verify_merge_adjudication(&adjudication, &auth_evidence_ref)?;
        Ok(Self {
            adjudication,
            auth_evidence_ref,
            verifier_context_id: verifiers.id(),
        })
    }

    #[must_use]
    pub(crate) const fn verifier_context_id(&self) -> VerifierContextId {
        self.verifier_context_id
    }

    /// Borrow the verified [`MergeAdjudication`].
    #[must_use]
    pub const fn adjudication(&self) -> &MergeAdjudication {
        &self.adjudication
    }

    /// Borrow the canonical authentication evidence reference token.
    #[must_use]
    pub fn auth_evidence_ref(&self) -> &str {
        &self.auth_evidence_ref
    }
}

/// Cryptographic verification port enforced when admitting
/// [`SafetyAssertionClearanceAdjudication`] records that clear a retained `Unsafe` or `Unknown`
/// safety veto after independent hazard resolution.
///
/// # Composition Contract
///
/// Implementations are trusted composition-root ports selected once during application
/// construction and MUST NOT be caller-selectable across untrusted boundaries.
pub trait SafetyAssertionClearanceAdjudicationVerifier: Send + Sync {
    /// Verify the cryptographic signature or authenticated approval binding for `adjudication`
    /// referenced by `auth_evidence_ref`.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::UnauthenticatedIngest`] (or a more specific [`InventoryError`])
    /// if the adjudication cannot be cryptographically authenticated.
    fn verify_safety_assertion_clearance_adjudication(
        &self,
        adjudication: &SafetyAssertionClearanceAdjudication,
        auth_evidence_ref: &str,
    ) -> Result<(), InventoryError>;
}

/// Independent governance adjudication clearing one retained `Unsafe` or `Unknown` safety veto
/// after the underlying hazard has been independently resolved.
///
/// Clearing a veto removes only the matched retained assertion and never fabricates a `Safe`
/// reading: the property remains unattested (`Unknown`) until fresh authorized `Safe` evidence is
/// ingested.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafetyAssertionClearanceAdjudication {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Target asset identifier holding the retained veto.
    pub asset_id: AssetId,
    /// Unique canonical approval identifier enforced single-use by the repository.
    pub approval_id: String,
    /// Safety property of the retained veto key.
    pub property: SafetyProperty,
    /// Issuing principal of the retained veto key.
    pub issuer: PrincipalId,
    /// Canonical source identifier of the retained veto key.
    pub source_id: String,
    /// Exact observation timestamp (`observed_at_unix`) of the retained veto being cleared.
    pub expected_observed_at_unix: u64,
    /// Expected veto value (`SafetyValue::Unsafe` or `SafetyValue::Unknown`; never `Safe`).
    pub expected_value: SafetyValue,
    /// Canonical evidence reference proving the underlying clinical, OT, or service hazard has
    /// been resolved.
    pub hazard_resolved_evidence_ref: String,
    /// Authenticated requesting principal bound to this adjudication (must differ from `approver`).
    pub requested_by: PrincipalId,
    /// Current tenant safety authority approving veto clearance (must differ from `requested_by`).
    pub approver: PrincipalId,
    /// Issuance timestamp (Unix seconds).
    pub issued_at_unix: u64,
    /// Exclusive expiration timestamp (Unix seconds, bounded by [`MAX_ADJUDICATION_TTL_SECS`]).
    pub expires_at_unix: u64,
    /// Bounded justification recorded alongside the audit trail and domain event.
    pub justification: String,
}

/// Move-only type-state wrapper proving a [`SafetyAssertionClearanceAdjudication`] passed
/// [`SafetyAssertionClearanceAdjudicationVerifier`] verification at the governance boundary.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedSafetyAssertionClearanceAdjudication {
    adjudication: SafetyAssertionClearanceAdjudication,
    auth_evidence_ref: String,
    verifier_context_id: VerifierContextId,
}

impl VerifiedSafetyAssertionClearanceAdjudication {
    /// Verify `adjudication` via `verifiers`, returning a move-only
    /// [`VerifiedSafetyAssertionClearanceAdjudication`] proof.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`], [`InventoryError::InvalidField`],
    /// [`InventoryError::AdjudicationConflict`], or [`InventoryError::UnauthenticatedIngest`]
    /// (or another verifier error) when validation or cryptographic verification fails.
    pub fn verify(
        adjudication: SafetyAssertionClearanceAdjudication,
        auth_evidence_ref: impl Into<String>,
        verifiers: &InventoryVerifierContext,
    ) -> Result<Self, InventoryError> {
        let auth_evidence_ref = auth_evidence_ref.into();
        validate_canonical_token(
            &auth_evidence_ref,
            "safety_assertion_clearance_adjudication.auth_evidence_ref",
        )?;
        if adjudication.tenant_id.is_nil() {
            return Err(InventoryError::NilTenant);
        }
        validate_canonical_token(
            &adjudication.approval_id,
            "safety_assertion_clearance_adjudication.approval_id",
        )?;
        validate_canonical_token(
            &adjudication.source_id,
            "safety_assertion_clearance_adjudication.source_id",
        )?;
        validate_canonical_token(
            &adjudication.hazard_resolved_evidence_ref,
            "safety_assertion_clearance_adjudication.hazard_resolved_evidence_ref",
        )?;
        if adjudication.expected_value == SafetyValue::Safe {
            return Err(InventoryError::InvalidField {
                field: "safety_assertion_clearance_adjudication.expected_value",
                detail: "clearance adjudication may only target Unsafe or Unknown veto assertions",
            });
        }
        validate_bounded_window(
            adjudication.issued_at_unix,
            adjudication.expires_at_unix,
            MAX_ADJUDICATION_TTL_SECS,
            "safety_assertion_clearance_adjudication.expires_at_unix",
        )?;
        validate_printable_bounded(
            &adjudication.justification,
            "safety_assertion_clearance_adjudication.justification",
        )?;
        if adjudication.approver == adjudication.requested_by {
            return Err(InventoryError::AdjudicationConflict(
                "safety assertion clearance adjudication approver must differ from requested_by",
            ));
        }
        verifiers
            .safety_assertion_clearance_adjudication_verifier()
            .verify_safety_assertion_clearance_adjudication(&adjudication, &auth_evidence_ref)?;
        Ok(Self {
            adjudication,
            auth_evidence_ref,
            verifier_context_id: verifiers.id(),
        })
    }

    #[must_use]
    pub(crate) const fn verifier_context_id(&self) -> VerifierContextId {
        self.verifier_context_id
    }

    /// Borrow the verified [`SafetyAssertionClearanceAdjudication`].
    #[must_use]
    pub const fn adjudication(&self) -> &SafetyAssertionClearanceAdjudication {
        &self.adjudication
    }

    /// Borrow the canonical authentication evidence reference token.
    #[must_use]
    pub fn auth_evidence_ref(&self) -> &str {
        &self.auth_evidence_ref
    }
}

fn validate_bounded_window(
    issued_at_unix: u64,
    expires_at_unix: u64,
    max_ttl_secs: u64,
    field: &'static str,
) -> Result<(), InventoryError> {
    if expires_at_unix <= issued_at_unix || expires_at_unix - issued_at_unix > max_ttl_secs {
        return Err(InventoryError::InvalidField {
            field,
            detail: "validity window must be positive and within the maximum TTL ceiling",
        });
    }
    Ok(())
}

/// Cryptographic authentication port proving a requesting principal's identity and tenant binding
/// at the control-plane API or gRPC ingress boundary.
///
/// Production control-plane endpoints construct [`AuthenticatedRequester`] only after verifying
/// the caller's SPIFFE mTLS workload SVID, signed OIDC assertion, or authenticated operator
/// session against this trait.
///
/// # Composition Contract
///
/// Implementations are trusted composition-root ports selected once during application
/// construction and MUST NOT be caller-selectable across untrusted boundaries.
pub trait SafetyRequesterAuthenticator: Send + Sync {
    /// Verify that `principal` is authenticated within `tenant_id` under the cryptographic proof
    /// referenced by `auth_evidence_ref`.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::UnauthenticatedIngest`] (or a more specific [`InventoryError`])
    /// if requester authentication fails.
    fn authenticate_safety_requester(
        &self,
        tenant_id: &TenantId,
        principal: &PrincipalId,
        auth_evidence_ref: &str,
    ) -> Result<(), InventoryError>;
}

/// Type-state witness proving that a requesting [`PrincipalId`] was cryptographically
/// authenticated for a specific [`TenantId`] at the control-plane ingress boundary.
///
/// Private fields ensure construction passes through [`Self::authenticate`]; when the
/// composition root wires a trusted cryptographic [`SafetyRequesterAuthenticator`] at startup
/// (rather than exposing caller-selected adapters across untrusted boundaries), callers cannot
/// forge or swap requester identities to bypass issuer-requester or approver-requester separation
/// of duty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedRequester {
    tenant_id: TenantId,
    principal: PrincipalId,
    auth_evidence_ref: String,
    verifier_context_id: VerifierContextId,
}

impl AuthenticatedRequester {
    /// Authenticate `principal` within `tenant_id` via `verifiers`, returning an
    /// [`AuthenticatedRequester`] witness only when structural validation and cryptographic
    /// verification succeed.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`], [`InventoryError::InvalidField`], or
    /// [`InventoryError::UnauthenticatedIngest`] (or another authenticator error) on failure.
    pub fn authenticate(
        tenant_id: TenantId,
        principal: PrincipalId,
        auth_evidence_ref: impl Into<String>,
        verifiers: &InventoryVerifierContext,
    ) -> Result<Self, InventoryError> {
        let auth_evidence_ref = auth_evidence_ref.into();
        validate_canonical_token(&auth_evidence_ref, "requester.auth_evidence_ref")?;
        if tenant_id.is_nil() {
            return Err(InventoryError::NilTenant);
        }
        verifiers
            .safety_requester_authenticator()
            .authenticate_safety_requester(&tenant_id, &principal, &auth_evidence_ref)?;
        Ok(Self {
            tenant_id,
            principal,
            auth_evidence_ref,
            verifier_context_id: verifiers.id(),
        })
    }

    #[must_use]
    pub(crate) const fn verifier_context_id(&self) -> VerifierContextId {
        self.verifier_context_id
    }

    /// Borrow the authenticated owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Borrow the authenticated requesting principal.
    #[must_use]
    pub const fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// Borrow the canonical authentication evidence reference token.
    #[must_use]
    pub fn auth_evidence_ref(&self) -> &str {
        &self.auth_evidence_ref
    }
}

/// Cryptographic verification port enforced when admitting control-plane execution-gate and
/// redundancy-reservation witnesses into the device safety gate.
///
/// - [`VerifiedExecutionGates`] is minted by the control-plane execution admission coordinator
///   after verifying signature, quorum, content, maintenance window, lease, epoch, generation,
///   and privilege gates.
/// - [`VerifiedRedundancyReservation`] is minted by the fleet redundancy scheduler after
///   acquiring a bounded change reservation that preserves at least one healthy peer member.
///
/// # Composition Contract
///
/// Implementations are trusted composition-root ports selected once during application
/// construction and MUST NOT be caller-selectable across untrusted boundaries.
pub trait SafetyGateAttestationVerifier: Send + Sync {
    /// Verify the control-plane attestation proving execution gates passed for `attestation`.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::UnauthenticatedIngest`] (or a more specific [`InventoryError`])
    /// if verification fails.
    fn verify_execution_gates(
        &self,
        attestation: &ExecutionGateAttestation,
        auth_evidence_ref: &str,
    ) -> Result<(), InventoryError>;

    /// Verify the scheduler attestation proving a redundancy reservation preserves healthy peer
    /// capacity for `attestation`.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::UnauthenticatedIngest`] (or a more specific [`InventoryError`])
    /// if verification fails.
    fn verify_redundancy_reservation(
        &self,
        attestation: &RedundancyReservationAttestation,
        auth_evidence_ref: &str,
    ) -> Result<(), InventoryError>;
}

/// Control-plane attestation payload proving that all prerequisite execution gates (signature,
/// quorum, content, maintenance window, lease, epoch, generation, and privilege) succeeded for a
/// specific `(tenant_id, asset_id, requester, action_id)` within a bounded validity window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionGateAttestation {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Target asset identifier.
    pub asset_id: AssetId,
    /// Authenticated requesting principal bound to this gate check.
    pub requester: PrincipalId,
    /// Exact canonical action identifier cleared by the execution gates.
    pub action_id: String,
    /// Inclusive issuance timestamp (Unix seconds).
    pub issued_at_unix: u64,
    /// Exclusive expiration timestamp (Unix seconds, bounded by [`MAX_GATE_WITNESS_TTL_SECS`]).
    pub expires_at_unix: u64,
}

/// Type-state witness proving an [`ExecutionGateAttestation`] passed
/// [`SafetyGateAttestationVerifier::verify_execution_gates`] and structural validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedExecutionGates {
    attestation: ExecutionGateAttestation,
    auth_evidence_ref: String,
    verifier_context_id: VerifierContextId,
}

impl VerifiedExecutionGates {
    /// Verify `attestation` via `verifiers`, returning a [`VerifiedExecutionGates`] witness.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`], [`InventoryError::InvalidField`], or
    /// [`InventoryError::UnauthenticatedIngest`] (or another verifier error) on failure.
    pub fn verify(
        attestation: ExecutionGateAttestation,
        auth_evidence_ref: impl Into<String>,
        verifiers: &InventoryVerifierContext,
    ) -> Result<Self, InventoryError> {
        let auth_evidence_ref = auth_evidence_ref.into();
        validate_canonical_token(&auth_evidence_ref, "execution_gates.auth_evidence_ref")?;
        if attestation.tenant_id.is_nil() {
            return Err(InventoryError::NilTenant);
        }
        validate_canonical_token(&attestation.action_id, "execution_gates.action_id")?;
        validate_bounded_window(
            attestation.issued_at_unix,
            attestation.expires_at_unix,
            MAX_GATE_WITNESS_TTL_SECS,
            "execution_gates.expires_at_unix",
        )?;
        verifiers
            .safety_gate_verifier()
            .verify_execution_gates(&attestation, &auth_evidence_ref)?;
        Ok(Self {
            attestation,
            auth_evidence_ref,
            verifier_context_id: verifiers.id(),
        })
    }

    #[must_use]
    pub(crate) const fn verifier_context_id(&self) -> VerifierContextId {
        self.verifier_context_id
    }

    /// Borrow the verified [`ExecutionGateAttestation`].
    #[must_use]
    pub const fn attestation(&self) -> &ExecutionGateAttestation {
        &self.attestation
    }

    /// Borrow the canonical authentication evidence reference token.
    #[must_use]
    pub fn auth_evidence_ref(&self) -> &str {
        &self.auth_evidence_ref
    }

    /// Return `true` iff this execution-gate witness matches
    /// `(tenant_id, asset_id, requester, action_id)` and is active at `now_unix`.
    #[must_use]
    pub fn is_valid_for(
        &self,
        tenant_id: &TenantId,
        asset_id: &AssetId,
        requester: &PrincipalId,
        action_id: &str,
        now_unix: u64,
    ) -> bool {
        &self.attestation.tenant_id == tenant_id
            && &self.attestation.asset_id == asset_id
            && &self.attestation.requester == requester
            && self.attestation.action_id == action_id
            && self.attestation.issued_at_unix <= now_unix
            && now_unix < self.attestation.expires_at_unix
    }
}

/// Control-plane scheduler attestation payload proving an active redundancy change reservation
/// leaves at least one healthy peer member for `(tenant_id, asset_id, action_id)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedundancyReservationAttestation {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Target asset identifier.
    pub asset_id: AssetId,
    /// Exact canonical action identifier covered by this reservation.
    pub action_id: String,
    /// Canonical reservation identifier issued by the redundancy scheduler.
    pub reservation_id: String,
    /// Count of remaining verified healthy peer members (must be `>= 1`).
    pub healthy_peer_count: u32,
    /// Inclusive issuance timestamp (Unix seconds).
    pub issued_at_unix: u64,
    /// Exclusive expiration timestamp (Unix seconds, bounded by [`MAX_GATE_WITNESS_TTL_SECS`]).
    pub expires_at_unix: u64,
}

/// Type-state witness proving a [`RedundancyReservationAttestation`] passed
/// [`SafetyGateAttestationVerifier::verify_redundancy_reservation`] and structural validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRedundancyReservation {
    attestation: RedundancyReservationAttestation,
    auth_evidence_ref: String,
    verifier_context_id: VerifierContextId,
}

impl VerifiedRedundancyReservation {
    /// Verify `attestation` via `verifiers`, returning a [`VerifiedRedundancyReservation`] witness.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`], [`InventoryError::InvalidField`], or
    /// [`InventoryError::UnauthenticatedIngest`] (or another verifier error) on failure.
    pub fn verify(
        attestation: RedundancyReservationAttestation,
        auth_evidence_ref: impl Into<String>,
        verifiers: &InventoryVerifierContext,
    ) -> Result<Self, InventoryError> {
        let auth_evidence_ref = auth_evidence_ref.into();
        validate_canonical_token(
            &auth_evidence_ref,
            "redundancy_reservation.auth_evidence_ref",
        )?;
        if attestation.tenant_id.is_nil() {
            return Err(InventoryError::NilTenant);
        }
        validate_canonical_token(&attestation.action_id, "redundancy_reservation.action_id")?;
        validate_canonical_token(
            &attestation.reservation_id,
            "redundancy_reservation.reservation_id",
        )?;
        if attestation.healthy_peer_count == 0 {
            return Err(InventoryError::InvalidField {
                field: "redundancy_reservation.healthy_peer_count",
                detail: "must leave at least one healthy peer member",
            });
        }
        validate_bounded_window(
            attestation.issued_at_unix,
            attestation.expires_at_unix,
            MAX_GATE_WITNESS_TTL_SECS,
            "redundancy_reservation.expires_at_unix",
        )?;
        verifiers
            .safety_gate_verifier()
            .verify_redundancy_reservation(&attestation, &auth_evidence_ref)?;
        Ok(Self {
            attestation,
            auth_evidence_ref,
            verifier_context_id: verifiers.id(),
        })
    }

    #[must_use]
    pub(crate) const fn verifier_context_id(&self) -> VerifierContextId {
        self.verifier_context_id
    }

    /// Borrow the verified [`RedundancyReservationAttestation`].
    #[must_use]
    pub const fn attestation(&self) -> &RedundancyReservationAttestation {
        &self.attestation
    }

    /// Borrow the canonical authentication evidence reference token.
    #[must_use]
    pub fn auth_evidence_ref(&self) -> &str {
        &self.auth_evidence_ref
    }

    /// Return `true` iff this redundancy reservation matches `(tenant_id, asset_id, action_id)`
    /// and is active at `now_unix`.
    #[must_use]
    pub fn is_valid_for(
        &self,
        tenant_id: &TenantId,
        asset_id: &AssetId,
        action_id: &str,
        now_unix: u64,
    ) -> bool {
        &self.attestation.tenant_id == tenant_id
            && &self.attestation.asset_id == asset_id
            && self.attestation.action_id == action_id
            && self.attestation.issued_at_unix <= now_unix
            && now_unix < self.attestation.expires_at_unix
    }
}

/// Cryptographic verification port enforced when admitting [`SafetyAssertion`] and
/// [`SafetyOverride`] records across the trust boundary.
///
/// # Composition Contract
///
/// This trait is a public application-composition port: implementations MUST be selected
/// exclusively during trusted application construction and bound to the deployment's real
/// cryptographic trust roots (for example ML-DSA-65 verification keys). Callers MUST NOT accept
/// untrusted or test verifier implementations across network or API boundaries.
pub trait SafetyAttestationVerifier: Send + Sync {
    /// Verify the cryptographic signature or authenticated transport binding for `assertion`
    /// referenced by `auth_evidence_ref`.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::UnauthenticatedIngest`] (or a more specific [`InventoryError`])
    /// if the assertion cannot be cryptographically authenticated.
    fn verify_safety_assertion(
        &self,
        assertion: &SafetyAssertion,
        auth_evidence_ref: &str,
    ) -> Result<(), InventoryError>;

    /// Verify the cryptographic signature or authenticated approval binding for `override_grant`
    /// referenced by `auth_evidence_ref`.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::UnauthenticatedIngest`] (or a more specific [`InventoryError`])
    /// if the override cannot be cryptographically authenticated.
    fn verify_safety_override(
        &self,
        override_grant: &SafetyOverride,
        auth_evidence_ref: &str,
    ) -> Result<(), InventoryError>;
}

/// Time-bounded safety assertion payload for one [`SafetyProperty`].
///
/// Assertions must be verified into [`VerifiedSafetyAssertion`] via
/// [`VerifiedSafetyAssertion::verify`] before safety evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafetyAssertion {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Target asset identifier.
    pub asset_id: AssetId,
    /// Safety property attested by this assertion.
    pub property: SafetyProperty,
    /// Attested safety value.
    pub value: SafetyValue,
    /// Issuing principal.
    pub issuer: PrincipalId,
    /// Canonical source identifier (for example `ehr-bed-feed` or `ha-cluster-monitor`).
    pub source_id: String,
    /// Observation timestamp (Unix seconds).
    pub observed_at_unix: u64,
    /// Exclusive expiration timestamp (Unix seconds).
    pub expires_at_unix: u64,
}

/// Type-state wrapper proving a [`SafetyAssertion`] passed [`SafetyAttestationVerifier`]
/// cryptographic verification and structural validation at the admission boundary.
///
/// Private fields ensure construction passes through [`Self::verify`]; cryptographic
/// authenticity depends on the composition root wiring a trusted [`SafetyAttestationVerifier`] at
/// startup rather than accepting caller-selected verifiers across untrusted boundaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSafetyAssertion {
    assertion: SafetyAssertion,
    auth_evidence_ref: String,
    verifier_context_id: VerifierContextId,
}

impl VerifiedSafetyAssertion {
    /// Verify `assertion` via `verifiers`, returning a [`VerifiedSafetyAssertion`] proof only when
    /// `auth_evidence_ref` is a canonical token, structural invariants hold, and `verifiers`'s
    /// [`SafetyAttestationVerifier`] accepts the assertion.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`], [`InventoryError::InvalidField`], or
    /// [`InventoryError::UnauthenticatedIngest`] (or another verifier error) when structural
    /// validation or cryptographic verification fails.
    pub fn verify(
        assertion: SafetyAssertion,
        auth_evidence_ref: impl Into<String>,
        verifiers: &InventoryVerifierContext,
    ) -> Result<Self, InventoryError> {
        let auth_evidence_ref = auth_evidence_ref.into();
        validate_canonical_token(&auth_evidence_ref, "safety_assertion.auth_evidence_ref")?;
        if assertion.tenant_id.is_nil() {
            return Err(InventoryError::NilTenant);
        }
        validate_canonical_token(&assertion.source_id, "safety_assertion.source_id")?;
        validate_bounded_window(
            assertion.observed_at_unix,
            assertion.expires_at_unix,
            MAX_SAFETY_ASSERTION_TTL_SECS,
            "safety_assertion.expires_at_unix",
        )?;
        verifiers
            .safety_attestation_verifier()
            .verify_safety_assertion(&assertion, &auth_evidence_ref)?;
        Ok(Self {
            assertion,
            auth_evidence_ref,
            verifier_context_id: verifiers.id(),
        })
    }

    #[must_use]
    pub(crate) const fn verifier_context_id(&self) -> VerifierContextId {
        self.verifier_context_id
    }

    /// Borrow the verified [`SafetyAssertion`].
    #[must_use]
    pub const fn assertion(&self) -> &SafetyAssertion {
        &self.assertion
    }

    /// Borrow the canonical authentication evidence reference token.
    #[must_use]
    pub fn auth_evidence_ref(&self) -> &str {
        &self.auth_evidence_ref
    }

    /// Return `true` iff this verified assertion is active for `profile` at `now_unix`:
    ///
    /// - Tenant and asset identifiers match `profile` and `now_unix < expires_at_unix`.
    /// - For [`SafetyValue::Safe`], `observed_at_unix <= now_unix` and
    ///   `now_unix - observed_at_unix <= profile.max_assertion_age_secs`.
    /// - For [`SafetyValue::Unsafe`] and [`SafetyValue::Unknown`], vetoes are immediately binding
    ///   until `expires_at_unix` regardless of `profile.max_assertion_age_secs` or bounded future
    ///   observation clock skew, so neither window narrowing nor clock skew can silently ignore an
    ///   admitted clinical or active-use veto.
    #[must_use]
    pub fn is_fresh_for(&self, profile: &DeviceSafetyProfile, now_unix: u64) -> bool {
        assertion_is_fresh_core(
            self.assertion.tenant_id == profile.tenant_id,
            self.assertion.asset_id == profile.asset_id,
            self.assertion.value,
            self.assertion.observed_at_unix,
            self.assertion.expires_at_unix,
            profile.max_assertion_age_secs,
            now_unix,
        )
    }
}

/// Narrowly scoped one-shot override payload relaxing the passive-only default for a named
/// vendor-supported action.
///
/// Overrides must be verified into a move-only [`VerifiedSafetyOverride`] via
/// [`VerifiedSafetyOverride::verify`] before safety evaluation and are consumed atomically on
/// successful authorization in `InventoryRepository::evaluate_asset_safety`. Overrides can never
/// waive unknown classification, vendor exclusions, active-use or patient-in-care vetoes,
/// unhealthy service/redundancy, or last-healthy-member protection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafetyOverride {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Target asset identifier.
    pub asset_id: AssetId,
    /// Unique canonical override identifier enforced single-use by the repository.
    pub override_id: String,
    /// Exact canonical action identifier authorized by this override.
    pub action_id: String,
    /// Exact vendor-supported management path authorized by this override.
    pub management_path: ManagementPath,
    /// Requesting principal bound to this override (must differ from `approver`).
    pub requester: PrincipalId,
    /// Approving principal (must be authorized by the device safety profile, distinct from
    /// `requester`, and distinct from every principal whose `Safe` assertion satisfies
    /// `active-use` or `patient-in-care`).
    pub approver: PrincipalId,
    /// Inclusive issuance timestamp (Unix seconds).
    pub issued_at_unix: u64,
    /// Exclusive expiration timestamp (Unix seconds, bounded by [`MAX_OVERRIDE_TTL_SECS`]).
    pub expires_at_unix: u64,
    /// Non-empty justification recorded for audit.
    pub reason: String,
}

/// Move-only type-state wrapper proving a [`SafetyOverride`] passed [`SafetyAttestationVerifier`]
/// cryptographic verification and structural validation at the approval boundary.
///
/// Private fields ensure construction passes through [`Self::verify`], and omitting `Clone`
/// prevents one-shot override authorizations from being duplicated in memory and replayed across
/// multiple evaluations. Cryptographic authenticity depends on the composition root wiring a
/// trusted [`SafetyAttestationVerifier`] at startup rather than accepting caller-selected
/// verifiers across untrusted boundaries.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedSafetyOverride {
    override_grant: SafetyOverride,
    auth_evidence_ref: String,
    verifier_context_id: VerifierContextId,
}

impl VerifiedSafetyOverride {
    /// Verify `override_grant` via `verifiers`, returning a move-only [`VerifiedSafetyOverride`]
    /// proof only when `auth_evidence_ref` and `override_id` are canonical tokens, structural and
    /// TTL invariants hold, and `verifiers`'s [`SafetyAttestationVerifier`] accepts the override.
    ///
    /// # Errors
    ///
    /// Returns [`InventoryError::NilTenant`], [`InventoryError::InvalidField`], or
    /// [`InventoryError::UnauthenticatedIngest`] (or another verifier error) when structural
    /// validation or cryptographic verification fails.
    pub fn verify(
        override_grant: SafetyOverride,
        auth_evidence_ref: impl Into<String>,
        verifiers: &InventoryVerifierContext,
    ) -> Result<Self, InventoryError> {
        let auth_evidence_ref = auth_evidence_ref.into();
        validate_canonical_token(&auth_evidence_ref, "safety_override.auth_evidence_ref")?;
        if override_grant.tenant_id.is_nil() {
            return Err(InventoryError::NilTenant);
        }
        validate_canonical_token(&override_grant.override_id, "safety_override.override_id")?;
        validate_canonical_token(&override_grant.action_id, "safety_override.action_id")?;
        validate_bounded_window(
            override_grant.issued_at_unix,
            override_grant.expires_at_unix,
            MAX_OVERRIDE_TTL_SECS,
            "safety_override.expires_at_unix",
        )?;
        validate_printable_bounded(&override_grant.reason, "safety_override.reason")?;
        verifiers
            .safety_attestation_verifier()
            .verify_safety_override(&override_grant, &auth_evidence_ref)?;
        Ok(Self {
            override_grant,
            auth_evidence_ref,
            verifier_context_id: verifiers.id(),
        })
    }

    #[must_use]
    pub(crate) const fn verifier_context_id(&self) -> VerifierContextId {
        self.verifier_context_id
    }

    /// Borrow the verified [`SafetyOverride`].
    #[must_use]
    pub const fn override_grant(&self) -> &SafetyOverride {
        &self.override_grant
    }

    /// Borrow the canonical authentication evidence reference token.
    #[must_use]
    pub fn auth_evidence_ref(&self) -> &str {
        &self.auth_evidence_ref
    }

    /// Return `true` iff this verified override is approved by an authorized principal distinct
    /// from `requester` and every principal whose `Safe` assertion in `assertions` satisfies
    /// [`SafetyProperty::ActiveUse`] or [`SafetyProperty::PatientInCare`] (on either primary
    /// accountable-owner channels or required additional sources), unexpired within
    /// [`MAX_OVERRIDE_TTL_SECS`], and bound to
    /// `(profile.tenant_id, profile.asset_id, requester, action_id, path)`.
    #[must_use]
    pub fn is_valid_for(
        &self,
        profile: &DeviceSafetyProfile,
        requester: &AuthenticatedRequester,
        action_id: &str,
        path: ManagementPath,
        assertions: &[VerifiedSafetyAssertion],
        now_unix: u64,
    ) -> bool {
        if requester.tenant_id() != &profile.tenant_id {
            return false;
        }
        let requester_principal = requester.principal();
        let approver = Some(&self.override_grant.approver);
        let active_acc = reconcile_property(
            profile,
            requester_principal,
            approver,
            assertions,
            SafetyProperty::ActiveUse,
            now_unix,
        );
        let patient_acc = reconcile_property(
            profile,
            requester_principal,
            approver,
            assertions,
            SafetyProperty::PatientInCare,
            now_unix,
        );
        let (_additional_verified, additional_approver_distinct) = reconcile_additional_sources(
            profile,
            requester_principal,
            approver,
            assertions,
            now_unix,
        );
        override_is_valid_core(
            self.validation_facts(profile, requester_principal, action_id, path, now_unix),
            active_acc.approver_distinct_from_safe_issuers()
                && patient_acc.approver_distinct_from_safe_issuers()
                && additional_approver_distinct,
        )
    }

    #[must_use]
    fn validation_facts(
        &self,
        profile: &DeviceSafetyProfile,
        requester: &PrincipalId,
        action_id: &str,
        path: ManagementPath,
        now_unix: u64,
    ) -> OverrideValidationFacts {
        OverrideValidationFacts {
            tenant_matches: self.override_grant.tenant_id == profile.tenant_id,
            asset_matches: self.override_grant.asset_id == profile.asset_id,
            requester_matches: &self.override_grant.requester == requester,
            approver_distinct_from_requester: self.override_grant.approver
                != self.override_grant.requester,
            approver_authorized: profile
                .is_authorized_override_approver(&self.override_grant.approver),
            action_matches: self.override_grant.action_id == action_id,
            path_matches: self.override_grant.management_path == path,
            issued_at_unix: self.override_grant.issued_at_unix,
            expires_at_unix: self.override_grant.expires_at_unix,
            now_unix,
        }
    }
}

/// Caller context for evaluating a [`DeviceSafetyProfile`] through the kernel safety predicate.
///
/// Every security-sensitive input is carried as a cryptographically verified witness:
/// - `requester` is an [`AuthenticatedRequester`] minted at the control-plane ingress boundary,
/// - `assertions` are [`VerifiedSafetyAssertion`] records (merged with persisted asset assertions
///   during `InventoryRepository::evaluate_asset_safety`),
/// - `override_grant` is an owned, move-only [`VerifiedSafetyOverride`] consumed single-use on
///   authorization,
/// - `redundancy_reservation` is an optional [`VerifiedRedundancyReservation`] minted by the
///   redundancy scheduler, and
/// - `execution_gates` is an optional [`VerifiedExecutionGates`] witness minted by the execution
///   admission coordinator.
#[derive(Debug)]
pub struct SafetyEvaluationRequest<'a> {
    /// Tenant context of the caller.
    pub tenant_id: &'a TenantId,
    /// Target asset identifier.
    pub asset_id: &'a AssetId,
    /// Authenticated principal requesting execution of `action_id`.
    pub requester: &'a AuthenticatedRequester,
    /// Canonical action identifier being requested.
    pub action_id: &'a str,
    /// Passive observation versus intrusive operation.
    pub intrusion: ActionIntrusion,
    /// Explicit named target versus broad campaign targeting.
    pub target_selection: TargetSelection,
    /// Management path selected for execution.
    pub management_path: ManagementPath,
    /// Verified safety assertions supplied by the caller.
    ///
    /// During `InventoryRepository::evaluate_asset_safety`, these assertions are merged additively
    /// with all persisted verified assertions stored for the asset (including all active `Unsafe`
    /// and `Unknown` vetoes).
    pub assertions: &'a [VerifiedSafetyAssertion],
    /// Optional owned one-shot verified override relaxing passive-only default on classified
    /// passive-only assets.
    pub override_grant: Option<VerifiedSafetyOverride>,
    /// Optional verified redundancy reservation proving at least one healthy peer member remains.
    pub redundancy_reservation: Option<&'a VerifiedRedundancyReservation>,
    /// Optional verified execution-gate witness proving signature, quorum, content, maintenance
    /// window, lease, epoch, generation, and privilege gates all passed.
    pub execution_gates: Option<&'a VerifiedExecutionGates>,
}

/// Crate-internal pure safety evaluator used by `InventoryRepository::evaluate_asset_safety`
/// (which derives the clock internally, merges all persisted asset assertions including active
/// vetoes, enforces verifier-context binding, and consumes single-use overrides atomically) and
/// unit tests.
///
/// Restricted to `pub(crate)` so external callers cannot bypass repository-enforced persisted
/// vetoes or single-use override consumption.
pub(crate) fn evaluate_profile_safety_with_assertions(
    profile: &DeviceSafetyProfile,
    request: &SafetyEvaluationRequest<'_>,
    assertions: &[VerifiedSafetyAssertion],
    trusted_now_unix: u64,
) -> Result<SafetyDecision, InventoryError> {
    profile.validate()?;
    if request.tenant_id.is_nil() {
        return Err(InventoryError::NilTenant);
    }
    if request.tenant_id != &profile.tenant_id || request.requester.tenant_id() != request.tenant_id
    {
        return Err(InventoryError::TenantMismatch);
    }
    if request.asset_id != &profile.asset_id {
        return Err(InventoryError::InvalidField {
            field: "safety_request.asset_id",
            detail: "request asset_id does not match device safety profile",
        });
    }
    validate_canonical_token(request.action_id, "safety_request.action_id")?;

    let requester_principal = request.requester.principal();
    let override_approver = request
        .override_grant
        .as_ref()
        .map(|grant| &grant.override_grant().approver);
    let active_acc = reconcile_property(
        profile,
        requester_principal,
        override_approver,
        assertions,
        SafetyProperty::ActiveUse,
        trusted_now_unix,
    );
    let patient_acc = reconcile_property(
        profile,
        requester_principal,
        override_approver,
        assertions,
        SafetyProperty::PatientInCare,
        trusted_now_unix,
    );
    let service_health_acc = reconcile_property(
        profile,
        requester_principal,
        None,
        assertions,
        SafetyProperty::ServiceHealth,
        trusted_now_unix,
    );
    let redundancy_acc = reconcile_property(
        profile,
        requester_principal,
        None,
        assertions,
        SafetyProperty::Redundancy,
        trusted_now_unix,
    );

    let (additional_sources_verified, additional_sources_approver_distinct) =
        reconcile_additional_sources(
            profile,
            requester_principal,
            override_approver,
            assertions,
            trusted_now_unix,
        );

    let override_facts = request.override_grant.as_ref().map(|grant| {
        grant.validation_facts(
            profile,
            requester_principal,
            request.action_id,
            request.management_path,
            trusted_now_unix,
        )
    });

    let redundancy_reservation_leaves_healthy_member =
        request.redundancy_reservation.is_some_and(|witness| {
            witness.is_valid_for(
                request.tenant_id,
                request.asset_id,
                request.action_id,
                trusted_now_unix,
            )
        });
    let execution_gates_satisfied = request.execution_gates.is_some_and(|witness| {
        witness.is_valid_for(
            request.tenant_id,
            request.asset_id,
            requester_principal,
            request.action_id,
            trusted_now_unix,
        )
    });

    Ok(evaluate_profile_safety_core(ProfileSafetyCoreInput {
        criticality: profile.criticality,
        intrusion: request.intrusion,
        target_selection: request.target_selection,
        vendor_action_supported: profile.is_action_supported(
            request.intrusion,
            request.management_path,
            request.action_id,
        ),
        active_acc,
        patient_acc,
        service_health_acc,
        redundancy_acc,
        additional_sources_verified,
        additional_sources_approver_distinct,
        override_facts,
        redundancy_reservation_leaves_healthy_member,
        execution_gates_satisfied,
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ProfileSafetyCoreInput {
    pub(crate) criticality: DeviceCriticality,
    pub(crate) intrusion: ActionIntrusion,
    pub(crate) target_selection: TargetSelection,
    pub(crate) vendor_action_supported: bool,
    pub(crate) active_acc: PropertyReconcileAcc,
    pub(crate) patient_acc: PropertyReconcileAcc,
    pub(crate) service_health_acc: PropertyReconcileAcc,
    pub(crate) redundancy_acc: PropertyReconcileAcc,
    pub(crate) additional_sources_verified: bool,
    pub(crate) additional_sources_approver_distinct: bool,
    pub(crate) override_facts: Option<OverrideValidationFacts>,
    pub(crate) redundancy_reservation_leaves_healthy_member: bool,
    pub(crate) execution_gates_satisfied: bool,
}

#[must_use]
pub(crate) const fn evaluate_profile_safety_core(input: ProfileSafetyCoreInput) -> SafetyDecision {
    let approver_distinct_from_safety_issuers =
        input.active_acc.approver_distinct_from_safe_issuers()
            && input.patient_acc.approver_distinct_from_safe_issuers()
            && input.additional_sources_approver_distinct;
    let (override_present, override_valid_and_in_scope) = match input.override_facts {
        Some(facts) => (
            true,
            override_is_valid_core(facts, approver_distinct_from_safety_issuers),
        ),
        None => (false, false),
    };
    let kernel_input = SafetyEvaluationInput {
        criticality: input.criticality,
        intrusion: input.intrusion,
        target_selection: input.target_selection,
        vendor_action_supported: input.vendor_action_supported,
        override_present,
        override_valid_and_in_scope,
        active_use: input.active_acc.finalize(),
        patient_in_care: input.patient_acc.finalize(),
        service_health: input.service_health_acc.finalize(),
        redundancy: input.redundancy_acc.finalize(),
        redundancy_reservation_leaves_healthy_member: input
            .redundancy_reservation_leaves_healthy_member,
        additional_sources_verified: input.additional_sources_verified,
        execution_gates_satisfied: input.execution_gates_satisfied,
    };
    evaluate_device_safety(&kernel_input)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OverrideValidationFacts {
    pub(crate) tenant_matches: bool,
    pub(crate) asset_matches: bool,
    pub(crate) requester_matches: bool,
    pub(crate) approver_distinct_from_requester: bool,
    pub(crate) approver_authorized: bool,
    pub(crate) action_matches: bool,
    pub(crate) path_matches: bool,
    pub(crate) issued_at_unix: u64,
    pub(crate) expires_at_unix: u64,
    pub(crate) now_unix: u64,
}

#[must_use]
pub(crate) const fn assertion_is_fresh_core(
    tenant_matches: bool,
    asset_matches: bool,
    value: SafetyValue,
    observed_at_unix: u64,
    expires_at_unix: u64,
    max_assertion_age_secs: u64,
    now_unix: u64,
) -> bool {
    if !(tenant_matches
        && asset_matches
        && observed_at_unix < expires_at_unix
        && expires_at_unix - observed_at_unix <= MAX_SAFETY_ASSERTION_TTL_SECS
        && now_unix < expires_at_unix)
    {
        return false;
    }
    match value {
        SafetyValue::Safe => {
            observed_at_unix <= now_unix && now_unix - observed_at_unix <= max_assertion_age_secs
        }
        // Unexpired Unsafe/Unknown vetoes remain immediately binding until expiry regardless of
        // observation timestamp skew or age window.
        SafetyValue::Unsafe | SafetyValue::Unknown => true,
    }
}

#[must_use]
pub(crate) const fn override_is_valid_core(
    facts: OverrideValidationFacts,
    approver_distinct_from_safety_issuers: bool,
) -> bool {
    facts.tenant_matches
        && facts.asset_matches
        && facts.requester_matches
        && facts.approver_distinct_from_requester
        && facts.approver_authorized
        && approver_distinct_from_safety_issuers
        && facts.action_matches
        && facts.path_matches
        && facts.issued_at_unix <= facts.now_unix
        && facts.now_unix < facts.expires_at_unix
        && facts.expires_at_unix - facts.issued_at_unix <= MAX_OVERRIDE_TTL_SECS
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PropertyAssertionFact {
    pub(crate) property_matches: bool,
    pub(crate) fresh_and_verified: bool,
    pub(crate) issuer_authorized: bool,
    pub(crate) issuer_distinct_from_requester: bool,
    pub(crate) issuer_matches_override_approver: bool,
    pub(crate) value: SafetyValue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PropertyReconcileAcc {
    saw_unsafe: bool,
    saw_unknown: bool,
    saw_authorized_safe: bool,
    saw_safe_from_override_approver: bool,
}

impl PropertyReconcileAcc {
    const fn new() -> Self {
        Self {
            saw_unsafe: false,
            saw_unknown: false,
            saw_authorized_safe: false,
            saw_safe_from_override_approver: false,
        }
    }

    const fn observe(mut self, fact: PropertyAssertionFact) -> Self {
        if !fact.property_matches || !fact.fresh_and_verified {
            return self;
        }
        match fact.value {
            SafetyValue::Unsafe => self.saw_unsafe = true,
            SafetyValue::Unknown => self.saw_unknown = true,
            SafetyValue::Safe => {
                if fact.issuer_authorized && fact.issuer_distinct_from_requester {
                    self.saw_authorized_safe = true;
                    if fact.issuer_matches_override_approver {
                        self.saw_safe_from_override_approver = true;
                    }
                }
            }
        }
        self
    }

    const fn finalize(self) -> SafetyValue {
        if self.saw_unsafe {
            SafetyValue::Unsafe
        } else if self.saw_unknown || !self.saw_authorized_safe {
            SafetyValue::Unknown
        } else {
            SafetyValue::Safe
        }
    }

    const fn approver_distinct_from_safe_issuers(self) -> bool {
        !self.saw_safe_from_override_approver
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AdditionalSourceFact {
    pub(crate) source_matches: bool,
    pub(crate) property_permitted: bool,
    pub(crate) fresh_and_verified: bool,
    pub(crate) issuer_authorized: bool,
    pub(crate) issuer_distinct_from_requester: bool,
    pub(crate) property_requires_approver_separation: bool,
    pub(crate) issuer_matches_override_approver: bool,
    pub(crate) value: SafetyValue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AdditionalSourceReconcileAcc {
    saw_veto: bool,
    saw_authorized_safe: bool,
    saw_safe_from_override_approver: bool,
}

impl AdditionalSourceReconcileAcc {
    const fn new() -> Self {
        Self {
            saw_veto: false,
            saw_authorized_safe: false,
            saw_safe_from_override_approver: false,
        }
    }

    const fn observe(mut self, fact: AdditionalSourceFact) -> Self {
        if !fact.source_matches || !fact.property_permitted || !fact.fresh_and_verified {
            return self;
        }
        match fact.value {
            SafetyValue::Safe => {
                if fact.issuer_authorized && fact.issuer_distinct_from_requester {
                    if fact.property_requires_approver_separation
                        && fact.issuer_matches_override_approver
                    {
                        self.saw_safe_from_override_approver = true;
                    } else {
                        self.saw_authorized_safe = true;
                    }
                }
            }
            SafetyValue::Unsafe | SafetyValue::Unknown => {
                self.saw_veto = true;
            }
        }
        self
    }

    const fn is_verified(self) -> bool {
        !self.saw_veto && self.saw_authorized_safe
    }

    const fn approver_distinct_from_safe_issuers(self) -> bool {
        !self.saw_safe_from_override_approver
    }
}

fn reconcile_additional_sources(
    profile: &DeviceSafetyProfile,
    requester: &PrincipalId,
    override_approver: Option<&PrincipalId>,
    assertions: &[VerifiedSafetyAssertion],
    now_unix: u64,
) -> (bool, bool) {
    let mut all_verified = true;
    let mut all_approver_distinct = true;
    for (source_id, policy) in &profile.required_additional_sources {
        let mut acc = AdditionalSourceReconcileAcc::new();
        for verified in assertions {
            let assertion = verified.assertion();
            acc = acc.observe(AdditionalSourceFact {
                source_matches: assertion.source_id == *source_id,
                property_permitted: policy.permitted_properties.contains(&assertion.property),
                fresh_and_verified: verified.is_fresh_for(profile, now_unix),
                issuer_authorized: policy.authorized_issuers.contains(&assertion.issuer),
                issuer_distinct_from_requester: &assertion.issuer != requester,
                property_requires_approver_separation: matches!(
                    assertion.property,
                    SafetyProperty::ActiveUse | SafetyProperty::PatientInCare
                ),
                issuer_matches_override_approver: override_approver
                    .is_some_and(|approver| &assertion.issuer == approver),
                value: assertion.value,
            });
        }
        all_verified &= acc.is_verified();
        all_approver_distinct &= acc.approver_distinct_from_safe_issuers();
    }
    (all_verified, all_approver_distinct)
}

fn reconcile_property(
    profile: &DeviceSafetyProfile,
    requester: &PrincipalId,
    override_approver: Option<&PrincipalId>,
    assertions: &[VerifiedSafetyAssertion],
    property: SafetyProperty,
    now_unix: u64,
) -> PropertyReconcileAcc {
    let mut acc = PropertyReconcileAcc::new();
    for verified in assertions {
        let assertion = verified.assertion();
        acc = acc.observe(PropertyAssertionFact {
            property_matches: assertion.property == property,
            fresh_and_verified: verified.is_fresh_for(profile, now_unix),
            issuer_authorized: profile.is_authorized_property_issuer(property, &assertion.issuer),
            issuer_distinct_from_requester: &assertion.issuer != requester,
            issuer_matches_override_approver: override_approver
                .is_some_and(|approver| &assertion.issuer == approver),
            value: assertion.value,
        });
    }
    acc
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    const CRITICALITY_VARIANTS: [DeviceCriticality; 7] = [
        DeviceCriticality::Standard,
        DeviceCriticality::BusinessCritical,
        DeviceCriticality::ClinicalSupport,
        DeviceCriticality::ClinicalLifeCritical,
        DeviceCriticality::OtControl,
        DeviceCriticality::VendorManaged,
        DeviceCriticality::Unknown,
    ];

    const fn assert_criticality_variant_exhaustiveness(c: DeviceCriticality) -> usize {
        match c {
            DeviceCriticality::Standard => 0,
            DeviceCriticality::BusinessCritical => 1,
            DeviceCriticality::ClinicalSupport => 2,
            DeviceCriticality::ClinicalLifeCritical => 3,
            DeviceCriticality::OtControl => 4,
            DeviceCriticality::VendorManaged => 5,
            DeviceCriticality::Unknown => 6,
        }
    }

    #[must_use]
    fn reconcile_property_acc(facts: &[PropertyAssertionFact]) -> PropertyReconcileAcc {
        let mut acc = PropertyReconcileAcc::new();
        let mut idx = 0;
        while idx < facts.len() {
            acc = acc.observe(facts[idx]);
            idx += 1;
        }
        acc
    }

    #[must_use]
    fn reconcile_additional_source_acc(
        facts: &[AdditionalSourceFact],
    ) -> AdditionalSourceReconcileAcc {
        let mut acc = AdditionalSourceReconcileAcc::new();
        let mut idx = 0;
        while idx < facts.len() {
            acc = acc.observe(facts[idx]);
            idx += 1;
        }
        acc
    }

    fn any_safety_value() -> SafetyValue {
        match kani::any::<u8>() % 3 {
            0 => SafetyValue::Safe,
            1 => SafetyValue::Unsafe,
            _ => SafetyValue::Unknown,
        }
    }

    fn any_criticality() -> DeviceCriticality {
        let idx = kani::any::<usize>();
        kani::assume(idx < CRITICALITY_VARIANTS.len());
        let selected = CRITICALITY_VARIANTS[idx];
        assert_eq!(assert_criticality_variant_exhaustiveness(selected), idx);
        selected
    }

    fn any_property_fact() -> PropertyAssertionFact {
        PropertyAssertionFact {
            property_matches: kani::any(),
            fresh_and_verified: kani::any(),
            issuer_authorized: kani::any(),
            issuer_distinct_from_requester: kani::any(),
            issuer_matches_override_approver: kani::any(),
            value: any_safety_value(),
        }
    }

    fn any_additional_source_fact() -> AdditionalSourceFact {
        AdditionalSourceFact {
            source_matches: kani::any(),
            property_permitted: kani::any(),
            fresh_and_verified: kani::any(),
            issuer_authorized: kani::any(),
            issuer_distinct_from_requester: kani::any(),
            property_requires_approver_separation: kani::any(),
            issuer_matches_override_approver: kani::any(),
            value: any_safety_value(),
        }
    }

    #[kani::proof]
    fn kani_assertion_freshness_enforces_attestation_binding_window_and_age() {
        let tenant_ok: bool = kani::any();
        let asset_ok: bool = kani::any();
        let value = any_safety_value();
        let observed: u64 = kani::any();
        let expires: u64 = kani::any();
        let max_age: u64 = kani::any();
        let now: u64 = kani::any();
        kani::assume(max_age >= 1 && max_age <= MAX_ASSERTION_AGE_SECS);

        let fresh =
            assertion_is_fresh_core(tenant_ok, asset_ok, value, observed, expires, max_age, now);

        if fresh {
            assert!(tenant_ok);
            assert!(asset_ok);
            assert!(observed < expires);
            assert!(expires - observed <= MAX_SAFETY_ASSERTION_TTL_SECS);
            assert!(now < expires);
            if value == SafetyValue::Safe {
                assert!(observed <= now);
                assert!(now - observed <= max_age);
            }
        } else {
            assert!(
                !tenant_ok
                    || !asset_ok
                    || observed >= expires
                    || expires - observed > MAX_SAFETY_ASSERTION_TTL_SECS
                    || now >= expires
                    || (value == SafetyValue::Safe && (observed > now || now - observed > max_age))
            );
        }
        kani::cover!(fresh && value == SafetyValue::Safe);
        kani::cover!(
            fresh && value != SafetyValue::Safe && observed <= now && now - observed > max_age
        );
        kani::cover!(!fresh && !tenant_ok);
        kani::cover!(!fresh && tenant_ok && asset_ok && now >= expires);
        kani::cover!(
            !fresh
                && tenant_ok
                && asset_ok
                && observed < expires
                && expires - observed > MAX_SAFETY_ASSERTION_TTL_SECS
        );
    }

    #[kani::proof]
    fn kani_reconcile_property_requires_authorized_non_requester_safe_and_preserves_veto() {
        let facts = [
            any_property_fact(),
            any_property_fact(),
            any_property_fact(),
        ];
        let acc = reconcile_property_acc(&facts);
        let result = acc.finalize();

        let any_unsafe = facts
            .iter()
            .any(|f| f.property_matches && f.fresh_and_verified && f.value == SafetyValue::Unsafe);
        let any_unknown = facts
            .iter()
            .any(|f| f.property_matches && f.fresh_and_verified && f.value == SafetyValue::Unknown);
        let any_authorized_safe = facts.iter().any(|f| {
            f.property_matches
                && f.fresh_and_verified
                && f.issuer_authorized
                && f.issuer_distinct_from_requester
                && f.value == SafetyValue::Safe
        });
        let any_approver_safe = facts.iter().any(|f| {
            f.property_matches
                && f.fresh_and_verified
                && f.issuer_authorized
                && f.issuer_distinct_from_requester
                && f.issuer_matches_override_approver
                && f.value == SafetyValue::Safe
        });

        if any_unsafe {
            assert_eq!(result, SafetyValue::Unsafe);
        } else if any_unknown || !any_authorized_safe {
            assert_eq!(result, SafetyValue::Unknown);
        } else {
            assert_eq!(result, SafetyValue::Safe);
        }

        if result == SafetyValue::Safe {
            assert!(!any_unsafe);
            assert!(!any_unknown);
            assert!(any_authorized_safe);
        }
        assert_eq!(
            acc.approver_distinct_from_safe_issuers(),
            !any_approver_safe
        );

        kani::cover!(result == SafetyValue::Safe);
        kani::cover!(result == SafetyValue::Unsafe);
        kani::cover!(result == SafetyValue::Unknown);
        kani::cover!(!acc.approver_distinct_from_safe_issuers());
    }

    #[kani::proof]
    fn kani_reconcile_additional_source_requires_authorized_non_requester_safe_and_preserves_veto()
    {
        let facts = [
            any_additional_source_fact(),
            any_additional_source_fact(),
            any_additional_source_fact(),
        ];
        let acc = reconcile_additional_source_acc(&facts);
        let verified = acc.is_verified();

        let any_veto = facts.iter().any(|f| {
            f.source_matches
                && f.property_permitted
                && f.fresh_and_verified
                && matches!(f.value, SafetyValue::Unsafe | SafetyValue::Unknown)
        });
        let any_authorized_non_self_approved_safe = facts.iter().any(|f| {
            f.source_matches
                && f.property_permitted
                && f.fresh_and_verified
                && f.issuer_authorized
                && f.issuer_distinct_from_requester
                && !(f.property_requires_approver_separation && f.issuer_matches_override_approver)
                && f.value == SafetyValue::Safe
        });
        let any_approver_clinical_safe = facts.iter().any(|f| {
            f.source_matches
                && f.property_permitted
                && f.fresh_and_verified
                && f.issuer_authorized
                && f.issuer_distinct_from_requester
                && f.property_requires_approver_separation
                && f.issuer_matches_override_approver
                && f.value == SafetyValue::Safe
        });

        assert_eq!(verified, !any_veto && any_authorized_non_self_approved_safe);
        assert_eq!(
            acc.approver_distinct_from_safe_issuers(),
            !any_approver_clinical_safe
        );
        if any_approver_clinical_safe {
            assert!(!acc.approver_distinct_from_safe_issuers());
        }
        kani::cover!(verified);
        kani::cover!(!verified && any_veto);
        kani::cover!(!verified && !any_veto);
        kani::cover!(!acc.approver_distinct_from_safe_issuers());
        kani::cover!(
            verified
                && facts.iter().any(|f| {
                    f.source_matches
                        && f.property_permitted
                        && f.fresh_and_verified
                        && f.issuer_authorized
                        && f.issuer_distinct_from_requester
                        && !f.property_requires_approver_separation
                        && f.issuer_matches_override_approver
                        && f.value == SafetyValue::Safe
                })
        );
        kani::cover!(
            !verified
                && facts
                    .iter()
                    .any(|f| f.source_matches && !f.property_permitted)
        );
    }

    #[kani::proof]
    fn kani_override_validation_enforces_attestation_separation_scope_and_ttl() {
        let facts = OverrideValidationFacts {
            tenant_matches: kani::any(),
            asset_matches: kani::any(),
            requester_matches: kani::any(),
            approver_distinct_from_requester: kani::any(),
            approver_authorized: kani::any(),
            action_matches: kani::any(),
            path_matches: kani::any(),
            issued_at_unix: kani::any(),
            expires_at_unix: kani::any(),
            now_unix: kani::any(),
        };
        let approver_distinct_from_safety_issuers: bool = kani::any();

        let valid = override_is_valid_core(facts, approver_distinct_from_safety_issuers);
        if valid {
            assert!(facts.tenant_matches);
            assert!(facts.asset_matches);
            assert!(facts.requester_matches);
            assert!(facts.approver_distinct_from_requester);
            assert!(facts.approver_authorized);
            assert!(approver_distinct_from_safety_issuers);
            assert!(facts.action_matches);
            assert!(facts.path_matches);
            assert!(facts.issued_at_unix <= facts.now_unix);
            assert!(facts.now_unix < facts.expires_at_unix);
            assert!(facts.expires_at_unix - facts.issued_at_unix <= MAX_OVERRIDE_TTL_SECS);
        }
        kani::cover!(valid);
        kani::cover!(!valid && !facts.approver_distinct_from_requester);
        kani::cover!(!valid && !facts.approver_authorized);
        kani::cover!(!valid && !approver_distinct_from_safety_issuers);
    }

    #[kani::proof]
    fn kani_reconcile_property_and_override_compose_with_kernel_safety_predicate() {
        let active_facts = [any_property_fact(), any_property_fact()];
        let patient_facts = [any_property_fact()];
        let health_facts = [any_property_fact()];
        let redundancy_facts = [any_property_fact()];
        let extra_facts = [any_additional_source_fact()];

        let active_acc = reconcile_property_acc(&active_facts);
        let patient_acc = reconcile_property_acc(&patient_facts);
        let service_health_acc = reconcile_property_acc(&health_facts);
        let redundancy_acc = reconcile_property_acc(&redundancy_facts);
        let extra_acc = reconcile_additional_source_acc(&extra_facts);
        let additional_sources_verified = extra_acc.is_verified();
        let additional_sources_approver_distinct = extra_acc.approver_distinct_from_safe_issuers();

        let override_facts = OverrideValidationFacts {
            tenant_matches: kani::any(),
            asset_matches: kani::any(),
            requester_matches: kani::any(),
            approver_distinct_from_requester: kani::any(),
            approver_authorized: kani::any(),
            action_matches: kani::any(),
            path_matches: kani::any(),
            issued_at_unix: kani::any(),
            expires_at_unix: kani::any(),
            now_unix: kani::any(),
        };
        let override_present: bool = kani::any();
        let criticality = any_criticality();

        let decision = evaluate_profile_safety_core(ProfileSafetyCoreInput {
            criticality,
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            vendor_action_supported: kani::any(),
            active_acc,
            patient_acc,
            service_health_acc,
            redundancy_acc,
            additional_sources_verified,
            additional_sources_approver_distinct,
            override_facts: override_present.then_some(override_facts),
            redundancy_reservation_leaves_healthy_member: kani::any(),
            execution_gates_satisfied: kani::any(),
        });
        if decision == SafetyDecision::Allow {
            assert_eq!(active_acc.finalize(), SafetyValue::Safe);
            assert_eq!(patient_acc.finalize(), SafetyValue::Safe);
            assert_eq!(service_health_acc.finalize(), SafetyValue::Safe);
            assert_eq!(redundancy_acc.finalize(), SafetyValue::Safe);
            assert!(additional_sources_verified);
            if criticality.is_passive_only_default() {
                assert!(override_present);
                assert!(override_facts.approver_distinct_from_requester);
                assert!(override_facts.approver_authorized);
                assert!(active_acc.approver_distinct_from_safe_issuers());
                assert!(patient_acc.approver_distinct_from_safe_issuers());
                assert!(additional_sources_approver_distinct);
            }
        }

        kani::cover!(decision == SafetyDecision::Allow);
        kani::cover!(decision != SafetyDecision::Allow);
        kani::cover!(criticality == DeviceCriticality::Standard);
        kani::cover!(criticality == DeviceCriticality::BusinessCritical);
        kani::cover!(criticality == DeviceCriticality::ClinicalSupport);
        kani::cover!(criticality == DeviceCriticality::ClinicalLifeCritical);
        kani::cover!(criticality == DeviceCriticality::OtControl);
        kani::cover!(criticality == DeviceCriticality::VendorManaged);
        kani::cover!(criticality == DeviceCriticality::Unknown);
    }

    #[kani::proof]
    fn kani_evaluate_profile_safety_enforces_intrusive_allow_invariants() {
        let criticality = any_criticality();
        let intrusion = if kani::any() {
            ActionIntrusion::Intrusive
        } else {
            ActionIntrusion::PassiveObserve
        };
        let target_selection = if kani::any() {
            TargetSelection::NamedAsset
        } else {
            TargetSelection::BroadScope
        };
        let vendor_action_supported: bool = kani::any();
        let redundancy_reservation_leaves_healthy_member: bool = kani::any();
        let execution_gates_satisfied: bool = kani::any();

        let active_facts = [any_property_fact()];
        let patient_facts = [any_property_fact()];
        let health_facts = [any_property_fact()];
        let redundancy_facts = [any_property_fact()];
        let extra_facts = [any_additional_source_fact()];

        let active_acc = reconcile_property_acc(&active_facts);
        let patient_acc = reconcile_property_acc(&patient_facts);
        let service_health_acc = reconcile_property_acc(&health_facts);
        let redundancy_acc = reconcile_property_acc(&redundancy_facts);
        let extra_acc = reconcile_additional_source_acc(&extra_facts);
        let additional_sources_verified = extra_acc.is_verified();
        let additional_sources_approver_distinct = extra_acc.approver_distinct_from_safe_issuers();

        let override_facts = OverrideValidationFacts {
            tenant_matches: kani::any(),
            asset_matches: kani::any(),
            requester_matches: kani::any(),
            approver_distinct_from_requester: kani::any(),
            approver_authorized: kani::any(),
            action_matches: kani::any(),
            path_matches: kani::any(),
            issued_at_unix: kani::any(),
            expires_at_unix: kani::any(),
            now_unix: kani::any(),
        };
        let override_present: bool = kani::any();

        let decision = evaluate_profile_safety_core(ProfileSafetyCoreInput {
            criticality,
            intrusion,
            target_selection,
            vendor_action_supported,
            active_acc,
            patient_acc,
            service_health_acc,
            redundancy_acc,
            additional_sources_verified,
            additional_sources_approver_distinct,
            override_facts: override_present.then_some(override_facts),
            redundancy_reservation_leaves_healthy_member,
            execution_gates_satisfied,
        });

        if decision == SafetyDecision::Allow {
            match intrusion {
                ActionIntrusion::PassiveObserve => {
                    if target_selection == TargetSelection::BroadScope {
                        assert!(!criticality.is_passive_only_default());
                    }
                }
                ActionIntrusion::Intrusive => {
                    assert!(vendor_action_supported);
                    assert!(redundancy_reservation_leaves_healthy_member);
                    assert!(execution_gates_satisfied);
                    assert!(additional_sources_verified);
                    assert_eq!(active_acc.finalize(), SafetyValue::Safe);
                    assert_eq!(patient_acc.finalize(), SafetyValue::Safe);
                    assert_eq!(service_health_acc.finalize(), SafetyValue::Safe);
                    assert_eq!(redundancy_acc.finalize(), SafetyValue::Safe);
                    if criticality.is_passive_only_default() {
                        assert!(override_present);
                        assert!(override_is_valid_core(
                            override_facts,
                            active_acc.approver_distinct_from_safe_issuers()
                                && patient_acc.approver_distinct_from_safe_issuers()
                                && additional_sources_approver_distinct,
                        ));
                    }
                }
            }
        }
        kani::cover!(
            decision == SafetyDecision::Allow
                && intrusion == ActionIntrusion::PassiveObserve
                && target_selection == TargetSelection::BroadScope
        );
        kani::cover!(
            decision == SafetyDecision::Allow
                && intrusion == ActionIntrusion::Intrusive
                && criticality.is_passive_only_default()
        );
        kani::cover!(
            decision == SafetyDecision::Allow
                && intrusion == ActionIntrusion::Intrusive
                && !criticality.is_passive_only_default()
        );
        kani::cover!(decision != SafetyDecision::Allow);
    }
}

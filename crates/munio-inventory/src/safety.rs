//! Device safety profiles, safety assertion reconciliation, narrow override validation, and
//! delegation to the pure `munio-kernel::device_safety` positive-allow predicate.

use std::collections::BTreeSet;
use std::fmt;

use munio_contracts::ids::{PrincipalId, TenantId};
use munio_kernel::device_safety::{
    ActionIntrusion, DeviceCriticality, SafetyDecision, SafetyEvaluationInput, SafetyProperty,
    SafetyValue, TargetSelection, evaluate_device_safety,
};

use crate::error::InventoryError;
use crate::identity::{AssetId, validate_canonical_token, validate_printable_bounded};

/// Maximum permitted assertion freshness window (24 hours in seconds).
pub const MAX_ASSERTION_AGE_SECS: u64 = 86_400;

/// Maximum permitted override validity window (24 hours in seconds).
pub const MAX_OVERRIDE_TTL_SECS: u64 = 86_400;

/// Maximum permitted additional assertion sources per device safety profile.
pub const MAX_ADDITIONAL_SOURCES: usize = 32;

/// Maximum permitted authorized override approvers per device safety profile.
pub const MAX_AUTHORIZED_OVERRIDE_APPROVERS: usize = 32;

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
    pub authorized_override_approvers: BTreeSet<PrincipalId>,
    /// Management paths explicitly supported for this asset.
    pub supported_paths: BTreeSet<ManagementPath>,
    /// Canonical action identifiers permitted for intrusive execution (when all safety gates pass).
    pub permitted_intrusive_actions: BTreeSet<String>,
    /// Canonical action identifiers explicitly excluded by vendor guidance (always takes priority).
    pub vendor_excluded_actions: BTreeSet<String>,
    /// Maximum tolerated assertion age in seconds (`1..=86_400`).
    pub max_assertion_age_secs: u64,
    /// Additional external assertion source IDs that must report fresh verified `Safe` assertions.
    pub required_additional_sources: BTreeSet<String>,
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
        for action in &self.permitted_intrusive_actions {
            validate_canonical_token(action, "safety_profile.permitted_intrusive_actions")?;
        }
        for action in &self.vendor_excluded_actions {
            validate_canonical_token(action, "safety_profile.vendor_excluded_actions")?;
        }
        for source in &self.required_additional_sources {
            validate_canonical_token(source, "safety_profile.required_additional_sources")?;
        }
        Ok(())
    }

    /// Return `true` only when `approver` is explicitly authorized to approve a narrow
    /// [`SafetyOverride`] for this asset (either the accountable owner or a declared approver).
    #[must_use]
    pub fn is_authorized_override_approver(&self, approver: &PrincipalId) -> bool {
        approver == &self.accountable_owner || self.authorized_override_approvers.contains(approver)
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
}

/// Time-bounded, cryptographically verified safety assertion for one [`SafetyProperty`].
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
    /// Whether the assertion signature was cryptographically verified.
    pub cryptographically_verified: bool,
}

impl SafetyAssertion {
    /// Return `true` iff this assertion is cryptographically verified, bound to `profile`,
    /// unexpired, not future-dated, and within `profile.max_assertion_age_secs`.
    #[must_use]
    pub fn is_fresh_and_verified(&self, profile: &DeviceSafetyProfile, now_unix: u64) -> bool {
        self.cryptographically_verified
            && self.tenant_id == profile.tenant_id
            && self.asset_id == profile.asset_id
            && self.observed_at_unix <= now_unix
            && now_unix < self.expires_at_unix
            && now_unix - self.observed_at_unix <= profile.max_assertion_age_secs
    }
}

/// Narrowly scoped override relaxing the passive-only default for a named vendor-supported action.
///
/// Overrides can never waive unknown classification, vendor exclusions, active-use or
/// patient-in-care vetoes, unhealthy service/redundancy, or last-healthy-member protection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafetyOverride {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Target asset identifier.
    pub asset_id: AssetId,
    /// Exact canonical action identifier authorized by this override.
    pub action_id: String,
    /// Exact vendor-supported management path authorized by this override.
    pub management_path: ManagementPath,
    /// Requesting principal bound to this override (must differ from `approver`).
    pub requester: PrincipalId,
    /// Approving principal (must be authorized by the device safety profile and distinct from `requester`).
    pub approver: PrincipalId,
    /// Inclusive issuance timestamp (Unix seconds).
    pub issued_at_unix: u64,
    /// Exclusive expiration timestamp (Unix seconds).
    pub expires_at_unix: u64,
    /// Non-empty justification recorded for audit.
    pub reason: String,
    /// Whether the override signature was cryptographically verified.
    pub cryptographically_verified: bool,
}

impl SafetyOverride {
    /// Return `true` iff this override is verified, approved by an authorized principal distinct
    /// from the requester, unexpired within [`MAX_OVERRIDE_TTL_SECS`], non-empty in reason, and
    /// bound to `(profile.tenant_id, profile.asset_id, requester, action_id, path)`.
    #[must_use]
    pub fn is_valid_for(
        &self,
        profile: &DeviceSafetyProfile,
        requester: &PrincipalId,
        action_id: &str,
        path: ManagementPath,
        now_unix: u64,
    ) -> bool {
        self.cryptographically_verified
            && self.tenant_id == profile.tenant_id
            && self.asset_id == profile.asset_id
            && &self.requester == requester
            && self.approver != self.requester
            && profile.is_authorized_override_approver(&self.approver)
            && self.action_id == action_id
            && self.management_path == path
            && self.issued_at_unix <= now_unix
            && now_unix < self.expires_at_unix
            && self.expires_at_unix - self.issued_at_unix <= MAX_OVERRIDE_TTL_SECS
            && validate_printable_bounded(&self.reason, "safety_override.reason").is_ok()
    }
}

/// Caller context for evaluating a [`DeviceSafetyProfile`] through the kernel safety predicate.
#[derive(Debug, Clone)]
pub struct SafetyEvaluationRequest<'a> {
    /// Tenant context of the caller.
    pub tenant_id: &'a TenantId,
    /// Target asset identifier.
    pub asset_id: &'a AssetId,
    /// Principal requesting execution of `action_id`.
    pub requester: &'a PrincipalId,
    /// Canonical action identifier being requested.
    pub action_id: &'a str,
    /// Passive observation versus intrusive operation.
    pub intrusion: ActionIntrusion,
    /// Explicit named target versus broad campaign targeting.
    pub target_selection: TargetSelection,
    /// Management path selected for execution.
    pub management_path: ManagementPath,
    /// Current evaluation timestamp (Unix seconds).
    pub now_unix: u64,
    /// Candidate safety assertions collected for this asset.
    pub assertions: &'a [SafetyAssertion],
    /// Optional narrow override relaxing passive-only default on classified passive-only assets.
    pub override_grant: Option<&'a SafetyOverride>,
    /// Whether a redundancy reservation has been acquired leaving at least one healthy member.
    pub redundancy_reservation_leaves_healthy_member: bool,
    /// Whether signature, quorum, content, maintenance window, lease, epoch, generation, and
    /// privilege gates all passed.
    pub execution_gates_satisfied: bool,
}

/// Reconcile safety assertions against `profile` and evaluate the pure kernel safety gate.
///
/// # Errors
///
/// Returns [`InventoryError::NilTenant`], [`InventoryError::TenantMismatch`], or
/// [`InventoryError::InvalidField`] if the profile or request violates tenant/asset/action
/// structural invariants.
pub fn evaluate_profile_safety(
    profile: &DeviceSafetyProfile,
    request: &SafetyEvaluationRequest<'_>,
) -> Result<SafetyDecision, InventoryError> {
    profile.validate()?;
    if request.tenant_id.is_nil() {
        return Err(InventoryError::NilTenant);
    }
    if request.tenant_id != &profile.tenant_id {
        return Err(InventoryError::TenantMismatch);
    }
    if request.asset_id != &profile.asset_id {
        return Err(InventoryError::InvalidField {
            field: "safety_request.asset_id",
            detail: "request asset_id does not match device safety profile",
        });
    }
    validate_canonical_token(request.action_id, "safety_request.action_id")?;

    let active_use = reconcile_property(
        profile,
        request.assertions,
        SafetyProperty::ActiveUse,
        true,
        request.now_unix,
    );
    let patient_in_care = reconcile_property(
        profile,
        request.assertions,
        SafetyProperty::PatientInCare,
        true,
        request.now_unix,
    );
    let service_health = reconcile_property(
        profile,
        request.assertions,
        SafetyProperty::ServiceHealth,
        false,
        request.now_unix,
    );
    let redundancy = reconcile_property(
        profile,
        request.assertions,
        SafetyProperty::Redundancy,
        false,
        request.now_unix,
    );

    let additional_sources_verified = profile.required_additional_sources.iter().all(|source_id| {
        let mut saw_safe = false;
        for assertion in request.assertions {
            if assertion.source_id == *source_id
                && assertion.is_fresh_and_verified(profile, request.now_unix)
            {
                match assertion.value {
                    SafetyValue::Safe => saw_safe = true,
                    SafetyValue::Unsafe | SafetyValue::Unknown => return false,
                }
            }
        }
        saw_safe
    });

    let override_present = request.override_grant.is_some();
    let override_valid_and_in_scope = request.override_grant.is_some_and(|grant| {
        grant.is_valid_for(
            profile,
            request.requester,
            request.action_id,
            request.management_path,
            request.now_unix,
        )
    });

    let kernel_input = SafetyEvaluationInput {
        criticality: profile.criticality,
        intrusion: request.intrusion,
        target_selection: request.target_selection,
        vendor_action_supported: profile.is_action_supported(
            request.intrusion,
            request.management_path,
            request.action_id,
        ),
        override_present,
        override_valid_and_in_scope,
        active_use,
        patient_in_care,
        service_health,
        redundancy,
        redundancy_reservation_leaves_healthy_member: request
            .redundancy_reservation_leaves_healthy_member,
        additional_sources_verified,
        execution_gates_satisfied: request.execution_gates_satisfied,
    };

    Ok(evaluate_device_safety(&kernel_input))
}

fn reconcile_property(
    profile: &DeviceSafetyProfile,
    assertions: &[SafetyAssertion],
    property: SafetyProperty,
    require_owner_for_safe: bool,
    now_unix: u64,
) -> SafetyValue {
    let mut saw_safe = false;
    let mut saw_unknown = false;

    for assertion in assertions {
        if assertion.property != property || !assertion.is_fresh_and_verified(profile, now_unix) {
            continue;
        }
        match assertion.value {
            SafetyValue::Unsafe => return SafetyValue::Unsafe,
            SafetyValue::Unknown => saw_unknown = true,
            SafetyValue::Safe => {
                if !require_owner_for_safe || assertion.issuer == profile.accountable_owner {
                    saw_safe = true;
                }
            }
        }
    }

    if saw_unknown || !saw_safe {
        SafetyValue::Unknown
    } else {
        SafetyValue::Safe
    }
}

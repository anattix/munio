//! Pure positive-allow safety predicate for endpoint, clinical, OT, and vendor-managed assets.
//!
//! Intrusive actions are denied by default and permitted **only** when every required safety
//! precondition holds positively:
//! - the asset has a known criticality classification,
//! - the target is an explicit named asset (never a broad group, ward, or subnet campaign),
//! - the action and management path are explicitly supported by the vendor/profile,
//! - passive-only criticality classes (`ClinicalLifeCritical`, `OtControl`, `VendorManaged`)
//!   carry a valid, in-scope override (and `Unknown` can never be overridden),
//! - both `active-use` and `patient-in-care` assertions are fresh, verified, and `Safe`
//!   (an `Unsafe` veto always blocks and can never be overridden),
//! - `service-health` and `redundancy` are `Safe` and a redundancy reservation leaves at least
//!   one healthy peer member,
//! - every required additional assertion source is fresh and cryptographically verified, and
//! - all execution gates (signature, quorum, content, maintenance window, lease, epoch,
//!   generation, and privilege) are satisfied.

use core::fmt;

/// Asset criticality classification governing default management posture and campaign eligibility.
///
/// # Closed-Set Semantics
///
/// This enum is intentionally closed and exhaustive across the seven regulatory and operational
/// criticality tiers. Exhaustiveness across all seven variants is formally verified in both the
/// kernel safety predicate and inventory safety-profile transition proofs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeviceCriticality {
    /// Standard general-purpose workstation or server.
    Standard,
    /// Business-critical infrastructure requiring redundancy-aware change control.
    BusinessCritical,
    /// Clinical support system (not direct life-support, still subject to clinical safety checks).
    ClinicalSupport,
    /// Life-critical clinical device: passive observation only by default; excluded from broad scans.
    ClinicalLifeCritical,
    /// Operational technology / industrial control system: passive observation only by default.
    OtControl,
    /// Externally or vendor-managed appliance: passive observation only by default.
    VendorManaged,
    /// Unclassified asset: passive observation only and never eligible for intrusive override.
    Unknown,
}

impl DeviceCriticality {
    /// Return `true` when this criticality class defaults to passive observation only and must
    /// be excluded from generic group, ward, or subnet scans and campaigns.
    #[must_use]
    pub const fn is_passive_only_default(self) -> bool {
        matches!(
            self,
            Self::ClinicalLifeCritical | Self::OtControl | Self::VendorManaged | Self::Unknown
        )
    }

    /// Return `true` when the asset classification is unknown (never overridable).
    #[must_use]
    pub const fn is_unknown(self) -> bool {
        matches!(self, Self::Unknown)
    }

    /// Canonical lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::BusinessCritical => "business-critical",
            Self::ClinicalSupport => "clinical-support",
            Self::ClinicalLifeCritical => "clinical-life-critical",
            Self::OtControl => "ot-control",
            Self::VendorManaged => "vendor-managed",
            Self::Unknown => "unknown",
        }
    }

    /// Parse a canonical lowercase wire criticality label.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "standard" => Some(Self::Standard),
            "business-critical" => Some(Self::BusinessCritical),
            "clinical-support" => Some(Self::ClinicalSupport),
            "clinical-life-critical" => Some(Self::ClinicalLifeCritical),
            "ot-control" => Some(Self::OtControl),
            "vendor-managed" => Some(Self::VendorManaged),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

impl fmt::Display for DeviceCriticality {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether an operation only observes passively or mutates / probes the target intrusively.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ActionIntrusion {
    /// Read-only passive observation.
    PassiveObserve,
    /// Active probe, configuration mutation, package change, reboot, or intrusive action.
    Intrusive,
}

/// How the target asset was selected for an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TargetSelection {
    /// Explicitly addressed by canonical asset identity.
    NamedAsset,
    /// Selected via a generic group, ward, subnet, or dynamic-query campaign.
    BroadScope,
}

/// Safety assertion dimension evaluated before permitting intrusive actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SafetyProperty {
    /// Whether the device is currently in active operator or clinical use.
    ActiveUse,
    /// Whether a patient is currently in care on or dependent upon the device.
    PatientInCare,
    /// Whether the hosted service is currently healthy.
    ServiceHealth,
    /// Whether redundant failover capacity is healthy and available.
    Redundancy,
}

impl SafetyProperty {
    /// Canonical lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ActiveUse => "active-use",
            Self::PatientInCare => "patient-in-care",
            Self::ServiceHealth => "service-health",
            Self::Redundancy => "redundancy",
        }
    }

    /// Parse a canonical lowercase wire safety property label.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "active-use" => Some(Self::ActiveUse),
            "patient-in-care" => Some(Self::PatientInCare),
            "service-health" => Some(Self::ServiceHealth),
            "redundancy" => Some(Self::Redundancy),
            _ => None,
        }
    }
}

impl fmt::Display for SafetyProperty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Three-valued safety assertion state (missing, stale, or conflicting evidence maps to `Unknown`).
///
/// # Closed-Set Semantics
///
/// This enum is intentionally closed: safety reconciliation implements three-valued Kleene logic
/// over `{Safe, Unsafe, Unknown}` where `Unsafe` dominates `Unknown` and `Unknown` dominates
/// `Safe`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SafetyValue {
    /// Positively verified safe within freshness and cryptographic trust bounds.
    Safe,
    /// Positively verified unsafe (hard veto).
    Unsafe,
    /// Missing, stale, unverified, or conflicting assertion (never default-allow).
    Unknown,
}

impl SafetyValue {
    /// Canonical lowercase wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Safe => "safe",
            Self::Unsafe => "unsafe",
            Self::Unknown => "unknown",
        }
    }

    /// Parse a canonical lowercase wire safety value label.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "safe" => Some(Self::Safe),
            "unsafe" => Some(Self::Unsafe),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

impl fmt::Display for SafetyValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Deterministic cause for a [`SafetyDecision::Blocked`] or [`SafetyDecision::SafetyUnknown`] result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum SafetyGateBlockReason {
    /// Active-use safety veto is asserted.
    ActiveUseVeto,
    /// Patient-in-care safety veto is asserted.
    PatientInCareVeto,
    /// Asset criticality classification is unknown and cannot be overridden.
    UnknownClassification,
    /// Broad group, ward, or subnet targeting is forbidden for this operation or asset class.
    BroadScopeDisallowed,
    /// Requested action or management path is excluded or unsupported by the vendor/profile.
    VendorPathExcluded,
    /// Asset defaults to passive observation only and no override was presented.
    PassiveOnlyRequiresOverride,
    /// Presented override is invalid, expired, unverified, or out of scope for this asset/action.
    OverrideScopeMismatch,
    /// Service health assertion reported an unsafe state.
    ServiceHealthUnsafe,
    /// Redundancy assertion reported an unsafe state.
    RedundancyUnsafe,
    /// Redundancy reservation does not guarantee at least one remaining healthy peer member.
    LastHealthyMemberProtected,
    /// One or more required safety properties are missing, stale, conflicting, or unknown.
    SafetyPropertyUnknown,
    /// One or more required additional assertion sources are missing, stale, or unverified.
    AdditionalSourceUnverified,
    /// Signature, quorum, content, window, lease, epoch, generation, or privilege gate failed.
    ExecutionGateUnsatisfied,
}

impl SafetyGateBlockReason {
    /// Canonical lowercase wire reason code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ActiveUseVeto => "active-use-veto",
            Self::PatientInCareVeto => "patient-in-care-veto",
            Self::UnknownClassification => "unknown-classification",
            Self::BroadScopeDisallowed => "broad-scope-disallowed",
            Self::VendorPathExcluded => "vendor-path-excluded",
            Self::PassiveOnlyRequiresOverride => "passive-only-requires-override",
            Self::OverrideScopeMismatch => "override-scope-mismatch",
            Self::ServiceHealthUnsafe => "service-health-unsafe",
            Self::RedundancyUnsafe => "redundancy-unsafe",
            Self::LastHealthyMemberProtected => "last-healthy-member-protected",
            Self::SafetyPropertyUnknown => "safety-property-unknown",
            Self::AdditionalSourceUnverified => "additional-source-unverified",
            Self::ExecutionGateUnsatisfied => "execution-gate-unsatisfied",
        }
    }
}

impl fmt::Display for SafetyGateBlockReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Three-outcome safety evaluation result distinguishing hard blocks from unknown safety posture.
///
/// # Closed-Set Semantics
///
/// This enum is intentionally closed to the three top-level gate outcomes (`Allow`, `Blocked`,
/// and `SafetyUnknown`). Future block or unknown diagnostics extend the `#[non_exhaustive]`
/// [`SafetyGateBlockReason`] enum rather than adding new top-level decision states.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SafetyDecision {
    /// Every required positive safety condition and execution gate succeeded.
    Allow,
    /// A hard veto, structural exclusion, vendor restriction, redundancy protection, or
    /// execution gate blocked the operation.
    Blocked {
        /// Deterministic cause of the hard block.
        reason: SafetyGateBlockReason,
    },
    /// No hard veto fired, but one or more required safety assertions or additional sources
    /// are missing, stale, unverified, or unknown; fail closed.
    SafetyUnknown {
        /// Deterministic cause of the unknown safety outcome.
        reason: SafetyGateBlockReason,
    },
}

/// Pure, IO-free input evaluated by [`evaluate_device_safety`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SafetyEvaluationInput {
    /// Asset criticality classification.
    pub criticality: DeviceCriticality,
    /// Passive observation versus intrusive operation.
    pub intrusion: ActionIntrusion,
    /// Explicit named-asset targeting versus broad campaign targeting.
    pub target_selection: TargetSelection,
    /// Whether the requested action and management path are explicitly supported and not excluded.
    pub vendor_action_supported: bool,
    /// Whether a passive-only override artifact was supplied.
    pub override_present: bool,
    /// Whether the supplied override is cryptographically verified, unexpired, and bound to this
    /// exact asset, action, and vendor-supported management path.
    pub override_valid_and_in_scope: bool,
    /// Reconciled `active-use` assertion state.
    pub active_use: SafetyValue,
    /// Reconciled `patient-in-care` assertion state.
    pub patient_in_care: SafetyValue,
    /// Reconciled `service-health` assertion state.
    pub service_health: SafetyValue,
    /// Reconciled `redundancy` assertion state.
    pub redundancy: SafetyValue,
    /// Whether a redundancy reservation has been acquired leaving at least one healthy member.
    pub redundancy_reservation_leaves_healthy_member: bool,
    /// Whether every required additional assertion source is fresh and cryptographically verified.
    pub additional_sources_verified: bool,
    /// Whether signature, quorum, content, maintenance window, lease, trust epoch, generation,
    /// and privilege gates all passed.
    pub execution_gates_satisfied: bool,
}

/// Evaluate the pure positive-allow device safety predicate.
///
/// Never defaults to allow. Any `ActiveUse` or `PatientInCare` `Unsafe` veto always blocks an
/// intrusive action regardless of overrides. Unknown classification, vendor exclusions, broad-scope
/// intrusive targeting, unhealthy service/redundancy, and last-healthy-member protection can never
/// be waived by an override.
#[must_use]
pub const fn evaluate_device_safety(input: &SafetyEvaluationInput) -> SafetyDecision {
    match input.intrusion {
        ActionIntrusion::PassiveObserve => evaluate_passive(input),
        ActionIntrusion::Intrusive => evaluate_intrusive(input),
    }
}

const fn evaluate_passive(input: &SafetyEvaluationInput) -> SafetyDecision {
    if input.criticality.is_passive_only_default()
        && matches!(input.target_selection, TargetSelection::BroadScope)
    {
        return SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::BroadScopeDisallowed,
        };
    }
    if !input.vendor_action_supported {
        return SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::VendorPathExcluded,
        };
    }
    if !input.execution_gates_satisfied {
        return SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::ExecutionGateUnsatisfied,
        };
    }
    SafetyDecision::Allow
}

const fn evaluate_intrusive(input: &SafetyEvaluationInput) -> SafetyDecision {
    // Hard clinical/operational vetoes take top priority and can never be overridden.
    if matches!(input.active_use, SafetyValue::Unsafe) {
        return SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::ActiveUseVeto,
        };
    }
    if matches!(input.patient_in_care, SafetyValue::Unsafe) {
        return SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::PatientInCareVeto,
        };
    }

    // Structural, scope, and vendor exclusions can never be overridden.
    if input.criticality.is_unknown() {
        return SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::UnknownClassification,
        };
    }
    if !matches!(input.target_selection, TargetSelection::NamedAsset) {
        return SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::BroadScopeDisallowed,
        };
    }
    if !input.vendor_action_supported {
        return SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::VendorPathExcluded,
        };
    }

    // Passive-only classified assets require a valid, narrowly scoped override.
    if input.criticality.is_passive_only_default() {
        if !input.override_present {
            return SafetyDecision::Blocked {
                reason: SafetyGateBlockReason::PassiveOnlyRequiresOverride,
            };
        }
        if !input.override_valid_and_in_scope {
            return SafetyDecision::Blocked {
                reason: SafetyGateBlockReason::OverrideScopeMismatch,
            };
        }
    }

    // Service health and redundancy hard blocks (cannot be overridden).
    if matches!(input.service_health, SafetyValue::Unsafe) {
        return SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::ServiceHealthUnsafe,
        };
    }
    if matches!(input.redundancy, SafetyValue::Unsafe) {
        return SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::RedundancyUnsafe,
        };
    }
    if !input.redundancy_reservation_leaves_healthy_member {
        return SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::LastHealthyMemberProtected,
        };
    }

    // Missing, stale, conflicting, or unverified assertions fail closed as SafetyUnknown.
    if !matches!(input.active_use, SafetyValue::Safe)
        || !matches!(input.patient_in_care, SafetyValue::Safe)
        || !matches!(input.service_health, SafetyValue::Safe)
        || !matches!(input.redundancy, SafetyValue::Safe)
    {
        return SafetyDecision::SafetyUnknown {
            reason: SafetyGateBlockReason::SafetyPropertyUnknown,
        };
    }
    if !input.additional_sources_verified {
        return SafetyDecision::SafetyUnknown {
            reason: SafetyGateBlockReason::AdditionalSourceUnverified,
        };
    }

    // Execution gates must all hold positively.
    if !input.execution_gates_satisfied {
        return SafetyDecision::Blocked {
            reason: SafetyGateBlockReason::ExecutionGateUnsatisfied,
        };
    }

    SafetyDecision::Allow
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn symbolic_criticality() -> DeviceCriticality {
        let choice: u8 = kani::any();
        match choice % 7 {
            0 => DeviceCriticality::Standard,
            1 => DeviceCriticality::BusinessCritical,
            2 => DeviceCriticality::ClinicalSupport,
            3 => DeviceCriticality::ClinicalLifeCritical,
            4 => DeviceCriticality::OtControl,
            5 => DeviceCriticality::VendorManaged,
            _ => DeviceCriticality::Unknown,
        }
    }

    fn symbolic_intrusion() -> ActionIntrusion {
        if kani::any() {
            ActionIntrusion::PassiveObserve
        } else {
            ActionIntrusion::Intrusive
        }
    }

    fn symbolic_target_selection() -> TargetSelection {
        if kani::any() {
            TargetSelection::NamedAsset
        } else {
            TargetSelection::BroadScope
        }
    }

    fn symbolic_safety_value() -> SafetyValue {
        let choice: u8 = kani::any();
        match choice % 3 {
            0 => SafetyValue::Safe,
            1 => SafetyValue::Unsafe,
            _ => SafetyValue::Unknown,
        }
    }

    fn symbolic_input(intrusion: ActionIntrusion) -> SafetyEvaluationInput {
        SafetyEvaluationInput {
            criticality: symbolic_criticality(),
            intrusion,
            target_selection: symbolic_target_selection(),
            vendor_action_supported: kani::any(),
            override_present: kani::any(),
            override_valid_and_in_scope: kani::any(),
            active_use: symbolic_safety_value(),
            patient_in_care: symbolic_safety_value(),
            service_health: symbolic_safety_value(),
            redundancy: symbolic_safety_value(),
            redundancy_reservation_leaves_healthy_member: kani::any(),
            additional_sources_verified: kani::any(),
            execution_gates_satisfied: kani::any(),
        }
    }

    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::solver(cadical)]
    fn kani_intrusive_allow_requires_all_safe_terms() {
        let input = symbolic_input(ActionIntrusion::Intrusive);
        let decision = evaluate_device_safety(&input);

        if decision == SafetyDecision::Allow {
            assert!(!input.criticality.is_unknown());
            assert_eq!(input.target_selection, TargetSelection::NamedAsset);
            assert!(input.vendor_action_supported);
            if input.criticality.is_passive_only_default() {
                assert!(input.override_present);
                assert!(input.override_valid_and_in_scope);
            }
            assert_eq!(input.active_use, SafetyValue::Safe);
            assert_eq!(input.patient_in_care, SafetyValue::Safe);
            assert_eq!(input.service_health, SafetyValue::Safe);
            assert_eq!(input.redundancy, SafetyValue::Safe);
            assert!(input.redundancy_reservation_leaves_healthy_member);
            assert!(input.additional_sources_verified);
            assert!(input.execution_gates_satisfied);
        }

        kani::cover!(decision == SafetyDecision::Allow);
        kani::cover!(matches!(decision, SafetyDecision::Blocked { .. }));
        kani::cover!(matches!(decision, SafetyDecision::SafetyUnknown { .. }));
    }

    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::solver(cadical)]
    fn kani_intrusive_veto_always_blocks_regardless_of_override() {
        let mut input = symbolic_input(ActionIntrusion::Intrusive);
        input.override_present = true;
        input.override_valid_and_in_scope = true;
        kani::assume(
            input.active_use == SafetyValue::Unsafe || input.patient_in_care == SafetyValue::Unsafe,
        );

        let decision = evaluate_device_safety(&input);
        assert!(matches!(
            decision,
            SafetyDecision::Blocked {
                reason: SafetyGateBlockReason::ActiveUseVeto
                    | SafetyGateBlockReason::PatientInCareVeto
            }
        ));

        kani::cover!(
            decision
                == SafetyDecision::Blocked {
                    reason: SafetyGateBlockReason::ActiveUseVeto
                }
        );
        kani::cover!(
            decision
                == SafetyDecision::Blocked {
                    reason: SafetyGateBlockReason::PatientInCareVeto
                }
        );
    }

    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::solver(cadical)]
    fn kani_intrusive_non_overridable_exclusions_and_unknown_never_allow() {
        let mut input = symbolic_input(ActionIntrusion::Intrusive);
        input.override_present = true;
        input.override_valid_and_in_scope = true;

        let decision = evaluate_device_safety(&input);
        if input.criticality.is_unknown()
            || !input.vendor_action_supported
            || input.target_selection != TargetSelection::NamedAsset
            || !input.redundancy_reservation_leaves_healthy_member
            || input.service_health == SafetyValue::Unsafe
            || input.redundancy == SafetyValue::Unsafe
            || input.active_use != SafetyValue::Safe
            || input.patient_in_care != SafetyValue::Safe
            || input.service_health != SafetyValue::Safe
            || input.redundancy != SafetyValue::Safe
            || !input.additional_sources_verified
            || !input.execution_gates_satisfied
        {
            assert_ne!(decision, SafetyDecision::Allow);
        }

        kani::cover!(
            input.criticality.is_unknown()
                && decision
                    == SafetyDecision::Blocked {
                        reason: SafetyGateBlockReason::UnknownClassification
                    }
        );
        kani::cover!(
            !input.redundancy_reservation_leaves_healthy_member
                && decision
                    == SafetyDecision::Blocked {
                        reason: SafetyGateBlockReason::LastHealthyMemberProtected
                    }
        );
        kani::cover!(
            !input.additional_sources_verified
                && decision
                    == SafetyDecision::SafetyUnknown {
                        reason: SafetyGateBlockReason::AdditionalSourceUnverified
                    }
        );
    }

    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::solver(cadical)]
    fn kani_passive_broad_scope_excludes_passive_only_classes() {
        let input = symbolic_input(symbolic_intrusion());
        let decision = evaluate_device_safety(&input);

        if input.intrusion == ActionIntrusion::PassiveObserve
            && input.criticality.is_passive_only_default()
            && input.target_selection == TargetSelection::BroadScope
        {
            assert_eq!(
                decision,
                SafetyDecision::Blocked {
                    reason: SafetyGateBlockReason::BroadScopeDisallowed
                }
            );
        }

        kani::cover!(
            input.intrusion == ActionIntrusion::PassiveObserve && decision == SafetyDecision::Allow
        );
        kani::cover!(
            input.intrusion == ActionIntrusion::PassiveObserve
                && decision
                    == SafetyDecision::Blocked {
                        reason: SafetyGateBlockReason::BroadScopeDisallowed
                    }
        );
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;

    fn safe_intrusive_input(criticality: DeviceCriticality) -> SafetyEvaluationInput {
        SafetyEvaluationInput {
            criticality,
            intrusion: ActionIntrusion::Intrusive,
            target_selection: TargetSelection::NamedAsset,
            vendor_action_supported: true,
            override_present: false,
            override_valid_and_in_scope: false,
            active_use: SafetyValue::Safe,
            patient_in_care: SafetyValue::Safe,
            service_health: SafetyValue::Safe,
            redundancy: SafetyValue::Safe,
            redundancy_reservation_leaves_healthy_member: true,
            additional_sources_verified: true,
            execution_gates_satisfied: true,
        }
    }

    #[test]
    fn enum_wire_strings_parse_and_display_roundtrip() {
        let criticalities = [
            (DeviceCriticality::Standard, "standard", false, false),
            (
                DeviceCriticality::BusinessCritical,
                "business-critical",
                false,
                false,
            ),
            (
                DeviceCriticality::ClinicalSupport,
                "clinical-support",
                false,
                false,
            ),
            (
                DeviceCriticality::ClinicalLifeCritical,
                "clinical-life-critical",
                true,
                false,
            ),
            (DeviceCriticality::OtControl, "ot-control", true, false),
            (
                DeviceCriticality::VendorManaged,
                "vendor-managed",
                true,
                false,
            ),
            (DeviceCriticality::Unknown, "unknown", true, true),
        ];
        for (variant, wire, passive_only, is_unk) in criticalities {
            assert_eq!(variant.as_str(), wire);
            assert_eq!(format!("{variant}"), wire);
            assert_eq!(DeviceCriticality::parse(wire), Some(variant));
            assert_eq!(variant.is_passive_only_default(), passive_only);
            assert_eq!(variant.is_unknown(), is_unk);
        }
        assert_eq!(DeviceCriticality::parse("other"), None);

        let properties = [
            (SafetyProperty::ActiveUse, "active-use"),
            (SafetyProperty::PatientInCare, "patient-in-care"),
            (SafetyProperty::ServiceHealth, "service-health"),
            (SafetyProperty::Redundancy, "redundancy"),
        ];
        for (prop, wire) in properties {
            assert_eq!(prop.as_str(), wire);
            assert_eq!(format!("{prop}"), wire);
            assert_eq!(SafetyProperty::parse(wire), Some(prop));
        }
        assert_eq!(SafetyProperty::parse("unknown"), None);

        let values = [
            (SafetyValue::Safe, "safe"),
            (SafetyValue::Unsafe, "unsafe"),
            (SafetyValue::Unknown, "unknown"),
        ];
        for (val, wire) in values {
            assert_eq!(val.as_str(), wire);
            assert_eq!(format!("{val}"), wire);
            assert_eq!(SafetyValue::parse(wire), Some(val));
        }
        assert_eq!(SafetyValue::parse("maybe"), None);

        let reasons = [
            (SafetyGateBlockReason::ActiveUseVeto, "active-use-veto"),
            (
                SafetyGateBlockReason::PatientInCareVeto,
                "patient-in-care-veto",
            ),
            (
                SafetyGateBlockReason::UnknownClassification,
                "unknown-classification",
            ),
            (
                SafetyGateBlockReason::BroadScopeDisallowed,
                "broad-scope-disallowed",
            ),
            (
                SafetyGateBlockReason::VendorPathExcluded,
                "vendor-path-excluded",
            ),
            (
                SafetyGateBlockReason::PassiveOnlyRequiresOverride,
                "passive-only-requires-override",
            ),
            (
                SafetyGateBlockReason::OverrideScopeMismatch,
                "override-scope-mismatch",
            ),
            (
                SafetyGateBlockReason::ServiceHealthUnsafe,
                "service-health-unsafe",
            ),
            (SafetyGateBlockReason::RedundancyUnsafe, "redundancy-unsafe"),
            (
                SafetyGateBlockReason::LastHealthyMemberProtected,
                "last-healthy-member-protected",
            ),
            (
                SafetyGateBlockReason::SafetyPropertyUnknown,
                "safety-property-unknown",
            ),
            (
                SafetyGateBlockReason::AdditionalSourceUnverified,
                "additional-source-unverified",
            ),
            (
                SafetyGateBlockReason::ExecutionGateUnsatisfied,
                "execution-gate-unsatisfied",
            ),
        ];
        for (reason, wire) in reasons {
            assert_eq!(reason.as_str(), wire);
            assert_eq!(format!("{reason}"), wire);
        }
    }

    #[test]
    fn intrusive_positive_allow_and_every_blocking_or_unknown_term() {
        for class in [
            DeviceCriticality::Standard,
            DeviceCriticality::BusinessCritical,
            DeviceCriticality::ClinicalSupport,
        ] {
            assert_eq!(
                evaluate_device_safety(&safe_intrusive_input(class)),
                SafetyDecision::Allow
            );
        }

        // Passive-only classified assets require valid in-scope override.
        for class in [
            DeviceCriticality::ClinicalLifeCritical,
            DeviceCriticality::OtControl,
            DeviceCriticality::VendorManaged,
        ] {
            let mut input = safe_intrusive_input(class);
            assert_eq!(
                evaluate_device_safety(&input),
                SafetyDecision::Blocked {
                    reason: SafetyGateBlockReason::PassiveOnlyRequiresOverride
                }
            );
            input.override_present = true;
            assert_eq!(
                evaluate_device_safety(&input),
                SafetyDecision::Blocked {
                    reason: SafetyGateBlockReason::OverrideScopeMismatch
                }
            );
            input.override_valid_and_in_scope = true;
            assert_eq!(evaluate_device_safety(&input), SafetyDecision::Allow);
        }

        // Unknown classification can never be overridden.
        let mut unknown = safe_intrusive_input(DeviceCriticality::Unknown);
        unknown.override_present = true;
        unknown.override_valid_and_in_scope = true;
        assert_eq!(
            evaluate_device_safety(&unknown),
            SafetyDecision::Blocked {
                reason: SafetyGateBlockReason::UnknownClassification
            }
        );

        // Active-use & patient-in-care vetoes take precedence even over unknown/override.
        let mut active_veto = safe_intrusive_input(DeviceCriticality::ClinicalLifeCritical);
        active_veto.override_present = true;
        active_veto.override_valid_and_in_scope = true;
        active_veto.active_use = SafetyValue::Unsafe;
        assert_eq!(
            evaluate_device_safety(&active_veto),
            SafetyDecision::Blocked {
                reason: SafetyGateBlockReason::ActiveUseVeto
            }
        );

        let mut patient_veto = safe_intrusive_input(DeviceCriticality::ClinicalLifeCritical);
        patient_veto.override_present = true;
        patient_veto.override_valid_and_in_scope = true;
        patient_veto.patient_in_care = SafetyValue::Unsafe;
        assert_eq!(
            evaluate_device_safety(&patient_veto),
            SafetyDecision::Blocked {
                reason: SafetyGateBlockReason::PatientInCareVeto
            }
        );

        // Broad scope, vendor exclusion, service health, redundancy, last-healthy member, gates.
        let mut broad = safe_intrusive_input(DeviceCriticality::Standard);
        broad.target_selection = TargetSelection::BroadScope;
        assert_eq!(
            evaluate_device_safety(&broad),
            SafetyDecision::Blocked {
                reason: SafetyGateBlockReason::BroadScopeDisallowed
            }
        );

        let mut vendor = safe_intrusive_input(DeviceCriticality::Standard);
        vendor.vendor_action_supported = false;
        assert_eq!(
            evaluate_device_safety(&vendor),
            SafetyDecision::Blocked {
                reason: SafetyGateBlockReason::VendorPathExcluded
            }
        );

        let mut svc_unsafe = safe_intrusive_input(DeviceCriticality::BusinessCritical);
        svc_unsafe.service_health = SafetyValue::Unsafe;
        assert_eq!(
            evaluate_device_safety(&svc_unsafe),
            SafetyDecision::Blocked {
                reason: SafetyGateBlockReason::ServiceHealthUnsafe
            }
        );

        let mut red_unsafe = safe_intrusive_input(DeviceCriticality::BusinessCritical);
        red_unsafe.redundancy = SafetyValue::Unsafe;
        assert_eq!(
            evaluate_device_safety(&red_unsafe),
            SafetyDecision::Blocked {
                reason: SafetyGateBlockReason::RedundancyUnsafe
            }
        );

        let mut last_member = safe_intrusive_input(DeviceCriticality::BusinessCritical);
        last_member.redundancy_reservation_leaves_healthy_member = false;
        assert_eq!(
            evaluate_device_safety(&last_member),
            SafetyDecision::Blocked {
                reason: SafetyGateBlockReason::LastHealthyMemberProtected
            }
        );

        // Each of the 4 safety properties being Unknown yields SafetyUnknown.
        for prop in [
            SafetyProperty::ActiveUse,
            SafetyProperty::PatientInCare,
            SafetyProperty::ServiceHealth,
            SafetyProperty::Redundancy,
        ] {
            let mut input = safe_intrusive_input(DeviceCriticality::Standard);
            match prop {
                SafetyProperty::ActiveUse => input.active_use = SafetyValue::Unknown,
                SafetyProperty::PatientInCare => input.patient_in_care = SafetyValue::Unknown,
                SafetyProperty::ServiceHealth => input.service_health = SafetyValue::Unknown,
                SafetyProperty::Redundancy => input.redundancy = SafetyValue::Unknown,
            }
            assert_eq!(
                evaluate_device_safety(&input),
                SafetyDecision::SafetyUnknown {
                    reason: SafetyGateBlockReason::SafetyPropertyUnknown
                }
            );
        }

        let mut extra_src = safe_intrusive_input(DeviceCriticality::Standard);
        extra_src.additional_sources_verified = false;
        assert_eq!(
            evaluate_device_safety(&extra_src),
            SafetyDecision::SafetyUnknown {
                reason: SafetyGateBlockReason::AdditionalSourceUnverified
            }
        );

        let mut exec_gate = safe_intrusive_input(DeviceCriticality::Standard);
        exec_gate.execution_gates_satisfied = false;
        assert_eq!(
            evaluate_device_safety(&exec_gate),
            SafetyDecision::Blocked {
                reason: SafetyGateBlockReason::ExecutionGateUnsatisfied
            }
        );
    }

    #[test]
    fn passive_observation_rules_enforce_broad_scope_and_vendor_gates() {
        let mut passive_standard_broad = safe_intrusive_input(DeviceCriticality::Standard);
        passive_standard_broad.intrusion = ActionIntrusion::PassiveObserve;
        passive_standard_broad.target_selection = TargetSelection::BroadScope;
        passive_standard_broad.active_use = SafetyValue::Unknown;
        assert_eq!(
            evaluate_device_safety(&passive_standard_broad),
            SafetyDecision::Allow
        );

        for passive_only_class in [
            DeviceCriticality::ClinicalLifeCritical,
            DeviceCriticality::OtControl,
            DeviceCriticality::VendorManaged,
            DeviceCriticality::Unknown,
        ] {
            let mut broad = passive_standard_broad;
            broad.criticality = passive_only_class;
            assert_eq!(
                evaluate_device_safety(&broad),
                SafetyDecision::Blocked {
                    reason: SafetyGateBlockReason::BroadScopeDisallowed
                }
            );

            let mut named = broad;
            named.target_selection = TargetSelection::NamedAsset;
            assert_eq!(evaluate_device_safety(&named), SafetyDecision::Allow);
        }

        let mut vendor_blocked = passive_standard_broad;
        vendor_blocked.vendor_action_supported = false;
        assert_eq!(
            evaluate_device_safety(&vendor_blocked),
            SafetyDecision::Blocked {
                reason: SafetyGateBlockReason::VendorPathExcluded
            }
        );

        let mut gate_blocked = passive_standard_broad;
        gate_blocked.execution_gates_satisfied = false;
        assert_eq!(
            evaluate_device_safety(&gate_blocked),
            SafetyDecision::Blocked {
                reason: SafetyGateBlockReason::ExecutionGateUnsatisfied
            }
        );
    }
}

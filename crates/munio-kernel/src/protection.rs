//! Pure payload-protection classifier and carrier/suite derivation.
//!
//! Any payload carrying a protected field or sealed reference is classified into one of the
//! six protected classes, mapped strictly to [`PayloadMode::Sealed`] and [`RequiredSuite::Mne3`].
//! Neither transport exceptions nor profile exceptions waive this requirement.

use munio_contracts::protection::{PayloadClass, PayloadMode, RequiredSuite};

/// Presence vector of protected payload indicators inspected by [`classify`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PayloadFeatures {
    /// Payload carries escrowed secret material.
    pub has_escrow_secret: bool,
    /// Payload carries a sealed resource value.
    pub has_sealed_resource_value: bool,
    /// Payload is a bundle serialized at rest.
    pub is_bundle_at_rest: bool,
    /// Payload is a control-plane or self-mode backup.
    pub is_backup: bool,
    /// Payload is an evidence record carrying PII.
    pub has_evidence_pii: bool,
    /// Payload is a plan referencing one or more sealed payloads.
    pub has_plan_sealed_refs: bool,
}

/// Classify a payload strictly from its presence vector.
///
/// Whenever any protected indicator is set, the returned [`PayloadClass`] is protected and maps
/// uniformly to [`PayloadMode::Sealed`] and [`RequiredSuite::Mne3`].
/// [`PayloadClass::Unprotected`] is returned if and only if every indicator is `false`.
///
/// # Deterministic Precedence Order
///
/// When multiple protected indicators are simultaneously `true`, `classify` selects the single
/// highest-precedence class in the following fixed order:
/// 1. `has_escrow_secret` -> [`PayloadClass::EscrowSecret`]
/// 2. `has_plan_sealed_refs` -> [`PayloadClass::PlanWithSealedRefs`]
/// 3. `has_sealed_resource_value` -> [`PayloadClass::SealedResourceValue`]
/// 4. `is_backup` -> [`PayloadClass::Backup`]
/// 5. `is_bundle_at_rest` -> [`PayloadClass::BundleAtRest`]
/// 6. `has_evidence_pii` -> [`PayloadClass::EvidenceWithPii`]
/// 7. none set -> [`PayloadClass::Unprotected`]
///
/// If future policy differentiates retention or access rules per class (for example, backup
/// payloads that also contain PII), callers should inspect the full [`PayloadFeatures`] vector
/// rather than assuming only the highest-precedence class applies.
#[must_use]
pub const fn classify(features: &PayloadFeatures) -> PayloadClass {
    if features.has_escrow_secret {
        PayloadClass::EscrowSecret
    } else if features.has_plan_sealed_refs {
        PayloadClass::PlanWithSealedRefs
    } else if features.has_sealed_resource_value {
        PayloadClass::SealedResourceValue
    } else if features.is_backup {
        PayloadClass::Backup
    } else if features.is_bundle_at_rest {
        PayloadClass::BundleAtRest
    } else if features.has_evidence_pii {
        PayloadClass::EvidenceWithPii
    } else {
        PayloadClass::Unprotected
    }
}

/// Derive the mandatory carrier mode for `class`.
///
/// Every protected class maps to [`PayloadMode::Sealed`]; only [`PayloadClass::Unprotected`]
/// maps to [`PayloadMode::Clear`].
#[must_use]
pub const fn payload_mode(class: PayloadClass) -> PayloadMode {
    if class.is_protected() {
        PayloadMode::Sealed
    } else {
        PayloadMode::Clear
    }
}

/// Derive the mandatory cryptographic envelope suite for `class`.
///
/// Every protected class requires [`RequiredSuite::Mne3`]; only [`PayloadClass::Unprotected`]
/// maps to [`RequiredSuite::None`].
#[must_use]
pub const fn required_suite(class: PayloadClass) -> RequiredSuite {
    if class.is_protected() {
        RequiredSuite::Mne3
    } else {
        RequiredSuite::None
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(8)]
    #[kani::solver(cadical)]
    fn kani_protected_class_requires_sealed() {
        let features = PayloadFeatures {
            has_escrow_secret: kani::any(),
            has_sealed_resource_value: kani::any(),
            is_bundle_at_rest: kani::any(),
            is_backup: kani::any(),
            has_evidence_pii: kani::any(),
            has_plan_sealed_refs: kani::any(),
        };
        let any_protected = features.has_escrow_secret
            || features.has_sealed_resource_value
            || features.is_bundle_at_rest
            || features.is_backup
            || features.has_evidence_pii
            || features.has_plan_sealed_refs;

        let class = classify(&features);
        let mode = payload_mode(class);
        let suite = required_suite(class);

        if any_protected {
            assert!(class.is_protected());
            assert_eq!(mode, PayloadMode::Sealed);
            assert_eq!(suite, RequiredSuite::Mne3);
        } else {
            assert_eq!(class, PayloadClass::Unprotected);
            assert_eq!(mode, PayloadMode::Clear);
            assert_eq!(suite, RequiredSuite::None);
        }
        kani::cover!(class.is_protected());
        kani::cover!(class == PayloadClass::Unprotected);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhaustive_64_feature_vectors_enforce_sealed_mne3_for_all_protected_classes() {
        for mask in 0u8..64 {
            let features = PayloadFeatures {
                has_escrow_secret: (mask & 1) != 0,
                has_sealed_resource_value: (mask & 2) != 0,
                is_bundle_at_rest: (mask & 4) != 0,
                is_backup: (mask & 8) != 0,
                has_evidence_pii: (mask & 16) != 0,
                has_plan_sealed_refs: (mask & 32) != 0,
            };
            let class = classify(&features);
            if mask == 0 {
                assert_eq!(class, PayloadClass::Unprotected);
                assert_eq!(payload_mode(class), PayloadMode::Clear);
                assert_eq!(required_suite(class), RequiredSuite::None);
            } else {
                assert!(class.is_protected());
                assert_eq!(payload_mode(class), PayloadMode::Sealed);
                assert_eq!(required_suite(class), RequiredSuite::Mne3);
            }
        }

        // Exact single-indicator mappings.
        assert_eq!(
            classify(&PayloadFeatures {
                has_escrow_secret: true,
                ..PayloadFeatures::default()
            }),
            PayloadClass::EscrowSecret
        );
        assert_eq!(
            classify(&PayloadFeatures {
                has_plan_sealed_refs: true,
                ..PayloadFeatures::default()
            }),
            PayloadClass::PlanWithSealedRefs
        );
        assert_eq!(
            classify(&PayloadFeatures {
                has_sealed_resource_value: true,
                ..PayloadFeatures::default()
            }),
            PayloadClass::SealedResourceValue
        );
        assert_eq!(
            classify(&PayloadFeatures {
                is_backup: true,
                ..PayloadFeatures::default()
            }),
            PayloadClass::Backup
        );
        assert_eq!(
            classify(&PayloadFeatures {
                is_bundle_at_rest: true,
                ..PayloadFeatures::default()
            }),
            PayloadClass::BundleAtRest
        );
        assert_eq!(
            classify(&PayloadFeatures {
                has_evidence_pii: true,
                ..PayloadFeatures::default()
            }),
            PayloadClass::EvidenceWithPii
        );

        // Multi-indicator precedence order:
        // EscrowSecret > PlanWithSealedRefs > SealedResourceValue > Backup > BundleAtRest > EvidenceWithPii.
        assert_eq!(
            classify(&PayloadFeatures {
                has_escrow_secret: true,
                has_plan_sealed_refs: true,
                has_sealed_resource_value: true,
                is_backup: true,
                is_bundle_at_rest: true,
                has_evidence_pii: true,
            }),
            PayloadClass::EscrowSecret
        );
        assert_eq!(
            classify(&PayloadFeatures {
                has_plan_sealed_refs: true,
                has_sealed_resource_value: true,
                ..PayloadFeatures::default()
            }),
            PayloadClass::PlanWithSealedRefs
        );
        assert_eq!(
            classify(&PayloadFeatures {
                has_sealed_resource_value: true,
                is_backup: true,
                ..PayloadFeatures::default()
            }),
            PayloadClass::SealedResourceValue
        );
        assert_eq!(
            classify(&PayloadFeatures {
                is_backup: true,
                is_bundle_at_rest: true,
                has_evidence_pii: true,
                ..PayloadFeatures::default()
            }),
            PayloadClass::Backup
        );
        assert_eq!(
            classify(&PayloadFeatures {
                is_bundle_at_rest: true,
                has_evidence_pii: true,
                ..PayloadFeatures::default()
            }),
            PayloadClass::BundleAtRest
        );
    }
}

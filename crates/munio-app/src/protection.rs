//! Protected-origin classification and fail-closed custody interception for application payloads.
//!
//! `munio-app` is the registered origin boundary for four protected payload classes:
//! - [`SealedResourceValue`] (`sealed-resource-value`)
//! - [`Backup`] (`backup`)
//! - [`EvidenceWithPii`] (`evidence-with-PII`)
//! - [`PlanWithSealedRefs`] (`plan-with-sealed-refs`)
//!
//! Every protected payload is routed exclusively to
//! [`munio_custody::protection::seal_protected_payload`] behind [`ProductionHqcStopGate`], which
//! fails closed with `LIM-PROTECTED-CLASS-HQC` (`crypto_profile_unavailable`, exit code `8`) until
//! HQC-3 production qualification completes. Only payloads whose [`PayloadFeatures`] classify as
//! [`PayloadClass::Unprotected`] may enter a [`Clear<T>`] carrier.

use munio_contracts::ids::TenantId;
use munio_contracts::protection::{
    Backup, Clear, EvidenceWithPii, PayloadClass, PayloadMode, PlanWithSealedRefs, ProtectedClass,
    RequiredSuite, Sealed, SealedResourceValue, Unprotected,
};
use munio_crypto::registry::{
    AssuranceLabel, CryptoProfile, EnvelopeSuite, GovernanceTrustRootBinding,
    VerifiedProfileException, VerifiedProfileSelection,
};
use munio_custody::keyset::RecipientCustodyStore;
use munio_custody::mne::EncryptedEnvelope;
use munio_custody::protection::{ProductionHqcStopGate, seal_protected_payload};
use munio_kernel::protection::{PayloadFeatures, classify, payload_mode, required_suite};

use crate::error::AppError;

/// Derived classification, carrier mode, and required suite for an application origin payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OriginClassification {
    /// Derived closed payload protection class.
    pub payload_class: PayloadClass,
    /// Derived mandatory carrier mode (`Clear` only for `Unprotected`, `Sealed` otherwise).
    pub payload_mode: PayloadMode,
    /// Derived mandatory envelope suite (`Mne3` for all protected classes, `None` otherwise).
    pub required_suite: RequiredSuite,
}

impl OriginClassification {
    /// Classify `features` using `munio-kernel`'s pure protection classifier.
    #[must_use]
    pub const fn from_features(features: &PayloadFeatures) -> Self {
        let payload_class = classify(features);
        Self {
            payload_class,
            payload_mode: payload_mode(payload_class),
            required_suite: required_suite(payload_class),
        }
    }

    /// Returns `true` when the payload requires sealed `mne3` custody protection.
    #[must_use]
    pub const fn is_protected(self) -> bool {
        self.payload_class.is_protected()
    }
}

/// Explicit security-boundary context for intercepting and sealing a protected origin payload.
pub struct OriginSealContext<'a> {
    /// Governing cryptographic profile.
    pub crypto_profile: CryptoProfile,
    /// Requested application envelope suite (must be `mne3` for every protected class).
    pub requested_suite: EnvelopeSuite,
    /// Governing cryptographic profile epoch (`0` at genesis).
    pub profile_epoch: u64,
    /// Optional cryptographically verified profile selection witness.
    pub selection: Option<&'a VerifiedProfileSelection>,
    /// Optional cryptographically verified exception witness (never waives `mne3` for protected
    /// classes).
    pub exception: Option<&'a VerifiedProfileException>,
    /// Optional governance trust root binding.
    pub expected_trust_root: Option<&'a GovernanceTrustRootBinding>,
    /// Optional explicit assurance label.
    pub observed_assurance_label: Option<AssuranceLabel>,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Target recipient key-set identifier.
    pub recipient_keyset_id: &'a str,
    /// Declared sender identity bound into the envelope direction label.
    pub sender_id: &'a str,
    /// Declared receiver identity bound into the envelope direction label.
    pub receiver_id: &'a str,
    /// Caller-supplied public header metadata bound into AAD.
    pub public_header: &'a [u8],
    /// Plaintext chunk size in bytes.
    pub chunk_size: usize,
    /// Tenant-scoped recipient key-set custody store.
    pub store: &'a dyn RecipientCustodyStore,
}

fn verify_protected_origin_classification<C: ProtectedClass>(
    classification: &OriginClassification,
) -> Result<(), AppError> {
    if classification.payload_class != C::CLASS
        || classification.payload_mode != PayloadMode::Sealed
        || classification.required_suite != RequiredSuite::Mne3
    {
        return Err(AppError::policy_refused(
            "protected_origin_class_mismatch",
            format!(
                "origin payload classified as `{}` instead of expected `{}`",
                classification.payload_class.as_str(),
                C::CLASS.as_str()
            ),
        ));
    }
    Ok(())
}

fn intercept_protected_origin<C: ProtectedClass>(
    features: &PayloadFeatures,
    ctx: &OriginSealContext<'_>,
    plaintext: &[u8],
) -> Result<(Sealed<C>, EncryptedEnvelope), AppError> {
    let classification = OriginClassification::from_features(features);
    verify_protected_origin_classification::<C>(&classification)?;

    let stop_gate = ProductionHqcStopGate::new();
    seal_protected_payload::<C>(
        ctx.crypto_profile,
        ctx.requested_suite,
        ctx.profile_epoch,
        ctx.selection,
        ctx.exception,
        ctx.expected_trust_root,
        ctx.observed_assurance_label,
        ctx.tenant_id.clone(),
        ctx.recipient_keyset_id,
        ctx.sender_id,
        ctx.receiver_id,
        ctx.public_header,
        plaintext,
        ctx.chunk_size,
        ctx.store,
        &stop_gate,
    )
    .map_err(AppError::from_protected_seal_error)
}

/// Intercept a `sealed-resource-value` origin payload and route it to `munio-custody` behind
/// [`ProductionHqcStopGate`].
///
/// # Errors
///
/// Always fails closed in production builds with `LIM-PROTECTED-CLASS-HQC` (exit code `8`) or
/// policy/custody errors until HQC-3 production qualification completes.
pub fn intercept_sealed_resource_value(
    ctx: &OriginSealContext<'_>,
    plaintext: &[u8],
) -> Result<(Sealed<SealedResourceValue>, EncryptedEnvelope), AppError> {
    let features = PayloadFeatures {
        has_sealed_resource_value: true,
        ..PayloadFeatures::default()
    };
    intercept_protected_origin::<SealedResourceValue>(&features, ctx, plaintext)
}

/// Intercept a `backup` origin payload and route it to `munio-custody` behind
/// [`ProductionHqcStopGate`].
///
/// # Errors
///
/// Always fails closed in production builds with `LIM-PROTECTED-CLASS-HQC` (exit code `8`) or
/// policy/custody errors until HQC-3 production qualification completes.
pub fn intercept_backup(
    ctx: &OriginSealContext<'_>,
    plaintext: &[u8],
) -> Result<(Sealed<Backup>, EncryptedEnvelope), AppError> {
    let features = PayloadFeatures {
        is_backup: true,
        ..PayloadFeatures::default()
    };
    intercept_protected_origin::<Backup>(&features, ctx, plaintext)
}

/// Intercept an `evidence-with-PII` origin payload and route it to `munio-custody` behind
/// [`ProductionHqcStopGate`].
///
/// # Errors
///
/// Always fails closed in production builds with `LIM-PROTECTED-CLASS-HQC` (exit code `8`) or
/// policy/custody errors until HQC-3 production qualification completes.
pub fn intercept_evidence_with_pii(
    ctx: &OriginSealContext<'_>,
    plaintext: &[u8],
) -> Result<(Sealed<EvidenceWithPii>, EncryptedEnvelope), AppError> {
    let features = PayloadFeatures {
        has_evidence_pii: true,
        ..PayloadFeatures::default()
    };
    intercept_protected_origin::<EvidenceWithPii>(&features, ctx, plaintext)
}

/// Intercept a `plan-with-sealed-refs` origin payload and route it to `munio-custody` behind
/// [`ProductionHqcStopGate`].
///
/// # Errors
///
/// Always fails closed in production builds with `LIM-PROTECTED-CLASS-HQC` (exit code `8`) or
/// policy/custody errors until HQC-3 production qualification completes.
pub fn intercept_plan_with_sealed_refs(
    ctx: &OriginSealContext<'_>,
    plaintext: &[u8],
) -> Result<(Sealed<PlanWithSealedRefs>, EncryptedEnvelope), AppError> {
    let features = PayloadFeatures {
        has_plan_sealed_refs: true,
        ..PayloadFeatures::default()
    };
    intercept_protected_origin::<PlanWithSealedRefs>(&features, ctx, plaintext)
}

/// Admit `value` into a [`Clear<T>`] carrier if and only if `features` classify as
/// [`PayloadClass::Unprotected`].
///
/// # Errors
///
/// Fails closed with `LIM-PROTECTED-CLASS-HQC` (exit code `8`) whenever any protected indicator is
/// set on `features`.
pub fn admit_unprotected_value<T: Unprotected>(
    features: &PayloadFeatures,
    value: T,
) -> Result<Clear<T>, AppError> {
    let classification = OriginClassification::from_features(features);
    if classification.is_protected() {
        return Err(AppError::protected_class_stop_gate(format!(
            "payload class `{}` cannot enter a clear carrier and requires sealed mne3 custody",
            classification.payload_class.as_str()
        )));
    }
    Ok(Clear::new(value))
}

#[cfg(test)]
mod tests {
    use munio_contracts::ids::MunioExitCode;
    use munio_custody::keyset::{InMemoryCustodyStore, RecipientKeySet};
    use munio_custody::mne::{
        ML_KEM_768_ENCAPSULATION_KEY_LEN, RecipientPublicComponent, X25519_PUBLIC_KEY_LEN,
    };

    use super::*;

    fn test_tenant() -> Result<TenantId, Box<dyn std::error::Error>> {
        Ok(TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?)
    }

    fn test_mne3_store(
        tenant_id: &TenantId,
    ) -> Result<InMemoryCustodyStore, Box<dyn std::error::Error>> {
        let components = vec![
            RecipientPublicComponent {
                algorithm: "x25519".to_owned(),
                public_key: vec![0x11; X25519_PUBLIC_KEY_LEN],
            },
            RecipientPublicComponent {
                algorithm: "ml-kem-768".to_owned(),
                public_key: vec![0x22; ML_KEM_768_ENCAPSULATION_KEY_LEN],
            },
            RecipientPublicComponent {
                algorithm: "hqc-3-r20261012".to_owned(),
                public_key: vec![0x33; 64],
            },
        ];
        let keyset = RecipientKeySet::new(
            tenant_id.clone(),
            "recipient-ks-1".to_owned(),
            1,
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            components,
        )?;
        let mut store = InMemoryCustodyStore::new();
        store.insert(keyset)?;
        Ok(store)
    }

    #[test]
    fn four_application_protected_origins_fail_closed_with_hqc_stop_gate()
    -> Result<(), Box<dyn std::error::Error>> {
        let tenant_id = test_tenant()?;
        let store = test_mne3_store(&tenant_id)?;
        let ctx = OriginSealContext {
            crypto_profile: CryptoProfile::HybridDefenseInDepth,
            requested_suite: EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            profile_epoch: 0,
            selection: None,
            exception: None,
            expected_trust_root: None,
            observed_assurance_label: None,
            tenant_id,
            recipient_keyset_id: "recipient-ks-1",
            sender_id: "munio-app",
            receiver_id: "recipient-ks-1",
            public_header: b"origin-hdr",
            chunk_size: 4096,
            store: &store,
        };

        let Err(e1) = intercept_sealed_resource_value(&ctx, b"secret-val") else {
            return Err("expected stop-gate on sealed resource value".into());
        };
        assert_eq!(e1.exit_code(), MunioExitCode::CryptoProfileUnavailable);
        assert_eq!(e1.limitation(), Some("LIM-PROTECTED-CLASS-HQC"));

        let Err(e2) = intercept_backup(&ctx, b"backup-bytes") else {
            return Err("expected stop-gate on backup".into());
        };
        assert_eq!(e2.exit_code(), MunioExitCode::CryptoProfileUnavailable);
        assert_eq!(e2.limitation(), Some("LIM-PROTECTED-CLASS-HQC"));

        let Err(e3) = intercept_evidence_with_pii(&ctx, b"pii-evidence") else {
            return Err("expected stop-gate on evidence with PII".into());
        };
        assert_eq!(e3.exit_code(), MunioExitCode::CryptoProfileUnavailable);
        assert_eq!(e3.limitation(), Some("LIM-PROTECTED-CLASS-HQC"));

        let Err(e4) = intercept_plan_with_sealed_refs(&ctx, b"plan-with-refs") else {
            return Err("expected stop-gate on plan with sealed refs".into());
        };
        assert_eq!(e4.exit_code(), MunioExitCode::CryptoProfileUnavailable);
        assert_eq!(e4.limitation(), Some("LIM-PROTECTED-CLASS-HQC"));

        // Attempting to downgrade to mne2 is rejected by policy before stop-gate.
        let mut downgrade_ctx = ctx;
        downgrade_ctx.requested_suite = EnvelopeSuite::Mne2X25519MlKem768;
        let Err(downgrade_err) = intercept_backup(&downgrade_ctx, b"backup-bytes") else {
            return Err("expected downgrade refusal".into());
        };
        assert_eq!(
            downgrade_err.exit_code(),
            MunioExitCode::CryptoProfileUnavailable
        );
        assert_eq!(downgrade_err.limitation(), None);
        Ok(())
    }

    #[test]
    fn admit_unprotected_value_accepts_only_unprotected_and_refuses_all_protected_classes()
    -> Result<(), Box<dyn std::error::Error>> {
        let tenant_id = test_tenant()?;
        let clear = admit_unprotected_value(&PayloadFeatures::default(), tenant_id.clone());
        assert_eq!(clear.map(Clear::into_inner), Ok(tenant_id.clone()));

        let unprotected_cls = OriginClassification::from_features(&PayloadFeatures::default());
        assert!(!unprotected_cls.is_protected());
        assert_eq!(unprotected_cls.payload_class, PayloadClass::Unprotected);
        assert_eq!(unprotected_cls.payload_mode, PayloadMode::Clear);
        assert_eq!(unprotected_cls.required_suite, RequiredSuite::None);

        for features in [
            PayloadFeatures {
                has_escrow_secret: true,
                ..PayloadFeatures::default()
            },
            PayloadFeatures {
                has_sealed_resource_value: true,
                ..PayloadFeatures::default()
            },
            PayloadFeatures {
                is_bundle_at_rest: true,
                ..PayloadFeatures::default()
            },
            PayloadFeatures {
                is_backup: true,
                ..PayloadFeatures::default()
            },
            PayloadFeatures {
                has_evidence_pii: true,
                ..PayloadFeatures::default()
            },
            PayloadFeatures {
                has_plan_sealed_refs: true,
                ..PayloadFeatures::default()
            },
        ] {
            let cls = OriginClassification::from_features(&features);
            assert!(cls.is_protected());
            assert_eq!(cls.payload_mode, PayloadMode::Sealed);
            assert_eq!(cls.required_suite, RequiredSuite::Mne3);

            let Err(err) = admit_unprotected_value(&features, tenant_id.clone()) else {
                return Err("expected protected class admission refusal".into());
            };
            assert_eq!(err.exit_code(), MunioExitCode::CryptoProfileUnavailable);
            assert_eq!(err.limitation(), Some("LIM-PROTECTED-CLASS-HQC"));
        }
        Ok(())
    }

    #[test]
    fn mismatched_origin_classification_fails_closed() -> Result<(), Box<dyn std::error::Error>> {
        let tenant_id = test_tenant()?;
        let store = test_mne3_store(&tenant_id)?;
        let ctx = OriginSealContext {
            crypto_profile: CryptoProfile::HybridDefenseInDepth,
            requested_suite: EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            profile_epoch: 0,
            selection: None,
            exception: None,
            expected_trust_root: None,
            observed_assurance_label: None,
            tenant_id,
            recipient_keyset_id: "recipient-ks-1",
            sender_id: "munio-app",
            receiver_id: "recipient-ks-1",
            public_header: b"hdr",
            chunk_size: 4096,
            store: &store,
        };
        let Err(err) =
            intercept_protected_origin::<Backup>(&PayloadFeatures::default(), &ctx, b"x")
        else {
            return Err("expected origin classification mismatch error".into());
        };
        assert_eq!(err.exit_code(), MunioExitCode::PolicyRefused);
        assert_eq!(err.code(), "protected_origin_class_mismatch");

        for bad_cls in [
            OriginClassification {
                payload_class: PayloadClass::EscrowSecret,
                payload_mode: PayloadMode::Sealed,
                required_suite: RequiredSuite::Mne3,
            },
            OriginClassification {
                payload_class: PayloadClass::Backup,
                payload_mode: PayloadMode::Clear,
                required_suite: RequiredSuite::Mne3,
            },
            OriginClassification {
                payload_class: PayloadClass::Backup,
                payload_mode: PayloadMode::Sealed,
                required_suite: RequiredSuite::None,
            },
        ] {
            let Err(cls_err) = verify_protected_origin_classification::<Backup>(&bad_cls) else {
                return Err("expected synthetic classification mismatch refusal".into());
            };
            assert_eq!(cls_err.code(), "protected_origin_class_mismatch");
        }
        Ok(())
    }
}

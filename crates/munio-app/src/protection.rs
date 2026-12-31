//! Protected-origin classification, payload-bound admission, and fail-closed custody interception
//! for application payloads.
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
//! HQC-3 production qualification completes. Only statically typed [`Clear<T>`] (`T: Unprotected`)
//! values and inspected zero-extension canonical plans may enter [`AdmittedUnprotectedPayload`],
//! binding classification strictly to the payload bytes actually exported or sealed.

use std::fmt;

use munio_contracts::digest::{
    DOMAIN_APP_CLEAR_BOOL_TAG, DOMAIN_APP_CLEAR_PAYLOAD_CLASS_TAG,
    DOMAIN_APP_CLEAR_PAYLOAD_MODE_TAG, DOMAIN_APP_CLEAR_PRINCIPAL_ID_TAG,
    DOMAIN_APP_CLEAR_REQUIRED_SUITE_TAG, DOMAIN_APP_CLEAR_SHA3_512_TAG,
    DOMAIN_APP_CLEAR_SHA256_TAG, DOMAIN_APP_CLEAR_SHA384_TAG, DOMAIN_APP_CLEAR_SHA512_TAG,
    DOMAIN_APP_CLEAR_TENANT_ID_TAG, DOMAIN_APP_CLEAR_U64_TAG, DomainTag, Sha3_512Digest,
    Sha256Digest, Sha384Digest, Sha512Digest,
};
use munio_contracts::ids::{PrincipalId, TenantId};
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
use munio_kernel::planner::validate_plan_bytes;
use munio_kernel::protection::{PayloadFeatures, classify, payload_mode, required_suite};

use crate::error::AppError;

mod sealed {
    pub trait CanonicalUnprotectedSealed {}
}

/// Sealed canonical byte encoder for [`Unprotected`] contract types admitted into
/// [`AdmittedUnprotectedPayload`].
///
/// Downstream crates cannot implement `CanonicalUnprotectedValue` for arbitrary or secret-bearing
/// types:
///
/// ```compile_fail
/// use munio_app::protection::CanonicalUnprotectedValue;
///
/// struct SecretBlob(Vec<u8>);
/// impl CanonicalUnprotectedValue for SecretBlob {
///     fn encode_canonical_unprotected_bytes(&self) -> Vec<u8> {
///         self.0.clone()
///     }
/// }
/// ```
pub trait CanonicalUnprotectedValue: Unprotected + sealed::CanonicalUnprotectedSealed {
    /// Deterministically encode this unprotected contract value into domain-tagged canonical bytes.
    #[must_use]
    fn encode_canonical_unprotected_bytes(&self) -> Vec<u8>;
}

fn encode_tagged_clear_value(tag: DomainTag<'static>, value: &str) -> Vec<u8> {
    let prefix = tag.as_bytes();
    let mut out = Vec::with_capacity(prefix.len() + value.len());
    out.extend_from_slice(prefix);
    out.extend_from_slice(value.as_bytes());
    out
}

impl sealed::CanonicalUnprotectedSealed for TenantId {}
impl CanonicalUnprotectedValue for TenantId {
    fn encode_canonical_unprotected_bytes(&self) -> Vec<u8> {
        encode_tagged_clear_value(DOMAIN_APP_CLEAR_TENANT_ID_TAG, self.as_str())
    }
}

impl sealed::CanonicalUnprotectedSealed for PrincipalId {}
impl CanonicalUnprotectedValue for PrincipalId {
    fn encode_canonical_unprotected_bytes(&self) -> Vec<u8> {
        encode_tagged_clear_value(DOMAIN_APP_CLEAR_PRINCIPAL_ID_TAG, self.as_str())
    }
}

impl sealed::CanonicalUnprotectedSealed for Sha256Digest {}
impl CanonicalUnprotectedValue for Sha256Digest {
    fn encode_canonical_unprotected_bytes(&self) -> Vec<u8> {
        encode_tagged_clear_value(DOMAIN_APP_CLEAR_SHA256_TAG, &self.to_hex())
    }
}

impl sealed::CanonicalUnprotectedSealed for Sha384Digest {}
impl CanonicalUnprotectedValue for Sha384Digest {
    fn encode_canonical_unprotected_bytes(&self) -> Vec<u8> {
        encode_tagged_clear_value(DOMAIN_APP_CLEAR_SHA384_TAG, &self.to_hex())
    }
}

impl sealed::CanonicalUnprotectedSealed for Sha512Digest {}
impl CanonicalUnprotectedValue for Sha512Digest {
    fn encode_canonical_unprotected_bytes(&self) -> Vec<u8> {
        encode_tagged_clear_value(DOMAIN_APP_CLEAR_SHA512_TAG, &self.to_hex())
    }
}

impl sealed::CanonicalUnprotectedSealed for Sha3_512Digest {}
impl CanonicalUnprotectedValue for Sha3_512Digest {
    fn encode_canonical_unprotected_bytes(&self) -> Vec<u8> {
        encode_tagged_clear_value(DOMAIN_APP_CLEAR_SHA3_512_TAG, &self.to_hex())
    }
}

impl sealed::CanonicalUnprotectedSealed for PayloadClass {}
impl CanonicalUnprotectedValue for PayloadClass {
    fn encode_canonical_unprotected_bytes(&self) -> Vec<u8> {
        encode_tagged_clear_value(DOMAIN_APP_CLEAR_PAYLOAD_CLASS_TAG, self.as_str())
    }
}

impl sealed::CanonicalUnprotectedSealed for PayloadMode {}
impl CanonicalUnprotectedValue for PayloadMode {
    fn encode_canonical_unprotected_bytes(&self) -> Vec<u8> {
        encode_tagged_clear_value(DOMAIN_APP_CLEAR_PAYLOAD_MODE_TAG, self.as_str())
    }
}

impl sealed::CanonicalUnprotectedSealed for RequiredSuite {}
impl CanonicalUnprotectedValue for RequiredSuite {
    fn encode_canonical_unprotected_bytes(&self) -> Vec<u8> {
        encode_tagged_clear_value(
            DOMAIN_APP_CLEAR_REQUIRED_SUITE_TAG,
            self.suite_id().unwrap_or("none"),
        )
    }
}

impl sealed::CanonicalUnprotectedSealed for u64 {}
impl CanonicalUnprotectedValue for u64 {
    fn encode_canonical_unprotected_bytes(&self) -> Vec<u8> {
        encode_tagged_clear_value(DOMAIN_APP_CLEAR_U64_TAG, &self.to_string())
    }
}

impl sealed::CanonicalUnprotectedSealed for bool {}
impl CanonicalUnprotectedValue for bool {
    fn encode_canonical_unprotected_bytes(&self) -> Vec<u8> {
        encode_tagged_clear_value(
            DOMAIN_APP_CLEAR_BOOL_TAG,
            if *self { "true" } else { "false" },
        )
    }
}

/// Authoritative typed application origin payload whose protection class is derived strictly from
/// the typed object itself inside `munio-app` rather than from caller-supplied flags paired with
/// arbitrary bytes.
///
/// Implements a handwritten [`fmt::Debug`] that redacts all byte-carrying variants so raw plan,
/// secret, PII, backup, or bundle bytes are never emitted in debug logs.
#[derive(Clone, PartialEq, Eq)]
pub enum OriginPayload<'a> {
    /// Typed unprotected tenant identifier.
    ClearTenantId(Clear<TenantId>),
    /// Typed unprotected principal identifier.
    ClearPrincipalId(Clear<PrincipalId>),
    /// Typed unprotected SHA-256 digest.
    ClearSha256(Clear<Sha256Digest>),
    /// Typed unprotected SHA-384 digest.
    ClearSha384(Clear<Sha384Digest>),
    /// Typed unprotected SHA-512 digest.
    ClearSha512(Clear<Sha512Digest>),
    /// Typed unprotected SHA3-512 digest.
    ClearSha3_512(Clear<Sha3_512Digest>),
    /// Typed unprotected payload-class token.
    ClearPayloadClass(Clear<PayloadClass>),
    /// Typed unprotected payload-mode token.
    ClearPayloadMode(Clear<PayloadMode>),
    /// Typed unprotected required-suite token.
    ClearRequiredSuite(Clear<RequiredSuite>),
    /// Typed unprotected unsigned integer metadata.
    ClearU64(Clear<u64>),
    /// Typed unprotected boolean metadata.
    ClearBool(Clear<bool>),
    /// Raw canonical plan bytes inspected inside `munio-app` (rejected as
    /// [`PayloadClass::PlanWithSealedRefs`] whenever any top-level or action extension field is
    /// present).
    PlanBytes(&'a [u8]),
    /// Protected escrowed secret material ([`PayloadClass::EscrowSecret`]).
    EscrowSecret(&'a [u8]),
    /// Protected sealed resource value ([`PayloadClass::SealedResourceValue`]).
    SealedResourceValue(&'a [u8]),
    /// Protected offline bundle at rest ([`PayloadClass::BundleAtRest`]).
    BundleAtRest(&'a [u8]),
    /// Protected backup payload ([`PayloadClass::Backup`]).
    Backup(&'a [u8]),
    /// Protected evidence record containing PII ([`PayloadClass::EvidenceWithPii`]).
    EvidenceWithPii(&'a [u8]),
    /// Protected plan referencing sealed payloads ([`PayloadClass::PlanWithSealedRefs`]).
    PlanWithSealedRefs(&'a [u8]),
}

impl fmt::Debug for OriginPayload<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClearTenantId(v) => f.debug_tuple("ClearTenantId").field(v).finish(),
            Self::ClearPrincipalId(v) => f.debug_tuple("ClearPrincipalId").field(v).finish(),
            Self::ClearSha256(v) => f.debug_tuple("ClearSha256").field(v).finish(),
            Self::ClearSha384(v) => f.debug_tuple("ClearSha384").field(v).finish(),
            Self::ClearSha512(v) => f.debug_tuple("ClearSha512").field(v).finish(),
            Self::ClearSha3_512(v) => f.debug_tuple("ClearSha3_512").field(v).finish(),
            Self::ClearPayloadClass(v) => f.debug_tuple("ClearPayloadClass").field(v).finish(),
            Self::ClearPayloadMode(v) => f.debug_tuple("ClearPayloadMode").field(v).finish(),
            Self::ClearRequiredSuite(v) => f.debug_tuple("ClearRequiredSuite").field(v).finish(),
            Self::ClearU64(v) => f.debug_tuple("ClearU64").field(v).finish(),
            Self::ClearBool(v) => f.debug_tuple("ClearBool").field(v).finish(),
            Self::PlanBytes(bytes) => write!(f, "PlanBytes(<redacted: {} bytes>)", bytes.len()),
            Self::EscrowSecret(bytes) => {
                write!(f, "EscrowSecret(<redacted: {} bytes>)", bytes.len())
            }
            Self::SealedResourceValue(bytes) => {
                write!(f, "SealedResourceValue(<redacted: {} bytes>)", bytes.len())
            }
            Self::BundleAtRest(bytes) => {
                write!(f, "BundleAtRest(<redacted: {} bytes>)", bytes.len())
            }
            Self::Backup(bytes) => write!(f, "Backup(<redacted: {} bytes>)", bytes.len()),
            Self::EvidenceWithPii(bytes) => {
                write!(f, "EvidenceWithPii(<redacted: {} bytes>)", bytes.len())
            }
            Self::PlanWithSealedRefs(bytes) => {
                write!(f, "PlanWithSealedRefs(<redacted: {} bytes>)", bytes.len())
            }
        }
    }
}

/// Payload-bound admitted carrier whose inner bytes are strictly produced inside `munio-app` from
/// either a statically [`Unprotected`] [`Clear<T>`] value or an inspected zero-extension canonical
/// v1 plan.
///
/// Direct struct-literal construction from arbitrary bytes is rejected at compile time:
///
/// ```compile_fail
/// use munio_app::protection::AdmittedUnprotectedPayload;
///
/// let _forged = AdmittedUnprotectedPayload {
///     bytes: b"secret-material".to_vec(),
/// };
/// ```
///
/// Protected contract marker types cannot enter [`AdmittedUnprotectedPayload::from_clear`]:
///
/// ```compile_fail
/// use munio_app::protection::AdmittedUnprotectedPayload;
/// use munio_contracts::protection::{Clear, EscrowSecret};
///
/// let _forbidden = AdmittedUnprotectedPayload::from_clear(&Clear::new(EscrowSecret));
/// ```
///
/// Arbitrary byte buffers cannot enter [`AdmittedUnprotectedPayload::from_clear`]:
///
/// ```compile_fail
/// use munio_app::protection::AdmittedUnprotectedPayload;
/// use munio_contracts::protection::Clear;
///
/// let _forbidden = AdmittedUnprotectedPayload::from_clear(&Clear::new(vec![1u8, 2, 3]));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedUnprotectedPayload {
    bytes: Vec<u8>,
}

impl AdmittedUnprotectedPayload {
    /// Admit a statically [`Unprotected`] [`Clear<T>`] value by canonically serializing its exact
    /// inner value inside `munio-app`.
    #[must_use]
    pub fn from_clear<T: CanonicalUnprotectedValue>(value: &Clear<T>) -> Self {
        Self {
            bytes: value.get().encode_canonical_unprotected_bytes(),
        }
    }

    /// Inspect raw canonical plan bytes inside `munio-app` and admit their exact normalized MCJ-1
    /// bytes only when the plan is strictly closed schema v1 with zero unknown top-level or action
    /// extension fields (which may carry sealed references or sealed resource values).
    ///
    /// # Errors
    ///
    /// Returns [`AppError::Validation`] if `raw_plan_bytes` fails canonical plan validation, or
    /// [`AppError::CryptoProfileUnavailable`] (`LIM-PROTECTED-CLASS-HQC`, exit code `8`) if any
    /// top-level or action extension field is present.
    pub fn from_clear_plan(raw_plan_bytes: &[u8]) -> Result<Self, AppError> {
        let compiled =
            validate_plan_bytes(raw_plan_bytes).map_err(|err| AppError::from_kernel_error(&err))?;
        let has_plan_extensions = !compiled.snapshot().extra_fields.is_empty()
            || compiled
                .snapshot()
                .actions
                .iter()
                .any(|action| !action.extra_fields.is_empty());
        let features = PayloadFeatures {
            has_plan_sealed_refs: has_plan_extensions,
            ..PayloadFeatures::default()
        };
        let classification = OriginClassification::from_features(&features);
        if classification.is_protected() {
            return Err(AppError::protected_class_stop_gate(format!(
                "plan carrying extension fields classifies as `{}` and cannot enter an unprotected carrier",
                classification.payload_class.as_str()
            )));
        }
        Ok(Self {
            bytes: compiled.canonical_bytes().to_vec(),
        })
    }

    /// Derive payload classification directly from a typed [`OriginPayload`] and admit its exact
    /// canonical bytes if and only if the derived class is [`PayloadClass::Unprotected`].
    ///
    /// Every protected [`OriginPayload`] variant and any plan carrying extension fields fails
    /// closed with `LIM-PROTECTED-CLASS-HQC` (exit code `8`).
    ///
    /// # Errors
    ///
    /// Returns [`AppError::CryptoProfileUnavailable`] for every protected payload class or
    /// [`AppError::Validation`] if [`OriginPayload::PlanBytes`] is not a valid canonical plan.
    pub fn admit_origin(payload: &OriginPayload<'_>) -> Result<Self, AppError> {
        match payload {
            OriginPayload::ClearTenantId(v) => Ok(Self::from_clear(v)),
            OriginPayload::ClearPrincipalId(v) => Ok(Self::from_clear(v)),
            OriginPayload::ClearSha256(v) => Ok(Self::from_clear(v)),
            OriginPayload::ClearSha384(v) => Ok(Self::from_clear(v)),
            OriginPayload::ClearSha512(v) => Ok(Self::from_clear(v)),
            OriginPayload::ClearSha3_512(v) => Ok(Self::from_clear(v)),
            OriginPayload::ClearPayloadClass(v) => Ok(Self::from_clear(v)),
            OriginPayload::ClearPayloadMode(v) => Ok(Self::from_clear(v)),
            OriginPayload::ClearRequiredSuite(v) => Ok(Self::from_clear(v)),
            OriginPayload::ClearU64(v) => Ok(Self::from_clear(v)),
            OriginPayload::ClearBool(v) => Ok(Self::from_clear(v)),
            OriginPayload::PlanBytes(raw) => Self::from_clear_plan(raw),
            OriginPayload::EscrowSecret(_) => Err(protected_origin_stop_gate(&PayloadFeatures {
                has_escrow_secret: true,
                ..PayloadFeatures::default()
            })),
            OriginPayload::SealedResourceValue(_) => {
                Err(protected_origin_stop_gate(&PayloadFeatures {
                    has_sealed_resource_value: true,
                    ..PayloadFeatures::default()
                }))
            }
            OriginPayload::BundleAtRest(_) => Err(protected_origin_stop_gate(&PayloadFeatures {
                is_bundle_at_rest: true,
                ..PayloadFeatures::default()
            })),
            OriginPayload::Backup(_) => Err(protected_origin_stop_gate(&PayloadFeatures {
                is_backup: true,
                ..PayloadFeatures::default()
            })),
            OriginPayload::EvidenceWithPii(_) => {
                Err(protected_origin_stop_gate(&PayloadFeatures {
                    has_evidence_pii: true,
                    ..PayloadFeatures::default()
                }))
            }
            OriginPayload::PlanWithSealedRefs(_) => {
                Err(protected_origin_stop_gate(&PayloadFeatures {
                    has_plan_sealed_refs: true,
                    ..PayloadFeatures::default()
                }))
            }
        }
    }

    /// Borrow the admitted canonical unprotected payload bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Guaranteed payload protection class of this admitted carrier (`PayloadClass::Unprotected`).
    #[must_use]
    pub const fn payload_class(&self) -> PayloadClass {
        PayloadClass::Unprotected
    }
}

fn protected_origin_stop_gate(features: &PayloadFeatures) -> AppError {
    let classification = OriginClassification::from_features(features);
    AppError::protected_class_stop_gate(format!(
        "protected origin payload `{}` cannot enter an unprotected carrier and requires sealed mne3 custody",
        classification.payload_class.as_str()
    ))
}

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

    #[test]
    fn admitted_unprotected_payload_binds_all_clear_contract_values_and_refuses_protected_origins()
    -> Result<(), Box<dyn std::error::Error>> {
        let tenant_id = test_tenant()?;
        let principal_id = PrincipalId::parse("operator-01")?;
        let d256 = Sha256Digest::from_bytes([0x11; 32]);
        let d384 = Sha384Digest::from_bytes([0x22; 48]);
        let d512 = Sha512Digest::from_bytes([0x33; 64]);
        let d3_512 = Sha3_512Digest::from_bytes([0x44; 64]);

        let expected_tagged = |tag: DomainTag<'static>, value: &str| {
            let mut out = tag.as_bytes().to_vec();
            out.extend_from_slice(value.as_bytes());
            out
        };

        let cases = [
            (
                OriginPayload::ClearTenantId(Clear::new(tenant_id.clone())),
                expected_tagged(DOMAIN_APP_CLEAR_TENANT_ID_TAG, tenant_id.as_str()),
            ),
            (
                OriginPayload::ClearPrincipalId(Clear::new(principal_id.clone())),
                expected_tagged(DOMAIN_APP_CLEAR_PRINCIPAL_ID_TAG, principal_id.as_str()),
            ),
            (
                OriginPayload::ClearSha256(Clear::new(d256)),
                expected_tagged(DOMAIN_APP_CLEAR_SHA256_TAG, &d256.to_hex()),
            ),
            (
                OriginPayload::ClearSha384(Clear::new(d384)),
                expected_tagged(DOMAIN_APP_CLEAR_SHA384_TAG, &d384.to_hex()),
            ),
            (
                OriginPayload::ClearSha512(Clear::new(d512)),
                expected_tagged(DOMAIN_APP_CLEAR_SHA512_TAG, &d512.to_hex()),
            ),
            (
                OriginPayload::ClearSha3_512(Clear::new(d3_512)),
                expected_tagged(DOMAIN_APP_CLEAR_SHA3_512_TAG, &d3_512.to_hex()),
            ),
            (
                OriginPayload::ClearPayloadClass(Clear::new(PayloadClass::Unprotected)),
                expected_tagged(DOMAIN_APP_CLEAR_PAYLOAD_CLASS_TAG, "unprotected"),
            ),
            (
                OriginPayload::ClearPayloadMode(Clear::new(PayloadMode::Clear)),
                expected_tagged(DOMAIN_APP_CLEAR_PAYLOAD_MODE_TAG, "clear"),
            ),
            (
                OriginPayload::ClearRequiredSuite(Clear::new(RequiredSuite::None)),
                expected_tagged(DOMAIN_APP_CLEAR_REQUIRED_SUITE_TAG, "none"),
            ),
            (
                OriginPayload::ClearRequiredSuite(Clear::new(RequiredSuite::Mne3)),
                expected_tagged(
                    DOMAIN_APP_CLEAR_REQUIRED_SUITE_TAG,
                    munio_contracts::protection::MNE3_SUITE_ID,
                ),
            ),
            (
                OriginPayload::ClearU64(Clear::new(42)),
                expected_tagged(DOMAIN_APP_CLEAR_U64_TAG, "42"),
            ),
            (
                OriginPayload::ClearBool(Clear::new(true)),
                expected_tagged(DOMAIN_APP_CLEAR_BOOL_TAG, "true"),
            ),
            (
                OriginPayload::ClearBool(Clear::new(false)),
                expected_tagged(DOMAIN_APP_CLEAR_BOOL_TAG, "false"),
            ),
        ];

        for (origin, expected) in &cases {
            let admitted = AdmittedUnprotectedPayload::admit_origin(origin)?;
            assert_eq!(admitted.payload_class(), PayloadClass::Unprotected);
            assert_eq!(admitted.as_bytes(), expected.as_slice());
        }

        // Strict schema-v1 clear plan (zero unknown extension fields) is admitted with exact
        // normalized canonical MCJ-1 bytes.
        let clear_plan_raw = concat!(
            r#"{"schema_version":1,"tenant_id":"0193a8b2-7c4d-7e01-8a9b-0123456789ab","#,
            r#""plan_id":"plan-clear-01","actions":[{"action_id":"a1","target":"host-1","kind":"verify","priority":1}]}"#
        );
        let admitted_plan = AdmittedUnprotectedPayload::admit_origin(&OriginPayload::PlanBytes(
            clear_plan_raw.as_bytes(),
        ))?;
        assert_eq!(admitted_plan.payload_class(), PayloadClass::Unprotected);
        assert!(
            std::str::from_utf8(admitted_plan.as_bytes())?
                .contains("\"plan_id\":\"plan-clear-01\"")
        );

        // Plans with top-level or action-level extension fields fail closed with
        // LIM-PROTECTED-CLASS-HQC because extension fields may carry sealed references.
        let top_ext_plan = concat!(
            r#"{"schema_version":1,"tenant_id":"0193a8b2-7c4d-7e01-8a9b-0123456789ab","#,
            r#""plan_id":"plan-ext-01","sealed_refs":["env-1"],"actions":[{"action_id":"a1","target":"host-1","kind":"verify","priority":1}]}"#
        );
        let Err(top_ext_err) = AdmittedUnprotectedPayload::from_clear_plan(top_ext_plan.as_bytes())
        else {
            return Err("expected top-level plan extension refusal".into());
        };
        assert_eq!(
            top_ext_err.exit_code(),
            MunioExitCode::CryptoProfileUnavailable
        );
        assert_eq!(top_ext_err.limitation(), Some("LIM-PROTECTED-CLASS-HQC"));
        assert!(top_ext_err.to_string().contains("plan-with-sealed-refs"));

        let action_ext_plan = concat!(
            r#"{"schema_version":1,"tenant_id":"0193a8b2-7c4d-7e01-8a9b-0123456789ab","#,
            r#""plan_id":"plan-ext-02","actions":[{"action_id":"a1","target":"host-1","kind":"verify","priority":1,"sealed_value":"enc:1"}]}"#
        );
        let Err(action_ext_err) =
            AdmittedUnprotectedPayload::from_clear_plan(action_ext_plan.as_bytes())
        else {
            return Err("expected action-level plan extension refusal".into());
        };
        assert_eq!(
            action_ext_err.exit_code(),
            MunioExitCode::CryptoProfileUnavailable
        );
        assert_eq!(action_ext_err.limitation(), Some("LIM-PROTECTED-CLASS-HQC"));

        // Malformed plan bytes map to ValidationError.
        let Err(bad_plan) = AdmittedUnprotectedPayload::from_clear_plan(b"{bad") else {
            return Err("expected malformed plan validation error".into());
        };
        assert_eq!(bad_plan.exit_code(), MunioExitCode::ValidationError);
        assert_eq!(bad_plan.code(), "invalid_plan");

        // All six protected origin payload variants fail closed with LIM-PROTECTED-CLASS-HQC.
        for (origin, expected_class) in [
            (OriginPayload::EscrowSecret(b"secret"), "escrow-secret"),
            (
                OriginPayload::SealedResourceValue(b"val"),
                "sealed-resource-value",
            ),
            (OriginPayload::BundleAtRest(b"bundle"), "bundle-at-rest"),
            (OriginPayload::Backup(b"backup"), "backup"),
            (OriginPayload::EvidenceWithPii(b"pii"), "evidence-with-PII"),
            (
                OriginPayload::PlanWithSealedRefs(b"plan"),
                "plan-with-sealed-refs",
            ),
        ] {
            let Err(err) = AdmittedUnprotectedPayload::admit_origin(&origin) else {
                return Err(format!("expected refusal for {expected_class}").into());
            };
            assert_eq!(err.exit_code(), MunioExitCode::CryptoProfileUnavailable);
            assert_eq!(err.limitation(), Some("LIM-PROTECTED-CLASS-HQC"));
            assert!(err.to_string().contains(expected_class));
        }
        Ok(())
    }

    #[test]
    fn origin_payload_debug_redacts_all_byte_variants_and_formats_clear_variants()
    -> Result<(), Box<dyn std::error::Error>> {
        let secret_marker = b"TOP-SECRET-CANARY-0xDEADBEEF";
        let expected_len = secret_marker.len();

        let redacted_cases: [(&str, OriginPayload<'_>); 7] = [
            ("PlanBytes", OriginPayload::PlanBytes(secret_marker)),
            ("EscrowSecret", OriginPayload::EscrowSecret(secret_marker)),
            (
                "SealedResourceValue",
                OriginPayload::SealedResourceValue(secret_marker),
            ),
            ("BundleAtRest", OriginPayload::BundleAtRest(secret_marker)),
            ("Backup", OriginPayload::Backup(secret_marker)),
            (
                "EvidenceWithPii",
                OriginPayload::EvidenceWithPii(secret_marker),
            ),
            (
                "PlanWithSealedRefs",
                OriginPayload::PlanWithSealedRefs(secret_marker),
            ),
        ];

        for (variant, payload) in redacted_cases {
            let expected = format!("{variant}(<redacted: {expected_len} bytes>)");
            let compact = format!("{payload:?}");
            let pretty = format!("{payload:#?}");
            assert_eq!(compact, expected);
            assert_eq!(pretty, expected);
            assert!(!compact.contains("TOP-SECRET"));
            assert!(!pretty.contains("TOP-SECRET"));
            assert!(!compact.contains("84, 79, 80"));
            assert!(!pretty.contains("84, 79, 80"));
        }

        let tenant_id = test_tenant()?;
        let principal_id = PrincipalId::parse("operator-01")?;
        let d256 = Sha256Digest::from_bytes([0x11; 32]);
        let d384 = Sha384Digest::from_bytes([0x22; 48]);
        let d512 = Sha512Digest::from_bytes([0x33; 64]);
        let d3_512 = Sha3_512Digest::from_bytes([0x44; 64]);

        let clear_cases: [(&str, OriginPayload<'_>); 11] = [
            (
                "ClearTenantId",
                OriginPayload::ClearTenantId(Clear::new(tenant_id)),
            ),
            (
                "ClearPrincipalId",
                OriginPayload::ClearPrincipalId(Clear::new(principal_id)),
            ),
            ("ClearSha256", OriginPayload::ClearSha256(Clear::new(d256))),
            ("ClearSha384", OriginPayload::ClearSha384(Clear::new(d384))),
            ("ClearSha512", OriginPayload::ClearSha512(Clear::new(d512))),
            (
                "ClearSha3_512",
                OriginPayload::ClearSha3_512(Clear::new(d3_512)),
            ),
            (
                "ClearPayloadClass",
                OriginPayload::ClearPayloadClass(Clear::new(PayloadClass::Unprotected)),
            ),
            (
                "ClearPayloadMode",
                OriginPayload::ClearPayloadMode(Clear::new(PayloadMode::Clear)),
            ),
            (
                "ClearRequiredSuite",
                OriginPayload::ClearRequiredSuite(Clear::new(RequiredSuite::None)),
            ),
            ("ClearU64", OriginPayload::ClearU64(Clear::new(7))),
            ("ClearBool", OriginPayload::ClearBool(Clear::new(true))),
        ];

        for (prefix, payload) in clear_cases {
            let formatted = format!("{payload:?}");
            assert!(
                formatted.starts_with(&format!("{prefix}(")),
                "expected `{formatted}` to start with `{prefix}(`"
            );
        }
        Ok(())
    }
}

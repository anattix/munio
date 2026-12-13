//! Approver key custody, authenticated hardware-attested enrollment records, immutable
//! principal-sorted enrollment snapshots, and pinned approval policies.
//!
//! Classical approval keys remain non-exportable hardware keys (`HardwareToken` or `TenantHsm`).
//! Post-quantum components may reside in a tenant-controlled HSM or an explicitly labeled
//! tenant-local sealed signing service (`TenantLocalSealedSoftware`). Management-plane software
//! custody is unconditionally refused.
//!
//! Every [`ApproverSetSnapshot`] must be constructed via [`ApproverSetSnapshot::verify_signed`]
//! from [`VerifiedApproverEnrollment`] records whose hardware device-attestation chains and
//! governance co-signatures verified cleanly under an authoritative [`GovernanceTrustRoot`].

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use munio_contracts::digest::{Sha256Digest, Sha512Digest};
use munio_contracts::envelope_frame::check_component_order;
use munio_contracts::ids::{PrincipalId, TenantId, is_canonical_identifier};
use munio_contracts::mcj1::JsonValue;
use munio_crypto::digest::{try_sha256, try_sha512};
use munio_crypto::registry::{
    AssuranceLabel, CryptoProfile, GovernanceTrustRootBinding, SignatureDomain, SignatureSuite,
    VerifiedProfileSelection,
};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::{
    CoSignatureEnvelope, GovernanceTrustRoot, PolicyVerifyError, TrustedComponentKey,
    verify_cosignature_envelope_with_policy,
};

use crate::error::ApproverError;
use crate::subject::{QuorumSpec, checked_mcj1_u64};

/// Maximum permitted validity window for a single authorization subject (24 hours).
pub const MAX_SUBJECT_VALIDITY_SECS: u64 = 86_400;

/// Maximum permitted elapsed time (seconds) between fresh human hardware activation and ceremony
/// signing (5 minutes).
pub const MAX_ACTIVATION_AGE_SECS: u64 = 300;

/// Normative schema version for hashed enrollment, approver-set, and policy objects.
pub const APPROVER_OBJECT_SCHEMA_VERSION: &str = "0.1";

/// Normative domain-separation string for [`ApproverEnrollment`] binding digests.
pub const ENROLLMENT_BINDING_DOMAIN: &str = "munio/auth01/enrollment/01";

/// Normative domain-separation string for governance-authenticated [`SignedApproverEnrollment`]
/// records.
pub const ENROLLMENT_AUTH_DOMAIN: &str = "munio/auth01/enrollment-auth/01";

/// Normative domain-separation string for [`ApproverSetSnapshot`] digests.
pub const APPROVER_SET_DOMAIN: &str = "munio/auth01/approver-set/01";

/// Normative domain-separation string for governance-authenticated [`ApproverSetSnapshot`]
/// envelopes.
pub const APPROVER_SET_AUTH_DOMAIN: &str = "munio/auth01/approver-set-auth/01";

/// Normative domain-separation string for [`ApprovalPolicy`] digests.
pub const APPROVAL_POLICY_DOMAIN: &str = "munio/auth01/approval-policy/01";

/// Normative domain-separation string for [`HardwareDeviceAttestationEvidence`] digests.
pub const DEVICE_ATTESTATION_DOMAIN: &str = "munio/auth01/device-attestation/01";

/// Recorded real custody origin of a single signature component key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ComponentCustody {
    /// Non-exportable classical or PQ hardware token (smart card / PKCS#11 device) with
    /// per-signature user presence activation.
    HardwareToken,
    /// Tenant-controlled Hardware Security Module with certified non-exportable keys.
    TenantHsm,
    /// Separately protected tenant local-sealed post-quantum signing service gated by hardware
    /// activation and explicitly labeled with its real software custody.
    TenantLocalSealedSoftware,
    /// Management-plane software key — unconditionally forbidden for tenant authorization.
    ManagementPlaneSoftware,
}

impl ComponentCustody {
    /// Canonical wire string for custody attribution.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HardwareToken => "hardware-token",
            Self::TenantHsm => "tenant-hsm",
            Self::TenantLocalSealedSoftware => "tenant-local-sealed-software",
            Self::ManagementPlaneSoftware => "management-plane-software",
        }
    }

    /// Return `true` iff this custody tier represents certified non-exportable hardware custody.
    #[must_use]
    pub const fn is_hardware_backed(self) -> bool {
        matches!(self, Self::HardwareToken | Self::TenantHsm)
    }
}

impl fmt::Display for ComponentCustody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Device-enforced PIN / user-verification policy attested on a hardware key slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HardwarePinPolicy {
    /// Device enforces PIN or equivalent user verification before every signature (for example
    /// PIV PIN policy `ALWAYS`, PKCS#11 `CKA_ALWAYS_AUTHENTICATE`, or FIDO2 `uv=1`).
    Always,
    /// Device caches PIN verification for the session after one entry — insufficient for
    /// per-signature tenant quorum authorization.
    Once,
    /// Device does not enforce PIN / user verification — insufficient for tenant authorization.
    Never,
    /// Non-hardware component (`TenantLocalSealedSoftware`) gated via hardware activation of the
    /// companion hardware component rather than a hardware PIN slot.
    NotApplicable,
}

impl HardwarePinPolicy {
    /// Canonical wire string for hardware PIN policy attribution.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Always => "always",
            Self::Once => "once",
            Self::Never => "never",
            Self::NotApplicable => "not-applicable",
        }
    }
}

impl fmt::Display for HardwarePinPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Device-enforced physical presence policy attested on a hardware key slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HardwarePresencePolicy {
    /// Device enforces fresh physical touch/presence on every signature with zero caching (for
    /// example PIV touch policy `ALWAYS` or uncached FIDO2 `up=1`).
    AlwaysPerSignature,
    /// Device caches touch across signatures — insufficient for per-signature human consent.
    Cached,
    /// Device does not require physical presence — insufficient for tenant authorization.
    Never,
    /// Non-hardware component (`TenantLocalSealedSoftware`) gated via hardware activation of the
    /// companion hardware component rather than a hardware presence sensor.
    NotApplicable,
}

impl HardwarePresencePolicy {
    /// Canonical wire string for hardware physical-presence policy attribution.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AlwaysPerSignature => "always-per-signature",
            Self::Cached => "cached",
            Self::Never => "never",
            Self::NotApplicable => "not-applicable",
        }
    }
}

impl fmt::Display for HardwarePresencePolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Real attested custody and device-enforced activation policy status for a single component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentCustodyRecord {
    /// Canonical algorithm identifier matching the suite's component slot.
    pub algorithm: String,
    /// Recorded real custody tier for this component.
    pub custody: ComponentCustody,
    /// Whether the hardware token/HSM certified this key as non-exportable.
    pub certified_non_exportable: bool,
    /// Device-enforced PIN / user-verification policy attested for this key.
    pub enforced_pin_policy: HardwarePinPolicy,
    /// Device-enforced per-signature physical presence policy attested for this key.
    pub enforced_presence_policy: HardwarePresencePolicy,
}

/// Hardware activation and custody policy enforced on every approver signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardwareActivationPolicy {
    /// Require PIN or equivalent user verification prior to each signature.
    pub require_pin: bool,
    /// Require fresh per-signature physical presence (cached touch is never valid consent).
    pub require_per_signature_presence: bool,
    /// Require hardware-backed keys to be certified non-exportable.
    pub require_certified_non_exportable: bool,
    /// Whether explicitly labeled `TenantLocalSealedSoftware` is admitted for PQ components.
    pub allow_local_sealed_pq_software: bool,
    /// Maximum permitted elapsed seconds between fresh hardware activation and ceremony signing
    /// (`1..=MAX_ACTIVATION_AGE_SECS`).
    pub max_activation_age_secs: u64,
}

impl HardwareActivationPolicy {
    /// Validate policy invariants.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidPolicy`] if `require_pin`,
    /// `require_per_signature_presence`, or `require_certified_non_exportable` is disabled, or if
    /// `max_activation_age_secs` is zero or exceeds [`MAX_ACTIVATION_AGE_SECS`].
    pub const fn validate(&self) -> Result<(), ApproverError> {
        if !self.require_pin {
            return Err(ApproverError::InvalidPolicy(
                "PIN or equivalent user verification cannot be disabled",
            ));
        }
        if !self.require_per_signature_presence {
            return Err(ApproverError::InvalidPolicy(
                "per-signature hardware presence cannot be disabled",
            ));
        }
        if !self.require_certified_non_exportable {
            return Err(ApproverError::InvalidPolicy(
                "certified non-exportability cannot be disabled",
            ));
        }
        if self.max_activation_age_secs == 0
            || self.max_activation_age_secs > MAX_ACTIVATION_AGE_SECS
        {
            return Err(ApproverError::InvalidPolicy(
                "max_activation_age_secs must be within 1..=300 seconds",
            ));
        }
        Ok(())
    }

    /// Verify that a component's custody, non-exportability, and device-enforced PIN/presence
    /// policies satisfy this policy and non-negotiable separation invariants.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::CustodyViolation`] if `record.algorithm` does not belong to
    /// `suite`, if management-plane custody is attempted, if a classical component (as classified
    /// by [`SignatureSuite::is_classical_component`]) is not hardware-backed, if a software slot
    /// claims hardware certification or hardware PIN/presence policies, if a hardware key lacks
    /// non-exportable certification or device-enforced per-signature PIN/presence policy, or if
    /// local-sealed PQ software is disallowed by policy.
    pub fn check_component_custody(
        &self,
        suite: SignatureSuite,
        record: &ComponentCustodyRecord,
    ) -> Result<(), ApproverError> {
        if !suite
            .component_algorithms()
            .contains(&record.algorithm.as_str())
        {
            return Err(ApproverError::CustodyViolation(
                "component algorithm does not belong to declared signature suite",
            ));
        }
        match record.custody {
            ComponentCustody::ManagementPlaneSoftware => Err(ApproverError::CustodyViolation(
                "management-plane software keys cannot perform tenant authorization",
            )),
            ComponentCustody::TenantLocalSealedSoftware => {
                if suite.is_classical_component(&record.algorithm) {
                    return Err(ApproverError::CustodyViolation(
                        "classical approval keys must remain hardware-backed",
                    ));
                }
                if !self.allow_local_sealed_pq_software {
                    return Err(ApproverError::CustodyViolation(
                        "policy disallows local-sealed software custody for PQ components",
                    ));
                }
                if record.certified_non_exportable
                    || record.enforced_pin_policy != HardwarePinPolicy::NotApplicable
                    || record.enforced_presence_policy != HardwarePresencePolicy::NotApplicable
                {
                    return Err(ApproverError::CustodyViolation(
                        "local-sealed software component cannot claim hardware certification or hardware PIN/presence policy",
                    ));
                }
                Ok(())
            }
            ComponentCustody::HardwareToken | ComponentCustody::TenantHsm => {
                if self.require_certified_non_exportable && !record.certified_non_exportable {
                    return Err(ApproverError::CustodyViolation(
                        "hardware approval key lacks certified non-exportability",
                    ));
                }
                if self.require_pin && record.enforced_pin_policy != HardwarePinPolicy::Always {
                    return Err(ApproverError::CustodyViolation(
                        "hardware approval key lacks device-enforced per-signature PIN policy",
                    ));
                }
                if self.require_per_signature_presence
                    && record.enforced_presence_policy != HardwarePresencePolicy::AlwaysPerSignature
                {
                    return Err(ApproverError::CustodyViolation(
                        "hardware approval key lacks device-enforced per-signature presence policy",
                    ));
                }
                Ok(())
            }
        }
    }

    /// Verify a complete ordered set of suite components against this policy, enforcing that:
    /// - component algorithms match `suite.component_algorithms()` in exact order,
    /// - every component satisfies [`Self::check_component_custody`], and
    /// - at least one component is hardware-backed (`HardwareToken` or `TenantHsm`).
    ///
    /// For single-component post-quantum suites (such as `cnsa2-mldsa87-01`), this requires the
    /// sole component to be hardware-backed even when `allow_local_sealed_pq_software` is `true`.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::CustodyViolation`] if component ordering, per-component custody,
    /// device-enforced PIN/presence policy, or the minimum-one-hardware-component invariant fails.
    pub fn check_suite_custodies(
        &self,
        suite: SignatureSuite,
        components: &[ComponentCustodyRecord],
    ) -> Result<(), ApproverError> {
        let observed_algs: Vec<&str> = components.iter().map(|c| c.algorithm.as_str()).collect();
        check_component_order(suite.component_algorithms(), &observed_algs).map_err(|_| {
            ApproverError::CustodyViolation("component algorithms do not match suite order")
        })?;
        let mut has_hardware_component = false;
        for record in components {
            self.check_component_custody(suite, record)?;
            if record.custody.is_hardware_backed() {
                has_hardware_component = true;
            }
        }
        if !has_hardware_component {
            return Err(ApproverError::CustodyViolation(
                "at least one enrolled component must be hardware-backed",
            ));
        }
        Ok(())
    }
}

/// Enrolled public key material and real attested custody/policy metadata for a single signature
/// component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolledComponentKey {
    /// Canonical algorithm identifier matching the suite's component slot.
    pub algorithm: String,
    /// Stable component key identifier bound inside [`munio_crypto::verify::ComponentSignature`].
    pub key_id: String,
    /// Raw public key bytes verified by [`munio_crypto::roles::SignatureVerifier`].
    pub public_key: Vec<u8>,
    /// Recorded real custody tier for this component.
    pub custody: ComponentCustody,
    /// Whether the hardware token/HSM certified this key as non-exportable.
    pub certified_non_exportable: bool,
    /// Device-enforced PIN / user-verification policy attested for this key.
    pub enforced_pin_policy: HardwarePinPolicy,
    /// Device-enforced per-signature physical presence policy attested for this key.
    pub enforced_presence_policy: HardwarePresencePolicy,
}

impl EnrolledComponentKey {
    /// Project this enrolled component's custody and device-enforced hardware policy metadata.
    #[must_use]
    pub fn custody_record(&self) -> ComponentCustodyRecord {
        ComponentCustodyRecord {
            algorithm: self.algorithm.clone(),
            custody: self.custody,
            certified_non_exportable: self.certified_non_exportable,
            enforced_pin_policy: self.enforced_pin_policy,
            enforced_presence_policy: self.enforced_presence_policy,
        }
    }
}

/// Device-attestation certificate chain and statement proving that an enrolled hardware component
/// key was generated non-exportably inside a certified hardware token or tenant HSM with
/// device-enforced PIN and per-signature physical presence policies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareDeviceAttestationEvidence {
    /// Component algorithm matching the enrolled hardware component.
    pub component_algorithm: String,
    /// Component key identifier matching the enrolled hardware component.
    pub component_key_id: String,
    /// Canonical attestation format identifier (for example `"piv-x509"`, `"fido2-packed"`, or
    /// `"hsm-key-attestation"`).
    pub attestation_format: String,
    /// Ordered DER-encoded certificate chain from leaf device attestation cert to trust anchor.
    pub certificate_chain_der: Vec<Vec<u8>>,
    /// Raw hardware attestation statement binding the enrolled public key, non-exportability, and
    /// hardware PIN/presence enforcement attributes.
    pub attestation_statement: Vec<u8>,
    /// Device-enforced PIN policy proven by the hardware attestation certificate/statement.
    pub attested_pin_policy: HardwarePinPolicy,
    /// Device-enforced physical presence policy proven by the hardware attestation
    /// certificate/statement.
    pub attested_presence_policy: HardwarePresencePolicy,
}

impl HardwareDeviceAttestationEvidence {
    /// Validate structural invariants of this device attestation evidence.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::EnrollmentAuthenticationFailed`] if any identifier is non-canonical,
    /// the certificate chain is empty or contains an empty certificate, the attestation statement
    /// is empty, or the attested PIN/presence policy is [`HardwarePinPolicy::NotApplicable`] /
    /// [`HardwarePresencePolicy::NotApplicable`].
    pub fn validate_structure(&self) -> Result<(), ApproverError> {
        if !is_canonical_identifier(&self.component_algorithm) {
            return Err(ApproverError::EnrollmentAuthenticationFailed(
                "device attestation component_algorithm must be a canonical identifier",
            ));
        }
        if !is_canonical_identifier(&self.component_key_id) {
            return Err(ApproverError::EnrollmentAuthenticationFailed(
                "device attestation component_key_id must be a canonical identifier",
            ));
        }
        if !is_canonical_identifier(&self.attestation_format) {
            return Err(ApproverError::EnrollmentAuthenticationFailed(
                "device attestation format must be a canonical identifier",
            ));
        }
        if self.certificate_chain_der.is_empty()
            || self.certificate_chain_der.iter().any(Vec::is_empty)
        {
            return Err(ApproverError::EnrollmentAuthenticationFailed(
                "device attestation certificate chain cannot be empty or contain empty certificates",
            ));
        }
        if self.attestation_statement.is_empty() {
            return Err(ApproverError::EnrollmentAuthenticationFailed(
                "device attestation statement cannot be empty",
            ));
        }
        if self.attested_pin_policy == HardwarePinPolicy::NotApplicable
            || self.attested_presence_policy == HardwarePresencePolicy::NotApplicable
        {
            return Err(ApproverError::EnrollmentAuthenticationFailed(
                "hardware device attestation must declare concrete PIN and presence policies",
            ));
        }
        Ok(())
    }

    /// Compute the deterministic SHA-512 digest committing the attestation format, ordered
    /// certificate chain digests, attestation statement digest, and attested PIN/presence
    /// policies.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::EnrollmentAuthenticationFailed`] if structure validation fails, or
    /// [`ApproverError::CanonicalEncode`] if canonical serialization or hashing fails.
    pub fn evidence_digest(&self) -> Result<Sha512Digest, ApproverError> {
        self.validate_structure()?;
        let mut cert_digests = Vec::new();
        for cert in &self.certificate_chain_der {
            let digest = try_sha512(cert).map_err(|_| {
                ApproverError::CanonicalEncode("failed to hash device attestation certificate")
            })?;
            cert_digests.push(JsonValue::String(format!("sha512:{}", digest.to_hex())));
        }
        let stmt_digest = try_sha512(&self.attestation_statement).map_err(|_| {
            ApproverError::CanonicalEncode("failed to hash device attestation statement")
        })?;
        let mut map = BTreeMap::new();
        map.insert(
            String::from("schema_version"),
            JsonValue::String(String::from(APPROVER_OBJECT_SCHEMA_VERSION)),
        );
        map.insert(
            String::from("domain"),
            JsonValue::String(String::from(DEVICE_ATTESTATION_DOMAIN)),
        );
        map.insert(
            String::from("component_algorithm"),
            JsonValue::String(self.component_algorithm.clone()),
        );
        map.insert(
            String::from("component_key_id"),
            JsonValue::String(self.component_key_id.clone()),
        );
        map.insert(
            String::from("attestation_format"),
            JsonValue::String(self.attestation_format.clone()),
        );
        map.insert(
            String::from("certificate_chain_sha512"),
            JsonValue::Array(cert_digests),
        );
        map.insert(
            String::from("attestation_statement_sha512"),
            JsonValue::String(format!("sha512:{}", stmt_digest.to_hex())),
        );
        map.insert(
            String::from("attested_pin_policy"),
            JsonValue::String(String::from(self.attested_pin_policy.as_str())),
        );
        map.insert(
            String::from("attested_presence_policy"),
            JsonValue::String(String::from(self.attested_presence_policy.as_str())),
        );
        let canonical = JsonValue::Object(map).to_canonical_string().map_err(|_| {
            ApproverError::CanonicalEncode("failed to serialize device attestation evidence")
        })?;
        try_sha512(canonical.as_bytes()).map_err(|_| {
            ApproverError::CanonicalEncode("failed to hash device attestation evidence")
        })
    }
}

/// Cryptographic verifier validating hardware device-attestation certificate chains,
/// non-exportability, and hardware-enforced PIN/presence policy extensions during approver
/// enrollment authentication.
pub trait DeviceAttestationVerifier {
    /// Verify that `evidence` cryptographically proves from trusted hardware attestation
    /// certificates/statements that `component.public_key` resides non-exportably in a trusted
    /// hardware device matching `component.custody` for `(tenant_id, principal_id)` **and** that
    /// the device hardware itself enforces `evidence.attested_pin_policy`
    /// (`== component.enforced_pin_policy`) and `evidence.attested_presence_policy`
    /// (`== component.enforced_presence_policy`) on every signature.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::EnrollmentAuthenticationFailed`] if certificate chain validation,
    /// root trust, public-key binding, non-exportability, or hardware PIN/presence policy
    /// verification fails.
    fn verify_device_attestation(
        &self,
        tenant_id: &TenantId,
        principal_id: &PrincipalId,
        component: &EnrolledComponentKey,
        evidence: &HardwareDeviceAttestationEvidence,
    ) -> Result<(), ApproverError>;
}

/// Default fail-closed [`DeviceAttestationVerifier`] that refuses all enrollments until an
/// authentic hardware attestation verifier is supplied.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FailClosedDeviceAttestationVerifier;

impl DeviceAttestationVerifier for FailClosedDeviceAttestationVerifier {
    fn verify_device_attestation(
        &self,
        _tenant_id: &TenantId,
        _principal_id: &PrincipalId,
        _component: &EnrolledComponentKey,
        _evidence: &HardwareDeviceAttestationEvidence,
    ) -> Result<(), ApproverError> {
        Err(ApproverError::EnrollmentAuthenticationFailed(
            "no hardware device-attestation verifier configured",
        ))
    }
}

/// Single enrolled composite key-set bound to one canonical human principal.
///
/// Constructing an [`ApproverEnrollment`] validates structure and baseline custody invariants, but
/// does **not** authenticate governance authority or hardware device-attestation chains. To admit
/// an enrollment into an [`ApproverSetSnapshot`], wrap it in [`SignedApproverEnrollment`] and
/// authenticate it through [`VerifiedApproverEnrollment::verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApproverEnrollment {
    principal_id: PrincipalId,
    key_id: String,
    suite: SignatureSuite,
    components: Vec<EnrolledComponentKey>,
    revoked: bool,
    binding_canonical_bytes: Vec<u8>,
    binding_digest: Sha512Digest,
}

impl ApproverEnrollment {
    /// Validate and construct an enrolled composite key-set for `principal_id`.
    ///
    /// Enforces exact suite component ordering, non-empty canonical component key IDs and public
    /// keys, unique component key IDs within the enrollment, hardware custody for every classical
    /// component, at least one certified hardware-backed component per enrollment, and prohibition
    /// of management-plane software custody.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidEnrollment`] or [`ApproverError::CustodyViolation`] on any
    /// structural or custody defect.
    pub fn new(
        principal_id: PrincipalId,
        key_id: String,
        suite: SignatureSuite,
        components: Vec<EnrolledComponentKey>,
        revoked: bool,
    ) -> Result<Self, ApproverError> {
        if !is_canonical_identifier(&key_id) {
            return Err(ApproverError::InvalidEnrollment(
                "composite key_id must be a canonical identifier",
            ));
        }
        let observed_algs: Vec<&str> = components.iter().map(|c| c.algorithm.as_str()).collect();
        check_component_order(suite.component_algorithms(), &observed_algs).map_err(|_| {
            ApproverError::InvalidEnrollment(
                "enrolled component algorithms do not match suite in exact order",
            )
        })?;

        let baseline_custody = HardwareActivationPolicy {
            require_pin: true,
            require_per_signature_presence: true,
            require_certified_non_exportable: true,
            allow_local_sealed_pq_software: true,
            max_activation_age_secs: MAX_ACTIVATION_AGE_SECS,
        };
        let mut seen_comp_ids = BTreeSet::new();
        for comp in &components {
            if !is_canonical_identifier(&comp.key_id) {
                return Err(ApproverError::InvalidEnrollment(
                    "component key_id must be a canonical identifier",
                ));
            }
            if !seen_comp_ids.insert(comp.key_id.as_str()) {
                return Err(ApproverError::InvalidEnrollment(
                    "duplicate component key_id within enrollment",
                ));
            }
            if comp.public_key.is_empty() {
                return Err(ApproverError::InvalidEnrollment(
                    "component public_key cannot be empty",
                ));
            }
        }
        let custody_records: Vec<ComponentCustodyRecord> = components
            .iter()
            .map(EnrolledComponentKey::custody_record)
            .collect();
        baseline_custody.check_suite_custodies(suite, &custody_records)?;

        let (binding_canonical_bytes, binding_digest) =
            compute_enrollment_binding(&principal_id, &key_id, suite, &components)?;
        Ok(Self {
            principal_id,
            key_id,
            suite,
            components,
            revoked,
            binding_canonical_bytes,
            binding_digest,
        })
    }

    /// Enrolled human principal identifier.
    #[must_use]
    pub const fn principal_id(&self) -> &PrincipalId {
        &self.principal_id
    }

    /// Composite key-set identifier.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Bound signature suite.
    #[must_use]
    pub const fn suite(&self) -> SignatureSuite {
        self.suite
    }

    /// Ordered enrolled component keys.
    #[must_use]
    pub fn components(&self) -> &[EnrolledComponentKey] {
        &self.components
    }

    /// Whether this enrollment has been revoked.
    #[must_use]
    pub const fn is_revoked(&self) -> bool {
        self.revoked
    }

    /// Canonical MCJ-1 UTF-8 bytes hashed to produce [`Self::binding_digest`].
    #[must_use]
    pub fn binding_canonical_bytes(&self) -> &[u8] {
        &self.binding_canonical_bytes
    }

    /// Immutable SHA-512 enrollment binding digest committed inside `ApproverAttestation`.
    #[must_use]
    pub const fn binding_digest(&self) -> Sha512Digest {
        self.binding_digest
    }

    /// Project ordered trusted component keys for [`munio_crypto::verify`].
    #[must_use]
    pub fn trusted_component_keys(&self) -> Vec<TrustedComponentKey> {
        self.components
            .iter()
            .map(|c| TrustedComponentKey {
                algorithm: c.algorithm.clone(),
                key_id: c.key_id.clone(),
                public_key: c.public_key.clone(),
            })
            .collect()
    }

    /// Verify every enrolled component satisfies `policy` and at least one component is
    /// hardware-backed.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::CustodyViolation`] if any component or aggregate hardware
    /// invariant violates `policy`.
    pub fn validate_against_activation_policy(
        &self,
        policy: &HardwareActivationPolicy,
    ) -> Result<(), ApproverError> {
        let custody_records: Vec<ComponentCustodyRecord> = self
            .components
            .iter()
            .map(EnrolledComponentKey::custody_record)
            .collect();
        policy.check_suite_custodies(self.suite, &custody_records)
    }
}

/// Encode the canonical MCJ-1 governance-authentication subject signed under
/// [`SignatureDomain::TrustRootUpdate`] for a [`SignedApproverEnrollment`].
///
/// Commits `tenant_id`, `governance_root_epoch`, `enrollment.binding_digest()`,
/// `enrollment.is_revoked()`, and the ordered [`HardwareDeviceAttestationEvidence`] digests for
/// every hardware-backed component.
///
/// # Errors
///
/// Returns [`ApproverError::InvalidEnrollment`] if `tenant_id` is nil,
/// [`ApproverError::EnrollmentAuthenticationFailed`] if device attestations do not match the
/// enrolled hardware-backed components in exact order, or [`ApproverError::CanonicalEncode`] if
/// canonical encoding fails.
pub fn encode_enrollment_auth_subject(
    tenant_id: &TenantId,
    governance_root_epoch: u64,
    enrollment: &ApproverEnrollment,
    device_attestations: &[HardwareDeviceAttestationEvidence],
) -> Result<Vec<u8>, ApproverError> {
    if tenant_id.is_nil() {
        return Err(ApproverError::InvalidEnrollment(
            "enrollment authentication tenant_id cannot be the nil UUID",
        ));
    }
    let hw_components: Vec<&EnrolledComponentKey> = enrollment
        .components()
        .iter()
        .filter(|c| c.custody.is_hardware_backed())
        .collect();
    if device_attestations.len() != hw_components.len() {
        return Err(ApproverError::EnrollmentAuthenticationFailed(
            "device attestation count must match enrolled hardware-backed components",
        ));
    }
    let mut attestation_entries = Vec::new();
    for (comp, evidence) in hw_components.iter().zip(device_attestations.iter()) {
        evidence.validate_structure()?;
        if evidence.component_algorithm != comp.algorithm
            || evidence.component_key_id != comp.key_id
        {
            return Err(ApproverError::EnrollmentAuthenticationFailed(
                "device attestation component identity does not match enrolled hardware component",
            ));
        }
        if evidence.attested_pin_policy != comp.enforced_pin_policy
            || evidence.attested_presence_policy != comp.enforced_presence_policy
        {
            return Err(ApproverError::EnrollmentAuthenticationFailed(
                "device attestation PIN or presence policy does not match enrolled hardware component",
            ));
        }
        let digest = evidence.evidence_digest()?;
        let mut entry = BTreeMap::new();
        entry.insert(
            String::from("component_algorithm"),
            JsonValue::String(comp.algorithm.clone()),
        );
        entry.insert(
            String::from("component_key_id"),
            JsonValue::String(comp.key_id.clone()),
        );
        entry.insert(
            String::from("evidence_sha512"),
            JsonValue::String(format!("sha512:{}", digest.to_hex())),
        );
        attestation_entries.push(JsonValue::Object(entry));
    }

    let mut map = BTreeMap::new();
    map.insert(
        String::from("schema_version"),
        JsonValue::String(String::from(APPROVER_OBJECT_SCHEMA_VERSION)),
    );
    map.insert(
        String::from("domain"),
        JsonValue::String(String::from(ENROLLMENT_AUTH_DOMAIN)),
    );
    map.insert(
        String::from("tenant_id"),
        JsonValue::String(String::from(tenant_id.as_str())),
    );
    map.insert(
        String::from("governance_root_epoch"),
        JsonValue::Int(checked_mcj1_u64(governance_root_epoch)?),
    );
    map.insert(
        String::from("enrollment_binding_digest"),
        JsonValue::String(format!("sha512:{}", enrollment.binding_digest().to_hex())),
    );
    map.insert(
        String::from("revoked"),
        JsonValue::Bool(enrollment.is_revoked()),
    );
    map.insert(
        String::from("device_attestations"),
        JsonValue::Array(attestation_entries),
    );
    let canonical = JsonValue::Object(map).to_canonical_string().map_err(|_| {
        ApproverError::CanonicalEncode("failed to serialize enrollment auth subject")
    })?;
    Ok(canonical.into_bytes())
}

/// Governance-signed enrollment bundle carrying the enrolled key-set, hardware device-attestation
/// chains for every hardware-backed component, and the governance [`CoSignatureEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedApproverEnrollment {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Structurally validated enrolled composite key-set.
    pub enrollment: ApproverEnrollment,
    /// Hardware device-attestation chains in exact order of hardware-backed components.
    pub device_attestations: Vec<HardwareDeviceAttestationEvidence>,
    /// Governance co-signature over [`encode_enrollment_auth_subject`] under
    /// [`SignatureDomain::TrustRootUpdate`].
    pub governance_envelope: CoSignatureEnvelope,
}

/// Opaque, non-forgeable enrollment witness constructible exclusively by
/// [`VerifiedApproverEnrollment::verify`] after verifying both hardware device-attestation chains
/// and the governance trust-root co-signature.
///
/// ```compile_fail
/// use munio_approver_verify::enrollment::VerifiedApproverEnrollment;
///
/// fn cannot_forge(v: VerifiedApproverEnrollment) {
///     let _ = VerifiedApproverEnrollment { ..v };
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedApproverEnrollment {
    tenant_id: TenantId,
    governance_root_binding: GovernanceTrustRootBinding,
    enrollment: ApproverEnrollment,
}

impl VerifiedApproverEnrollment {
    /// Authenticate a [`SignedApproverEnrollment`] against `trust_root`, verifying every
    /// hardware-backed component's device-attestation chain through `device_verifier` and the
    /// governance [`CoSignatureEnvelope`] through policy-bound strict AND-verification.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidEnrollment`] if `tenant_id` is nil,
    /// [`ApproverError::CryptoPolicy`] if `munio-crypto` policy validation refuses the governance
    /// suite/epoch/selection combination, or [`ApproverError::EnrollmentAuthenticationFailed`] if
    /// device attestation verification, canonical subject binding, or governance co-signature
    /// verification fails.
    pub fn verify(
        signed: SignedApproverEnrollment,
        trust_root: &GovernanceTrustRoot,
        profile_epoch: u64,
        profile_selection: Option<&VerifiedProfileSelection>,
        device_verifier: &dyn DeviceAttestationVerifier,
        signature_verifier: &dyn SignatureVerifier,
    ) -> Result<Self, ApproverError> {
        let expected_subject = encode_enrollment_auth_subject(
            &signed.tenant_id,
            trust_root.root_epoch(),
            &signed.enrollment,
            &signed.device_attestations,
        )?;
        let hw_components: Vec<&EnrolledComponentKey> = signed
            .enrollment
            .components()
            .iter()
            .filter(|c| c.custody.is_hardware_backed())
            .collect();
        for (comp, evidence) in hw_components.iter().zip(signed.device_attestations.iter()) {
            device_verifier.verify_device_attestation(
                &signed.tenant_id,
                signed.enrollment.principal_id(),
                comp,
                evidence,
            )?;
        }
        if signed.governance_envelope.canonical_subject != expected_subject {
            return Err(ApproverError::EnrollmentAuthenticationFailed(
                "enrollment governance envelope subject does not match authenticated enrollment",
            ));
        }
        let governance_binding = trust_root.binding();
        let _ = verify_cosignature_envelope_with_policy(
            &signed.governance_envelope,
            trust_root.governance_suite().profile(),
            SignatureDomain::TrustRootUpdate,
            trust_root.governance_suite(),
            profile_epoch,
            profile_selection,
            None,
            Some(&governance_binding),
            None,
            trust_root.trusted_keys(),
            signature_verifier,
        )
        .map_err(|err| match err {
            PolicyVerifyError::Policy(policy_err) => ApproverError::CryptoPolicy(policy_err),
            _ => ApproverError::EnrollmentAuthenticationFailed(
                "enrollment governance signature verification failed",
            ),
        })?;
        Ok(Self {
            tenant_id: signed.tenant_id,
            governance_root_binding: governance_binding,
            enrollment: signed.enrollment,
        })
    }

    /// Owning tenant identifier authenticated by the governance signer.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Governance trust-root binding that authenticated this enrollment.
    #[must_use]
    pub const fn governance_root_binding(&self) -> &GovernanceTrustRootBinding {
        &self.governance_root_binding
    }

    /// Verified [`ApproverEnrollment`] record.
    #[must_use]
    pub const fn enrollment(&self) -> &ApproverEnrollment {
        &self.enrollment
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::new();
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn enrollment_json(
    principal_id: &PrincipalId,
    key_id: &str,
    suite: SignatureSuite,
    components: &[EnrolledComponentKey],
    revoked: Option<bool>,
) -> JsonValue {
    let mut map = BTreeMap::new();
    map.insert(
        String::from("principal_id"),
        JsonValue::String(String::from(principal_id.as_str())),
    );
    map.insert(
        String::from("key_id"),
        JsonValue::String(String::from(key_id)),
    );
    map.insert(
        String::from("suite_id"),
        JsonValue::String(String::from(suite.as_str())),
    );
    let comp_vals = components
        .iter()
        .map(|c| {
            let mut cm = BTreeMap::new();
            cm.insert(
                String::from("algorithm"),
                JsonValue::String(c.algorithm.clone()),
            );
            cm.insert(String::from("key_id"), JsonValue::String(c.key_id.clone()));
            cm.insert(
                String::from("public_key_hex"),
                JsonValue::String(hex_lower(&c.public_key)),
            );
            cm.insert(
                String::from("custody"),
                JsonValue::String(String::from(c.custody.as_str())),
            );
            cm.insert(
                String::from("certified_non_exportable"),
                JsonValue::Bool(c.certified_non_exportable),
            );
            cm.insert(
                String::from("enforced_pin_policy"),
                JsonValue::String(String::from(c.enforced_pin_policy.as_str())),
            );
            cm.insert(
                String::from("enforced_presence_policy"),
                JsonValue::String(String::from(c.enforced_presence_policy.as_str())),
            );
            JsonValue::Object(cm)
        })
        .collect();
    map.insert(String::from("components"), JsonValue::Array(comp_vals));
    if let Some(is_revoked) = revoked {
        map.insert(String::from("revoked"), JsonValue::Bool(is_revoked));
    }
    JsonValue::Object(map)
}

fn compute_enrollment_binding(
    principal_id: &PrincipalId,
    key_id: &str,
    suite: SignatureSuite,
    components: &[EnrolledComponentKey],
) -> Result<(Vec<u8>, Sha512Digest), ApproverError> {
    let JsonValue::Object(mut map) = enrollment_json(principal_id, key_id, suite, components, None)
    else {
        return Err(ApproverError::CanonicalEncode(
            "failed to build enrollment binding object",
        ));
    };
    map.insert(
        String::from("schema_version"),
        JsonValue::String(String::from(APPROVER_OBJECT_SCHEMA_VERSION)),
    );
    map.insert(
        String::from("domain"),
        JsonValue::String(String::from(ENROLLMENT_BINDING_DOMAIN)),
    );
    let canonical = JsonValue::Object(map)
        .to_canonical_string()
        .map_err(|_| ApproverError::CanonicalEncode("failed to serialize enrollment binding"))?;
    let bytes = canonical.into_bytes();
    let digest = try_sha512(&bytes)
        .map_err(|_| ApproverError::CanonicalEncode("failed to hash enrollment binding"))?;
    Ok((bytes, digest))
}

fn canonicalize_snapshot_enrollments(
    tenant_id: &TenantId,
    mut enrollments: Vec<ApproverEnrollment>,
) -> Result<(Vec<ApproverEnrollment>, usize, Vec<u8>, Sha512Digest), ApproverError> {
    if tenant_id.is_nil() {
        return Err(ApproverError::InvalidEnrollment(
            "approver set snapshot tenant_id cannot be the nil UUID",
        ));
    }
    if enrollments.is_empty() {
        return Err(ApproverError::InvalidEnrollment(
            "approver set snapshot cannot be empty",
        ));
    }
    enrollments.sort_by(|a, b| {
        a.principal_id
            .cmp(&b.principal_id)
            .then_with(|| a.key_id.cmp(&b.key_id))
    });

    let mut seen_key_ids = BTreeSet::new();
    let mut seen_component_key_ids = BTreeSet::new();
    let mut seen_component_public_keys = BTreeSet::new();
    let mut eligible_humans = BTreeSet::new();
    for enrollment in &enrollments {
        if !seen_key_ids.insert(enrollment.key_id.as_str()) {
            return Err(ApproverError::InvalidEnrollment(
                "duplicate composite key_id in approver set snapshot",
            ));
        }
        for component in &enrollment.components {
            if !seen_component_key_ids.insert(component.key_id.as_str()) {
                return Err(ApproverError::InvalidEnrollment(
                    "duplicate component key_id across enrollments in approver set snapshot",
                ));
            }
            if !seen_component_public_keys.insert((
                component.algorithm.as_str(),
                component.public_key.as_slice(),
            )) {
                return Err(ApproverError::InvalidEnrollment(
                    "duplicate component public key across enrollments in approver set snapshot",
                ));
            }
        }
        if !enrollment.revoked {
            eligible_humans.insert(enrollment.principal_id.as_str());
        }
    }
    if eligible_humans.is_empty() {
        return Err(ApproverError::InvalidEnrollment(
            "approver set snapshot must contain at least one non-revoked human",
        ));
    }

    let mut root = BTreeMap::new();
    root.insert(
        String::from("schema_version"),
        JsonValue::String(String::from(APPROVER_OBJECT_SCHEMA_VERSION)),
    );
    root.insert(
        String::from("domain"),
        JsonValue::String(String::from(APPROVER_SET_DOMAIN)),
    );
    root.insert(
        String::from("tenant_id"),
        JsonValue::String(String::from(tenant_id.as_str())),
    );
    root.insert(
        String::from("enrollments"),
        JsonValue::Array(
            enrollments
                .iter()
                .map(|e| {
                    enrollment_json(
                        &e.principal_id,
                        &e.key_id,
                        e.suite,
                        &e.components,
                        Some(e.revoked),
                    )
                })
                .collect(),
        ),
    );
    let canonical = JsonValue::Object(root)
        .to_canonical_string()
        .map_err(|_| ApproverError::CanonicalEncode("failed to serialize approver snapshot"))?;
    let canonical_bytes = canonical.into_bytes();
    let snapshot_digest = try_sha512(&canonical_bytes)
        .map_err(|_| ApproverError::CanonicalEncode("failed to hash approver snapshot"))?;

    let distinct_eligible_humans = eligible_humans.len();
    drop(eligible_humans);
    drop(seen_component_public_keys);
    drop(seen_component_key_ids);
    drop(seen_key_ids);

    Ok((
        enrollments,
        distinct_eligible_humans,
        canonical_bytes,
        snapshot_digest,
    ))
}

/// Encode the canonical MCJ-1 governance-authentication subject signed under
/// [`SignatureDomain::TrustRootUpdate`] to authenticate an [`ApproverSetSnapshot`].
///
/// # Errors
///
/// Returns [`ApproverError::InvalidEnrollment`] if `tenant_id` is nil, or
/// [`ApproverError::CanonicalEncode`] if canonical serialization fails.
pub fn encode_approver_set_auth_subject(
    tenant_id: &TenantId,
    governance_root_epoch: u64,
    snapshot_digest: Sha512Digest,
) -> Result<Vec<u8>, ApproverError> {
    if tenant_id.is_nil() {
        return Err(ApproverError::InvalidEnrollment(
            "approver set authentication tenant_id cannot be the nil UUID",
        ));
    }
    let mut map = BTreeMap::new();
    map.insert(
        String::from("schema_version"),
        JsonValue::String(String::from(APPROVER_OBJECT_SCHEMA_VERSION)),
    );
    map.insert(
        String::from("domain"),
        JsonValue::String(String::from(APPROVER_SET_AUTH_DOMAIN)),
    );
    map.insert(
        String::from("tenant_id"),
        JsonValue::String(String::from(tenant_id.as_str())),
    );
    map.insert(
        String::from("governance_root_epoch"),
        JsonValue::Int(checked_mcj1_u64(governance_root_epoch)?),
    );
    map.insert(
        String::from("approver_set_digest"),
        JsonValue::String(format!("sha512:{}", snapshot_digest.to_hex())),
    );
    let canonical = JsonValue::Object(map).to_canonical_string().map_err(|_| {
        ApproverError::CanonicalEncode("failed to serialize approver set auth subject")
    })?;
    Ok(canonical.into_bytes())
}

/// Immutable, governance-authenticated, tenant-bound, stable-principal-sorted snapshot of
/// hardware-attested approver key-sets.
///
/// Constructible exclusively via [`ApproverSetSnapshot::verify_signed`], preventing callers from
/// injecting unauthenticated enrollments or unsigned approver sets into verification or ceremony
/// flows:
///
/// ```compile_fail
/// use munio_approver_verify::enrollment::ApproverSetSnapshot;
///
/// fn cannot_forge(s: ApproverSetSnapshot) {
///     let _ = ApproverSetSnapshot { ..s };
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApproverSetSnapshot {
    tenant_id: TenantId,
    governance_root_binding: GovernanceTrustRootBinding,
    enrollments: Vec<ApproverEnrollment>,
    distinct_eligible_humans: usize,
    canonical_bytes: Vec<u8>,
    snapshot_digest: Sha512Digest,
}

impl ApproverSetSnapshot {
    /// Compute the deterministic canonical MCJ-1 bytes and SHA-512 `approver_set_digest` for
    /// `(tenant_id, enrollments)` prior to governance signing.
    ///
    /// This helper validates uniqueness and active-human invariants without minting an
    /// authenticated [`ApproverSetSnapshot`].
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidEnrollment`] or [`ApproverError::CanonicalEncode`] on any
    /// structural or encoding defect.
    pub fn canonical_snapshot_bytes(
        tenant_id: &TenantId,
        enrollments: Vec<ApproverEnrollment>,
    ) -> Result<(Vec<u8>, Sha512Digest), ApproverError> {
        let (_, _, canonical_bytes, snapshot_digest) =
            canonicalize_snapshot_enrollments(tenant_id, enrollments)?;
        Ok((canonical_bytes, snapshot_digest))
    }

    /// Construct a governance-authenticated, tenant-bound snapshot sorted stably by
    /// `(principal_id, key_id)` from individually verified [`VerifiedApproverEnrollment`] records.
    ///
    /// Enforces:
    /// - non-nil `tenant_id`,
    /// - every [`VerifiedApproverEnrollment`] matches `tenant_id` and `trust_root.binding()`,
    /// - globally unique composite `key_id`, component `key_id`, and component
    ///   `(algorithm, public_key)` across all enrollments (active and revoked),
    /// - at least one non-revoked human principal, and
    /// - valid governance co-signature (`snapshot_governance_envelope`) over
    ///   [`encode_approver_set_auth_subject`] under `trust_root` and
    ///   [`SignatureDomain::TrustRootUpdate`].
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidEnrollment`] on structural defects,
    /// [`ApproverError::CryptoPolicy`] if `munio-crypto` policy validation refuses the governance
    /// suite/epoch/selection combination, or [`ApproverError::EnrollmentAuthenticationFailed`] if
    /// any enrollment tenant/trust-root binding or the snapshot governance signature fails
    /// verification.
    pub fn verify_signed(
        tenant_id: TenantId,
        verified_enrollments: Vec<VerifiedApproverEnrollment>,
        snapshot_governance_envelope: &CoSignatureEnvelope,
        trust_root: &GovernanceTrustRoot,
        profile_epoch: u64,
        profile_selection: Option<&VerifiedProfileSelection>,
        signature_verifier: &dyn SignatureVerifier,
    ) -> Result<Self, ApproverError> {
        let expected_binding = trust_root.binding();
        let mut enrollments = Vec::new();
        for verified in verified_enrollments {
            if verified.tenant_id != tenant_id {
                return Err(ApproverError::EnrollmentAuthenticationFailed(
                    "verified enrollment tenant_id does not match snapshot tenant_id",
                ));
            }
            if verified.governance_root_binding != expected_binding {
                return Err(ApproverError::EnrollmentAuthenticationFailed(
                    "verified enrollment trust root does not match snapshot governance trust root",
                ));
            }
            enrollments.push(verified.enrollment);
        }

        let (enrollments, distinct_eligible_humans, canonical_bytes, snapshot_digest) =
            canonicalize_snapshot_enrollments(&tenant_id, enrollments)?;

        let expected_auth_subject =
            encode_approver_set_auth_subject(&tenant_id, trust_root.root_epoch(), snapshot_digest)?;
        if snapshot_governance_envelope.canonical_subject != expected_auth_subject {
            return Err(ApproverError::EnrollmentAuthenticationFailed(
                "approver set governance envelope subject does not match canonical snapshot",
            ));
        }
        let _ = verify_cosignature_envelope_with_policy(
            snapshot_governance_envelope,
            trust_root.governance_suite().profile(),
            SignatureDomain::TrustRootUpdate,
            trust_root.governance_suite(),
            profile_epoch,
            profile_selection,
            None,
            Some(&expected_binding),
            None,
            trust_root.trusted_keys(),
            signature_verifier,
        )
        .map_err(|err| match err {
            PolicyVerifyError::Policy(policy_err) => ApproverError::CryptoPolicy(policy_err),
            _ => ApproverError::EnrollmentAuthenticationFailed(
                "approver set governance signature verification failed",
            ),
        })?;

        Ok(Self {
            tenant_id,
            governance_root_binding: expected_binding,
            enrollments,
            distinct_eligible_humans,
            canonical_bytes,
            snapshot_digest,
        })
    }

    /// Owning tenant identifier bound inside this snapshot and its [`Self::snapshot_digest`].
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Governance trust-root binding that authenticated this snapshot and every enrollment in it.
    #[must_use]
    pub const fn governance_root_binding(&self) -> &GovernanceTrustRootBinding {
        &self.governance_root_binding
    }

    /// Canonical MCJ-1 UTF-8 bytes hashed to produce [`Self::snapshot_digest`].
    #[must_use]
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.canonical_bytes
    }

    /// Immutable SHA-512 digest (`approver_set_digest`).
    #[must_use]
    pub const fn snapshot_digest(&self) -> Sha512Digest {
        self.snapshot_digest
    }

    /// Count of distinct non-revoked eligible human principals (`N`).
    #[must_use]
    pub const fn distinct_eligible_humans(&self) -> usize {
        self.distinct_eligible_humans
    }

    /// Stable-sorted enrolled key-set records.
    #[must_use]
    pub fn enrollments(&self) -> &[ApproverEnrollment] {
        &self.enrollments
    }

    /// Resolve a non-revoked enrollment matching both `key_id` and `principal_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::ApproverNotEnrolled`] if no enrollment matches both `key_id` and
    /// `principal_id`, or [`ApproverError::KeyRevoked`] if the matching enrollment is revoked.
    pub fn resolve_active(
        &self,
        key_id: &str,
        principal_id: &PrincipalId,
    ) -> Result<&ApproverEnrollment, ApproverError> {
        let enrollment = self
            .enrollments
            .iter()
            .find(|e| e.key_id == key_id && e.principal_id == *principal_id)
            .ok_or(ApproverError::ApproverNotEnrolled)?;
        if enrollment.revoked {
            return Err(ApproverError::KeyRevoked);
        }
        Ok(enrollment)
    }
}

/// Raw construction parameters for a tenant-bound pinned [`ApprovalPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalPolicyInput {
    /// Owning tenant identifier bound into this policy and its digests.
    pub tenant_id: TenantId,
    /// Required M-of-N human quorum.
    pub quorum: QuorumSpec,
    /// Mandatory requester/approver separation flag (must be `true`).
    pub enforce_requester_separation: bool,
    /// Cryptographic profile governing signature verification.
    pub profile: CryptoProfile,
    /// Required signature suite for approver attestations.
    pub suite: SignatureSuite,
    /// Expected assurance label for envelopes under this policy.
    pub assurance_label: AssuranceLabel,
    /// Per-signature hardware activation and custody policy.
    pub activation_policy: HardwareActivationPolicy,
    /// Maximum allowed subject validity duration in seconds (`1..=MAX_SUBJECT_VALIDITY_SECS`).
    pub max_validity_secs: u64,
    /// Minimum required monotonic recovery generation.
    pub min_recovery_generation: u64,
    /// Minimum required monotonic trust epoch.
    pub min_trust_epoch: u64,
    /// Minimum required monotonic revocation epoch.
    pub min_revocation_epoch: u64,
    /// Minimum required monotonic profile epoch.
    pub min_profile_epoch: u64,
    /// Minimum required monotonic key-set epoch.
    pub min_key_set_epoch: u64,
}

/// Immutable tenant-bound pinned approval policy with deterministic SHA-512
/// `approval_policy_digest` and SHA-256 compatibility `approval_policy_revision`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalPolicy {
    input: ApprovalPolicyInput,
    canonical_bytes: Vec<u8>,
    policy_revision: Sha256Digest,
    policy_digest: Sha512Digest,
}

impl ApprovalPolicy {
    /// Validate `input` and compute `approval_policy_revision = sha256(MCJ-1(policy))` and
    /// `approval_policy_digest = sha512(MCJ-1(policy))`.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidPolicy`] if `tenant_id` is nil, requester separation is
    /// disabled, activation policy is weakened, `max_validity_secs` is zero or exceeds
    /// [`MAX_SUBJECT_VALIDITY_SECS`], or `suite` does not belong to `profile`.
    pub fn new(input: ApprovalPolicyInput) -> Result<Self, ApproverError> {
        if input.tenant_id.is_nil() {
            return Err(ApproverError::InvalidPolicy(
                "approval policy tenant_id cannot be the nil UUID",
            ));
        }
        if !input.enforce_requester_separation {
            return Err(ApproverError::InvalidPolicy(
                "requester/approver separation is mandatory",
            ));
        }
        input.activation_policy.validate()?;
        if input.max_validity_secs == 0 || input.max_validity_secs > MAX_SUBJECT_VALIDITY_SECS {
            return Err(ApproverError::InvalidPolicy(
                "max_validity_secs must be within 1..=86400 seconds",
            ));
        }
        if input.activation_policy.max_activation_age_secs > input.max_validity_secs {
            return Err(ApproverError::InvalidPolicy(
                "max_activation_age_secs cannot exceed max_validity_secs",
            ));
        }
        if input.suite.as_suite_id().profile() != input.profile {
            return Err(ApproverError::InvalidPolicy(
                "signature suite does not belong to the declared cryptographic profile",
            ));
        }

        let mut map = BTreeMap::new();
        map.insert(
            String::from("schema_version"),
            JsonValue::String(String::from(APPROVER_OBJECT_SCHEMA_VERSION)),
        );
        map.insert(
            String::from("domain"),
            JsonValue::String(String::from(APPROVAL_POLICY_DOMAIN)),
        );
        map.insert(
            String::from("tenant_id"),
            JsonValue::String(String::from(input.tenant_id.as_str())),
        );
        let mut q = BTreeMap::new();
        q.insert(
            String::from("m"),
            JsonValue::Int(checked_mcj1_u64(input.quorum.required() as u64)?),
        );
        q.insert(
            String::from("n"),
            JsonValue::Int(checked_mcj1_u64(input.quorum.eligible() as u64)?),
        );
        map.insert(String::from("quorum"), JsonValue::Object(q));
        map.insert(
            String::from("enforce_requester_separation"),
            JsonValue::Bool(input.enforce_requester_separation),
        );
        map.insert(
            String::from("profile"),
            JsonValue::String(String::from(input.profile.as_str())),
        );
        map.insert(
            String::from("suite_id"),
            JsonValue::String(String::from(input.suite.as_str())),
        );
        map.insert(
            String::from("assurance_label"),
            JsonValue::String(String::from(input.assurance_label.as_str())),
        );
        let mut act = BTreeMap::new();
        act.insert(
            String::from("require_pin"),
            JsonValue::Bool(input.activation_policy.require_pin),
        );
        act.insert(
            String::from("require_per_signature_presence"),
            JsonValue::Bool(input.activation_policy.require_per_signature_presence),
        );
        act.insert(
            String::from("require_certified_non_exportable"),
            JsonValue::Bool(input.activation_policy.require_certified_non_exportable),
        );
        act.insert(
            String::from("allow_local_sealed_pq_software"),
            JsonValue::Bool(input.activation_policy.allow_local_sealed_pq_software),
        );
        act.insert(
            String::from("max_activation_age_secs"),
            JsonValue::Int(checked_mcj1_u64(
                input.activation_policy.max_activation_age_secs,
            )?),
        );
        map.insert(String::from("activation_policy"), JsonValue::Object(act));
        map.insert(
            String::from("max_validity_secs"),
            JsonValue::Int(checked_mcj1_u64(input.max_validity_secs)?),
        );
        map.insert(
            String::from("min_recovery_generation"),
            JsonValue::Int(checked_mcj1_u64(input.min_recovery_generation)?),
        );
        map.insert(
            String::from("min_trust_epoch"),
            JsonValue::Int(checked_mcj1_u64(input.min_trust_epoch)?),
        );
        map.insert(
            String::from("min_revocation_epoch"),
            JsonValue::Int(checked_mcj1_u64(input.min_revocation_epoch)?),
        );
        map.insert(
            String::from("min_profile_epoch"),
            JsonValue::Int(checked_mcj1_u64(input.min_profile_epoch)?),
        );
        map.insert(
            String::from("min_key_set_epoch"),
            JsonValue::Int(checked_mcj1_u64(input.min_key_set_epoch)?),
        );

        let canonical = JsonValue::Object(map)
            .to_canonical_string()
            .map_err(|_| ApproverError::CanonicalEncode("failed to serialize approval policy"))?;
        let canonical_bytes = canonical.into_bytes();
        let policy_revision = try_sha256(&canonical_bytes).map_err(|_| {
            ApproverError::CanonicalEncode("failed to hash approval policy SHA-256")
        })?;
        let policy_digest = try_sha512(&canonical_bytes)
            .map_err(|_| ApproverError::CanonicalEncode("failed to hash approval policy"))?;

        Ok(Self {
            input,
            canonical_bytes,
            policy_revision,
            policy_digest,
        })
    }

    /// Borrow validated policy parameters.
    #[must_use]
    pub const fn fields(&self) -> &ApprovalPolicyInput {
        &self.input
    }

    /// Canonical MCJ-1 UTF-8 bytes hashed to produce [`Self::policy_revision`] and
    /// [`Self::policy_digest`].
    #[must_use]
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.canonical_bytes
    }

    /// Immutable compatibility SHA-256 revision digest (`approval_policy_revision`).
    #[must_use]
    pub const fn policy_revision(&self) -> Sha256Digest {
        self.policy_revision
    }

    /// Immutable SHA-512 digest (`approval_policy_digest`).
    #[must_use]
    pub const fn policy_digest(&self) -> Sha512Digest {
        self.policy_digest
    }

    /// Validate that `snapshot` belongs to the same tenant, can satisfy this policy's exact `N`
    /// eligible human count, and leaves at least `M` distinct eligible non-requester humans for
    /// `requester`.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidPolicy`] if `snapshot.tenant_id() != &self.input.tenant_id`,
    /// `snapshot.distinct_eligible_humans() != quorum.n`, or requester separation makes the quorum
    /// mathematically impossible.
    pub fn validate_against_snapshot(
        &self,
        snapshot: &ApproverSetSnapshot,
        requester: &PrincipalId,
    ) -> Result<(), ApproverError> {
        if *snapshot.tenant_id() != self.input.tenant_id {
            return Err(ApproverError::InvalidPolicy(
                "approver set snapshot tenant_id does not match approval policy tenant_id",
            ));
        }
        if snapshot.distinct_eligible_humans() != self.input.quorum.eligible() {
            return Err(ApproverError::InvalidPolicy(
                "policy quorum n must equal distinct eligible human count in snapshot",
            ));
        }
        let non_requester_eligible = snapshot
            .enrollments()
            .iter()
            .filter(|e| !e.is_revoked() && e.principal_id() != requester)
            .map(ApproverEnrollment::principal_id)
            .collect::<BTreeSet<_>>()
            .len();
        if non_requester_eligible < self.input.quorum.required() {
            return Err(ApproverError::InvalidPolicy(
                "impossible quorum after excluding requester principal",
            ));
        }
        Ok(())
    }
}

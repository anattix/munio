//! Approver key custody, immutable principal-sorted enrollment snapshots, and pinned approval
//! policies.
//!
//! Classical approval keys remain non-exportable hardware keys (`HardwareToken` or `TenantHsm`).
//! Post-quantum components may reside in a tenant-controlled HSM or an explicitly labeled
//! tenant-local sealed signing service (`TenantLocalSealedSoftware`). Management-plane software
//! custody is unconditionally refused.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use munio_contracts::digest::{Sha256Digest, Sha512Digest};
use munio_contracts::envelope_frame::check_component_order;
use munio_contracts::ids::{PrincipalId, TenantId, is_canonical_identifier};
use munio_contracts::mcj1::JsonValue;
use munio_crypto::digest::{try_sha256, try_sha512};
use munio_crypto::registry::{AssuranceLabel, CryptoProfile, SignatureSuite};
use munio_crypto::verify::TrustedComponentKey;

use crate::error::ApproverError;
use crate::subject::{QuorumSpec, checked_mcj1_u64};

/// Maximum permitted validity window for a single authorization subject (24 hours).
pub const MAX_SUBJECT_VALIDITY_SECS: u64 = 86_400;

/// Normative schema version for hashed enrollment, approver-set, and policy objects.
pub const APPROVER_OBJECT_SCHEMA_VERSION: &str = "0.1";

/// Normative domain-separation string for [`ApproverEnrollment`] binding digests.
pub const ENROLLMENT_BINDING_DOMAIN: &str = "munio/auth01/enrollment/01";

/// Normative domain-separation string for [`ApproverSetSnapshot`] digests.
pub const APPROVER_SET_DOMAIN: &str = "munio/auth01/approver-set/01";

/// Normative domain-separation string for [`ApprovalPolicy`] digests.
pub const APPROVAL_POLICY_DOMAIN: &str = "munio/auth01/approval-policy/01";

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
}

impl HardwareActivationPolicy {
    /// Validate policy invariants.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidPolicy`] if `require_pin`,
    /// `require_per_signature_presence`, or `require_certified_non_exportable` is disabled.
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
        Ok(())
    }

    /// Verify that a component's `(suite, algorithm, custody, certified_non_exportable)` satisfies
    /// this policy and non-negotiable separation invariants.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::CustodyViolation`] if `algorithm` does not belong to `suite`, if
    /// management-plane custody is attempted, if a classical component (as classified by
    /// [`SignatureSuite::is_classical_component`]) is not hardware-backed, if a hardware key lacks
    /// non-exportable certification, or if local-sealed PQ software is disallowed by policy.
    pub fn check_component_custody(
        &self,
        suite: SignatureSuite,
        algorithm: &str,
        custody: ComponentCustody,
        certified_non_exportable: bool,
    ) -> Result<(), ApproverError> {
        if !suite.component_algorithms().contains(&algorithm) {
            return Err(ApproverError::CustodyViolation(
                "component algorithm does not belong to declared signature suite",
            ));
        }
        match custody {
            ComponentCustody::ManagementPlaneSoftware => Err(ApproverError::CustodyViolation(
                "management-plane software keys cannot perform tenant authorization",
            )),
            ComponentCustody::TenantLocalSealedSoftware => {
                if suite.is_classical_component(algorithm) {
                    return Err(ApproverError::CustodyViolation(
                        "classical approval keys must remain hardware-backed",
                    ));
                }
                if !self.allow_local_sealed_pq_software {
                    return Err(ApproverError::CustodyViolation(
                        "policy disallows local-sealed software custody for PQ components",
                    ));
                }
                Ok(())
            }
            ComponentCustody::HardwareToken | ComponentCustody::TenantHsm => {
                if self.require_certified_non_exportable && !certified_non_exportable {
                    return Err(ApproverError::CustodyViolation(
                        "hardware approval key lacks certified non-exportability",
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
    /// or the minimum-one-hardware-component invariant fails.
    pub fn check_suite_custodies(
        &self,
        suite: SignatureSuite,
        components: &[(&str, ComponentCustody, bool)],
    ) -> Result<(), ApproverError> {
        let observed_algs: Vec<&str> = components.iter().map(|(alg, _, _)| *alg).collect();
        check_component_order(suite.component_algorithms(), &observed_algs).map_err(|_| {
            ApproverError::CustodyViolation("component algorithms do not match suite order")
        })?;
        let mut has_hardware_component = false;
        for &(algorithm, custody, certified_non_exportable) in components {
            self.check_component_custody(suite, algorithm, custody, certified_non_exportable)?;
            if custody.is_hardware_backed() {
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

/// Enrolled public key material and real custody metadata for a single signature component.
///
/// # Trust Boundary
///
/// `custody` and `certified_non_exportable` record hardware-custody assertions validated at
/// enrollment time and committed into [`ApproverEnrollment::binding_digest`] and
/// [`ApproverSetSnapshot::snapshot_digest`]. Because [`crate::subject::ApproverAttestation`]
/// does not carry an executor-verifiable hardware activation assertion or device attestation
/// certificate chain, execution-time hardware provenance and per-signature PIN/presence
/// enforcement rely on trusted enrollment vetting and a trustworthy hardware device/backend.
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
}

/// Single enrolled composite key-set bound to one canonical human principal.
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
        let custody_tuples: Vec<(&str, ComponentCustody, bool)> = components
            .iter()
            .map(|c| (c.algorithm.as_str(), c.custody, c.certified_non_exportable))
            .collect();
        baseline_custody.check_suite_custodies(suite, &custody_tuples)?;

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
        let custody_tuples: Vec<(&str, ComponentCustody, bool)> = self
            .components
            .iter()
            .map(|c| (c.algorithm.as_str(), c.custody, c.certified_non_exportable))
            .collect();
        policy.check_suite_custodies(self.suite, &custody_tuples)
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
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

/// Immutable, tenant-bound, stable-principal-sorted snapshot of enrolled approver key-sets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApproverSetSnapshot {
    tenant_id: TenantId,
    enrollments: Vec<ApproverEnrollment>,
    distinct_eligible_humans: usize,
    canonical_bytes: Vec<u8>,
    snapshot_digest: Sha512Digest,
}

impl ApproverSetSnapshot {
    /// Construct a canonical tenant-bound snapshot sorted stably by `(principal_id, key_id)`.
    ///
    /// Enforces a non-nil `tenant_id`, globally unique composite `key_id` values, globally unique
    /// component `key_id` values, and globally unique component `(algorithm, public_key)` pairs
    /// across **all** enrollments (both active and revoked, preventing hardware-identity aliasing
    /// and revocation-alias bypasses), and computes `approver_set_digest` as
    /// `sha512(MCJ-1(snapshot))` with `tenant_id` cryptographically committed inside the digest.
    /// Multiple distinct keys bound to the same human principal are allowed and collapse to a
    /// single distinct eligible human for quorum counting.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidEnrollment`] if `tenant_id` is nil, `enrollments` is empty,
    /// contains duplicate composite `key_id` values, reuses any component `key_id` or
    /// `(algorithm, public_key)` across enrollments (including revoked entries), or has zero
    /// active (non-revoked) eligible humans.
    pub fn new(
        tenant_id: TenantId,
        mut enrollments: Vec<ApproverEnrollment>,
    ) -> Result<Self, ApproverError> {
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

        Ok(Self {
            tenant_id,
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

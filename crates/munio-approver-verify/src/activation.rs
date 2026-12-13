//! Pure, signing-free verification of device-signed per-approval hardware activation assertions.
//!
//! This `#![no_std]` (`alloc`) module carries zero `munio-custody` or private-key dependencies so
//! both the tenant approver ceremony (`munio-approver`) and independent executors
//! (`munio-approver-verify`) verify the exact same canonical preimage, domain separation, hardware
//! custody/policy bindings, and device signature.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use munio_contracts::digest::Sha512Digest;
use munio_contracts::envelope_frame::write_lp;
use munio_contracts::ids::PrincipalId;
use munio_contracts::mcj1::{JsonValue, MCJ1_MAX_SAFE_INT};
use munio_crypto::digest::try_sha512;
use munio_crypto::registry::{SignatureDomain, SignatureSuite};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::signature_context;

use crate::enrollment::{
    APPROVER_OBJECT_SCHEMA_VERSION, ApproverEnrollment, ComponentCustodyRecord,
    HardwareActivationPolicy,
};
use crate::error::ApproverError;

/// Normative domain-separation string for challenge-response hardware activation assertions.
pub const HARDWARE_ACTIVATION_DOMAIN: &str = "munio/auth01/hw-activation/01";

/// Normative domain-separation string for computing [`DeviceActivationAssertion::evidence_digest`].
pub const HARDWARE_ACTIVATION_DIGEST_DOMAIN: &str = "munio/auth01/hw-activation-digest/01";

/// Dedicated UTF-8 signature context prefix for context-bearing PQ algorithms signing
/// [`DeviceActivationAssertion`] preimages (strictly disjoint from `"munio/01/"` attestation
/// signing contexts).
pub const HARDWARE_ACTIVATION_CONTEXT_PREFIX: &str = "munio/01/hw-activation/";

/// Device-signed assertion returned by a hardware token or HSM in response to a fresh
/// activation challenge and carried with [`crate::verifier::SignedApproval`] to the executor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceActivationAssertion {
    /// Exact SHA-512 subject digest (`H`) displayed to and confirmed by the human approver.
    pub subject_digest: Sha512Digest,
    /// Fresh 32-byte challenge nonce generated for this approval ceremony.
    pub challenge_nonce: [u8; 32],
    /// Trusted activation issuance timestamp (seconds since Unix epoch).
    pub issued_at_unix_secs: u64,
    /// Human principal bound to this activation.
    pub principal_id: PrincipalId,
    /// Enrolled composite key-set identifier.
    pub key_id: String,
    /// Signature domain bound into the activation assertion.
    pub domain: SignatureDomain,
    /// Co-signature suite bound into the activation assertion.
    pub suite: SignatureSuite,
    /// Whether PIN / user verification succeeded for this ceremony.
    pub pin_verified: bool,
    /// Whether fresh per-signature physical presence occurred (cached touch must be `false`).
    pub per_signature_presence_verified: bool,
    /// Algorithm of the enrolled hardware component that signed this assertion.
    pub hardware_component_algorithm: String,
    /// Key ID of the enrolled hardware component that signed this assertion.
    pub hardware_component_key_id: String,
    /// Real attested custody and hardware policy status per component in exact suite order.
    pub component_custodies: Vec<ComponentCustodyRecord>,
    /// Signature produced by the enrolled hardware component key over
    /// [`encode_activation_assertion_preimage`].
    pub device_signature: Vec<u8>,
}

impl DeviceActivationAssertion {
    /// Compute the deterministic SHA-512 commitment digest over both the canonical length-prefixed
    /// preimage and `self.device_signature`, bound inside
    /// [`crate::subject::ApproverAttestation::activation_assertion_digest`].
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::ActivationRequired`] if `device_signature` is empty, or
    /// [`ApproverError::CanonicalEncode`] if preimage encoding or SHA-512 hashing fails.
    pub fn evidence_digest(&self) -> Result<Sha512Digest, ApproverError> {
        if self.device_signature.is_empty() {
            return Err(ApproverError::ActivationRequired(
                "device activation assertion signature cannot be empty",
            ));
        }
        let preimage = encode_activation_assertion_preimage(self)?;
        let mut framed = Vec::new();
        write_lp(&mut framed, HARDWARE_ACTIVATION_DIGEST_DOMAIN.as_bytes()).map_err(|_| {
            ApproverError::CanonicalEncode("failed to frame activation digest domain")
        })?;
        write_lp(&mut framed, &preimage).map_err(|_| {
            ApproverError::CanonicalEncode("failed to frame activation digest preimage")
        })?;
        write_lp(&mut framed, &self.device_signature).map_err(|_| {
            ApproverError::CanonicalEncode("failed to frame activation digest signature")
        })?;
        try_sha512(&framed)
            .map_err(|_| ApproverError::CanonicalEncode("failed to hash activation evidence"))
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

/// Derive the dedicated hardware-activation signature context for `(domain, algorithm)`.
///
/// Algorithms that do not take an explicit signature context (such as `ed25519`) receive `None`
/// (relying on the disjoint length-prefixed [`encode_activation_assertion_preimage`] framing),
/// while context-bearing post-quantum algorithms (`ml-dsa-*`, `slh-dsa-*`) receive the dedicated
/// context `"munio/01/hw-activation/" + domain`, which is strictly disjoint from the
/// `"munio/01/" + domain` attestation signing context.
///
/// # Errors
///
/// Returns [`ApproverError::SignatureVerify`] if `algorithm` is unrecognized by `munio-crypto`.
pub fn activation_signature_context(
    domain: SignatureDomain,
    algorithm: &str,
) -> Result<Option<Vec<u8>>, ApproverError> {
    let base = signature_context(domain, algorithm).map_err(ApproverError::SignatureVerify)?;
    if base.is_none() {
        return Ok(None);
    }
    Ok(Some(
        format!("{HARDWARE_ACTIVATION_CONTEXT_PREFIX}{}", domain.as_str()).into_bytes(),
    ))
}

/// Encode the canonical length-prefixed, domain-separated preimage signed by the hardware device
/// for a [`DeviceActivationAssertion`]:
///
/// `LP("munio/auth01/hw-activation/01") || LP(domain) || LP(suite_id) ||
///  LP(hardware_component_algorithm) || LP(MCJ-1(assertion))`
///
/// Because every composite attestation preimage begins with `LP("munio/sign/01")`, activation
/// assertion signatures are cryptographically domain-separated from attestation signatures even
/// when sharing the same hardware component key.
///
/// # Errors
///
/// Returns [`ApproverError::CanonicalEncode`] if `issued_at_unix_secs` is not a positive safe
/// integer or if MCJ-1 canonicalization or length-prefixed framing fails.
pub fn encode_activation_assertion_preimage(
    assertion: &DeviceActivationAssertion,
) -> Result<Vec<u8>, ApproverError> {
    if assertion.issued_at_unix_secs == 0
        || i128::from(assertion.issued_at_unix_secs) > i128::from(MCJ1_MAX_SAFE_INT)
    {
        return Err(ApproverError::CanonicalEncode(
            "activation assertion issued_at_unix_secs must be a positive safe integer",
        ));
    }
    let issued_i64 = i64::try_from(assertion.issued_at_unix_secs)
        .map_err(|_| ApproverError::CanonicalEncode("activation timestamp out of safe range"))?;
    let mut map = BTreeMap::new();
    map.insert(
        String::from("schema_version"),
        JsonValue::String(String::from(APPROVER_OBJECT_SCHEMA_VERSION)),
    );
    map.insert(
        String::from("domain"),
        JsonValue::String(String::from(HARDWARE_ACTIVATION_DOMAIN)),
    );
    map.insert(
        String::from("subject_digest"),
        JsonValue::String(format!("sha512:{}", assertion.subject_digest.to_hex())),
    );
    map.insert(
        String::from("challenge_nonce_hex"),
        JsonValue::String(hex_lower(&assertion.challenge_nonce)),
    );
    map.insert(
        String::from("issued_at_unix_secs"),
        JsonValue::Int(issued_i64),
    );
    map.insert(
        String::from("principal_id"),
        JsonValue::String(String::from(assertion.principal_id.as_str())),
    );
    map.insert(
        String::from("key_id"),
        JsonValue::String(assertion.key_id.clone()),
    );
    map.insert(
        String::from("signature_domain"),
        JsonValue::String(String::from(assertion.domain.as_str())),
    );
    map.insert(
        String::from("suite_id"),
        JsonValue::String(String::from(assertion.suite.as_str())),
    );
    map.insert(
        String::from("pin_verified"),
        JsonValue::Bool(assertion.pin_verified),
    );
    map.insert(
        String::from("per_signature_presence_verified"),
        JsonValue::Bool(assertion.per_signature_presence_verified),
    );
    map.insert(
        String::from("hardware_component_algorithm"),
        JsonValue::String(assertion.hardware_component_algorithm.clone()),
    );
    map.insert(
        String::from("hardware_component_key_id"),
        JsonValue::String(assertion.hardware_component_key_id.clone()),
    );
    let custodies = assertion
        .component_custodies
        .iter()
        .map(|rec| {
            let mut cm = BTreeMap::new();
            cm.insert(
                String::from("algorithm"),
                JsonValue::String(rec.algorithm.clone()),
            );
            cm.insert(
                String::from("custody"),
                JsonValue::String(String::from(rec.custody.as_str())),
            );
            cm.insert(
                String::from("certified_non_exportable"),
                JsonValue::Bool(rec.certified_non_exportable),
            );
            cm.insert(
                String::from("enforced_pin_policy"),
                JsonValue::String(String::from(rec.enforced_pin_policy.as_str())),
            );
            cm.insert(
                String::from("enforced_presence_policy"),
                JsonValue::String(String::from(rec.enforced_presence_policy.as_str())),
            );
            JsonValue::Object(cm)
        })
        .collect();
    map.insert(
        String::from("component_custodies"),
        JsonValue::Array(custodies),
    );
    let canonical = JsonValue::Object(map)
        .to_canonical_string()
        .map_err(|_| ApproverError::CanonicalEncode("failed to serialize activation assertion"))?;
    let mut preimage = Vec::new();
    write_lp(&mut preimage, HARDWARE_ACTIVATION_DOMAIN.as_bytes())
        .map_err(|_| ApproverError::CanonicalEncode("failed to frame activation domain"))?;
    write_lp(&mut preimage, assertion.domain.as_str().as_bytes())
        .map_err(|_| ApproverError::CanonicalEncode("failed to frame activation sig domain"))?;
    write_lp(&mut preimage, assertion.suite.as_str().as_bytes())
        .map_err(|_| ApproverError::CanonicalEncode("failed to frame activation suite"))?;
    write_lp(
        &mut preimage,
        assertion.hardware_component_algorithm.as_bytes(),
    )
    .map_err(|_| ApproverError::CanonicalEncode("failed to frame activation algorithm"))?;
    write_lp(&mut preimage, canonical.as_bytes())
        .map_err(|_| ApproverError::CanonicalEncode("failed to frame activation payload"))?;
    Ok(preimage)
}

/// Cryptographically verify a [`DeviceActivationAssertion`] against an authenticated
/// [`ApproverEnrollment`], pinned [`HardwareActivationPolicy`], expected authorization subject,
/// domain, and suite, returning its canonical [`DeviceActivationAssertion::evidence_digest`].
///
/// Enforces:
/// - policy invariants (`require_pin`, `require_per_signature_presence`,
///   `require_certified_non_exportable`, bounded `max_activation_age_secs`),
/// - non-zero `challenge_nonce` and positive safe `issued_at_unix_secs`,
/// - exact subject digest, principal, composite key ID, domain, and suite bindings,
/// - `pin_verified == true` and `per_signature_presence_verified == true`,
/// - exact match between `assertion.component_custodies` and the enrolled attested components
///   (including device-enforced PIN and per-signature presence policies),
/// - signing key resolution to an enrolled **hardware-backed**, certified non-exportable component
///   with device-enforced `HardwarePinPolicy::Always` and
///   `HardwarePresencePolicy::AlwaysPerSignature`, and
/// - cryptographic signature verification over [`encode_activation_assertion_preimage`] with
///   [`activation_signature_context`].
///
/// # Errors
///
/// Returns [`ApproverError::InvalidPolicy`], [`ApproverError::SubjectDigestMismatch`],
/// [`ApproverError::ActivationRequired`], [`ApproverError::HardwareProfileUnavailable`],
/// [`ApproverError::CustodyViolation`], [`ApproverError::CanonicalEncode`], or
/// [`ApproverError::SignatureVerify`] if any check fails.
pub fn verify_device_activation_assertion(
    assertion: &DeviceActivationAssertion,
    expected_subject_digest: Sha512Digest,
    expected_domain: SignatureDomain,
    expected_suite: SignatureSuite,
    enrollment: &ApproverEnrollment,
    policy: &HardwareActivationPolicy,
    verifier: &dyn SignatureVerifier,
) -> Result<Sha512Digest, ApproverError> {
    policy.validate()?;
    if assertion.challenge_nonce == [0u8; 32] {
        return Err(ApproverError::ActivationRequired(
            "activation assertion challenge nonce cannot be all zeros",
        ));
    }
    if assertion.issued_at_unix_secs == 0
        || i128::from(assertion.issued_at_unix_secs) > i128::from(MCJ1_MAX_SAFE_INT)
    {
        return Err(ApproverError::ActivationRequired(
            "activation assertion issued_at_unix_secs must be a positive safe integer",
        ));
    }
    if assertion.subject_digest != expected_subject_digest {
        return Err(ApproverError::SubjectDigestMismatch);
    }
    if assertion.principal_id != *enrollment.principal_id()
        || assertion.key_id != enrollment.key_id()
    {
        return Err(ApproverError::ActivationRequired(
            "activation assertion principal or key_id does not match enrollment",
        ));
    }
    if assertion.domain != expected_domain || assertion.suite != expected_suite {
        return Err(ApproverError::ActivationRequired(
            "activation assertion domain or suite does not match authorization context",
        ));
    }
    if enrollment.suite() != expected_suite {
        return Err(ApproverError::HardwareProfileUnavailable(
            "enrolled suite does not match activation suite",
        ));
    }
    if !assertion.pin_verified {
        return Err(ApproverError::ActivationRequired(
            "PIN user verification is required by policy",
        ));
    }
    if !assertion.per_signature_presence_verified {
        return Err(ApproverError::ActivationRequired(
            "fresh per-signature hardware presence is required (cached touch is disallowed)",
        ));
    }
    if assertion.device_signature.is_empty() {
        return Err(ApproverError::ActivationRequired(
            "device activation assertion signature cannot be empty",
        ));
    }

    enrollment.validate_against_activation_policy(policy)?;
    policy.check_suite_custodies(expected_suite, &assertion.component_custodies)?;
    for (reported, enrolled) in assertion
        .component_custodies
        .iter()
        .zip(enrollment.components().iter())
    {
        if *reported != enrolled.custody_record() {
            return Err(ApproverError::CustodyViolation(
                "activation assertion custody or hardware policy does not match attested enrollment",
            ));
        }
    }

    let hw_comp = enrollment
        .components()
        .iter()
        .find(|c| {
            c.algorithm == assertion.hardware_component_algorithm
                && c.key_id == assertion.hardware_component_key_id
        })
        .ok_or(ApproverError::ActivationRequired(
            "activation assertion signing component is not enrolled",
        ))?;
    if !hw_comp.custody.is_hardware_backed() {
        return Err(ApproverError::CustodyViolation(
            "activation assertion must be signed by an enrolled hardware-backed component",
        ));
    }

    let preimage = encode_activation_assertion_preimage(assertion)?;
    let context = activation_signature_context(expected_domain, &hw_comp.algorithm)?;
    if !verifier.verify_component(
        &hw_comp.algorithm,
        &hw_comp.public_key,
        &preimage,
        context.as_deref(),
        &assertion.device_signature,
    ) {
        return Err(ApproverError::ActivationRequired(
            "hardware activation assertion signature verification failed",
        ));
    }

    assertion.evidence_digest()
}

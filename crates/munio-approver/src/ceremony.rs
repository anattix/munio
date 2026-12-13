//! Independent tenant approver ceremony: plan/scope/window/impact verification, deterministic
//! review rendering, challenge-response hardware activation with internally generated CSPRNG
//! nonces, timestamp-bound assertions, durable nonce replay tracking, single-use capability
//! permits, and split-custody `CoSignatureEnvelope` emission.
//!
//! Hardware approval components are modeled exclusively as opaque [`HardwareKeyHandle`] references
//! executed behind [`HardwareDeviceBackend`]; raw private key bytes for hardware components never
//! enter the approver process. Raw [`munio_custody::secret::SecretVec`] material is accepted only
//! inside [`LocalSealedPqSlot`] for non-classical post-quantum components when explicitly permitted
//! by [`HardwareActivationPolicy::allow_local_sealed_pq_software`].

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use munio_approver_verify::enrollment::{
    APPROVER_OBJECT_SCHEMA_VERSION, ApprovalPolicy, ApproverEnrollment, ApproverSetSnapshot,
    ComponentCustody, HardwareActivationPolicy,
};
use munio_approver_verify::error::ApproverError;
pub use munio_approver_verify::plan::{
    ActionImpactClassifier, CeremonyState, ConservativeImpactClassifier, EXECUTION_WINDOW_DOMAIN,
    IndependentPlanView, QuorumRequirement, TARGET_SCOPE_DOMAIN, compute_target_scope_digests,
    compute_window_digest, derive_minimum_impact_class,
    derive_minimum_impact_class_with_classifier, evaluate_quorum_requirement,
    evaluate_quorum_requirement_with_classifier, extract_plan_content_digests,
    parse_plan_execution_window, verify_and_render_plan, verify_and_render_plan_with_classifier,
};
use munio_approver_verify::subject::{
    ApproverAttestation, AttestationSubjectType, AuthorityScope, AuthorizationSubject,
};
use munio_approver_verify::verifier::{
    SubjectPolicyExpectations, TrustedEpochFloors, validate_subject_policy_compatibility,
    validate_subject_window_and_epochs,
};
use munio_contracts::digest::Sha512Digest;
use munio_contracts::envelope_frame::{check_component_order, write_lp};
use munio_contracts::ids::{PrincipalId, is_canonical_identifier};
use munio_contracts::mcj1::{JsonValue, MCJ1_MAX_SAFE_INT};
use munio_contracts::plan::CompiledPlan;
use munio_crypto::digest::{try_sha256, try_sha512};
use munio_crypto::registry::{
    GovernanceTrustRootBinding, SignatureDomain, SignatureSuite, VerifiedProfileException,
    VerifiedProfileSelection,
};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::{
    CoSignatureEnvelope, ComponentSignature, encode_signature_preimage, signature_context,
};
use munio_custody::sign::{CustodySignError, SignatureSigner, SigningComponentKey};

/// Normative domain-separation string for challenge-response hardware activation assertions.
pub const HARDWARE_ACTIVATION_DOMAIN: &str = "munio/auth01/hw-activation/01";

/// Dedicated UTF-8 signature context prefix for context-bearing PQ algorithms signing
/// [`DeviceActivationAssertion`] preimages (strictly disjoint from `"munio/01/"` attestation
/// signing contexts).
pub const HARDWARE_ACTIVATION_CONTEXT_PREFIX: &str = "munio/01/hw-activation/";

const fn map_custody_sign_error(err: &CustodySignError) -> ApproverError {
    match err {
        CustodySignError::Integrity => {
            ApproverError::SigningFailed("local-sealed PQ signing failed")
        }
    }
}

/// Opaque device key handle referencing a non-exportable key inside a hardware token or tenant
/// HSM. Raw private key bytes never cross this boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareKeyHandle {
    algorithm: String,
    key_id: String,
    device_slot_id: String,
    public_key: Vec<u8>,
}

impl HardwareKeyHandle {
    /// Construct a validated opaque hardware key handle bound to its enrolled public key.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidEnrollment`] if `algorithm`, `key_id`, or `device_slot_id`
    /// is not a canonical identifier, or if `public_key` is empty.
    pub fn new(
        algorithm: String,
        key_id: String,
        device_slot_id: String,
        public_key: Vec<u8>,
    ) -> Result<Self, ApproverError> {
        if !is_canonical_identifier(&algorithm) {
            return Err(ApproverError::InvalidEnrollment(
                "hardware key handle algorithm must be a canonical identifier",
            ));
        }
        if !is_canonical_identifier(&key_id) {
            return Err(ApproverError::InvalidEnrollment(
                "hardware key handle key_id must be a canonical identifier",
            ));
        }
        if !is_canonical_identifier(&device_slot_id) {
            return Err(ApproverError::InvalidEnrollment(
                "hardware key handle device_slot_id must be a canonical identifier",
            ));
        }
        if public_key.is_empty() {
            return Err(ApproverError::InvalidEnrollment(
                "hardware key handle public_key cannot be empty",
            ));
        }
        Ok(Self {
            algorithm,
            key_id,
            device_slot_id,
            public_key,
        })
    }

    /// Canonical algorithm identifier of the hardware-resident key.
    #[must_use]
    pub fn algorithm(&self) -> &str {
        &self.algorithm
    }

    /// Enrolled component key identifier.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Opaque device slot/handle identifier understood by [`HardwareDeviceBackend`].
    #[must_use]
    pub fn device_slot_id(&self) -> &str {
        &self.device_slot_id
    }

    /// Bound public key bytes attested by the hardware backend.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }
}

/// Live custody attestation reported directly by a [`HardwareDeviceBackend`] for an opaque
/// [`HardwareKeyHandle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareKeyAttestation {
    /// Real hardware custody reported by the token or HSM (`HardwareToken` or `TenantHsm`).
    pub custody: ComponentCustody,
    /// Real non-exportable certification state reported by the device.
    pub certified_non_exportable: bool,
    /// Public key bytes read from the hardware slot.
    pub public_key: Vec<u8>,
}

/// Tenant-local sealed software signing slot strictly restricted to non-classical post-quantum
/// components.
#[derive(Debug)]
pub struct LocalSealedPqSlot {
    signing_key: SigningComponentKey,
    public_key: Vec<u8>,
}

impl LocalSealedPqSlot {
    /// Construct a tenant-local sealed PQ slot for a non-classical component of `suite`.
    ///
    /// Classical components (such as `ed25519`) are unconditionally rejected so raw classical
    /// private keys can never enter the approver signing path.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::CustodyViolation`] if `signing_key.algorithm` is classical or not
    /// in `suite`, or [`ApproverError::InvalidEnrollment`] if `key_id`, `secret_key`, or
    /// `public_key` is invalid.
    pub fn new(
        suite: SignatureSuite,
        signing_key: SigningComponentKey,
        public_key: Vec<u8>,
    ) -> Result<Self, ApproverError> {
        if !suite
            .component_algorithms()
            .contains(&signing_key.algorithm.as_str())
        {
            return Err(ApproverError::CustodyViolation(
                "local-sealed PQ slot algorithm does not belong to suite",
            ));
        }
        if suite.is_classical_component(&signing_key.algorithm) {
            return Err(ApproverError::CustodyViolation(
                "classical approval keys cannot enter a local-sealed software slot",
            ));
        }
        if !is_canonical_identifier(&signing_key.key_id) {
            return Err(ApproverError::InvalidEnrollment(
                "local-sealed PQ slot key_id must be a canonical identifier",
            ));
        }
        if signing_key.secret_key.is_empty() || public_key.is_empty() {
            return Err(ApproverError::InvalidEnrollment(
                "local-sealed PQ slot key material cannot be empty",
            ));
        }
        Ok(Self {
            signing_key,
            public_key,
        })
    }

    /// Component algorithm identifier.
    #[must_use]
    pub fn algorithm(&self) -> &str {
        &self.signing_key.algorithm
    }

    /// Component key identifier.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.signing_key.key_id
    }

    /// Bound public key bytes.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }
}

/// Single component slot inside [`HardwareSplitApproverSigner`].
#[derive(Debug)]
pub enum ApproverKeySlot {
    /// Non-exportable hardware-resident key invoked strictly through [`HardwareDeviceBackend`].
    Hardware(HardwareKeyHandle),
    /// Explicitly labeled tenant-local sealed post-quantum software key (non-classical only).
    LocalSealedPq(LocalSealedPqSlot),
}

impl ApproverKeySlot {
    /// Component algorithm identifier.
    #[must_use]
    pub fn algorithm(&self) -> &str {
        match self {
            Self::Hardware(h) => h.algorithm(),
            Self::LocalSealedPq(s) => s.algorithm(),
        }
    }

    /// Component key identifier.
    #[must_use]
    pub fn key_id(&self) -> &str {
        match self {
            Self::Hardware(h) => h.key_id(),
            Self::LocalSealedPq(s) => s.key_id(),
        }
    }

    /// Bound public key bytes.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        match self {
            Self::Hardware(h) => h.public_key(),
            Self::LocalSealedPq(s) => s.public_key(),
        }
    }
}

/// Cryptographically secure random challenge-nonce generator invoked internally by
/// [`CeremonySession::activate`] so callers cannot supply static or predictable nonces.
pub trait ChallengeNonceGenerator {
    /// Generate a fresh 32-byte cryptographically random challenge nonce.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::ActivationRequired`] if the underlying CSPRNG fails.
    fn next_challenge_nonce(&mut self) -> Result<[u8; 32], ApproverError>;
}

/// Fresh per-activation challenge issued by [`CeremonySession`] and signed by the hardware device,
/// binding both the CSPRNG challenge nonce and the activation issuance timestamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareActivationChallenge {
    subject_digest: Sha512Digest,
    challenge_nonce: [u8; 32],
    issued_at_unix_secs: u64,
    principal_id: PrincipalId,
    key_id: String,
    domain: SignatureDomain,
    suite: SignatureSuite,
}

impl HardwareActivationChallenge {
    /// Construct a fresh hardware activation challenge with a non-zero 32-byte nonce and
    /// bounded positive issuance timestamp.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::ActivationRequired`] if `challenge_nonce` is all zeros,
    /// `issued_at_unix_secs` is zero or exceeds `MCJ1_MAX_SAFE_INT`, or `key_id` is not a
    /// canonical identifier.
    pub fn new(
        subject_digest: Sha512Digest,
        challenge_nonce: [u8; 32],
        issued_at_unix_secs: u64,
        principal_id: PrincipalId,
        key_id: String,
        domain: SignatureDomain,
        suite: SignatureSuite,
    ) -> Result<Self, ApproverError> {
        if challenge_nonce == [0u8; 32] {
            return Err(ApproverError::ActivationRequired(
                "activation challenge nonce cannot be all zeros",
            ));
        }
        if issued_at_unix_secs == 0
            || i128::from(issued_at_unix_secs) > i128::from(MCJ1_MAX_SAFE_INT)
        {
            return Err(ApproverError::ActivationRequired(
                "activation challenge issued_at_unix_secs must be a positive safe integer",
            ));
        }
        if !is_canonical_identifier(&key_id) {
            return Err(ApproverError::ActivationRequired(
                "activation challenge key_id must be a canonical identifier",
            ));
        }
        Ok(Self {
            subject_digest,
            challenge_nonce,
            issued_at_unix_secs,
            principal_id,
            key_id,
            domain,
            suite,
        })
    }

    /// SHA-512 digest of the authorization subject being activated.
    #[must_use]
    pub const fn subject_digest(&self) -> Sha512Digest {
        self.subject_digest
    }

    /// Fresh 32-byte challenge nonce.
    #[must_use]
    pub const fn challenge_nonce(&self) -> [u8; 32] {
        self.challenge_nonce
    }

    /// Trusted activation issuance timestamp (seconds since Unix epoch).
    #[must_use]
    pub const fn issued_at_unix_secs(&self) -> u64 {
        self.issued_at_unix_secs
    }

    /// Human principal performing the hardware activation.
    #[must_use]
    pub const fn principal_id(&self) -> &PrincipalId {
        &self.principal_id
    }

    /// Enrolled composite key-set identifier.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Bound signature domain.
    #[must_use]
    pub const fn domain(&self) -> SignatureDomain {
        self.domain
    }

    /// Bound co-signature suite.
    #[must_use]
    pub const fn suite(&self) -> SignatureSuite {
        self.suite
    }
}

/// Replay store tracking consumed hardware-activation challenge nonces.
///
/// Production approver artifacts (`munio-approve`) **must** back this trait with a durable,
/// crash-safe store so consumed activation nonces survive process restarts; [`ActivationNonceGuard`]
/// is an in-memory reference implementation intended only for single-process tests and ephemeral
/// harnesses.
pub trait ActivationNonceStore {
    /// Check whether `nonce` has already been consumed.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::ActivationRequired`] if the backing store cannot be queried.
    fn is_consumed(&self, nonce: &[u8; 32]) -> Result<bool, ApproverError>;

    /// Atomically record `nonce` as consumed, failing closed if `nonce` is all zeros or already
    /// consumed.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::ActivationRequired`] if `nonce` is all zeros, already consumed, or
    /// durable persistence fails.
    fn record_fresh(&mut self, nonce: [u8; 32]) -> Result<(), ApproverError>;
}

/// In-memory monotonic [`ActivationNonceStore`] preventing cross-session or repeat activation
/// replay within a single process.
///
/// Production approver binaries must provide a durable [`ActivationNonceStore`] implementation.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ActivationNonceGuard {
    consumed: BTreeSet<[u8; 32]>,
}

impl ActivationNonceGuard {
    /// Create an empty in-memory activation nonce guard.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Return `true` iff `nonce` has already been consumed in memory.
    #[must_use]
    pub fn is_consumed(&self, nonce: &[u8; 32]) -> bool {
        self.consumed.contains(nonce)
    }

    /// Record `nonce` as consumed in memory, failing closed on all-zero or previously seen nonces.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::ActivationRequired`] if `nonce` is all zeros or already consumed.
    pub fn record_fresh(&mut self, nonce: [u8; 32]) -> Result<(), ApproverError> {
        if nonce == [0u8; 32] {
            return Err(ApproverError::ActivationRequired(
                "activation challenge nonce cannot be all zeros",
            ));
        }
        if !self.consumed.insert(nonce) {
            return Err(ApproverError::ActivationRequired(
                "activation challenge nonce was already consumed",
            ));
        }
        Ok(())
    }
}

impl ActivationNonceStore for ActivationNonceGuard {
    fn is_consumed(&self, nonce: &[u8; 32]) -> Result<bool, ApproverError> {
        Ok(Self::is_consumed(self, nonce))
    }

    fn record_fresh(&mut self, nonce: [u8; 32]) -> Result<(), ApproverError> {
        Self::record_fresh(self, nonce)
    }
}

/// Device-signed assertion returned by a hardware token or HSM in response to a fresh
/// [`HardwareActivationChallenge`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceActivationAssertion {
    /// Exact SHA-512 subject digest (`H`) displayed to and confirmed by the human approver.
    pub subject_digest: Sha512Digest,
    /// Fresh 32-byte challenge nonce echoed from [`HardwareActivationChallenge`].
    pub challenge_nonce: [u8; 32],
    /// Trusted activation issuance timestamp echoed from [`HardwareActivationChallenge`].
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
    /// Real `(algorithm, custody, certified_non_exportable)` reported per component in suite order.
    pub component_custodies: Vec<(String, ComponentCustody, bool)>,
    /// Signature produced by the hardware component key over
    /// [`encode_activation_assertion_preimage`].
    pub device_signature: Vec<u8>,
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
        .map(|(alg, custody, non_exportable)| {
            let mut cm = BTreeMap::new();
            cm.insert(String::from("algorithm"), JsonValue::String(alg.clone()));
            cm.insert(
                String::from("custody"),
                JsonValue::String(String::from(custody.as_str())),
            );
            cm.insert(
                String::from("certified_non_exportable"),
                JsonValue::Bool(*non_exportable),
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

/// Opaque, non-cloneable single-use capability proving that a hardware device cryptographically
/// signed a fresh [`HardwareActivationChallenge`] for an exact `(subject_digest, challenge_nonce,
/// issued_at_unix_secs, principal_id, key_id, domain, suite)` tuple.
///
/// Consumed atomically by value by [`HardwareApproverSigner::sign_attestation`].
///
/// ```compile_fail
/// use munio_approver::ceremony::ActivatedCeremonyPermit;
///
/// fn cannot_clone(p: ActivatedCeremonyPermit) -> (ActivatedCeremonyPermit, ActivatedCeremonyPermit) {
///     (p.clone(), p)
/// }
/// ```
#[derive(Debug)]
pub struct ActivatedCeremonyPermit {
    subject_digest: Sha512Digest,
    challenge_nonce: [u8; 32],
    issued_at_unix_secs: u64,
    principal_id: PrincipalId,
    key_id: String,
    domain: SignatureDomain,
    suite: SignatureSuite,
    assertion: DeviceActivationAssertion,
}

impl ActivatedCeremonyPermit {
    /// Cryptographically verify `assertion` against `challenge`, `enrollment`, `policy`,
    /// `verifier`, and `nonce_store`, returning a single-use [`ActivatedCeremonyPermit`].
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::SubjectDigestMismatch`], [`ApproverError::ActivationRequired`],
    /// [`ApproverError::CustodyViolation`], [`ApproverError::HardwareProfileUnavailable`], or
    /// [`ApproverError::SignatureVerify`] if any binding, freshness, timestamp, custody, or
    /// device-signature check fails.
    pub fn verify_and_mint(
        challenge: &HardwareActivationChallenge,
        enrollment: &ApproverEnrollment,
        policy: &HardwareActivationPolicy,
        assertion: DeviceActivationAssertion,
        verifier: &dyn SignatureVerifier,
        nonce_store: &mut dyn ActivationNonceStore,
    ) -> Result<Self, ApproverError> {
        policy.validate()?;
        if assertion.subject_digest != challenge.subject_digest {
            return Err(ApproverError::SubjectDigestMismatch);
        }
        if assertion.challenge_nonce != challenge.challenge_nonce {
            return Err(ApproverError::ActivationRequired(
                "activation assertion challenge nonce does not match session challenge",
            ));
        }
        if assertion.issued_at_unix_secs != challenge.issued_at_unix_secs {
            return Err(ApproverError::ActivationRequired(
                "activation assertion timestamp does not match session challenge",
            ));
        }
        if assertion.principal_id != challenge.principal_id
            || assertion.key_id != challenge.key_id
            || assertion.principal_id != *enrollment.principal_id()
            || assertion.key_id != enrollment.key_id()
        {
            return Err(ApproverError::ActivationRequired(
                "activation assertion principal or key_id does not match enrollment",
            ));
        }
        if assertion.domain != challenge.domain || assertion.suite != challenge.suite {
            return Err(ApproverError::ActivationRequired(
                "activation assertion domain or suite does not match session challenge",
            ));
        }
        if enrollment.suite() != challenge.suite {
            return Err(ApproverError::HardwareProfileUnavailable(
                "enrolled suite does not match activation challenge suite",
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
        if nonce_store.is_consumed(&assertion.challenge_nonce)? {
            return Err(ApproverError::ActivationRequired(
                "activation challenge nonce was already consumed",
            ));
        }

        let enrolled_custodies: Vec<(String, ComponentCustody, bool)> = enrollment
            .components()
            .iter()
            .map(|c| (c.algorithm.clone(), c.custody, c.certified_non_exportable))
            .collect();
        if assertion.component_custodies != enrolled_custodies {
            return Err(ApproverError::CustodyViolation(
                "activation assertion component custody does not match enrolled custody",
            ));
        }
        let custody_refs: Vec<(&str, ComponentCustody, bool)> = assertion
            .component_custodies
            .iter()
            .map(|(alg, c, cert)| (alg.as_str(), *c, *cert))
            .collect();
        policy.check_suite_custodies(challenge.suite, &custody_refs)?;

        let Some(hw_comp) = enrollment.components().iter().find(|c| {
            c.algorithm == assertion.hardware_component_algorithm
                && c.key_id == assertion.hardware_component_key_id
        }) else {
            return Err(ApproverError::ActivationRequired(
                "activation assertion references an unenrolled hardware component",
            ));
        };
        if !hw_comp.custody.is_hardware_backed() {
            return Err(ApproverError::CustodyViolation(
                "activation assertion must be signed by a hardware-backed component",
            ));
        }
        if assertion.device_signature.is_empty() {
            return Err(ApproverError::ActivationRequired(
                "hardware activation assertion signature cannot be empty",
            ));
        }

        let preimage = encode_activation_assertion_preimage(&assertion)?;
        let context = activation_signature_context(assertion.domain, &hw_comp.algorithm)?;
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

        nonce_store.record_fresh(assertion.challenge_nonce)?;

        Ok(Self {
            subject_digest: challenge.subject_digest,
            challenge_nonce: challenge.challenge_nonce,
            issued_at_unix_secs: challenge.issued_at_unix_secs,
            principal_id: challenge.principal_id.clone(),
            key_id: challenge.key_id.clone(),
            domain: challenge.domain,
            suite: challenge.suite,
            assertion,
        })
    }

    /// Verified subject SHA-512 digest.
    #[must_use]
    pub const fn subject_digest(&self) -> Sha512Digest {
        self.subject_digest
    }

    /// Consumed 32-byte challenge nonce.
    #[must_use]
    pub const fn challenge_nonce(&self) -> [u8; 32] {
        self.challenge_nonce
    }

    /// Trusted timestamp bound into the hardware activation challenge and assertion.
    #[must_use]
    pub const fn issued_at_unix_secs(&self) -> u64 {
        self.issued_at_unix_secs
    }

    /// Verified approver principal.
    #[must_use]
    pub const fn principal_id(&self) -> &PrincipalId {
        &self.principal_id
    }

    /// Verified composite key-set identifier.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Verified signature domain.
    #[must_use]
    pub const fn domain(&self) -> SignatureDomain {
        self.domain
    }

    /// Verified co-signature suite.
    #[must_use]
    pub const fn suite(&self) -> SignatureSuite {
        self.suite
    }

    /// Borrow the verified device-signed activation assertion.
    #[must_use]
    pub const fn assertion(&self) -> &DeviceActivationAssertion {
        &self.assertion
    }
}

/// Hardware token or tenant HSM backend executing key inspection, challenge-response activation,
/// and component signing inside the hardware boundary using opaque [`HardwareKeyHandle`] handles.
pub trait HardwareDeviceBackend {
    /// Inspect an opaque hardware key slot and report its live custody, non-exportable
    /// certification status, and public key.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::HardwareProfileUnavailable`] if the device or slot is unavailable.
    fn inspect_key(
        &self,
        handle: &HardwareKeyHandle,
    ) -> Result<HardwareKeyAttestation, ApproverError>;

    /// Perform fresh per-signature human activation (PIN + presence) on the device and sign the
    /// [`DeviceActivationAssertion`] over `challenge` using the hardware-resident key.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::HardwareProfileUnavailable`] or
    /// [`ApproverError::ActivationRequired`] if hardware or human activation fails.
    fn activate_and_sign_challenge(
        &self,
        handle: &HardwareKeyHandle,
        challenge: &HardwareActivationChallenge,
        component_custodies: Vec<(String, ComponentCustody, bool)>,
    ) -> Result<DeviceActivationAssertion, ApproverError>;

    /// Sign a single composite signature component `preimage` inside the hardware boundary using
    /// `handle` authorized by the verified `assertion`.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::HardwareProfileUnavailable`], [`ApproverError::ActivationRequired`],
    /// or [`ApproverError::SigningFailed`] on failure.
    fn sign_with_handle(
        &self,
        handle: &HardwareKeyHandle,
        domain: SignatureDomain,
        suite: SignatureSuite,
        preimage: &[u8],
        context: Option<&[u8]>,
        assertion: &DeviceActivationAssertion,
    ) -> Result<Vec<u8>, ApproverError>;
}

/// Provider-agnostic signing adapter for hardware tokens, tenant HSMs, or split classical-hardware
/// plus tenant-local-sealed PQ signing services.
pub trait HardwareApproverSigner {
    /// Report the live `(algorithm, custody, certified_non_exportable)` for each component of
    /// `suite` under `key_id`.
    ///
    /// Missing hardware or unavailable PQ signing components must return
    /// [`ApproverError::HardwareProfileUnavailable`], never fall back to software.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::HardwareProfileUnavailable`] if any required component is absent.
    fn describe_custody(
        &self,
        suite: SignatureSuite,
        key_id: &str,
    ) -> Result<Vec<(String, ComponentCustody, bool)>, ApproverError>;

    /// Perform per-signature hardware activation for `challenge`, returning a device-signed
    /// [`DeviceActivationAssertion`].
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::HardwareProfileUnavailable`] or
    /// [`ApproverError::ActivationRequired`] if hardware or human activation fails.
    fn activate_for_challenge(
        &self,
        challenge: &HardwareActivationChallenge,
    ) -> Result<DeviceActivationAssertion, ApproverError>;

    /// Sign `canonical_attestation` across all components of `suite` under `domain`, consuming a
    /// verified single-use [`ActivatedCeremonyPermit`] by value.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::HardwareProfileUnavailable`], [`ApproverError::ActivationRequired`],
    /// [`ApproverError::AttestationMalformed`], or [`ApproverError::SigningFailed`] on failure.
    fn sign_attestation(
        &self,
        domain: SignatureDomain,
        suite: SignatureSuite,
        canonical_attestation: &[u8],
        permit: ActivatedCeremonyPermit,
    ) -> Result<CoSignatureEnvelope, ApproverError>;
}

/// Split-custody approver signer executing hardware components strictly via opaque
/// [`HardwareKeyHandle`] handles on [`HardwareDeviceBackend`] and optional non-classical PQ
/// components via [`LocalSealedPqSlot`] with zero private-key copying.
pub struct HardwareSplitApproverSigner<'a> {
    key_id: String,
    suite: SignatureSuite,
    slots: Vec<ApproverKeySlot>,
    hardware_backend: &'a dyn HardwareDeviceBackend,
    pq_software_signer: Option<&'a dyn SignatureSigner>,
}

impl<'a> HardwareSplitApproverSigner<'a> {
    /// Construct a validated split-custody signer for `key_id` and `suite`.
    ///
    /// Enforces:
    /// - exact component algorithm order matching `suite.component_algorithms()`,
    /// - at least one [`ApproverKeySlot::Hardware`] component slot,
    /// - live [`HardwareDeviceBackend::inspect_key`] confirmation of hardware custody and public
    ///   key match for every hardware handle, and
    /// - presence of `pq_software_signer` whenever a [`ApproverKeySlot::LocalSealedPq`] slot is
    ///   configured.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::HardwareProfileUnavailable`], [`ApproverError::CustodyViolation`],
    /// or [`ApproverError::InvalidEnrollment`] on any slot or backend mismatch.
    pub fn new(
        key_id: String,
        suite: SignatureSuite,
        slots: Vec<ApproverKeySlot>,
        hardware_backend: &'a dyn HardwareDeviceBackend,
        pq_software_signer: Option<&'a dyn SignatureSigner>,
    ) -> Result<Self, ApproverError> {
        if !is_canonical_identifier(&key_id) {
            return Err(ApproverError::InvalidEnrollment(
                "signer composite key_id must be a canonical identifier",
            ));
        }
        let observed_algs: Vec<&str> = slots.iter().map(ApproverKeySlot::algorithm).collect();
        check_component_order(suite.component_algorithms(), &observed_algs).map_err(|_| {
            ApproverError::HardwareProfileUnavailable(
                "required hardware or PQ component slot is missing or out of order for suite",
            )
        })?;

        let mut has_hardware_slot = false;
        let mut has_local_pq_slot = false;
        for slot in &slots {
            match slot {
                ApproverKeySlot::Hardware(handle) => {
                    has_hardware_slot = true;
                    let attested = hardware_backend.inspect_key(handle)?;
                    if !attested.custody.is_hardware_backed() {
                        return Err(ApproverError::CustodyViolation(
                            "hardware backend reported non-hardware custody for hardware handle",
                        ));
                    }
                    if attested.public_key != handle.public_key() {
                        return Err(ApproverError::CustodyViolation(
                            "hardware handle public key does not match live hardware key",
                        ));
                    }
                }
                ApproverKeySlot::LocalSealedPq(pq_slot) => {
                    if suite.is_classical_component(pq_slot.algorithm()) {
                        return Err(ApproverError::CustodyViolation(
                            "classical approval keys cannot use local-sealed software custody",
                        ));
                    }
                    has_local_pq_slot = true;
                }
            }
        }
        if !has_hardware_slot {
            return Err(ApproverError::CustodyViolation(
                "approver signer must contain at least one hardware-backed component",
            ));
        }
        if has_local_pq_slot && pq_software_signer.is_none() {
            return Err(ApproverError::HardwareProfileUnavailable(
                "local-sealed PQ slot requires a tenant PQ signing adapter",
            ));
        }

        Ok(Self {
            key_id,
            suite,
            slots,
            hardware_backend,
            pq_software_signer,
        })
    }

    fn primary_hardware_handle(&self) -> Result<&HardwareKeyHandle, ApproverError> {
        self.slots
            .iter()
            .find_map(|slot| match slot {
                ApproverKeySlot::Hardware(handle) => Some(handle),
                ApproverKeySlot::LocalSealedPq(_) => None,
            })
            .ok_or(ApproverError::HardwareProfileUnavailable(
                "no hardware-backed component handle available",
            ))
    }
}

impl HardwareApproverSigner for HardwareSplitApproverSigner<'_> {
    fn describe_custody(
        &self,
        suite: SignatureSuite,
        key_id: &str,
    ) -> Result<Vec<(String, ComponentCustody, bool)>, ApproverError> {
        if suite != self.suite || key_id != self.key_id {
            return Err(ApproverError::HardwareProfileUnavailable(
                "requested suite or composite key_id is not loaded in hardware signer",
            ));
        }
        let mut out = Vec::new();
        for slot in &self.slots {
            match slot {
                ApproverKeySlot::Hardware(handle) => {
                    let attested = self.hardware_backend.inspect_key(handle)?;
                    if !attested.custody.is_hardware_backed() {
                        return Err(ApproverError::CustodyViolation(
                            "hardware backend reported non-hardware custody",
                        ));
                    }
                    if attested.public_key != handle.public_key() {
                        return Err(ApproverError::CustodyViolation(
                            "hardware key public key changed from enrolled handle",
                        ));
                    }
                    out.push((
                        String::from(handle.algorithm()),
                        attested.custody,
                        attested.certified_non_exportable,
                    ));
                }
                ApproverKeySlot::LocalSealedPq(pq_slot) => {
                    out.push((
                        String::from(pq_slot.algorithm()),
                        ComponentCustody::TenantLocalSealedSoftware,
                        false,
                    ));
                }
            }
        }
        Ok(out)
    }

    fn activate_for_challenge(
        &self,
        challenge: &HardwareActivationChallenge,
    ) -> Result<DeviceActivationAssertion, ApproverError> {
        let component_custodies = self.describe_custody(challenge.suite(), challenge.key_id())?;
        let primary_hw = self.primary_hardware_handle()?;
        self.hardware_backend.activate_and_sign_challenge(
            primary_hw,
            challenge,
            component_custodies,
        )
    }

    fn sign_attestation(
        &self,
        domain: SignatureDomain,
        suite: SignatureSuite,
        canonical_attestation: &[u8],
        permit: ActivatedCeremonyPermit,
    ) -> Result<CoSignatureEnvelope, ApproverError> {
        if suite != self.suite || permit.key_id() != self.key_id {
            return Err(ApproverError::HardwareProfileUnavailable(
                "hardware signer does not match permit suite or key_id",
            ));
        }
        if permit.suite() != suite || permit.domain() != domain {
            return Err(ApproverError::ActivationRequired(
                "activation permit suite or domain does not match signing request",
            ));
        }

        let attestation = ApproverAttestation::from_canonical_bytes(canonical_attestation)?;
        if attestation.subject_digest != permit.subject_digest() {
            return Err(ApproverError::SubjectDigestMismatch);
        }
        if attestation.signer_principal_id != *permit.principal_id()
            || attestation.key_id != permit.key_id()
        {
            return Err(ApproverError::ActivationRequired(
                "attestation signer or key_id does not match activation permit",
            ));
        }

        let subject_sha256 = try_sha256(canonical_attestation)
            .map_err(|_| ApproverError::CanonicalEncode("failed to hash attestation SHA-256"))?;
        let subject_sha512 = try_sha512(canonical_attestation)
            .map_err(|_| ApproverError::CanonicalEncode("failed to hash attestation SHA-512"))?;

        let mut components = Vec::new();
        for slot in &self.slots {
            let algorithm = slot.algorithm();
            let key_id = slot.key_id();
            let context =
                signature_context(domain, algorithm).map_err(ApproverError::SignatureVerify)?;
            let preimage =
                encode_signature_preimage(domain, suite, algorithm, canonical_attestation)
                    .map_err(ApproverError::SignatureVerify)?;
            let signature = match slot {
                ApproverKeySlot::Hardware(handle) => self.hardware_backend.sign_with_handle(
                    handle,
                    domain,
                    suite,
                    &preimage,
                    context,
                    permit.assertion(),
                )?,
                ApproverKeySlot::LocalSealedPq(pq_slot) => {
                    let pq_signer = self.pq_software_signer.ok_or(
                        ApproverError::HardwareProfileUnavailable(
                            "local-sealed PQ signing adapter unavailable",
                        ),
                    )?;
                    pq_signer
                        .sign_component(
                            algorithm,
                            pq_slot.signing_key.secret_key.as_slice(),
                            &preimage,
                            context,
                        )
                        .map_err(|err| map_custody_sign_error(&err))?
                }
            };
            if signature.is_empty() {
                return Err(ApproverError::SigningFailed(
                    "signing backend produced an empty signature",
                ));
            }
            components.push(ComponentSignature {
                algorithm: String::from(algorithm),
                key_id: String::from(key_id),
                signature,
            });
        }

        Ok(CoSignatureEnvelope {
            domain,
            suite,
            subject_sha256,
            subject_sha512,
            canonical_subject: canonical_attestation.to_vec(),
            components,
        })
    }
}

/// Trusted context supplied by the independent tenant approver artifact when preparing a
/// [`CeremonySession`].
///
/// Shares the exact same subject-to-policy compatibility checks executed by
/// [`crate::verifier::verify_quorum`] so incompatible subjects are rejected before human review
/// or hardware activation.
pub struct CeremonyPrepareContext<'a> {
    /// Expected logical operation identifier (must equal the signed `subject.logical_operation`).
    pub logical_operation: &'a str,
    /// Expected authority scope (must equal `subject.authority`).
    pub expected_authority: AuthorityScope,
    /// Expected signature domain (`TenantAuthorization` or `TrustRootUpdate`).
    pub domain: SignatureDomain,
    /// Approver-pinned SHA-512 digest of the authoritative [`ApproverSetSnapshot`].
    pub expected_approver_set_digest: Sha512Digest,
    /// Approver-pinned SHA-512 digest of the authoritative [`ApprovalPolicy`].
    pub expected_approval_policy_digest: Sha512Digest,
    /// Independently trusted monotonic epoch floors enforced before human review and activation.
    pub min_epochs: TrustedEpochFloors,
    /// Current trusted clock timestamp (seconds since Unix epoch).
    pub now: u64,
    /// Optional verified profile selection witness (must match `subject.profile_selection_ref`).
    pub profile_selection: Option<&'a VerifiedProfileSelection>,
    /// Optional verified profile exception witness (must match `subject.profile_exception_ref`).
    pub profile_exception: Option<&'a VerifiedProfileException>,
    /// Optional expected governance trust-root binding enforced against `snapshot`.
    pub expected_trust_root: Option<&'a GovernanceTrustRootBinding>,
}

/// Stateful per-human approver ceremony driving `Prepared -> Reviewed -> Activated -> Signed`.
#[derive(Debug)]
pub struct CeremonySession<'a> {
    subject: &'a AuthorizationSubject,
    snapshot: &'a ApproverSetSnapshot,
    policy: &'a ApprovalPolicy,
    principal_id: PrincipalId,
    key_id: String,
    domain: SignatureDomain,
    state: CeremonyState,
    review_view: Option<IndependentPlanView>,
    permit: Option<ActivatedCeremonyPermit>,
}

impl<'a> CeremonySession<'a> {
    /// Prepare an independent approver ceremony after validating full subject-to-policy
    /// compatibility (operation, authority, signature domain, tenant binding, governance trust
    /// root, policy digest and revision, snapshot digest, quorum, assurance label, required
    /// components, profile witnesses, epoch floors, clock validity), enrollment, custody, and
    /// requester separation.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError`] if any subject, policy, snapshot, witness, expiry, epoch,
    /// enrollment, custody, or requester-separation check fails.
    pub fn prepare(
        subject: &'a AuthorizationSubject,
        snapshot: &'a ApproverSetSnapshot,
        policy: &'a ApprovalPolicy,
        principal_id: PrincipalId,
        key_id: String,
        ctx: &CeremonyPrepareContext<'_>,
    ) -> Result<Self, ApproverError> {
        let fields = subject.fields();
        validate_subject_policy_compatibility(
            subject,
            snapshot,
            policy,
            &SubjectPolicyExpectations {
                logical_operation: ctx.logical_operation,
                expected_authority: ctx.expected_authority,
                expected_domain: ctx.domain,
                expected_approver_set_digest: ctx.expected_approver_set_digest,
                expected_approval_policy_digest: ctx.expected_approval_policy_digest,
                min_epochs: ctx.min_epochs,
                now: ctx.now,
                profile_selection: ctx.profile_selection,
                profile_exception: ctx.profile_exception,
                expected_trust_root: ctx.expected_trust_root,
            },
        )?;

        if principal_id == fields.requester {
            return Err(ApproverError::RequesterSelfApproval);
        }
        let enrollment = snapshot.resolve_active(&key_id, &principal_id)?;
        if enrollment.suite() != policy.fields().suite {
            return Err(ApproverError::HardwareProfileUnavailable(
                "enrolled key suite does not match pinned approval policy suite",
            ));
        }
        enrollment.validate_against_activation_policy(&policy.fields().activation_policy)?;

        Ok(Self {
            subject,
            snapshot,
            policy,
            principal_id,
            key_id,
            domain: ctx.domain,
            state: CeremonyState::Prepared,
            review_view: None,
            permit: None,
        })
    }

    /// Current ceremony lifecycle state.
    #[must_use]
    pub const fn state(&self) -> CeremonyState {
        self.state
    }

    /// Transition this session into an appropriate terminal state (`Expired`, `Revoked`, or
    /// `Failed`) after an irreversible ceremony error and clear any held activation permit.
    fn record_terminal_failure(&mut self, err: &ApproverError) {
        let target = match err {
            ApproverError::Expired { .. } => CeremonyState::Expired,
            ApproverError::KeyRevoked => CeremonyState::Revoked,
            _ => CeremonyState::Failed,
        };
        if let Ok(terminal) = self.state.transition_to(target) {
            self.state = terminal;
        }
        self.permit = None;
    }

    /// Independently verify `plan` against `subject` under `classifier` and render the review
    /// facts (`Prepared -> Reviewed`).
    ///
    /// On plan-integrity or impact-classification failure, transitions the session to terminal
    /// [`CeremonyState::Failed`] and returns the error.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidTransition`], [`ApproverError::PlanDigestMismatch`], or
    /// [`ApproverError::InvalidSubject`].
    pub fn review_plan_with_classifier(
        &mut self,
        plan: &CompiledPlan,
        classifier: &dyn ActionImpactClassifier,
    ) -> Result<&IndependentPlanView, ApproverError> {
        let next = self.state.transition_to(CeremonyState::Reviewed)?;
        let view = match verify_and_render_plan_with_classifier(self.subject, plan, classifier) {
            Ok(view) => view,
            Err(err) => {
                self.record_terminal_failure(&err);
                return Err(err);
            }
        };
        self.state = next;
        self.review_view = Some(view);
        self.review_view
            .as_ref()
            .ok_or(ApproverError::InvalidTransition {
                from: CeremonyState::Prepared,
                to: CeremonyState::Reviewed,
            })
    }

    /// Independently verify `plan` against `subject` under [`ConservativeImpactClassifier`] and
    /// render the review facts (`Prepared -> Reviewed`).
    ///
    /// On plan-integrity or impact-classification failure, transitions the session to terminal
    /// [`CeremonyState::Failed`] and returns the error.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidTransition`], [`ApproverError::PlanDigestMismatch`], or
    /// [`ApproverError::InvalidSubject`].
    pub fn review_plan(
        &mut self,
        plan: &CompiledPlan,
    ) -> Result<&IndependentPlanView, ApproverError> {
        self.review_plan_with_classifier(plan, &ConservativeImpactClassifier)
    }

    /// Explicitly deny the ceremony (moves to terminal [`CeremonyState::Denied`]).
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidTransition`] if the ceremony is already signed or terminal.
    pub fn deny(&mut self) -> Result<(), ApproverError> {
        self.state = self.state.transition_to(CeremonyState::Denied)?;
        self.permit = None;
        Ok(())
    }

    /// Validate subject window/epochs at `now`, generate a fresh 32-byte challenge nonce
    /// internally via `nonce_generator`, issue a timestamp-bound [`HardwareActivationChallenge`],
    /// obtain the device-signed [`DeviceActivationAssertion`], cryptographically verify it against
    /// the enrolled hardware public key, and durably record the nonce in `nonce_store`
    /// (`Reviewed -> Activated`).
    ///
    /// On expiry, custody, revocation, hardware, or activation verification failure, transitions
    /// the session into a terminal state ([`CeremonyState::Expired`], [`CeremonyState::Revoked`],
    /// or [`CeremonyState::Failed`]) and clears any permit.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidTransition`], [`ApproverError::Expired`],
    /// [`ApproverError::HardwareProfileUnavailable`], [`ApproverError::ActivationRequired`],
    /// [`ApproverError::SubjectDigestMismatch`], or [`ApproverError::CustodyViolation`].
    pub fn activate(
        &mut self,
        signer: &dyn HardwareApproverSigner,
        nonce_generator: &mut dyn ChallengeNonceGenerator,
        now: u64,
        verifier: &dyn SignatureVerifier,
        nonce_store: &mut dyn ActivationNonceStore,
    ) -> Result<&DeviceActivationAssertion, ApproverError> {
        let next = self.state.transition_to(CeremonyState::Activated)?;
        let suite = self.policy.fields().suite;
        let result = (|| -> Result<ActivatedCeremonyPermit, ApproverError> {
            validate_subject_window_and_epochs(self.subject.fields(), self.policy, now)?;
            let custodies = signer.describe_custody(suite, &self.key_id)?;
            let enrollment = self
                .snapshot
                .resolve_active(&self.key_id, &self.principal_id)?;
            let enrolled_custodies: Vec<(String, ComponentCustody, bool)> = enrollment
                .components()
                .iter()
                .map(|c| (c.algorithm.clone(), c.custody, c.certified_non_exportable))
                .collect();
            if custodies != enrolled_custodies {
                return Err(ApproverError::CustodyViolation(
                    "live signer component custody does not match enrolled custody record",
                ));
            }

            let challenge_nonce = nonce_generator.next_challenge_nonce()?;
            let challenge = HardwareActivationChallenge::new(
                self.subject.subject_digest(),
                challenge_nonce,
                now,
                self.principal_id.clone(),
                self.key_id.clone(),
                self.domain,
                suite,
            )?;
            let assertion = signer.activate_for_challenge(&challenge)?;
            ActivatedCeremonyPermit::verify_and_mint(
                &challenge,
                enrollment,
                &self.policy.fields().activation_policy,
                assertion,
                verifier,
                nonce_store,
            )
        })();
        let permit = match result {
            Ok(permit) => permit,
            Err(err) => {
                self.record_terminal_failure(&err);
                return Err(err);
            }
        };

        self.state = next;
        self.permit = Some(permit);
        self.permit
            .as_ref()
            .map(ActivatedCeremonyPermit::assertion)
            .ok_or(ApproverError::ActivationRequired(
                "activation permit missing after activation step",
            ))
    }

    /// Atomically consume the single-use [`ActivatedCeremonyPermit`] and emit the signed
    /// [`CoSignatureEnvelope`] over canonical `MCJ-1(ApproverAttestation)` with
    /// [`AttestationSubjectType::AuthorizationSubject`] unconditionally pinned
    /// (`Activated -> Signed`).
    ///
    /// On expiry, clock regression before activation issuance, revocation, encoding, or signing
    /// error, clears the permit and transitions the session into the corresponding terminal state
    /// ([`CeremonyState::Expired`], [`CeremonyState::Revoked`], or [`CeremonyState::Failed`]) so
    /// an activated session is never left without its single-use permit.
    ///
    /// # Errors
    ///
    /// Returns [`ApproverError::InvalidTransition`], [`ApproverError::ActivationRequired`],
    /// [`ApproverError::Expired`], or signing errors.
    pub fn sign(
        &mut self,
        signer: &dyn HardwareApproverSigner,
        now: u64,
    ) -> Result<CoSignatureEnvelope, ApproverError> {
        let next = self.state.transition_to(CeremonyState::Signed)?;
        let result = (|| -> Result<CoSignatureEnvelope, ApproverError> {
            validate_subject_window_and_epochs(self.subject.fields(), self.policy, now)?;
            let enrollment = self
                .snapshot
                .resolve_active(&self.key_id, &self.principal_id)?;
            let attestation = ApproverAttestation {
                subject_type: AttestationSubjectType::AuthorizationSubject,
                subject_digest: self.subject.subject_digest(),
                key_id: self.key_id.clone(),
                signer_principal_id: self.principal_id.clone(),
                enrollment_binding_digest: enrollment.binding_digest(),
            };
            let canonical_attestation = attestation.to_canonical_bytes()?;
            let Some(permit) = self.permit.take() else {
                return Err(ApproverError::ActivationRequired(
                    "ceremony must hold a single-use hardware activation permit before signing",
                ));
            };
            if now < permit.issued_at_unix_secs() {
                return Err(ApproverError::ActivationRequired(
                    "signing clock regressed before hardware activation timestamp",
                ));
            }
            signer.sign_attestation(
                self.domain,
                self.policy.fields().suite,
                &canonical_attestation,
                permit,
            )
        })();
        match result {
            Ok(envelope) => {
                self.state = next;
                Ok(envelope)
            }
            Err(err) => {
                self.record_terminal_failure(&err);
                Err(err)
            }
        }
    }
}

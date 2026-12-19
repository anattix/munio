//! Canonical Evidence 0.2 five-profile schema validator and authenticated signature verifier.

use alloc::borrow::Cow;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use munio_contracts::digest::{Sha256Digest, Sha512Digest};
use munio_contracts::ids::format_escaped_bounded;
use munio_contracts::mcj1::{self, JsonValue, Mcj1Error};
use munio_crypto::digest::sha256;

use crate::EVIDENCE_SCHEMA_VERSION;
use crate::base64::decode_standard;
use crate::ocsf::eligible_ocsf_class_uid;

pub use munio_contracts::digest::DOMAIN_EVIDENCE_OUTER_SIGNING_V1;

/// Maximum byte length for bounded identifier, provenance, version, and digest tokens.
const MAX_TOKEN_BYTES: usize = 256;

/// Maximum byte length for an inline standard Base64 signature value (`signature.value`).
///
/// Sized to accommodate FIPS 204 ML-DSA-65 (3309 bytes = 4412 Base64 characters) and
/// ML-DSA-87 (4627 bytes = 6172 Base64 characters) with headroom while staying strictly bounded.
pub const MAX_SIGNATURE_VALUE_BYTES: usize = 8192;

/// Maximum displayed characters for untrusted dynamic strings in diagnostics.
const MAX_DIAG_CHARS: usize = 64;

/// Closed allowlist of permitted member names in `signature`.
const ALLOWED_SIGNATURE_KEYS: [&str; 4] = ["signer", "algorithm", "digest", "value"];

/// Evidence 0.2 five-profile discriminator union.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EvidenceProfile {
    /// Compliance check assessment (`compliance-assessment`, OCSF 2003).
    ComplianceAssessment,
    /// Asset/device inventory observation (`inventory-observation`, OCSF 5001 for device/asset).
    InventoryObservation,
    /// Vulnerability finding (`vulnerability-finding`, OCSF 2002).
    VulnerabilityFinding,
    /// Plan step execution receipt (`execution-receipt`, native-only).
    ExecutionReceipt,
    /// Cryptographic attestation appraisal (`attestation-appraisal`, native-only).
    AttestationAppraisal,
}

impl EvidenceProfile {
    /// Canonical wire discriminator string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ComplianceAssessment => "compliance-assessment",
            Self::InventoryObservation => "inventory-observation",
            Self::VulnerabilityFinding => "vulnerability-finding",
            Self::ExecutionReceipt => "execution-receipt",
            Self::AttestationAppraisal => "attestation-appraisal",
        }
    }

    /// Parse a wire profile discriminator.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "compliance-assessment" => Some(Self::ComplianceAssessment),
            "inventory-observation" => Some(Self::InventoryObservation),
            "vulnerability-finding" => Some(Self::VulnerabilityFinding),
            "execution-receipt" => Some(Self::ExecutionReceipt),
            "attestation-appraisal" => Some(Self::AttestationAppraisal),
            _ => None,
        }
    }

    /// Static OCSF 1.10.0 class UID associated with this profile family when eligible.
    ///
    /// Record-level eligibility (for example, `inventory-observation` device/asset subject kinds)
    /// is evaluated by [`crate::ocsf::eligible_ocsf_class_uid`].
    #[must_use]
    pub const fn ocsf_class_uid(self) -> Option<u16> {
        match self {
            Self::ComplianceAssessment => Some(2003),
            Self::InventoryObservation => Some(5001),
            Self::VulnerabilityFinding => Some(2002),
            Self::ExecutionReceipt | Self::AttestationAppraisal => None,
        }
    }
}

/// Evidence authority origin (`native` or `imported`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthorityOrigin {
    /// Produced directly under the recording authority.
    Native,
    /// Adopted from another authority.
    Imported,
}

impl AuthorityOrigin {
    /// Wire label for the origin.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Imported => "imported",
        }
    }
}

/// Authority source (`server` or `self`; `remote` is never an authority source).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthoritySource {
    /// Server authority.
    Server,
    /// Local self-mode authority.
    SelfMode,
}

impl AuthoritySource {
    /// Wire label for the authority source.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::SelfMode => "self",
        }
    }
}

/// Explicit state of cryptographic signature verification on a validated evidence record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureVerificationState {
    /// Structural and semantic schema validation only; cryptographic signatures were NOT verified.
    UnverifiedSchemaOnly,
    /// Outer signature cryptographically verified.
    Authenticated,
}

impl SignatureVerificationState {
    /// Stable wire label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnverifiedSchemaOnly => "unverified_schema_only",
            Self::Authenticated => "authenticated",
        }
    }
}

/// Context distinguishing which signature envelope is being authenticated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum SignatureContext {
    /// Outer signature on an Evidence 0.2 record.
    ///
    /// Payload: [`DOMAIN_EVIDENCE_OUTER_SIGNING_V1`] concatenated with the canonical MCJ-1 JSON
    /// of the record where `"signature"` retains only `{"algorithm": ..., "signer": ...}`
    /// (excluding `"digest"` and `"value"`).
    OuterRecord,
}

impl SignatureContext {
    /// Wire label for diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OuterRecord => "outer_record",
        }
    }
}

/// Policy-pinned signature algorithm and public key bytes bound to a `(SignatureContext, signer)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedSignerKey {
    algorithm: String,
    public_key: Vec<u8>,
}

impl PinnedSignerKey {
    /// Construct a validated pinned signer key.
    ///
    /// # Errors
    ///
    /// Returns [`SignaturePolicyError::InvalidAlgorithm`] if `algorithm` is empty or fails token
    /// validation, or [`SignaturePolicyError::EmptyPublicKey`] if `public_key` is empty.
    pub fn new(
        algorithm: impl Into<String>,
        public_key: impl Into<Vec<u8>>,
    ) -> Result<Self, SignaturePolicyError> {
        let algorithm = algorithm.into();
        let public_key = public_key.into();
        validate_token_value(&algorithm, "signature.algorithm")
            .map_err(|_| SignaturePolicyError::InvalidAlgorithm)?;
        if public_key.is_empty() {
            return Err(SignaturePolicyError::EmptyPublicKey);
        }
        Ok(Self {
            algorithm,
            public_key,
        })
    }

    /// Pinned signature algorithm identifier required for this signer.
    #[must_use]
    pub fn algorithm(&self) -> &str {
        &self.algorithm
    }

    /// Pinned public key bytes bound to this signer.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }
}

/// Configuration error returned when building a [`PinnedSignaturePolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignaturePolicyError {
    /// Signer identifier is empty or malformed.
    InvalidSigner,
    /// Algorithm identifier is empty or malformed.
    InvalidAlgorithm,
    /// Public key byte slice is empty, or the backend returned an empty canonical key identity.
    EmptyPublicKey,
    /// Backend rejected the public key encoding as invalid or non-canonical.
    InvalidPublicKey,
    /// Attempted to register a duplicate `(context, signer)` binding.
    DuplicateBinding {
        /// Signature context where the duplicate occurred.
        context: SignatureContext,
        /// Signer identifier that was already bound.
        signer: String,
    },
}

impl fmt::Display for SignaturePolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSigner => f.write_str("signature policy signer identifier is invalid"),
            Self::InvalidAlgorithm => {
                f.write_str("signature policy algorithm identifier is invalid")
            }
            Self::EmptyPublicKey => f.write_str("signature policy public key must not be empty"),
            Self::InvalidPublicKey => {
                f.write_str("signature policy public key encoding is invalid")
            }
            Self::DuplicateBinding { context, signer } => write!(
                f,
                "duplicate signature policy binding for context `{}` and signer `{}`",
                context.as_str(),
                format_escaped_bounded(signer, MAX_DIAG_CHARS)
            ),
        }
    }
}

impl core::error::Error for SignaturePolicyError {}

/// Caller-supplied low-level verification backend invoked by [`PinnedSignaturePolicy`] after
/// resolving a `(SignatureContext, signer)` policy binding and enforcing algorithm pinning and
/// inline signature digest consistency.
///
/// Every backend **must** explicitly define both [`canonical_key_identity`](Self::canonical_key_identity)
/// and [`verify`](Self::verify); there is no default key-identity implementation, so a backend
/// cannot silently inherit byte-exact comparison when its verifier accepts alternate encodings of
/// the same cryptographic key.
///
/// Implementing both methods compiles cleanly:
///
/// ```
/// use std::borrow::Cow;
///
/// use munio_evidence::verifier::{
///     EvidenceError, PinnedSignerKey, SignatureContext, SignatureEnvelope, SignaturePolicyError,
///     SignatureVerificationBackend,
/// };
///
/// struct ExplicitIdentityContract;
///
/// impl SignatureVerificationBackend for ExplicitIdentityContract {
///     fn canonical_key_identity<'a>(
///         &self,
///         key: &'a PinnedSignerKey,
///     ) -> Result<Cow<'a, [u8]>, SignaturePolicyError> {
///         Ok(Cow::Borrowed(key.public_key()))
///     }
///
///     fn verify(
///         &self,
///         context: SignatureContext,
///         _signing_payload: &[u8],
///         _signature: &SignatureEnvelope,
///         _inline_signature_bytes: Option<&[u8]>,
///         _pinned: &PinnedSignerKey,
///     ) -> Result<(), EvidenceError> {
///         Err(EvidenceError::SignatureVerificationFailed { context })
///     }
/// }
///
/// let _ = ExplicitIdentityContract;
/// ```
///
/// Omitting [`canonical_key_identity`](Self::canonical_key_identity) fails to compile (`E0046`):
///
/// ```compile_fail,E0046
/// use munio_evidence::verifier::{
///     EvidenceError, PinnedSignerKey, SignatureContext, SignatureEnvelope,
///     SignatureVerificationBackend,
/// };
///
/// struct MissingIdentityContract;
///
/// impl SignatureVerificationBackend for MissingIdentityContract {
///     fn verify(
///         &self,
///         context: SignatureContext,
///         _signing_payload: &[u8],
///         _signature: &SignatureEnvelope,
///         _inline_signature_bytes: Option<&[u8]>,
///         _pinned: &PinnedSignerKey,
///     ) -> Result<(), EvidenceError> {
///         Err(EvidenceError::SignatureVerificationFailed { context })
///     }
/// }
/// ```
pub trait SignatureVerificationBackend {
    /// Return a canonical non-empty byte identity for `key`, validating the key encoding at
    /// registration time inside [`PinnedSignaturePolicy`].
    ///
    /// This method is required so every backend makes an explicit key-validation decision:
    /// - Backends whose verifier accepts only a single canonical wire encoding per public key may
    ///   validate the encoding (rejecting malformed or non-canonical keys with
    ///   [`SignaturePolicyError::InvalidPublicKey`]) and return `Ok(Cow::Borrowed(key.public_key()))`.
    /// - Backends whose cryptographic verifier accepts multiple byte encodings for the same key
    ///   (for example compressed versus uncompressed points or alternate DER/raw forms) must
    ///   normalize equivalent encodings to a single canonical byte sequence, or reject
    ///   non-canonical encodings with [`SignaturePolicyError::InvalidPublicKey`].
    ///
    /// # Errors
    ///
    /// Return [`SignaturePolicyError`] (such as [`SignaturePolicyError::InvalidPublicKey`] or
    /// [`SignaturePolicyError::EmptyPublicKey`]) when a canonical identity cannot be derived.
    fn canonical_key_identity<'a>(
        &self,
        key: &'a PinnedSignerKey,
    ) -> Result<Cow<'a, [u8]>, SignaturePolicyError>;

    /// Verify `signature` over `signing_payload` using the policy-pinned `pinned` algorithm and
    /// public key.
    ///
    /// `verify` must remain consistent with [`canonical_key_identity`](Self::canonical_key_identity):
    /// two keys that verify the same signatures under this backend must map to the same canonical
    /// identity (or the non-canonical encoding must be rejected at registration time).
    ///
    /// When `signature.value` is present, [`PinnedSignaturePolicy`] decodes and digest-checks it
    /// beforehand and passes the raw bytes in `inline_signature_bytes`. Detached signatures pass
    /// `None` so backends with an external signature store can resolve by `signature.digest` (or
    /// fail closed if detached lookup is unsupported).
    ///
    /// # Errors
    ///
    /// Return any [`EvidenceError`] when cryptographic verification fails or detached signature
    /// resolution is unavailable.
    fn verify(
        &self,
        context: SignatureContext,
        signing_payload: &[u8],
        signature: &SignatureEnvelope,
        inline_signature_bytes: Option<&[u8]>,
        pinned: &PinnedSignerKey,
    ) -> Result<(), EvidenceError>;
}

/// Reference [`EvidenceSignatureVerifier`] policy keyed by `(SignatureContext, signer)` that pins
/// each signer's allowed algorithm and public key.
///
/// Enforces verifier-side pinning:
/// - Every `(SignatureContext, signer)` lookup resolves strictly within `context` without
///   allocating on lookup, rejecting unknown signers.
/// - Domain-tag framing is enforced directly on `signing_payload`: [`SignatureContext::OuterRecord`]
///   requires a non-empty body prefixed by [`DOMAIN_EVIDENCE_OUTER_SIGNING_V1`].
/// - Key encoding validation runs at registration time through
///   [`SignatureVerificationBackend::canonical_key_identity`], rejecting malformed or empty public
///   key material before any verification attempt.
/// - `signature.algorithm` must exactly match the pinned algorithm for `(context, signer)`,
///   rejecting algorithm relabelling with [`EvidenceError::SignatureVerificationFailed`].
#[derive(Debug, Clone)]
pub struct PinnedSignaturePolicy<B> {
    backend: B,
    bindings: BTreeMap<SignatureContext, BTreeMap<String, PinnedSignerKey>>,
}

impl<B> PinnedSignaturePolicy<B> {
    /// Create an empty fail-closed signature policy backed by `backend`.
    #[must_use]
    pub const fn new(backend: B) -> Self {
        Self {
            backend,
            bindings: BTreeMap::new(),
        }
    }

    /// Look up the pinned key for `(context, signer)` without allocating.
    #[must_use]
    pub fn lookup(&self, context: SignatureContext, signer: &str) -> Option<&PinnedSignerKey> {
        self.bindings
            .get(&context)
            .and_then(|bindings| bindings.get(signer))
    }
}

impl<B: SignatureVerificationBackend> PinnedSignaturePolicy<B> {
    /// Register a pinned `(algorithm, public_key)` binding for `(context, signer)`.
    ///
    /// Public key material is validated through
    /// [`SignatureVerificationBackend::canonical_key_identity`] before registration.
    ///
    /// # Errors
    ///
    /// Returns [`SignaturePolicyError::InvalidSigner`] for invalid signer tokens,
    /// [`SignaturePolicyError::InvalidPublicKey`] or [`SignaturePolicyError::EmptyPublicKey`] if
    /// the backend rejects the key or returns an empty canonical identity, or
    /// [`SignaturePolicyError::DuplicateBinding`] if `(context, signer)` is already registered.
    pub fn register(
        &mut self,
        context: SignatureContext,
        signer: impl Into<String>,
        key: PinnedSignerKey,
    ) -> Result<(), SignaturePolicyError> {
        let signer = signer.into();
        validate_token_value(&signer, "signature.signer")
            .map_err(|_| SignaturePolicyError::InvalidSigner)?;

        let canonical_key_id = self.backend.canonical_key_identity(&key)?;
        if canonical_key_id.is_empty() {
            return Err(SignaturePolicyError::EmptyPublicKey);
        }

        if self
            .bindings
            .get(&context)
            .is_some_and(|bindings| bindings.contains_key(&signer))
        {
            return Err(SignaturePolicyError::DuplicateBinding { context, signer });
        }
        self.bindings
            .entry(context)
            .or_default()
            .insert(signer, key);
        Ok(())
    }
}

impl<B: SignatureVerificationBackend> EvidenceSignatureVerifier for PinnedSignaturePolicy<B> {
    fn verify_signature(
        &self,
        context: SignatureContext,
        signing_payload: &[u8],
        signature: &SignatureEnvelope,
    ) -> Result<(), EvidenceError> {
        let fail = || EvidenceError::SignatureVerificationFailed { context };
        match context {
            SignatureContext::OuterRecord => {
                if !signing_payload.starts_with(DOMAIN_EVIDENCE_OUTER_SIGNING_V1)
                    || signing_payload.len() == DOMAIN_EVIDENCE_OUTER_SIGNING_V1.len()
                {
                    return Err(fail());
                }
            }
        }
        let pinned = self.lookup(context, &signature.signer).ok_or_else(fail)?;
        if signature.algorithm != pinned.algorithm() {
            return Err(fail());
        }
        validate_prefixed_digest(&signature.digest, "signature.digest").map_err(|_| fail())?;
        let inline_bytes = match signature.value {
            Some(ref b64) => {
                let decoded =
                    validate_signature_value(b64, "signature.value").map_err(|_| fail())?;
                validate_inline_signature_digest(&signature.digest, &decoded, "signature.digest")
                    .map_err(|_| fail())?;
                Some(decoded)
            }
            None => None,
        };
        self.backend
            .verify(
                context,
                signing_payload,
                signature,
                inline_bytes.as_deref(),
                pinned,
            )
            .map_err(|_| fail())
    }
}

/// Signature envelope extracted from an evidence record for cryptographic verification.
///
/// Callers may carry the full signature inline via standard Base64 in [`Self::value`]
/// (bounded to [`MAX_SIGNATURE_VALUE_BYTES`], accommodating ML-DSA-65 and ML-DSA-87 per
/// FIPS 204 Table 2), or omit [`Self::value`] and resolve a detached signature artifact
/// indexed by the prefixed cryptographic [`Self::digest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureEnvelope {
    /// Signer identifier.
    pub signer: String,
    /// Signature algorithm identifier.
    pub algorithm: String,
    /// Prefixed cryptographic digest (`sha256:`, `sha512:`, or `sha3-512:`) of the signature
    /// bytes or detached signature artifact.
    pub digest: String,
    /// Optional inline standard Base64-encoded signature bytes (bounded to
    /// [`MAX_SIGNATURE_VALUE_BYTES`]). `None` indicates detached lookup by [`Self::digest`].
    pub value: Option<String>,
}

/// Cryptographic signature verification seam injected by callers that hold trust roots.
///
/// # Security requirements for implementations
///
/// - Implementations **must** pin the set of allowed algorithms per `signature.signer` identity
///   rather than trusting `signature.algorithm` unconditionally.
/// - Implementations **must** enforce domain separation on `context`.
/// - For `0.2` outer records ([`SignatureContext::OuterRecord`]), `signing_payload` is prefixed
///   with [`DOMAIN_EVIDENCE_OUTER_SIGNING_V1`] and binds `signature.signer` and
///   `signature.algorithm` inside the canonical MCJ-1 object (excluding `"digest"` and `"value"`).
pub trait EvidenceSignatureVerifier {
    /// Verify `signature` over the canonical `signing_payload` bytes in `context`.
    ///
    /// # Errors
    ///
    /// Implementations must return an error whenever the signature is missing, untrusted,
    /// malformed, uses an algorithm not pinned for `signature.signer`, or does not authenticate
    /// `signing_payload`.
    fn verify_signature(
        &self,
        context: SignatureContext,
        signing_payload: &[u8],
        signature: &SignatureEnvelope,
    ) -> Result<(), EvidenceError>;
}

/// Schema-validated evidence record returned by [`validate_evidence_schema_bytes`].
///
/// All fields are private so external code cannot forge validation metadata or mutate a
/// validated record in place. Always carries [`SignatureVerificationState::UnverifiedSchemaOnly`]
/// unless authenticated through [`verify_evidence_authenticated`].
///
/// Valid records are constructed exclusively through [`validate_evidence_schema_bytes`] and
/// inspected through immutable accessors:
///
/// ```
/// use munio_contracts::mcj1::JsonValue;
/// use munio_evidence::verifier::{
///     AuthorityOrigin, EvidenceError, EvidenceProfile, SchemaValidatedEvidence,
///     SignatureVerificationState, validate_evidence_schema_bytes,
/// };
///
/// # fn main() -> Result<(), EvidenceError> {
/// let raw = br#"{"schema_version":"0.2","record_id":"rec-doc-1","tenant_id":"tenant-1","authority":{"source":"server","executed_via":"server-agent","origin":"native","import_ref":null},"critical_extensions":[],"signature":{"signer":"agent-01","algorithm":"ml-dsa-65","digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111"},"subject":{"kind":"asset","id":"asset-1"},"profile":"compliance-assessment","observation":{"method":"agent","collected_at":"2026-12-01T00:00:00Z"},"policy_revision_digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222","check":{"check_id":"CIS-1.1","pack_id":"cis","pack_version":"1.0.0"},"mappings":[{"framework":"CIS","framework_version":"8.0","control_id":"1.1","mapping_version":"1.0"}],"result":{"status":"pass","status_id":1}}"#;
/// let ev: SchemaValidatedEvidence = validate_evidence_schema_bytes(raw)?;
/// assert_eq!(ev.schema_version(), "0.2");
/// assert_eq!(ev.profile(), EvidenceProfile::ComplianceAssessment);
/// assert_eq!(ev.origin(), AuthorityOrigin::Native);
/// assert_eq!(ev.signature_verification(), SignatureVerificationState::UnverifiedSchemaOnly);
/// assert!(matches!(ev.record(), JsonValue::Object(_)));
/// # Ok(())
/// # }
/// ```
///
/// External construction is rejected at compile time:
///
/// ```compile_fail
/// use munio_contracts::mcj1::JsonValue;
/// use munio_evidence::verifier::{
///     AuthorityOrigin, EvidenceProfile, SchemaValidatedEvidence, SignatureVerificationState,
/// };
///
/// let _forged = SchemaValidatedEvidence {
///     schema_version: "0.2",
///     profile: EvidenceProfile::ComplianceAssessment,
///     record_id: String::from("forged"),
///     tenant_id: String::from("tenant"),
///     origin: AuthorityOrigin::Native,
///     signature_verification: SignatureVerificationState::Authenticated,
///     record: JsonValue::Null,
///     ocsf_class_uid: None,
/// };
/// ```
///
/// Callers can read verification state without mutating the validated wrapper:
///
/// ```
/// use munio_evidence::verifier::{SchemaValidatedEvidence, SignatureVerificationState};
///
/// fn inspect(ev: &SchemaValidatedEvidence) -> SignatureVerificationState {
///     ev.signature_verification()
/// }
/// ```
///
/// External in-place mutation of validated metadata or record fields is rejected at compile time:
///
/// ```compile_fail
/// use munio_evidence::verifier::{SchemaValidatedEvidence, SignatureVerificationState};
///
/// fn mutate(ev: &mut SchemaValidatedEvidence) {
///     ev.signature_verification = SignatureVerificationState::Authenticated;
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaValidatedEvidence {
    /// Contract schema version (`"0.2"`).
    schema_version: &'static str,
    /// Validated evidence profile.
    profile: EvidenceProfile,
    /// Logical record identifier.
    record_id: String,
    /// Tenant scope identifier.
    tenant_id: String,
    /// Authority origin (`Native` or `Imported`).
    origin: AuthorityOrigin,
    /// Explicit cryptographic signature verification state.
    signature_verification: SignatureVerificationState,
    /// Parsed JSON record preserving all unknown optional fields at every depth.
    record: JsonValue,
    /// Record-level OCSF 1.10.0 class UID when eligible for projection.
    ocsf_class_uid: Option<u16>,
}

impl SchemaValidatedEvidence {
    /// Contract schema version (`"0.2"`).
    #[must_use]
    pub const fn schema_version(&self) -> &'static str {
        self.schema_version
    }

    /// Validated evidence profile.
    #[must_use]
    pub const fn profile(&self) -> EvidenceProfile {
        self.profile
    }

    /// Logical record identifier.
    #[must_use]
    pub fn record_id(&self) -> &str {
        &self.record_id
    }

    /// Tenant scope identifier.
    #[must_use]
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    /// Authority origin (`Native` or `Imported`).
    #[must_use]
    pub const fn origin(&self) -> AuthorityOrigin {
        self.origin
    }

    /// Explicit cryptographic signature verification state.
    #[must_use]
    pub const fn signature_verification(&self) -> SignatureVerificationState {
        self.signature_verification
    }

    /// Immutable reference to the parsed JSON record preserving unknown optional fields.
    #[must_use]
    pub const fn record(&self) -> &JsonValue {
        &self.record
    }

    /// Record-level OCSF 1.10.0 class UID when eligible for projection.
    #[must_use]
    pub const fn ocsf_class_uid(&self) -> Option<u16> {
        self.ocsf_class_uid
    }

    /// Consume this validated evidence wrapper and return an editable, unauthenticated JSON record.
    ///
    /// Mutations to the returned [`JsonValue`] are detached from validation state and must be
    /// re-validated (and re-authenticated) before being treated as trusted evidence.
    #[must_use]
    pub fn into_unauthenticated_record(self) -> JsonValue {
        self.record
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(profile: EvidenceProfile, record: JsonValue) -> Self {
        let ocsf_class_uid = eligible_ocsf_class_uid(profile, &record);
        Self {
            schema_version: EVIDENCE_SCHEMA_VERSION,
            profile,
            record_id: "rec-1".to_string(),
            tenant_id: "tenant-1".to_string(),
            origin: AuthorityOrigin::Native,
            signature_verification: SignatureVerificationState::UnverifiedSchemaOnly,
            record,
            ocsf_class_uid,
        }
    }
}

/// Cryptographically authenticated evidence record returned exclusively by
/// [`verify_evidence_authenticated`].
///
/// All fields are private so safe downstream code cannot forge an authenticated wrapper or
/// mutate the authenticated payload in place.
///
/// # Trust-boundary separation
///
/// [`Self::authenticated_record`] (and [`Self::evidence`]`().record()`) exposes **only** the
/// cryptographically bound record view: top-level `"signature"` is narrowed to
/// `{"algorithm", "signer"}` matching [`DOMAIN_EVIDENCE_OUTER_SIGNING_V1`]; unbound
/// `signature.digest` and `signature.value` are stripped from the record view.
///
/// Envelope-level signature metadata (`signer`, `algorithm`, `digest`, optional inline `value`)
/// is exposed separately via [`Self::outer_signature`].
///
/// Valid authenticated records are obtained exclusively via [`verify_evidence_authenticated`]:
///
/// ```
/// use munio_evidence::verifier::{
///     AuthenticatedEvidence, EvidenceError, EvidenceSignatureVerifier, SchemaValidatedEvidence,
///     SignatureContext, SignatureEnvelope, verify_evidence_authenticated,
/// };
///
/// // Non-production test double; production callers MUST verify cryptographic signatures
/// // and pin allowed algorithms per signer.
/// struct TestOnlyAcceptAllVerifier;
/// impl EvidenceSignatureVerifier for TestOnlyAcceptAllVerifier {
///     fn verify_signature(
///         &self,
///         _context: SignatureContext,
///         _signing_payload: &[u8],
///         _signature: &SignatureEnvelope,
///     ) -> Result<(), EvidenceError> {
///         Ok(())
///     }
/// }
///
/// fn inspect_auth(auth: &AuthenticatedEvidence) -> (&SchemaValidatedEvidence, &SignatureEnvelope) {
///     (auth.evidence(), auth.outer_signature())
/// }
///
/// # fn main() -> Result<(), EvidenceError> {
/// let raw = br#"{"schema_version":"0.2","record_id":"rec-doc-2","tenant_id":"tenant-1","authority":{"source":"server","executed_via":"server-agent","origin":"native","import_ref":null},"critical_extensions":[],"signature":{"signer":"agent-01","algorithm":"ml-dsa-65","digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111"},"subject":{"kind":"asset","id":"asset-1"},"profile":"compliance-assessment","observation":{"method":"agent","collected_at":"2026-12-01T00:00:00Z"},"policy_revision_digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222","check":{"check_id":"CIS-1.1","pack_id":"cis","pack_version":"1.0.0"},"mappings":[{"framework":"CIS","framework_version":"8.0","control_id":"1.1","mapping_version":"1.0"}],"result":{"status":"pass","status_id":1}}"#;
/// let auth = verify_evidence_authenticated(raw, &TestOnlyAcceptAllVerifier)?;
/// let (ev, sig) = inspect_auth(&auth);
/// assert_eq!(ev.record_id(), "rec-doc-2");
/// assert_eq!(sig.signer, "agent-01");
/// # Ok(())
/// # }
/// ```
///
/// External construction is rejected at compile time:
///
/// ```compile_fail
/// use munio_evidence::verifier::{
///     AuthenticatedEvidence, SchemaValidatedEvidence, SignatureEnvelope,
/// };
///
/// fn forge(ev: SchemaValidatedEvidence, sig: SignatureEnvelope) -> AuthenticatedEvidence {
///     AuthenticatedEvidence {
///         evidence: ev,
///         outer_signature: sig,
///     }
/// }
/// ```
///
/// External in-place mutation of authenticated state is rejected at compile time:
///
/// ```compile_fail
/// use munio_evidence::verifier::{AuthenticatedEvidence, SignatureEnvelope};
///
/// fn mutate(auth: &mut AuthenticatedEvidence, sig: SignatureEnvelope) {
///     auth.outer_signature = sig;
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedEvidence {
    /// Underlying schema-validated evidence with `signature_verification == Authenticated` and
    /// unbound outer signature envelope fields stripped from `record`.
    evidence: SchemaValidatedEvidence,
    /// Separated outer signature envelope containing unbound `digest` and optional inline `value`.
    outer_signature: SignatureEnvelope,
}

impl AuthenticatedEvidence {
    /// Immutable view of the authenticated [`SchemaValidatedEvidence`] record.
    ///
    /// Its [`SchemaValidatedEvidence::record`] contains only cryptographically bound content
    /// (unbound outer signature envelope fields are stripped and exposed separately via
    /// [`Self::outer_signature`]).
    #[must_use]
    pub const fn evidence(&self) -> &SchemaValidatedEvidence {
        &self.evidence
    }

    /// Immutable view of the cryptographically bound JSON record with unbound outer signature
    /// envelope metadata removed.
    #[must_use]
    pub const fn authenticated_record(&self) -> &JsonValue {
        self.evidence.record()
    }

    /// Outer signature envelope separated from [`Self::authenticated_record`].
    ///
    /// `signer` and `algorithm` are bound under the signature while `digest` and `value` are
    /// envelope-level metadata (validated for consistency when `value` is inline).
    #[must_use]
    pub const fn outer_signature(&self) -> &SignatureEnvelope {
        &self.outer_signature
    }

    /// Consume this authenticated evidence wrapper and return an editable, unauthenticated JSON record.
    ///
    /// Dropping [`AuthenticatedEvidence`] intentionally discards authenticated proof status so
    /// subsequent edits cannot masquerade as verified evidence.
    #[must_use]
    pub fn into_unauthenticated_record(self) -> JsonValue {
        self.evidence.into_unauthenticated_record()
    }
}

/// Typed error returned by evidence schema validation and signature authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EvidenceError {
    /// Input bytes are not valid UTF-8.
    InvalidUtf8,
    /// Input is not valid canonical-compatible JSON.
    InvalidJson(Mcj1Error),
    /// Root JSON value is not an object.
    NotAnObject,
    /// Missing, non-string, or unsupported `schema_version` (only `"0.2"` is supported).
    UnsupportedVersion {
        /// Observed `schema_version` string when present, or `None`.
        found: Option<String>,
    },
    /// Required field missing or has an invalid type/value.
    SchemaViolation {
        /// Dot-separated field path.
        field: &'static str,
        /// Human-readable reason.
        detail: &'static str,
    },
    /// Unknown critical extension encountered.
    UnknownCriticalExtension {
        /// Unknown extension name.
        extension: String,
    },
    /// Imported record is missing a non-empty `authority.import_ref`.
    ImportRefRequired,
    /// Imported record is missing `import_provenance`.
    ImportProvenanceRequired,
    /// `result.status_id` disagrees with `result.status`.
    StatusIdMismatch {
        /// Declared `result.status`.
        status: String,
        /// Declared `result.status_id`.
        status_id: i64,
    },
    /// Execution receipt `result.status` disagrees with `outcome`.
    ExecutionOutcomeMismatch {
        /// Declared `result.status`.
        status: String,
        /// Declared `outcome`.
        outcome: String,
    },
    /// Imported evidence presented as execution authority.
    ImportedExecutionAuthorityForbidden,
    /// Imported record declares `original_signature_check = "failed"`.
    OriginalSignatureFailed,
    /// Cryptographic signature verification failed in the given context.
    SignatureVerificationFailed {
        /// Signature context that failed authentication.
        context: SignatureContext,
    },
}

impl EvidenceError {
    /// Stable machine-readable error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidUtf8 => "invalid_utf8",
            Self::InvalidJson(_) => "invalid_json",
            Self::NotAnObject => "not_an_object",
            Self::UnsupportedVersion { .. } => "unsupported_version",
            Self::SchemaViolation { .. } => "schema_violation",
            Self::UnknownCriticalExtension { .. } => "unknown_critical_extension",
            Self::ImportRefRequired => "import_ref_required",
            Self::ImportProvenanceRequired => "import_provenance_required",
            Self::StatusIdMismatch { .. } => "status_id_mismatch",
            Self::ExecutionOutcomeMismatch { .. } => "execution_outcome_mismatch",
            Self::ImportedExecutionAuthorityForbidden => "imported_execution_authority_forbidden",
            Self::OriginalSignatureFailed => "original_signature_failed",
            Self::SignatureVerificationFailed { .. } => "signature_verification_failed",
        }
    }
}

impl fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUtf8 => f.write_str("evidence input is not valid UTF-8"),
            Self::InvalidJson(err) => write!(f, "invalid evidence JSON: {err}"),
            Self::NotAnObject => f.write_str("evidence record root must be a JSON object"),
            Self::UnsupportedVersion { found: Some(v) } => {
                let safe = format_escaped_bounded(v, MAX_DIAG_CHARS);
                write!(f, "unsupported_version: `{safe}`")
            }
            Self::UnsupportedVersion { found: None } => {
                f.write_str("unsupported_version: missing or non-string schema_version")
            }
            Self::SchemaViolation { field, detail } => {
                write!(f, "schema violation at `{field}`: {detail}")
            }
            Self::UnknownCriticalExtension { extension } => {
                let safe = format_escaped_bounded(extension, MAX_DIAG_CHARS);
                write!(f, "unknown critical extension `{safe}`")
            }
            Self::ImportRefRequired => {
                f.write_str("imported evidence requires non-empty authority.import_ref")
            }
            Self::ImportProvenanceRequired => {
                f.write_str("imported evidence requires import_provenance")
            }
            Self::StatusIdMismatch { status, status_id } => {
                let safe = format_escaped_bounded(status, MAX_DIAG_CHARS);
                write!(
                    f,
                    "result.status `{safe}` disagrees with result.status_id {status_id}"
                )
            }
            Self::ExecutionOutcomeMismatch { status, outcome } => {
                let safe_status = format_escaped_bounded(status, MAX_DIAG_CHARS);
                let safe_outcome = format_escaped_bounded(outcome, MAX_DIAG_CHARS);
                write!(
                    f,
                    "execution receipt result.status `{safe_status}` disagrees with outcome `{safe_outcome}`"
                )
            }
            Self::ImportedExecutionAuthorityForbidden => {
                f.write_str("imported evidence cannot grant execution authority")
            }
            Self::OriginalSignatureFailed => {
                f.write_str("imported record original signature verification failed")
            }
            Self::SignatureVerificationFailed { context } => {
                write!(
                    f,
                    "evidence cryptographic signature verification failed ({})",
                    context.as_str()
                )
            }
        }
    }
}

impl core::error::Error for EvidenceError {}

/// Map an OCSF compliance `status_id` (`0 | 1 | 2 | 3 | 99`) to its canonical status string.
#[must_use]
pub const fn status_from_status_id(status_id: i64) -> Option<&'static str> {
    match status_id {
        0 => Some("unknown"),
        1 => Some("pass"),
        2 => Some("warning"),
        3 => Some("fail"),
        99 => Some("other"),
        _ => None,
    }
}

/// Schema-validate raw canonical Evidence 0.2 JSON bytes.
///
/// This function performs structural and semantic validation ONLY; it does NOT cryptographically
/// verify signatures. Returned records always have
/// `signature_verification() == SignatureVerificationState::UnverifiedSchemaOnly`. Use
/// [`verify_evidence_authenticated`] to authenticate signatures with a trusted verifier.
///
/// Timestamps (`observation.collected_at`, `import_provenance.imported_at`, `appraised_at`) must
/// follow the strict RFC 3339 §5.6 subset: uppercase `T` date-time separator, uppercase `Z` or
/// numeric offset `±HH:MM` (`00:00..=23:59`) resolving to a non-negative Unix instant
/// (`>= 1970-01-01T00:00:00Z`), calendar years `1970..=9999`, up to 9 fractional second digits
/// (truncated to milliseconds), and leap-second `60` excluded.
///
/// # Errors
///
/// Returns [`EvidenceError`] on invalid UTF-8/JSON, unsupported or missing `schema_version`,
/// schema violation, unknown critical extension, or semantic rule failure.
pub fn validate_evidence_schema_bytes(
    raw: &[u8],
) -> Result<SchemaValidatedEvidence, EvidenceError> {
    let text = core::str::from_utf8(raw).map_err(|_| EvidenceError::InvalidUtf8)?;
    let value = mcj1::parse(text).map_err(EvidenceError::InvalidJson)?;
    let JsonValue::Object(ref obj) = value else {
        return Err(EvidenceError::NotAnObject);
    };
    validate_evidence_schema_parsed(&value, obj)
}

fn validate_evidence_schema_parsed(
    value: &JsonValue,
    obj: &BTreeMap<String, JsonValue>,
) -> Result<SchemaValidatedEvidence, EvidenceError> {
    match obj.get("schema_version") {
        Some(JsonValue::String(s)) if s == EVIDENCE_SCHEMA_VERSION => verify_v02(obj, value),
        Some(JsonValue::String(other)) => Err(EvidenceError::UnsupportedVersion {
            found: Some(other.clone()),
        }),
        _ => Err(EvidenceError::UnsupportedVersion { found: None }),
    }
}

/// Schema-validate AND cryptographically authenticate raw canonical Evidence 0.2 JSON bytes.
///
/// Verifies the outer signature over the domain-separated payload
/// ([`DOMAIN_EVIDENCE_OUTER_SIGNING_V1`] + canonical MCJ-1 JSON binding `signature.signer` and
/// `signature.algorithm`) under [`SignatureContext::OuterRecord`]. Inline `signature.digest`
/// consistency checks use the built-in FIPS 180-4 SHA-256 implementation
/// (`munio_crypto::digest::sha256`).
///
/// # Security requirements
///
/// - `verifier` **must** satisfy all [`EvidenceSignatureVerifier`] security requirements, including
///   per-signer algorithm pinning.
///
/// # Errors
///
/// Returns [`EvidenceError`] on schema failure or signature verification failure.
pub fn verify_evidence_authenticated(
    raw: &[u8],
    verifier: &dyn EvidenceSignatureVerifier,
) -> Result<AuthenticatedEvidence, EvidenceError> {
    let mut validated = validate_evidence_schema_bytes(raw)?;
    let JsonValue::Object(ref obj) = validated.record else {
        return Err(EvidenceError::NotAnObject);
    };

    let outer_sig = extract_signature_envelope(
        obj,
        "signature",
        "signature",
        "signature.signer",
        "signature.algorithm",
        "signature.digest",
        "signature.value",
    )?;
    let outer_payload = evidence_outer_signing_payload(&validated.record)?;
    verifier
        .verify_signature(SignatureContext::OuterRecord, &outer_payload, &outer_sig)
        .map_err(|_| EvidenceError::SignatureVerificationFailed {
            context: SignatureContext::OuterRecord,
        })?;

    // Separate unbound outer signature envelope metadata from authenticated record content.
    if let JsonValue::Object(ref mut auth_obj) = validated.record {
        let mut bound_sig = BTreeMap::new();
        bound_sig.insert(
            "algorithm".to_string(),
            JsonValue::String(outer_sig.algorithm.clone()),
        );
        bound_sig.insert(
            "signer".to_string(),
            JsonValue::String(outer_sig.signer.clone()),
        );
        auth_obj.insert("signature".to_string(), JsonValue::Object(bound_sig));
    }

    validated.signature_verification = SignatureVerificationState::Authenticated;
    Ok(AuthenticatedEvidence {
        evidence: validated,
        outer_signature: outer_sig,
    })
}

/// Fail-closed negative exclusion guard at an execution boundary.
///
/// Performs full schema and semantic validation via [`validate_evidence_schema_bytes`] and rejects
/// any payload that is not a valid canonical `0.2` native evidence record
/// (`authority.origin == "native"` and no `import_provenance`). Imported `0.2` records,
/// unsupported schema versions, and malformed native `0.2` records are all rejected.
///
/// Returning `Ok(())` is solely a negative exclusion guard proving the payload is not imported
/// evidence. It is **not** a positive grant of execution authority; callers must still
/// cryptographically authenticate signatures and authorize execution separately.
///
/// # Errors
///
/// Returns [`EvidenceError::ImportedExecutionAuthorityForbidden`] for imported `0.2` evidence;
/// returns [`EvidenceError::UnsupportedVersion`], [`EvidenceError::SchemaViolation`],
/// [`EvidenceError::InvalidUtf8`], [`EvidenceError::InvalidJson`], or
/// [`EvidenceError::NotAnObject`] (or other validation errors from
/// [`validate_evidence_schema_bytes`]) for malformed or non-`0.2` payloads.
pub fn reject_execution_authority_from_evidence(raw: &[u8]) -> Result<(), EvidenceError> {
    let text = core::str::from_utf8(raw).map_err(|_| EvidenceError::InvalidUtf8)?;
    let value = mcj1::parse(text).map_err(EvidenceError::InvalidJson)?;
    let JsonValue::Object(ref obj) = value else {
        return Err(EvidenceError::NotAnObject);
    };
    if let Some(JsonValue::Object(auth)) = obj.get("authority")
        && let Some(JsonValue::String(origin)) = auth.get("origin")
        && origin == "imported"
    {
        return Err(EvidenceError::ImportedExecutionAuthorityForbidden);
    }
    let validated = validate_evidence_schema_parsed(&value, obj)?;
    if validated.origin() != AuthorityOrigin::Native {
        return Err(EvidenceError::ImportedExecutionAuthorityForbidden);
    }
    Ok(())
}

/// Build the domain-separated canonical signing payload for a `0.2` outer evidence record.
///
/// Replaces `signature` with the bound subset `{"algorithm": ..., "signer": ...}` (excluding
/// `"digest"` and `"value"`), canonicalizes the resulting MCJ-1 object, and prepends
/// [`DOMAIN_EVIDENCE_OUTER_SIGNING_V1`].
///
/// # Errors
///
/// Returns [`EvidenceError::NotAnObject`] if `value` is not a JSON object,
/// [`EvidenceError::UnsupportedVersion`] if `schema_version` is missing or not `"0.2"`,
/// [`EvidenceError::SchemaViolation`] if `signature`, `signature.signer`, or
/// `signature.algorithm` is missing or invalid, or [`EvidenceError::InvalidJson`] if the object
/// violates MCJ-1 canonicalization budgets.
pub fn evidence_outer_signing_payload(value: &JsonValue) -> Result<Vec<u8>, EvidenceError> {
    let JsonValue::Object(obj) = value else {
        return Err(EvidenceError::NotAnObject);
    };
    match obj.get("schema_version") {
        Some(JsonValue::String(s)) if s == EVIDENCE_SCHEMA_VERSION => {}
        Some(JsonValue::String(other)) => {
            return Err(EvidenceError::UnsupportedVersion {
                found: Some(other.clone()),
            });
        }
        _ => return Err(EvidenceError::UnsupportedVersion { found: None }),
    }
    let sig_obj = require_obj(obj, "signature")?;
    let signer = require_token(sig_obj, "signature.signer", "signer")?;
    let algorithm = require_token(sig_obj, "signature.algorithm", "algorithm")?;
    canonical_v02_outer_signing_payload(obj, algorithm, signer)
}

fn canonical_v02_outer_signing_payload(
    obj: &BTreeMap<String, JsonValue>,
    algorithm: &str,
    signer: &str,
) -> Result<Vec<u8>, EvidenceError> {
    let mut bound = obj.clone();
    let mut sig_binding = BTreeMap::new();
    sig_binding.insert(
        "algorithm".to_string(),
        JsonValue::String(algorithm.to_string()),
    );
    sig_binding.insert("signer".to_string(), JsonValue::String(signer.to_string()));
    bound.insert("signature".to_string(), JsonValue::Object(sig_binding));
    let canonical = JsonValue::Object(bound)
        .to_canonical_string()
        .map_err(EvidenceError::InvalidJson)?;
    let mut payload = Vec::with_capacity(DOMAIN_EVIDENCE_OUTER_SIGNING_V1.len() + canonical.len());
    payload.extend_from_slice(DOMAIN_EVIDENCE_OUTER_SIGNING_V1);
    payload.extend_from_slice(canonical.as_bytes());
    Ok(payload)
}

fn extract_signature_envelope(
    parent: &BTreeMap<String, JsonValue>,
    key: &'static str,
    sig_path: &'static str,
    signer_path: &'static str,
    alg_path: &'static str,
    digest_path: &'static str,
    value_path: &'static str,
) -> Result<SignatureEnvelope, EvidenceError> {
    let sig = require_obj(parent, key)?;
    validate_signature_obj(
        sig,
        sig_path,
        signer_path,
        alg_path,
        digest_path,
        value_path,
    )?;
    let signer = require_token(sig, signer_path, "signer")?.to_string();
    let algorithm = require_token(sig, alg_path, "algorithm")?.to_string();
    let digest = require_digest_token(sig, digest_path, "digest")?.to_string();
    let value = match sig.get("value") {
        None => None,
        Some(JsonValue::String(raw)) => Some(raw.clone()),
        Some(_) => {
            return Err(EvidenceError::SchemaViolation {
                field: value_path,
                detail: "expected standard Base64 JSON string",
            });
        }
    };
    Ok(SignatureEnvelope {
        signer,
        algorithm,
        digest,
        value,
    })
}

fn require_obj<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    field: &'static str,
) -> Result<&'a BTreeMap<String, JsonValue>, EvidenceError> {
    match map.get(field) {
        Some(JsonValue::Object(o)) => Ok(o),
        _ => Err(EvidenceError::SchemaViolation {
            field,
            detail: "expected JSON object",
        }),
    }
}

fn require_str<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    path: &'static str,
    key: &str,
) -> Result<&'a str, EvidenceError> {
    match map.get(key) {
        Some(JsonValue::String(s)) => Ok(s.as_str()),
        _ => Err(EvidenceError::SchemaViolation {
            field: path,
            detail: "expected JSON string",
        }),
    }
}

fn validate_token_value(raw: &str, path: &'static str) -> Result<(), EvidenceError> {
    if raw.is_empty() || raw.len() > MAX_TOKEN_BYTES || !raw.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(EvidenceError::SchemaViolation {
            field: path,
            detail: "must be a non-empty bounded ASCII graphic token",
        });
    }
    Ok(())
}

fn require_token<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    path: &'static str,
    key: &str,
) -> Result<&'a str, EvidenceError> {
    let s = require_str(map, path, key)?;
    validate_token_value(s, path)?;
    Ok(s)
}

fn validate_signature_value(raw: &str, path: &'static str) -> Result<Vec<u8>, EvidenceError> {
    if raw.is_empty() || raw.len() > MAX_SIGNATURE_VALUE_BYTES {
        return Err(EvidenceError::SchemaViolation {
            field: path,
            detail: "signature value must be non-empty and at most 8192 Base64 bytes",
        });
    }
    decode_standard(raw).map_err(|_| EvidenceError::SchemaViolation {
        field: path,
        detail: "signature value must be valid standard Base64",
    })
}

fn validate_inline_signature_digest(
    digest: &str,
    decoded_value: &[u8],
    digest_path: &'static str,
) -> Result<(), EvidenceError> {
    let Some(expected_hex) = digest.strip_prefix("sha256:") else {
        return Err(EvidenceError::SchemaViolation {
            field: digest_path,
            detail: "inline signature.value requires a sha256: digest for consistency verification",
        });
    };
    let actual_hex = sha256(decoded_value).to_hex();
    if actual_hex != expected_hex {
        return Err(EvidenceError::SchemaViolation {
            field: digest_path,
            detail: "inline signature.digest does not match decoded signature.value",
        });
    }
    Ok(())
}

fn validate_prefixed_digest(raw: &str, path: &'static str) -> Result<(), EvidenceError> {
    if let Some(hex) = raw.strip_prefix("sha256:") {
        if Sha256Digest::from_hex(hex).is_err() {
            return Err(EvidenceError::SchemaViolation {
                field: path,
                detail: "sha256: digest must carry 64 lowercase hex characters",
            });
        }
        return Ok(());
    }
    if let Some(hex) = raw
        .strip_prefix("sha512:")
        .or_else(|| raw.strip_prefix("sha3-512:"))
    {
        if Sha512Digest::from_hex(hex).is_err() {
            return Err(EvidenceError::SchemaViolation {
                field: path,
                detail: "512-bit digest must carry 128 lowercase hex characters",
            });
        }
        return Ok(());
    }
    Err(EvidenceError::SchemaViolation {
        field: path,
        detail: "digest must use supported prefix sha256:, sha512:, or sha3-512:",
    })
}

fn require_digest_token<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    path: &'static str,
    key: &str,
) -> Result<&'a str, EvidenceError> {
    let s = require_token(map, path, key)?;
    validate_prefixed_digest(s, path)?;
    Ok(s)
}

fn validate_rfc3339_value(raw: &str, path: &'static str) -> Result<(), EvidenceError> {
    if parse_rfc3339_epoch_millis(raw).is_none() {
        return Err(EvidenceError::SchemaViolation {
            field: path,
            detail: "must be a strict canonical RFC 3339 timestamp (uppercase T/Z, no leap second 60)",
        });
    }
    Ok(())
}

fn require_rfc3339<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    path: &'static str,
    key: &str,
) -> Result<&'a str, EvidenceError> {
    let s = require_str(map, path, key)?;
    validate_rfc3339_value(s, path)?;
    Ok(s)
}

fn parse_ascii_digits(bytes: &[u8]) -> Option<u32> {
    let mut acc = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc * 10 + u32::from(b - b'0');
    }
    Some(acc)
}

const fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

const fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-to-days algorithm returning days since 1970-01-01 for `year >= 1970`.
const fn days_from_unix_epoch(year: u32, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y / 400;
    let yoe = y - era * 400;
    let m = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    (era * 146_097 + doe) as i64 - 719_468
}

/// Parse a strict RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS(.frac)?(Z|±HH:MM)`) into Unix epoch
/// milliseconds.
///
/// This enforces a strict subset of RFC 3339 §5.6:
/// - uppercase `T` date-time separator;
/// - uppercase `Z` UTC indicator or signed numeric offset `±HH:MM` (`00:00..=23:59`);
/// - calendar years `1970..=9999` resolving to non-negative Unix epoch seconds (`>= 0`);
/// - up to 9 fractional second digits (truncated to millisecond precision);
/// - seconds strictly `00..=59` (leap second `60` excluded).
#[must_use]
pub(crate) fn parse_rfc3339_epoch_millis(raw: &str) -> Option<i64> {
    parse_rfc3339_epoch_millis_bytes(raw.as_bytes())
}

#[must_use]
fn parse_rfc3339_epoch_millis_bytes(b: &[u8]) -> Option<i64> {
    if b.len() < 20 {
        return None;
    }
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }

    let year = parse_ascii_digits(&b[0..4])?;
    let month = parse_ascii_digits(&b[5..7])?;
    let day = parse_ascii_digits(&b[8..10])?;
    let hour = parse_ascii_digits(&b[11..13])?;
    let minute = parse_ascii_digits(&b[14..16])?;
    let second = parse_ascii_digits(&b[17..19])?;

    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }

    let mut pos = 19usize;
    let mut millis = 0i64;
    if b[pos] == b'.' {
        pos += 1;
        let frac_bytes = &b[pos..];
        let frac_len = frac_bytes.iter().take_while(|c| c.is_ascii_digit()).count();
        if frac_len == 0 || frac_len > 9 {
            return None;
        }
        for (&digit, scale) in frac_bytes[..frac_len].iter().zip([100i64, 10, 1]) {
            millis += i64::from(digit - b'0') * scale;
        }
        pos += frac_len;
    }

    let tail = &b[pos..];
    let offset_secs: i64 = if tail == b"Z" {
        0
    } else if tail.len() == 6 && (tail[0] == b'+' || tail[0] == b'-') && tail[3] == b':' {
        let off_h = parse_ascii_digits(&tail[1..3])?;
        let off_m = parse_ascii_digits(&tail[4..6])?;
        if off_h > 23 || off_m > 59 {
            return None;
        }
        let abs = i64::from(off_h) * 3600 + i64::from(off_m) * 60;
        if tail[0] == b'+' { abs } else { -abs }
    } else {
        return None;
    };

    let days = days_from_unix_epoch(year, month, day);
    let secs = days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second)
        - offset_secs;
    if secs < 0 {
        return None;
    }
    Some(secs * 1000 + millis)
}

fn require_array<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    path: &'static str,
    key: &str,
) -> Result<&'a [JsonValue], EvidenceError> {
    match map.get(key) {
        Some(JsonValue::Array(items)) => Ok(items.as_slice()),
        _ => Err(EvidenceError::SchemaViolation {
            field: path,
            detail: "expected JSON array",
        }),
    }
}

fn validate_signature_obj(
    sig: &BTreeMap<String, JsonValue>,
    sig_path: &'static str,
    signer_path: &'static str,
    alg_path: &'static str,
    digest_path: &'static str,
    value_path: &'static str,
) -> Result<(), EvidenceError> {
    for key in sig.keys() {
        if !ALLOWED_SIGNATURE_KEYS.contains(&key.as_str()) {
            return Err(EvidenceError::SchemaViolation {
                field: sig_path,
                detail: "signature object contains unknown member",
            });
        }
    }
    let _ = require_token(sig, signer_path, "signer")?;
    let _ = require_token(sig, alg_path, "algorithm")?;
    let digest = require_digest_token(sig, digest_path, "digest")?;
    if let Some(val) = sig.get("value") {
        let JsonValue::String(s) = val else {
            return Err(EvidenceError::SchemaViolation {
                field: value_path,
                detail: "expected standard Base64 JSON string",
            });
        };
        let decoded = validate_signature_value(s, value_path)?;
        validate_inline_signature_digest(digest, &decoded, digest_path)?;
    }
    Ok(())
}

fn validate_check_obj(check: &BTreeMap<String, JsonValue>) -> Result<(), EvidenceError> {
    let _ = require_token(check, "check.check_id", "check_id")?;
    let _ = require_token(check, "check.pack_id", "pack_id")?;
    let _ = require_token(check, "check.pack_version", "pack_version")?;
    Ok(())
}

fn validate_mappings_array(items: &[JsonValue]) -> Result<(), EvidenceError> {
    for item in items {
        let JsonValue::Object(m) = item else {
            return Err(EvidenceError::SchemaViolation {
                field: "mappings",
                detail: "each mapping entry must be a JSON object",
            });
        };
        let _ = require_token(m, "mappings.framework", "framework")?;
        let _ = require_token(m, "mappings.framework_version", "framework_version")?;
        let _ = require_token(m, "mappings.control_id", "control_id")?;
        let _ = require_token(m, "mappings.mapping_version", "mapping_version")?;
    }
    Ok(())
}

fn verify_v02(
    obj: &BTreeMap<String, JsonValue>,
    full_value: &JsonValue,
) -> Result<SchemaValidatedEvidence, EvidenceError> {
    if obj.contains_key("legacy_source") {
        return Err(EvidenceError::SchemaViolation {
            field: "legacy_source",
            detail: "legacy_source is not supported in canonical 0.2 records",
        });
    }
    let record_id = require_token(obj, "record_id", "record_id")?;
    if record_id.starts_with("legacy-sha256:") {
        return Err(EvidenceError::SchemaViolation {
            field: "record_id",
            detail: "legacy-sha256: record_id prefix is forbidden",
        });
    }
    let tenant_id = require_token(obj, "tenant_id", "tenant_id")?;

    // Validate authority block
    let authority = require_obj(obj, "authority")?;
    let source = require_str(authority, "authority.source", "source")?;
    if source != "server" && source != "self" {
        return Err(EvidenceError::SchemaViolation {
            field: "authority.source",
            detail: "must be \"server\" or \"self\"",
        });
    }
    let _ = require_token(authority, "authority.executed_via", "executed_via")?;
    let origin = match require_str(authority, "authority.origin", "origin")? {
        "native" => AuthorityOrigin::Native,
        "imported" => AuthorityOrigin::Imported,
        _ => {
            return Err(EvidenceError::SchemaViolation {
                field: "authority.origin",
                detail: "must be \"native\" or \"imported\"",
            });
        }
    };

    // critical_extensions must be an array of strings with no unknown entries.
    let crit_exts = require_array(obj, "critical_extensions", "critical_extensions")?;
    if let Some(ext) = crit_exts.first() {
        let JsonValue::String(name) = ext else {
            return Err(EvidenceError::SchemaViolation {
                field: "critical_extensions",
                detail: "each critical extension must be a string",
            });
        };
        return Err(EvidenceError::UnknownCriticalExtension {
            extension: name.clone(),
        });
    }

    // Validate signature and subject
    let sig = require_obj(obj, "signature")?;
    validate_signature_obj(
        sig,
        "signature",
        "signature.signer",
        "signature.algorithm",
        "signature.digest",
        "signature.value",
    )?;
    let subject = require_obj(obj, "subject")?;
    let _ = require_token(subject, "subject.kind", "kind")?;
    let _ = require_token(subject, "subject.id", "id")?;

    // Validate profile discriminator
    let profile_str = require_str(obj, "profile", "profile")?;
    let profile = EvidenceProfile::parse(profile_str).ok_or(EvidenceError::SchemaViolation {
        field: "profile",
        detail: "unknown evidence profile discriminator",
    })?;

    // Observation and result are required on every profile.
    let observation = require_obj(obj, "observation")?;
    let _ = require_token(observation, "observation.method", "method")?;
    let _ = require_rfc3339(observation, "observation.collected_at", "collected_at")?;
    let result = require_obj(obj, "result")?;
    let status = require_token(result, "result.status", "status")?;

    // When result.status_id is present, it must agree with result.status.
    if let Some(status_id_val) = result.get("status_id") {
        let JsonValue::Int(status_id) = status_id_val else {
            return Err(EvidenceError::SchemaViolation {
                field: "result.status_id",
                detail: "expected JSON integer",
            });
        };
        let expected_status =
            status_from_status_id(*status_id).ok_or(EvidenceError::SchemaViolation {
                field: "result.status_id",
                detail: "must be 0, 1, 2, 3, or 99",
            })?;
        if status != expected_status {
            return Err(EvidenceError::StatusIdMismatch {
                status: status.to_string(),
                status_id: *status_id,
            });
        }
    }

    // Imported origin requires non-empty import_ref and valid canonical 0.2 import_provenance.
    if origin == AuthorityOrigin::Imported {
        match authority.get("import_ref") {
            Some(JsonValue::String(s)) if !s.is_empty() => {
                validate_token_value(s, "authority.import_ref")?;
            }
            _ => return Err(EvidenceError::ImportRefRequired),
        }
        let prov = match obj.get("import_provenance") {
            Some(JsonValue::Object(p)) => p,
            _ => return Err(EvidenceError::ImportProvenanceRequired),
        };
        let _ = require_rfc3339(prov, "import_provenance.imported_at", "imported_at")?;
        let _ = require_token(prov, "import_provenance.importer", "importer")?;
        let source_contract_ver = require_token(
            prov,
            "import_provenance.source_contract_version",
            "source_contract_version",
        )?;
        if source_contract_ver != EVIDENCE_SCHEMA_VERSION {
            return Err(EvidenceError::SchemaViolation {
                field: "import_provenance.source_contract_version",
                detail: "must be \"0.2\"",
            });
        }
        match require_str(
            prov,
            "import_provenance.original_signature_check",
            "original_signature_check",
        )? {
            "unverifiable" => {}
            "failed" => return Err(EvidenceError::OriginalSignatureFailed),
            "verified" => {
                return Err(EvidenceError::SchemaViolation {
                    field: "import_provenance.original_signature_check",
                    detail: "cannot claim verified original signature without embedded original bytes",
                });
            }
            _ => {
                return Err(EvidenceError::SchemaViolation {
                    field: "import_provenance.original_signature_check",
                    detail: "must be unverifiable or failed",
                });
            }
        }
    } else {
        if matches!(authority.get("import_ref"), Some(v) if *v != JsonValue::Null) {
            return Err(EvidenceError::SchemaViolation {
                field: "authority.import_ref",
                detail: "import_ref must be null or omitted when authority.origin is native",
            });
        }
        if obj.contains_key("import_provenance") {
            return Err(EvidenceError::SchemaViolation {
                field: "import_provenance",
                detail: "import_provenance is forbidden when authority.origin is native",
            });
        }
    }

    // Profile-specific required fields
    match profile {
        EvidenceProfile::ComplianceAssessment => {
            let _ = require_digest_token(obj, "policy_revision_digest", "policy_revision_digest")?;
            let check = require_obj(obj, "check")?;
            validate_check_obj(check)?;
            let mappings = require_array(obj, "mappings", "mappings")?;
            validate_mappings_array(mappings)?;
            if !result.contains_key("status_id") {
                return Err(EvidenceError::SchemaViolation {
                    field: "result.status_id",
                    detail: "compliance-assessment requires result.status_id",
                });
            }
        }
        EvidenceProfile::InventoryObservation => {
            let _ = require_token(obj, "inventory_schema_version", "inventory_schema_version")?;
            let _ = require_digest_token(obj, "snapshot_digest", "snapshot_digest")?;
        }
        EvidenceProfile::VulnerabilityFinding => {
            let aliases = require_array(obj, "vulnerability_aliases", "vulnerability_aliases")?;
            for item in aliases {
                let JsonValue::String(alias) = item else {
                    return Err(EvidenceError::SchemaViolation {
                        field: "vulnerability_aliases",
                        detail: "each vulnerability alias must be a string",
                    });
                };
                validate_token_value(alias, "vulnerability_aliases")?;
            }
            let advisory = require_obj(obj, "advisory_source")?;
            let _ = require_token(advisory, "advisory_source.format", "format")?;
            let _ = require_token(advisory, "advisory_source.document_id", "document_id")?;
            let _ = require_token(advisory, "advisory_source.revision", "revision")?;
        }
        EvidenceProfile::ExecutionReceipt => {
            let _ = require_digest_token(obj, "plan_digest", "plan_digest")?;
            let _ = require_token(obj, "step_id", "step_id")?;
            let _ = require_token(obj, "recovery_class", "recovery_class")?;
            let outcome = require_token(obj, "outcome", "outcome")?;
            if status != outcome {
                return Err(EvidenceError::ExecutionOutcomeMismatch {
                    status: status.to_string(),
                    outcome: outcome.to_string(),
                });
            }
        }
        EvidenceProfile::AttestationAppraisal => {
            let _ = require_token(obj, "evidence_format", "evidence_format")?;
            let _ = require_token(obj, "verifier_policy", "verifier_policy")?;
            let _ = require_rfc3339(obj, "appraised_at", "appraised_at")?;
        }
    }

    let ocsf_class_uid = eligible_ocsf_class_uid(profile, full_value);

    Ok(SchemaValidatedEvidence {
        schema_version: EVIDENCE_SCHEMA_VERSION,
        profile,
        record_id: record_id.to_string(),
        tenant_id: tenant_id.to_string(),
        origin,
        signature_verification: SignatureVerificationState::UnverifiedSchemaOnly,
        record: full_value.clone(),
        ocsf_class_uid,
    })
}

#[cfg(kani)]
mod kani_proofs {
    use super::{days_from_unix_epoch, parse_rfc3339_epoch_millis_bytes};

    fn sym_digit() -> u8 {
        let d: u8 = kani::any();
        kani::assume(d <= 9);
        d
    }

    fn write_2d_digits(buf: &mut [u8], pos: usize, tens: u8, ones: u8) -> u8 {
        buf[pos] = b'0' + tens;
        buf[pos + 1] = b'0' + ones;
        tens * 10 + ones
    }

    const fn ref_leaps_before(year: u32) -> i64 {
        let prev = year - 1;
        (prev / 4 - prev / 100 + prev / 400) as i64
    }

    const CUM_DAYS_BEFORE_MONTH: [i64; 12] =
        [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];

    #[kani::proof]
    #[kani::solver(cadical)]
    fn kani_days_from_unix_epoch_matches_gregorian_reference() {
        // Base case + calendar anchor points across leap/non-leap centuries.
        assert_eq!(days_from_unix_epoch(1970, 1, 1), 0);
        assert_eq!(days_from_unix_epoch(2000, 2, 29), 11_016);
        assert_eq!(days_from_unix_epoch(2100, 3, 1), 47_541);
        assert_eq!(days_from_unix_epoch(9999, 12, 31), 2_932_896);

        // Exhaustive inductive step over every valid Gregorian date in 1970-01-01..9999-12-31:
        // by induction from f(1970-01-01) = 0 and f(next(d)) = f(d) + 1, days_from_unix_epoch
        // uniquely equals the exact Gregorian day count since 1970-01-01 for all 2,932,897 dates.
        let year: u16 = kani::any();
        let month: u8 = kani::any();
        let day: u8 = kani::any();

        kani::assume((1970..=9999).contains(&year));
        kani::assume((1..=12).contains(&month));
        let is_leap =
            (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
        let max_day = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31u8,
            4 | 6 | 9 | 11 => 30u8,
            2 => {
                if is_leap {
                    29u8
                } else {
                    28u8
                }
            }
            _ => unreachable!(),
        };
        kani::assume(day >= 1 && day <= max_day);

        let actual = days_from_unix_epoch(u32::from(year), u32::from(month), u32::from(day));
        assert!(actual >= 0);

        if year < 9999 || month < 12 || day < 31 {
            let (ny, nm, nd) = if day < max_day {
                (year, month, day + 1)
            } else if month < 12 {
                (year, month + 1, 1)
            } else {
                (year + 1, 1, 1)
            };
            assert_eq!(
                days_from_unix_epoch(u32::from(ny), u32::from(nm), u32::from(nd)),
                actual + 1
            );
        }
        kani::cover!(is_leap && month == 2 && day == 29);
        kani::cover!(!is_leap && month == 2 && day == 28);
        kani::cover!(month == 12 && day == 31 && year < 9999);
        kani::cover!(year == 9999 && month == 12 && day == 31);
    }

    #[kani::proof]
    #[kani::unwind(8)]
    #[kani::solver(cadical)]
    fn kani_rfc3339_calendar_validity_and_bounds() {
        let y0 = sym_digit();
        let y1 = sym_digit();
        let y2 = sym_digit();
        let y3 = sym_digit();
        let m0 = sym_digit();
        let m1 = sym_digit();
        let d0 = sym_digit();
        let d1 = sym_digit();
        let h0 = sym_digit();
        let h1 = sym_digit();
        let mi0 = sym_digit();
        let mi1 = sym_digit();
        let s0 = sym_digit();
        let s1 = sym_digit();
        let has_offset: bool = kani::any();
        let offset_neg: bool = kani::any();
        let oh0 = sym_digit();
        let oh1 = sym_digit();
        let om0 = sym_digit();
        let om1 = sym_digit();

        let year = u16::from(y0) * 1000 + u16::from(y1) * 100 + u16::from(y2) * 10 + u16::from(y3);
        let mut buf = [0u8; 25];
        buf[0] = b'0' + y0;
        buf[1] = b'0' + y1;
        buf[2] = b'0' + y2;
        buf[3] = b'0' + y3;
        buf[4] = b'-';
        let month = write_2d_digits(&mut buf, 5, m0, m1);
        buf[7] = b'-';
        let day = write_2d_digits(&mut buf, 8, d0, d1);
        buf[10] = b'T';
        let hour = write_2d_digits(&mut buf, 11, h0, h1);
        buf[13] = b':';
        let minute = write_2d_digits(&mut buf, 14, mi0, mi1);
        buf[16] = b':';
        let second = write_2d_digits(&mut buf, 17, s0, s1);

        let off_h = oh0 * 10 + oh1;
        let off_m = om0 * 10 + om1;
        let len = if has_offset {
            buf[19] = if offset_neg { b'-' } else { b'+' };
            let _ = write_2d_digits(&mut buf, 20, oh0, oh1);
            buf[22] = b':';
            let _ = write_2d_digits(&mut buf, 23, om0, om1);
            25
        } else {
            buf[19] = b'Z';
            20
        };

        let is_leap =
            (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
        let max_day = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 => {
                if is_leap {
                    29
                } else {
                    28
                }
            }
            _ => 0,
        };
        let calendar_valid = year >= 1970
            && (1..=12).contains(&month)
            && day >= 1
            && day <= max_day
            && hour <= 23
            && minute <= 59
            && second <= 59
            && (!has_offset || (off_h <= 23 && off_m <= 59));

        let res = parse_rfc3339_epoch_millis_bytes(&buf[..len]);
        if !calendar_valid {
            assert!(res.is_none());
        } else {
            // Composes with kani_days_from_unix_epoch_matches_gregorian_reference which proves
            // days_from_unix_epoch == ref_gregorian_days for every valid date in 1970..=9999.
            let ref_days = days_from_unix_epoch(u32::from(year), u32::from(month), u32::from(day));
            let ref_off_secs = if has_offset {
                let abs = i64::from(off_h) * 3600 + i64::from(off_m) * 60;
                if offset_neg { -abs } else { abs }
            } else {
                0
            };
            let ref_secs = ref_days * 86_400
                + i64::from(hour) * 3600
                + i64::from(minute) * 60
                + i64::from(second)
                - ref_off_secs;
            if ref_secs < 0 {
                assert!(res.is_none());
            } else {
                assert_eq!(res, Some(ref_secs * 1000));
            }
        }
        kani::cover!(calendar_valid && !has_offset && res.is_some());
        kani::cover!(calendar_valid && has_offset && res.is_some());
        kani::cover!(calendar_valid && res.is_none());
        kani::cover!(!calendar_valid && res.is_none());
    }

    #[kani::proof]
    #[kani::unwind(18)]
    #[kani::solver(cadical)]
    fn kani_rfc3339_fractional_seconds_and_truncation() {
        let frac_mode: u8 = kani::any();
        let frac_digits: [u8; 10] = kani::any();
        let has_offset: bool = kani::any();
        let offset_neg: bool = kani::any();

        // 0 = no dot, 1..=9 = valid 1..=9 fractional digits, 10 = bare dot, 11 = 10 digits (invalid).
        kani::assume(frac_mode <= 11);
        for d in frac_digits {
            kani::assume(d <= 9);
        }

        let mut buf = [0u8; 36];
        buf[..19].copy_from_slice(b"2026-07-15T12:34:56");
        let mut pos = 19usize;
        if frac_mode > 0 {
            buf[pos] = b'.';
            pos += 1;
            let count = match frac_mode {
                1..=9 => usize::from(frac_mode),
                10 => 0,
                _ => 10,
            };
            let mut idx = 0usize;
            while idx < count {
                buf[pos] = b'0' + frac_digits[idx];
                pos += 1;
                idx += 1;
            }
        }

        let len = if has_offset {
            buf[pos] = if offset_neg { b'-' } else { b'+' };
            buf[pos + 1..pos + 6].copy_from_slice(b"02:30");
            pos + 6
        } else {
            buf[pos] = b'Z';
            pos + 1
        };

        let res = parse_rfc3339_epoch_millis_bytes(&buf[..len]);
        if frac_mode > 9 {
            assert!(res.is_none());
        } else {
            // Base instant 2026-07-15T12:34:56Z in Unix epoch seconds.
            let base_days = (2026i64 - 1970) * 365
                + (ref_leaps_before(2026) - ref_leaps_before(1970))
                + CUM_DAYS_BEFORE_MONTH[6]
                + 14;
            let base_secs = base_days * 86_400 + 12 * 3600 + 34 * 60 + 56;
            let off_secs = if has_offset {
                if offset_neg { -9000 } else { 9000 }
            } else {
                0
            };
            let ref_millis = if frac_mode == 0 {
                0
            } else {
                i64::from(frac_digits[0]) * 100
                    + if frac_mode >= 2 {
                        i64::from(frac_digits[1]) * 10
                    } else {
                        0
                    }
                    + if frac_mode >= 3 {
                        i64::from(frac_digits[2])
                    } else {
                        0
                    }
            };
            assert_eq!(res, Some((base_secs - off_secs) * 1000 + ref_millis));
        }
        kani::cover!(frac_mode == 0 && res.is_some());
        kani::cover!(frac_mode == 3 && has_offset && res.is_some());
        kani::cover!(frac_mode == 9 && res.is_some());
        kani::cover!(frac_mode == 10 && res.is_none());
        kani::cover!(frac_mode == 11 && res.is_none());
    }

    #[kani::proof]
    #[kani::unwind(16)]
    #[kani::solver(cadical)]
    fn kani_rfc3339_arbitrary_ascii_no_panic() {
        let len: usize = kani::any();
        kani::assume(len <= 32);
        let buf: [u8; 32] = kani::any();
        let res = parse_rfc3339_epoch_millis_bytes(&buf[..len]);
        if len < 20 {
            assert!(res.is_none());
        } else if let Some(ms) = res {
            assert!(ms >= 0);
        }
        kani::cover!(len < 20 && res.is_none());
        kani::cover!(len >= 20 && res.is_none());
        kani::cover!(len >= 20 && res.is_some());
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::vec;

    use super::*;
    use crate::base64::encode_standard;

    #[test]
    fn rfc3339_parser_validates_calendar_leap_years_fractions_and_offsets() {
        // Epoch zero and known dates (including Jan, Feb, Dec, non-zero seconds)
        assert_eq!(parse_rfc3339_epoch_millis("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_epoch_millis("1970-01-01T00:00:05Z"),
            Some(5_000)
        );
        assert_eq!(
            parse_rfc3339_epoch_millis("1970-02-01T00:00:00Z"),
            Some(31 * 86_400_000)
        );
        assert_eq!(
            parse_rfc3339_epoch_millis("2026-12-01T00:00:00Z"),
            Some(1_796_083_200_000)
        );
        // Fractional seconds (1, 2, 3, and >3 digits)
        assert_eq!(
            parse_rfc3339_epoch_millis("1970-01-01T00:00:00.5Z"),
            Some(500)
        );
        assert_eq!(
            parse_rfc3339_epoch_millis("1970-01-01T00:00:00.25Z"),
            Some(250)
        );
        assert_eq!(
            parse_rfc3339_epoch_millis("1970-01-01T00:00:00.123456789Z"),
            Some(123)
        );
        // Timezone offsets (+ and -, including exact boundary 23:59)
        assert_eq!(
            parse_rfc3339_epoch_millis("1970-01-01T02:30:00+02:30"),
            Some(0)
        );
        assert_eq!(
            parse_rfc3339_epoch_millis("1970-01-01T00:00:00-01:30"),
            Some(5_400_000)
        );
        assert_eq!(
            parse_rfc3339_epoch_millis("1970-01-01T23:59:00+23:59"),
            Some(0)
        );
        assert_eq!(
            parse_rfc3339_epoch_millis("1970-01-01T00:00:00-23:59"),
            Some((23 * 3600 + 59 * 60) * 1000)
        );
        // Leap year rules: 2000 (div by 400 -> leap), 2024 (div by 4 -> leap), 2100 (century -> non-leap), 2026 (non-leap)
        assert!(parse_rfc3339_epoch_millis("2000-02-29T12:00:00Z").is_some());
        assert!(parse_rfc3339_epoch_millis("2024-02-29T12:00:00Z").is_some());
        assert_eq!(parse_rfc3339_epoch_millis("2100-02-29T12:00:00Z"), None);
        assert_eq!(parse_rfc3339_epoch_millis("2026-02-29T12:00:00Z"), None);
        // Month day limits (30 vs 31)
        assert!(parse_rfc3339_epoch_millis("2026-04-30T23:59:59Z").is_some());
        assert_eq!(parse_rfc3339_epoch_millis("2026-04-31T00:00:00Z"), None);
        assert!(parse_rfc3339_epoch_millis("2026-01-31T00:00:00Z").is_some());
        assert_eq!(parse_rfc3339_epoch_millis("2026-01-32T00:00:00Z"), None);
        // Invalid shapes, bounds, pre-epoch (including pre-1970 date with negative offset yielding positive unix secs)
        for bad in [
            "short",
            "2026/12-01T00:00:00Z",
            "2026-12/01T00:00:00Z",
            "2026-12-01 00:00:00Z",
            "2026-12-01T00-00:00Z",
            "2026-12-01T00:00-00Z",
            "1969-12-31T23:59:59Z",
            "1969-12-31T23:59:59-01:00",
            "1970-01-01T00:00:00+01:00",
            "2026-00-01T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-01-00T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T00:60:00Z",
            "2026-01-01T00:00:60Z",
            "2026-01-01T00:00:00.Z",
            "2026-01-01T00:00:00.1234567890Z",
            "2026-01-01T00:00:00+24:00",
            "2026-01-01T00:00:00+00:60",
            "2026-01-01T00:00:00*00:00",
            "2026-01-01T00:00:00+00-00",
            "2026-01-01T00:00:00+00:0",
            "2026-01-01t00:00:00Z",
            "2026-01-01T00:00:00z",
            "202a-01-01T00:00:00Z",
        ] {
            assert_eq!(parse_rfc3339_epoch_millis(bad), None, "must reject {bad}");
        }
    }

    #[test]
    fn signature_context_and_token_bounds_are_enforced() {
        assert_eq!(SignatureContext::OuterRecord.as_str(), "outer_record");
        let outer_err = EvidenceError::SignatureVerificationFailed {
            context: SignatureContext::OuterRecord,
        };
        assert!(format!("{outer_err}").contains("outer_record"));

        // Exact token length boundary (256 accepted, 257 rejected).
        let exact_token = "a".repeat(MAX_TOKEN_BYTES);
        assert!(validate_token_value(&exact_token, "field").is_ok());
        let over_token = "a".repeat(MAX_TOKEN_BYTES + 1);
        assert!(validate_token_value(&over_token, "field").is_err());

        // Strict prefixed digest allow-list.
        let sha256_ok = format!("sha256:{}", "a".repeat(64));
        let sha512_ok = format!("sha512:{}", "b".repeat(128));
        let sha3_512_ok = format!("sha3-512:{}", "c".repeat(128));
        assert!(validate_prefixed_digest(&sha256_ok, "d").is_ok());
        assert!(validate_prefixed_digest(&sha512_ok, "d").is_ok());
        assert!(validate_prefixed_digest(&sha3_512_ok, "d").is_ok());
        for bad_digest in [
            "fixture",
            "deadbeef",
            "md5:d41d8cd98f00b204e9800998ecf8427e",
            "sha1:da39a3ee5e6b4b0d3255bfef95601890afd80709",
            "blake2b:0000000000000000000000000000000000000000000000000000000000000000",
            "sha256:abcd",
            "SHA256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "sha512:bbbb",
            "sha3-512:cccc",
        ] {
            assert!(
                validate_prefixed_digest(bad_digest, "d").is_err(),
                "must reject digest `{bad_digest}`"
            );
        }

        // Inline signature value bounds (ML-DSA-65 4412 chars, ML-DSA-87 6172 chars, exact 8192).
        let ml_dsa_65_b64 = encode_standard(&vec![0x65u8; 3309]);
        assert_eq!(ml_dsa_65_b64.len(), 4412);
        assert!(validate_signature_value(&ml_dsa_65_b64, "signature.value").is_ok());

        let ml_dsa_87_b64 = encode_standard(&vec![0x87u8; 4627]);
        assert_eq!(ml_dsa_87_b64.len(), 6172);
        assert!(validate_signature_value(&ml_dsa_87_b64, "signature.value").is_ok());

        let exact_max_b64 = encode_standard(&vec![0xABu8; 6144]);
        assert_eq!(exact_max_b64.len(), MAX_SIGNATURE_VALUE_BYTES);
        assert!(validate_signature_value(&exact_max_b64, "signature.value").is_ok());

        let over_max_b64 = encode_standard(&vec![0xABu8; 6145]);
        assert!(over_max_b64.len() > MAX_SIGNATURE_VALUE_BYTES);
        assert!(validate_signature_value(&over_max_b64, "signature.value").is_err());
        assert!(validate_signature_value("", "signature.value").is_err());
        assert!(validate_signature_value("not!valid@base64", "signature.value").is_err());
    }
}

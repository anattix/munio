//! Evidence 0.2 five-profile schema validator, authenticated signature verifier,
//! exact `schema_version` dispatcher, and lossless legacy 0.1 adapter.

use alloc::borrow::Cow;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use munio_contracts::digest::{Sha256Digest, Sha512Digest};
use munio_contracts::ids::format_escaped_bounded;
use munio_contracts::mcj1::{self, JsonValue, Mcj1Error};
use munio_crypto::digest::sha256;

use crate::base64::{decode_standard, encode_standard};
use crate::ocsf::eligible_ocsf_class_uid;
use crate::{EVIDENCE_SCHEMA_VERSION, LEGACY_SCHEMA_VERSION};

pub use munio_contracts::digest::{
    DOMAIN_EVIDENCE_LEGACY01_RECORD_ID_SHA256, DOMAIN_EVIDENCE_LEGACY01_RECORD_ID_SHA256_TAG,
    DOMAIN_EVIDENCE_OUTER_SIGNING_V1,
};

/// Maximum byte length for bounded identifier, provenance, version, and digest tokens.
const MAX_TOKEN_BYTES: usize = 256;

/// Maximum byte length for an inline standard Base64 signature value (`signature.value`).
///
/// Sized to accommodate FIPS 204 ML-DSA-65 (3309 bytes = 4412 Base64 characters) and
/// ML-DSA-87 (4627 bytes = 6172 Base64 characters) with headroom while staying strictly bounded.
pub const MAX_SIGNATURE_VALUE_BYTES: usize = 8192;

/// Maximum byte length for bounded free-text observation values.
const MAX_TEXT_BYTES: usize = 4096;

/// Maximum displayed characters for untrusted dynamic strings in diagnostics.
const MAX_DIAG_CHARS: usize = 64;

/// Known legacy 0.1 top-level keys required to select the read-only legacy branch.
const LEGACY_REQUIRED_KEYS: [&str; 8] = [
    "tenant_id",
    "asset",
    "policy_revision_digest",
    "check",
    "mappings",
    "observation",
    "result",
    "signature",
];

/// Reserved member names forbidden inside `legacy_source` (EC-05).
const RESERVED_LEGACY_SOURCE_MEMBERS: [&str; 5] = [
    "authority",
    "original_authority",
    "observation",
    "original_observation",
    "collection_metadata",
];

/// Closed allowlist of standard member names permitted inside `legacy_source`.
///
/// Forward-compatible optional extension members prefixed with `x_` (with a non-empty suffix)
/// are also permitted unless listed in [`RESERVED_LEGACY_SOURCE_MEMBERS`]; all other unknown
/// members are rejected fail-closed.
const ALLOWED_LEGACY_SOURCE_MEMBERS: [&str; 6] = [
    "contract_version",
    "original_bytes_b64",
    "original_sha256",
    "original_signature",
    "unmapped_fields",
    "critical_extensions",
];

/// Closed allowlist of permitted member names in `signature` and `legacy_source.original_signature`.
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
    /// Adopted from another authority or an earlier contract version.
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

/// Version branch selected by the exact `schema_version` dispatcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DispatchBranch {
    /// Explicit `schema_version == "0.2"`.
    Current02,
    /// Unversioned complete legacy 0.1 compliance record.
    Legacy01,
}

impl DispatchBranch {
    /// Wire branch label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Current02 => EVIDENCE_SCHEMA_VERSION,
            Self::Legacy01 => LEGACY_SCHEMA_VERSION,
        }
    }
}

/// Original signature verification outcome recorded in `import_provenance`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OriginalSignatureCheck {
    /// Original signature verified against a trusted key.
    Verified,
    /// Historical signature could not be cryptographically verified; cannot be promoted.
    Unverifiable,
    /// Original signature verification failed (rejected by EC-08).
    Failed,
}

impl OriginalSignatureCheck {
    /// Wire label for the signature check status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Unverifiable => "unverifiable",
            Self::Failed => "failed",
        }
    }
}

/// Explicit state of cryptographic signature verification on a validated evidence record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureVerificationState {
    /// Structural and semantic schema validation only; cryptographic signatures were NOT verified.
    UnverifiedSchemaOnly,
    /// Outer signature (and any claimed-verified embedded legacy signature) cryptographically verified.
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
    /// Outer signature on an Evidence 0.2 record ([`DispatchBranch::Current02`]).
    ///
    /// Payload: [`DOMAIN_EVIDENCE_OUTER_SIGNING_V1`] concatenated with the canonical MCJ-1 JSON
    /// of the record where `"signature"` retains only `{"algorithm": ..., "signer": ...}`
    /// (excluding `"digest"` and `"value"`).
    OuterRecord,
    /// Outer signature on a direct legacy 0.1 record ([`DispatchBranch::Legacy01`]).
    ///
    /// Payload: untagged canonical MCJ-1 JSON of the legacy 0.1 record with the entire
    /// `"signature"` member removed.
    LegacyOuterRecord,
    /// Embedded legacy 0.1 `legacy_source.original_signature` verified during legacy `0.1` -> `0.2`
    /// import adaptation ([`adapt_legacy_01_to_02`]) and subsequent authentication of the imported
    /// `0.2` record ([`verify_evidence_authenticated`]).
    ///
    /// Payload: untagged canonical MCJ-1 JSON of the decoded original legacy 0.1 record with the
    /// entire `"signature"` member removed.
    EmbeddedLegacyOriginal,
}

impl SignatureContext {
    /// Wire label for diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OuterRecord => "outer_record",
            Self::LegacyOuterRecord => "legacy_outer_record",
            Self::EmbeddedLegacyOriginal => "embedded_legacy_original",
        }
    }

    /// Trust-root key namespace isolating current `0.2` keys from historical `0.1` keys.
    #[must_use]
    pub const fn key_namespace(self) -> SignatureKeyNamespace {
        match self {
            Self::OuterRecord => SignatureKeyNamespace::Current02,
            Self::LegacyOuterRecord | Self::EmbeddedLegacyOriginal => {
                SignatureKeyNamespace::Historical01
            }
        }
    }
}

/// Isolated trust-root key namespace separating current `0.2` and historical `0.1` signing keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum SignatureKeyNamespace {
    /// Dedicated current `0.2` outer-record signing keys ([`SignatureContext::OuterRecord`]).
    Current02,
    /// Dedicated historical `0.1` signing keys ([`SignatureContext::LegacyOuterRecord`] and
    /// [`SignatureContext::EmbeddedLegacyOriginal`]).
    Historical01,
}

impl SignatureKeyNamespace {
    /// Stable diagnostic label for the namespace.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Current02 => "current_02",
            Self::Historical01 => "historical_01",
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
    /// Attempted to reuse public key material across isolated `0.2` and historical `0.1`
    /// namespaces.
    CrossNamespaceKeyReuse {
        /// Namespace where the public key is already registered.
        existing: SignatureKeyNamespace,
        /// Namespace where reuse was attempted.
        attempted: SignatureKeyNamespace,
    },
    /// Attempted to bind a historical `0.1` key to a different signer identity than the one it is
    /// already bound to within [`SignatureKeyNamespace::Historical01`].
    HistoricalKeyAlreadyBound {
        /// Historical context where the key is already registered.
        existing_context: SignatureContext,
        /// Signer identifier that already owns this historical key.
        existing_signer: String,
        /// Historical context where the conflicting alias registration was attempted.
        attempted_context: SignatureContext,
        /// Conflicting signer identifier attempted for the same key.
        attempted_signer: String,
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
            Self::CrossNamespaceKeyReuse {
                existing,
                attempted,
            } => write!(
                f,
                "cross-namespace key reuse forbidden: key already registered in `{}` cannot be registered in `{}`",
                existing.as_str(),
                attempted.as_str()
            ),
            Self::HistoricalKeyAlreadyBound {
                existing_context,
                existing_signer,
                attempted_context,
                attempted_signer,
            } => write!(
                f,
                "historical key already bound to signer `{}` in `{}` cannot be aliased to `{}` in `{}`",
                format_escaped_bounded(existing_signer, MAX_DIAG_CHARS),
                existing_context.as_str(),
                format_escaped_bounded(attempted_signer, MAX_DIAG_CHARS),
                attempted_context.as_str()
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
    /// Return a canonical non-empty byte identity for `key` used by [`PinnedSignaturePolicy`] to
    /// enforce cross-namespace isolation and historical signer-key uniqueness at registration
    /// time.
    ///
    /// This method is required so every backend makes an explicit key-identity decision:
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
/// each signer's allowed algorithm and public key across physically isolated current (`0.2`) and
/// historical (`0.1`) key namespaces.
///
/// For legacy `0.1` records (`LegacyOuterRecord` and `EmbeddedLegacyOriginal`), the untagged wire
/// signing payload omits `"signature"`, so the wire format itself does not cryptographically bind
/// `signature.signer` or `signature.algorithm`. Instead, this reference policy enforces
/// verifier-side pinning:
/// - Every `(SignatureContext, signer)` lookup resolves strictly within its namespace
///   (`Current02` for `OuterRecord`; `Historical01` for `LegacyOuterRecord` and
///   `EmbeddedLegacyOriginal`) without allocating on lookup, rejecting unknown signers and
///   cross-context reuse.
/// - Domain-tag framing is enforced directly on `signing_payload`: `OuterRecord` requires a
///   non-empty body prefixed by [`DOMAIN_EVIDENCE_OUTER_SIGNING_V1`], whereas legacy `0.1`
///   contexts require a non-empty payload that does not start with
///   [`DOMAIN_EVIDENCE_OUTER_SIGNING_V1`].
/// - Key identity comparisons use the required
///   [`SignatureVerificationBackend::canonical_key_identity`] contract so every backend must
///   explicitly declare or normalize canonical public-key identities (mapping equivalent encodings
///   of the same key to one canonical identity or rejecting non-canonical encodings).
/// - Keys registered in `Current02` can never be registered in `Historical01` (and vice versa),
///   rejecting cross-protocol key reuse at configuration time with
///   [`SignaturePolicyError::CrossNamespaceKeyReuse`].
/// - Within `Historical01` (across both [`SignatureContext::LegacyOuterRecord`] and
///   [`SignatureContext::EmbeddedLegacyOriginal`]), each canonical key identity is uniquely bound
///   to a single signer identity: registering the same key under a different signer fails closed
///   at configuration time with [`SignaturePolicyError::HistoricalKeyAlreadyBound`], while the
///   same signer identity may register its key in both historical contexts.
/// - `signature.algorithm` must exactly match the pinned algorithm for `(context, signer)`,
///   rejecting algorithm relabelling with [`EvidenceError::SignatureVerificationFailed`].
/// - Because each historical key belongs to at most one signer identity, signer relabelling to
///   another registered signer fails cryptographic verification against that signer's distinct
///   pinned key (or fails algorithm pinning if pinned algorithms differ).
#[derive(Debug, Clone)]
pub struct PinnedSignaturePolicy<B> {
    backend: B,
    current_bindings: BTreeMap<SignatureContext, BTreeMap<String, PinnedSignerKey>>,
    historical_bindings: BTreeMap<SignatureContext, BTreeMap<String, PinnedSignerKey>>,
    current_canonical_keys: BTreeSet<Vec<u8>>,
    historical_canonical_keys: BTreeMap<Vec<u8>, (SignatureContext, String)>,
}

impl<B> PinnedSignaturePolicy<B> {
    /// Create an empty fail-closed signature policy backed by `backend`.
    #[must_use]
    pub const fn new(backend: B) -> Self {
        Self {
            backend,
            current_bindings: BTreeMap::new(),
            historical_bindings: BTreeMap::new(),
            current_canonical_keys: BTreeSet::new(),
            historical_canonical_keys: BTreeMap::new(),
        }
    }

    /// Look up the pinned key for `(context, signer)` within `context`'s isolated namespace
    /// without allocating.
    #[must_use]
    pub fn lookup(&self, context: SignatureContext, signer: &str) -> Option<&PinnedSignerKey> {
        let table = match context.key_namespace() {
            SignatureKeyNamespace::Current02 => &self.current_bindings,
            SignatureKeyNamespace::Historical01 => &self.historical_bindings,
        };
        table
            .get(&context)
            .and_then(|bindings| bindings.get(signer))
    }
}

impl<B: SignatureVerificationBackend> PinnedSignaturePolicy<B> {
    /// Register a pinned `(algorithm, public_key)` binding for `(context, signer)`.
    ///
    /// Canonical key identities are derived through
    /// [`SignatureVerificationBackend::canonical_key_identity`] and enforced for both
    /// cross-namespace isolation (`Current02` vs `Historical01`) and historical signer-key
    /// uniqueness across [`SignatureContext::LegacyOuterRecord`] and
    /// [`SignatureContext::EmbeddedLegacyOriginal`].
    ///
    /// # Errors
    ///
    /// Returns [`SignaturePolicyError::InvalidSigner`] for invalid signer tokens,
    /// [`SignaturePolicyError::InvalidPublicKey`] or [`SignaturePolicyError::EmptyPublicKey`] if
    /// the backend rejects the key or returns an empty canonical identity,
    /// [`SignaturePolicyError::CrossNamespaceKeyReuse`] if the canonical key identity is already
    /// bound in the opposite namespace (`Current02` vs `Historical01`),
    /// [`SignaturePolicyError::DuplicateBinding`] if `(context, signer)` is already registered, or
    /// [`SignaturePolicyError::HistoricalKeyAlreadyBound`] if a historical `0.1` key is already
    /// bound to a different signer in either legacy context.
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

        let namespace = context.key_namespace();
        match namespace {
            SignatureKeyNamespace::Current02 => {
                if self
                    .historical_canonical_keys
                    .contains_key(canonical_key_id.as_ref())
                {
                    return Err(SignaturePolicyError::CrossNamespaceKeyReuse {
                        existing: SignatureKeyNamespace::Historical01,
                        attempted: SignatureKeyNamespace::Current02,
                    });
                }
                if self
                    .current_bindings
                    .get(&context)
                    .is_some_and(|bindings| bindings.contains_key(&signer))
                {
                    return Err(SignaturePolicyError::DuplicateBinding { context, signer });
                }
                let canonical_key_id = canonical_key_id.into_owned();
                self.current_bindings
                    .entry(context)
                    .or_default()
                    .insert(signer, key);
                self.current_canonical_keys.insert(canonical_key_id);
            }
            SignatureKeyNamespace::Historical01 => {
                if self
                    .current_canonical_keys
                    .contains(canonical_key_id.as_ref())
                {
                    return Err(SignaturePolicyError::CrossNamespaceKeyReuse {
                        existing: SignatureKeyNamespace::Current02,
                        attempted: SignatureKeyNamespace::Historical01,
                    });
                }
                if self
                    .historical_bindings
                    .get(&context)
                    .is_some_and(|bindings| bindings.contains_key(&signer))
                {
                    return Err(SignaturePolicyError::DuplicateBinding { context, signer });
                }
                if let Some((existing_context, existing_signer)) = self
                    .historical_canonical_keys
                    .get(canonical_key_id.as_ref())
                    && existing_signer != &signer
                {
                    return Err(SignaturePolicyError::HistoricalKeyAlreadyBound {
                        existing_context: *existing_context,
                        existing_signer: existing_signer.clone(),
                        attempted_context: context,
                        attempted_signer: signer,
                    });
                }
                let canonical_key_id = canonical_key_id.into_owned();
                self.historical_bindings
                    .entry(context)
                    .or_default()
                    .insert(signer.clone(), key);
                self.historical_canonical_keys
                    .entry(canonical_key_id)
                    .or_insert((context, signer));
            }
        }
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
            SignatureContext::LegacyOuterRecord | SignatureContext::EmbeddedLegacyOriginal => {
                if signing_payload.is_empty()
                    || signing_payload.starts_with(DOMAIN_EVIDENCE_OUTER_SIGNING_V1)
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
/// - Implementations **must** enforce domain separation on `context` (never treating
///   [`SignatureContext::LegacyOuterRecord`] or [`SignatureContext::EmbeddedLegacyOriginal`]
///   verifications as interchangeable with [`SignatureContext::OuterRecord`]).
/// - For `0.2` outer records ([`SignatureContext::OuterRecord`]), `signing_payload` is prefixed
///   with [`DOMAIN_EVIDENCE_OUTER_SIGNING_V1`] and binds `signature.signer` and
///   `signature.algorithm` inside the canonical MCJ-1 object (excluding `"digest"` and `"value"`).
/// - For legacy `0.1` records ([`SignatureContext::LegacyOuterRecord`] and
///   [`SignatureContext::EmbeddedLegacyOriginal`]), `signing_payload` is the untagged canonical
///   MCJ-1 JSON with `"signature"` removed for historical `0.1` wire compatibility. Because these
///   payloads are untagged, implementations **must** enforce strict key isolation: accept only
///   dedicated historical `0.1` signing keys in legacy contexts and **never** accept those keys
///   for [`SignatureContext::OuterRecord`] (or accept `0.2` signing keys in legacy contexts),
///   preventing cross-protocol signature reuse.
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

/// Metadata supplied by an importing authority when adapting a legacy 0.1 record to 0.2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyImportContext {
    /// Importing authority source (`server` or `self`).
    pub authority_source: AuthoritySource,
    /// Execution path of the importer (e.g. `server-connector` or `self-local`).
    pub executed_via: String,
    /// Non-empty identifier of the authenticated import receipt.
    pub import_ref: String,
    /// Timestamp when the import occurred (strict canonical RFC 3339: uppercase `T`/`Z`, no leap second `60`).
    pub imported_at: String,
    /// Identifier of the importing component.
    pub importer: String,
    /// Signer identifier for the importing authority's 0.2 signature.
    pub import_signer: String,
    /// Signature algorithm for the importing authority's 0.2 signature.
    pub import_algorithm: String,
    /// Prefixed cryptographic digest (`sha256:`, `sha512:`, or `sha3-512:`) for the importing authority's 0.2 signature.
    pub import_digest: String,
    /// Optional inline standard Base64 signature bytes for the importing authority's 0.2 signature.
    pub import_signature_value: Option<String>,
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
///     AuthorityOrigin, DispatchBranch, EvidenceError, EvidenceProfile, SchemaValidatedEvidence,
///     SignatureVerificationState, validate_evidence_schema_bytes,
/// };
///
/// # fn main() -> Result<(), EvidenceError> {
/// let raw = br#"{"schema_version":"0.2","record_id":"rec-doc-1","tenant_id":"tenant-1","authority":{"source":"server","executed_via":"server-agent","origin":"native","import_ref":null},"critical_extensions":[],"signature":{"signer":"agent-01","algorithm":"ml-dsa-65","digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111"},"subject":{"kind":"asset","id":"asset-1"},"profile":"compliance-assessment","observation":{"method":"agent","collected_at":"2026-12-01T00:00:00Z"},"policy_revision_digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222","check":{"check_id":"CIS-1.1","pack_id":"cis","pack_version":"1.0.0"},"mappings":[{"framework":"CIS","framework_version":"8.0","control_id":"1.1","mapping_version":"1.0"}],"result":{"status":"pass","status_id":1}}"#;
/// let ev: SchemaValidatedEvidence = validate_evidence_schema_bytes(raw)?;
/// assert_eq!(ev.branch(), DispatchBranch::Current02);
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
///     AuthorityOrigin, DispatchBranch, EvidenceProfile, SchemaValidatedEvidence,
///     SignatureVerificationState,
/// };
///
/// let _forged = SchemaValidatedEvidence {
///     branch: DispatchBranch::Current02,
///     schema_version: "0.2",
///     profile: EvidenceProfile::ComplianceAssessment,
///     record_id: String::from("forged"),
///     raw_sha256: None,
///     tenant_id: String::from("tenant"),
///     origin: AuthorityOrigin::Native,
///     signature_verification: SignatureVerificationState::Authenticated,
///     original_signature_status: None,
///     record: JsonValue::Null,
///     unmapped_legacy_fields: Vec::new(),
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
    /// Selected dispatch branch (`0.2` or read-only `0.1`).
    branch: DispatchBranch,
    /// Contract schema version (`"0.2"` or `"0.1"`).
    schema_version: &'static str,
    /// Validated evidence profile.
    profile: EvidenceProfile,
    /// Logical record identifier (canonical domain-separated `legacy-sha256:<hex>` for 0.1 records).
    record_id: String,
    /// Raw input SHA-256 hex digest preserved separately for lossless legacy provenance.
    raw_sha256: Option<String>,
    /// Tenant scope identifier.
    tenant_id: String,
    /// Authority origin (`Native` or `Imported`).
    origin: AuthorityOrigin,
    /// Explicit cryptographic signature verification state.
    signature_verification: SignatureVerificationState,
    /// Verified/unverifiable status of an embedded legacy 0.1 original signature when authenticated.
    original_signature_status: Option<OriginalSignatureCheck>,
    /// Parsed JSON record preserving all unknown optional fields at every depth.
    record: JsonValue,
    /// Top-level field names outside the 0.1 contract (populated for 0.1 records).
    unmapped_legacy_fields: Vec<String>,
    /// Record-level OCSF 1.10.0 class UID when eligible for projection.
    ocsf_class_uid: Option<u16>,
}

impl SchemaValidatedEvidence {
    /// Selected dispatch branch (`0.2` or read-only `0.1`).
    #[must_use]
    pub const fn branch(&self) -> DispatchBranch {
        self.branch
    }

    /// Contract schema version (`"0.2"` or `"0.1"`).
    #[must_use]
    pub const fn schema_version(&self) -> &'static str {
        self.schema_version
    }

    /// Validated evidence profile.
    #[must_use]
    pub const fn profile(&self) -> EvidenceProfile {
        self.profile
    }

    /// Logical record identifier (canonical domain-separated `legacy-sha256:<hex>` for 0.1 records).
    #[must_use]
    pub fn record_id(&self) -> &str {
        &self.record_id
    }

    /// Raw input SHA-256 hex digest preserved separately for lossless legacy provenance.
    #[must_use]
    pub fn raw_sha256(&self) -> Option<&str> {
        self.raw_sha256.as_deref()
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

    /// Outcome of embedded legacy 0.1 original signature verification when authenticated.
    #[must_use]
    pub const fn original_signature_status(&self) -> Option<OriginalSignatureCheck> {
        self.original_signature_status
    }

    /// Immutable reference to the parsed JSON record preserving unknown optional fields.
    #[must_use]
    pub const fn record(&self) -> &JsonValue {
        &self.record
    }

    /// Top-level field names outside the 0.1 contract (populated for 0.1 records).
    #[must_use]
    pub fn unmapped_legacy_fields(&self) -> &[String] {
        &self.unmapped_legacy_fields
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
            branch: DispatchBranch::Current02,
            schema_version: EVIDENCE_SCHEMA_VERSION,
            profile,
            record_id: "rec-1".to_string(),
            raw_sha256: None,
            tenant_id: "tenant-1".to_string(),
            origin: AuthorityOrigin::Native,
            signature_verification: SignatureVerificationState::UnverifiedSchemaOnly,
            original_signature_status: None,
            record,
            unmapped_legacy_fields: Vec::new(),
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
/// cryptographically bound record view:
/// - For `0.2` records, top-level `"signature"` is narrowed to `{"algorithm", "signer"}`
///   matching [`DOMAIN_EVIDENCE_OUTER_SIGNING_V1`]; unbound `signature.digest` and
///   `signature.value` are stripped from the record view.
/// - For legacy `0.1` records, top-level `"signature"` is removed entirely matching the
///   legacy `0.1` signing payload.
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
/// // Non-production test double; production callers MUST verify cryptographic signatures,
/// // pin allowed algorithms per signer, and isolate legacy 0.1 keys from 0.2 keys.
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
///         original_signature_status: None,
///     }
/// }
/// ```
///
/// Callers inspect embedded original signature status through read-only accessors:
///
/// ```
/// use munio_evidence::verifier::{AuthenticatedEvidence, OriginalSignatureCheck};
///
/// fn inspect_original(auth: &AuthenticatedEvidence) -> Option<OriginalSignatureCheck> {
///     auth.original_signature_status()
/// }
/// ```
///
/// External in-place mutation of authenticated state is rejected at compile time:
///
/// ```compile_fail
/// use munio_evidence::verifier::{AuthenticatedEvidence, OriginalSignatureCheck};
///
/// fn mutate(auth: &mut AuthenticatedEvidence) {
///     auth.original_signature_status = Some(OriginalSignatureCheck::Verified);
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedEvidence {
    /// Underlying schema-validated evidence with `signature_verification == Authenticated` and
    /// unbound outer signature envelope fields stripped from `record`.
    evidence: SchemaValidatedEvidence,
    /// Separated outer signature envelope (contains unbound `digest`/`value` metadata; for
    /// legacy `0.1` records, the entire signature object is outside the signed payload).
    outer_signature: SignatureEnvelope,
    /// Verified status of an embedded legacy original signature when `legacy_source` is present.
    original_signature_status: Option<OriginalSignatureCheck>,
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
    /// For `0.2` records, `signer` and `algorithm` are bound under the signature while `digest`
    /// and `value` are envelope-level metadata (validated for consistency when `value` is inline).
    /// For legacy `0.1` records, all envelope fields sit outside the legacy signing payload.
    #[must_use]
    pub const fn outer_signature(&self) -> &SignatureEnvelope {
        &self.outer_signature
    }

    /// Verified status of an embedded legacy original signature when `legacy_source` is present.
    #[must_use]
    pub const fn original_signature_status(&self) -> Option<OriginalSignatureCheck> {
        self.original_signature_status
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

/// Typed error returned by evidence dispatch, schema validation, signature authentication, and adaptation.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EvidenceError {
    /// Input bytes are not valid UTF-8.
    InvalidUtf8,
    /// Input is not valid canonical-compatible JSON.
    InvalidJson(Mcj1Error),
    /// Root JSON value is not an object.
    NotAnObject,
    /// Explicit unsupported `schema_version` or unversioned non-0.1 shape (zero fallback).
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
    /// Unknown critical extension encountered (EC-01 / EC-05).
    UnknownCriticalExtension {
        /// Unknown extension name.
        extension: String,
    },
    /// Imported record is missing a non-empty `authority.import_ref` (EC-02).
    ImportRefRequired,
    /// Imported record is missing `import_provenance` (EC-02).
    ImportProvenanceRequired,
    /// Record carrying `legacy_source` must declare `authority.origin = "imported"` (EC-03).
    LegacySourceRequiresImportedOrigin,
    /// Record carrying `legacy_source` must use the `compliance-assessment` profile.
    LegacySourceProfileMismatch {
        /// Observed non-compliance profile discriminator.
        profile: &'static str,
    },
    /// `legacy_source.original_sha256` does not match SHA-256 of decoded `original_bytes_b64` (EC-04).
    LegacyDigestMismatch {
        /// Declared digest in `legacy_source.original_sha256`.
        expected: String,
        /// Computed SHA-256 of decoded `original_bytes_b64`.
        actual: String,
    },
    /// Decoded `legacy_source.original_bytes_b64` is not a valid 0.1 record (EC-04).
    LegacyOriginalInvalid {
        /// Reason the original bytes failed decoding or 0.1 validation.
        detail: &'static str,
    },
    /// Mapped field in a 0.2 adapted record disagrees with the original 0.1 bytes (EC-05).
    LegacyFieldMismatch {
        /// Field name that diverged from the original 0.1 record.
        field: &'static str,
    },
    /// Reserved member inside `legacy_source` fabricating authority or observation (EC-05).
    ReservedLegacySourceMember {
        /// Forbidden member name.
        member: String,
    },
    /// Legacy 0.1 record carries a forbidden `authority` field (EC-05).
    LegacyAuthorityForbidden,
    /// Legacy alias was promoted into `subject.aliases` with fabricated authority (EC-05).
    LegacyAliasPromoted,
    /// `result.status_id` disagrees with `result.status` under `result_status_id_map` (EC-06).
    StatusIdMismatch {
        /// Declared `result.status`.
        status: String,
        /// Declared `result.status_id`.
        status_id: i64,
    },
    /// Execution receipt `result.status` disagrees with `outcome` (EC-06).
    ExecutionOutcomeMismatch {
        /// Declared `result.status`.
        status: String,
        /// Declared `outcome`.
        outcome: String,
    },
    /// Imported evidence or `legacy_source` presented as execution authority (EC-07).
    ImportedExecutionAuthorityForbidden,
    /// Imported record has `original_signature_check = "failed"` or failed embedded verification (EC-08).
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
            Self::LegacySourceRequiresImportedOrigin => "legacy_source_requires_imported_origin",
            Self::LegacySourceProfileMismatch { .. } => "legacy_source_profile_mismatch",
            Self::LegacyDigestMismatch { .. } => "legacy_digest_mismatch",
            Self::LegacyOriginalInvalid { .. } => "legacy_original_invalid",
            Self::LegacyFieldMismatch { .. } => "legacy_field_mismatch",
            Self::ReservedLegacySourceMember { .. } => "reserved_legacy_source_member",
            Self::LegacyAuthorityForbidden => "legacy_authority_forbidden",
            Self::LegacyAliasPromoted => "legacy_alias_promoted",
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
            Self::LegacySourceRequiresImportedOrigin => {
                f.write_str("legacy_source requires authority.origin = \"imported\"")
            }
            Self::LegacySourceProfileMismatch { profile } => {
                write!(
                    f,
                    "legacy_source is only permitted on compliance-assessment records, got `{profile}`"
                )
            }
            Self::LegacyDigestMismatch { expected, actual } => {
                let safe_exp = format_escaped_bounded(expected, MAX_DIAG_CHARS);
                let safe_act = format_escaped_bounded(actual, MAX_DIAG_CHARS);
                write!(
                    f,
                    "legacy_source.original_sha256 mismatch: expected {safe_exp}, got {safe_act}"
                )
            }
            Self::LegacyOriginalInvalid { detail } => {
                write!(f, "invalid legacy_source original bytes: {detail}")
            }
            Self::LegacyFieldMismatch { field } => {
                write!(
                    f,
                    "adapted field `{field}` does not match original 0.1 bytes"
                )
            }
            Self::ReservedLegacySourceMember { member } => {
                let safe = format_escaped_bounded(member, MAX_DIAG_CHARS);
                write!(f, "forbidden reserved legacy_source member `{safe}`")
            }
            Self::LegacyAuthorityForbidden => {
                f.write_str("legacy 0.1 record must not carry an authority field")
            }
            Self::LegacyAliasPromoted => {
                f.write_str("legacy alias must not be promoted into subject.aliases")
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
                f.write_str("imported evidence or legacy_source cannot grant execution authority")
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

/// Dispatch and schema-validate raw evidence JSON bytes under the exact `schema_version` contract.
///
/// This function performs structural, semantic, and legacy provenance validation ONLY; it does NOT
/// cryptographically verify signatures. Returned records always have
/// `signature_verification() == SignatureVerificationState::UnverifiedSchemaOnly`. Use
/// [`verify_evidence_authenticated`] to authenticate signatures with a trusted verifier.
///
/// Timestamps (`observation.collected_at`, `import_provenance.imported_at`, `appraised_at`) must
/// follow the strict RFC 3339 §5.6 subset: uppercase `T` date-time separator, uppercase `Z` or
/// numeric offset `±HH:MM` (`00:00..=23:59`) resolving to a non-negative Unix instant
/// (`>= 1970-01-01T00:00:00Z`), calendar years `1970..=9999`, up to 9 fractional second digits
/// (truncated to milliseconds), and leap-second `60` excluded.
///
/// Deterministic legacy record identifiers (`legacy-sha256:<hex>`) hash
/// [`DOMAIN_EVIDENCE_LEGACY01_RECORD_ID_SHA256`] concatenated with the MCJ-1 canonical JSON of the unsigned legacy
/// content (`"signature"` removed) using the built-in FIPS 180-4 SHA-256 implementation
/// (`munio_crypto::digest::sha256`), without semantic timestamp normalization: admitted
/// representations of the same signed legacy content share a stable logical identifier regardless
/// of signature metadata representation, while distinct valid textual encodings of the same
/// instant (such as different numeric offsets or fractional-second precision) retain distinct
/// legacy identifiers and raw input bytes remain tracked separately via `raw_sha256`.
///
/// # Errors
///
/// Returns [`EvidenceError`] on invalid UTF-8/JSON, unsupported version, schema violation,
/// unknown critical extension, or semantic rule failure (`EC-01`..`EC-08`).
pub fn validate_evidence_schema_bytes(
    raw: &[u8],
) -> Result<SchemaValidatedEvidence, EvidenceError> {
    let text = core::str::from_utf8(raw).map_err(|_| EvidenceError::InvalidUtf8)?;
    let value = mcj1::parse(text).map_err(EvidenceError::InvalidJson)?;
    let JsonValue::Object(ref obj) = value else {
        return Err(EvidenceError::NotAnObject);
    };
    validate_evidence_schema_parsed(raw, &value, obj)
}

fn validate_evidence_schema_parsed(
    raw: &[u8],
    value: &JsonValue,
    obj: &BTreeMap<String, JsonValue>,
) -> Result<SchemaValidatedEvidence, EvidenceError> {
    // Exact schema_version dispatch BEFORE any schema or semantic validation.
    if let Some(ver_val) = obj.get("schema_version") {
        match ver_val {
            JsonValue::String(s) if s == EVIDENCE_SCHEMA_VERSION => {
                return verify_v02(obj, value);
            }
            JsonValue::String(other) => {
                return Err(EvidenceError::UnsupportedVersion {
                    found: Some(other.clone()),
                });
            }
            _ => {
                return Err(EvidenceError::UnsupportedVersion { found: None });
            }
        }
    }

    // Absent schema_version: admit read-only 0.1 branch through unified admission helper.
    verify_legacy_01(raw, obj, value)
}

/// Schema-validate AND cryptographically authenticate raw evidence JSON bytes.
///
/// For `0.2` records, verifies the outer signature over the domain-separated payload
/// ([`DOMAIN_EVIDENCE_OUTER_SIGNING_V1`] + canonical MCJ-1 JSON binding `signature.signer` and
/// `signature.algorithm`). For legacy `0.1` records, verifies the outer signature over untagged
/// canonical MCJ-1 JSON (excluding `"signature"`). When an imported `0.2` record carries
/// `legacy_source` and claims `import_provenance.original_signature_check == "verified"`, this
/// function also decodes the embedded legacy `0.1` record and requires `verifier` to authenticate
/// `original_signature` over the decoded original canonical payload under
/// [`SignatureContext::EmbeddedLegacyOriginal`] (failing closed with
/// [`EvidenceError::SignatureVerificationFailed`] if verification fails). An `"unverifiable"`
/// claim is preserved explicitly and never promoted to verified.
///
/// Integrity checks (`legacy_source.original_sha256`, inline `signature.digest` binding, and
/// deterministic `legacy-sha256:<hex>` identifiers) always use the built-in FIPS 180-4 SHA-256
/// implementation (`munio_crypto::digest::sha256`).
///
/// # Security requirements
///
/// - `verifier` **must** satisfy all [`EvidenceSignatureVerifier`] security requirements, including
///   per-signer algorithm pinning and strict key isolation between `0.2` and legacy `0.1` contexts.
///
/// # Errors
///
/// Returns [`EvidenceError`] on schema failure, signature verification failure, or failed embedded
/// legacy original signature verification.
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
    let (outer_context, outer_payload) = match validated.branch {
        DispatchBranch::Current02 => (
            SignatureContext::OuterRecord,
            evidence_outer_signing_payload(&validated.record)?,
        ),
        DispatchBranch::Legacy01 => (
            SignatureContext::LegacyOuterRecord,
            legacy_signing_payload(&validated.record)?,
        ),
    };
    verifier
        .verify_signature(outer_context, &outer_payload, &outer_sig)
        .map_err(|_| EvidenceError::SignatureVerificationFailed {
            context: outer_context,
        })?;

    let mut original_signature_status = None;
    if let Some(JsonValue::Object(legacy)) = obj.get("legacy_source") {
        let prov = require_obj(obj, "import_provenance")?;
        let check_str = require_str(
            prov,
            "import_provenance.original_signature_check",
            "original_signature_check",
        )?;
        match check_str {
            "verified" => {
                let b64 = require_str(
                    legacy,
                    "legacy_source.original_bytes_b64",
                    "original_bytes_b64",
                )?;
                let decoded_bytes =
                    decode_standard(b64).map_err(|_| EvidenceError::LegacyOriginalInvalid {
                        detail: "invalid base64 encoding",
                    })?;
                let orig_text = core::str::from_utf8(&decoded_bytes).map_err(|_| {
                    EvidenceError::LegacyOriginalInvalid {
                        detail: "decoded original bytes are not valid UTF-8",
                    }
                })?;
                let orig_val =
                    mcj1::parse(orig_text).map_err(|_| EvidenceError::LegacyOriginalInvalid {
                        detail: "decoded original bytes are not valid JSON",
                    })?;
                let JsonValue::Object(_) = orig_val else {
                    return Err(EvidenceError::LegacyOriginalInvalid {
                        detail: "decoded original bytes root must be a JSON object",
                    });
                };
                let orig_sig = extract_signature_envelope(
                    legacy,
                    "original_signature",
                    "legacy_source.original_signature",
                    "legacy_source.original_signature.signer",
                    "legacy_source.original_signature.algorithm",
                    "legacy_source.original_signature.digest",
                    "legacy_source.original_signature.value",
                )?;
                let orig_payload = legacy_signing_payload(&orig_val)?;
                verifier
                    .verify_signature(
                        SignatureContext::EmbeddedLegacyOriginal,
                        &orig_payload,
                        &orig_sig,
                    )
                    .map_err(|_| EvidenceError::SignatureVerificationFailed {
                        context: SignatureContext::EmbeddedLegacyOriginal,
                    })?;
                original_signature_status = Some(OriginalSignatureCheck::Verified);
            }
            "unverifiable" => {
                original_signature_status = Some(OriginalSignatureCheck::Unverifiable);
            }
            _ => return Err(EvidenceError::OriginalSignatureFailed),
        }
    }

    // Separate unbound outer signature envelope metadata from authenticated record content.
    if let JsonValue::Object(ref mut auth_obj) = validated.record {
        match validated.branch {
            DispatchBranch::Current02 => {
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
            DispatchBranch::Legacy01 => {
                auth_obj.remove("signature");
            }
        }
    }

    validated.signature_verification = SignatureVerificationState::Authenticated;
    validated.original_signature_status = original_signature_status;
    Ok(AuthenticatedEvidence {
        evidence: validated,
        outer_signature: outer_sig,
        original_signature_status,
    })
}

/// Fail-closed negative exclusion guard at an execution boundary (EC-07).
///
/// Performs full schema and semantic validation via [`validate_evidence_schema_bytes`] and rejects
/// any payload that is not a valid `0.2` native evidence record (`authority.origin == "native"`,
/// no `legacy_source`, no `import_provenance`, and no reserved `legacy-sha256:` `record_id`).
/// Direct legacy `0.1` records, imported `0.2` records, `legacy_source`-bearing payloads,
/// unsupported schema versions, and malformed native `0.2` records are all rejected.
///
/// Returning `Ok(())` is solely a negative exclusion guard proving the payload is not imported or
/// legacy evidence. It is **not** a positive grant of execution authority; callers must still
/// cryptographically authenticate signatures and authorize execution separately.
///
/// # Errors
///
/// Returns [`EvidenceError::ImportedExecutionAuthorityForbidden`] for imported `0.2` evidence,
/// `legacy_source`-bearing payloads, or direct legacy `0.1` records; returns
/// [`EvidenceError::UnsupportedVersion`], [`EvidenceError::SchemaViolation`],
/// [`EvidenceError::InvalidUtf8`], [`EvidenceError::InvalidJson`], or
/// [`EvidenceError::NotAnObject`] (or other validation errors from
/// [`validate_evidence_schema_bytes`]) for malformed or non-`0.2` payloads.
pub fn reject_execution_authority_from_evidence(raw: &[u8]) -> Result<(), EvidenceError> {
    let text = core::str::from_utf8(raw).map_err(|_| EvidenceError::InvalidUtf8)?;
    let value = mcj1::parse(text).map_err(EvidenceError::InvalidJson)?;
    let JsonValue::Object(ref obj) = value else {
        return Err(EvidenceError::NotAnObject);
    };
    if obj.contains_key("legacy_source") {
        return Err(EvidenceError::ImportedExecutionAuthorityForbidden);
    }
    if let Some(JsonValue::Object(auth)) = obj.get("authority")
        && let Some(JsonValue::String(origin)) = auth.get("origin")
        && origin == "imported"
    {
        return Err(EvidenceError::ImportedExecutionAuthorityForbidden);
    }
    let validated = validate_evidence_schema_parsed(raw, &value, obj)?;
    if validated.origin() != AuthorityOrigin::Native {
        return Err(EvidenceError::ImportedExecutionAuthorityForbidden);
    }
    Ok(())
}

/// Losslessly adapt verified legacy 0.1 compliance record bytes into a 0.2 `compliance-assessment` record.
///
/// Original-signature provenance (`import_provenance.original_signature_check`) is derived
/// internally and cannot be asserted without cryptographic verification:
/// - Passing `Some(verifier)` verifies the legacy `0.1` signature over [`legacy_signing_payload`]
///   in [`SignatureContext::EmbeddedLegacyOriginal`] (matching [`verify_evidence_authenticated`]
///   when authenticating the resulting imported `0.2` record) and records `"verified"` on success,
///   failing closed with [`EvidenceError::SignatureVerificationFailed`] if verification fails.
/// - Passing `None` records `"unverifiable"` without promoting the original signature to verified.
///
/// # Import signing sequence
///
/// To sign the adapted `0.2` envelope with the importing authority key:
/// 1. Call [`adapt_legacy_01_to_02`] with a placeholder `import_digest` (valid prefixed digest
///    format) and `import_signature_value: None`.
/// 2. Call [`evidence_outer_signing_payload`] on the returned `JsonValue` to obtain the canonical
///    domain-separated signing bytes (which bind `signature.signer` and `signature.algorithm` and
///    exclude `signature.digest` and `signature.value`).
/// 3. Sign those bytes, then populate `signature.value` (standard Base64 of the signature bytes)
///    and `signature.digest` (`sha256:<hex>` of the raw signature bytes) consistently before
///    emitting canonical MCJ-1 JSON.
///
/// # Security requirements
///
/// - Integrity digests (`legacy_source.original_sha256`, inline `signature.digest` binding, and
///   deterministic `legacy-sha256:<hex>` identifiers) always use the built-in FIPS 180-4 SHA-256
///   implementation (`munio_crypto::digest::sha256`).
/// - When `original_verifier` is `Some(_)`, it **must** enforce all [`EvidenceSignatureVerifier`]
///   security requirements, including dedicated historical `0.1` key isolation.
///
/// # Errors
///
/// Returns [`EvidenceError`] if `raw` is not a valid 0.1 record, any `ctx` metadata field is
/// empty/malformed, `original_verifier` rejects the legacy 0.1 signature
/// ([`EvidenceError::SignatureVerificationFailed`]), or the completed `0.2` envelope (including
/// Base64-encoded `legacy_source.original_bytes_b64`, copied fields, and envelope metadata)
/// exceeds MCJ-1 canonicalization budgets ([`EvidenceError::InvalidJson`]).
pub fn adapt_legacy_01_to_02(
    raw: &[u8],
    ctx: &LegacyImportContext,
    original_verifier: Option<&dyn EvidenceSignatureVerifier>,
) -> Result<JsonValue, EvidenceError> {
    if ctx.import_ref.is_empty() {
        return Err(EvidenceError::ImportRefRequired);
    }
    validate_token_value(&ctx.import_ref, "authority.import_ref")?;
    validate_token_value(&ctx.executed_via, "authority.executed_via")?;
    validate_rfc3339_value(&ctx.imported_at, "import_provenance.imported_at")?;
    validate_token_value(&ctx.importer, "import_provenance.importer")?;
    validate_token_value(&ctx.import_signer, "signature.signer")?;
    validate_token_value(&ctx.import_algorithm, "signature.algorithm")?;
    validate_token_value(&ctx.import_digest, "signature.digest")?;
    validate_prefixed_digest(&ctx.import_digest, "signature.digest")?;
    if let Some(ref sig_val) = ctx.import_signature_value {
        let decoded = validate_signature_value(sig_val, "signature.value")?;
        validate_inline_signature_digest(&ctx.import_digest, &decoded, "signature.digest")?;
    }

    let text = core::str::from_utf8(raw).map_err(|_| EvidenceError::InvalidUtf8)?;
    let value = mcj1::parse(text).map_err(EvidenceError::InvalidJson)?;
    let JsonValue::Object(ref orig) = value else {
        return Err(EvidenceError::NotAnObject);
    };
    let verified_01 = verify_legacy_01(raw, orig, &value)?;

    let original_signature_check = if let Some(verifier) = original_verifier {
        let orig_sig = extract_signature_envelope(
            orig,
            "signature",
            "signature",
            "signature.signer",
            "signature.algorithm",
            "signature.digest",
            "signature.value",
        )?;
        let orig_payload = canonical_legacy_signing_payload(orig)?;
        verifier
            .verify_signature(
                SignatureContext::EmbeddedLegacyOriginal,
                &orig_payload,
                &orig_sig,
            )
            .map_err(|_| EvidenceError::SignatureVerificationFailed {
                context: SignatureContext::EmbeddedLegacyOriginal,
            })?;
        OriginalSignatureCheck::Verified
    } else {
        OriginalSignatureCheck::Unverifiable
    };

    let raw_digest_hex = verified_01
        .raw_sha256
        .unwrap_or_else(|| sha256(raw).to_hex());
    let orig_asset = require_obj(orig, "asset")?;
    let asset_id = require_token(orig_asset, "asset.asset_id", "asset_id")?;
    let orig_result = require_obj(orig, "result")?;
    let status_id = require_int(orig_result, "result.status_id", "status_id")?;
    let status = status_from_status_id(status_id).ok_or(EvidenceError::SchemaViolation {
        field: "result.status_id",
        detail: "must be 0, 1, 2, 3, or 99",
    })?;

    let mut subject = BTreeMap::new();
    subject.insert("kind".to_string(), JsonValue::String("asset".to_string()));
    subject.insert("id".to_string(), JsonValue::String(asset_id.to_string()));
    if let Some(aliases) = orig_asset.get("aliases")
        && let JsonValue::Array(items) = aliases
        && !items.is_empty()
    {
        subject.insert("legacy_aliases".to_string(), aliases.clone());
    }

    let mut authority = BTreeMap::new();
    authority.insert(
        "source".to_string(),
        JsonValue::String(ctx.authority_source.as_str().to_string()),
    );
    authority.insert(
        "executed_via".to_string(),
        JsonValue::String(ctx.executed_via.clone()),
    );
    authority.insert(
        "origin".to_string(),
        JsonValue::String(AuthorityOrigin::Imported.as_str().to_string()),
    );
    authority.insert(
        "import_ref".to_string(),
        JsonValue::String(ctx.import_ref.clone()),
    );

    let mut signature = BTreeMap::new();
    signature.insert(
        "signer".to_string(),
        JsonValue::String(ctx.import_signer.clone()),
    );
    signature.insert(
        "algorithm".to_string(),
        JsonValue::String(ctx.import_algorithm.clone()),
    );
    signature.insert(
        "digest".to_string(),
        JsonValue::String(ctx.import_digest.clone()),
    );
    if let Some(ref sig_val) = ctx.import_signature_value {
        signature.insert("value".to_string(), JsonValue::String(sig_val.clone()));
    }

    let mut result = BTreeMap::new();
    result.insert("status".to_string(), JsonValue::String(status.to_string()));
    result.insert("status_id".to_string(), JsonValue::Int(status_id));

    let mut import_provenance = BTreeMap::new();
    import_provenance.insert(
        "imported_at".to_string(),
        JsonValue::String(ctx.imported_at.clone()),
    );
    import_provenance.insert(
        "importer".to_string(),
        JsonValue::String(ctx.importer.clone()),
    );
    import_provenance.insert(
        "source_contract_version".to_string(),
        JsonValue::String(LEGACY_SCHEMA_VERSION.to_string()),
    );
    import_provenance.insert(
        "original_signature_check".to_string(),
        JsonValue::String(original_signature_check.as_str().to_string()),
    );

    let mut legacy_source = BTreeMap::new();
    legacy_source.insert(
        "contract_version".to_string(),
        JsonValue::String(LEGACY_SCHEMA_VERSION.to_string()),
    );
    legacy_source.insert(
        "original_bytes_b64".to_string(),
        JsonValue::String(encode_standard(raw)),
    );
    legacy_source.insert(
        "original_sha256".to_string(),
        JsonValue::String(raw_digest_hex),
    );
    legacy_source.insert(
        "original_signature".to_string(),
        orig.get("signature").cloned().unwrap_or(JsonValue::Null),
    );
    legacy_source.insert(
        "unmapped_fields".to_string(),
        JsonValue::Array(
            verified_01
                .unmapped_legacy_fields
                .into_iter()
                .map(JsonValue::String)
                .collect(),
        ),
    );

    let mut out = BTreeMap::new();
    out.insert(
        "schema_version".to_string(),
        JsonValue::String(EVIDENCE_SCHEMA_VERSION.to_string()),
    );
    out.insert(
        "record_id".to_string(),
        JsonValue::String(verified_01.record_id),
    );
    out.insert(
        "tenant_id".to_string(),
        JsonValue::String(verified_01.tenant_id),
    );
    out.insert("authority".to_string(), JsonValue::Object(authority));
    out.insert("critical_extensions".to_string(), JsonValue::Array(vec![]));
    out.insert("signature".to_string(), JsonValue::Object(signature));
    out.insert("subject".to_string(), JsonValue::Object(subject));
    out.insert(
        "profile".to_string(),
        JsonValue::String(EvidenceProfile::ComplianceAssessment.as_str().to_string()),
    );
    out.insert(
        "observation".to_string(),
        orig.get("observation").cloned().unwrap_or(JsonValue::Null),
    );
    out.insert("result".to_string(), JsonValue::Object(result));
    out.insert(
        "policy_revision_digest".to_string(),
        orig.get("policy_revision_digest")
            .cloned()
            .unwrap_or(JsonValue::Null),
    );
    out.insert(
        "check".to_string(),
        orig.get("check").cloned().unwrap_or(JsonValue::Null),
    );
    out.insert(
        "mappings".to_string(),
        orig.get("mappings").cloned().unwrap_or(JsonValue::Null),
    );
    out.insert(
        "import_provenance".to_string(),
        JsonValue::Object(import_provenance),
    );
    out.insert(
        "legacy_source".to_string(),
        JsonValue::Object(legacy_source),
    );

    let adapted = JsonValue::Object(out);
    let _ = adapted
        .to_canonical_string()
        .map_err(EvidenceError::InvalidJson)?;
    Ok(adapted)
}

/// Build the domain-separated canonical signing payload for a `0.2` outer evidence record.
///
/// Replaces `signature` with the bound subset `{"algorithm": ..., "signer": ...}` (excluding
/// `"digest"` and `"value"`), canonicalizes the resulting MCJ-1 object, and prepends
/// [`DOMAIN_EVIDENCE_OUTER_SIGNING_V1`].
///
/// # Import signing sequence
///
/// Producers adapting a legacy `0.1` record into `0.2` should:
/// 1. Call [`adapt_legacy_01_to_02`] with a placeholder `import_digest` and
///    `import_signature_value: None`.
/// 2. Call [`evidence_outer_signing_payload`] on the returned `0.2` object to obtain the exact
///    bytes to sign.
/// 3. Sign those bytes with the importing authority key, then set `signature.value` (standard
///    Base64 of the signature bytes) and `signature.digest` (`sha256:<hex>` of the raw signature
///    bytes) consistently before serializing.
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

/// Build the canonical untagged signing payload for a legacy `0.1` compliance evidence record.
///
/// Checks that `value` matches the legacy `0.1` admission envelope (absent `schema_version` and
/// all required legacy top-level keys present), removes `"signature"`, and canonicalizes the
/// remaining MCJ-1 object.
///
/// # Errors
///
/// Returns [`EvidenceError::NotAnObject`] if `value` is not a JSON object,
/// [`EvidenceError::UnsupportedVersion`] if `value` does not match the legacy `0.1` admission
/// envelope, or [`EvidenceError::InvalidJson`] if the remaining object violates MCJ-1
/// canonicalization budgets.
pub fn legacy_signing_payload(value: &JsonValue) -> Result<Vec<u8>, EvidenceError> {
    let JsonValue::Object(obj) = value else {
        return Err(EvidenceError::NotAnObject);
    };
    admit_legacy_01_object(obj)?;
    canonical_legacy_signing_payload(obj)
}

/// Unified exact admission helper for legacy 0.1 objects across all entry paths.
fn admit_legacy_01_object(obj: &BTreeMap<String, JsonValue>) -> Result<(), EvidenceError> {
    if let Some(ver_val) = obj.get("schema_version") {
        let found = match ver_val {
            JsonValue::String(s) => Some(s.clone()),
            _ => None,
        };
        return Err(EvidenceError::UnsupportedVersion { found });
    }
    if !LEGACY_REQUIRED_KEYS.iter().all(|k| obj.contains_key(*k)) {
        return Err(EvidenceError::UnsupportedVersion { found: None });
    }
    Ok(())
}

fn canonical_legacy_signing_payload(
    obj: &BTreeMap<String, JsonValue>,
) -> Result<Vec<u8>, EvidenceError> {
    let mut unsigned = obj.clone();
    unsigned.remove("signature");
    JsonValue::Object(unsigned)
        .to_canonical_string()
        .map(String::into_bytes)
        .map_err(EvidenceError::InvalidJson)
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

fn require_nonempty_text<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    path: &'static str,
    key: &str,
) -> Result<&'a str, EvidenceError> {
    let s = require_str(map, path, key)?;
    if s.is_empty()
        || s.len() > MAX_TEXT_BYTES
        || s.trim().len() != s.len()
        || s.chars().any(char::is_control)
    {
        return Err(EvidenceError::SchemaViolation {
            field: path,
            detail: "must be non-empty trimmed text without control characters",
        });
    }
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
///
/// Because legacy 0.1 record identifiers hash MCJ-1 canonical JSON verbatim without semantic
/// timestamp normalization, equivalent instants encoded with different numeric offsets or
/// fractional digit counts remain syntactically distinct inputs and yield distinct legacy IDs.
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

fn require_int(
    map: &BTreeMap<String, JsonValue>,
    path: &'static str,
    key: &str,
) -> Result<i64, EvidenceError> {
    match map.get(key) {
        Some(JsonValue::Int(i)) => Ok(*i),
        _ => Err(EvidenceError::SchemaViolation {
            field: path,
            detail: "expected JSON integer",
        }),
    }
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

fn verify_legacy_01(
    raw: &[u8],
    obj: &BTreeMap<String, JsonValue>,
    full_value: &JsonValue,
) -> Result<SchemaValidatedEvidence, EvidenceError> {
    admit_legacy_01_object(obj)?;

    if obj.contains_key("authority") {
        return Err(EvidenceError::LegacyAuthorityForbidden);
    }

    let tenant_id = require_token(obj, "tenant_id", "tenant_id")?;
    let asset = require_obj(obj, "asset")?;
    let _ = require_token(asset, "asset.asset_id", "asset_id")?;
    if let Some(aliases_val) = asset.get("aliases") {
        let JsonValue::Array(aliases) = aliases_val else {
            return Err(EvidenceError::SchemaViolation {
                field: "asset.aliases",
                detail: "expected JSON array",
            });
        };
        for alias in aliases {
            let JsonValue::Object(a) = alias else {
                return Err(EvidenceError::SchemaViolation {
                    field: "asset.aliases",
                    detail: "each alias must be a JSON object",
                });
            };
            let _ = require_token(a, "asset.aliases.namespace", "namespace")?;
            let _ = require_token(a, "asset.aliases.value", "value")?;
        }
    }

    let _ = require_digest_token(obj, "policy_revision_digest", "policy_revision_digest")?;
    let check = require_obj(obj, "check")?;
    validate_check_obj(check)?;
    let mappings = require_array(obj, "mappings", "mappings")?;
    validate_mappings_array(mappings)?;

    let observation = require_obj(obj, "observation")?;
    let _ = require_nonempty_text(observation, "observation.value", "value")?;
    let _ = require_token(observation, "observation.method", "method")?;
    let _ = require_rfc3339(observation, "observation.collected_at", "collected_at")?;

    let result = require_obj(obj, "result")?;
    let ocsf_uid = require_int(result, "result.ocsf_class_uid", "ocsf_class_uid")?;
    if ocsf_uid != 2003 {
        return Err(EvidenceError::SchemaViolation {
            field: "result.ocsf_class_uid",
            detail: "legacy 0.1 compliance record requires ocsf_class_uid == 2003",
        });
    }
    let status_id = require_int(result, "result.status_id", "status_id")?;
    if status_from_status_id(status_id).is_none() {
        return Err(EvidenceError::SchemaViolation {
            field: "result.status_id",
            detail: "must be 0, 1, 2, 3, or 99",
        });
    }

    let sig = require_obj(obj, "signature")?;
    validate_signature_obj(
        sig,
        "signature",
        "signature.signer",
        "signature.algorithm",
        "signature.digest",
        "signature.value",
    )?;

    let unmapped_legacy_fields: Vec<String> = obj
        .keys()
        .filter(|k| !LEGACY_REQUIRED_KEYS.contains(&k.as_str()))
        .cloned()
        .collect();

    // Canonical domain-separated logical record_id over signed content (without "signature"),
    // keeping raw-byte identity separate in raw_sha256.
    let canonical_unsigned = canonical_legacy_signing_payload(obj)?;
    let mut domain_input = Vec::with_capacity(
        DOMAIN_EVIDENCE_LEGACY01_RECORD_ID_SHA256.len() + canonical_unsigned.len(),
    );
    domain_input.extend_from_slice(DOMAIN_EVIDENCE_LEGACY01_RECORD_ID_SHA256);
    domain_input.extend_from_slice(&canonical_unsigned);
    let canonical_id_hex = sha256(&domain_input).to_hex();
    let raw_digest_hex = sha256(raw).to_hex();
    let ocsf_class_uid = eligible_ocsf_class_uid(EvidenceProfile::ComplianceAssessment, full_value);

    Ok(SchemaValidatedEvidence {
        branch: DispatchBranch::Legacy01,
        schema_version: LEGACY_SCHEMA_VERSION,
        profile: EvidenceProfile::ComplianceAssessment,
        record_id: format!("legacy-sha256:{canonical_id_hex}"),
        raw_sha256: Some(raw_digest_hex),
        tenant_id: tenant_id.to_string(),
        origin: AuthorityOrigin::Imported,
        signature_verification: SignatureVerificationState::UnverifiedSchemaOnly,
        original_signature_status: None,
        record: full_value.clone(),
        unmapped_legacy_fields,
        ocsf_class_uid,
    })
}

fn verify_v02(
    obj: &BTreeMap<String, JsonValue>,
    full_value: &JsonValue,
) -> Result<SchemaValidatedEvidence, EvidenceError> {
    let record_id = require_token(obj, "record_id", "record_id")?;
    let has_legacy_source = obj.contains_key("legacy_source");
    if let Some(hex) = record_id.strip_prefix("legacy-sha256:") {
        if !has_legacy_source {
            return Err(EvidenceError::SchemaViolation {
                field: "record_id",
                detail: "legacy-sha256: prefix is reserved for records carrying legacy_source",
            });
        }
        if Sha256Digest::from_hex(hex).is_err() {
            return Err(EvidenceError::SchemaViolation {
                field: "record_id",
                detail: "legacy-sha256: record_id must carry 64 lowercase hex characters",
            });
        }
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

    // EC-01: critical_extensions must be an array of strings with no unknown entries.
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

    // EC-06: when result.status_id is present, it must agree with result.status.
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

    // EC-02 & EC-08: imported origin requires non-empty import_ref and valid import_provenance.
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
        if has_legacy_source && source_contract_ver != LEGACY_SCHEMA_VERSION {
            return Err(EvidenceError::SchemaViolation {
                field: "import_provenance.source_contract_version",
                detail: "must be \"0.1\" when legacy_source is present",
            });
        }
        match require_str(
            prov,
            "import_provenance.original_signature_check",
            "original_signature_check",
        )? {
            "verified" => {
                if !has_legacy_source {
                    return Err(EvidenceError::SchemaViolation {
                        field: "import_provenance.original_signature_check",
                        detail: "cannot claim verified original signature without legacy_source",
                    });
                }
            }
            "unverifiable" => {}
            "failed" => return Err(EvidenceError::OriginalSignatureFailed),
            _ => {
                return Err(EvidenceError::SchemaViolation {
                    field: "import_provenance.original_signature_check",
                    detail: "must be verified, unverifiable, or failed",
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
        if has_legacy_source {
            return Err(EvidenceError::LegacySourceRequiresImportedOrigin);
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

    // EC-03, EC-04, EC-05: validate legacy_source if present.
    // Origin is already verified to be Imported whenever legacy_source is present.
    let mut unmapped_legacy_fields = Vec::new();
    let mut raw_sha256 = None;
    if let Some(legacy_val) = obj.get("legacy_source") {
        if profile != EvidenceProfile::ComplianceAssessment {
            return Err(EvidenceError::LegacySourceProfileMismatch {
                profile: profile.as_str(),
            });
        }
        let JsonValue::Object(legacy) = legacy_val else {
            return Err(EvidenceError::SchemaViolation {
                field: "legacy_source",
                detail: "expected JSON object",
            });
        };
        let (verified_legacy_id, unmapped, orig_raw_sha) =
            verify_legacy_source(obj, subject, result, legacy)?;
        if record_id != verified_legacy_id {
            return Err(EvidenceError::LegacyFieldMismatch { field: "record_id" });
        }
        unmapped_legacy_fields = unmapped;
        raw_sha256 = Some(orig_raw_sha);
    }

    let ocsf_class_uid = eligible_ocsf_class_uid(profile, full_value);

    Ok(SchemaValidatedEvidence {
        branch: DispatchBranch::Current02,
        schema_version: EVIDENCE_SCHEMA_VERSION,
        profile,
        record_id: record_id.to_string(),
        raw_sha256,
        tenant_id: tenant_id.to_string(),
        origin,
        signature_verification: SignatureVerificationState::UnverifiedSchemaOnly,
        original_signature_status: None,
        record: full_value.clone(),
        unmapped_legacy_fields,
        ocsf_class_uid,
    })
}

fn verify_legacy_source(
    outer: &BTreeMap<String, JsonValue>,
    subject: &BTreeMap<String, JsonValue>,
    outer_result: &BTreeMap<String, JsonValue>,
    legacy: &BTreeMap<String, JsonValue>,
) -> Result<(String, Vec<String>, String), EvidenceError> {
    // EC-05: reject reserved members fabricating authority or observation.
    for reserved in RESERVED_LEGACY_SOURCE_MEMBERS {
        if legacy.contains_key(reserved) {
            return Err(EvidenceError::ReservedLegacySourceMember {
                member: reserved.to_string(),
            });
        }
    }

    // Closed member allowlist with explicit `x_`-prefixed forward-compatible extension policy.
    for key in legacy.keys() {
        let is_standard = ALLOWED_LEGACY_SOURCE_MEMBERS.contains(&key.as_str());
        let is_optional_ext = key.starts_with("x_") && key.len() > 2;
        if !is_standard && !is_optional_ext {
            return Err(EvidenceError::SchemaViolation {
                field: "legacy_source",
                detail: "contains disallowed member (only documented fields and x_-prefixed extensions are permitted)",
            });
        }
    }

    // EC-05: reject unknown legacy_source.critical_extensions.
    if let Some(crit_val) = legacy.get("critical_extensions") {
        let JsonValue::Array(items) = crit_val else {
            return Err(EvidenceError::SchemaViolation {
                field: "legacy_source.critical_extensions",
                detail: "expected JSON array",
            });
        };
        if let Some(item) = items.first() {
            let JsonValue::String(name) = item else {
                return Err(EvidenceError::SchemaViolation {
                    field: "legacy_source.critical_extensions",
                    detail: "each critical extension must be a string",
                });
            };
            return Err(EvidenceError::UnknownCriticalExtension {
                extension: name.clone(),
            });
        }
    }

    let contract_ver = require_str(legacy, "legacy_source.contract_version", "contract_version")?;
    if contract_ver != LEGACY_SCHEMA_VERSION {
        return Err(EvidenceError::SchemaViolation {
            field: "legacy_source.contract_version",
            detail: "must be \"0.1\"",
        });
    }

    let b64 = require_str(
        legacy,
        "legacy_source.original_bytes_b64",
        "original_bytes_b64",
    )?;
    let declared_sha256 = require_str(legacy, "legacy_source.original_sha256", "original_sha256")?;
    if Sha256Digest::from_hex(declared_sha256).is_err() {
        return Err(EvidenceError::SchemaViolation {
            field: "legacy_source.original_sha256",
            detail: "must be 64 lowercase hex characters",
        });
    }
    let original_sig = require_obj(legacy, "original_signature")?;
    validate_signature_obj(
        original_sig,
        "legacy_source.original_signature",
        "legacy_source.original_signature.signer",
        "legacy_source.original_signature.algorithm",
        "legacy_source.original_signature.digest",
        "legacy_source.original_signature.value",
    )?;

    // EC-04: decode base64, verify SHA-256, and re-validate original bytes under exact 0.1 admission.
    let decoded_bytes = decode_standard(b64).map_err(|_| EvidenceError::LegacyOriginalInvalid {
        detail: "invalid base64 encoding",
    })?;
    let actual_sha256 = sha256(&decoded_bytes).to_hex();
    if actual_sha256 != declared_sha256 {
        return Err(EvidenceError::LegacyDigestMismatch {
            expected: declared_sha256.to_string(),
            actual: actual_sha256,
        });
    }

    let orig_text =
        core::str::from_utf8(&decoded_bytes).map_err(|_| EvidenceError::LegacyOriginalInvalid {
            detail: "decoded original bytes are not valid UTF-8",
        })?;
    let orig_val = mcj1::parse(orig_text).map_err(|_| EvidenceError::LegacyOriginalInvalid {
        detail: "decoded original bytes are not valid JSON",
    })?;
    let JsonValue::Object(ref orig_obj) = orig_val else {
        return Err(EvidenceError::LegacyOriginalInvalid {
            detail: "decoded original bytes root must be a JSON object",
        });
    };
    let orig_verified = verify_legacy_01(&decoded_bytes, orig_obj, &orig_val)?;

    // EC-05: verify field-map equality against original 0.1 bytes.
    if outer.get("tenant_id") != orig_obj.get("tenant_id") {
        return Err(EvidenceError::LegacyFieldMismatch { field: "tenant_id" });
    }
    let orig_asset = require_obj(orig_obj, "asset")?;
    let orig_asset_id = require_token(orig_asset, "asset.asset_id", "asset_id")?;
    if subject.get("kind") != Some(&JsonValue::String("asset".to_string()))
        || subject.get("id") != Some(&JsonValue::String(orig_asset_id.to_string()))
    {
        return Err(EvidenceError::LegacyFieldMismatch { field: "subject" });
    }
    if outer.get("policy_revision_digest") != orig_obj.get("policy_revision_digest") {
        return Err(EvidenceError::LegacyFieldMismatch {
            field: "policy_revision_digest",
        });
    }
    if outer.get("check") != orig_obj.get("check") {
        return Err(EvidenceError::LegacyFieldMismatch { field: "check" });
    }
    if outer.get("mappings") != orig_obj.get("mappings") {
        return Err(EvidenceError::LegacyFieldMismatch { field: "mappings" });
    }
    if outer.get("observation") != orig_obj.get("observation") {
        return Err(EvidenceError::LegacyFieldMismatch {
            field: "observation",
        });
    }
    let orig_result = require_obj(orig_obj, "result")?;
    if outer_result.get("status_id") != orig_result.get("status_id") {
        return Err(EvidenceError::LegacyFieldMismatch {
            field: "result.status_id",
        });
    }
    if legacy.get("original_signature") != orig_obj.get("signature") {
        return Err(EvidenceError::LegacyFieldMismatch {
            field: "legacy_source.original_signature",
        });
    }

    // Validate declared `legacy_source.unmapped_fields` against recomputed original bytes so raw
    // consumers cannot observe a contradictory unmapped-field list.
    let unmapped_val = legacy
        .get("unmapped_fields")
        .ok_or(EvidenceError::SchemaViolation {
            field: "legacy_source.unmapped_fields",
            detail: "missing required array",
        })?;
    let JsonValue::Array(declared_items) = unmapped_val else {
        return Err(EvidenceError::SchemaViolation {
            field: "legacy_source.unmapped_fields",
            detail: "expected JSON array of strings",
        });
    };
    let mut declared_unmapped = Vec::with_capacity(declared_items.len());
    for item in declared_items {
        let JsonValue::String(name) = item else {
            return Err(EvidenceError::SchemaViolation {
                field: "legacy_source.unmapped_fields",
                detail: "expected JSON array of strings",
            });
        };
        declared_unmapped.push(name.clone());
    }
    if declared_unmapped != orig_verified.unmapped_legacy_fields {
        return Err(EvidenceError::LegacyFieldMismatch {
            field: "legacy_source.unmapped_fields",
        });
    }

    // EC-05: preserved subject.legacy_aliases must match non-empty original aliases verbatim
    // and must be absent when original aliases are empty or omitted.
    let expected_legacy_aliases = match orig_asset.get("aliases") {
        Some(orig_aliases @ JsonValue::Array(items)) if !items.is_empty() => Some(orig_aliases),
        _ => None,
    };
    if subject.get("legacy_aliases") != expected_legacy_aliases {
        return Err(EvidenceError::LegacyFieldMismatch {
            field: "subject.legacy_aliases",
        });
    }

    // EC-05: legacy aliases must never be promoted into subject.aliases.
    if let Some(JsonValue::Array(orig_aliases)) = orig_asset.get("aliases")
        && let Some(JsonValue::Array(promoted_aliases)) = subject.get("aliases")
    {
        let mut orig_set = BTreeSet::new();
        for orig_alias in orig_aliases {
            if let JsonValue::Object(oa) = orig_alias
                && let (Some(JsonValue::String(ns)), Some(JsonValue::String(val))) =
                    (oa.get("namespace"), oa.get("value"))
            {
                orig_set.insert((ns.as_str(), val.as_str()));
            }
        }
        for pa_val in promoted_aliases {
            if let JsonValue::Object(pa) = pa_val
                && let (Some(JsonValue::String(ns)), Some(JsonValue::String(val))) =
                    (pa.get("namespace"), pa.get("value"))
                && orig_set.contains(&(ns.as_str(), val.as_str()))
            {
                return Err(EvidenceError::LegacyAliasPromoted);
            }
        }
    }

    Ok((
        orig_verified.record_id,
        orig_verified.unmapped_legacy_fields,
        actual_sha256,
    ))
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
    use super::*;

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
    fn signature_context_and_text_token_bounds_are_enforced() {
        assert_eq!(SignatureContext::OuterRecord.as_str(), "outer_record");
        assert_eq!(
            SignatureContext::EmbeddedLegacyOriginal.as_str(),
            "embedded_legacy_original"
        );
        let outer_err = EvidenceError::SignatureVerificationFailed {
            context: SignatureContext::OuterRecord,
        };
        assert!(format!("{outer_err}").contains("outer_record"));

        // Exact token length boundary (256 accepted, 257 rejected).
        let exact_token = "a".repeat(MAX_TOKEN_BYTES);
        assert!(validate_token_value(&exact_token, "field").is_ok());
        let over_token = "a".repeat(MAX_TOKEN_BYTES + 1);
        assert!(validate_token_value(&over_token, "field").is_err());

        // Non-empty text helper: exact length 4096 accepted; empty, 4097, 4098, untrimmed, control rejected.
        let make_map = |val: &str| {
            let mut m = BTreeMap::new();
            m.insert("v".to_string(), JsonValue::String(val.to_string()));
            m
        };
        let exact_text = "x".repeat(MAX_TEXT_BYTES);
        assert!(require_nonempty_text(&make_map(&exact_text), "obs.v", "v").is_ok());
        assert!(require_nonempty_text(&make_map(""), "obs.v", "v").is_err());
        let over_one = "x".repeat(MAX_TEXT_BYTES + 1);
        assert!(require_nonempty_text(&make_map(&over_one), "obs.v", "v").is_err());
        let over_two = "x".repeat(MAX_TEXT_BYTES + 2);
        assert!(require_nonempty_text(&make_map(&over_two), "obs.v", "v").is_err());
        assert!(require_nonempty_text(&make_map(" padded"), "obs.v", "v").is_err());
        assert!(require_nonempty_text(&make_map("padded "), "obs.v", "v").is_err());
        assert!(require_nonempty_text(&make_map("bad\nchar"), "obs.v", "v").is_err());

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

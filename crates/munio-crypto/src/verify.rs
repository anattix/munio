//! Strict AND-verification of composite co-signature envelopes (`CoSignatureEnvelope`).
//!
//! Every component signature signs the exact length-prefixed preimage:
//! `LP("munio/sign/01") || LP(domain) || LP(suite_id) || LP(component_algorithm) || LP(canonical_subject)`
//! with `Ed25519` receiving `context = None` and pure `ML-DSA`/`SLH-DSA` receiving the UTF-8
//! context `"munio/01/" + domain` (bounded to 255 bytes).
//!
//! Verification enforces:
//! - dual subject digest binding (both SHA-256 compatibility address and SHA-512 secure digest
//!   match `canonical_subject`),
//! - exact suite component ordering and key-ID binding via `check_component_order`,
//! - strict AND verification across every component (zero stripping, reordering, or substitution),
//! - uniform [`VerifyError::Integrity`] on every defect so no component acts as a selective
//!   verification oracle.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use munio_contracts::digest::{Sha256Digest, Sha512Digest};
use munio_contracts::envelope_frame::{check_component_order, write_lp};
use munio_contracts::mcj1::{JsonValue, MCJ1_MAX_SAFE_INT, parse as parse_mcj1};
use munio_contracts::protection::PayloadClass;

use crate::digest::{try_sha256, try_sha512};
use crate::registry::{
    AssuranceLabel, CryptoPolicyError, CryptoProfile, ExceptionScope, GovernanceTrustRootBinding,
    PolicyDecision, SignatureDomain, SignatureSuite, SuiteId, VerifiedProfileException,
    VerifiedProfileSelection, validate_signature_policy,
};
use crate::roles::SignatureVerifier;

/// Domain-separation prefix for all Munio signature preimages.
pub const SIGNATURE_PREIMAGE_PREFIX: &[u8] = b"munio/sign/01";

/// Domain-separation prefix for canonical governance trust-root entry digests.
pub const GOVERNANCE_ROOT_DIGEST_PREFIX: &[u8] = b"munio/governance-root/01";

/// Canonical MCJ-1 record kind for signed `CryptoProfileSelection` governance records.
pub const PROFILE_SELECTION_RECORD_KIND: &str = "munio.crypto.profile-selection.v1";

/// Canonical MCJ-1 record kind for signed `ProfileException` governance records.
pub const PROFILE_EXCEPTION_RECORD_KIND: &str = "munio.crypto.profile-exception.v1";

/// Uniform error returned by composite signature preimage encoding and verification.
///
/// All structural, digest, ordering, key-binding, and cryptographic failures map uniformly to
/// `Integrity` to prevent selective component verification oracles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    /// Generic signature verification or framing integrity failure.
    Integrity,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Integrity => f.write_str("co-signature integrity verification failed"),
        }
    }
}

impl core::error::Error for VerifyError {}

/// Error returned by policy-bound co-signature verification
/// ([`verify_cosignature_envelope_with_policy`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PolicyVerifyError {
    /// Cryptographic policy refused the `(profile, suite, domain, epoch, selection/exception,
    /// assurance_label)` combination before cryptographic verification ran.
    Policy(CryptoPolicyError),
    /// Structural, digest, ordering, key-binding, or cryptographic AND verification failed.
    Integrity(VerifyError),
}

impl fmt::Display for PolicyVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy(err) => write!(f, "co-signature policy refusal: {err}"),
            Self::Integrity(err) => write!(f, "{err}"),
        }
    }
}

impl core::error::Error for PolicyVerifyError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Policy(err) => Some(err),
            Self::Integrity(err) => Some(err),
        }
    }
}

/// Typed error returned when configuring a governance trust-root register or encoding/verifying
/// a signed cryptographic governance witness ([`VerifiedProfileSelection`] or
/// [`VerifiedProfileException`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GovernanceVerifyError {
    /// Reduced hybrid signature suites (`mns2`) cannot sign cryptographic governance witnesses.
    DisallowedGovernanceSuite {
        /// Rejected signature suite.
        suite: SignatureSuite,
    },
    /// Configured governance trust-root register was empty, had non-increasing epochs, contained
    /// malformed/reordered/duplicate keys, or failed canonical digest computation.
    InvalidTrustRootRegister,
    /// Signing governance suite is not admitted for the target cryptographic profile carried by
    /// the governance record.
    GovernanceProfileMismatch {
        /// Governance signature suite bound to the verifying trust root.
        governance_suite: SignatureSuite,
        /// Cryptographic profile parsed from the governance record.
        target_profile: CryptoProfile,
    },
    /// Strict AND verification in [`SignatureDomain::TrustRootUpdate`] failed.
    Integrity(VerifyError),
    /// Governance subject was not valid canonical MCJ-1 or failed closed-schema validation.
    MalformedRecord,
    /// Exception record violated a closed policy rule (for example, targeted a non-reduced suite,
    /// mismatched scope kind, or attempted to waive a protected payload class).
    InvalidExceptionRule,
}

impl fmt::Display for GovernanceVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DisallowedGovernanceSuite { suite } => write!(
                f,
                "reduced signature suite `{suite}` is not permitted to sign governance records"
            ),
            Self::InvalidTrustRootRegister => {
                f.write_str("governance trust-root register configuration is invalid")
            }
            Self::GovernanceProfileMismatch {
                governance_suite,
                target_profile,
            } => write!(
                f,
                "governance signature suite `{governance_suite}` is not admitted to sign records for profile `{target_profile}`"
            ),
            Self::Integrity(err) => write!(f, "governance record signature failed: {err}"),
            Self::MalformedRecord => {
                f.write_str("governance record is not a valid canonical MCJ-1 document")
            }
            Self::InvalidExceptionRule => {
                f.write_str("profile exception record violates closed exception rules")
            }
        }
    }
}

impl core::error::Error for GovernanceVerifyError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Integrity(err) => Some(err),
            Self::DisallowedGovernanceSuite { .. }
            | Self::InvalidTrustRootRegister
            | Self::GovernanceProfileMismatch { .. }
            | Self::MalformedRecord
            | Self::InvalidExceptionRule => None,
        }
    }
}

/// Returns `true` iff `governance_suite` is admitted to sign cryptographic governance records
/// targeting `target_profile`.
///
/// Closed admission matrix:
/// - `mns3-ed25519-mldsa65-slh192s-01` -> `hybrid-defense-in-depth` only
/// - `cnsa2-mldsa87-01` and `cnsa2-mldsa87-slh256s-01` -> `cnsa-2.0` only
/// - `mns2-ed25519-mldsa65-01` -> forbidden for all governance records
#[must_use]
pub const fn governance_suite_admits_profile(
    governance_suite: SignatureSuite,
    target_profile: CryptoProfile,
) -> bool {
    matches!(
        (governance_suite, target_profile),
        (
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            CryptoProfile::HybridDefenseInDepth,
        ) | (
            SignatureSuite::Cnsa2MlDsa87 | SignatureSuite::Cnsa2MlDsa87Slh256s,
            CryptoProfile::Cnsa2_0,
        )
    )
}

mod sealed {
    pub trait GovernanceVerifierSealed {}
}

/// Sealed cryptographic signature verifier admitted to authenticate governance witnesses
/// ([`VerifiedProfileSelection`] and [`VerifiedProfileException`]).
///
/// This trait is sealed inside `munio-crypto` so external crates cannot supply permissive or
/// unauthenticated verifiers when minting governance witnesses. Production code uses
/// [`FailClosedGovernanceVerifier`] until pure-Rust Ed25519, ML-DSA, and SLH-DSA backends are
/// admitted into `munio-crypto`.
pub trait GovernanceSignatureVerifier: sealed::GovernanceVerifierSealed {
    /// Verify one component signature over `preimage` using `public_key` and optional domain
    /// `context`.
    #[must_use]
    fn verify_component(
        &self,
        algorithm: &str,
        public_key: &[u8],
        preimage: &[u8],
        context: Option<&[u8]>,
        signature: &[u8],
    ) -> bool;
}

/// Production governance signature verifier that fails closed (`false`) on every component
/// signature until pure-Rust Ed25519, ML-DSA, and SLH-DSA backends are admitted into
/// `munio-crypto`.
///
/// External crates cannot implement [`GovernanceSignatureVerifier`]:
///
/// ```compile_fail
/// use munio_crypto::verify::GovernanceSignatureVerifier;
///
/// struct RogueVerifier;
///
/// impl GovernanceSignatureVerifier for RogueVerifier {
///     fn verify_component(
///         &self,
///         _algorithm: &str,
///         _public_key: &[u8],
///         _preimage: &[u8],
///         _context: Option<&[u8]>,
///         _signature: &[u8],
///     ) -> bool {
///         true
///     }
/// }
/// ```
///
/// Test-only deterministic governance verifiers are strictly `#[cfg(test)]`-private to
/// `munio-crypto` and cannot be named by external crates even when all Cargo features are enabled:
///
/// ```compile_fail
/// use munio_crypto::verify::TestDeterministicGovernanceVerifier;
/// let _ = TestDeterministicGovernanceVerifier;
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FailClosedGovernanceVerifier;

impl sealed::GovernanceVerifierSealed for FailClosedGovernanceVerifier {}

impl GovernanceSignatureVerifier for FailClosedGovernanceVerifier {
    fn verify_component(
        &self,
        _algorithm: &str,
        _public_key: &[u8],
        _preimage: &[u8],
        _context: Option<&[u8]>,
        _signature: &[u8],
    ) -> bool {
        false
    }
}

/// Deterministic SHA-512 governance verifier strictly private to `munio-crypto` unit tests.
///
/// Never compiled into library builds or exposed via any Cargo feature.
#[cfg(test)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct TestDeterministicGovernanceVerifier;

#[cfg(test)]
impl TestDeterministicGovernanceVerifier {
    /// Compute the deterministic SHA-512 test signature expected by this verifier.
    fn sign_component_for_test(
        algorithm: &str,
        public_key: &[u8],
        preimage: &[u8],
        context: Option<&[u8]>,
    ) -> Result<Vec<u8>, crate::digest::DigestError> {
        let mut buf = Vec::new();
        buf.extend_from_slice(algorithm.as_bytes());
        buf.push(0);
        buf.extend_from_slice(public_key);
        buf.push(0);
        if let Some(ctx) = context {
            buf.push(1);
            buf.extend_from_slice(ctx);
        } else {
            buf.push(0);
        }
        buf.push(0);
        buf.extend_from_slice(preimage);
        crate::digest::try_sha512(&buf).map(|digest| digest.as_bytes().to_vec())
    }
}

#[cfg(test)]
impl sealed::GovernanceVerifierSealed for TestDeterministicGovernanceVerifier {}

#[cfg(test)]
impl GovernanceSignatureVerifier for TestDeterministicGovernanceVerifier {
    fn verify_component(
        &self,
        algorithm: &str,
        public_key: &[u8],
        preimage: &[u8],
        context: Option<&[u8]>,
        signature: &[u8],
    ) -> bool {
        Self::sign_component_for_test(algorithm, public_key, preimage, context)
            .is_ok_and(|expected| expected == signature)
    }
}

struct GovernanceVerifierAdapter<'a>(&'a dyn GovernanceSignatureVerifier);

impl SignatureVerifier for GovernanceVerifierAdapter<'_> {
    fn verify_component(
        &self,
        algorithm: &str,
        public_key: &[u8],
        preimage: &[u8],
        context: Option<&[u8]>,
        signature: &[u8],
    ) -> bool {
        self.0
            .verify_component(algorithm, public_key, preimage, context, signature)
    }
}

/// Single component signature carried inside a [`CoSignatureEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentSignature {
    /// Canonical component algorithm identifier (for example `"ed25519"`, `"ml-dsa-65"`).
    pub algorithm: String,
    /// Stable logical key identifier bound to this component slot.
    pub key_id: String,
    /// Raw component signature bytes.
    pub signature: Vec<u8>,
}

/// Trusted public key material for one component slot in a signer key-set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedComponentKey {
    /// Canonical component algorithm identifier.
    pub algorithm: String,
    /// Expected logical key identifier.
    pub key_id: String,
    /// Raw public verification key bytes.
    pub public_key: Vec<u8>,
}

/// Configured trust-root entry describing one governance root epoch, its non-reduced signature
/// suite, and its ordered trusted component public keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GovernanceTrustRootEntry {
    /// Strictly increasing governance root epoch.
    pub root_epoch: u64,
    /// Non-reduced signature suite bound to this trust-root epoch.
    pub governance_suite: SignatureSuite,
    /// Ordered component public keys matching `governance_suite.component_algorithms()`.
    pub trusted_keys: Vec<TrustedComponentKey>,
}

/// Validated, immutable governance trust root minted exclusively by
/// [`GovernanceTrustRootRegister::from_configured_entries`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GovernanceTrustRoot {
    root_epoch: u64,
    governance_suite: SignatureSuite,
    trusted_keys: Vec<TrustedComponentKey>,
    binding: GovernanceTrustRootBinding,
}

impl GovernanceTrustRoot {
    /// Governance root epoch.
    #[must_use]
    pub const fn root_epoch(&self) -> u64 {
        self.root_epoch
    }

    /// Non-reduced governance signature suite bound to this trust root.
    #[must_use]
    pub const fn governance_suite(&self) -> SignatureSuite {
        self.governance_suite
    }

    /// Ordered trusted component public keys for this trust root.
    #[must_use]
    pub fn trusted_keys(&self) -> &[TrustedComponentKey] {
        &self.trusted_keys
    }

    /// Immutable [`GovernanceTrustRootBinding`] copied onto witnesses verified under this root.
    #[must_use]
    pub const fn binding(&self) -> GovernanceTrustRootBinding {
        self.binding
    }
}

/// Configured register of monotonic governance trust roots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GovernanceTrustRootRegister {
    historical: Vec<GovernanceTrustRoot>,
    active: GovernanceTrustRoot,
}

fn compute_governance_root_digest(
    root_epoch: u64,
    governance_suite: SignatureSuite,
    trusted_keys: &[TrustedComponentKey],
) -> Result<Sha512Digest, GovernanceVerifyError> {
    let mut preimage = Vec::new();
    write_lp(&mut preimage, GOVERNANCE_ROOT_DIGEST_PREFIX)
        .map_err(|_| GovernanceVerifyError::InvalidTrustRootRegister)?;
    preimage.extend_from_slice(&root_epoch.to_be_bytes());
    write_lp(&mut preimage, governance_suite.as_str().as_bytes())
        .map_err(|_| GovernanceVerifyError::InvalidTrustRootRegister)?;
    let key_count = u32::try_from(trusted_keys.len())
        .map_err(|_| GovernanceVerifyError::InvalidTrustRootRegister)?;
    preimage.extend_from_slice(&key_count.to_be_bytes());
    for key in trusted_keys {
        write_lp(&mut preimage, key.algorithm.as_bytes())
            .map_err(|_| GovernanceVerifyError::InvalidTrustRootRegister)?;
        write_lp(&mut preimage, key.key_id.as_bytes())
            .map_err(|_| GovernanceVerifyError::InvalidTrustRootRegister)?;
        write_lp(&mut preimage, &key.public_key)
            .map_err(|_| GovernanceVerifyError::InvalidTrustRootRegister)?;
    }
    try_sha512(&preimage).map_err(|_| GovernanceVerifyError::InvalidTrustRootRegister)
}

impl GovernanceTrustRootRegister {
    /// Validate and construct a configured governance trust-root register from an ordered slice of
    /// entries with strictly increasing `root_epoch`.
    ///
    /// # Errors
    ///
    /// Returns [`GovernanceVerifyError::DisallowedGovernanceSuite`] if any entry specifies a
    /// reduced signature suite (`mns2`), or [`GovernanceVerifyError::InvalidTrustRootRegister`] if
    /// `entries` is empty, epochs are not strictly increasing, component algorithms do not match
    /// the declared suite in exact order, or any key has an empty `key_id`, duplicate `key_id`, or
    /// empty `public_key`.
    pub fn from_configured_entries(
        entries: Vec<GovernanceTrustRootEntry>,
    ) -> Result<Self, GovernanceVerifyError> {
        if entries.is_empty() {
            return Err(GovernanceVerifyError::InvalidTrustRootRegister);
        }
        let mut validated = Vec::with_capacity(entries.len());
        let mut prev_epoch: Option<u64> = None;
        for entry in entries {
            if entry.governance_suite.as_suite_id().requires_exception() {
                return Err(GovernanceVerifyError::DisallowedGovernanceSuite {
                    suite: entry.governance_suite,
                });
            }
            if let Some(prev) = prev_epoch
                && entry.root_epoch <= prev
            {
                return Err(GovernanceVerifyError::InvalidTrustRootRegister);
            }
            let key_algs: Vec<&str> = entry
                .trusted_keys
                .iter()
                .map(|key| key.algorithm.as_str())
                .collect();
            check_component_order(entry.governance_suite.component_algorithms(), &key_algs)
                .map_err(|_| GovernanceVerifyError::InvalidTrustRootRegister)?;
            for (idx, key) in entry.trusted_keys.iter().enumerate() {
                if key.key_id.is_empty() || key.public_key.is_empty() {
                    return Err(GovernanceVerifyError::InvalidTrustRootRegister);
                }
                if entry.trusted_keys[..idx]
                    .iter()
                    .any(|prior| prior.key_id == key.key_id)
                {
                    return Err(GovernanceVerifyError::InvalidTrustRootRegister);
                }
            }
            let digest = compute_governance_root_digest(
                entry.root_epoch,
                entry.governance_suite,
                &entry.trusted_keys,
            )?;
            let binding = GovernanceTrustRootBinding::from_configured(digest, entry.root_epoch);
            prev_epoch = Some(entry.root_epoch);
            validated.push(GovernanceTrustRoot {
                root_epoch: entry.root_epoch,
                governance_suite: entry.governance_suite,
                trusted_keys: entry.trusted_keys,
                binding,
            });
        }
        let Some(active) = validated.pop() else {
            return Err(GovernanceVerifyError::InvalidTrustRootRegister);
        };
        Ok(Self {
            historical: validated,
            active,
        })
    }

    /// Return the latest (highest `root_epoch`) configured trust root.
    #[must_use]
    pub const fn active_root(&self) -> &GovernanceTrustRoot {
        &self.active
    }

    /// Resolve a configured trust root by exact `root_epoch`.
    #[must_use]
    pub fn resolve_epoch(&self, root_epoch: u64) -> Option<&GovernanceTrustRoot> {
        if self.active.root_epoch == root_epoch {
            return Some(&self.active);
        }
        self.historical
            .iter()
            .find(|root| root.root_epoch == root_epoch)
    }

    /// Total number of configured trust-root epochs retained in this register.
    #[must_use]
    pub fn len(&self) -> usize {
        self.historical.len() + 1
    }

    /// Always `false` because a validated register always contains at least one active trust root.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }
}

/// Composite co-signature envelope binding a canonical subject to an ordered set of component
/// signatures under a registered [`SignatureSuite`] and [`SignatureDomain`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoSignatureEnvelope {
    /// Signature domain.
    pub domain: SignatureDomain,
    /// Registered co-signature suite.
    pub suite: SignatureSuite,
    /// SHA-256 compatibility digest of `canonical_subject`.
    pub subject_sha256: Sha256Digest,
    /// SHA-512 secure digest of `canonical_subject`.
    pub subject_sha512: Sha512Digest,
    /// Exact canonical subject bytes.
    pub canonical_subject: Vec<u8>,
    /// Ordered component signatures matching `suite.component_algorithms()`.
    pub components: Vec<ComponentSignature>,
}

/// Return the standardized signature context bytes for `component_algorithm` under `domain`.
///
/// Returns `None` for `"ed25519"` and `Some(domain.context_string().as_bytes())` for pure
/// post-quantum ML-DSA and SLH-DSA component algorithms.
///
/// # Errors
///
/// Returns [`VerifyError::Integrity`] if `component_algorithm` is not a recognized signature
/// component algorithm.
pub fn signature_context(
    domain: SignatureDomain,
    component_algorithm: &str,
) -> Result<Option<&'static [u8]>, VerifyError> {
    match component_algorithm {
        "ed25519" => Ok(None),
        "ml-dsa-65" | "ml-dsa-87" | "slh-dsa-sha2-192s" | "slh-dsa-sha2-256s" => {
            Ok(Some(domain.context_string().as_bytes()))
        }
        _ => Err(VerifyError::Integrity),
    }
}

/// Encode the exact length-prefixed signature preimage for one component:
/// `LP("munio/sign/01") || LP(domain) || LP(suite_id) || LP(component_algorithm) || LP(canonical_subject)`.
///
/// # Errors
///
/// Returns [`VerifyError::Integrity`] if `component_algorithm` is not part of `suite`, or if any
/// field exceeds `MAX_LP_LEN`.
pub fn encode_signature_preimage(
    domain: SignatureDomain,
    suite: SignatureSuite,
    component_algorithm: &str,
    canonical_subject: &[u8],
) -> Result<Vec<u8>, VerifyError> {
    if !suite.component_algorithms().contains(&component_algorithm) {
        return Err(VerifyError::Integrity);
    }
    let mut out = Vec::with_capacity(
        SIGNATURE_PREIMAGE_PREFIX.len()
            + domain.as_str().len()
            + suite.as_str().len()
            + component_algorithm.len()
            + canonical_subject.len()
            + 20,
    );
    write_lp(&mut out, SIGNATURE_PREIMAGE_PREFIX).map_err(|_| VerifyError::Integrity)?;
    write_lp(&mut out, domain.as_str().as_bytes()).map_err(|_| VerifyError::Integrity)?;
    write_lp(&mut out, suite.as_str().as_bytes()).map_err(|_| VerifyError::Integrity)?;
    write_lp(&mut out, component_algorithm.as_bytes()).map_err(|_| VerifyError::Integrity)?;
    write_lp(&mut out, canonical_subject).map_err(|_| VerifyError::Integrity)?;
    Ok(out)
}

/// Internal strict AND verifier for a [`CoSignatureEnvelope`] against `expected_domain`,
/// `expected_suite`, and `trusted_keys` using `verifier`.
///
/// Kept crate-private to `verify` so external callers cannot bypass
/// [`verify_cosignature_envelope_with_policy`] or the governance witness verifiers.
fn verify_cosignature_envelope_core(
    envelope: &CoSignatureEnvelope,
    expected_domain: SignatureDomain,
    expected_suite: SignatureSuite,
    trusted_keys: &[TrustedComponentKey],
    verifier: &dyn SignatureVerifier,
) -> Result<(), VerifyError> {
    if envelope.domain != expected_domain || envelope.suite != expected_suite {
        return Err(VerifyError::Integrity);
    }

    let computed_sha256 =
        try_sha256(&envelope.canonical_subject).map_err(|_| VerifyError::Integrity)?;
    let computed_sha512 =
        try_sha512(&envelope.canonical_subject).map_err(|_| VerifyError::Integrity)?;
    if computed_sha256 != envelope.subject_sha256 || computed_sha512 != envelope.subject_sha512 {
        return Err(VerifyError::Integrity);
    }

    let expected_algs = expected_suite.component_algorithms();
    let observed_sig_algs: Vec<&str> = envelope
        .components
        .iter()
        .map(|c| c.algorithm.as_str())
        .collect();
    let observed_key_algs: Vec<&str> = trusted_keys.iter().map(|k| k.algorithm.as_str()).collect();
    check_component_order(expected_algs, &observed_sig_algs).map_err(|_| VerifyError::Integrity)?;
    check_component_order(expected_algs, &observed_key_algs).map_err(|_| VerifyError::Integrity)?;

    let mut all_valid = true;
    for (sig, key) in envelope.components.iter().zip(trusted_keys.iter()) {
        if sig.key_id.is_empty()
            || sig.key_id != key.key_id
            || key.public_key.is_empty()
            || sig.signature.is_empty()
        {
            all_valid = false;
            continue;
        }
        let Ok(context) = signature_context(expected_domain, &sig.algorithm) else {
            return Err(VerifyError::Integrity);
        };
        let preimage = encode_signature_preimage(
            expected_domain,
            expected_suite,
            &sig.algorithm,
            &envelope.canonical_subject,
        )?;
        let verified = verifier.verify_component(
            &sig.algorithm,
            &key.public_key,
            &preimage,
            context,
            &sig.signature,
        );
        all_valid &= verified;
    }

    if all_valid {
        Ok(())
    } else {
        Err(VerifyError::Integrity)
    }
}

fn epoch_to_mcj1_int(profile_epoch: u64) -> Result<i64, GovernanceVerifyError> {
    let Ok(epoch_i64) = i64::try_from(profile_epoch) else {
        return Err(GovernanceVerifyError::MalformedRecord);
    };
    if epoch_i64 > MCJ1_MAX_SAFE_INT {
        return Err(GovernanceVerifyError::MalformedRecord);
    }
    Ok(epoch_i64)
}

fn validate_exception_rule(
    profile: CryptoProfile,
    suite: SuiteId,
    scope: ExceptionScope,
) -> Result<(&'static str, &'static str), GovernanceVerifyError> {
    if profile != CryptoProfile::HybridDefenseInDepth || !suite.requires_exception() {
        return Err(GovernanceVerifyError::InvalidExceptionRule);
    }
    match (suite, scope) {
        (SuiteId::Mne2X25519MlKem768, ExceptionScope::EnvelopePayloadClass(class))
            if !class.is_protected() =>
        {
            Ok(("payload-class", class.as_str()))
        }
        (SuiteId::Mns2Ed25519MlDsa65, ExceptionScope::SignatureDomain(domain)) => {
            Ok(("signature-domain", domain.as_str()))
        }
        _ => Err(GovernanceVerifyError::InvalidExceptionRule),
    }
}

fn parse_canonical_mcj1_object(
    raw: &[u8],
) -> Result<BTreeMap<String, JsonValue>, GovernanceVerifyError> {
    let Ok(text) = core::str::from_utf8(raw) else {
        return Err(GovernanceVerifyError::MalformedRecord);
    };
    let parsed = parse_mcj1(text).map_err(|_| GovernanceVerifyError::MalformedRecord)?;
    let canonical = parsed
        .to_canonical_string()
        .map_err(|_| GovernanceVerifyError::MalformedRecord)?;
    if canonical.as_bytes() != raw {
        return Err(GovernanceVerifyError::MalformedRecord);
    }
    match parsed {
        JsonValue::Object(map) => Ok(map),
        _ => Err(GovernanceVerifyError::MalformedRecord),
    }
}

fn get_string_field<'a>(
    map: &'a BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<&'a str, GovernanceVerifyError> {
    match map.get(key) {
        Some(JsonValue::String(s)) => Ok(s.as_str()),
        _ => Err(GovernanceVerifyError::MalformedRecord),
    }
}

fn get_epoch_field(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<u64, GovernanceVerifyError> {
    match map.get(key) {
        Some(JsonValue::Int(n)) => {
            u64::try_from(*n).map_err(|_| GovernanceVerifyError::MalformedRecord)
        }
        _ => Err(GovernanceVerifyError::MalformedRecord),
    }
}

/// Encode a canonical MCJ-1 `CryptoProfileSelection` governance record ready for signing in
/// [`SignatureDomain::TrustRootUpdate`].
///
/// # Errors
///
/// Returns [`GovernanceVerifyError::MalformedRecord`] if `profile_epoch` exceeds the MCJ-1
/// safe integer range (`2^53 - 1`).
pub fn encode_profile_selection_record(
    profile: CryptoProfile,
    profile_epoch: u64,
) -> Result<Vec<u8>, GovernanceVerifyError> {
    let epoch_i64 = epoch_to_mcj1_int(profile_epoch)?;
    let mut obj = BTreeMap::new();
    obj.insert(
        String::from("kind"),
        JsonValue::String(String::from(PROFILE_SELECTION_RECORD_KIND)),
    );
    obj.insert(
        String::from("profile"),
        JsonValue::String(String::from(profile.as_str())),
    );
    obj.insert(String::from("profile_epoch"), JsonValue::Int(epoch_i64));
    let canonical = JsonValue::Object(obj)
        .to_canonical_string()
        .map_err(|_| GovernanceVerifyError::MalformedRecord)?;
    Ok(canonical.into_bytes())
}

/// Encode a canonical MCJ-1 `ProfileException` governance record ready for signing in
/// [`SignatureDomain::TrustRootUpdate`].
///
/// Enforces all closed exception rules: only `hybrid-defense-in-depth` reduced suites (`mne2`
/// scoped to [`PayloadClass::Unprotected`], or `mns2` scoped to a [`SignatureDomain`]) may be
/// encoded.
///
/// # Errors
///
/// Returns [`GovernanceVerifyError::InvalidExceptionRule`] if `(profile, suite, scope)` violates
/// closed exception rules, or [`GovernanceVerifyError::MalformedRecord`] if `profile_epoch`
/// exceeds the MCJ-1 safe integer range.
pub fn encode_profile_exception_record(
    profile: CryptoProfile,
    profile_epoch: u64,
    suite: SuiteId,
    scope: ExceptionScope,
) -> Result<Vec<u8>, GovernanceVerifyError> {
    let (scope_kind, scope_value) = validate_exception_rule(profile, suite, scope)?;
    let epoch_i64 = epoch_to_mcj1_int(profile_epoch)?;
    let mut obj = BTreeMap::new();
    obj.insert(
        String::from("kind"),
        JsonValue::String(String::from(PROFILE_EXCEPTION_RECORD_KIND)),
    );
    obj.insert(
        String::from("profile"),
        JsonValue::String(String::from(profile.as_str())),
    );
    obj.insert(String::from("profile_epoch"), JsonValue::Int(epoch_i64));
    obj.insert(
        String::from("scope_kind"),
        JsonValue::String(String::from(scope_kind)),
    );
    obj.insert(
        String::from("scope_value"),
        JsonValue::String(String::from(scope_value)),
    );
    obj.insert(
        String::from("suite"),
        JsonValue::String(String::from(suite.as_str())),
    );
    let canonical = JsonValue::Object(obj)
        .to_canonical_string()
        .map_err(|_| GovernanceVerifyError::MalformedRecord)?;
    Ok(canonical.into_bytes())
}

/// Strictly AND-verify a signed `CryptoProfileSelection` envelope in
/// [`SignatureDomain::TrustRootUpdate`] against a configured [`GovernanceTrustRoot`] using a
/// sealed [`GovernanceSignatureVerifier`], and mint an unforgeable [`VerifiedProfileSelection`]
/// witness bound to the exact `(profile, profile_epoch)` and `trust_root.binding()`.
///
/// Enforces the closed [`governance_suite_admits_profile`] matrix in both directions:
/// `mns3` roots authenticate only `hybrid-defense-in-depth` records, while `cnsa2-*` roots
/// authenticate only `cnsa-2.0` records.
///
/// # Errors
///
/// Returns [`GovernanceVerifyError::Integrity`] if strict AND verification fails,
/// [`GovernanceVerifyError::MalformedRecord`] if the signed subject is not a valid canonical
/// MCJ-1 profile-selection record, or [`GovernanceVerifyError::GovernanceProfileMismatch`] if the
/// trust root's signature suite is not admitted for the record's target profile.
pub fn verify_profile_selection_envelope(
    envelope: &CoSignatureEnvelope,
    trust_root: &GovernanceTrustRoot,
    verifier: &dyn GovernanceSignatureVerifier,
) -> Result<VerifiedProfileSelection, GovernanceVerifyError> {
    let adapter = GovernanceVerifierAdapter(verifier);
    verify_cosignature_envelope_core(
        envelope,
        SignatureDomain::TrustRootUpdate,
        trust_root.governance_suite(),
        trust_root.trusted_keys(),
        &adapter,
    )
    .map_err(GovernanceVerifyError::Integrity)?;

    let map = parse_canonical_mcj1_object(&envelope.canonical_subject)?;
    if map.len() != 3 || get_string_field(&map, "kind")? != PROFILE_SELECTION_RECORD_KIND {
        return Err(GovernanceVerifyError::MalformedRecord);
    }
    let profile = CryptoProfile::parse(get_string_field(&map, "profile")?)
        .ok_or(GovernanceVerifyError::MalformedRecord)?;
    let profile_epoch = get_epoch_field(&map, "profile_epoch")?;

    if !governance_suite_admits_profile(trust_root.governance_suite(), profile) {
        return Err(GovernanceVerifyError::GovernanceProfileMismatch {
            governance_suite: trust_root.governance_suite(),
            target_profile: profile,
        });
    }

    Ok(VerifiedProfileSelection::from_verified(
        envelope.subject_sha512,
        profile,
        profile_epoch,
        trust_root.binding(),
    ))
}

/// Strictly AND-verify a signed `ProfileException` envelope in
/// [`SignatureDomain::TrustRootUpdate`] against a configured [`GovernanceTrustRoot`] using a
/// sealed [`GovernanceSignatureVerifier`], and mint an unforgeable [`VerifiedProfileException`]
/// witness bound to the exact `(profile, profile_epoch, suite, scope)` and `trust_root.binding()`.
///
/// Enforces [`governance_suite_admits_profile`] and closed exception rules (rejecting protected
/// payload classes, non-reduced suites, and cross-profile governance roots fail-closed).
///
/// # Errors
///
/// Returns [`GovernanceVerifyError::Integrity`] if strict AND verification fails,
/// [`GovernanceVerifyError::MalformedRecord`] if the signed subject is not a valid canonical
/// MCJ-1 exception record, [`GovernanceVerifyError::GovernanceProfileMismatch`] if the trust
/// root's signature suite is not admitted for the record's target profile, or
/// [`GovernanceVerifyError::InvalidExceptionRule`] if the exception violates closed exception
/// rules.
pub fn verify_profile_exception_envelope(
    envelope: &CoSignatureEnvelope,
    trust_root: &GovernanceTrustRoot,
    verifier: &dyn GovernanceSignatureVerifier,
) -> Result<VerifiedProfileException, GovernanceVerifyError> {
    let adapter = GovernanceVerifierAdapter(verifier);
    verify_cosignature_envelope_core(
        envelope,
        SignatureDomain::TrustRootUpdate,
        trust_root.governance_suite(),
        trust_root.trusted_keys(),
        &adapter,
    )
    .map_err(GovernanceVerifyError::Integrity)?;

    let map = parse_canonical_mcj1_object(&envelope.canonical_subject)?;
    if map.len() != 6 || get_string_field(&map, "kind")? != PROFILE_EXCEPTION_RECORD_KIND {
        return Err(GovernanceVerifyError::MalformedRecord);
    }
    let profile = CryptoProfile::parse(get_string_field(&map, "profile")?)
        .ok_or(GovernanceVerifyError::MalformedRecord)?;
    let profile_epoch = get_epoch_field(&map, "profile_epoch")?;
    let suite = SuiteId::parse(get_string_field(&map, "suite")?)
        .ok_or(GovernanceVerifyError::MalformedRecord)?;
    let scope_kind = get_string_field(&map, "scope_kind")?;
    let scope_value = get_string_field(&map, "scope_value")?;
    let scope = match scope_kind {
        "payload-class" => ExceptionScope::EnvelopePayloadClass(
            PayloadClass::parse(scope_value).ok_or(GovernanceVerifyError::MalformedRecord)?,
        ),
        "signature-domain" => ExceptionScope::SignatureDomain(
            SignatureDomain::parse(scope_value).ok_or(GovernanceVerifyError::MalformedRecord)?,
        ),
        _ => return Err(GovernanceVerifyError::MalformedRecord),
    };
    if !governance_suite_admits_profile(trust_root.governance_suite(), profile) {
        return Err(GovernanceVerifyError::GovernanceProfileMismatch {
            governance_suite: trust_root.governance_suite(),
            target_profile: profile,
        });
    }
    let _ = validate_exception_rule(profile, suite, scope)?;

    Ok(VerifiedProfileException::from_verified(
        envelope.subject_sha512,
        profile,
        profile_epoch,
        suite,
        scope,
        trust_root.binding(),
    ))
}

/// Evaluate closed cryptographic signature policy and then strictly AND-verify a
/// [`CoSignatureEnvelope`].
///
/// Enforces [`validate_signature_policy`] fail-closed **before** cryptographic component
/// verification, ensuring that unapproved reduced suites (such as `mns2` without a verified
/// [`VerifiedProfileException`]), rogue or unanchored governance trust roots, cross-profile suite
/// mismatches, disallowed CNSA 2.0 hash-hedged domains, missing non-genesis
/// [`VerifiedProfileSelection`] witnesses, and mismatched assurance labels are rejected before any
/// component verifier is invoked.
///
/// # Errors
///
/// Returns [`PolicyVerifyError::Policy`] if policy validation rejects the combination, or
/// [`PolicyVerifyError::Integrity`] if cryptographic AND verification fails.
#[expect(
    clippy::too_many_arguments,
    reason = "Explicit policy and verification parameters prevent implicit ambient trust defaults"
)]
pub fn verify_cosignature_envelope_with_policy(
    envelope: &CoSignatureEnvelope,
    profile: CryptoProfile,
    expected_domain: SignatureDomain,
    expected_suite: SignatureSuite,
    profile_epoch: u64,
    selection: Option<&VerifiedProfileSelection>,
    exception: Option<&VerifiedProfileException>,
    expected_trust_root: Option<&GovernanceTrustRootBinding>,
    observed_assurance_label: Option<AssuranceLabel>,
    trusted_keys: &[TrustedComponentKey],
    verifier: &dyn SignatureVerifier,
) -> Result<PolicyDecision, PolicyVerifyError> {
    let decision = validate_signature_policy(
        profile,
        expected_suite,
        expected_domain,
        profile_epoch,
        selection,
        exception,
        expected_trust_root,
        observed_assurance_label,
    )
    .map_err(PolicyVerifyError::Policy)?;

    verify_cosignature_envelope_core(
        envelope,
        expected_domain,
        expected_suite,
        trusted_keys,
        verifier,
    )
    .map_err(PolicyVerifyError::Integrity)?;

    Ok(decision)
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::vec;

    use crate::digest::{DigestError, try_sha512};

    use super::*;

    /// Deterministic SHA-512-based test verifier used purely to exercise AND-signature logic,
    /// preimage binding, and context separation without external cryptographic dependencies.
    struct DeterministicTestVerifier;

    impl DeterministicTestVerifier {
        fn expected_sig(
            algorithm: &str,
            public_key: &[u8],
            message: &[u8],
            context: Option<&[u8]>,
        ) -> Result<Vec<u8>, DigestError> {
            let mut buf = Vec::new();
            buf.extend_from_slice(algorithm.as_bytes());
            buf.push(0);
            buf.extend_from_slice(public_key);
            buf.push(0);
            if let Some(ctx) = context {
                buf.push(1);
                buf.extend_from_slice(ctx);
            } else {
                buf.push(0);
            }
            buf.push(0);
            buf.extend_from_slice(message);
            try_sha512(&buf).map(|digest| digest.as_bytes().to_vec())
        }
    }

    impl SignatureVerifier for DeterministicTestVerifier {
        fn verify_component(
            &self,
            algorithm: &str,
            public_key: &[u8],
            message: &[u8],
            context: Option<&[u8]>,
            signature: &[u8],
        ) -> bool {
            Self::expected_sig(algorithm, public_key, message, context)
                .is_ok_and(|expected| expected == signature)
        }
    }

    fn build_valid_envelope(
        domain: SignatureDomain,
        suite: SignatureSuite,
        subject: &[u8],
    ) -> Result<(CoSignatureEnvelope, Vec<TrustedComponentKey>), VerifyError> {
        let mut keys = Vec::new();
        let mut components = Vec::new();
        for (idx, &alg) in suite.component_algorithms().iter().enumerate() {
            let key_id = format!("key-{idx}-{alg}");
            let pub_key = format!("pk-{alg}-{idx}").into_bytes();
            let ctx = signature_context(domain, alg)?;
            let preimage = encode_signature_preimage(domain, suite, alg, subject)?;
            let sig = DeterministicTestVerifier::expected_sig(alg, &pub_key, &preimage, ctx)
                .map_err(|_| VerifyError::Integrity)?;
            keys.push(TrustedComponentKey {
                algorithm: String::from(alg),
                key_id: key_id.clone(),
                public_key: pub_key,
            });
            components.push(ComponentSignature {
                algorithm: String::from(alg),
                key_id,
                signature: sig,
            });
        }
        let env = CoSignatureEnvelope {
            domain,
            suite,
            subject_sha256: try_sha256(subject).map_err(|_| VerifyError::Integrity)?,
            subject_sha512: try_sha512(subject).map_err(|_| VerifyError::Integrity)?,
            canonical_subject: subject.to_vec(),
            components,
        };
        Ok((env, keys))
    }

    #[test]
    fn context_and_preimage_enforce_suite_membership_and_exact_lp_framing()
    -> Result<(), VerifyError> {
        assert_eq!(
            signature_context(SignatureDomain::Delivery, "ed25519")?,
            None
        );
        assert_eq!(
            signature_context(SignatureDomain::TrustRootUpdate, "ml-dsa-65")?,
            Some(b"munio/01/trust-root-update".as_slice())
        );
        assert_eq!(
            signature_context(SignatureDomain::Evidence, "ml-dsa-87")?,
            Some(b"munio/01/evidence".as_slice())
        );
        assert_eq!(
            signature_context(SignatureDomain::Evidence, "slh-dsa-sha2-192s")?,
            Some(b"munio/01/evidence".as_slice())
        );
        assert_eq!(
            signature_context(SignatureDomain::Evidence, "slh-dsa-sha2-256s")?,
            Some(b"munio/01/evidence".as_slice())
        );
        assert_eq!(
            signature_context(SignatureDomain::Delivery, "rsa-2048"),
            Err(VerifyError::Integrity)
        );

        assert_eq!(
            encode_signature_preimage(
                SignatureDomain::Delivery,
                SignatureSuite::Mns2Ed25519MlDsa65,
                "slh-dsa-sha2-192s",
                b"subject",
            ),
            Err(VerifyError::Integrity)
        );
        let p_a = encode_signature_preimage(
            SignatureDomain::Delivery,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            "ed25519",
            b"subject",
        )?;
        let p_b = encode_signature_preimage(
            SignatureDomain::Evidence,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            "ed25519",
            b"subject",
        )?;
        assert_ne!(p_a, p_b);
        assert_eq!(
            format!("{}", VerifyError::Integrity),
            "co-signature integrity verification failed"
        );
        let dyn_err: &dyn core::error::Error = &VerifyError::Integrity;
        assert!(dyn_err.source().is_none());
        Ok(())
    }

    #[test]
    fn and_verification_accepts_all_four_suites_and_rejects_every_tampering_class()
    -> Result<(), VerifyError> {
        let verifier = DeterministicTestVerifier;
        for suite in SignatureSuite::ALL {
            let (env, keys) = build_valid_envelope(
                SignatureDomain::TrustRootUpdate,
                suite,
                b"{\"action\":\"rotate\"}",
            )?;
            verify_cosignature_envelope_core(
                &env,
                SignatureDomain::TrustRootUpdate,
                suite,
                &keys,
                &verifier,
            )?;
        }

        let (base_env, base_keys) = build_valid_envelope(
            SignatureDomain::TrustRootUpdate,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            b"{\"plan\":\"p1\"}",
        )?;

        // 1. Domain mismatch.
        assert_eq!(
            verify_cosignature_envelope_core(
                &base_env,
                SignatureDomain::Delivery,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                &base_keys,
                &verifier,
            ),
            Err(VerifyError::Integrity)
        );

        // 2. Suite mismatch.
        assert_eq!(
            verify_cosignature_envelope_core(
                &base_env,
                SignatureDomain::TrustRootUpdate,
                SignatureSuite::Mns2Ed25519MlDsa65,
                &base_keys,
                &verifier,
            ),
            Err(VerifyError::Integrity)
        );

        // 3. SHA-256 subject digest tampering (even when SHA-512 matches).
        let mut bad_sha256 = base_env.clone();
        bad_sha256.subject_sha256 = Sha256Digest::from_bytes([0u8; 32]);
        assert_eq!(
            verify_cosignature_envelope_core(
                &bad_sha256,
                SignatureDomain::TrustRootUpdate,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                &base_keys,
                &verifier,
            ),
            Err(VerifyError::Integrity)
        );

        // 4. SHA-512 subject digest tampering (even when SHA-256 matches).
        let mut bad_sha512 = base_env.clone();
        bad_sha512.subject_sha512 = Sha512Digest::from_bytes([0u8; 64]);
        assert_eq!(
            verify_cosignature_envelope_core(
                &bad_sha512,
                SignatureDomain::TrustRootUpdate,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                &base_keys,
                &verifier,
            ),
            Err(VerifyError::Integrity)
        );

        // 5. Stripped component.
        let mut stripped = base_env.clone();
        stripped.components.pop();
        assert_eq!(
            verify_cosignature_envelope_core(
                &stripped,
                SignatureDomain::TrustRootUpdate,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                &base_keys,
                &verifier,
            ),
            Err(VerifyError::Integrity)
        );

        // 6. Reordered components.
        let mut reordered = base_env.clone();
        reordered.components.swap(0, 1);
        assert_eq!(
            verify_cosignature_envelope_core(
                &reordered,
                SignatureDomain::TrustRootUpdate,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                &base_keys,
                &verifier,
            ),
            Err(VerifyError::Integrity)
        );

        // 7. Key-ID mismatch, empty key-ID, empty public key, empty signature.
        let mut wrong_key_id = base_env.clone();
        wrong_key_id.components[1].key_id = String::from("substituted-key");
        assert_eq!(
            verify_cosignature_envelope_core(
                &wrong_key_id,
                SignatureDomain::TrustRootUpdate,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                &base_keys,
                &verifier,
            ),
            Err(VerifyError::Integrity)
        );
        let mut empty_key_id_env = base_env.clone();
        let mut empty_key_id_keys = base_keys.clone();
        empty_key_id_env.components[0].key_id = String::new();
        empty_key_id_keys[0].key_id = String::new();
        assert_eq!(
            verify_cosignature_envelope_core(
                &empty_key_id_env,
                SignatureDomain::TrustRootUpdate,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                &empty_key_id_keys,
                &verifier,
            ),
            Err(VerifyError::Integrity)
        );
        let mut empty_pk_keys = base_keys.clone();
        empty_pk_keys[0].public_key.clear();
        assert_eq!(
            verify_cosignature_envelope_core(
                &base_env,
                SignatureDomain::TrustRootUpdate,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                &empty_pk_keys,
                &verifier,
            ),
            Err(VerifyError::Integrity)
        );
        let mut empty_sig = base_env.clone();
        empty_sig.components[2].signature.clear();
        assert_eq!(
            verify_cosignature_envelope_core(
                &empty_sig,
                SignatureDomain::TrustRootUpdate,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                &base_keys,
                &verifier,
            ),
            Err(VerifyError::Integrity)
        );

        // 8. Single component bit flip in EVERY slot fails strict AND verification.
        for slot in 0..base_env.components.len() {
            let mut flipped = base_env.clone();
            flipped.components[slot].signature[0] ^= 0x01;
            assert_eq!(
                verify_cosignature_envelope_core(
                    &flipped,
                    SignatureDomain::TrustRootUpdate,
                    SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                    &base_keys,
                    &verifier,
                ),
                Err(VerifyError::Integrity)
            );
        }

        // 9. Reordered trusted keys refused.
        let mut reordered_keys = base_keys.clone();
        reordered_keys.swap(0, 1);
        assert_eq!(
            verify_cosignature_envelope_core(
                &base_env,
                SignatureDomain::TrustRootUpdate,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                &reordered_keys,
                &verifier,
            ),
            Err(VerifyError::Integrity)
        );

        // 10. Recomputing subject bytes invalidates envelope.
        let mut altered_subject = base_env.clone();
        altered_subject.canonical_subject = vec![b'{', b'}'];
        assert_eq!(
            verify_cosignature_envelope_core(
                &altered_subject,
                SignatureDomain::TrustRootUpdate,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                &base_keys,
                &verifier,
            ),
            Err(VerifyError::Integrity)
        );

        // 11. Structural guards (domain mismatch, suite mismatch, empty signature/key/key_id)
        // must fail closed independently of the underlying cryptographic verifier.
        struct AlwaysAcceptVerifier;
        impl SignatureVerifier for AlwaysAcceptVerifier {
            fn verify_component(
                &self,
                _algorithm: &str,
                _public_key: &[u8],
                _preimage: &[u8],
                _context: Option<&[u8]>,
                _signature: &[u8],
            ) -> bool {
                true
            }
        }
        let permissive = AlwaysAcceptVerifier;
        assert_eq!(
            verify_cosignature_envelope_core(
                &base_env,
                SignatureDomain::Evidence,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                &base_keys,
                &permissive,
            ),
            Err(VerifyError::Integrity)
        );
        assert_eq!(
            verify_cosignature_envelope_core(
                &base_env,
                SignatureDomain::TrustRootUpdate,
                SignatureSuite::Cnsa2MlDsa87,
                &base_keys,
                &permissive,
            ),
            Err(VerifyError::Integrity)
        );
        let mut empty_sig_only = base_env;
        empty_sig_only.components[2].signature.clear();
        assert_eq!(
            verify_cosignature_envelope_core(
                &empty_sig_only,
                SignatureDomain::TrustRootUpdate,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                &base_keys,
                &permissive,
            ),
            Err(VerifyError::Integrity)
        );
        Ok(())
    }

    fn build_trust_root_register(
        root_epoch: u64,
        suite: SignatureSuite,
        keys: Vec<TrustedComponentKey>,
    ) -> Result<GovernanceTrustRootRegister, GovernanceVerifyError> {
        GovernanceTrustRootRegister::from_configured_entries(vec![GovernanceTrustRootEntry {
            root_epoch,
            governance_suite: suite,
            trusted_keys: keys,
        }])
    }

    #[test]
    fn governance_trust_root_register_matrix_and_fail_closed_verifier()
    -> Result<(), GovernanceVerifyError> {
        // Exhaustive closed governance-suite/profile matrix check.
        for suite in SignatureSuite::ALL {
            for profile in CryptoProfile::ALL {
                let expected = matches!(
                    (suite, profile),
                    (
                        SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                        CryptoProfile::HybridDefenseInDepth,
                    ) | (
                        SignatureSuite::Cnsa2MlDsa87 | SignatureSuite::Cnsa2MlDsa87Slh256s,
                        CryptoProfile::Cnsa2_0,
                    )
                );
                assert_eq!(governance_suite_admits_profile(suite, profile), expected);
            }
        }

        // Empty register rejected.
        assert_eq!(
            GovernanceTrustRootRegister::from_configured_entries(Vec::new()),
            Err(GovernanceVerifyError::InvalidTrustRootRegister)
        );

        let (_, mns3_keys) = build_valid_envelope(
            SignatureDomain::TrustRootUpdate,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            b"{}",
        )
        .map_err(GovernanceVerifyError::Integrity)?;
        let (_, mns2_keys) = build_valid_envelope(
            SignatureDomain::TrustRootUpdate,
            SignatureSuite::Mns2Ed25519MlDsa65,
            b"{}",
        )
        .map_err(GovernanceVerifyError::Integrity)?;
        let (_, cnsa_keys) = build_valid_envelope(
            SignatureDomain::TrustRootUpdate,
            SignatureSuite::Cnsa2MlDsa87,
            b"{}",
        )
        .map_err(GovernanceVerifyError::Integrity)?;

        // Reduced suite `mns2` cannot configure a governance trust root.
        assert_eq!(
            build_trust_root_register(1, SignatureSuite::Mns2Ed25519MlDsa65, mns2_keys),
            Err(GovernanceVerifyError::DisallowedGovernanceSuite {
                suite: SignatureSuite::Mns2Ed25519MlDsa65,
            })
        );

        // Non-increasing epochs (duplicate or decreasing) fail closed.
        for bad_epochs in [(1, 1), (2, 1)] {
            assert_eq!(
                GovernanceTrustRootRegister::from_configured_entries(vec![
                    GovernanceTrustRootEntry {
                        root_epoch: bad_epochs.0,
                        governance_suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                        trusted_keys: mns3_keys.clone(),
                    },
                    GovernanceTrustRootEntry {
                        root_epoch: bad_epochs.1,
                        governance_suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                        trusted_keys: mns3_keys.clone(),
                    },
                ]),
                Err(GovernanceVerifyError::InvalidTrustRootRegister)
            );
        }

        // Reordered algorithms, empty key_id, duplicate key_id, and empty public_key fail closed.
        let mut reordered_keys = mns3_keys.clone();
        reordered_keys.swap(0, 1);
        assert_eq!(
            build_trust_root_register(1, SignatureSuite::Mns3Ed25519MlDsa65Slh192s, reordered_keys),
            Err(GovernanceVerifyError::InvalidTrustRootRegister)
        );
        let mut empty_id_keys = mns3_keys.clone();
        empty_id_keys[0].key_id.clear();
        assert_eq!(
            build_trust_root_register(1, SignatureSuite::Mns3Ed25519MlDsa65Slh192s, empty_id_keys),
            Err(GovernanceVerifyError::InvalidTrustRootRegister)
        );
        let mut dup_id_keys = mns3_keys.clone();
        dup_id_keys[1].key_id = dup_id_keys[0].key_id.clone();
        assert_eq!(
            build_trust_root_register(1, SignatureSuite::Mns3Ed25519MlDsa65Slh192s, dup_id_keys),
            Err(GovernanceVerifyError::InvalidTrustRootRegister)
        );
        let mut empty_pk_keys = mns3_keys.clone();
        empty_pk_keys[2].public_key.clear();
        assert_eq!(
            build_trust_root_register(1, SignatureSuite::Mns3Ed25519MlDsa65Slh192s, empty_pk_keys),
            Err(GovernanceVerifyError::InvalidTrustRootRegister)
        );

        // Multi-epoch register preserves historical and active roots with distinct bindings.
        let register = GovernanceTrustRootRegister::from_configured_entries(vec![
            GovernanceTrustRootEntry {
                root_epoch: 1,
                governance_suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                trusted_keys: mns3_keys.clone(),
            },
            GovernanceTrustRootEntry {
                root_epoch: 2,
                governance_suite: SignatureSuite::Cnsa2MlDsa87,
                trusted_keys: cnsa_keys,
            },
        ])?;
        assert_eq!(register.len(), 2);
        assert!(!register.is_empty());
        assert_eq!(register.active_root().root_epoch(), 2);
        assert_eq!(
            register.active_root().governance_suite(),
            SignatureSuite::Cnsa2MlDsa87
        );
        let r1 = register
            .resolve_epoch(1)
            .ok_or(GovernanceVerifyError::InvalidTrustRootRegister)?;
        let r2 = register
            .resolve_epoch(2)
            .ok_or(GovernanceVerifyError::InvalidTrustRootRegister)?;
        assert_eq!(r1.root_epoch(), 1);
        assert_eq!(r1.trusted_keys(), mns3_keys.as_slice());
        assert_eq!(r2, register.active_root());
        assert_ne!(r1.binding(), r2.binding());
        assert_ne!(r1.binding().keyset_digest(), r2.binding().keyset_digest());
        assert!(register.resolve_epoch(3).is_none());

        // Same keys at different root epochs produce distinct keyset digests.
        let same_keys_e2 =
            build_trust_root_register(2, SignatureSuite::Mns3Ed25519MlDsa65Slh192s, mns3_keys)?;
        assert_ne!(
            r1.binding().keyset_digest(),
            same_keys_e2.active_root().binding().keyset_digest()
        );

        // FailClosedGovernanceVerifier always fails closed on valid test envelopes.
        let sel_bytes = encode_profile_selection_record(CryptoProfile::HybridDefenseInDepth, 1)?;
        let (sel_env, sel_keys) = build_valid_envelope(
            SignatureDomain::TrustRootUpdate,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            &sel_bytes,
        )
        .map_err(GovernanceVerifyError::Integrity)?;
        let sel_reg =
            build_trust_root_register(1, SignatureSuite::Mns3Ed25519MlDsa65Slh192s, sel_keys)?;
        assert_eq!(
            verify_profile_selection_envelope(
                &sel_env,
                sel_reg.active_root(),
                &FailClosedGovernanceVerifier,
            ),
            Err(GovernanceVerifyError::Integrity(VerifyError::Integrity))
        );
        Ok(())
    }

    #[test]
    fn governance_witness_verification_enforces_signed_mcj1_and_closed_exception_rules()
    -> Result<(), GovernanceVerifyError> {
        let verifier = TestDeterministicGovernanceVerifier;

        // Valid signed CNSA 2.0 profile selection record under both admitted CNSA suites.
        let sel_cnsa_bytes = encode_profile_selection_record(CryptoProfile::Cnsa2_0, 1)?;
        for cnsa_suite in [
            SignatureSuite::Cnsa2MlDsa87,
            SignatureSuite::Cnsa2MlDsa87Slh256s,
        ] {
            let (sel_env, sel_keys) = build_valid_envelope(
                SignatureDomain::TrustRootUpdate,
                cnsa_suite,
                &sel_cnsa_bytes,
            )
            .map_err(GovernanceVerifyError::Integrity)?;
            let reg = build_trust_root_register(1, cnsa_suite, sel_keys)?;
            let sel_witness =
                verify_profile_selection_envelope(&sel_env, reg.active_root(), &verifier)?;
            assert_eq!(sel_witness.profile(), CryptoProfile::Cnsa2_0);
            assert_eq!(sel_witness.profile_epoch(), 1);
            assert_eq!(sel_witness.digest(), &sel_env.subject_sha512);
            assert_eq!(sel_witness.trust_root(), reg.active_root().binding());
        }

        // Valid signed Hybrid profile selection record under mns3.
        let sel_hybrid_bytes =
            encode_profile_selection_record(CryptoProfile::HybridDefenseInDepth, 2)?;
        let (sel_hybrid_env, sel_hybrid_keys) = build_valid_envelope(
            SignatureDomain::TrustRootUpdate,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            &sel_hybrid_bytes,
        )
        .map_err(GovernanceVerifyError::Integrity)?;
        let hybrid_reg = build_trust_root_register(
            1,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            sel_hybrid_keys,
        )?;
        let hybrid_witness = verify_profile_selection_envelope(
            &sel_hybrid_env,
            hybrid_reg.active_root(),
            &verifier,
        )?;
        assert_eq!(
            hybrid_witness.profile(),
            CryptoProfile::HybridDefenseInDepth
        );
        assert_eq!(hybrid_witness.profile_epoch(), 2);
        assert_eq!(
            hybrid_witness.trust_root(),
            hybrid_reg.active_root().binding()
        );

        // Cross-profile governance signing is rejected in BOTH directions:
        // 1. `cnsa-2.0` record signed under `mns3` root fails with GovernanceProfileMismatch.
        let (cross_cnsa_env, cross_cnsa_keys) = build_valid_envelope(
            SignatureDomain::TrustRootUpdate,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            &sel_cnsa_bytes,
        )
        .map_err(GovernanceVerifyError::Integrity)?;
        let cross_mns3_reg = build_trust_root_register(
            1,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            cross_cnsa_keys,
        )?;
        assert_eq!(
            verify_profile_selection_envelope(
                &cross_cnsa_env,
                cross_mns3_reg.active_root(),
                &verifier,
            ),
            Err(GovernanceVerifyError::GovernanceProfileMismatch {
                governance_suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                target_profile: CryptoProfile::Cnsa2_0,
            })
        );

        // 2. `hybrid-defense-in-depth` record signed under `cnsa2-*` root fails with GovernanceProfileMismatch.
        for cnsa_suite in [
            SignatureSuite::Cnsa2MlDsa87,
            SignatureSuite::Cnsa2MlDsa87Slh256s,
        ] {
            let (cross_hyb_env, cross_hyb_keys) = build_valid_envelope(
                SignatureDomain::TrustRootUpdate,
                cnsa_suite,
                &sel_hybrid_bytes,
            )
            .map_err(GovernanceVerifyError::Integrity)?;
            let cross_cnsa_reg = build_trust_root_register(1, cnsa_suite, cross_hyb_keys)?;
            assert_eq!(
                verify_profile_selection_envelope(
                    &cross_hyb_env,
                    cross_cnsa_reg.active_root(),
                    &verifier,
                ),
                Err(GovernanceVerifyError::GovernanceProfileMismatch {
                    governance_suite: cnsa_suite,
                    target_profile: CryptoProfile::HybridDefenseInDepth,
                })
            );
        }

        // Epoch overflow beyond MCJ-1 safe 53-bit integer range fails closed.
        assert_eq!(
            encode_profile_selection_record(CryptoProfile::Cnsa2_0, u64::MAX),
            Err(GovernanceVerifyError::MalformedRecord)
        );
        assert_eq!(
            encode_profile_selection_record(
                CryptoProfile::Cnsa2_0,
                u64::try_from(MCJ1_MAX_SAFE_INT).unwrap_or(0) + 1
            ),
            Err(GovernanceVerifyError::MalformedRecord)
        );

        // Tampered signature fails with Integrity.
        let mut bad_sel_env = sel_hybrid_env.clone();
        bad_sel_env.components[0].signature[0] ^= 0x01;
        assert_eq!(
            verify_profile_selection_envelope(&bad_sel_env, hybrid_reg.active_root(), &verifier),
            Err(GovernanceVerifyError::Integrity(VerifyError::Integrity))
        );

        // Non-canonical MCJ-1, extra field, wrong kind, bad UTF-8, negative epoch, non-object
        // all fail with MalformedRecord.
        let malformed_subjects: [&[u8]; 8] = [
            b"\xff\xfe",
            b"[]",
            b"{\"kind\":\"munio.crypto.profile-selection.v1\", \"profile\":\"cnsa-2.0\",\"profile_epoch\":1}",
            b"{\"extra\":1,\"kind\":\"munio.crypto.profile-selection.v1\",\"profile\":\"cnsa-2.0\",\"profile_epoch\":1}",
            b"{\"kind\":\"wrong\",\"profile\":\"cnsa-2.0\",\"profile_epoch\":1}",
            b"{\"kind\":\"munio.crypto.profile-selection.v1\",\"profile\":\"unknown\",\"profile_epoch\":1}",
            b"{\"kind\":\"munio.crypto.profile-selection.v1\",\"profile\":\"cnsa-2.0\",\"profile_epoch\":-1}",
            b"{\"kind\":\"munio.crypto.profile-selection.v1\",\"profile\":123,\"profile_epoch\":1}",
        ];
        for bad_subject in malformed_subjects {
            let (env, keys) = build_valid_envelope(
                SignatureDomain::TrustRootUpdate,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                bad_subject,
            )
            .map_err(GovernanceVerifyError::Integrity)?;
            let reg =
                build_trust_root_register(1, SignatureSuite::Mns3Ed25519MlDsa65Slh192s, keys)?;
            assert_eq!(
                verify_profile_selection_envelope(&env, reg.active_root(), &verifier),
                Err(GovernanceVerifyError::MalformedRecord)
            );
        }

        // Valid signed profile exception records for both mne2 and mns2.
        let exc_mne2_bytes = encode_profile_exception_record(
            CryptoProfile::HybridDefenseInDepth,
            0,
            SuiteId::Mne2X25519MlKem768,
            ExceptionScope::EnvelopePayloadClass(PayloadClass::Unprotected),
        )?;
        let (exc_mne2_env, exc_mne2_keys) = build_valid_envelope(
            SignatureDomain::TrustRootUpdate,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            &exc_mne2_bytes,
        )
        .map_err(GovernanceVerifyError::Integrity)?;
        let exc_mne2_reg =
            build_trust_root_register(1, SignatureSuite::Mns3Ed25519MlDsa65Slh192s, exc_mne2_keys)?;
        let exc_mne2 = verify_profile_exception_envelope(
            &exc_mne2_env,
            exc_mne2_reg.active_root(),
            &verifier,
        )?;
        assert_eq!(exc_mne2.profile(), CryptoProfile::HybridDefenseInDepth);
        assert_eq!(exc_mne2.profile_epoch(), 0);
        assert_eq!(exc_mne2.suite(), SuiteId::Mne2X25519MlKem768);
        assert_eq!(
            exc_mne2.scope(),
            ExceptionScope::EnvelopePayloadClass(PayloadClass::Unprotected)
        );
        assert_eq!(exc_mne2.trust_root(), exc_mne2_reg.active_root().binding());

        let exc_mns2_bytes = encode_profile_exception_record(
            CryptoProfile::HybridDefenseInDepth,
            0,
            SuiteId::Mns2Ed25519MlDsa65,
            ExceptionScope::SignatureDomain(SignatureDomain::Delivery),
        )?;
        let (exc_mns2_env, exc_mns2_keys) = build_valid_envelope(
            SignatureDomain::TrustRootUpdate,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            &exc_mns2_bytes,
        )
        .map_err(GovernanceVerifyError::Integrity)?;
        let exc_mns2_reg =
            build_trust_root_register(1, SignatureSuite::Mns3Ed25519MlDsa65Slh192s, exc_mns2_keys)?;
        let exc_mns2 = verify_profile_exception_envelope(
            &exc_mns2_env,
            exc_mns2_reg.active_root(),
            &verifier,
        )?;
        assert_eq!(exc_mns2.suite(), SuiteId::Mns2Ed25519MlDsa65);
        assert_eq!(
            exc_mns2.scope(),
            ExceptionScope::SignatureDomain(SignatureDomain::Delivery)
        );

        // Cross-profile exception signed under CNSA root fails closed with GovernanceProfileMismatch.
        let (cross_exc_env, cross_exc_keys) = build_valid_envelope(
            SignatureDomain::TrustRootUpdate,
            SignatureSuite::Cnsa2MlDsa87,
            &exc_mns2_bytes,
        )
        .map_err(GovernanceVerifyError::Integrity)?;
        let cross_exc_reg =
            build_trust_root_register(1, SignatureSuite::Cnsa2MlDsa87, cross_exc_keys)?;
        assert_eq!(
            verify_profile_exception_envelope(
                &cross_exc_env,
                cross_exc_reg.active_root(),
                &verifier,
            ),
            Err(GovernanceVerifyError::GovernanceProfileMismatch {
                governance_suite: SignatureSuite::Cnsa2MlDsa87,
                target_profile: CryptoProfile::HybridDefenseInDepth,
            })
        );

        // Encoding invalid exceptions fails closed.
        assert_eq!(
            encode_profile_exception_record(
                CryptoProfile::HybridDefenseInDepth,
                0,
                SuiteId::Mne2X25519MlKem768,
                ExceptionScope::EnvelopePayloadClass(PayloadClass::EscrowSecret),
            ),
            Err(GovernanceVerifyError::InvalidExceptionRule)
        );
        assert_eq!(
            encode_profile_exception_record(
                CryptoProfile::Cnsa2_0,
                0,
                SuiteId::Mne2X25519MlKem768,
                ExceptionScope::EnvelopePayloadClass(PayloadClass::Unprotected),
            ),
            Err(GovernanceVerifyError::InvalidExceptionRule)
        );
        assert_eq!(
            encode_profile_exception_record(
                CryptoProfile::HybridDefenseInDepth,
                0,
                SuiteId::Mne3X25519MlKem768Hqc3,
                ExceptionScope::EnvelopePayloadClass(PayloadClass::Unprotected),
            ),
            Err(GovernanceVerifyError::InvalidExceptionRule)
        );
        assert_eq!(
            encode_profile_exception_record(
                CryptoProfile::HybridDefenseInDepth,
                0,
                SuiteId::Mne2X25519MlKem768,
                ExceptionScope::SignatureDomain(SignatureDomain::Delivery),
            ),
            Err(GovernanceVerifyError::InvalidExceptionRule)
        );

        // Signed exception targeting a protected payload class is rejected even when properly signed.
        let protected_exc_subject = br#"{"kind":"munio.crypto.profile-exception.v1","profile":"hybrid-defense-in-depth","profile_epoch":0,"scope_kind":"payload-class","scope_value":"backup","suite":"mne2-x25519-mlkem768-01"}"#;
        let (prot_env, prot_keys) = build_valid_envelope(
            SignatureDomain::TrustRootUpdate,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            protected_exc_subject,
        )
        .map_err(GovernanceVerifyError::Integrity)?;
        let prot_reg =
            build_trust_root_register(1, SignatureSuite::Mns3Ed25519MlDsa65Slh192s, prot_keys)?;
        assert_eq!(
            verify_profile_exception_envelope(&prot_env, prot_reg.active_root(), &verifier),
            Err(GovernanceVerifyError::InvalidExceptionRule)
        );

        // Malformed exception subjects fail with MalformedRecord.
        let malformed_exc_subjects: [&[u8]; 5] = [
            br#"{"kind":"wrong","profile":"hybrid-defense-in-depth","profile_epoch":0,"scope_kind":"payload-class","scope_value":"unprotected","suite":"mne2-x25519-mlkem768-01"}"#,
            br#"{"kind":"munio.crypto.profile-exception.v1","profile":"hybrid-defense-in-depth","profile_epoch":0,"scope_kind":"unknown","scope_value":"unprotected","suite":"mne2-x25519-mlkem768-01"}"#,
            br#"{"kind":"munio.crypto.profile-exception.v1","profile":"hybrid-defense-in-depth","profile_epoch":0,"scope_kind":"payload-class","scope_value":"nope","suite":"mne2-x25519-mlkem768-01"}"#,
            br#"{"kind":"munio.crypto.profile-exception.v1","profile":"hybrid-defense-in-depth","profile_epoch":0,"scope_kind":"signature-domain","scope_value":"nope","suite":"mns2-ed25519-mldsa65-01"}"#,
            br#"{"kind":"munio.crypto.profile-exception.v1","profile":"hybrid-defense-in-depth","profile_epoch":0,"scope_kind":"payload-class","scope_value":"unprotected","suite":"nope"}"#,
        ];
        for bad_subject in malformed_exc_subjects {
            let (env, keys) = build_valid_envelope(
                SignatureDomain::TrustRootUpdate,
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                bad_subject,
            )
            .map_err(GovernanceVerifyError::Integrity)?;
            let reg =
                build_trust_root_register(1, SignatureSuite::Mns3Ed25519MlDsa65Slh192s, keys)?;
            assert_eq!(
                verify_profile_exception_envelope(&env, reg.active_root(), &verifier),
                Err(GovernanceVerifyError::MalformedRecord)
            );
        }

        // Error formatting and source chaining.
        for err in [
            GovernanceVerifyError::DisallowedGovernanceSuite {
                suite: SignatureSuite::Mns2Ed25519MlDsa65,
            },
            GovernanceVerifyError::InvalidTrustRootRegister,
            GovernanceVerifyError::GovernanceProfileMismatch {
                governance_suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                target_profile: CryptoProfile::Cnsa2_0,
            },
            GovernanceVerifyError::Integrity(VerifyError::Integrity),
            GovernanceVerifyError::MalformedRecord,
            GovernanceVerifyError::InvalidExceptionRule,
        ] {
            assert!(!format!("{err}").is_empty());
            let dyn_err: &dyn core::error::Error = &err;
            assert_eq!(
                dyn_err.source().is_some(),
                matches!(err, GovernanceVerifyError::Integrity(_))
            );
        }
        Ok(())
    }

    #[test]
    fn policy_bound_verification_enforces_signature_policy_before_crypto_check()
    -> Result<(), GovernanceVerifyError> {
        struct CountingVerifier {
            calls: core::cell::Cell<usize>,
        }
        impl SignatureVerifier for CountingVerifier {
            fn verify_component(
                &self,
                algorithm: &str,
                public_key: &[u8],
                message: &[u8],
                context: Option<&[u8]>,
                signature: &[u8],
            ) -> bool {
                self.calls.set(self.calls.get() + 1);
                DeterministicTestVerifier::expected_sig(algorithm, public_key, message, context)
                    .is_ok_and(|expected| expected == signature)
            }
        }

        let sel_bytes = encode_profile_selection_record(CryptoProfile::Cnsa2_0, 1)?;
        let (sel_env, sel_keys) = build_valid_envelope(
            SignatureDomain::TrustRootUpdate,
            SignatureSuite::Cnsa2MlDsa87,
            &sel_bytes,
        )
        .map_err(GovernanceVerifyError::Integrity)?;
        let cnsa_root_reg = build_trust_root_register(1, SignatureSuite::Cnsa2MlDsa87, sel_keys)?;
        let cnsa_root_binding = cnsa_root_reg.active_root().binding();
        let selection = verify_profile_selection_envelope(
            &sel_env,
            cnsa_root_reg.active_root(),
            &TestDeterministicGovernanceVerifier,
        )?;

        let exc_bytes = encode_profile_exception_record(
            CryptoProfile::HybridDefenseInDepth,
            0,
            SuiteId::Mns2Ed25519MlDsa65,
            ExceptionScope::SignatureDomain(SignatureDomain::Delivery),
        )?;
        let (exc_env, exc_keys) = build_valid_envelope(
            SignatureDomain::TrustRootUpdate,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            &exc_bytes,
        )
        .map_err(GovernanceVerifyError::Integrity)?;
        let hybrid_root_reg =
            build_trust_root_register(1, SignatureSuite::Mns3Ed25519MlDsa65Slh192s, exc_keys)?;
        let hybrid_root_binding = hybrid_root_reg.active_root().binding();
        let exception = verify_profile_exception_envelope(
            &exc_env,
            hybrid_root_reg.active_root(),
            &TestDeterministicGovernanceVerifier,
        )?;

        // Reduced suite `mns2` without verified exception fails closed at policy gate before
        // invoking the component verifier, even when the envelope signatures are valid.
        let (mns2_env, mns2_keys) = build_valid_envelope(
            SignatureDomain::Delivery,
            SignatureSuite::Mns2Ed25519MlDsa65,
            b"{\"bundle\":\"b1\"}",
        )
        .map_err(GovernanceVerifyError::Integrity)?;
        let counter = CountingVerifier {
            calls: core::cell::Cell::new(0),
        };
        let err = verify_cosignature_envelope_with_policy(
            &mns2_env,
            CryptoProfile::HybridDefenseInDepth,
            SignatureDomain::Delivery,
            SignatureSuite::Mns2Ed25519MlDsa65,
            0,
            None,
            None,
            Some(&hybrid_root_binding),
            None,
            &mns2_keys,
            &counter,
        );
        assert_eq!(
            err,
            Err(PolicyVerifyError::Policy(
                CryptoPolicyError::ExceptionRequiredForReducedSuite {
                    suite: SignatureSuite::Mns2Ed25519MlDsa65.as_suite_id(),
                }
            ))
        );
        assert_eq!(counter.calls.get(), 0);
        if let Err(policy_err) = err {
            assert!(format!("{policy_err}").contains("co-signature policy refusal"));
            let dyn_err: &dyn core::error::Error = &policy_err;
            assert!(dyn_err.source().is_some());
        }

        // Rogue trust-root binding fails closed before invoking the component verifier.
        assert_eq!(
            verify_cosignature_envelope_with_policy(
                &mns2_env,
                CryptoProfile::HybridDefenseInDepth,
                SignatureDomain::Delivery,
                SignatureSuite::Mns2Ed25519MlDsa65,
                0,
                None,
                Some(&exception),
                Some(&cnsa_root_binding),
                Some(AssuranceLabel::ReducedDiversity),
                &mns2_keys,
                &counter,
            ),
            Err(PolicyVerifyError::Policy(
                CryptoPolicyError::TrustRootBindingMismatch
            ))
        );
        assert_eq!(counter.calls.get(), 0);

        // Providing a cryptographically verified exception witness anchored to the configured
        // trust root admits `mns2` and executes strict AND verification.
        let decision = verify_cosignature_envelope_with_policy(
            &mns2_env,
            CryptoProfile::HybridDefenseInDepth,
            SignatureDomain::Delivery,
            SignatureSuite::Mns2Ed25519MlDsa65,
            0,
            None,
            Some(&exception),
            Some(&hybrid_root_binding),
            Some(AssuranceLabel::ReducedDiversity),
            &mns2_keys,
            &counter,
        );
        assert_eq!(
            decision,
            Ok(PolicyDecision {
                profile: CryptoProfile::HybridDefenseInDepth,
                suite: SignatureSuite::Mns2Ed25519MlDsa65.as_suite_id(),
                assurance_label: AssuranceLabel::ReducedDiversity,
                crypto_reduced_family_diversity: false,
            })
        );
        assert_eq!(counter.calls.get(), 2);

        // Full-diversity `mns3` passes with valid policy and rejects tampered signatures with
        // PolicyVerifyError::Integrity.
        let (mns3_env, mns3_keys) = build_valid_envelope(
            SignatureDomain::TrustRootUpdate,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            b"{\"root\":1}",
        )
        .map_err(GovernanceVerifyError::Integrity)?;
        let mns3_decision = verify_cosignature_envelope_with_policy(
            &mns3_env,
            CryptoProfile::HybridDefenseInDepth,
            SignatureDomain::TrustRootUpdate,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            0,
            None,
            None,
            None,
            Some(AssuranceLabel::FullDiversity),
            &mns3_keys,
            &DeterministicTestVerifier,
        );
        assert_eq!(
            mns3_decision,
            Ok(PolicyDecision {
                profile: CryptoProfile::HybridDefenseInDepth,
                suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s.as_suite_id(),
                assurance_label: AssuranceLabel::FullDiversity,
                crypto_reduced_family_diversity: false,
            })
        );

        let mut tampered_mns3 = mns3_env;
        tampered_mns3.components[0].signature[0] ^= 0xFF;
        let integrity_err = verify_cosignature_envelope_with_policy(
            &tampered_mns3,
            CryptoProfile::HybridDefenseInDepth,
            SignatureDomain::TrustRootUpdate,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            0,
            None,
            None,
            None,
            None,
            &mns3_keys,
            &DeterministicTestVerifier,
        );
        assert_eq!(
            integrity_err,
            Err(PolicyVerifyError::Integrity(VerifyError::Integrity))
        );
        if let Err(err) = integrity_err {
            assert_eq!(
                format!("{err}"),
                "co-signature integrity verification failed"
            );
            let dyn_err: &dyn core::error::Error = &err;
            assert!(dyn_err.source().is_some());
        }

        // CNSA 2.0 hash-hedged suite in disallowed domain is refused by policy, while `cnsa2-mldsa87`
        // in a long-lived governance domain surfaces `crypto_reduced_family_diversity = true`.
        let (cnsa_hedged, cnsa_hedged_keys) = build_valid_envelope(
            SignatureDomain::Delivery,
            SignatureSuite::Cnsa2MlDsa87Slh256s,
            b"{\"delivery\":1}",
        )
        .map_err(GovernanceVerifyError::Integrity)?;
        assert_eq!(
            verify_cosignature_envelope_with_policy(
                &cnsa_hedged,
                CryptoProfile::Cnsa2_0,
                SignatureDomain::Delivery,
                SignatureSuite::Cnsa2MlDsa87Slh256s,
                1,
                Some(&selection),
                None,
                Some(&cnsa_root_binding),
                None,
                &cnsa_hedged_keys,
                &DeterministicTestVerifier,
            ),
            Err(PolicyVerifyError::Policy(
                CryptoPolicyError::CnsaHashHedgedDomainNotAdmitted {
                    domain: SignatureDomain::Delivery,
                }
            ))
        );

        let (cnsa_gov, cnsa_gov_keys) = build_valid_envelope(
            SignatureDomain::TrustRootUpdate,
            SignatureSuite::Cnsa2MlDsa87,
            b"{\"gov\":1}",
        )
        .map_err(GovernanceVerifyError::Integrity)?;
        assert_eq!(
            verify_cosignature_envelope_with_policy(
                &cnsa_gov,
                CryptoProfile::Cnsa2_0,
                SignatureDomain::TrustRootUpdate,
                SignatureSuite::Cnsa2MlDsa87,
                1,
                Some(&selection),
                None,
                Some(&cnsa_root_binding),
                Some(AssuranceLabel::CnsaSingleFamily),
                &cnsa_gov_keys,
                &DeterministicTestVerifier,
            ),
            Ok(PolicyDecision {
                profile: CryptoProfile::Cnsa2_0,
                suite: SignatureSuite::Cnsa2MlDsa87.as_suite_id(),
                assurance_label: AssuranceLabel::CnsaSingleFamily,
                crypto_reduced_family_diversity: true,
            })
        );

        // Exact MCJ-1 safe integer boundary for governance epochs: 2^53 - 1 accepted, +1/+2/MAX
        // rejected, and negative integers in signed JSON fail closed.
        let max_safe_epoch =
            u64::try_from(MCJ1_MAX_SAFE_INT).map_err(|_| GovernanceVerifyError::MalformedRecord)?;
        let max_epoch_bytes =
            encode_profile_selection_record(CryptoProfile::Cnsa2_0, max_safe_epoch)?;
        let (max_epoch_env, max_epoch_keys) = build_valid_envelope(
            SignatureDomain::TrustRootUpdate,
            SignatureSuite::Cnsa2MlDsa87,
            &max_epoch_bytes,
        )
        .map_err(GovernanceVerifyError::Integrity)?;
        let max_epoch_reg =
            build_trust_root_register(1, SignatureSuite::Cnsa2MlDsa87, max_epoch_keys)?;
        let max_verified = verify_profile_selection_envelope(
            &max_epoch_env,
            max_epoch_reg.active_root(),
            &TestDeterministicGovernanceVerifier,
        )?;
        assert_eq!(max_verified.profile_epoch(), max_safe_epoch);
        assert_eq!(
            encode_profile_selection_record(CryptoProfile::Cnsa2_0, max_safe_epoch + 1),
            Err(GovernanceVerifyError::MalformedRecord)
        );
        assert_eq!(
            encode_profile_selection_record(CryptoProfile::Cnsa2_0, max_safe_epoch + 2),
            Err(GovernanceVerifyError::MalformedRecord)
        );
        assert_eq!(
            encode_profile_selection_record(CryptoProfile::Cnsa2_0, u64::MAX),
            Err(GovernanceVerifyError::MalformedRecord)
        );

        let neg_epoch_bytes = br#"{"kind":"munio.crypto.profile-selection.v1","profile":"cnsa-2.0","profile_epoch":-1}"#;
        let (neg_epoch_env, neg_epoch_keys) = build_valid_envelope(
            SignatureDomain::TrustRootUpdate,
            SignatureSuite::Cnsa2MlDsa87,
            neg_epoch_bytes,
        )
        .map_err(GovernanceVerifyError::Integrity)?;
        let neg_epoch_reg =
            build_trust_root_register(1, SignatureSuite::Cnsa2MlDsa87, neg_epoch_keys)?;
        assert_eq!(
            verify_profile_selection_envelope(
                &neg_epoch_env,
                neg_epoch_reg.active_root(),
                &TestDeterministicGovernanceVerifier,
            ),
            Err(GovernanceVerifyError::MalformedRecord)
        );

        // Full matrix with verified governance witnesses:
        // 1. Every (SignatureSuite, SignatureDomain) pair enforces exact policy + AND verification.
        // 2. Every protected PayloadClass refuses mne2 (even with a verified exception) and cnsa2
        //    (even with a verified CNSA selection).
        let (hybrid_sel_env, hybrid_sel_keys) = build_valid_envelope(
            SignatureDomain::TrustRootUpdate,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            &encode_profile_selection_record(CryptoProfile::HybridDefenseInDepth, 1)?,
        )
        .map_err(GovernanceVerifyError::Integrity)?;
        let hybrid_reg = build_trust_root_register(
            1,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            hybrid_sel_keys,
        )?;
        let hybrid_binding = hybrid_reg.active_root().binding();
        let hybrid_selection = verify_profile_selection_envelope(
            &hybrid_sel_env,
            hybrid_reg.active_root(),
            &TestDeterministicGovernanceVerifier,
        )?;

        let (mne2_exc_env, mne2_exc_keys) = build_valid_envelope(
            SignatureDomain::TrustRootUpdate,
            SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
            &encode_profile_exception_record(
                CryptoProfile::HybridDefenseInDepth,
                1,
                SuiteId::Mne2X25519MlKem768,
                ExceptionScope::EnvelopePayloadClass(PayloadClass::Unprotected),
            )?,
        )
        .map_err(GovernanceVerifyError::Integrity)?;
        let mne2_exc_reg =
            build_trust_root_register(1, SignatureSuite::Mns3Ed25519MlDsa65Slh192s, mne2_exc_keys)?;
        let mne2_exc_binding = mne2_exc_reg.active_root().binding();
        let mne2_exception = verify_profile_exception_envelope(
            &mne2_exc_env,
            mne2_exc_reg.active_root(),
            &TestDeterministicGovernanceVerifier,
        )?;
        assert_eq!(
            crate::registry::validate_envelope_policy(
                CryptoProfile::HybridDefenseInDepth,
                crate::registry::EnvelopeSuite::Mne2X25519MlKem768,
                PayloadClass::Unprotected,
                1,
                Some(&hybrid_selection),
                Some(&mne2_exception),
                Some(&hybrid_binding),
                Some(AssuranceLabel::ReducedDiversity),
                true,
            )
            .is_ok(),
            hybrid_binding == mne2_exc_binding
        );
        for protected_class in [
            PayloadClass::EscrowSecret,
            PayloadClass::SealedResourceValue,
            PayloadClass::BundleAtRest,
            PayloadClass::Backup,
            PayloadClass::EvidenceWithPii,
            PayloadClass::PlanWithSealedRefs,
        ] {
            assert_eq!(
                crate::registry::validate_envelope_policy(
                    CryptoProfile::HybridDefenseInDepth,
                    crate::registry::EnvelopeSuite::Mne2X25519MlKem768,
                    protected_class,
                    1,
                    Some(&hybrid_selection),
                    Some(&mne2_exception),
                    Some(&hybrid_binding),
                    Some(AssuranceLabel::ReducedDiversity),
                    false,
                ),
                Err(CryptoPolicyError::ProtectedClassRequiresMne3 {
                    payload_class: protected_class,
                    suite: crate::registry::EnvelopeSuite::Mne2X25519MlKem768,
                })
            );
            assert_eq!(
                crate::registry::validate_envelope_policy(
                    CryptoProfile::Cnsa2_0,
                    crate::registry::EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                    protected_class,
                    1,
                    Some(&selection),
                    None,
                    Some(&cnsa_root_binding),
                    Some(AssuranceLabel::CnsaSingleFamily),
                    false,
                ),
                Err(CryptoPolicyError::ProtectedClassRequiresMne3 {
                    payload_class: protected_class,
                    suite: crate::registry::EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                })
            );
        }

        for suite in SignatureSuite::ALL {
            for domain in SignatureDomain::ALL {
                let (env, keys) = build_valid_envelope(domain, suite, b"{\"v\":1}")
                    .map_err(GovernanceVerifyError::Integrity)?;
                let mns2_exc = if suite == SignatureSuite::Mns2Ed25519MlDsa65 {
                    let (exc_env, exc_keys) = build_valid_envelope(
                        SignatureDomain::TrustRootUpdate,
                        SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                        &encode_profile_exception_record(
                            CryptoProfile::HybridDefenseInDepth,
                            0,
                            SuiteId::Mns2Ed25519MlDsa65,
                            ExceptionScope::SignatureDomain(domain),
                        )?,
                    )
                    .map_err(GovernanceVerifyError::Integrity)?;
                    let exc_reg = build_trust_root_register(
                        1,
                        SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                        exc_keys,
                    )?;
                    let binding = exc_reg.active_root().binding();
                    let verified = verify_profile_exception_envelope(
                        &exc_env,
                        exc_reg.active_root(),
                        &TestDeterministicGovernanceVerifier,
                    )?;
                    Some((verified, binding))
                } else {
                    None
                };

                let (profile, epoch, sel_opt, exc_opt, root_opt, label) = match suite {
                    SignatureSuite::Mns3Ed25519MlDsa65Slh192s => (
                        CryptoProfile::HybridDefenseInDepth,
                        0,
                        None,
                        None,
                        None,
                        AssuranceLabel::FullDiversity,
                    ),
                    SignatureSuite::Mns2Ed25519MlDsa65 => (
                        CryptoProfile::HybridDefenseInDepth,
                        0,
                        None,
                        mns2_exc.as_ref().map(|(v, _)| v),
                        mns2_exc.as_ref().map(|(_, b)| b),
                        AssuranceLabel::ReducedDiversity,
                    ),
                    SignatureSuite::Cnsa2MlDsa87 => (
                        CryptoProfile::Cnsa2_0,
                        1,
                        Some(&selection),
                        None,
                        Some(&cnsa_root_binding),
                        AssuranceLabel::CnsaSingleFamily,
                    ),
                    SignatureSuite::Cnsa2MlDsa87Slh256s => (
                        CryptoProfile::Cnsa2_0,
                        1,
                        Some(&selection),
                        None,
                        Some(&cnsa_root_binding),
                        AssuranceLabel::CnsaHashHedged,
                    ),
                };

                let decision = verify_cosignature_envelope_with_policy(
                    &env,
                    profile,
                    domain,
                    suite,
                    epoch,
                    sel_opt,
                    exc_opt,
                    root_opt,
                    Some(label),
                    &keys,
                    &DeterministicTestVerifier,
                );
                if suite == SignatureSuite::Cnsa2MlDsa87Slh256s && !domain.admits_cnsa_hash_hedged()
                {
                    assert_eq!(
                        decision,
                        Err(PolicyVerifyError::Policy(
                            CryptoPolicyError::CnsaHashHedgedDomainNotAdmitted { domain }
                        ))
                    );
                } else {
                    assert!(decision.is_ok());
                }
            }
        }
        Ok(())
    }
}

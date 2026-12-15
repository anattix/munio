//! Protected-payload sealing boundary and fail-closed production HQC stop gate.
//!
//! This module is the **sole** workspace call site of `AssertedCustodySeal::ASSERTED_SEAL` and
//! `Sealed::seal_with_assertion`. Every protected payload class strictly requires
//! `mne3-x25519-mlkem768-hqc3-r20261012-01` with zero exception waiver or downgrade fallback; in
//! production builds [`ProductionHqcStopGate`] fails closed with
//! [`StopGateLimitation::ProtectedClassHqc`] (`LIM-PROTECTED-CLASS-HQC`,
//! `crypto_profile_unavailable`, exit code `8`) and never constructs a [`Sealed`] carrier.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use munio_contracts::digest::Sha512Digest;
use munio_contracts::envelope_frame::{check_component_order, read_lp_at, write_lp};
use munio_contracts::ids::{MunioExitCode, TenantId};
use munio_contracts::protection::{
    AssertedCustodySeal, EncryptedEnvelopeRef, MNE3_SUITE_ID, PayloadClass, ProtectedClass,
    ProtectionError, Sealed,
};
use munio_crypto::registry::{
    AssuranceLabel, CRYPTO_PROFILE_UNAVAILABLE_CODE, CryptoPolicyError, CryptoProfile,
    EnvelopeSuite, GovernanceTrustRootBinding, SignatureDomain, SignatureSuite, StopGateLimitation,
    SuiteAvailability, VerifiedProfileException, VerifiedProfileSelection,
    validate_envelope_policy,
};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::{
    CoSignatureEnvelope, GovernanceTrustRoot, PolicyVerifyError, TrustedComponentKey,
    governance_suite_admits_profile, verify_cosignature_envelope_with_policy,
};

use crate::kdf::SHA512_DIGEST_LEN;
use crate::keyset::{CustodyKeysetError, RecipientCustodyStore, RecipientKeySet};
use crate::mne::{
    AeadCipher, CustodyEnvelopeError, EncryptedEnvelope, KemComponent, RecipientSecretComponent,
    expected_ciphertext_len, open_envelope,
};
use crate::secret::SecretVec;

const PROTECTED_HEADER_PREFIX: &[u8] = b"munio/protected-header/01";
const PROTECTED_ATTESTATION_PREFIX: &[u8] = b"munio/protected-envelope-attestation/01";
const CUSTODY_AUTHORITY_REGISTRATION_PREFIX: &[u8] = b"munio/custody-authority-registration/01";

/// Error returned when sealing or unsealing a protected payload at the custody boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProtectedSealError {
    /// Cryptographic policy refused the profile/suite/class/selection/exception combination.
    Policy(CryptoPolicyError),
    /// Production stop-gate blocks the required `mne3` HQC-3 suite (`LIM-PROTECTED-CLASS-HQC`).
    StopGate(StopGateLimitation),
    /// Recipient key-set resolution or tenant/suite binding failed.
    Keyset(CustodyKeysetError),
    /// Protected-carrier construction rejected the envelope reference.
    Protection(ProtectionError),
    /// Underlying MNE-01 envelope sealing, digest verification, or decryption failed.
    Envelope(CustodyEnvelopeError),
}

impl ProtectedSealError {
    /// Canonical machine error code for policy/stop-gate refusals and custody integrity failures.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Policy(err) => err.code(),
            Self::StopGate(lim) => lim.error_code(),
            Self::Keyset(_) | Self::Protection(_) | Self::Envelope(_) => "custody_protection_error",
        }
    }

    /// Canonical CLI exit code (`8` for all policy/stop-gate/custody integrity refusals).
    #[must_use]
    pub const fn exit_code(self) -> MunioExitCode {
        match self {
            Self::Policy(err) => err.exit_code(),
            Self::StopGate(lim) => lim.exit_code(),
            Self::Keyset(_) | Self::Protection(_) | Self::Envelope(_) => {
                MunioExitCode::CryptoProfileUnavailable
            }
        }
    }
}

impl fmt::Display for ProtectedSealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Policy(err) => write!(f, "protected seal policy refusal: {err}"),
            Self::StopGate(lim) => {
                write!(
                    f,
                    "protected payload sealing blocked by production stop gate ({lim}, {CRYPTO_PROFILE_UNAVAILABLE_CODE})"
                )
            }
            Self::Keyset(err) => write!(f, "recipient key-set error: {err}"),
            Self::Protection(err) => write!(f, "sealed carrier error: {err}"),
            Self::Envelope(err) => write!(f, "envelope custody error: {err}"),
        }
    }
}

impl core::error::Error for ProtectedSealError {}

mod sealed {
    pub trait Sealed {}
}

/// Sealed backend interface supplying the `mne3` HQC-3 sealing implementation to the custody
/// boundary.
///
/// Sealed inside `munio-custody` so external workspace crates cannot inject synthetic or bypass
/// backends to mint [`Sealed`] carriers while HQC-3 production qualification is incomplete.
pub trait ProtectedEnvelopeBackend: sealed::Sealed {
    /// Report current availability of `mne3-x25519-mlkem768-hqc3-r20261012-01`.
    fn availability(&self) -> SuiteAvailability;

    /// Seal `plaintext` under `mne3-x25519-mlkem768-hqc3-r20261012-01` to `recipient_keyset`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtectedSealError::StopGate`] when unavailable in production or
    /// [`ProtectedSealError::Envelope`] on cryptographic sealing failure.
    fn seal_mne3(
        &self,
        sender_id: &str,
        receiver_id: &str,
        public_header: &[u8],
        recipient_keyset: &RecipientKeySet,
        plaintext: &[u8],
        chunk_size: usize,
    ) -> Result<EncryptedEnvelope, ProtectedSealError>;
}

/// Fail-closed production backend for protected payload classes until HQC-3 provider qualification
/// and admission are complete.
///
/// Always reports [`SuiteAvailability::Unavailable`] with
/// [`StopGateLimitation::ProtectedClassHqc`] and refuses every sealing attempt with exit code `8`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ProductionHqcStopGate;

impl ProductionHqcStopGate {
    /// Construct the fail-closed production HQC stop gate.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl sealed::Sealed for ProductionHqcStopGate {}

impl ProtectedEnvelopeBackend for ProductionHqcStopGate {
    fn availability(&self) -> SuiteAvailability {
        SuiteAvailability::Unavailable(StopGateLimitation::ProtectedClassHqc)
    }

    fn seal_mne3(
        &self,
        _sender_id: &str,
        _receiver_id: &str,
        _public_header: &[u8],
        _recipient_keyset: &RecipientKeySet,
        _plaintext: &[u8],
        _chunk_size: usize,
    ) -> Result<EncryptedEnvelope, ProtectedSealError> {
        Err(ProtectedSealError::StopGate(
            StopGateLimitation::ProtectedClassHqc,
        ))
    }
}

fn validate_resolved_recipient_keyset(
    keyset: &RecipientKeySet,
    expected_tenant_id: &TenantId,
    expected_recipient_keyset_id: &str,
    expected_epoch: Option<u64>,
) -> Result<(), ProtectedSealError> {
    if keyset.tenant_id() != expected_tenant_id
        || keyset.keyset_id() != expected_recipient_keyset_id
        || keyset.suite() != EnvelopeSuite::Mne3X25519MlKem768Hqc3
        || expected_epoch.is_some_and(|epoch| keyset.keyset_epoch() != epoch)
    {
        return Err(ProtectedSealError::Keyset(
            CustodyKeysetError::BindingMismatch,
        ));
    }
    Ok(())
}

/// Encode the canonical length-prefixed protected-envelope public header binding suite, payload
/// class, tenant, recipient key-set identifier and epoch, and caller metadata.
///
/// # Errors
///
/// Returns [`ProtectedSealError::Envelope`] if any header component exceeds length-prefix bounds.
pub fn encode_protected_envelope_header(
    suite: EnvelopeSuite,
    payload_class: PayloadClass,
    tenant_id: &TenantId,
    keyset_id: &str,
    keyset_epoch: u64,
    caller_public_header: &[u8],
) -> Result<Vec<u8>, ProtectedSealError> {
    let invalid = || ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity);
    let mut out = Vec::new();
    write_lp(&mut out, PROTECTED_HEADER_PREFIX).map_err(|_| invalid())?;
    write_lp(&mut out, suite.as_str().as_bytes()).map_err(|_| invalid())?;
    write_lp(&mut out, payload_class.as_str().as_bytes()).map_err(|_| invalid())?;
    write_lp(&mut out, tenant_id.as_str().as_bytes()).map_err(|_| invalid())?;
    write_lp(&mut out, keyset_id.as_bytes()).map_err(|_| invalid())?;
    out.extend_from_slice(&keyset_epoch.to_be_bytes());
    write_lp(&mut out, caller_public_header).map_err(|_| invalid())?;
    Ok(out)
}

/// Maximum admitted validity window for a custody-attested protected-envelope attestation (`24`
/// hours).
pub const MAX_PROTECTED_ENVELOPE_ATTESTATION_TTL_SECS: u64 = 86_400;

/// Maximum admitted validity duration for a governance-signed custody authority registration
/// (`90` days = `7_776_000` seconds).
pub const MAX_CUSTODY_AUTHORITY_REGISTRATION_TTL_SECS: u64 = 90 * 86_400;

fn validate_attestation_window(
    issued_at_unix_secs: u64,
    expires_at_unix_secs: u64,
) -> Result<(), ProtectedSealError> {
    if issued_at_unix_secs == 0
        || expires_at_unix_secs <= issued_at_unix_secs
        || expires_at_unix_secs.saturating_sub(issued_at_unix_secs)
            > MAX_PROTECTED_ENVELOPE_ATTESTATION_TTL_SECS
    {
        return Err(ProtectedSealError::Envelope(
            CustodyEnvelopeError::Integrity,
        ));
    }
    Ok(())
}

/// Encode the canonical attestation subject signed by a custody authority to bind a sealed
/// `mne3` [`EncryptedEnvelope`] to its payload class, tenant, recipient key-set/epoch, direction
/// labels, canonical SHA-512 envelope digest, and bounded validity window
/// `[issued_at_unix_secs, expires_at_unix_secs)`.
///
/// # Errors
///
/// Returns [`ProtectedSealError::Envelope`] if `payload_class` is unprotected, the validity window
/// is empty or exceeds [`MAX_PROTECTED_ENVELOPE_ATTESTATION_TTL_SECS`], or any component exceeds
/// length-prefix bounds.
#[expect(
    clippy::too_many_arguments,
    reason = "Canonical custody attestation subject explicitly binds identity, digest, and validity window"
)]
pub fn encode_protected_envelope_attestation_subject(
    payload_class: PayloadClass,
    tenant_id: &TenantId,
    keyset_id: &str,
    keyset_epoch: u64,
    sender_id: &str,
    receiver_id: &str,
    envelope_digest: &Sha512Digest,
    issued_at_unix_secs: u64,
    expires_at_unix_secs: u64,
) -> Result<Vec<u8>, ProtectedSealError> {
    let invalid = || ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity);
    if !payload_class.is_protected() {
        return Err(invalid());
    }
    validate_attestation_window(issued_at_unix_secs, expires_at_unix_secs)?;
    let mut out = Vec::new();
    write_lp(&mut out, PROTECTED_ATTESTATION_PREFIX).map_err(|_| invalid())?;
    write_lp(&mut out, MNE3_SUITE_ID.as_bytes()).map_err(|_| invalid())?;
    write_lp(&mut out, payload_class.as_str().as_bytes()).map_err(|_| invalid())?;
    write_lp(&mut out, tenant_id.as_str().as_bytes()).map_err(|_| invalid())?;
    write_lp(&mut out, keyset_id.as_bytes()).map_err(|_| invalid())?;
    out.extend_from_slice(&keyset_epoch.to_be_bytes());
    write_lp(&mut out, sender_id.as_bytes()).map_err(|_| invalid())?;
    write_lp(&mut out, receiver_id.as_bytes()).map_err(|_| invalid())?;
    write_lp(&mut out, envelope_digest.as_bytes()).map_err(|_| invalid())?;
    out.extend_from_slice(&issued_at_unix_secs.to_be_bytes());
    out.extend_from_slice(&expires_at_unix_secs.to_be_bytes());
    Ok(out)
}

/// Opaque, custody-verified protected `mne3` envelope ready for defense-in-depth storage wrapping.
///
/// External callers can only mint a [`VerifiedProtectedEnvelope`] through
/// [`verify_custody_attested_protected_envelope`], which verifies the `mne3` envelope structure,
/// protected header bindings, canonical MNE-01 serialization/digest, recipient key-set
/// registration, tenant-bound [`CustodyAttestationAuthority`], and a policy-verified custody
/// co-signature attestation in [`SignatureDomain::CustodyAttestation`].
///
/// # Authority Provenance & Validity Bounds
///
/// In addition to the verified envelope reference and canonical bytes, this witness carries the
/// authenticated governance trust root, authority revocation epoch, and attestation/authority
/// validity windows proven during verification. Downstream storage boundaries (such as
/// `StorageKekRing::wrap_protected_envelope`) MUST recheck these fields against their current
/// pinned governance trust root, monotonic revocation floor, and trusted clock before sealing.
///
/// Unattested construction is rejected at compile time:
///
/// ```compile_fail,E0451
/// use munio_contracts::protection::EncryptedEnvelopeRef;
/// use munio_custody::protection::VerifiedProtectedEnvelope;
///
/// fn forge(envelope_ref: EncryptedEnvelopeRef) -> VerifiedProtectedEnvelope {
///     VerifiedProtectedEnvelope {
///         envelope_ref,
///         canonical_bytes: Vec::new(),
///     }
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedProtectedEnvelope {
    envelope_ref: EncryptedEnvelopeRef,
    canonical_bytes: Vec<u8>,
    governance_trust_root: GovernanceTrustRootBinding,
    authority_revocation_epoch: u64,
    attestation_issued_at_unix_secs: u64,
    attestation_expires_at_unix_secs: u64,
}

impl VerifiedProtectedEnvelope {
    /// Verified metadata reference for this protected `mne3` envelope.
    #[must_use]
    pub const fn envelope_ref(&self) -> &EncryptedEnvelopeRef {
        &self.envelope_ref
    }

    /// Protected payload class bound to this envelope.
    #[must_use]
    pub const fn payload_class(&self) -> PayloadClass {
        self.envelope_ref.payload_class()
    }

    /// Non-nil tenant owning this protected envelope.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        self.envelope_ref.tenant_id()
    }

    /// Recipient custody key-set identifier.
    #[must_use]
    pub fn recipient_keyset_id(&self) -> &str {
        self.envelope_ref.recipient_keyset_id()
    }

    /// Recipient custody key-set epoch.
    #[must_use]
    pub const fn recipient_keyset_epoch(&self) -> u64 {
        self.envelope_ref.recipient_keyset_epoch()
    }

    /// Canonical SHA-512 digest of [`Self::canonical_bytes`].
    #[must_use]
    pub const fn envelope_digest(&self) -> &Sha512Digest {
        self.envelope_ref.envelope_digest()
    }

    /// Canonical MNE-01 wire bytes whose SHA-512 equals [`Self::envelope_digest`].
    #[must_use]
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.canonical_bytes
    }

    /// Governance trust-root binding that authenticated the custody attestation authority.
    #[must_use]
    pub const fn governance_trust_root(&self) -> GovernanceTrustRootBinding {
        self.governance_trust_root
    }

    /// Monotonic governance revocation epoch of the custody attestation authority.
    #[must_use]
    pub const fn authority_revocation_epoch(&self) -> u64 {
        self.authority_revocation_epoch
    }

    /// Inclusive UTC Unix timestamp when the envelope's custody attestation became valid
    /// (proven at verification time to lie within the registering authority's validity window).
    #[must_use]
    pub const fn attestation_issued_at_unix_secs(&self) -> u64 {
        self.attestation_issued_at_unix_secs
    }

    /// Exclusive UTC Unix timestamp when the envelope's custody attestation expires
    /// (proven at verification time to lie within the registering authority's validity window).
    #[must_use]
    pub const fn attestation_expires_at_unix_secs(&self) -> u64 {
        self.attestation_expires_at_unix_secs
    }

    /// Returns `true` iff this witness satisfies `expected_trust_root`,
    /// `min_authority_revocation_epoch`, and the verified attestation validity window at
    /// `now_unix_secs`.
    ///
    /// Because [`verify_custody_attested_protected_envelope`] enforces that the attestation window
    /// is contained within the authority's registration window, satisfying
    /// `[attestation_issued_at_unix_secs, attestation_expires_at_unix_secs)` guarantees both
    /// attestation and authority temporal freshness.
    #[must_use]
    pub fn is_valid_for_policy(
        &self,
        expected_trust_root: GovernanceTrustRootBinding,
        min_authority_revocation_epoch: u64,
        now_unix_secs: u64,
    ) -> bool {
        min_authority_revocation_epoch > 0
            && self.governance_trust_root == expected_trust_root
            && self.authority_revocation_epoch >= min_authority_revocation_epoch
            && now_unix_secs >= self.attestation_issued_at_unix_secs
            && now_unix_secs < self.attestation_expires_at_unix_secs
    }
}

fn read_lp<'a>(input: &'a [u8], offset: &mut usize) -> Result<&'a [u8], ProtectedSealError> {
    read_lp_at(input, offset)
        .map_err(|_| ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity))
}

fn verify_protected_envelope_header(
    encoded: &[u8],
    expected_suite: EnvelopeSuite,
    expected_payload_class: PayloadClass,
    expected_tenant_id: &TenantId,
    expected_keyset_id: &str,
    expected_keyset_epoch: u64,
) -> Result<(), ProtectedSealError> {
    let invalid = || ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity);
    let mut offset = 0usize;
    let prefix = read_lp(encoded, &mut offset)?;
    let suite = read_lp(encoded, &mut offset)?;
    let payload_class = read_lp(encoded, &mut offset)?;
    let tenant = read_lp(encoded, &mut offset)?;
    let keyset_id = read_lp(encoded, &mut offset)?;
    let epoch_end = offset.checked_add(8).ok_or_else(invalid)?;
    let epoch_bytes: [u8; 8] = encoded
        .get(offset..epoch_end)
        .ok_or_else(invalid)?
        .try_into()
        .map_err(|_| invalid())?;
    offset = epoch_end;
    let epoch = u64::from_be_bytes(epoch_bytes);
    let _caller_header = read_lp(encoded, &mut offset)?;
    if offset != encoded.len()
        || prefix != PROTECTED_HEADER_PREFIX
        || suite != expected_suite.as_str().as_bytes()
        || payload_class != expected_payload_class.as_str().as_bytes()
        || tenant != expected_tenant_id.as_str().as_bytes()
        || keyset_id != expected_keyset_id.as_bytes()
        || epoch != expected_keyset_epoch
    {
        return Err(invalid());
    }
    Ok(())
}

fn validate_sealed_envelope_structure(
    envelope: &EncryptedEnvelope,
    expected_sender_id: &str,
    expected_receiver_id: &str,
    expected_public_header: Option<&[u8]>,
) -> Result<(), ProtectedSealError> {
    let invalid = || ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity);
    if envelope.suite != EnvelopeSuite::Mne3X25519MlKem768Hqc3
        || envelope.sender_id != expected_sender_id
        || envelope.receiver_id != expected_receiver_id
        || expected_public_header.is_some_and(|hdr| envelope.public_header.as_slice() != hdr)
        || envelope.sender_confirmation_mac.len() != SHA512_DIGEST_LEN
        || envelope.chunks.is_empty()
    {
        return Err(invalid());
    }

    let kem_algs: Vec<&str> = envelope
        .kem_components
        .iter()
        .map(|comp| comp.algorithm.as_str())
        .collect();
    check_component_order(
        EnvelopeSuite::Mne3X25519MlKem768Hqc3.component_algorithms(),
        &kem_algs,
    )
    .map_err(|_| invalid())?;
    if envelope.kem_components.iter().any(|comp| {
        comp.ciphertext.is_empty()
            || expected_ciphertext_len(&comp.algorithm)
                .is_some_and(|expected| comp.ciphertext.len() != expected)
    }) {
        return Err(invalid());
    }

    let _ = envelope.validate_chunk_structure().map_err(|_| invalid())?;

    Ok(())
}

/// Seal a protected payload for marker class `C` through the custody boundary, returning both the
/// typed [`Sealed<C>`] carrier and the full [`EncryptedEnvelope`].
///
/// Enforces:
/// 1. Closed cryptographic envelope policy (`validate_envelope_policy`: `mne3` mandatory, zero
///    fallback, zero exception waiver, genesis-only `None` selection ref, `full-diversity` label),
/// 2. Tenant-scoped recipient key-set lookup and independent re-verification of resolved tenant,
///    key-set identifier, and `mne3` suite bindings,
/// 3. Closed registry production availability and backend stop-gate checks (production fails closed
///    with `LIM-PROTECTED-CLASS-HQC`),
/// 4. Complete structural verification of the sealed envelope and canonical SHA-512 digest binding,
///    and
/// 5. Typed [`Sealed<C>`] construction via `AssertedCustodySeal::ASSERTED_SEAL`.
///
/// # Errors
///
/// Returns [`ProtectedSealError`] on any policy, stop-gate, key-set, envelope, or carrier defect.
#[expect(
    clippy::too_many_arguments,
    reason = "Explicit security-boundary inputs prevent implicit ambient tenant or policy defaults"
)]
pub fn seal_protected_payload<C: ProtectedClass>(
    profile: CryptoProfile,
    requested_suite: EnvelopeSuite,
    profile_epoch: u64,
    selection: Option<&VerifiedProfileSelection>,
    exception: Option<&VerifiedProfileException>,
    expected_trust_root: Option<&GovernanceTrustRootBinding>,
    observed_assurance_label: Option<AssuranceLabel>,
    tenant_id: TenantId,
    recipient_keyset_id: &str,
    sender_id: &str,
    receiver_id: &str,
    public_header: &[u8],
    plaintext: &[u8],
    chunk_size: usize,
    store: &dyn RecipientCustodyStore,
    backend: &dyn ProtectedEnvelopeBackend,
) -> Result<(Sealed<C>, EncryptedEnvelope), ProtectedSealError> {
    seal_protected_payload_inner(
        profile,
        requested_suite,
        profile_epoch,
        selection,
        exception,
        expected_trust_root,
        observed_assurance_label,
        tenant_id,
        recipient_keyset_id,
        sender_id,
        receiver_id,
        public_header,
        plaintext,
        chunk_size,
        store,
        backend,
        true,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "Internal seal helper mirrors the explicit security-boundary signature"
)]
fn seal_protected_payload_inner<C: ProtectedClass>(
    profile: CryptoProfile,
    requested_suite: EnvelopeSuite,
    profile_epoch: u64,
    selection: Option<&VerifiedProfileSelection>,
    exception: Option<&VerifiedProfileException>,
    expected_trust_root: Option<&GovernanceTrustRootBinding>,
    observed_assurance_label: Option<AssuranceLabel>,
    tenant_id: TenantId,
    recipient_keyset_id: &str,
    sender_id: &str,
    receiver_id: &str,
    public_header: &[u8],
    plaintext: &[u8],
    chunk_size: usize,
    store: &dyn RecipientCustodyStore,
    backend: &dyn ProtectedEnvelopeBackend,
    enforce_registry_availability: bool,
) -> Result<(Sealed<C>, EncryptedEnvelope), ProtectedSealError> {
    let _decision = validate_envelope_policy(
        profile,
        requested_suite,
        C::CLASS,
        profile_epoch,
        selection,
        exception,
        expected_trust_root,
        observed_assurance_label,
        false,
    )
    .map_err(ProtectedSealError::Policy)?;

    let keyset = store
        .resolve_current(
            &tenant_id,
            recipient_keyset_id,
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
        )
        .map_err(ProtectedSealError::Keyset)?;
    validate_resolved_recipient_keyset(keyset, &tenant_id, recipient_keyset_id, None)?;

    if enforce_registry_availability
        && let SuiteAvailability::Unavailable(limitation) = EnvelopeSuite::Mne3X25519MlKem768Hqc3
            .as_suite_id()
            .production_availability()
    {
        return Err(ProtectedSealError::StopGate(limitation));
    }

    if let SuiteAvailability::Unavailable(limitation) = backend.availability() {
        return Err(ProtectedSealError::StopGate(limitation));
    }

    let effective_header = encode_protected_envelope_header(
        EnvelopeSuite::Mne3X25519MlKem768Hqc3,
        C::CLASS,
        &tenant_id,
        keyset.keyset_id(),
        keyset.keyset_epoch(),
        public_header,
    )?;

    let envelope = backend.seal_mne3(
        sender_id,
        receiver_id,
        &effective_header,
        keyset,
        plaintext,
        chunk_size,
    )?;

    validate_sealed_envelope_structure(&envelope, sender_id, receiver_id, Some(&effective_header))?;

    let envelope_digest = envelope
        .canonical_digest()
        .map_err(ProtectedSealError::Envelope)?;

    let env_ref = EncryptedEnvelopeRef::new(
        MNE3_SUITE_ID,
        C::CLASS,
        tenant_id,
        String::from(keyset.keyset_id()),
        keyset.keyset_epoch(),
        envelope_digest,
    )
    .map_err(ProtectedSealError::Protection)?;

    let sealed = Sealed::<C>::seal_with_assertion(env_ref, &AssertedCustodySeal::ASSERTED_SEAL)
        .map_err(ProtectedSealError::Protection)?;

    Ok((sealed, envelope))
}

/// Verify and unseal a protected [`Sealed<C>`] carrier and its corresponding [`EncryptedEnvelope`].
///
/// Validates tenant binding, recipient key-set binding, `MNE3_SUITE_ID`, exact canonical SHA-512
/// envelope digest equality against `sealed.envelope().envelope_digest()`, and authenticated
/// MNE-01 decryption via [`open_envelope`].
///
/// # Security Boundary (Confidentiality vs. Sender Origin Authentication)
///
/// Like [`open_envelope`], `unseal_protected_payload` authenticates ciphertext integrity,
/// recipient key-set binding, and direction-label agreement (`expected_sender_id ->
/// expected_receiver_id`) via the KEM-derived key schedule and `sender_confirmation_mac`, which
/// proves possession of the encapsulated shared secret. It does **not** by itself provide
/// asymmetric sender-origin authentication: any party possessing the recipient's public
/// encapsulation keys can seal an envelope claiming `expected_sender_id`. Callers that require
/// cryptographic proof of sender identity MUST authenticate
/// [`EncryptedEnvelope::canonical_digest`] (or `sealed.envelope().envelope_digest()`) with a
/// policy-verified [`munio_crypto::verify::CoSignatureEnvelope`] (or verify it inside an
/// authenticated transport channel) before trusting `expected_sender_id`.
///
/// # Errors
///
/// Returns [`ProtectedSealError`] if any carrier binding, digest check, key-set lookup, or
/// envelope decryption check fails.
#[expect(
    clippy::too_many_arguments,
    reason = "Explicit custody unseal parameters prevent ambient tenant or keyset resolution"
)]
pub fn unseal_protected_payload<C: ProtectedClass>(
    sealed: &Sealed<C>,
    envelope: &EncryptedEnvelope,
    expected_tenant_id: &TenantId,
    expected_recipient_keyset_id: &str,
    expected_sender_id: &str,
    expected_receiver_id: &str,
    store: &dyn RecipientCustodyStore,
    recipient_secret_keys: &[RecipientSecretComponent],
    kem_providers: &[&dyn KemComponent],
    aead: &dyn AeadCipher,
) -> Result<SecretVec, ProtectedSealError> {
    // `Sealed<C>` and `EncryptedEnvelopeRef` already enforce `sealed.class() == C::CLASS`
    // and `env_ref.suite_id() == MNE3_SUITE_ID` at construction time.
    let env_ref = sealed.envelope();
    if env_ref.tenant_id() != expected_tenant_id
        || env_ref.recipient_keyset_id() != expected_recipient_keyset_id
    {
        return Err(ProtectedSealError::Envelope(
            CustodyEnvelopeError::Integrity,
        ));
    }

    let computed_digest = envelope
        .canonical_digest()
        .map_err(ProtectedSealError::Envelope)?;
    if &computed_digest != env_ref.envelope_digest() {
        return Err(ProtectedSealError::Envelope(
            CustodyEnvelopeError::Integrity,
        ));
    }

    let expected_epoch = env_ref.recipient_keyset_epoch();
    verify_protected_envelope_header(
        &envelope.public_header,
        EnvelopeSuite::Mne3X25519MlKem768Hqc3,
        C::CLASS,
        expected_tenant_id,
        expected_recipient_keyset_id,
        expected_epoch,
    )?;

    let keyset = store
        .resolve_epoch(
            expected_tenant_id,
            expected_recipient_keyset_id,
            expected_epoch,
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
        )
        .map_err(ProtectedSealError::Keyset)?;
    validate_resolved_recipient_keyset(
        keyset,
        expected_tenant_id,
        expected_recipient_keyset_id,
        Some(expected_epoch),
    )?;

    open_envelope(
        envelope,
        EnvelopeSuite::Mne3X25519MlKem768Hqc3,
        expected_sender_id,
        expected_receiver_id,
        keyset.components(),
        recipient_secret_keys,
        kem_providers,
        aead,
    )
    .map_err(ProtectedSealError::Envelope)
}

#[cfg(test)]
fn verify_sealed_protected_envelope<C: ProtectedClass>(
    sealed: &Sealed<C>,
    envelope: &EncryptedEnvelope,
    expected_tenant_id: &TenantId,
    expected_recipient_keyset_id: &str,
    expected_sender_id: &str,
    expected_receiver_id: &str,
    store: &dyn RecipientCustodyStore,
) -> Result<VerifiedProtectedEnvelope, ProtectedSealError> {
    let env_ref = sealed.envelope();
    if env_ref.tenant_id() != expected_tenant_id
        || env_ref.recipient_keyset_id() != expected_recipient_keyset_id
    {
        return Err(ProtectedSealError::Envelope(
            CustodyEnvelopeError::Integrity,
        ));
    }

    let expected_epoch = env_ref.recipient_keyset_epoch();
    verify_protected_envelope_header(
        &envelope.public_header,
        EnvelopeSuite::Mne3X25519MlKem768Hqc3,
        C::CLASS,
        expected_tenant_id,
        expected_recipient_keyset_id,
        expected_epoch,
    )?;
    validate_sealed_envelope_structure(envelope, expected_sender_id, expected_receiver_id, None)?;

    let keyset = store
        .resolve_epoch(
            expected_tenant_id,
            expected_recipient_keyset_id,
            expected_epoch,
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
        )
        .map_err(ProtectedSealError::Keyset)?;
    validate_resolved_recipient_keyset(
        keyset,
        expected_tenant_id,
        expected_recipient_keyset_id,
        Some(expected_epoch),
    )?;

    let canonical_bytes = envelope
        .encode_canonical_bytes()
        .map_err(ProtectedSealError::Envelope)?;
    let computed_digest = envelope
        .canonical_digest()
        .map_err(ProtectedSealError::Envelope)?;
    if &computed_digest != env_ref.envelope_digest() {
        return Err(ProtectedSealError::Envelope(
            CustodyEnvelopeError::Integrity,
        ));
    }

    let test_sig_suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
    let test_keys: Vec<TrustedComponentKey> = test_sig_suite
        .component_algorithms()
        .iter()
        .enumerate()
        .map(|(idx, alg)| TrustedComponentKey {
            algorithm: String::from(*alg),
            key_id: alloc::format!("test-verify-sealed-gov-{idx}"),
            public_key: alloc::vec![0x5Au8; 32],
        })
        .collect();
    let test_gov_register =
        munio_crypto::verify::GovernanceTrustRootRegister::from_configured_entries(alloc::vec![
            munio_crypto::verify::GovernanceTrustRootEntry {
                root_epoch: 1,
                governance_suite: test_sig_suite,
                trusted_keys: test_keys,
            }
        ])
        .map_err(|_| ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity))?;

    Ok(VerifiedProtectedEnvelope {
        envelope_ref: env_ref.clone(),
        canonical_bytes,
        governance_trust_root: test_gov_register.active_root().binding(),
        authority_revocation_epoch: 1,
        attestation_issued_at_unix_secs: 1,
        attestation_expires_at_unix_secs: u64::MAX,
    })
}

/// Explicit role separating machine custody attestation keys from human or policy tenant
/// approver keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CustodyAuthorityRole {
    /// Dedicated machine custody key set authorized to attest sealed `mne3` protected envelopes.
    EnvelopeAttestation,
    /// Human or policy tenant approver key set (forbidden from signing machine custody
    /// attestations).
    TenantApprover,
}

impl CustodyAuthorityRole {
    /// Canonical lowercase wire string bound into signed governance key-registration records.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EnvelopeAttestation => "envelope-attestation",
            Self::TenantApprover => "tenant-approver",
        }
    }
}

fn validate_authority_trusted_keys(
    trusted_keys: &[TrustedComponentKey],
) -> Result<(), ProtectedSealError> {
    if trusted_keys.is_empty() {
        return Err(ProtectedSealError::Envelope(
            CustodyEnvelopeError::Integrity,
        ));
    }
    for (idx, key) in trusted_keys.iter().enumerate() {
        if key.algorithm.is_empty() || key.key_id.is_empty() || key.public_key.is_empty() {
            return Err(ProtectedSealError::Envelope(
                CustodyEnvelopeError::Integrity,
            ));
        }
        if trusted_keys[..idx]
            .iter()
            .any(|prior| prior.key_id == key.key_id)
        {
            return Err(ProtectedSealError::Envelope(
                CustodyEnvelopeError::Integrity,
            ));
        }
    }
    Ok(())
}

/// Encode the canonical domain-separated subject signed by a configured [`GovernanceTrustRoot`]
/// in [`SignatureDomain::CustodyAuthorityRegistration`] to register a role-tagged, time-bounded,
/// revocation-epoch-bound tenant key set.
///
/// Binding `(tenant_id, role, governance_root_binding, issued_at_unix_secs, expires_at_unix_secs,
/// revocation_epoch, trusted_keys)` prevents substituting [`CustodyAuthorityRole::TenantApprover`]
/// keys, cross-tenant keys, or expired/revoked authority registrations into
/// [`CustodyAttestationAuthority`].
///
/// # Errors
///
/// Returns [`ProtectedSealError::Envelope`] (`CustodyEnvelopeError::Integrity`) if `tenant_id` is
/// nil, the validity window or revocation epoch is invalid, `trusted_keys` is empty or
/// malformed/duplicate, or length-prefixed encoding overflows.
pub fn encode_custody_authority_registration_subject(
    tenant_id: &TenantId,
    role: CustodyAuthorityRole,
    trusted_keys: &[TrustedComponentKey],
    governance_root_binding: &GovernanceTrustRootBinding,
    issued_at_unix_secs: u64,
    expires_at_unix_secs: u64,
    revocation_epoch: u64,
) -> Result<Vec<u8>, ProtectedSealError> {
    if tenant_id.is_nil()
        || issued_at_unix_secs == 0
        || expires_at_unix_secs <= issued_at_unix_secs
        || expires_at_unix_secs.saturating_sub(issued_at_unix_secs)
            > MAX_CUSTODY_AUTHORITY_REGISTRATION_TTL_SECS
        || revocation_epoch == 0
    {
        return Err(ProtectedSealError::Envelope(
            CustodyEnvelopeError::Integrity,
        ));
    }
    validate_authority_trusted_keys(trusted_keys)?;
    let key_count = u32::try_from(trusted_keys.len())
        .map_err(|_| ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity))?;
    let mut out = Vec::new();
    let fail = |_| ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity);
    write_lp(&mut out, CUSTODY_AUTHORITY_REGISTRATION_PREFIX).map_err(fail)?;
    write_lp(&mut out, tenant_id.as_str().as_bytes()).map_err(fail)?;
    write_lp(&mut out, role.as_str().as_bytes()).map_err(fail)?;
    out.extend_from_slice(&governance_root_binding.root_epoch().to_be_bytes());
    write_lp(&mut out, governance_root_binding.keyset_digest().as_bytes()).map_err(fail)?;
    out.extend_from_slice(&issued_at_unix_secs.to_be_bytes());
    out.extend_from_slice(&expires_at_unix_secs.to_be_bytes());
    out.extend_from_slice(&revocation_epoch.to_be_bytes());
    out.extend_from_slice(&key_count.to_be_bytes());
    for key in trusted_keys {
        write_lp(&mut out, key.algorithm.as_bytes()).map_err(fail)?;
        write_lp(&mut out, key.key_id.as_bytes()).map_err(fail)?;
        write_lp(&mut out, &key.public_key).map_err(fail)?;
    }
    Ok(out)
}

/// Governance-verified, tenant-bound, time-bounded custody attestation authority key set admitted
/// by [`verify_custody_attested_protected_envelope`].
///
/// Instances can only be constructed by verifying a [`SignatureDomain::CustodyAuthorityRegistration`]
/// registration signature from a configured [`GovernanceTrustRoot`] binding the key set to
/// [`CustodyAuthorityRole::EnvelopeAttestation`], a single non-nil tenant, a bounded validity
/// window (`[issued_at_unix_secs, expires_at_unix_secs)`), and a monotonic `revocation_epoch`.
/// Keys registered for [`CustodyAuthorityRole::TenantApprover`], signed under another domain,
/// expired, or below `min_revocation_epoch` are rejected fail-closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodyAttestationAuthority {
    tenant_id: TenantId,
    role: CustodyAuthorityRole,
    trust_root_binding: GovernanceTrustRootBinding,
    issued_at_unix_secs: u64,
    expires_at_unix_secs: u64,
    revocation_epoch: u64,
    trusted_keys: Vec<TrustedComponentKey>,
}

impl CustodyAttestationAuthority {
    /// Construct a custody attestation authority by verifying a governance-signed key registration
    /// under `trust_root` in [`SignatureDomain::CustodyAuthorityRegistration`].
    ///
    /// Only key sets explicitly signed for [`CustodyAuthorityRole::EnvelopeAttestation`] under a
    /// [`GovernanceTrustRoot`] admitted for `profile`, active at `now_unix_secs` within
    /// `[issued_at_unix_secs, expires_at_unix_secs)`, and meeting `revocation_epoch >=
    /// min_revocation_epoch` are accepted; there is no caller-supplied role parameter.
    ///
    /// # Errors
    ///
    /// Returns [`ProtectedSealError::Policy`] if cryptographic policy rejects the governance
    /// signature or profile, or [`ProtectedSealError::Envelope`] (`CustodyEnvelopeError::Integrity`)
    /// if `tenant_id` is nil, the validity window or revocation epoch fails checks, `trusted_keys`
    /// is invalid, the governance root suite is not admitted for `profile`, or the registration
    /// subject/signature verification fails (including when the key set was registered for
    /// [`CustodyAuthorityRole::TenantApprover`] or under another signature domain).
    #[expect(
        clippy::too_many_arguments,
        reason = "Explicit governance trust-root, temporal, revocation, profile, witness, and verifier bindings prevent caller-asserted authority provenance"
    )]
    pub fn from_governance_registration(
        tenant_id: TenantId,
        trusted_keys: Vec<TrustedComponentKey>,
        registration_attestation: &CoSignatureEnvelope,
        trust_root: &GovernanceTrustRoot,
        issued_at_unix_secs: u64,
        expires_at_unix_secs: u64,
        revocation_epoch: u64,
        now_unix_secs: u64,
        min_revocation_epoch: u64,
        profile: CryptoProfile,
        profile_epoch: u64,
        selection: Option<&VerifiedProfileSelection>,
        exception: Option<&VerifiedProfileException>,
        observed_assurance_label: Option<AssuranceLabel>,
        verifier: &dyn SignatureVerifier,
    ) -> Result<Self, ProtectedSealError> {
        if !governance_suite_admits_profile(trust_root.governance_suite(), profile) {
            return Err(ProtectedSealError::Envelope(
                CustodyEnvelopeError::Integrity,
            ));
        }
        if min_revocation_epoch == 0
            || now_unix_secs < issued_at_unix_secs
            || now_unix_secs >= expires_at_unix_secs
            || revocation_epoch < min_revocation_epoch
        {
            return Err(ProtectedSealError::Envelope(
                CustodyEnvelopeError::Integrity,
            ));
        }
        let binding = trust_root.binding();
        let expected_subject = encode_custody_authority_registration_subject(
            &tenant_id,
            CustodyAuthorityRole::EnvelopeAttestation,
            &trusted_keys,
            &binding,
            issued_at_unix_secs,
            expires_at_unix_secs,
            revocation_epoch,
        )?;
        if registration_attestation.canonical_subject != expected_subject {
            return Err(ProtectedSealError::Envelope(
                CustodyEnvelopeError::Integrity,
            ));
        }
        verify_cosignature_envelope_with_policy(
            registration_attestation,
            profile,
            SignatureDomain::CustodyAuthorityRegistration,
            trust_root.governance_suite(),
            profile_epoch,
            selection,
            exception,
            Some(&binding),
            observed_assurance_label,
            trust_root.trusted_keys(),
            verifier,
        )
        .map_err(|err| match err {
            PolicyVerifyError::Policy(policy_err) => ProtectedSealError::Policy(policy_err),
            _ => ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity),
        })?;
        Ok(Self {
            tenant_id,
            role: CustodyAuthorityRole::EnvelopeAttestation,
            trust_root_binding: binding,
            issued_at_unix_secs,
            expires_at_unix_secs,
            revocation_epoch,
            trusted_keys,
        })
    }

    /// Tenant identifier bound to this custody attestation authority.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Verified custody authority role (always [`CustodyAuthorityRole::EnvelopeAttestation`]).
    #[must_use]
    pub const fn role(&self) -> CustodyAuthorityRole {
        self.role
    }

    /// Immutable governance trust-root binding that authenticated this authority's key set.
    #[must_use]
    pub const fn trust_root_binding(&self) -> GovernanceTrustRootBinding {
        self.trust_root_binding
    }

    /// Inclusive UTC Unix timestamp when this authority registration became valid.
    #[must_use]
    pub const fn issued_at_unix_secs(&self) -> u64 {
        self.issued_at_unix_secs
    }

    /// Exclusive UTC Unix timestamp when this authority registration expires.
    #[must_use]
    pub const fn expires_at_unix_secs(&self) -> u64 {
        self.expires_at_unix_secs
    }

    /// Monotonic governance revocation epoch signed into this authority registration.
    #[must_use]
    pub const fn revocation_epoch(&self) -> u64 {
        self.revocation_epoch
    }

    /// Returns `true` iff this authority registration is active at `now_unix_secs` and has not
    /// been revoked by `min_revocation_epoch`.
    #[must_use]
    pub const fn is_valid_at(&self, now_unix_secs: u64, min_revocation_epoch: u64) -> bool {
        min_revocation_epoch > 0
            && now_unix_secs >= self.issued_at_unix_secs
            && now_unix_secs < self.expires_at_unix_secs
            && self.revocation_epoch >= min_revocation_epoch
    }

    /// Trusted public verification keys for this custody attestation authority.
    #[must_use]
    pub fn trusted_keys(&self) -> &[TrustedComponentKey] {
        &self.trusted_keys
    }
}

/// Verify an externally delivered `mne3` [`EncryptedEnvelope`] authenticated by a policy-verified
/// custody [`CoSignatureEnvelope`] in [`SignatureDomain::CustodyAttestation`], returning a
/// [`VerifiedProtectedEnvelope`] holding its canonical MNE-01 wire bytes.
///
/// This boundary never mints a [`Sealed`] carrier or bypasses [`ProductionHqcStopGate`]; it
/// admits only already-sealed `mne3` envelopes whose full structure, header bindings, recipient
/// key-set registration, canonical digest, tenant-bound [`CustodyAttestationAuthority`], and
/// custody co-signature attestation verify fail-closed under
/// [`SignatureDomain::CustodyAttestation`].
///
/// # Errors
///
/// Returns [`ProtectedSealError`] if payload class, recipient key-set, header, envelope structure,
/// canonical serialization, attestation subject binding, authority tenant binding, or policy-bound
/// co-signature verification fails.
#[expect(
    clippy::too_many_arguments,
    reason = "Explicit custody attestation verification inputs prevent ambient tenant, trust-root, freshness, or policy defaults"
)]
pub fn verify_custody_attested_protected_envelope(
    envelope: &EncryptedEnvelope,
    payload_class: PayloadClass,
    expected_tenant_id: &TenantId,
    expected_recipient_keyset_id: &str,
    expected_recipient_keyset_epoch: u64,
    expected_sender_id: &str,
    expected_receiver_id: &str,
    store: &dyn RecipientCustodyStore,
    custody_attestation: &CoSignatureEnvelope,
    attestation_issued_at_unix_secs: u64,
    attestation_expires_at_unix_secs: u64,
    now_unix_secs: u64,
    profile: CryptoProfile,
    signature_suite: SignatureSuite,
    profile_epoch: u64,
    selection: Option<&VerifiedProfileSelection>,
    exception: Option<&VerifiedProfileException>,
    expected_trust_root: &GovernanceTrustRootBinding,
    observed_assurance_label: Option<AssuranceLabel>,
    authority: &CustodyAttestationAuthority,
    min_authority_revocation_epoch: u64,
    verifier: &dyn SignatureVerifier,
) -> Result<VerifiedProtectedEnvelope, ProtectedSealError> {
    if !payload_class.is_protected() || authority.tenant_id() != expected_tenant_id {
        return Err(ProtectedSealError::Envelope(
            CustodyEnvelopeError::Integrity,
        ));
    }
    if authority.trust_root_binding() != *expected_trust_root
        || !authority.is_valid_at(now_unix_secs, min_authority_revocation_epoch)
    {
        return Err(ProtectedSealError::Envelope(
            CustodyEnvelopeError::Integrity,
        ));
    }
    validate_attestation_window(
        attestation_issued_at_unix_secs,
        attestation_expires_at_unix_secs,
    )?;
    if attestation_issued_at_unix_secs < authority.issued_at_unix_secs()
        || attestation_expires_at_unix_secs > authority.expires_at_unix_secs()
    {
        return Err(ProtectedSealError::Envelope(
            CustodyEnvelopeError::Integrity,
        ));
    }
    if now_unix_secs < attestation_issued_at_unix_secs
        || now_unix_secs >= attestation_expires_at_unix_secs
    {
        return Err(ProtectedSealError::Envelope(
            CustodyEnvelopeError::Integrity,
        ));
    }
    verify_protected_envelope_header(
        &envelope.public_header,
        EnvelopeSuite::Mne3X25519MlKem768Hqc3,
        payload_class,
        expected_tenant_id,
        expected_recipient_keyset_id,
        expected_recipient_keyset_epoch,
    )?;
    validate_sealed_envelope_structure(envelope, expected_sender_id, expected_receiver_id, None)?;

    let keyset = store
        .resolve_epoch(
            expected_tenant_id,
            expected_recipient_keyset_id,
            expected_recipient_keyset_epoch,
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
        )
        .map_err(ProtectedSealError::Keyset)?;
    validate_resolved_recipient_keyset(
        keyset,
        expected_tenant_id,
        expected_recipient_keyset_id,
        Some(expected_recipient_keyset_epoch),
    )?;

    let canonical_bytes = envelope
        .encode_canonical_bytes()
        .map_err(ProtectedSealError::Envelope)?;
    let envelope_digest = envelope
        .canonical_digest()
        .map_err(ProtectedSealError::Envelope)?;

    let expected_subject = encode_protected_envelope_attestation_subject(
        payload_class,
        expected_tenant_id,
        expected_recipient_keyset_id,
        expected_recipient_keyset_epoch,
        expected_sender_id,
        expected_receiver_id,
        &envelope_digest,
        attestation_issued_at_unix_secs,
        attestation_expires_at_unix_secs,
    )?;
    if custody_attestation.canonical_subject != expected_subject {
        return Err(ProtectedSealError::Envelope(
            CustodyEnvelopeError::Integrity,
        ));
    }

    verify_cosignature_envelope_with_policy(
        custody_attestation,
        profile,
        SignatureDomain::CustodyAttestation,
        signature_suite,
        profile_epoch,
        selection,
        exception,
        Some(expected_trust_root),
        observed_assurance_label,
        authority.trusted_keys(),
        verifier,
    )
    .map_err(|err| match err {
        PolicyVerifyError::Policy(policy_err) => ProtectedSealError::Policy(policy_err),
        _ => ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity),
    })?;

    let envelope_ref = EncryptedEnvelopeRef::new(
        MNE3_SUITE_ID,
        payload_class,
        expected_tenant_id.clone(),
        String::from(keyset.keyset_id()),
        keyset.keyset_epoch(),
        envelope_digest,
    )
    .map_err(ProtectedSealError::Protection)?;

    Ok(VerifiedProtectedEnvelope {
        envelope_ref,
        canonical_bytes,
        governance_trust_root: authority.trust_root_binding(),
        authority_revocation_epoch: authority.revocation_epoch(),
        attestation_issued_at_unix_secs,
        attestation_expires_at_unix_secs,
    })
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use munio_contracts::digest::Sha512Digest;
    use munio_contracts::protection::{EscrowSecret, PayloadClass};
    use munio_crypto::registry::{ExceptionScope, SuiteId};

    use crate::mne::{ML_KEM_768_ENCAPSULATION_KEY_LEN, X25519_PUBLIC_KEY_LEN};

    struct AlwaysPresentStore {
        keyset: RecipientKeySet,
    }

    impl RecipientCustodyStore for AlwaysPresentStore {
        fn resolve_current(
            &self,
            tenant_id: &TenantId,
            keyset_id: &str,
            expected_suite: EnvelopeSuite,
        ) -> Result<&RecipientKeySet, CustodyKeysetError> {
            if self.keyset.tenant_id() == tenant_id
                && self.keyset.keyset_id() == keyset_id
                && self.keyset.suite() == expected_suite
            {
                Ok(&self.keyset)
            } else {
                Err(CustodyKeysetError::NotFound)
            }
        }

        fn resolve_epoch(
            &self,
            tenant_id: &TenantId,
            keyset_id: &str,
            keyset_epoch: u64,
            expected_suite: EnvelopeSuite,
        ) -> Result<&RecipientKeySet, CustodyKeysetError> {
            if self.keyset.tenant_id() == tenant_id
                && self.keyset.keyset_id() == keyset_id
                && self.keyset.keyset_epoch() == keyset_epoch
                && self.keyset.suite() == expected_suite
            {
                Ok(&self.keyset)
            } else {
                Err(CustodyKeysetError::NotFound)
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(40)]
    #[kani::solver(cadical)]
    fn kani_production_stop_gate_never_seals_protected_class() {
        let profile = if kani::any() {
            CryptoProfile::HybridDefenseInDepth
        } else {
            CryptoProfile::Cnsa2_0
        };
        let suite_idx: u8 = kani::any();
        kani::assume(suite_idx < 3);
        let suite = match suite_idx {
            0 => EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            1 => EnvelopeSuite::Mne2X25519MlKem768,
            _ => EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
        };
        let has_exception: bool = kani::any();
        let dummy_digest = Sha512Digest::from_bytes([0x11; 64]);
        let trust_root =
            munio_crypto::registry::kani_proofs::symbolic_trust_root_binding(dummy_digest, 1);
        let dummy_selection = munio_crypto::registry::kani_proofs::symbolic_profile_selection(
            dummy_digest,
            profile,
            0,
            trust_root,
        );
        let dummy_exception = munio_crypto::registry::kani_proofs::symbolic_profile_exception(
            dummy_digest,
            profile,
            0,
            SuiteId::Mne2X25519MlKem768,
            ExceptionScope::EnvelopePayloadClass(PayloadClass::Unprotected),
            trust_root,
        );
        let exception = if has_exception {
            Some(&dummy_exception)
        } else {
            None
        };

        let Ok(tenant) = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab") else {
            return;
        };
        let Ok(keyset) = RecipientKeySet::new(
            tenant.clone(),
            String::from("ks-1"),
            1,
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            alloc::vec![
                crate::mne::RecipientPublicComponent {
                    algorithm: String::from("x25519"),
                    public_key: alloc::vec![1; X25519_PUBLIC_KEY_LEN],
                },
                crate::mne::RecipientPublicComponent {
                    algorithm: String::from("ml-kem-768"),
                    public_key: alloc::vec![2; ML_KEM_768_ENCAPSULATION_KEY_LEN],
                },
                crate::mne::RecipientPublicComponent {
                    algorithm: String::from("hqc-3-r20261012"),
                    public_key: alloc::vec![3],
                },
            ],
        ) else {
            return;
        };
        let store = AlwaysPresentStore { keyset };
        let gate = ProductionHqcStopGate::new();

        let res = seal_protected_payload::<EscrowSecret>(
            profile,
            suite,
            0,
            Some(&dummy_selection),
            exception,
            Some(&trust_root),
            None,
            tenant,
            "ks-1",
            "agent",
            "server",
            b"hdr",
            b"secret",
            16,
            &store,
            &gate,
        );
        assert!(res.is_err());
        if profile == CryptoProfile::HybridDefenseInDepth
            && suite == EnvelopeSuite::Mne3X25519MlKem768Hqc3
            && !has_exception
        {
            assert_eq!(
                res,
                Err(ProtectedSealError::StopGate(
                    StopGateLimitation::ProtectedClassHqc
                ))
            );
        }
        kani::cover!(
            profile == CryptoProfile::HybridDefenseInDepth
                && suite == EnvelopeSuite::Mne3X25519MlKem768Hqc3
                && !has_exception
        );
        kani::cover!(suite != EnvelopeSuite::Mne3X25519MlKem768Hqc3);
        kani::cover!(has_exception);
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::vec;

    use munio_contracts::envelope_frame::{ChunkKind, MAX_CHUNKS, MAX_LP_LEN};
    use munio_contracts::ids::TenantIdError;
    use munio_contracts::protection::{
        Backup, BundleAtRest, EscrowSecret, EvidenceWithPii, PayloadClass, PlanWithSealedRefs,
        SealedResourceValue,
    };
    use munio_crypto::registry::{ExceptionScope, SignatureDomain, SignatureSuite, SuiteId};
    use munio_crypto::verify::{
        FailClosedGovernanceVerifier, GovernanceTrustRootEntry, GovernanceTrustRootRegister,
        GovernanceVerifyError, TrustedComponentKey, VerifyError, encode_profile_exception_record,
        encode_profile_selection_record, verify_profile_exception_envelope,
        verify_profile_selection_envelope,
    };

    use crate::kdf::hmac_sha512;
    use crate::keyset::InMemoryCustodyStore;
    use crate::mne::test_adapters::{DeterministicTestAead, DeterministicTestKem};
    use crate::mne::{
        MAX_CHUNK_PLAINTEXT_LEN, ML_KEM_768_CIPHERTEXT_LEN, RecipientPublicComponent,
        X25519_CIPHERTEXT_LEN, seal_envelope,
    };
    use crate::sign::{
        CustodySignError, SignatureSigner, SigningComponentKey, sign_cosignature_envelope,
    };

    use super::*;

    struct DeterministicTestGovernanceSigner;

    impl DeterministicTestGovernanceSigner {
        fn derive_pk(algorithm: &str, secret_key: &[u8]) -> Vec<u8> {
            let mut msg = b"pk/".to_vec();
            msg.extend_from_slice(algorithm.as_bytes());
            hmac_sha512(secret_key, &msg)
                .map(|s| s.as_slice().to_vec())
                .unwrap_or_default()
        }
    }

    impl SignatureSigner for DeterministicTestGovernanceSigner {
        fn sign_component(
            &self,
            algorithm: &str,
            secret_key: &[u8],
            preimage: &[u8],
            context: Option<&[u8]>,
        ) -> Result<Vec<u8>, CustodySignError> {
            let pk = Self::derive_pk(algorithm, secret_key);
            let mut msg = Vec::new();
            msg.extend_from_slice(algorithm.as_bytes());
            msg.extend_from_slice(&pk);
            msg.extend_from_slice(context.unwrap_or(b""));
            msg.extend_from_slice(preimage);
            hmac_sha512(secret_key, &msg)
                .map(|mac| mac.as_slice().to_vec())
                .map_err(|_| CustodySignError::Integrity)
        }
    }

    #[derive(Clone, Copy)]
    enum EnvelopeMutation {
        None,
        WrongSuite,
        WrongSender,
        WrongReceiver,
        WrongHeader,
        BadMacLen,
        EmptyChunks,
        TooManyChunks,
        WrongKemOrder,
        EmptyKemCiphertext,
        WrongKemCiphertextLen,
        WrongChunkIndex,
        NonFinalLastChunk,
        EarlyFinalChunk,
        OversizedChunkPlaintextLen,
        MismatchedChunkCiphertextLen,
    }

    /// Test-only qualified HQC backend proving the full end-to-end sealing and unsealing path
    /// without relaxing [`ProductionHqcStopGate`].
    struct TestQualifiedMne3Backend {
        kems: Vec<DeterministicTestKem>,
        mutation: EnvelopeMutation,
    }

    impl TestQualifiedMne3Backend {
        fn new() -> Self {
            Self {
                kems: vec![
                    DeterministicTestKem::new("x25519", 1),
                    DeterministicTestKem::new("ml-kem-768", 2),
                    DeterministicTestKem::new("hqc-3-r20261012", 3),
                ],
                mutation: EnvelopeMutation::None,
            }
        }

        fn with_mutation(mutation: EnvelopeMutation) -> Self {
            Self {
                mutation,
                ..Self::new()
            }
        }
    }

    impl sealed::Sealed for TestQualifiedMne3Backend {}

    impl ProtectedEnvelopeBackend for TestQualifiedMne3Backend {
        fn availability(&self) -> SuiteAvailability {
            SuiteAvailability::Available
        }

        fn seal_mne3(
            &self,
            sender_id: &str,
            receiver_id: &str,
            public_header: &[u8],
            recipient_keyset: &RecipientKeySet,
            plaintext: &[u8],
            chunk_size: usize,
        ) -> Result<EncryptedEnvelope, ProtectedSealError> {
            let kem_refs: Vec<&dyn KemComponent> =
                self.kems.iter().map(|k| k as &dyn KemComponent).collect();
            let mut env = seal_envelope(
                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                sender_id,
                receiver_id,
                public_header,
                recipient_keyset.components(),
                &kem_refs,
                &DeterministicTestAead,
                plaintext,
                chunk_size,
            )
            .map_err(ProtectedSealError::Envelope)?;
            match self.mutation {
                EnvelopeMutation::None => {}
                EnvelopeMutation::WrongSuite => env.suite = EnvelopeSuite::Mne2X25519MlKem768,
                EnvelopeMutation::WrongSender => env.sender_id = String::from("spoofed-sender"),
                EnvelopeMutation::WrongReceiver => {
                    env.receiver_id = String::from("spoofed-receiver");
                }
                EnvelopeMutation::WrongHeader => env.public_header.push(0xFF),
                EnvelopeMutation::BadMacLen => {
                    env.sender_confirmation_mac.pop();
                }
                EnvelopeMutation::EmptyChunks => env.chunks.clear(),
                EnvelopeMutation::TooManyChunks => {
                    let first = env.chunks[0].clone();
                    env.chunks = vec![first; usize::try_from(MAX_CHUNKS).unwrap_or(1_024) + 1];
                }
                EnvelopeMutation::WrongKemOrder => env.kem_components.swap(0, 1),
                EnvelopeMutation::EmptyKemCiphertext => env.kem_components[0].ciphertext.clear(),
                EnvelopeMutation::WrongKemCiphertextLen => {
                    env.kem_components[1].ciphertext.pop();
                }
                EnvelopeMutation::WrongChunkIndex => env.chunks[0].index = 1,
                EnvelopeMutation::NonFinalLastChunk => {
                    if let Some(last) = env.chunks.last_mut() {
                        last.kind = ChunkKind::Intermediate;
                    }
                }
                EnvelopeMutation::EarlyFinalChunk => {
                    env.chunks[0].kind = ChunkKind::Final;
                }
                EnvelopeMutation::OversizedChunkPlaintextLen => {
                    env.chunks[0].plaintext_len =
                        u64::try_from(MAX_CHUNK_PLAINTEXT_LEN).unwrap_or(1_048_576) + 1;
                }
                EnvelopeMutation::MismatchedChunkCiphertextLen => {
                    env.chunks[0].plaintext_len += 1;
                }
            }
            Ok(env)
        }
    }

    struct FaultyStore {
        returned: RecipientKeySet,
    }

    impl RecipientCustodyStore for FaultyStore {
        fn resolve_current(
            &self,
            _tenant_id: &TenantId,
            _keyset_id: &str,
            _expected_suite: EnvelopeSuite,
        ) -> Result<&RecipientKeySet, CustodyKeysetError> {
            Ok(&self.returned)
        }

        fn resolve_epoch(
            &self,
            _tenant_id: &TenantId,
            _keyset_id: &str,
            _keyset_epoch: u64,
            _expected_suite: EnvelopeSuite,
        ) -> Result<&RecipientKeySet, CustodyKeysetError> {
            Ok(&self.returned)
        }
    }

    fn keypair_for_epoch(
        tenant: &TenantId,
        epoch: u64,
        seed_offset: u8,
    ) -> Result<(RecipientKeySet, Vec<RecipientSecretComponent>), CustodyKeysetError> {
        let mut pks: Vec<RecipientPublicComponent> = Vec::new();
        let mut sks: Vec<RecipientSecretComponent> = Vec::new();
        for (idx, &alg) in EnvelopeSuite::Mne3X25519MlKem768Hqc3
            .component_algorithms()
            .iter()
            .enumerate()
        {
            let seed = seed_offset.wrapping_add(u8::try_from(idx + 1).unwrap_or(1));
            let (pk, sk) = DeterministicTestKem::keypair(alg, seed);
            pks.push(pk);
            sks.push(sk);
        }
        let ks = RecipientKeySet::new(
            tenant.clone(),
            String::from("ks-mne3-prod"),
            epoch,
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            pks,
        )?;
        Ok((ks, sks))
    }

    fn setup_store(
        tenant: &TenantId,
    ) -> Result<(InMemoryCustodyStore, Vec<RecipientSecretComponent>), CustodyKeysetError> {
        let (ks, sks) = keypair_for_epoch(tenant, 1, 0)?;
        let mut store = InMemoryCustodyStore::new();
        store.insert(ks)?;
        Ok((store, sks))
    }

    /// Execute all 9 matrix cells for a single protected marker class `C` (6 classes × 9 = 54 cells).
    fn exercise_nine_matrix_cells<C: ProtectedClass + core::fmt::Debug + PartialEq>(
        tenant_a: &TenantId,
        tenant_b: &TenantId,
        store: &InMemoryCustodyStore,
        sks: &[RecipientSecretComponent],
    ) -> Result<(), ProtectedSealError> {
        let gate = ProductionHqcStopGate::new();
        let test_backend = TestQualifiedMne3Backend::new();
        let payload = format!("protected-payload-{}", C::CLASS.as_str()).into_bytes();

        // Cell 1: Production stop-gate refuses mne3 with LIM-PROTECTED-CLASS-HQC (exit 8),
        // even when invoked with a backend reporting Available (closed registry availability).
        for backend in [
            &gate as &dyn ProtectedEnvelopeBackend,
            &test_backend as &dyn ProtectedEnvelopeBackend,
        ] {
            let c1 = seal_protected_payload::<C>(
                CryptoProfile::HybridDefenseInDepth,
                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                0,
                None,
                None,
                None,
                Some(AssuranceLabel::FullDiversity),
                tenant_a.clone(),
                "ks-mne3-prod",
                "agent-01",
                "server-01",
                b"hdr",
                &payload,
                16,
                store,
                backend,
            );
            assert_eq!(
                c1,
                Err(ProtectedSealError::StopGate(
                    StopGateLimitation::ProtectedClassHqc
                ))
            );
        }

        // Cell 2: mne2 downgrade without exception is refused by policy.
        let c2 = seal_protected_payload::<C>(
            CryptoProfile::HybridDefenseInDepth,
            EnvelopeSuite::Mne2X25519MlKem768,
            0,
            None,
            None,
            None,
            None,
            tenant_a.clone(),
            "ks-mne3-prod",
            "agent-01",
            "server-01",
            b"hdr",
            &payload,
            16,
            store,
            &test_backend,
        );
        assert_eq!(
            c2,
            Err(ProtectedSealError::Policy(
                CryptoPolicyError::ProtectedClassRequiresMne3 {
                    payload_class: C::CLASS,
                    suite: EnvelopeSuite::Mne2X25519MlKem768,
                }
            ))
        );

        // Cell 3: mne2 downgrade with ReducedDiversity label is refused by policy, and production
        // FailClosedGovernanceVerifier cannot mint an external governance exception witness.
        let c3 = seal_protected_payload::<C>(
            CryptoProfile::HybridDefenseInDepth,
            EnvelopeSuite::Mne2X25519MlKem768,
            0,
            None,
            None,
            None,
            Some(AssuranceLabel::ReducedDiversity),
            tenant_a.clone(),
            "ks-mne3-prod",
            "agent-01",
            "server-01",
            b"hdr",
            &payload,
            16,
            store,
            &test_backend,
        );
        assert_eq!(
            c3,
            Err(ProtectedSealError::Policy(
                CryptoPolicyError::ProtectedClassRequiresMne3 {
                    payload_class: C::CLASS,
                    suite: EnvelopeSuite::Mne2X25519MlKem768,
                }
            ))
        );

        // Cell 4: cnsa-2.0 envelope suite is refused for protected classes (and switching to
        // cnsa-2.0 without a verified governance selection envelope fails closed).
        let c4 = seal_protected_payload::<C>(
            CryptoProfile::HybridDefenseInDepth,
            EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
            0,
            None,
            None,
            None,
            Some(AssuranceLabel::CnsaSingleFamily),
            tenant_a.clone(),
            "ks-mne3-prod",
            "agent-01",
            "server-01",
            b"hdr",
            &payload,
            16,
            store,
            &test_backend,
        );
        assert_eq!(
            c4,
            Err(ProtectedSealError::Policy(
                CryptoPolicyError::ProtectedClassRequiresMne3 {
                    payload_class: C::CLASS,
                    suite: EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                }
            ))
        );
        let c4_cnsa_profile = seal_protected_payload::<C>(
            CryptoProfile::Cnsa2_0,
            EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
            1,
            None,
            None,
            None,
            Some(AssuranceLabel::CnsaSingleFamily),
            tenant_a.clone(),
            "ks-mne3-prod",
            "agent-01",
            "server-01",
            b"hdr",
            &payload,
            16,
            store,
            &test_backend,
        );
        assert_eq!(
            c4_cnsa_profile,
            Err(ProtectedSealError::Policy(
                CryptoPolicyError::SelectionRefRequired {
                    profile: CryptoProfile::Cnsa2_0,
                    profile_epoch: 1,
                }
            ))
        );

        // Cell 5: Wrong tenant lookup fails closed with Keyset(NotFound).
        let c5 = seal_protected_payload::<C>(
            CryptoProfile::HybridDefenseInDepth,
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            0,
            None,
            None,
            None,
            None,
            tenant_b.clone(),
            "ks-mne3-prod",
            "agent-01",
            "server-01",
            b"hdr",
            &payload,
            16,
            store,
            &test_backend,
        );
        assert_eq!(
            c5,
            Err(ProtectedSealError::Keyset(CustodyKeysetError::NotFound))
        );

        // Cell 6: Missing keyset ID fails closed.
        let c6 = seal_protected_payload::<C>(
            CryptoProfile::HybridDefenseInDepth,
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            0,
            None,
            None,
            None,
            None,
            tenant_a.clone(),
            "ks-missing",
            "agent-01",
            "server-01",
            b"hdr",
            &payload,
            16,
            store,
            &test_backend,
        );
        assert_eq!(
            c6,
            Err(ProtectedSealError::Keyset(CustodyKeysetError::NotFound))
        );

        // Cell 7: Successful sealing with qualified test backend produces Sealed<C> + envelope
        // when registry availability override is exercised in unit tests.
        let (sealed, envelope) = seal_protected_payload_inner::<C>(
            CryptoProfile::HybridDefenseInDepth,
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            0,
            None,
            None,
            None,
            Some(AssuranceLabel::FullDiversity),
            tenant_a.clone(),
            "ks-mne3-prod",
            "agent-01",
            "server-01",
            b"hdr",
            &payload,
            16,
            store,
            &test_backend,
            false,
        )?;
        assert_eq!(sealed.class(), C::CLASS);
        assert_eq!(sealed.envelope().suite_id(), MNE3_SUITE_ID);
        assert_eq!(sealed.envelope().tenant_id(), tenant_a);
        assert_eq!(sealed.envelope().recipient_keyset_id(), "ks-mne3-prod");
        assert_eq!(sealed.envelope().recipient_keyset_epoch(), 1);

        // Cell 8: Tampered envelope fails digest verification before decryption.
        let mut tampered = envelope.clone();
        tampered.chunks[0].tag[0] ^= 0xff;
        let kem_refs: Vec<&dyn KemComponent> = test_backend
            .kems
            .iter()
            .map(|k| k as &dyn KemComponent)
            .collect();
        assert_eq!(
            unseal_protected_payload(
                &sealed,
                &tampered,
                tenant_a,
                "ks-mne3-prod",
                "agent-01",
                "server-01",
                store,
                sks,
                &kem_refs,
                &DeterministicTestAead,
            )
            .err(),
            Some(ProtectedSealError::Envelope(
                CustodyEnvelopeError::Integrity
            ))
        );

        // Cell 9: Authentic unseal recovers exact redacted SecretVec; wrong tenant/keyset fails closed.
        let recovered = unseal_protected_payload(
            &sealed,
            &envelope,
            tenant_a,
            "ks-mne3-prod",
            "agent-01",
            "server-01",
            store,
            sks,
            &kem_refs,
            &DeterministicTestAead,
        )?;
        assert_eq!(recovered.as_slice(), payload.as_slice());
        assert_eq!(
            format!("{recovered:?}"),
            format!("SecretVec([REDACTED; {}])", payload.len())
        );
        assert_eq!(
            unseal_protected_payload(
                &sealed,
                &envelope,
                tenant_b,
                "ks-mne3-prod",
                "agent-01",
                "server-01",
                store,
                sks,
                &kem_refs,
                &DeterministicTestAead,
            )
            .err(),
            Some(ProtectedSealError::Envelope(
                CustodyEnvelopeError::Integrity
            ))
        );
        assert_eq!(
            unseal_protected_payload(
                &sealed,
                &envelope,
                tenant_a,
                "ks-other-prod",
                "agent-01",
                "server-01",
                store,
                sks,
                &kem_refs,
                &DeterministicTestAead,
            )
            .err(),
            Some(ProtectedSealError::Envelope(
                CustodyEnvelopeError::Integrity
            ))
        );
        Ok(())
    }

    #[test]
    fn full_54_cell_protected_class_matrix_and_stop_gate_diagnostics() -> Result<(), TenantIdError>
    {
        let tenant_a = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let tenant_b = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ac")?;
        let setup = setup_store(&tenant_a);
        assert!(setup.is_ok());
        if let Ok((store, sks)) = setup {
            assert_eq!(
                exercise_nine_matrix_cells::<EscrowSecret>(&tenant_a, &tenant_b, &store, &sks),
                Ok(())
            );
            assert_eq!(
                exercise_nine_matrix_cells::<SealedResourceValue>(
                    &tenant_a, &tenant_b, &store, &sks
                ),
                Ok(())
            );
            assert_eq!(
                exercise_nine_matrix_cells::<BundleAtRest>(&tenant_a, &tenant_b, &store, &sks),
                Ok(())
            );
            assert_eq!(
                exercise_nine_matrix_cells::<Backup>(&tenant_a, &tenant_b, &store, &sks),
                Ok(())
            );
            assert_eq!(
                exercise_nine_matrix_cells::<EvidenceWithPii>(&tenant_a, &tenant_b, &store, &sks),
                Ok(())
            );
            assert_eq!(
                exercise_nine_matrix_cells::<PlanWithSealedRefs>(
                    &tenant_a, &tenant_b, &store, &sks
                ),
                Ok(())
            );

            // Direct ProductionHqcStopGate seal_mne3 and wrong-suite backend defense-in-depth.
            let gate = ProductionHqcStopGate::new();
            assert_eq!(
                gate.availability(),
                SuiteAvailability::Unavailable(StopGateLimitation::ProtectedClassHqc)
            );
            if let Ok(ks) = store.resolve_current(
                &tenant_a,
                "ks-mne3-prod",
                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            ) {
                assert_eq!(
                    gate.seal_mne3("a", "b", b"h", ks, b"p", 16),
                    Err(ProtectedSealError::StopGate(
                        StopGateLimitation::ProtectedClassHqc
                    ))
                );
            }

            // Backend stop-gate check also enforces availability independently when registry
            // availability check is bypassed in tests.
            assert_eq!(
                seal_protected_payload_inner::<EscrowSecret>(
                    CryptoProfile::HybridDefenseInDepth,
                    EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                    0,
                    None,
                    None,
                    None,
                    None,
                    tenant_a.clone(),
                    "ks-mne3-prod",
                    "agent-01",
                    "server-01",
                    b"hdr",
                    b"p",
                    16,
                    &store,
                    &gate,
                    false,
                ),
                Err(ProtectedSealError::StopGate(
                    StopGateLimitation::ProtectedClassHqc
                ))
            );

            // Every structural envelope invariant is enforced before constructing Sealed<C>.
            for mutation in [
                EnvelopeMutation::WrongSuite,
                EnvelopeMutation::WrongSender,
                EnvelopeMutation::WrongReceiver,
                EnvelopeMutation::WrongHeader,
                EnvelopeMutation::BadMacLen,
                EnvelopeMutation::EmptyChunks,
                EnvelopeMutation::TooManyChunks,
                EnvelopeMutation::WrongKemOrder,
                EnvelopeMutation::EmptyKemCiphertext,
                EnvelopeMutation::WrongKemCiphertextLen,
                EnvelopeMutation::WrongChunkIndex,
                EnvelopeMutation::NonFinalLastChunk,
                EnvelopeMutation::EarlyFinalChunk,
                EnvelopeMutation::OversizedChunkPlaintextLen,
                EnvelopeMutation::MismatchedChunkCiphertextLen,
            ] {
                let bad_backend = TestQualifiedMne3Backend::with_mutation(mutation);
                assert_eq!(
                    seal_protected_payload_inner::<EscrowSecret>(
                        CryptoProfile::HybridDefenseInDepth,
                        EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                        0,
                        None,
                        None,
                        None,
                        None,
                        tenant_a.clone(),
                        "ks-mne3-prod",
                        "agent-01",
                        "server-01",
                        b"hdr",
                        b"0123456789abcdef0123456789abcdef",
                        16,
                        &store,
                        &bad_backend,
                        false,
                    ),
                    Err(ProtectedSealError::Envelope(
                        CustodyEnvelopeError::Integrity
                    ))
                );
            }

            // Faulty RecipientCustodyStore returning mismatched tenant, keyset_id, suite, or epoch
            // is rejected at seal and unseal boundaries before cryptographic execution.
            let test_backend = TestQualifiedMne3Backend::new();
            let valid_seal_res = seal_protected_payload_inner::<EscrowSecret>(
                CryptoProfile::HybridDefenseInDepth,
                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                0,
                None,
                None,
                None,
                None,
                tenant_a.clone(),
                "ks-mne3-prod",
                "agent-01",
                "server-01",
                b"hdr",
                b"secret-data",
                16,
                &store,
                &test_backend,
                false,
            );
            assert!(valid_seal_res.is_ok());
            let kem_refs: Vec<&dyn KemComponent> = test_backend
                .kems
                .iter()
                .map(|k| k as &dyn KemComponent)
                .collect();

            let pks_mne3_res = setup_store(&tenant_b).and_then(|(s, _)| {
                s.resolve_current(
                    &tenant_b,
                    "ks-mne3-prod",
                    EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                )
                .map(|ks| ks.components().to_vec())
            });
            assert!(pks_mne3_res.is_ok());
            if let (Ok((valid_sealed, valid_envelope)), Ok(pks_mne3)) =
                (valid_seal_res, pks_mne3_res)
            {
                let wrong_tenant_res = RecipientKeySet::new(
                    tenant_b.clone(),
                    String::from("ks-mne3-prod"),
                    1,
                    EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                    pks_mne3.clone(),
                );
                let wrong_id_res = RecipientKeySet::new(
                    tenant_a.clone(),
                    String::from("ks-other-id"),
                    1,
                    EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                    pks_mne3.clone(),
                );
                let wrong_epoch_res = RecipientKeySet::new(
                    tenant_a.clone(),
                    String::from("ks-mne3-prod"),
                    99,
                    EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                    pks_mne3,
                );
                let wrong_suite_res = RecipientKeySet::new(
                    tenant_a.clone(),
                    String::from("ks-mne3-prod"),
                    1,
                    EnvelopeSuite::Mne2X25519MlKem768,
                    vec![
                        DeterministicTestKem::keypair("x25519", 1).0,
                        DeterministicTestKem::keypair("ml-kem-768", 2).0,
                    ],
                );
                assert!(wrong_tenant_res.is_ok());
                assert!(wrong_id_res.is_ok());
                assert!(wrong_epoch_res.is_ok());
                assert!(wrong_suite_res.is_ok());
                if let (
                    Ok(wrong_tenant_ks),
                    Ok(wrong_id_ks),
                    Ok(wrong_suite_ks),
                    Ok(wrong_epoch_ks),
                ) = (
                    wrong_tenant_res,
                    wrong_id_res,
                    wrong_suite_res,
                    wrong_epoch_res,
                ) {
                    for faulty_ks in [wrong_tenant_ks, wrong_id_ks, wrong_suite_ks] {
                        let faulty_store = FaultyStore {
                            returned: faulty_ks,
                        };
                        assert_eq!(
                            seal_protected_payload_inner::<EscrowSecret>(
                                CryptoProfile::HybridDefenseInDepth,
                                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                                0,
                                None,
                                None,
                                None,
                                None,
                                tenant_a.clone(),
                                "ks-mne3-prod",
                                "agent-01",
                                "server-01",
                                b"hdr",
                                b"secret-data",
                                16,
                                &faulty_store,
                                &test_backend,
                                false,
                            ),
                            Err(ProtectedSealError::Keyset(
                                CustodyKeysetError::BindingMismatch
                            ))
                        );
                        assert_eq!(
                            unseal_protected_payload(
                                &valid_sealed,
                                &valid_envelope,
                                &tenant_a,
                                "ks-mne3-prod",
                                "agent-01",
                                "server-01",
                                &faulty_store,
                                &sks,
                                &kem_refs,
                                &DeterministicTestAead,
                            )
                            .err(),
                            Some(ProtectedSealError::Keyset(
                                CustodyKeysetError::BindingMismatch
                            ))
                        );
                    }
                    let wrong_epoch_store = FaultyStore {
                        returned: wrong_epoch_ks,
                    };
                    assert_eq!(
                        unseal_protected_payload(
                            &valid_sealed,
                            &valid_envelope,
                            &tenant_a,
                            "ks-mne3-prod",
                            "agent-01",
                            "server-01",
                            &wrong_epoch_store,
                            &sks,
                            &kem_refs,
                            &DeterministicTestAead,
                        )
                        .err(),
                        Some(ProtectedSealError::Keyset(
                            CustodyKeysetError::BindingMismatch
                        ))
                    );
                }
            }
        }

        // Verify error codes, exit codes, Display, and core::error::Error.
        let errs = [
            ProtectedSealError::Policy(CryptoPolicyError::SuiteUnavailable(
                StopGateLimitation::ProtectedClassHqc,
            )),
            ProtectedSealError::StopGate(StopGateLimitation::ProtectedClassHqc),
            ProtectedSealError::Keyset(CustodyKeysetError::NotFound),
            ProtectedSealError::Protection(ProtectionError::InvalidSuite),
            ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity),
        ];
        for err in errs {
            assert_eq!(err.exit_code(), MunioExitCode::CryptoProfileUnavailable);
            assert!(!err.code().is_empty());
            assert!(!format!("{err}").is_empty());
            let dyn_err: &dyn core::error::Error = &err;
            assert!(dyn_err.source().is_none());
        }
        assert_eq!(
            ProtectedSealError::StopGate(StopGateLimitation::ProtectedClassHqc).code(),
            CRYPTO_PROFILE_UNAVAILABLE_CODE
        );
        Ok(())
    }

    #[test]
    fn production_governance_verifier_refuses_forged_selection_and_exception_envelopes()
    -> Result<(), CustodyEnvelopeError> {
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let mut sks = Vec::new();
        let mut pks = Vec::new();
        for (idx, &alg) in suite.component_algorithms().iter().enumerate() {
            let key_id = format!("prot-gov-failclosed-{idx}-{alg}");
            let sk = format!("prot-gov-failclosed-sk-{idx}-{alg}").into_bytes();
            let pk = DeterministicTestGovernanceSigner::derive_pk(alg, &sk);
            sks.push(SigningComponentKey {
                algorithm: String::from(alg),
                key_id: key_id.clone(),
                secret_key: SecretVec::new(sk),
            });
            pks.push(TrustedComponentKey {
                algorithm: String::from(alg),
                key_id,
                public_key: pk,
            });
        }
        let reg =
            GovernanceTrustRootRegister::from_configured_entries(vec![GovernanceTrustRootEntry {
                root_epoch: 1,
                governance_suite: suite,
                trusted_keys: pks,
            }])
            .map_err(|_| CustodyEnvelopeError::Integrity)?;
        let sel_payload = encode_profile_selection_record(CryptoProfile::HybridDefenseInDepth, 1)
            .map_err(|_| CustodyEnvelopeError::Integrity)?;
        let sel_env = sign_cosignature_envelope(
            SignatureDomain::TrustRootUpdate,
            suite,
            &sel_payload,
            &sks,
            &DeterministicTestGovernanceSigner,
        )
        .map_err(|_| CustodyEnvelopeError::Integrity)?;
        assert_eq!(
            verify_profile_selection_envelope(
                &sel_env,
                reg.active_root(),
                &FailClosedGovernanceVerifier,
            ),
            Err(GovernanceVerifyError::Integrity(VerifyError::Integrity))
        );

        let exc_payload = encode_profile_exception_record(
            CryptoProfile::HybridDefenseInDepth,
            1,
            SuiteId::Mne2X25519MlKem768,
            ExceptionScope::EnvelopePayloadClass(PayloadClass::Unprotected),
        )
        .map_err(|_| CustodyEnvelopeError::Integrity)?;
        let exc_env = sign_cosignature_envelope(
            SignatureDomain::TrustRootUpdate,
            suite,
            &exc_payload,
            &sks,
            &DeterministicTestGovernanceSigner,
        )
        .map_err(|_| CustodyEnvelopeError::Integrity)?;
        assert_eq!(
            verify_profile_exception_envelope(
                &exc_env,
                reg.active_root(),
                &FailClosedGovernanceVerifier,
            ),
            Err(GovernanceVerifyError::Integrity(VerifyError::Integrity))
        );
        Ok(())
    }

    #[test]
    fn validate_sealed_envelope_structure_accepts_exact_chunk_bounds_and_rejects_overflow() {
        let base_kem = vec![
            crate::mne::KemCiphertextComponent {
                algorithm: String::from("x25519"),
                ciphertext: vec![0x01; X25519_CIPHERTEXT_LEN],
            },
            crate::mne::KemCiphertextComponent {
                algorithm: String::from("ml-kem-768"),
                ciphertext: vec![0x02; ML_KEM_768_CIPHERTEXT_LEN],
            },
            crate::mne::KemCiphertextComponent {
                algorithm: String::from("hqc-3-r20261012"),
                ciphertext: vec![0x03; 32],
            },
        ];
        let max_chunks = usize::try_from(MAX_CHUNKS).unwrap_or(1_024);
        let mut exact_chunks = Vec::with_capacity(max_chunks);
        for idx in 0..max_chunks {
            exact_chunks.push(crate::mne::EncryptedChunk {
                index: u64::try_from(idx).unwrap_or(0),
                kind: if idx + 1 == max_chunks {
                    ChunkKind::Final
                } else {
                    ChunkKind::Intermediate
                },
                plaintext_len: 1,
                ciphertext: vec![0xAA],
                tag: [0xBB; 16],
            });
        }
        let env_exact_count = EncryptedEnvelope {
            suite: EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            sender_id: String::from("agent-01"),
            receiver_id: String::from("server-01"),
            public_header: b"hdr".to_vec(),
            kem_components: base_kem.clone(),
            sender_confirmation_mac: vec![0x11; SHA512_DIGEST_LEN],
            chunks: exact_chunks,
        };
        assert_eq!(
            validate_sealed_envelope_structure(
                &env_exact_count,
                "agent-01",
                "server-01",
                Some(b"hdr"),
            ),
            Ok(())
        );

        let mut env_over_count = env_exact_count;
        if let Some(last) = env_over_count.chunks.last_mut() {
            last.kind = ChunkKind::Intermediate;
        }
        env_over_count.chunks.push(crate::mne::EncryptedChunk {
            index: MAX_CHUNKS,
            kind: ChunkKind::Final,
            plaintext_len: 1,
            ciphertext: vec![0xAA],
            tag: [0xBB; 16],
        });
        assert_eq!(
            validate_sealed_envelope_structure(
                &env_over_count,
                "agent-01",
                "server-01",
                Some(b"hdr"),
            ),
            Err(ProtectedSealError::Envelope(
                CustodyEnvelopeError::Integrity
            ))
        );

        let max_len_u64 = u64::try_from(MAX_CHUNK_PLAINTEXT_LEN).unwrap_or(1_048_576);
        let env_exact_len = EncryptedEnvelope {
            suite: EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            sender_id: String::from("agent-01"),
            receiver_id: String::from("server-01"),
            public_header: b"hdr".to_vec(),
            kem_components: base_kem,
            sender_confirmation_mac: vec![0x11; SHA512_DIGEST_LEN],
            chunks: vec![crate::mne::EncryptedChunk {
                index: 0,
                kind: ChunkKind::Final,
                plaintext_len: max_len_u64,
                ciphertext: vec![0xCC; MAX_CHUNK_PLAINTEXT_LEN],
                tag: [0xDD; 16],
            }],
        };
        assert_eq!(
            validate_sealed_envelope_structure(
                &env_exact_len,
                "agent-01",
                "server-01",
                Some(b"hdr"),
            ),
            Ok(())
        );

        let mut env_over_len = env_exact_len;
        env_over_len.chunks[0].plaintext_len = max_len_u64 + 1;
        env_over_len.chunks[0].ciphertext.push(0xCC);
        assert_eq!(
            validate_sealed_envelope_structure(
                &env_over_len,
                "agent-01",
                "server-01",
                Some(b"hdr"),
            ),
            Err(ProtectedSealError::Envelope(
                CustodyEnvelopeError::Integrity
            ))
        );
    }

    #[test]
    fn protected_payload_survives_multi_epoch_rotation_and_rejects_header_tampering()
    -> Result<(), ProtectedSealError> {
        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")
            .map_err(|_| ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity))?;
        let other_tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ac")
            .map_err(|_| ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity))?;

        let (ks1, sks1) = keypair_for_epoch(&tenant, 1, 0).map_err(ProtectedSealError::Keyset)?;
        let (ks2, sks2) = keypair_for_epoch(&tenant, 2, 10).map_err(ProtectedSealError::Keyset)?;
        let (ks3, sks3) = keypair_for_epoch(&tenant, 3, 20).map_err(ProtectedSealError::Keyset)?;

        let mut store = InMemoryCustodyStore::new();
        store.insert(ks1).map_err(ProtectedSealError::Keyset)?;

        let test_backend = TestQualifiedMne3Backend::new();
        let kem_refs: Vec<&dyn KemComponent> = test_backend
            .kems
            .iter()
            .map(|k| k as &dyn KemComponent)
            .collect();

        let (sealed1, env1) = seal_protected_payload_inner::<EscrowSecret>(
            CryptoProfile::HybridDefenseInDepth,
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            0,
            None,
            None,
            None,
            None,
            tenant.clone(),
            "ks-mne3-prod",
            "agent-01",
            "server-01",
            b"epoch-1-hdr",
            b"payload-from-epoch-1",
            16,
            &store,
            &test_backend,
            false,
        )?;
        assert_eq!(sealed1.envelope().recipient_keyset_epoch(), 1);

        store.rotate(ks2).map_err(ProtectedSealError::Keyset)?;
        let (sealed2, env2) = seal_protected_payload_inner::<EscrowSecret>(
            CryptoProfile::HybridDefenseInDepth,
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            0,
            None,
            None,
            None,
            None,
            tenant.clone(),
            "ks-mne3-prod",
            "agent-01",
            "server-01",
            b"epoch-2-hdr",
            b"payload-from-epoch-2",
            16,
            &store,
            &test_backend,
            false,
        )?;
        assert_eq!(sealed2.envelope().recipient_keyset_epoch(), 2);

        store.rotate(ks3).map_err(ProtectedSealError::Keyset)?;
        let (sealed3, env3) = seal_protected_payload_inner::<EscrowSecret>(
            CryptoProfile::HybridDefenseInDepth,
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            0,
            None,
            None,
            None,
            None,
            tenant.clone(),
            "ks-mne3-prod",
            "agent-01",
            "server-01",
            b"epoch-3-hdr",
            b"payload-from-epoch-3",
            16,
            &store,
            &test_backend,
            false,
        )?;
        assert_eq!(sealed3.envelope().recipient_keyset_epoch(), 3);

        // After two rotations, ALL THREE historical and current envelopes still unseal cleanly.
        for (sealed, env, sks, expected) in [
            (&sealed1, &env1, &sks1, b"payload-from-epoch-1".as_slice()),
            (&sealed2, &env2, &sks2, b"payload-from-epoch-2".as_slice()),
            (&sealed3, &env3, &sks3, b"payload-from-epoch-3".as_slice()),
        ] {
            let plain = unseal_protected_payload(
                sealed,
                env,
                &tenant,
                "ks-mne3-prod",
                "agent-01",
                "server-01",
                &store,
                sks,
                &kem_refs,
                &DeterministicTestAead,
            )?;
            assert_eq!(plain.as_slice(), expected);
        }

        // Wrong epoch secret keys fail closed against historical envelope 1.
        assert_eq!(
            unseal_protected_payload(
                &sealed1,
                &env1,
                &tenant,
                "ks-mne3-prod",
                "agent-01",
                "server-01",
                &store,
                &sks3,
                &kem_refs,
                &DeterministicTestAead,
            )
            .err(),
            Some(ProtectedSealError::Envelope(
                CustodyEnvelopeError::Integrity
            ))
        );

        // Direct header binding verification rejects every malformed or mismatched field,
        // including suite and payload class substitution.
        let valid_hdr = encode_protected_envelope_header(
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            PayloadClass::EscrowSecret,
            &tenant,
            "ks-mne3-prod",
            2,
            b"caller",
        )?;
        assert_eq!(
            verify_protected_envelope_header(
                &valid_hdr,
                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                PayloadClass::EscrowSecret,
                &tenant,
                "ks-mne3-prod",
                2,
            ),
            Ok(())
        );
        assert_eq!(
            verify_protected_envelope_header(
                &valid_hdr,
                EnvelopeSuite::Mne2X25519MlKem768,
                PayloadClass::EscrowSecret,
                &tenant,
                "ks-mne3-prod",
                2,
            ),
            Err(ProtectedSealError::Envelope(
                CustodyEnvelopeError::Integrity
            ))
        );
        assert_eq!(
            verify_protected_envelope_header(
                &valid_hdr,
                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                PayloadClass::Backup,
                &tenant,
                "ks-mne3-prod",
                2,
            ),
            Err(ProtectedSealError::Envelope(
                CustodyEnvelopeError::Integrity
            ))
        );
        assert_eq!(
            verify_protected_envelope_header(
                &valid_hdr,
                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                PayloadClass::EscrowSecret,
                &other_tenant,
                "ks-mne3-prod",
                2,
            ),
            Err(ProtectedSealError::Envelope(
                CustodyEnvelopeError::Integrity
            ))
        );
        assert_eq!(
            verify_protected_envelope_header(
                &valid_hdr,
                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                PayloadClass::EscrowSecret,
                &tenant,
                "ks-other",
                2,
            ),
            Err(ProtectedSealError::Envelope(
                CustodyEnvelopeError::Integrity
            ))
        );
        assert_eq!(
            verify_protected_envelope_header(
                &valid_hdr,
                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                PayloadClass::EscrowSecret,
                &tenant,
                "ks-mne3-prod",
                3,
            ),
            Err(ProtectedSealError::Envelope(
                CustodyEnvelopeError::Integrity
            ))
        );
        let mut with_trailing = valid_hdr.clone();
        with_trailing.push(0x00);
        assert_eq!(
            verify_protected_envelope_header(
                &with_trailing,
                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                PayloadClass::EscrowSecret,
                &tenant,
                "ks-mne3-prod",
                2,
            ),
            Err(ProtectedSealError::Envelope(
                CustodyEnvelopeError::Integrity
            ))
        );
        let mut wrong_prefix = valid_hdr.clone();
        wrong_prefix[4] ^= 0xFF;
        assert_eq!(
            verify_protected_envelope_header(
                &wrong_prefix,
                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                PayloadClass::EscrowSecret,
                &tenant,
                "ks-mne3-prod",
                2,
            ),
            Err(ProtectedSealError::Envelope(
                CustodyEnvelopeError::Integrity
            ))
        );
        assert_eq!(
            verify_protected_envelope_header(
                &valid_hdr[..3],
                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                PayloadClass::EscrowSecret,
                &tenant,
                "ks-mne3-prod",
                2,
            ),
            Err(ProtectedSealError::Envelope(
                CustodyEnvelopeError::Integrity
            ))
        );
        assert_eq!(
            verify_protected_envelope_header(
                &u32::MAX.to_be_bytes(),
                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                PayloadClass::EscrowSecret,
                &tenant,
                "ks-mne3-prod",
                2,
            ),
            Err(ProtectedSealError::Envelope(
                CustodyEnvelopeError::Integrity
            ))
        );

        // Cross-class carrier substitution: pairing an EscrowSecret envelope with a forged
        // Sealed<Backup> referencing its exact canonical_digest MUST fail closed because
        // PayloadClass is authenticated inside the protected header.
        let env1_digest = env1
            .canonical_digest()
            .map_err(ProtectedSealError::Envelope)?;
        let cross_class_ref = EncryptedEnvelopeRef::new(
            MNE3_SUITE_ID,
            PayloadClass::Backup,
            tenant.clone(),
            String::from("ks-mne3-prod"),
            1,
            env1_digest,
        )
        .map_err(ProtectedSealError::Protection)?;
        let cross_class_sealed = Sealed::<Backup>::seal_with_assertion(
            cross_class_ref,
            &AssertedCustodySeal::ASSERTED_SEAL,
        )
        .map_err(ProtectedSealError::Protection)?;
        assert_eq!(
            unseal_protected_payload(
                &cross_class_sealed,
                &env1,
                &tenant,
                "ks-mne3-prod",
                "agent-01",
                "server-01",
                &store,
                &sks1,
                &kem_refs,
                &DeterministicTestAead,
            )
            .err(),
            Some(ProtectedSealError::Envelope(
                CustodyEnvelopeError::Integrity
            ))
        );

        // Single-field carrier substitution (mismatched tenant OR mismatched recipient_keyset_id
        // on the Sealed<C> carrier while the underlying envelope header still matches expected
        // tenant + keyset) MUST fail closed independently.
        let cross_tenant_ref = EncryptedEnvelopeRef::new(
            MNE3_SUITE_ID,
            PayloadClass::EscrowSecret,
            other_tenant.clone(),
            String::from("ks-mne3-prod"),
            1,
            env1_digest,
        )
        .map_err(ProtectedSealError::Protection)?;
        let cross_tenant_sealed = Sealed::<EscrowSecret>::seal_with_assertion(
            cross_tenant_ref,
            &AssertedCustodySeal::ASSERTED_SEAL,
        )
        .map_err(ProtectedSealError::Protection)?;
        assert_eq!(
            unseal_protected_payload(
                &cross_tenant_sealed,
                &env1,
                &tenant,
                "ks-mne3-prod",
                "agent-01",
                "server-01",
                &store,
                &sks1,
                &kem_refs,
                &DeterministicTestAead,
            )
            .err(),
            Some(ProtectedSealError::Envelope(
                CustodyEnvelopeError::Integrity
            ))
        );

        let cross_keyset_ref = EncryptedEnvelopeRef::new(
            MNE3_SUITE_ID,
            PayloadClass::EscrowSecret,
            tenant.clone(),
            String::from("ks-mne3-other"),
            1,
            env1_digest,
        )
        .map_err(ProtectedSealError::Protection)?;
        let cross_keyset_sealed = Sealed::<EscrowSecret>::seal_with_assertion(
            cross_keyset_ref,
            &AssertedCustodySeal::ASSERTED_SEAL,
        )
        .map_err(ProtectedSealError::Protection)?;
        assert_eq!(
            unseal_protected_payload(
                &cross_keyset_sealed,
                &env1,
                &tenant,
                "ks-mne3-prod",
                "agent-01",
                "server-01",
                &store,
                &sks1,
                &kem_refs,
                &DeterministicTestAead,
            )
            .err(),
            Some(ProtectedSealError::Envelope(
                CustodyEnvelopeError::Integrity
            ))
        );

        // Crafted Sealed<EscrowSecret> + envelope with spoofed public_header fails closed before
        // store resolution even when canonical_digest matches.
        let mut spoofed_env = env1.clone();
        spoofed_env.public_header = encode_protected_envelope_header(
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            PayloadClass::EscrowSecret,
            &tenant,
            "ks-mne3-prod",
            99,
            b"spoofed",
        )?;
        let spoofed_digest = spoofed_env
            .canonical_digest()
            .map_err(ProtectedSealError::Envelope)?;
        let spoofed_ref = EncryptedEnvelopeRef::new(
            MNE3_SUITE_ID,
            PayloadClass::EscrowSecret,
            tenant.clone(),
            String::from("ks-mne3-prod"),
            1,
            spoofed_digest,
        )
        .map_err(ProtectedSealError::Protection)?;
        let spoofed_sealed = Sealed::<EscrowSecret>::seal_with_assertion(
            spoofed_ref,
            &AssertedCustodySeal::ASSERTED_SEAL,
        )
        .map_err(ProtectedSealError::Protection)?;
        assert_eq!(
            unseal_protected_payload(
                &spoofed_sealed,
                &spoofed_env,
                &tenant,
                "ks-mne3-prod",
                "agent-01",
                "server-01",
                &store,
                &sks1,
                &kem_refs,
                &DeterministicTestAead,
            )
            .err(),
            Some(ProtectedSealError::Envelope(
                CustodyEnvelopeError::Integrity
            ))
        );

        // Exact MAX_LP_LEN boundary succeeds in read_lp while MAX_LP_LEN + 1 and MAX_LP_LEN + 2 fail closed.
        let mut exact_lp = Vec::with_capacity(4 + MAX_LP_LEN);
        let max_len_u32 = u32::try_from(MAX_LP_LEN)
            .map_err(|_| ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity))?;
        exact_lp.extend_from_slice(&max_len_u32.to_be_bytes());
        exact_lp.resize(4 + MAX_LP_LEN, 0x3Cu8);
        let mut off = 0usize;
        let parsed = read_lp(&exact_lp, &mut off)?;
        assert_eq!(parsed.len(), MAX_LP_LEN);
        assert_eq!(off, 4 + MAX_LP_LEN);

        for extra in [1usize, 2usize] {
            let over_len = MAX_LP_LEN + extra;
            let mut over_lp = Vec::with_capacity(4 + over_len);
            let over_u32 = u32::try_from(over_len)
                .map_err(|_| ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity))?;
            over_lp.extend_from_slice(&over_u32.to_be_bytes());
            over_lp.resize(4 + over_len, 0x3Cu8);
            let mut over_off = 0usize;
            assert_eq!(
                read_lp(&over_lp, &mut over_off),
                Err(ProtectedSealError::Envelope(
                    CustodyEnvelopeError::Integrity
                ))
            );
        }

        Ok(())
    }

    struct DeterministicTestCustodyVerifier;

    impl SignatureVerifier for DeterministicTestCustodyVerifier {
        fn verify_component(
            &self,
            algorithm: &str,
            public_key: &[u8],
            preimage: &[u8],
            context: Option<&[u8]>,
            signature: &[u8],
        ) -> bool {
            for prefix in [b"att-sk/".as_slice(), b"gov-sk/".as_slice()] {
                let mut key = Vec::new();
                key.extend_from_slice(prefix);
                key.extend_from_slice(algorithm.as_bytes());
                let expected_pk = DeterministicTestGovernanceSigner::derive_pk(algorithm, &key);
                if public_key == expected_pk.as_slice() {
                    let Ok(expected_sig) = DeterministicTestGovernanceSigner
                        .sign_component(algorithm, &key, preimage, context)
                    else {
                        return false;
                    };
                    return signature == expected_sig.as_slice();
                }
            }
            false
        }
    }

    #[test]
    fn verified_protected_envelope_sealed_and_attested_admission() -> Result<(), ProtectedSealError>
    {
        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")
            .map_err(|_| ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity))?;
        let other_tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ff")
            .map_err(|_| ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity))?;
        let (store, _sks1) = setup_store(&tenant).map_err(ProtectedSealError::Keyset)?;
        let backend = TestQualifiedMne3Backend::new();
        let (sealed, env) = seal_protected_payload_inner::<EscrowSecret>(
            CryptoProfile::HybridDefenseInDepth,
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            0,
            None,
            None,
            None,
            None,
            tenant.clone(),
            "ks-mne3-prod",
            "agent-01",
            "server-01",
            b"meta",
            b"escrow-material",
            64,
            &store,
            &backend,
            false,
        )?;

        let verified = verify_sealed_protected_envelope(
            &sealed,
            &env,
            &tenant,
            "ks-mne3-prod",
            "agent-01",
            "server-01",
            &store,
        )?;
        assert_eq!(verified.envelope_ref(), sealed.envelope());
        assert_eq!(verified.payload_class(), PayloadClass::EscrowSecret);
        assert_eq!(verified.tenant_id(), &tenant);
        assert_eq!(verified.recipient_keyset_id(), "ks-mne3-prod");
        assert_eq!(verified.recipient_keyset_epoch(), 1);
        assert_eq!(
            verified.envelope_digest(),
            sealed.envelope().envelope_digest()
        );
        assert_eq!(
            munio_crypto::digest::try_sha512(verified.canonical_bytes())
                .map_err(|_| ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity))?,
            *verified.envelope_digest()
        );

        // Wrong tenant / keyset / sender / digest fail closed for verify_sealed_protected_envelope.
        assert!(
            verify_sealed_protected_envelope(
                &sealed,
                &env,
                &other_tenant,
                "ks-mne3-prod",
                "agent-01",
                "server-01",
                &store,
            )
            .is_err()
        );
        assert!(
            verify_sealed_protected_envelope(
                &sealed,
                &env,
                &tenant,
                "ks-other",
                "agent-01",
                "server-01",
                &store,
            )
            .is_err()
        );
        assert!(
            verify_sealed_protected_envelope(
                &sealed,
                &env,
                &tenant,
                "ks-mne3-prod",
                "wrong-sender",
                "server-01",
                &store,
            )
            .is_err()
        );
        let mut tampered_env = env.clone();
        tampered_env.chunks[0].ciphertext[0] ^= 0x01;
        assert!(
            verify_sealed_protected_envelope(
                &sealed,
                &tampered_env,
                &tenant,
                "ks-mne3-prod",
                "agent-01",
                "server-01",
                &store,
            )
            .is_err()
        );

        // Custody-attested verification path (without Sealed<C> / without bypassing stop gate).
        let att_issued_at = 1_700_000_000u64;
        let att_expires_at = att_issued_at + 3_600;
        let att_now = att_issued_at + 60;
        let subject = encode_protected_envelope_attestation_subject(
            PayloadClass::EscrowSecret,
            &tenant,
            "ks-mne3-prod",
            1,
            "agent-01",
            "server-01",
            verified.envelope_digest(),
            att_issued_at,
            att_expires_at,
        )?;
        assert!(
            encode_protected_envelope_attestation_subject(
                PayloadClass::Unprotected,
                &tenant,
                "ks-mne3-prod",
                1,
                "agent-01",
                "server-01",
                verified.envelope_digest(),
                att_issued_at,
                att_expires_at,
            )
            .is_err()
        );
        // Zero issued_at, empty window, and > MAX TTL window are rejected fail-closed.
        assert!(
            encode_protected_envelope_attestation_subject(
                PayloadClass::EscrowSecret,
                &tenant,
                "ks-mne3-prod",
                1,
                "agent-01",
                "server-01",
                verified.envelope_digest(),
                0,
                3_600,
            )
            .is_err()
        );
        assert!(
            encode_protected_envelope_attestation_subject(
                PayloadClass::EscrowSecret,
                &tenant,
                "ks-mne3-prod",
                1,
                "agent-01",
                "server-01",
                verified.envelope_digest(),
                att_issued_at,
                att_issued_at,
            )
            .is_err()
        );
        assert!(
            encode_protected_envelope_attestation_subject(
                PayloadClass::EscrowSecret,
                &tenant,
                "ks-mne3-prod",
                1,
                "agent-01",
                "server-01",
                verified.envelope_digest(),
                att_issued_at,
                att_issued_at + MAX_PROTECTED_ENVELOPE_ATTESTATION_TTL_SECS + 1,
            )
            .is_err()
        );

        let sig_suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let mut gov_signing_keys = Vec::new();
        let mut gov_trusted_keys = Vec::new();
        for (idx, alg) in sig_suite.component_algorithms().iter().enumerate() {
            let mut sk = Vec::new();
            sk.extend_from_slice(b"gov-sk/");
            sk.extend_from_slice(alg.as_bytes());
            let pk = DeterministicTestGovernanceSigner::derive_pk(alg, &sk);
            let key_id = format!("gov-k{idx}");
            gov_signing_keys.push(SigningComponentKey {
                algorithm: String::from(*alg),
                key_id: key_id.clone(),
                secret_key: SecretVec::new(sk),
            });
            gov_trusted_keys.push(TrustedComponentKey {
                algorithm: String::from(*alg),
                key_id,
                public_key: pk,
            });
        }
        let gov_register =
            munio_crypto::verify::GovernanceTrustRootRegister::from_configured_entries(
                alloc::vec![munio_crypto::verify::GovernanceTrustRootEntry {
                    root_epoch: 1,
                    governance_suite: sig_suite,
                    trusted_keys: gov_trusted_keys.clone(),
                }],
            )
            .map_err(|_| ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity))?;
        let gov_root = gov_register.active_root();

        let mut signing_keys = Vec::new();
        let mut trusted_keys = Vec::new();
        for (idx, alg) in sig_suite.component_algorithms().iter().enumerate() {
            let mut sk = Vec::new();
            sk.extend_from_slice(b"att-sk/");
            sk.extend_from_slice(alg.as_bytes());
            let pk = DeterministicTestGovernanceSigner::derive_pk(alg, &sk);
            let key_id = format!("att-k{idx}");
            signing_keys.push(SigningComponentKey {
                algorithm: String::from(*alg),
                key_id: key_id.clone(),
                secret_key: SecretVec::new(sk),
            });
            trusted_keys.push(TrustedComponentKey {
                algorithm: String::from(*alg),
                key_id,
                public_key: pk,
            });
        }
        let auth_issued_at = att_issued_at - 3_600;
        let auth_expires_at = att_issued_at + 86_400;
        let auth_revocation_epoch = 3_u64;
        let reg_subject = encode_custody_authority_registration_subject(
            &tenant,
            CustodyAuthorityRole::EnvelopeAttestation,
            &trusted_keys,
            &gov_root.binding(),
            auth_issued_at,
            auth_expires_at,
            auth_revocation_epoch,
        )?;
        let reg_attestation = sign_cosignature_envelope(
            SignatureDomain::CustodyAuthorityRegistration,
            sig_suite,
            &reg_subject,
            &gov_signing_keys,
            &DeterministicTestGovernanceSigner,
        )
        .map_err(|_| ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity))?;
        let authority = CustodyAttestationAuthority::from_governance_registration(
            tenant.clone(),
            trusted_keys.clone(),
            &reg_attestation,
            gov_root,
            auth_issued_at,
            auth_expires_at,
            auth_revocation_epoch,
            att_now,
            auth_revocation_epoch,
            CryptoProfile::HybridDefenseInDepth,
            0,
            None,
            None,
            None,
            &DeterministicTestCustodyVerifier,
        )?;
        assert_eq!(authority.tenant_id(), &tenant);
        assert_eq!(authority.role(), CustodyAuthorityRole::EnvelopeAttestation);
        assert_eq!(authority.trust_root_binding(), gov_root.binding());
        assert_eq!(authority.issued_at_unix_secs(), auth_issued_at);
        assert_eq!(authority.expires_at_unix_secs(), auth_expires_at);
        assert_eq!(authority.revocation_epoch(), auth_revocation_epoch);
        assert!(authority.is_valid_at(auth_issued_at, auth_revocation_epoch));
        assert!(authority.is_valid_at(auth_expires_at - 1, auth_revocation_epoch));
        assert!(!authority.is_valid_at(auth_issued_at - 1, auth_revocation_epoch));
        assert!(!authority.is_valid_at(auth_expires_at, auth_revocation_epoch));
        assert!(!authority.is_valid_at(att_now, auth_revocation_epoch + 1));
        assert!(!authority.is_valid_at(att_now, 0));
        assert_eq!(authority.trusted_keys().len(), trusted_keys.len());

        // Registration signed under TrustRootUpdate instead of CustodyAuthorityRegistration MUST fail.
        let wrong_domain_reg = sign_cosignature_envelope(
            SignatureDomain::TrustRootUpdate,
            sig_suite,
            &reg_subject,
            &gov_signing_keys,
            &DeterministicTestGovernanceSigner,
        )
        .map_err(|_| ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity))?;
        assert!(
            CustodyAttestationAuthority::from_governance_registration(
                tenant.clone(),
                trusted_keys.clone(),
                &wrong_domain_reg,
                gov_root,
                auth_issued_at,
                auth_expires_at,
                auth_revocation_epoch,
                att_now,
                auth_revocation_epoch,
                CryptoProfile::HybridDefenseInDepth,
                0,
                None,
                None,
                None,
                &DeterministicTestCustodyVerifier,
            )
            .is_err()
        );

        // Expired, not-yet-valid, zero-min-epoch, or revoked authority registration MUST fail.
        for (now, min_epoch) in [
            (auth_issued_at - 1, auth_revocation_epoch),
            (auth_expires_at, auth_revocation_epoch),
            (att_now, auth_revocation_epoch + 1),
            (att_now, 0),
        ] {
            assert!(
                CustodyAttestationAuthority::from_governance_registration(
                    tenant.clone(),
                    trusted_keys.clone(),
                    &reg_attestation,
                    gov_root,
                    auth_issued_at,
                    auth_expires_at,
                    auth_revocation_epoch,
                    now,
                    min_epoch,
                    CryptoProfile::HybridDefenseInDepth,
                    0,
                    None,
                    None,
                    None,
                    &DeterministicTestCustodyVerifier,
                )
                .is_err()
            );
        }

        // Invalid validity window or zero revocation epoch fails subject encoding.
        assert!(
            encode_custody_authority_registration_subject(
                &tenant,
                CustodyAuthorityRole::EnvelopeAttestation,
                &trusted_keys,
                &gov_root.binding(),
                0,
                auth_expires_at,
                auth_revocation_epoch,
            )
            .is_err()
        );
        assert!(
            encode_custody_authority_registration_subject(
                &tenant,
                CustodyAuthorityRole::EnvelopeAttestation,
                &trusted_keys,
                &gov_root.binding(),
                auth_expires_at,
                auth_expires_at,
                auth_revocation_epoch,
            )
            .is_err()
        );
        assert!(
            encode_custody_authority_registration_subject(
                &tenant,
                CustodyAuthorityRole::EnvelopeAttestation,
                &trusted_keys,
                &gov_root.binding(),
                auth_issued_at,
                auth_expires_at,
                0,
            )
            .is_err()
        );
        // Registration lifetime is bounded by MAX_CUSTODY_AUTHORITY_REGISTRATION_TTL_SECS.
        assert!(
            encode_custody_authority_registration_subject(
                &tenant,
                CustodyAuthorityRole::EnvelopeAttestation,
                &trusted_keys,
                &gov_root.binding(),
                auth_issued_at,
                auth_issued_at + MAX_CUSTODY_AUTHORITY_REGISTRATION_TTL_SECS,
                auth_revocation_epoch,
            )
            .is_ok()
        );
        assert_eq!(
            encode_custody_authority_registration_subject(
                &tenant,
                CustodyAuthorityRole::EnvelopeAttestation,
                &trusted_keys,
                &gov_root.binding(),
                auth_issued_at,
                auth_issued_at + MAX_CUSTODY_AUTHORITY_REGISTRATION_TTL_SECS + 1,
                auth_revocation_epoch,
            ),
            Err(ProtectedSealError::Envelope(
                CustodyEnvelopeError::Integrity
            ))
        );

        // Keys registered by the governance root as TenantApprover MUST be refused fail-closed.
        let approver_reg_subject = encode_custody_authority_registration_subject(
            &tenant,
            CustodyAuthorityRole::TenantApprover,
            &trusted_keys,
            &gov_root.binding(),
            auth_issued_at,
            auth_expires_at,
            auth_revocation_epoch,
        )?;
        let approver_reg_attestation = sign_cosignature_envelope(
            SignatureDomain::CustodyAuthorityRegistration,
            sig_suite,
            &approver_reg_subject,
            &gov_signing_keys,
            &DeterministicTestGovernanceSigner,
        )
        .map_err(|_| ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity))?;
        assert!(
            CustodyAttestationAuthority::from_governance_registration(
                tenant.clone(),
                trusted_keys.clone(),
                &approver_reg_attestation,
                gov_root,
                auth_issued_at,
                auth_expires_at,
                auth_revocation_epoch,
                att_now,
                auth_revocation_epoch,
                CryptoProfile::HybridDefenseInDepth,
                0,
                None,
                None,
                None,
                &DeterministicTestCustodyVerifier,
            )
            .is_err()
        );

        // Exact issuance boundary (`now_unix_secs == auth_issued_at`) is accepted.
        assert!(
            CustodyAttestationAuthority::from_governance_registration(
                tenant.clone(),
                trusted_keys.clone(),
                &reg_attestation,
                gov_root,
                auth_issued_at,
                auth_expires_at,
                auth_revocation_epoch,
                auth_issued_at,
                auth_revocation_epoch,
                CryptoProfile::HybridDefenseInDepth,
                0,
                None,
                None,
                None,
                &DeterministicTestCustodyVerifier,
            )
            .is_ok()
        );

        // Tampered registration signature, cross-profile root, nil tenant, empty/malformed/duplicate keys are rejected.
        let mut tampered_reg = reg_attestation.clone();
        tampered_reg.components[0].signature[0] ^= 0xFF;
        assert!(
            CustodyAttestationAuthority::from_governance_registration(
                tenant.clone(),
                trusted_keys.clone(),
                &tampered_reg,
                gov_root,
                auth_issued_at,
                auth_expires_at,
                auth_revocation_epoch,
                att_now,
                auth_revocation_epoch,
                CryptoProfile::HybridDefenseInDepth,
                0,
                None,
                None,
                None,
                &DeterministicTestCustodyVerifier,
            )
            .is_err()
        );
        assert_eq!(
            CustodyAttestationAuthority::from_governance_registration(
                tenant.clone(),
                trusted_keys.clone(),
                &reg_attestation,
                gov_root,
                auth_issued_at,
                auth_expires_at,
                auth_revocation_epoch,
                att_now,
                auth_revocation_epoch,
                CryptoProfile::Cnsa2_0,
                0,
                None,
                None,
                None,
                &DeterministicTestCustodyVerifier,
            ),
            Err(ProtectedSealError::Envelope(
                CustodyEnvelopeError::Integrity
            ))
        );
        assert!(matches!(
            CustodyAttestationAuthority::from_governance_registration(
                tenant.clone(),
                trusted_keys.clone(),
                &reg_attestation,
                gov_root,
                auth_issued_at,
                auth_expires_at,
                auth_revocation_epoch,
                att_now,
                auth_revocation_epoch,
                CryptoProfile::HybridDefenseInDepth,
                0,
                None,
                None,
                Some(AssuranceLabel::CnsaSingleFamily),
                &DeterministicTestCustodyVerifier,
            ),
            Err(ProtectedSealError::Policy(_))
        ));
        assert!(
            encode_custody_authority_registration_subject(
                &TenantId::nil(),
                CustodyAuthorityRole::EnvelopeAttestation,
                &trusted_keys,
                &gov_root.binding(),
                auth_issued_at,
                auth_expires_at,
                auth_revocation_epoch,
            )
            .is_err()
        );
        assert!(
            encode_custody_authority_registration_subject(
                &tenant,
                CustodyAuthorityRole::EnvelopeAttestation,
                &[],
                &gov_root.binding(),
                auth_issued_at,
                auth_expires_at,
                auth_revocation_epoch,
            )
            .is_err()
        );
        let mut bad_alg_keys = trusted_keys.clone();
        bad_alg_keys[0].algorithm.clear();
        assert!(
            encode_custody_authority_registration_subject(
                &tenant,
                CustodyAuthorityRole::EnvelopeAttestation,
                &bad_alg_keys,
                &gov_root.binding(),
                auth_issued_at,
                auth_expires_at,
                auth_revocation_epoch,
            )
            .is_err()
        );
        let mut bad_kid_keys = trusted_keys.clone();
        bad_kid_keys[0].key_id.clear();
        assert!(
            encode_custody_authority_registration_subject(
                &tenant,
                CustodyAuthorityRole::EnvelopeAttestation,
                &bad_kid_keys,
                &gov_root.binding(),
                auth_issued_at,
                auth_expires_at,
                auth_revocation_epoch,
            )
            .is_err()
        );
        let mut bad_pk_keys = trusted_keys.clone();
        bad_pk_keys[0].public_key.clear();
        assert!(
            encode_custody_authority_registration_subject(
                &tenant,
                CustodyAuthorityRole::EnvelopeAttestation,
                &bad_pk_keys,
                &gov_root.binding(),
                auth_issued_at,
                auth_expires_at,
                auth_revocation_epoch,
            )
            .is_err()
        );
        let mut dup_kid_keys = trusted_keys.clone();
        dup_kid_keys[1].key_id = dup_kid_keys[0].key_id.clone();
        assert!(
            encode_custody_authority_registration_subject(
                &tenant,
                CustodyAuthorityRole::EnvelopeAttestation,
                &dup_kid_keys,
                &gov_root.binding(),
                auth_issued_at,
                auth_expires_at,
                auth_revocation_epoch,
            )
            .is_err()
        );

        let attestation = sign_cosignature_envelope(
            SignatureDomain::CustodyAttestation,
            sig_suite,
            &subject,
            &signing_keys,
            &DeterministicTestGovernanceSigner,
        )
        .map_err(|_| ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity))?;

        let gov_root_binding = gov_root.binding();
        let verified_attested = verify_custody_attested_protected_envelope(
            &env,
            PayloadClass::EscrowSecret,
            &tenant,
            "ks-mne3-prod",
            1,
            "agent-01",
            "server-01",
            &store,
            &attestation,
            att_issued_at,
            att_expires_at,
            att_now,
            CryptoProfile::HybridDefenseInDepth,
            sig_suite,
            0,
            None,
            None,
            &gov_root_binding,
            None,
            &authority,
            auth_revocation_epoch,
            &DeterministicTestCustodyVerifier,
        )?;
        assert_eq!(verified_attested.envelope_ref(), verified.envelope_ref());
        assert_eq!(
            verified_attested.canonical_bytes(),
            verified.canonical_bytes()
        );
        assert_eq!(verified_attested.governance_trust_root(), gov_root_binding);
        assert_eq!(
            verified_attested.authority_revocation_epoch(),
            auth_revocation_epoch
        );
        assert_eq!(
            verified_attested.attestation_issued_at_unix_secs(),
            att_issued_at
        );
        assert_eq!(
            verified_attested.attestation_expires_at_unix_secs(),
            att_expires_at
        );

        // Authority revocation epoch floor advancement or expiry rejects verification even when
        // the envelope attestation itself is still within its validity window.
        assert!(
            verify_custody_attested_protected_envelope(
                &env,
                PayloadClass::EscrowSecret,
                &tenant,
                "ks-mne3-prod",
                1,
                "agent-01",
                "server-01",
                &store,
                &attestation,
                att_issued_at,
                att_expires_at,
                att_now,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                &gov_root_binding,
                None,
                &authority,
                auth_revocation_epoch + 1,
                &DeterministicTestCustodyVerifier,
            )
            .is_err()
        );

        // Attestation validity interval MUST nest inside the authority registration window
        // (`[authority.issued_at, authority.expires_at]`), even when `now` is valid in both.
        let env_digest = env
            .canonical_digest()
            .map_err(ProtectedSealError::Envelope)?;
        for (sub_issued, sub_expires, sub_now, expect_ok) in [
            (
                auth_issued_at - 1,
                auth_issued_at + 60,
                auth_issued_at,
                false,
            ),
            (auth_issued_at, auth_issued_at + 60, auth_issued_at, true),
            (
                auth_expires_at - 60,
                auth_expires_at,
                auth_expires_at - 1,
                true,
            ),
            (
                auth_expires_at - 60,
                auth_expires_at + 1,
                auth_expires_at - 1,
                false,
            ),
        ] {
            let nested_subject = encode_protected_envelope_attestation_subject(
                PayloadClass::EscrowSecret,
                &tenant,
                "ks-mne3-prod",
                1,
                "agent-01",
                "server-01",
                &env_digest,
                sub_issued,
                sub_expires,
            )?;
            let nested_att = sign_cosignature_envelope(
                SignatureDomain::CustodyAttestation,
                sig_suite,
                &nested_subject,
                &signing_keys,
                &DeterministicTestGovernanceSigner,
            )
            .map_err(|_| ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity))?;
            let res = verify_custody_attested_protected_envelope(
                &env,
                PayloadClass::EscrowSecret,
                &tenant,
                "ks-mne3-prod",
                1,
                "agent-01",
                "server-01",
                &store,
                &nested_att,
                sub_issued,
                sub_expires,
                sub_now,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                &gov_root_binding,
                None,
                &authority,
                auth_revocation_epoch,
                &DeterministicTestCustodyVerifier,
            );
            assert_eq!(res.is_ok(), expect_ok);
        }

        // Freshness boundaries: before issued_at and at/after expires_at are rejected fail-closed;
        // exact issued_at and expires_at - 1 succeed.
        assert!(
            verify_custody_attested_protected_envelope(
                &env,
                PayloadClass::EscrowSecret,
                &tenant,
                "ks-mne3-prod",
                1,
                "agent-01",
                "server-01",
                &store,
                &attestation,
                att_issued_at,
                att_expires_at,
                att_issued_at - 1,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                &gov_root_binding,
                None,
                &authority,
                auth_revocation_epoch,
                &DeterministicTestCustodyVerifier,
            )
            .is_err()
        );
        assert!(
            verify_custody_attested_protected_envelope(
                &env,
                PayloadClass::EscrowSecret,
                &tenant,
                "ks-mne3-prod",
                1,
                "agent-01",
                "server-01",
                &store,
                &attestation,
                att_issued_at,
                att_expires_at,
                att_expires_at,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                &gov_root_binding,
                None,
                &authority,
                auth_revocation_epoch,
                &DeterministicTestCustodyVerifier,
            )
            .is_err()
        );
        assert!(
            verify_custody_attested_protected_envelope(
                &env,
                PayloadClass::EscrowSecret,
                &tenant,
                "ks-mne3-prod",
                1,
                "agent-01",
                "server-01",
                &store,
                &attestation,
                att_issued_at,
                att_expires_at,
                att_issued_at,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                &gov_root_binding,
                None,
                &authority,
                auth_revocation_epoch,
                &DeterministicTestCustodyVerifier,
            )
            .is_ok()
        );
        assert!(
            verify_custody_attested_protected_envelope(
                &env,
                PayloadClass::EscrowSecret,
                &tenant,
                "ks-mne3-prod",
                1,
                "agent-01",
                "server-01",
                &store,
                &attestation,
                att_issued_at,
                att_expires_at,
                att_expires_at - 1,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                &gov_root_binding,
                None,
                &authority,
                auth_revocation_epoch,
                &DeterministicTestCustodyVerifier,
            )
            .is_ok()
        );

        // Mismatched expected_trust_root binding is rejected fail-closed.
        let alt_gov_register =
            munio_crypto::verify::GovernanceTrustRootRegister::from_configured_entries(
                alloc::vec![munio_crypto::verify::GovernanceTrustRootEntry {
                    root_epoch: 2,
                    governance_suite: sig_suite,
                    trusted_keys: gov_trusted_keys,
                },],
            )
            .map_err(|_| ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity))?;
        let alt_gov_binding = alt_gov_register.active_root().binding();
        assert!(
            verify_custody_attested_protected_envelope(
                &env,
                PayloadClass::EscrowSecret,
                &tenant,
                "ks-mne3-prod",
                1,
                "agent-01",
                "server-01",
                &store,
                &attestation,
                att_issued_at,
                att_expires_at,
                att_now,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                &alt_gov_binding,
                None,
                &authority,
                auth_revocation_epoch,
                &DeterministicTestCustodyVerifier,
            )
            .is_err()
        );

        // Signatures minted under TenantAuthorization must be rejected by CustodyAttestation.
        let tenant_auth_sig = sign_cosignature_envelope(
            SignatureDomain::TenantAuthorization,
            sig_suite,
            &subject,
            &signing_keys,
            &DeterministicTestGovernanceSigner,
        )
        .map_err(|_| ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity))?;
        assert!(
            verify_custody_attested_protected_envelope(
                &env,
                PayloadClass::EscrowSecret,
                &tenant,
                "ks-mne3-prod",
                1,
                "agent-01",
                "server-01",
                &store,
                &tenant_auth_sig,
                att_issued_at,
                att_expires_at,
                att_now,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                &gov_root_binding,
                None,
                &authority,
                auth_revocation_epoch,
                &DeterministicTestCustodyVerifier,
            )
            .is_err()
        );

        // Cross-tenant authority must be rejected fail-closed.
        let other_tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-ffffffffffff")
            .map_err(|_| ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity))?;
        let other_reg_subject = encode_custody_authority_registration_subject(
            &other_tenant,
            CustodyAuthorityRole::EnvelopeAttestation,
            &trusted_keys,
            &gov_root.binding(),
            auth_issued_at,
            auth_expires_at,
            auth_revocation_epoch,
        )?;
        let other_reg_attestation = sign_cosignature_envelope(
            SignatureDomain::CustodyAuthorityRegistration,
            sig_suite,
            &other_reg_subject,
            &gov_signing_keys,
            &DeterministicTestGovernanceSigner,
        )
        .map_err(|_| ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity))?;
        let other_authority = CustodyAttestationAuthority::from_governance_registration(
            other_tenant.clone(),
            trusted_keys,
            &other_reg_attestation,
            gov_root,
            auth_issued_at,
            auth_expires_at,
            auth_revocation_epoch,
            att_now,
            auth_revocation_epoch,
            CryptoProfile::HybridDefenseInDepth,
            0,
            None,
            None,
            None,
            &DeterministicTestCustodyVerifier,
        )?;
        assert!(
            verify_custody_attested_protected_envelope(
                &env,
                PayloadClass::EscrowSecret,
                &tenant,
                "ks-mne3-prod",
                1,
                "agent-01",
                "server-01",
                &store,
                &attestation,
                att_issued_at,
                att_expires_at,
                att_now,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                &gov_root_binding,
                None,
                &other_authority,
                auth_revocation_epoch,
                &DeterministicTestCustodyVerifier,
            )
            .is_err()
        );

        // Unprotected class, wrong subject, corrupted signature, and policy refusal all fail closed.
        assert!(
            verify_custody_attested_protected_envelope(
                &env,
                PayloadClass::Unprotected,
                &tenant,
                "ks-mne3-prod",
                1,
                "agent-01",
                "server-01",
                &store,
                &attestation,
                att_issued_at,
                att_expires_at,
                att_now,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                &gov_root_binding,
                None,
                &authority,
                auth_revocation_epoch,
                &DeterministicTestCustodyVerifier,
            )
            .is_err()
        );

        assert!(
            verify_custody_attested_protected_envelope(
                &tampered_env,
                PayloadClass::EscrowSecret,
                &tenant,
                "ks-mne3-prod",
                1,
                "agent-01",
                "server-01",
                &store,
                &attestation,
                att_issued_at,
                att_expires_at,
                att_now,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                &gov_root_binding,
                None,
                &authority,
                auth_revocation_epoch,
                &DeterministicTestCustodyVerifier,
            )
            .is_err()
        );

        let mut bad_sig_att = attestation.clone();
        bad_sig_att.components[0].signature[0] ^= 0xFF;
        assert!(
            verify_custody_attested_protected_envelope(
                &env,
                PayloadClass::EscrowSecret,
                &tenant,
                "ks-mne3-prod",
                1,
                "agent-01",
                "server-01",
                &store,
                &bad_sig_att,
                att_issued_at,
                att_expires_at,
                att_now,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                &gov_root_binding,
                None,
                &authority,
                auth_revocation_epoch,
                &DeterministicTestCustodyVerifier,
            )
            .is_err()
        );

        assert!(matches!(
            verify_custody_attested_protected_envelope(
                &env,
                PayloadClass::EscrowSecret,
                &tenant,
                "ks-mne3-prod",
                1,
                "agent-01",
                "server-01",
                &store,
                &attestation,
                att_issued_at,
                att_expires_at,
                att_now,
                CryptoProfile::Cnsa2_0,
                sig_suite,
                0,
                None,
                None,
                &gov_root_binding,
                None,
                &authority,
                auth_revocation_epoch,
                &DeterministicTestCustodyVerifier,
            ),
            Err(ProtectedSealError::Policy(_))
        ));

        // Non-unit epoch (`2`) propagates faithfully through `VerifiedProtectedEnvelope::recipient_keyset_epoch`.
        let (ks_epoch2, _sks_epoch2) =
            keypair_for_epoch(&tenant, 2, 10).map_err(ProtectedSealError::Keyset)?;
        let mut store_epoch2 = InMemoryCustodyStore::new();
        store_epoch2
            .insert(ks_epoch2)
            .map_err(ProtectedSealError::Keyset)?;
        let (sealed_epoch2, env_epoch2) = seal_protected_payload_inner::<EscrowSecret>(
            CryptoProfile::HybridDefenseInDepth,
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            0,
            None,
            None,
            None,
            None,
            tenant.clone(),
            "ks-mne3-prod",
            "agent-01",
            "server-01",
            b"meta-e2",
            b"escrow-epoch2",
            64,
            &store_epoch2,
            &backend,
            false,
        )?;
        let verified_epoch2 = verify_sealed_protected_envelope(
            &sealed_epoch2,
            &env_epoch2,
            &tenant,
            "ks-mne3-prod",
            "agent-01",
            "server-01",
            &store_epoch2,
        )?;
        assert_eq!(verified_epoch2.recipient_keyset_epoch(), 2);

        // Single-field carrier mismatches (tenant-only or keyset-only) fail closed with Integrity
        // BEFORE consulting the custody store (distinguishable from Keyset(NotFound)).
        let (other_tenant_store, _sks_other_tenant) =
            setup_store(&other_tenant).map_err(ProtectedSealError::Keyset)?;
        let (_sealed_other_tenant, env_other_tenant) = seal_protected_payload_inner::<EscrowSecret>(
            CryptoProfile::HybridDefenseInDepth,
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            0,
            None,
            None,
            None,
            None,
            other_tenant.clone(),
            "ks-mne3-prod",
            "agent-01",
            "server-01",
            b"meta-ot",
            b"other-tenant-secret",
            64,
            &other_tenant_store,
            &backend,
            false,
        )?;
        assert_eq!(
            verify_sealed_protected_envelope(
                &sealed,
                &env_other_tenant,
                &other_tenant,
                "ks-mne3-prod",
                "agent-01",
                "server-01",
                &store,
            ),
            Err(ProtectedSealError::Envelope(
                CustodyEnvelopeError::Integrity
            ))
        );

        let (ks_other_base, _sks_other_ks) =
            keypair_for_epoch(&tenant, 1, 20).map_err(ProtectedSealError::Keyset)?;
        let ks_other = RecipientKeySet::new(
            tenant.clone(),
            String::from("ks-other"),
            1,
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            ks_other_base.components().to_vec(),
        )
        .map_err(ProtectedSealError::Keyset)?;
        let mut other_ks_store = InMemoryCustodyStore::new();
        other_ks_store
            .insert(ks_other)
            .map_err(ProtectedSealError::Keyset)?;
        let (_sealed_other_ks, env_other_ks) = seal_protected_payload_inner::<EscrowSecret>(
            CryptoProfile::HybridDefenseInDepth,
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            0,
            None,
            None,
            None,
            None,
            tenant.clone(),
            "ks-other",
            "agent-01",
            "server-01",
            b"meta-ok",
            b"other-ks-secret",
            64,
            &other_ks_store,
            &backend,
            false,
        )?;
        assert_eq!(
            verify_sealed_protected_envelope(
                &sealed,
                &env_other_ks,
                &tenant,
                "ks-other",
                "agent-01",
                "server-01",
                &store,
            ),
            Err(ProtectedSealError::Envelope(
                CustodyEnvelopeError::Integrity
            ))
        );

        Ok(())
    }

    #[test]
    fn attestation_window_exact_max_ttl_and_boundary_rejections() -> Result<(), ProtectedSealError>
    {
        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")
            .map_err(|_| ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity))?;
        let digest = Sha512Digest::from_bytes([0x55; 64]);
        let issued = 1_796_083_200_u64;
        let max_expires = issued + MAX_PROTECTED_ENVELOPE_ATTESTATION_TTL_SECS;

        // Exact maximum TTL is accepted.
        let ok_subject = encode_protected_envelope_attestation_subject(
            PayloadClass::EscrowSecret,
            &tenant,
            "ks-boundary",
            1,
            "sender-a",
            "receiver-b",
            &digest,
            issued,
            max_expires,
        )?;
        assert!(!ok_subject.is_empty());

        // Zero issued_at, expires <= issued, and TTL > MAX are all rejected.
        for (i, e) in [
            (0, 60),
            (issued, issued),
            (issued, issued - 1),
            (issued, max_expires + 1),
        ] {
            assert_eq!(
                encode_protected_envelope_attestation_subject(
                    PayloadClass::EscrowSecret,
                    &tenant,
                    "ks-boundary",
                    1,
                    "sender-a",
                    "receiver-b",
                    &digest,
                    i,
                    e,
                ),
                Err(ProtectedSealError::Envelope(
                    CustodyEnvelopeError::Integrity
                ))
            );
        }
        Ok(())
    }

    #[test]
    fn verified_protected_envelope_policy_recheck_enforces_root_epoch_and_window()
    -> Result<(), ProtectedSealError> {
        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")
            .map_err(|_| ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity))?;
        let make_binding = |seed: u8| -> Result<GovernanceTrustRootBinding, ProtectedSealError> {
            let sig_suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
            let keys: Vec<TrustedComponentKey> = sig_suite
                .component_algorithms()
                .iter()
                .enumerate()
                .map(|(idx, alg)| TrustedComponentKey {
                    algorithm: String::from(*alg),
                    key_id: alloc::format!("policy-recheck-{seed}-{idx}"),
                    public_key: alloc::vec![seed; 32],
                })
                .collect();
            let reg = GovernanceTrustRootRegister::from_configured_entries(alloc::vec![
                GovernanceTrustRootEntry {
                    root_epoch: 3,
                    governance_suite: sig_suite,
                    trusted_keys: keys,
                },
            ])
            .map_err(|_| ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity))?;
            Ok(reg.active_root().binding())
        };
        let root_a = make_binding(0xA1)?;
        let root_b = make_binding(0xB2)?;
        let envelope_ref = EncryptedEnvelopeRef::new(
            MNE3_SUITE_ID,
            PayloadClass::EscrowSecret,
            tenant,
            String::from("ks-policy"),
            1,
            Sha512Digest::from_bytes([0x33; 64]),
        )
        .map_err(ProtectedSealError::Protection)?;
        let witness = VerifiedProtectedEnvelope {
            envelope_ref,
            canonical_bytes: vec![0x01, 0x02],
            governance_trust_root: root_a,
            authority_revocation_epoch: 5,
            attestation_issued_at_unix_secs: 1_000,
            attestation_expires_at_unix_secs: 2_000,
        };
        assert_eq!(witness.governance_trust_root(), root_a);
        assert_eq!(witness.authority_revocation_epoch(), 5);
        assert_eq!(witness.attestation_issued_at_unix_secs(), 1_000);
        assert_eq!(witness.attestation_expires_at_unix_secs(), 2_000);

        // Exact inclusive lower bound, exact epoch match, and valid upper bound - 1 pass.
        assert!(witness.is_valid_for_policy(root_a, 5, 1_000));
        assert!(witness.is_valid_for_policy(root_a, 1, 1_999));

        // Zero min_authority_revocation_epoch, wrong root, revoked epoch, and out-of-window timestamps fail.
        assert!(!witness.is_valid_for_policy(root_a, 0, 1_500));
        assert!(!witness.is_valid_for_policy(root_b, 5, 1_500));
        assert!(!witness.is_valid_for_policy(root_a, 6, 1_500));
        assert!(!witness.is_valid_for_policy(root_a, 5, 999));
        assert!(!witness.is_valid_for_policy(root_a, 5, 2_000));
        Ok(())
    }
}

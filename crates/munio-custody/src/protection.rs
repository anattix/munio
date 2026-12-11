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

use munio_contracts::envelope_frame::{
    ChunkKind, MAX_CHUNKS, MAX_LP_LEN, check_component_order, write_lp,
};
use munio_contracts::ids::{MunioExitCode, TenantId};
use munio_contracts::protection::{
    AssertedCustodySeal, EncryptedEnvelopeRef, MNE3_SUITE_ID, PayloadClass, ProtectedClass,
    ProtectionError, Sealed,
};
use munio_crypto::registry::{
    AssuranceLabel, CRYPTO_PROFILE_UNAVAILABLE_CODE, CryptoPolicyError, CryptoProfile,
    EnvelopeSuite, GovernanceTrustRootBinding, StopGateLimitation, SuiteAvailability,
    VerifiedProfileException, VerifiedProfileSelection, validate_envelope_policy,
};

use crate::kdf::SHA512_DIGEST_LEN;
use crate::keyset::{CustodyKeysetError, RecipientCustodyStore, RecipientKeySet};
use crate::mne::{
    AeadCipher, CustodyEnvelopeError, EncryptedEnvelope, KemComponent, MAX_CHUNK_PLAINTEXT_LEN,
    RecipientSecretComponent, expected_ciphertext_len, open_envelope,
};
use crate::secret::SecretVec;

const PROTECTED_HEADER_PREFIX: &[u8] = b"munio/protected-header/01";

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

fn encode_protected_envelope_header(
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

fn read_lp<'a>(input: &'a [u8], offset: &mut usize) -> Result<&'a [u8], ProtectedSealError> {
    let invalid = || ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity);
    let len_end = offset.checked_add(4).ok_or_else(invalid)?;
    let len_bytes: [u8; 4] = input
        .get(*offset..len_end)
        .ok_or_else(invalid)?
        .try_into()
        .map_err(|_| invalid())?;
    let len = usize::try_from(u32::from_be_bytes(len_bytes)).map_err(|_| invalid())?;
    if len > MAX_LP_LEN {
        return Err(invalid());
    }
    let data_end = len_end.checked_add(len).ok_or_else(invalid)?;
    let data = input.get(len_end..data_end).ok_or_else(invalid)?;
    *offset = data_end;
    Ok(data)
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
    expected_public_header: &[u8],
) -> Result<(), ProtectedSealError> {
    let invalid = || ProtectedSealError::Envelope(CustodyEnvelopeError::Integrity);
    if envelope.suite != EnvelopeSuite::Mne3X25519MlKem768Hqc3
        || envelope.sender_id != expected_sender_id
        || envelope.receiver_id != expected_receiver_id
        || envelope.public_header.as_slice() != expected_public_header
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

    let chunk_count = u64::try_from(envelope.chunks.len()).map_err(|_| invalid())?;
    if chunk_count > MAX_CHUNKS {
        return Err(invalid());
    }
    let max_chunk_len = u64::try_from(MAX_CHUNK_PLAINTEXT_LEN).map_err(|_| invalid())?;
    for (idx, chunk) in envelope.chunks.iter().enumerate() {
        let expected_index = u64::try_from(idx).map_err(|_| invalid())?;
        let expected_kind = if idx + 1 == envelope.chunks.len() {
            ChunkKind::Final
        } else {
            ChunkKind::Intermediate
        };
        if chunk.index != expected_index
            || chunk.kind != expected_kind
            || chunk.plaintext_len > max_chunk_len
            || u64::try_from(chunk.ciphertext.len()).map_err(|_| invalid())? != chunk.plaintext_len
        {
            return Err(invalid());
        }
    }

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

    validate_sealed_envelope_structure(&envelope, sender_id, receiver_id, &effective_header)?;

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
        ML_KEM_768_CIPHERTEXT_LEN, RecipientPublicComponent, X25519_CIPHERTEXT_LEN, seal_envelope,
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
            validate_sealed_envelope_structure(&env_exact_count, "agent-01", "server-01", b"hdr"),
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
            validate_sealed_envelope_structure(&env_over_count, "agent-01", "server-01", b"hdr"),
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
            validate_sealed_envelope_structure(&env_exact_len, "agent-01", "server-01", b"hdr"),
            Ok(())
        );

        let mut env_over_len = env_exact_len;
        env_over_len.chunks[0].plaintext_len = max_len_u64 + 1;
        env_over_len.chunks[0].ciphertext.push(0xCC);
        assert_eq!(
            validate_sealed_envelope_structure(&env_over_len, "agent-01", "server-01", b"hdr"),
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
}

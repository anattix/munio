//! Per-object storage key wrapping, KEK rotation, ciphertext-preserving rewrap, revision-advancing
//! re-encryption, approved irreversible key destruction, and `mne3` escrow delegation.
//!
//! Storage encryption protects unprotected storage objects and adds defense-in-depth wrapping
//! around already-`mne3`-sealed, custody-verified protected envelopes
//! ([`VerifiedProtectedEnvelope`]). It **never** substitutes for
//! `mne3-x25519-mlkem768-hqc3-r20261012-01` end-to-end payload protection.
//!
//! # Key-wrapping nonce safety and ring freshness
//!
//! Callers never supply raw DEKs or AEAD nonces. Instead, every object seal draws a single
//! 64-byte CSPRNG block `(object_seed[32] || dek_wrap_salt[32])` from a [`StorageEntropySource`],
//! rejects all-zero, all-identical-byte, and duplicate-half draws fail-closed, and derives the
//! per-object 256-bit DEK and 96-bit object AEAD nonce via `HKDF-SHA-512` over
//! `(salt = dek_wrap_salt, ikm = object_seed)` using distinct domain separation labels. Each KEK
//! wrap or DEK rewrap likewise draws a fresh 256-bit salt (rejecting degenerate outputs and
//! identical salt reuse on rewrap) and derives a one-time wrapping key and 96-bit AEAD nonce via
//! `HKDF-SHA-512` over `(kek, dek_wrap_salt)`. Production callers MUST back
//! [`StorageEntropySource`] with a non-repeating cryptographic RNG (platform CSPRNG or HSM RNG):
//! structural degeneracy checks catch stuck/constant stubs, whereas per-seal DEK/nonce/salt
//! uniqueness relies on the collision resistance of non-repeating 256-bit CSPRNG output rather
//! than unbounded in-memory tracking so [`StorageKekRing`] retains `O(versions)` memory.
//! Multi-node or long-lived callers must reload authoritative KEK ring metadata
//! (`min_decryption_version`, active/destroyed versions, and an independently persisted monotonic
//! [`RestoredKekAnchor`] freshness and key fingerprint anchor) and pass the authoritative
//! persisted `(expected_object_id, expected_payload_class, expected_revision)` into
//! [`StorageKekRing::unwrap_object`], [`StorageKekRing::rewrap_dek`], and
//! [`StorageKekRing::reencrypt_object`] to prevent stale-ring decryption, same-revision record
//! substitution, or object rollback.

use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};
use std::collections::{BTreeMap, BTreeSet};

use munio_contracts::digest::{Sha256Digest, Sha512Digest};
use munio_contracts::envelope_frame::write_lp;
use munio_contracts::ids::TenantId;
use munio_contracts::protection::{EscrowSecret, PayloadClass, Sealed};
use munio_crypto::digest::{try_sha256, try_sha512};
use munio_crypto::registry::{
    AssuranceLabel, CryptoProfile, EnvelopeSuite, GovernanceTrustRootBinding, SignatureDomain,
    SignatureSuite, VerifiedProfileException, VerifiedProfileSelection,
};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::scrub::ct_eq_slices;
use munio_crypto::verify::{
    CoSignatureEnvelope, GovernanceTrustRoot, TrustedComponentKey, governance_suite_admits_profile,
    verify_cosignature_envelope_with_policy,
};
use munio_custody::kdf::{hkdf_expand_sha512, hkdf_extract_sha512};
use munio_custody::keyset::RecipientCustodyStore;
use munio_custody::mne::{AEAD_SUITE_AES_256_GCM, AEAD_TAG_LEN, AeadCipher, EncryptedEnvelope};
use munio_custody::protection::{
    CustodyAuthorityRole, ProtectedEnvelopeBackend, VerifiedProtectedEnvelope,
    encode_custody_authority_registration_subject, seal_protected_payload,
};
use munio_custody::secret::SecretBytes;

use crate::auth::{ClockJumpPolicy, IdleClockAdvanceAudit, TrustedClock, is_all_zero_ct};
use crate::error::SecretsError;
use crate::reference::{SecretMaterial, validate_secret_path};

const STORAGE_DEK_AAD_PREFIX: &[u8] = b"munio/secrets/storage-dek/01";
const STORAGE_OBJECT_AAD_PREFIX: &[u8] = b"munio/secrets/storage-obj/01";
const KEY_DESTRUCTION_APPROVAL_PREFIX: &[u8] = b"munio/secrets/key-destruction-approval/01";
const MIN_DECRYPTION_FLOOR_APPROVAL_PREFIX: &[u8] =
    b"munio/secrets/min-decryption-floor-approval/01";
const AUTHORITY_REVOCATION_FLOOR_APPROVAL_PREFIX: &[u8] =
    b"munio/secrets/authority-revocation-floor-approval/01";
const KEK_FINGERPRINT_PREFIX: &[u8] = b"munio/secrets/kek-fingerprint/01";
const KEK_MATERIAL_FINGERPRINT_PREFIX: &[u8] = b"munio/secrets/kek-material-fingerprint/01";
const CONSUMED_APPROVAL_IDS_DIGEST_PREFIX: &[u8] = b"munio/secrets/consumed-approval-ids/01";
const HKDF_WRAP_KEY_INFO: &[u8] = b"munio/secrets/kek-wrap-key/01";
const HKDF_WRAP_NONCE_INFO: &[u8] = b"munio/secrets/kek-wrap-nonce/01";
const HKDF_OBJECT_DEK_INFO: &[u8] = b"munio/secrets/object-dek/01";
const HKDF_OBJECT_NONCE_INFO: &[u8] = b"munio/secrets/object-nonce/01";
const HKDF_EFFECTIVE_WRAP_SALT_INFO: &[u8] = b"munio/secrets/effective-wrap-salt/01";
const HKDF_REWRAP_SALT_INFO: &[u8] = b"munio/secrets/rewrap-salt/01";

const WRAPPED_STORAGE_OBJECT_MAGIC: &[u8; 8] = b"MNWSO001";
const WRAPPED_STORAGE_OBJECT_VERSION: u16 = 1;
const MAX_STORAGE_OBJECT_ID_LEN: usize = 512;
const MAX_WRAPPED_DEK_BYTES: usize = 256;
const MAX_STORAGE_CIPHERTEXT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum number of KEK versions supported by a single [`StorageKekRing`] across both rotation
/// and restoration.
pub const MAX_KEK_VERSIONS: usize = 10_000;
/// Maximum number of consumed single-use tenant-authorization approval identifiers tracked by a
/// single [`StorageKekRing`] (covering both floor-advance and key-destruction ceremonies across
/// up to [`MAX_KEK_VERSIONS`] versions).
pub const MAX_CONSUMED_APPROVAL_IDS: usize = MAX_KEK_VERSIONS * 2;
/// Maximum admitted validity window for a signed [`KeyDestructionApproval`] or
/// [`MinDecryptionFloorApproval`] (`24` hours).
pub const MAX_KEY_DESTRUCTION_APPROVAL_TTL_SECS: u64 = 86_400;
/// Minimum admitted automatic KEK rotation period (`3_600` seconds = 1 hour) so misconfigured
/// short cadences cannot rapidly exhaust [`MAX_KEK_VERSIONS`] (`10_000` versions).
pub const MIN_AUTO_ROTATE_PERIOD_SECS: u64 = 3_600;
/// Maximum admitted automatic KEK rotation period (`365` days) so storage rings cannot effectively
/// disable rotation or trigger near-`u64::MAX` deadline overflow.
pub const MAX_AUTO_ROTATE_PERIOD_SECS: u64 = 365 * 86_400;
const MAX_APPROVAL_RECORD_ID_LEN: usize = 256;

/// Cryptographic AEAD suite pinned to a [`StorageKekRing`] and every [`WrappedStorageObject`] it
/// seals, unwraps, rewraps, or re-encrypts.
///
/// The canonical suite identifier is encoded into the `MNWSO001` wire format and authenticated in
/// both DEK-wrapping and object-payload AAD so callers can never mix incompatible AEAD
/// implementations against the same ring or wrapped object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum StorageAeadSuite {
    /// `AES-256-GCM` (`aes-256-gcm`), matching `munio-custody` envelope AEAD framing.
    #[default]
    Aes256Gcm,
}

impl StorageAeadSuite {
    /// Canonical wire and AAD identifier for this storage AEAD suite.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aes256Gcm => AEAD_SUITE_AES_256_GCM,
        }
    }

    /// Parse a canonical storage AEAD suite identifier fail-closed.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            AEAD_SUITE_AES_256_GCM => Some(Self::Aes256Gcm),
            _ => None,
        }
    }
}

/// Cryptographic randomness source required by [`StorageKekRing`] to generate per-object DEKs,
/// per-object AEAD nonces, and per-wrap 256-bit HKDF salts.
///
/// # Security contract
///
/// Production implementations MUST back this trait with a cryptographic, non-repeating entropy
/// source (such as the platform CSPRNG or an HSM hardware RNG). [`StorageKekRing`] performs
/// fail-closed structural sanity checks (rejecting all-zero, all-identical-byte, duplicate-half,
/// and same-salt rewrap outputs) to catch broken stubs, but cannot detect a subtly repeating or
/// deterministic PRNG across separate seals; per-object DEK, AEAD nonce, and 256-bit wrap-salt
/// uniqueness relies on the non-repeating collision resistance of the backing CSPRNG/HSM RNG.
pub trait StorageEntropySource {
    /// Fill `out` with fresh cryptographic random bytes.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::StorageIntegrityFailure`] if the underlying CSPRNG or HSM RNG
    /// fails.
    fn fill_random(&self, out: &mut [u8]) -> Result<(), SecretsError>;
}

/// Non-short-circuiting branchless accumulator check for empty or degenerate (all-identical-byte)
/// entropy buffers (hardened with [`core::hint::black_box`] against short-circuiting).
fn is_degenerate_entropy(bytes: &[u8]) -> bool {
    let Some(&first) = bytes.first() else {
        return true;
    };
    let first = core::hint::black_box(first);
    let mut diff = 0u8;
    for &b in &bytes[1..] {
        diff |= core::hint::black_box(b) ^ first;
    }
    core::hint::black_box(diff) == 0
}

fn derive_effective_wrap_salt(
    raw_entropy: &SecretBytes<64>,
    tenant_id: &TenantId,
    ring_instance_id: &str,
    key_name: &str,
    object_id: &str,
    object_revision: u64,
) -> Result<[u8; 32], SecretsError> {
    let err = || {
        SecretsError::StorageIntegrityFailure("HKDF-SHA-512 effective wrap salt derivation failed")
    };
    let ctx = encode_object_hkdf_info(
        HKDF_EFFECTIVE_WRAP_SALT_INFO,
        tenant_id,
        ring_instance_id,
        key_name,
        object_id,
        object_revision,
    )?;
    let ctx_salt = try_sha256(&ctx).map_err(|_| err())?;
    let prk =
        hkdf_extract_sha512(ctx_salt.as_bytes(), raw_entropy.as_slice()).map_err(|_| err())?;
    let mut salt = [0u8; 32];
    hkdf_expand_sha512(prk.as_slice(), HKDF_EFFECTIVE_WRAP_SALT_INFO, &mut salt)
        .map_err(|_| err())?;
    if is_degenerate_entropy(&salt) {
        return Err(SecretsError::StorageIntegrityFailure(
            "derived effective KEK wrap salt failed integrity check",
        ));
    }
    Ok(salt)
}

#[expect(
    clippy::too_many_arguments,
    reason = "DEK rewrap salt derivation explicitly binds fresh 64-byte entropy, prior wrap salt, tenant, ring instance, key name, active KEK version, object_id, and object_revision"
)]
fn derive_rewrap_salt(
    raw_entropy: &SecretBytes<64>,
    prior_wrap_salt: &[u8; 32],
    tenant_id: &TenantId,
    ring_instance_id: &str,
    key_name: &str,
    kek_version: u64,
    object_id: &str,
    object_revision: u64,
) -> Result<[u8; 32], SecretsError> {
    let half_a = &raw_entropy.as_slice()[..32];
    let half_b = &raw_entropy.as_slice()[32..];
    if is_degenerate_entropy(half_a)
        || is_degenerate_entropy(half_b)
        || ct_eq_slices(half_a, half_b)
    {
        return Err(SecretsError::StorageIntegrityFailure(
            "entropy source produced degenerate or repeating KEK rewrap entropy",
        ));
    }
    if ct_eq_slices(half_a, prior_wrap_salt) || ct_eq_slices(half_b, prior_wrap_salt) {
        return Err(SecretsError::StorageIntegrityFailure(
            "entropy source repeated existing KEK wrap salt during rewrap",
        ));
    }
    let err =
        || SecretsError::StorageIntegrityFailure("HKDF-SHA-512 rewrap salt derivation failed");
    let info = encode_kek_wrap_hkdf_info(
        HKDF_REWRAP_SALT_INFO,
        tenant_id,
        ring_instance_id,
        key_name,
        kek_version,
        object_id,
        object_revision,
    )?;
    let prk = hkdf_extract_sha512(prior_wrap_salt, raw_entropy.as_slice()).map_err(|_| err())?;
    let mut new_salt = [0u8; 32];
    hkdf_expand_sha512(prk.as_slice(), &info, &mut new_salt).map_err(|_| err())?;
    validate_derived_rewrap_salt(&new_salt, prior_wrap_salt)?;
    Ok(new_salt)
}

fn validate_derived_rewrap_salt(
    new_salt: &[u8; 32],
    prior_wrap_salt: &[u8; 32],
) -> Result<(), SecretsError> {
    if is_degenerate_entropy(new_salt) || ct_eq_slices(new_salt, prior_wrap_salt) {
        return Err(SecretsError::StorageIntegrityFailure(
            "derived KEK rewrap salt failed integrity check",
        ));
    }
    Ok(())
}

fn encode_object_hkdf_info(
    label: &[u8],
    tenant_id: &TenantId,
    ring_instance_id: &str,
    key_name: &str,
    object_id: &str,
    object_revision: u64,
) -> Result<Vec<u8>, SecretsError> {
    let err = || SecretsError::StorageIntegrityFailure("failed to encode object HKDF context");
    let mut out = Vec::new();
    write_lp(&mut out, label).map_err(|_| err())?;
    write_lp(&mut out, tenant_id.as_str().as_bytes()).map_err(|_| err())?;
    write_lp(&mut out, ring_instance_id.as_bytes()).map_err(|_| err())?;
    write_lp(&mut out, key_name.as_bytes()).map_err(|_| err())?;
    write_lp(&mut out, object_id.as_bytes()).map_err(|_| err())?;
    out.extend_from_slice(&object_revision.to_be_bytes());
    Ok(out)
}

fn encode_kek_wrap_hkdf_info(
    label: &[u8],
    tenant_id: &TenantId,
    ring_instance_id: &str,
    key_name: &str,
    kek_version: u64,
    object_id: &str,
    object_revision: u64,
) -> Result<Vec<u8>, SecretsError> {
    let err = || SecretsError::StorageIntegrityFailure("failed to encode KEK wrap HKDF context");
    let mut out = Vec::new();
    write_lp(&mut out, label).map_err(|_| err())?;
    write_lp(&mut out, tenant_id.as_str().as_bytes()).map_err(|_| err())?;
    write_lp(&mut out, ring_instance_id.as_bytes()).map_err(|_| err())?;
    write_lp(&mut out, key_name.as_bytes()).map_err(|_| err())?;
    out.extend_from_slice(&kek_version.to_be_bytes());
    write_lp(&mut out, object_id.as_bytes()).map_err(|_| err())?;
    out.extend_from_slice(&object_revision.to_be_bytes());
    Ok(out)
}

fn validate_derived_object_key_material(
    dek: &SecretBytes<32>,
    object_nonce: &[u8; 12],
    dek_wrap_salt: &[u8; 32],
) -> Result<(), SecretsError> {
    if is_all_zero_ct(dek.as_slice())
        || is_all_zero_ct(object_nonce)
        || ct_eq_slices(dek.as_slice(), dek_wrap_salt)
    {
        return Err(SecretsError::StorageIntegrityFailure(
            "derived per-object DEK or nonce failed integrity check",
        ));
    }
    Ok(())
}

fn derive_object_key_material(
    object_seed: &SecretBytes<32>,
    dek_wrap_salt: &[u8; 32],
    tenant_id: &TenantId,
    ring_instance_id: &str,
    key_name: &str,
    object_id: &str,
    object_revision: u64,
) -> Result<(Box<SecretBytes<32>>, [u8; 12]), SecretsError> {
    if is_degenerate_entropy(object_seed.as_slice())
        || is_degenerate_entropy(dek_wrap_salt)
        || ct_eq_slices(object_seed.as_slice(), dek_wrap_salt)
    {
        return Err(SecretsError::StorageIntegrityFailure(
            "entropy source produced degenerate or repeating object entropy",
        ));
    }
    let prk = hkdf_extract_sha512(dek_wrap_salt, object_seed.as_slice()).map_err(|_| {
        SecretsError::StorageIntegrityFailure("HKDF-SHA-512 object key extract failed")
    })?;
    let dek_info = encode_object_hkdf_info(
        HKDF_OBJECT_DEK_INFO,
        tenant_id,
        ring_instance_id,
        key_name,
        object_id,
        object_revision,
    )?;
    let nonce_info = encode_object_hkdf_info(
        HKDF_OBJECT_NONCE_INFO,
        tenant_id,
        ring_instance_id,
        key_name,
        object_id,
        object_revision,
    )?;
    let dek = SecretBytes::<32>::try_boxed_from_filled(|dst| {
        hkdf_expand_sha512(prk.as_slice(), &dek_info, dst).map_err(|_| {
            SecretsError::StorageIntegrityFailure("HKDF-SHA-512 object DEK expand failed")
        })
    })?;
    let mut object_nonce = [0u8; 12];
    hkdf_expand_sha512(prk.as_slice(), &nonce_info, &mut object_nonce).map_err(|_| {
        SecretsError::StorageIntegrityFailure("HKDF-SHA-512 object nonce expand failed")
    })?;
    validate_derived_object_key_material(&dek, &object_nonce, dek_wrap_salt)?;
    Ok((dek, object_nonce))
}

#[expect(
    clippy::too_many_arguments,
    reason = "KEK wrap subkey derivation explicitly binds KEK, per-wrap salt, tenant, ring instance, key name, KEK version, object_id, and object_revision"
)]
fn derive_kek_wrap_material(
    kek: &SecretBytes<32>,
    salt: &[u8; 32],
    tenant_id: &TenantId,
    ring_instance_id: &str,
    key_name: &str,
    kek_version: u64,
    object_id: &str,
    object_revision: u64,
) -> Result<(Box<SecretBytes<32>>, [u8; 12]), SecretsError> {
    if is_all_zero_ct(salt) {
        return Err(SecretsError::StorageIntegrityFailure(
            "storage KEK wrap salt must not be all-zero",
        ));
    }
    let prk = hkdf_extract_sha512(salt, kek.as_slice())
        .map_err(|_| SecretsError::StorageIntegrityFailure("HKDF-SHA-512 extract failed"))?;
    let key_info = encode_kek_wrap_hkdf_info(
        HKDF_WRAP_KEY_INFO,
        tenant_id,
        ring_instance_id,
        key_name,
        kek_version,
        object_id,
        object_revision,
    )?;
    let nonce_info = encode_kek_wrap_hkdf_info(
        HKDF_WRAP_NONCE_INFO,
        tenant_id,
        ring_instance_id,
        key_name,
        kek_version,
        object_id,
        object_revision,
    )?;
    let wrap_key = SecretBytes::<32>::try_boxed_from_filled(|dst| {
        hkdf_expand_sha512(prk.as_slice(), &key_info, dst).map_err(|_| {
            SecretsError::StorageIntegrityFailure("HKDF-SHA-512 wrap key expand failed")
        })
    })?;
    let mut wrap_nonce = [0u8; 12];
    hkdf_expand_sha512(prk.as_slice(), &nonce_info, &mut wrap_nonce).map_err(|_| {
        SecretsError::StorageIntegrityFailure("HKDF-SHA-512 wrap nonce expand failed")
    })?;
    validate_derived_wrap_material(wrap_key.as_slice(), &wrap_nonce)?;
    Ok((wrap_key, wrap_nonce))
}

fn validate_derived_wrap_material(
    wrap_key: &[u8],
    wrap_nonce: &[u8; 12],
) -> Result<(), SecretsError> {
    if is_all_zero_ct(wrap_key) || is_all_zero_ct(wrap_nonce) {
        return Err(SecretsError::StorageIntegrityFailure(
            "derived KEK wrap key or nonce was unexpectedly all-zero",
        ));
    }
    Ok(())
}

/// Typed security controls enforced on every storage KEK ring.
///
/// Convergent encryption, key export, and plaintext key backup are unconditionally forbidden.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageEncryptionControls {
    /// Lowest KEK version permitted to decrypt existing objects (`>= 1`).
    pub min_decryption_version: u64,
    /// Policy compatibility floor requiring the active latest KEK version to be at least this
    /// version (`min_decryption_version <= min_encryption_version <= latest_version`). Because
    /// [`StorageKekRing`] always wraps new objects under `latest_version`, this acts as a
    /// minimum-version admission floor rather than selecting an older encryption version.
    pub min_encryption_version: u64,
    /// Configured automatic rotation cadence in seconds (`> 0`).
    pub auto_rotate_period_secs: u64,
    /// Convergent encryption toggle (must always be `false`).
    pub convergent_encryption: bool,
    /// Raw KEK export toggle (must always be `false`).
    pub exportable: bool,
    /// Plaintext KEK backup toggle (must always be `false`).
    pub allow_plaintext_backup: bool,
}

impl StorageEncryptionControls {
    /// Construct compliant default storage encryption controls.
    #[must_use]
    pub const fn standard(auto_rotate_period_secs: u64) -> Self {
        Self {
            min_decryption_version: 1,
            min_encryption_version: 1,
            auto_rotate_period_secs,
            convergent_encryption: false,
            exportable: false,
            allow_plaintext_backup: false,
        }
    }

    /// Validate all storage encryption control invariants fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::ConvergentEncryptionForbidden`] if `convergent_encryption` is true,
    /// or [`SecretsError::StorageConfigurationError`] if exportable/plaintext-backup/version/rotation
    /// constraints are violated.
    pub const fn validate(self) -> Result<(), SecretsError> {
        if self.convergent_encryption {
            return Err(SecretsError::ConvergentEncryptionForbidden);
        }
        if self.exportable {
            return Err(SecretsError::StorageConfigurationError(
                "storage KEKs must not be exportable",
            ));
        }
        if self.allow_plaintext_backup {
            return Err(SecretsError::StorageConfigurationError(
                "plaintext backup of storage KEKs is forbidden",
            ));
        }
        if self.min_decryption_version == 0 {
            return Err(SecretsError::StorageConfigurationError(
                "min_decryption_version must be >= 1",
            ));
        }
        if self.min_encryption_version < self.min_decryption_version {
            return Err(SecretsError::StorageConfigurationError(
                "min_encryption_version must be >= min_decryption_version",
            ));
        }
        if self.auto_rotate_period_secs < MIN_AUTO_ROTATE_PERIOD_SECS
            || self.auto_rotate_period_secs > MAX_AUTO_ROTATE_PERIOD_SECS
        {
            return Err(SecretsError::StorageConfigurationError(
                "auto_rotate_period_secs must be within 3600..=31536000 seconds",
            ));
        }
        Ok(())
    }
}

/// Lifecycle state of an individual KEK version inside a [`StorageKekRing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyLifecycleState {
    /// Current active encryption and decryption version.
    Active,
    /// Superseded version retained for decryption while `>= min_decryption_version`.
    DecryptOnly,
    /// Irreversibly destroyed version with zeroed key material.
    Destroyed,
}

fn validate_approval_record_id(approval_record_id: &str) -> Result<(), SecretsError> {
    if approval_record_id.is_empty()
        || approval_record_id.len() > MAX_APPROVAL_RECORD_ID_LEN
        || !approval_record_id.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(SecretsError::KeyRetirementUnapproved(
            "key destruction requires a non-empty bounded printable ASCII approval_record_id",
        ));
    }
    Ok(())
}

/// Encode the canonical domain-separated subject signed in [`SignatureDomain::TenantAuthorization`]
/// to authorize irreversible destruction of a specific retired KEK version on a specific ring
/// incarnation (`ring_instance_id` + `ring_genesis_fingerprint`), `min_decryption_version` policy
/// state, and bounded approval validity window.
///
/// # Errors
///
/// Returns [`SecretsError::KeyRetirementUnapproved`] if inputs are malformed, policy thresholds or
/// validity windows are invalid, `ring_genesis_fingerprint` is all-zero, or length-prefixed
/// encoding overflows.
#[expect(
    clippy::too_many_arguments,
    reason = "Canonical key destruction approval subject explicitly binds tenant, ring instance, genesis fingerprint, key, version, min_decryption_version, record ID, validity window, and verification flags"
)]
pub fn encode_key_destruction_approval_subject(
    tenant_id: &TenantId,
    ring_instance_id: &str,
    ring_genesis_fingerprint: Sha256Digest,
    key_name: &str,
    version: u64,
    expected_min_decryption_version: u64,
    approval_record_id: &str,
    issued_at_secs: u64,
    expires_at_secs: u64,
    dependency_inventory_verified: bool,
    backup_restore_verified: bool,
) -> Result<Vec<u8>, SecretsError> {
    if tenant_id.is_nil() || version == 0 {
        return Err(SecretsError::KeyRetirementUnapproved(
            "key destruction approval subject requires non-nil tenant and version >= 1",
        ));
    }
    if is_all_zero_ct(ring_genesis_fingerprint.as_bytes()) {
        return Err(SecretsError::KeyRetirementUnapproved(
            "key destruction approval subject requires non-zero ring_genesis_fingerprint",
        ));
    }
    if expected_min_decryption_version <= version {
        return Err(SecretsError::KeyRetirementUnapproved(
            "key destruction approval subject requires expected_min_decryption_version > version",
        ));
    }
    validate_secret_path(ring_instance_id).map_err(|_| {
        SecretsError::KeyRetirementUnapproved(
            "key destruction approval ring_instance_id is invalid",
        )
    })?;
    validate_secret_path(key_name).map_err(|_| {
        SecretsError::KeyRetirementUnapproved("key destruction approval key_name is invalid")
    })?;
    validate_approval_record_id(approval_record_id)?;
    if expires_at_secs <= issued_at_secs
        || expires_at_secs.saturating_sub(issued_at_secs) > MAX_KEY_DESTRUCTION_APPROVAL_TTL_SECS
    {
        return Err(SecretsError::KeyRetirementUnapproved(
            "key destruction approval validity window must be within 1..=86400 seconds",
        ));
    }
    let err = |_| SecretsError::KeyRetirementUnapproved("failed to encode key destruction subject");
    let mut out = Vec::new();
    write_lp(&mut out, KEY_DESTRUCTION_APPROVAL_PREFIX).map_err(err)?;
    write_lp(&mut out, tenant_id.as_str().as_bytes()).map_err(err)?;
    write_lp(&mut out, ring_instance_id.as_bytes()).map_err(err)?;
    out.extend_from_slice(ring_genesis_fingerprint.as_bytes());
    write_lp(&mut out, key_name.as_bytes()).map_err(err)?;
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&expected_min_decryption_version.to_be_bytes());
    write_lp(&mut out, approval_record_id.as_bytes()).map_err(err)?;
    out.extend_from_slice(&issued_at_secs.to_be_bytes());
    out.extend_from_slice(&expires_at_secs.to_be_bytes());
    out.push(u8::from(dependency_inventory_verified));
    out.push(u8::from(backup_restore_verified));
    Ok(out)
}

/// Encode the canonical domain-separated subject signed in [`SignatureDomain::TenantAuthorization`]
/// to authorize advancing `controls.min_decryption_version` on a specific ring incarnation
/// (`ring_instance_id` + `ring_genesis_fingerprint`) within a bounded approval validity window.
///
/// Uses a dedicated prefix distinct from [`encode_key_destruction_approval_subject`] so approvals
/// cannot be replayed across ceremonies.
///
/// # Errors
///
/// Returns [`SecretsError::KeyRetirementUnapproved`] if inputs are malformed,
/// `ring_genesis_fingerprint` is all-zero, the target floor does not strictly exceed
/// `current_min_decryption_version`, the validity window is invalid, or length-prefixed encoding
/// overflows.
#[expect(
    clippy::too_many_arguments,
    reason = "Canonical min-decryption floor approval subject explicitly binds tenant, ring instance, genesis fingerprint, key, current floor, target floor, record ID, and validity window"
)]
pub fn encode_min_decryption_floor_approval_subject(
    tenant_id: &TenantId,
    ring_instance_id: &str,
    ring_genesis_fingerprint: Sha256Digest,
    key_name: &str,
    current_min_decryption_version: u64,
    target_min_decryption_version: u64,
    approval_record_id: &str,
    issued_at_secs: u64,
    expires_at_secs: u64,
) -> Result<Vec<u8>, SecretsError> {
    if tenant_id.is_nil()
        || current_min_decryption_version == 0
        || target_min_decryption_version <= current_min_decryption_version
    {
        return Err(SecretsError::KeyRetirementUnapproved(
            "min_decryption_version approval requires non-nil tenant and target > current >= 1",
        ));
    }
    if is_all_zero_ct(ring_genesis_fingerprint.as_bytes()) {
        return Err(SecretsError::KeyRetirementUnapproved(
            "min_decryption_version approval requires non-zero ring_genesis_fingerprint",
        ));
    }
    validate_secret_path(ring_instance_id).map_err(|_| {
        SecretsError::KeyRetirementUnapproved(
            "min_decryption_version approval ring_instance_id is invalid",
        )
    })?;
    validate_secret_path(key_name).map_err(|_| {
        SecretsError::KeyRetirementUnapproved("min_decryption_version approval key_name is invalid")
    })?;
    validate_approval_record_id(approval_record_id)?;
    if expires_at_secs <= issued_at_secs
        || expires_at_secs.saturating_sub(issued_at_secs) > MAX_KEY_DESTRUCTION_APPROVAL_TTL_SECS
    {
        return Err(SecretsError::KeyRetirementUnapproved(
            "min_decryption_version approval validity window must be within 1..=86400 seconds",
        ));
    }
    let err = |_| {
        SecretsError::KeyRetirementUnapproved("failed to encode min_decryption_version subject")
    };
    let mut out = Vec::new();
    write_lp(&mut out, MIN_DECRYPTION_FLOOR_APPROVAL_PREFIX).map_err(err)?;
    write_lp(&mut out, tenant_id.as_str().as_bytes()).map_err(err)?;
    write_lp(&mut out, ring_instance_id.as_bytes()).map_err(err)?;
    out.extend_from_slice(ring_genesis_fingerprint.as_bytes());
    write_lp(&mut out, key_name.as_bytes()).map_err(err)?;
    out.extend_from_slice(&current_min_decryption_version.to_be_bytes());
    out.extend_from_slice(&target_min_decryption_version.to_be_bytes());
    write_lp(&mut out, approval_record_id.as_bytes()).map_err(err)?;
    out.extend_from_slice(&issued_at_secs.to_be_bytes());
    out.extend_from_slice(&expires_at_secs.to_be_bytes());
    Ok(out)
}

/// Encode the canonical domain-separated subject signed in
/// [`SignatureDomain::CustodyAuthorityRegistration`] by the ring's pinned [`GovernanceTrustRoot`]
/// to authorize advancing `min_authority_revocation_epoch` on a specific ring incarnation
/// (`ring_instance_id` + `ring_genesis_fingerprint`) within a bounded validity window.
///
/// Uses a dedicated prefix distinct from [`encode_custody_authority_registration_subject`],
/// [`encode_key_destruction_approval_subject`], and
/// [`encode_min_decryption_floor_approval_subject`] so approvals cannot be replayed across
/// governance ceremonies.
///
/// # Errors
///
/// Returns [`SecretsError::KeyRetirementUnapproved`] if inputs are malformed,
/// `ring_genesis_fingerprint` is all-zero, `target_min_epoch` is zero, the validity window is
/// outside `1..=86400` seconds, or length-prefixed encoding overflows.
#[expect(
    clippy::too_many_arguments,
    reason = "Canonical authority revocation floor approval subject explicitly binds tenant, ring instance, genesis fingerprint, key, pinned governance trust root, target epoch, and validity window"
)]
pub fn encode_authority_revocation_floor_approval_subject(
    tenant_id: &TenantId,
    ring_instance_id: &str,
    ring_genesis_fingerprint: Sha256Digest,
    key_name: &str,
    governance_root_binding: &GovernanceTrustRootBinding,
    target_min_epoch: u64,
    issued_at_secs: u64,
    expires_at_secs: u64,
) -> Result<Vec<u8>, SecretsError> {
    if tenant_id.is_nil() || target_min_epoch == 0 {
        return Err(SecretsError::KeyRetirementUnapproved(
            "authority revocation floor approval requires non-nil tenant and target_min_epoch >= 1",
        ));
    }
    if is_all_zero_ct(ring_genesis_fingerprint.as_bytes()) {
        return Err(SecretsError::KeyRetirementUnapproved(
            "authority revocation floor approval requires non-zero ring_genesis_fingerprint",
        ));
    }
    validate_secret_path(ring_instance_id).map_err(|_| {
        SecretsError::KeyRetirementUnapproved(
            "authority revocation floor approval ring_instance_id is invalid",
        )
    })?;
    validate_secret_path(key_name).map_err(|_| {
        SecretsError::KeyRetirementUnapproved(
            "authority revocation floor approval key_name is invalid",
        )
    })?;
    if expires_at_secs <= issued_at_secs
        || expires_at_secs.saturating_sub(issued_at_secs) > MAX_KEY_DESTRUCTION_APPROVAL_TTL_SECS
    {
        return Err(SecretsError::KeyRetirementUnapproved(
            "authority revocation floor approval validity window must be within 1..=86400 seconds",
        ));
    }
    let err = |_| {
        SecretsError::KeyRetirementUnapproved(
            "failed to encode authority revocation floor approval subject",
        )
    };
    let mut out = Vec::new();
    write_lp(&mut out, AUTHORITY_REVOCATION_FLOOR_APPROVAL_PREFIX).map_err(err)?;
    write_lp(&mut out, tenant_id.as_str().as_bytes()).map_err(err)?;
    write_lp(&mut out, ring_instance_id.as_bytes()).map_err(err)?;
    out.extend_from_slice(ring_genesis_fingerprint.as_bytes());
    write_lp(&mut out, key_name.as_bytes()).map_err(err)?;
    out.extend_from_slice(&governance_root_binding.root_epoch().to_be_bytes());
    write_lp(&mut out, governance_root_binding.keyset_digest().as_bytes()).map_err(err)?;
    out.extend_from_slice(&target_min_epoch.to_be_bytes());
    out.extend_from_slice(&issued_at_secs.to_be_bytes());
    out.extend_from_slice(&expires_at_secs.to_be_bytes());
    Ok(out)
}

/// Governance-signed attestation required before advancing a ring's
/// `min_authority_revocation_epoch` via [`StorageKekRing::advance_min_authority_revocation_epoch`].
///
/// Requiring an authenticated signature from the ring's pinned [`GovernanceTrustRoot`] prevents
/// any non-governance caller holding `&mut StorageKekRing` from unilaterally ratcheting the
/// revocation floor past active approver epochs and wedging key-retirement ceremonies.
///
/// # Verifier Trust Boundary
///
/// Cryptographic authenticity of this governance signature depends on passing a real,
/// fail-closed production [`SignatureVerifier`] implementation to
/// [`StorageKekRing::advance_min_authority_revocation_epoch`]. Integrations MUST NEVER wire a
/// permissive or stub verifier outside isolated unit tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityRevocationFloorApproval {
    /// Approval issuance timestamp (Unix seconds).
    pub issued_at_secs: u64,
    /// Approval expiration timestamp (Unix seconds, exclusive).
    pub expires_at_secs: u64,
    /// Governance-root co-signature over [`encode_authority_revocation_floor_approval_subject`] in
    /// [`SignatureDomain::CustodyAuthorityRegistration`].
    pub governance_signature: CoSignatureEnvelope,
}

impl AuthorityRevocationFloorApproval {
    /// Validate that structural prerequisites for advancing the authority revocation floor are met.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::KeyRetirementUnapproved`] if the validity window is outside
    /// `1..=86400` seconds.
    pub fn validate(&self) -> Result<(), SecretsError> {
        if self.expires_at_secs <= self.issued_at_secs
            || self.expires_at_secs.saturating_sub(self.issued_at_secs)
                > MAX_KEY_DESTRUCTION_APPROVAL_TTL_SECS
        {
            return Err(SecretsError::KeyRetirementUnapproved(
                "authority revocation floor approval validity window must be within 1..=86400 seconds",
            ));
        }
        Ok(())
    }
}

/// Governance-verified, tenant-bound approver authority admitted by
/// [`StorageKekRing::set_min_decryption_version`] and [`StorageKekRing::destroy_version`].
///
/// Instances can only be constructed by verifying a
/// [`SignatureDomain::CustodyAuthorityRegistration`] registration signature from a configured
/// [`GovernanceTrustRoot`] binding the approver key set, validity window, and monotonic revocation
/// epoch to [`CustodyAuthorityRole::TenantApprover`] and a single non-nil tenant. Keys registered
/// for [`CustodyAuthorityRole::EnvelopeAttestation`], under another signature domain, expired, or
/// below the current revocation epoch are rejected fail-closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantKeyDestructionAuthority {
    tenant_id: TenantId,
    role: CustodyAuthorityRole,
    trust_root_binding: GovernanceTrustRootBinding,
    issued_at_unix_secs: u64,
    expires_at_unix_secs: u64,
    revocation_epoch: u64,
    trusted_keys: Vec<TrustedComponentKey>,
}

impl TenantKeyDestructionAuthority {
    /// Construct a tenant key-destruction approver authority by verifying a governance-signed key
    /// registration under `trust_root` in [`SignatureDomain::CustodyAuthorityRegistration`].
    ///
    /// Only key sets explicitly signed for [`CustodyAuthorityRole::TenantApprover`] under a
    /// [`GovernanceTrustRoot`] admitted for `profile` with a valid `[issued_at_unix_secs,
    /// expires_at_unix_secs)` window and `revocation_epoch >= min_revocation_epoch` are accepted;
    /// there is no caller-supplied role parameter.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::KeyRetirementUnapproved`] if `tenant_id` is nil, `trusted_keys` is
    /// empty or malformed/duplicate, the validity window or revocation epoch is invalid/expired,
    /// the governance root suite is not admitted for `profile`, or the registration
    /// subject/signature verification fails (including when the key set was registered for
    /// [`CustodyAuthorityRole::EnvelopeAttestation`] or under [`SignatureDomain::TrustRootUpdate`]).
    #[expect(
        clippy::too_many_arguments,
        reason = "Explicit governance trust-root, validity window, revocation epoch, profile, witness, and verifier bindings prevent caller-asserted or stale approver keys"
    )]
    pub fn from_governance_registration(
        tenant_id: TenantId,
        trusted_keys: Vec<TrustedComponentKey>,
        issued_at_unix_secs: u64,
        expires_at_unix_secs: u64,
        revocation_epoch: u64,
        now_unix_secs: u64,
        min_revocation_epoch: u64,
        registration_attestation: &CoSignatureEnvelope,
        trust_root: &GovernanceTrustRoot,
        profile: CryptoProfile,
        profile_epoch: u64,
        selection: Option<&VerifiedProfileSelection>,
        exception: Option<&VerifiedProfileException>,
        observed_assurance_label: Option<AssuranceLabel>,
        verifier: &dyn SignatureVerifier,
    ) -> Result<Self, SecretsError> {
        if !governance_suite_admits_profile(trust_root.governance_suite(), profile) {
            return Err(SecretsError::KeyRetirementUnapproved(
                "governance trust root suite is not admitted for target crypto profile",
            ));
        }
        let binding = trust_root.binding();
        let expected_subject = encode_custody_authority_registration_subject(
            &tenant_id,
            CustodyAuthorityRole::TenantApprover,
            &trusted_keys,
            &binding,
            issued_at_unix_secs,
            expires_at_unix_secs,
            revocation_epoch,
        )
        .map_err(|_| {
            SecretsError::KeyRetirementUnapproved(
                "invalid tenant key-destruction authority registration parameters",
            )
        })?;
        if min_revocation_epoch == 0
            || now_unix_secs < issued_at_unix_secs
            || now_unix_secs >= expires_at_unix_secs
            || revocation_epoch < min_revocation_epoch
        {
            return Err(SecretsError::KeyRetirementUnapproved(
                "tenant key-destruction authority is expired, not yet valid, or revoked",
            ));
        }
        if registration_attestation.canonical_subject != expected_subject {
            return Err(SecretsError::KeyRetirementUnapproved(
                "tenant key-destruction authority registration subject mismatch",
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
        .map_err(|_| {
            SecretsError::KeyRetirementUnapproved(
                "tenant key-destruction authority governance registration verification failed",
            )
        })?;
        Ok(Self {
            tenant_id,
            role: CustodyAuthorityRole::TenantApprover,
            trust_root_binding: binding,
            issued_at_unix_secs,
            expires_at_unix_secs,
            revocation_epoch,
            trusted_keys,
        })
    }

    /// Tenant identifier bound to this key-destruction approver authority.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Verified custody authority role (always [`CustodyAuthorityRole::TenantApprover`]).
    #[must_use]
    pub const fn role(&self) -> CustodyAuthorityRole {
        self.role
    }

    /// Immutable governance trust-root binding that authenticated this authority's key set.
    #[must_use]
    pub const fn trust_root_binding(&self) -> GovernanceTrustRootBinding {
        self.trust_root_binding
    }

    /// Inclusive authority registration validity start (Unix seconds).
    #[must_use]
    pub const fn issued_at_unix_secs(&self) -> u64 {
        self.issued_at_unix_secs
    }

    /// Exclusive authority registration validity end (Unix seconds).
    #[must_use]
    pub const fn expires_at_unix_secs(&self) -> u64 {
        self.expires_at_unix_secs
    }

    /// Monotonic authority revocation epoch bound into the governance registration.
    #[must_use]
    pub const fn revocation_epoch(&self) -> u64 {
        self.revocation_epoch
    }

    /// Return `true` iff this authority is valid at `now_unix_secs` and meets
    /// `min_revocation_epoch` (`>= 1`).
    #[must_use]
    pub const fn is_valid_at(&self, now_unix_secs: u64, min_revocation_epoch: u64) -> bool {
        min_revocation_epoch > 0
            && now_unix_secs >= self.issued_at_unix_secs
            && now_unix_secs < self.expires_at_unix_secs
            && self.revocation_epoch >= min_revocation_epoch
    }

    /// Trusted public verification keys for this tenant key-destruction approver authority.
    #[must_use]
    pub fn trusted_keys(&self) -> &[TrustedComponentKey] {
        &self.trusted_keys
    }
}

fn is_all_zero_kek(key: &SecretBytes<32>) -> bool {
    ct_eq_slices(key.as_slice(), &[0u8; 32])
}

/// Cryptographically signed approval attestation required before irreversibly destroying a retired
/// KEK version.
///
/// [`StorageKekRing::destroy_version`] verifies `approval_signature` in
/// [`SignatureDomain::TenantAuthorization`] against the canonical subject produced by
/// [`encode_key_destruction_approval_subject`], binding `(tenant_id, ring_instance_id, key_name,
/// version, min_decryption_version, approval_record_id, issued_at_secs, expires_at_secs,
/// dependency_inventory_verified, backup_restore_verified)` to the tenant's trusted approver keys,
/// enforces the validity window against a [`TrustedClock`], and records `approval_record_id` as
/// consumed to prevent replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyDestructionApproval {
    /// Confirmed no live objects depend on this KEK version.
    pub dependency_inventory_verified: bool,
    /// Confirmed surviving backup restore posture after key destruction.
    pub backup_restore_verified: bool,
    /// Non-empty single-use governance or change-approval identifier.
    pub approval_record_id: String,
    /// Approval issuance timestamp (Unix seconds).
    pub issued_at_secs: u64,
    /// Approval expiration timestamp (Unix seconds, exclusive).
    pub expires_at_secs: u64,
    /// Policy-bound tenant-authorization co-signature binding the approval to the exact ring
    /// instance, policy state, validity window, and version.
    pub approval_signature: CoSignatureEnvelope,
}

impl KeyDestructionApproval {
    /// Validate that all structural prerequisites for irreversible KEK destruction are met.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::KeyRetirementUnapproved`] if any prerequisite is unmet.
    pub fn validate(&self) -> Result<(), SecretsError> {
        if !self.dependency_inventory_verified {
            return Err(SecretsError::KeyRetirementUnapproved(
                "key destruction requires verified dependency inventory",
            ));
        }
        if !self.backup_restore_verified {
            return Err(SecretsError::KeyRetirementUnapproved(
                "key destruction requires verified backup restore posture",
            ));
        }
        validate_approval_record_id(&self.approval_record_id)?;
        if self.expires_at_secs <= self.issued_at_secs
            || self.expires_at_secs.saturating_sub(self.issued_at_secs)
                > MAX_KEY_DESTRUCTION_APPROVAL_TTL_SECS
        {
            return Err(SecretsError::KeyRetirementUnapproved(
                "key destruction approval validity window must be within 1..=86400 seconds",
            ));
        }
        Ok(())
    }
}

/// Cryptographically signed approval attestation required before advancing
/// `controls.min_decryption_version` on a [`StorageKekRing`].
///
/// [`StorageKekRing::set_min_decryption_version`] verifies `approval_signature` in
/// [`SignatureDomain::TenantAuthorization`] against the canonical subject produced by
/// [`encode_min_decryption_floor_approval_subject`], binding `(tenant_id, ring_instance_id,
/// key_name, current_min_decryption_version, target_min_decryption_version, approval_record_id,
/// issued_at_secs, expires_at_secs)` to the tenant's trusted approver keys, enforces the validity
/// window against a [`TrustedClock`], and records `approval_record_id` as consumed to prevent
/// replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MinDecryptionFloorApproval {
    /// Non-empty single-use governance or change-approval identifier.
    pub approval_record_id: String,
    /// Approval issuance timestamp (Unix seconds).
    pub issued_at_secs: u64,
    /// Approval expiration timestamp (Unix seconds, exclusive).
    pub expires_at_secs: u64,
    /// Policy-bound tenant-authorization co-signature binding the floor advance to the exact ring
    /// instance, current/target floors, and validity window.
    pub approval_signature: CoSignatureEnvelope,
}

impl MinDecryptionFloorApproval {
    /// Validate that structural prerequisites for advancing `min_decryption_version` are met.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::KeyRetirementUnapproved`] if `approval_record_id` or the validity
    /// window is invalid.
    pub fn validate(&self) -> Result<(), SecretsError> {
        validate_approval_record_id(&self.approval_record_id)?;
        if self.expires_at_secs <= self.issued_at_secs
            || self.expires_at_secs.saturating_sub(self.issued_at_secs)
                > MAX_KEY_DESTRUCTION_APPROVAL_TTL_SECS
        {
            return Err(SecretsError::KeyRetirementUnapproved(
                "min_decryption_version approval validity window must be within 1..=86400 seconds",
            ));
        }
        Ok(())
    }
}

struct KekVersionEntry {
    state: KeyLifecycleState,
    key: Option<Box<SecretBytes<32>>>,
    activated_at_secs: Option<u64>,
}

impl KekVersionEntry {
    const fn active(key: Box<SecretBytes<32>>, activated_at_secs: u64) -> Self {
        Self {
            state: KeyLifecycleState::Active,
            key: Some(key),
            activated_at_secs: Some(activated_at_secs),
        }
    }

    const fn decrypt_only(key: Box<SecretBytes<32>>, activated_at_secs: u64) -> Self {
        Self {
            state: KeyLifecycleState::DecryptOnly,
            key: Some(key),
            activated_at_secs: Some(activated_at_secs),
        }
    }

    const fn destroyed() -> Self {
        Self {
            state: KeyLifecycleState::Destroyed,
            key: None,
            activated_at_secs: None,
        }
    }

    const fn state(&self) -> KeyLifecycleState {
        self.state
    }

    fn key(&self) -> Option<&SecretBytes<32>> {
        self.key.as_deref()
    }

    const fn activated_at_secs(&self) -> Option<u64> {
        self.activated_at_secs
    }
}

/// Ciphertext envelope of a storage object encrypted with a fresh per-object DEK wrapped under a
/// one-time HKDF-derived KEK wrap subkey and nonce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedStorageObject {
    aead_suite: StorageAeadSuite,
    tenant_id: TenantId,
    key_name: String,
    object_id: String,
    payload_class: PayloadClass,
    object_revision: u64,
    kek_version: u64,
    dek_wrap_salt: [u8; 32],
    wrapped_dek: Vec<u8>,
    dek_wrap_tag: [u8; AEAD_TAG_LEN],
    object_nonce: [u8; 12],
    ciphertext: Vec<u8>,
    object_tag: [u8; AEAD_TAG_LEN],
    protected_envelope_digest: Option<Sha512Digest>,
}

impl WrappedStorageObject {
    /// Authenticated AEAD suite bound into this wrapped object's wire format and AAD.
    #[must_use]
    pub const fn aead_suite(&self) -> StorageAeadSuite {
        self.aead_suite
    }

    /// Owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Logical KEK ring name.
    #[must_use]
    pub fn key_name(&self) -> &str {
        &self.key_name
    }

    /// Logical object identifier bound into AEAD AAD.
    #[must_use]
    pub fn object_id(&self) -> &str {
        &self.object_id
    }

    /// Payload class of the stored object.
    #[must_use]
    pub const fn payload_class(&self) -> PayloadClass {
        self.payload_class
    }

    /// Monotonic object encryption revision (unchanged by DEK rewrap, incremented on re-encrypt).
    #[must_use]
    pub const fn object_revision(&self) -> u64 {
        self.object_revision
    }

    /// KEK version currently wrapping this object's DEK.
    #[must_use]
    pub const fn kek_version(&self) -> u64 {
        self.kek_version
    }

    /// Unique 256-bit HKDF salt used to derive the one-time KEK wrap subkey and nonce.
    #[must_use]
    pub const fn dek_wrap_salt(&self) -> &[u8; 32] {
        &self.dek_wrap_salt
    }

    /// Encrypted object ciphertext bytes.
    #[must_use]
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// Object AEAD nonce.
    #[must_use]
    pub const fn object_nonce(&self) -> &[u8; 12] {
        &self.object_nonce
    }

    /// Object AEAD authentication tag.
    #[must_use]
    pub const fn object_tag(&self) -> &[u8; AEAD_TAG_LEN] {
        &self.object_tag
    }

    /// Canonical SHA-512 digest of the inner `mne3` envelope when wrapping a protected class.
    #[must_use]
    pub const fn protected_envelope_digest(&self) -> Option<&Sha512Digest> {
        self.protected_envelope_digest.as_ref()
    }

    /// Encode this wrapped storage object into its versioned, bounded canonical binary format
    /// (`MNWSO001`, version `1`) for durable storage across process restarts.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::StorageIntegrityFailure`] if any field exceeds canonical framing
    /// bounds.
    pub fn encode_canonical(&self) -> Result<Vec<u8>, SecretsError> {
        let err = || {
            SecretsError::StorageIntegrityFailure(
                "failed to encode canonical wrapped storage object",
            )
        };
        let mut out = Vec::new();
        out.extend_from_slice(WRAPPED_STORAGE_OBJECT_MAGIC);
        out.extend_from_slice(&WRAPPED_STORAGE_OBJECT_VERSION.to_be_bytes());
        write_lp(&mut out, self.aead_suite.as_str().as_bytes()).map_err(|_| err())?;
        write_lp(&mut out, self.tenant_id.as_str().as_bytes()).map_err(|_| err())?;
        write_lp(&mut out, self.key_name.as_bytes()).map_err(|_| err())?;
        write_lp(&mut out, self.object_id.as_bytes()).map_err(|_| err())?;
        write_lp(&mut out, self.payload_class.as_str().as_bytes()).map_err(|_| err())?;
        out.extend_from_slice(&self.object_revision.to_be_bytes());
        out.extend_from_slice(&self.kek_version.to_be_bytes());
        out.extend_from_slice(&self.dek_wrap_salt);
        write_lp(&mut out, &self.wrapped_dek).map_err(|_| err())?;
        out.extend_from_slice(&self.dek_wrap_tag);
        out.extend_from_slice(&self.object_nonce);
        write_lp(&mut out, &self.ciphertext).map_err(|_| err())?;
        out.extend_from_slice(&self.object_tag);
        match &self.protected_envelope_digest {
            Some(digest) => {
                out.push(1);
                out.extend_from_slice(digest.as_bytes());
            }
            None => out.push(0),
        }
        Ok(out)
    }

    /// Decode a [`WrappedStorageObject`] from its versioned canonical binary format (`MNWSO001`),
    /// enforcing strict magic/version, bounds, non-zero cryptographic material, protected-class
    /// digest invariants, and zero trailing bytes.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::StorageIntegrityFailure`] on any framing, version, invariant, or
    /// trailing-byte error.
    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, SecretsError> {
        let mut reader = CanonicalByteReader::new(bytes);
        let magic = reader.read_fixed::<8>()?;
        if &magic != WRAPPED_STORAGE_OBJECT_MAGIC {
            return Err(SecretsError::StorageIntegrityFailure(
                "wrapped storage object magic mismatch",
            ));
        }
        let version = u16::from_be_bytes(reader.read_fixed::<2>()?);
        if version != WRAPPED_STORAGE_OBJECT_VERSION {
            return Err(SecretsError::StorageIntegrityFailure(
                "unsupported wrapped storage object format version",
            ));
        }
        let aead_suite_raw = reader.read_lp_str(64)?;
        let aead_suite = StorageAeadSuite::parse(aead_suite_raw).ok_or(
            SecretsError::StorageIntegrityFailure("wrapped storage object aead_suite is unknown"),
        )?;
        let tenant_raw = reader.read_lp_str(128)?;
        let tenant_id = TenantId::parse(tenant_raw).map_err(|_| {
            SecretsError::StorageIntegrityFailure("wrapped storage object tenant_id is invalid")
        })?;
        if tenant_id.is_nil() {
            return Err(SecretsError::StorageIntegrityFailure(
                "wrapped storage object tenant_id must not be nil",
            ));
        }
        let key_name = String::from(reader.read_lp_str(256)?);
        validate_secret_path(&key_name).map_err(|_| {
            SecretsError::StorageIntegrityFailure("wrapped storage object key_name is invalid")
        })?;
        let object_id = String::from(reader.read_lp_str(MAX_STORAGE_OBJECT_ID_LEN)?);
        if object_id.is_empty() {
            return Err(SecretsError::StorageIntegrityFailure(
                "wrapped storage object object_id must not be empty",
            ));
        }
        let payload_class_raw = reader.read_lp_str(64)?;
        let payload_class =
            PayloadClass::parse(payload_class_raw).ok_or(SecretsError::StorageIntegrityFailure(
                "wrapped storage object payload_class is unknown",
            ))?;
        let object_revision = u64::from_be_bytes(reader.read_fixed::<8>()?);
        if object_revision == 0 {
            return Err(SecretsError::StorageIntegrityFailure(
                "wrapped storage object object_revision must be >= 1",
            ));
        }
        let kek_version = u64::from_be_bytes(reader.read_fixed::<8>()?);
        if kek_version == 0 {
            return Err(SecretsError::StorageIntegrityFailure(
                "wrapped storage object kek_version must be >= 1",
            ));
        }
        let dek_wrap_salt = reader.read_fixed::<32>()?;
        if crate::auth::is_all_zero_ct(&dek_wrap_salt) {
            return Err(SecretsError::StorageIntegrityFailure(
                "wrapped storage object dek_wrap_salt must not be all-zero",
            ));
        }
        let wrapped_dek = reader.read_lp_bytes(MAX_WRAPPED_DEK_BYTES)?.to_vec();
        if wrapped_dek.is_empty() {
            return Err(SecretsError::StorageIntegrityFailure(
                "wrapped storage object wrapped_dek must not be empty",
            ));
        }
        let dek_wrap_tag = reader.read_fixed::<AEAD_TAG_LEN>()?;
        let object_nonce = reader.read_fixed::<12>()?;
        if crate::auth::is_all_zero_ct(&object_nonce) {
            return Err(SecretsError::StorageIntegrityFailure(
                "wrapped storage object object_nonce must not be all-zero",
            ));
        }
        let ciphertext = reader.read_lp_bytes(MAX_STORAGE_CIPHERTEXT_BYTES)?.to_vec();
        if ciphertext.is_empty() {
            return Err(SecretsError::StorageIntegrityFailure(
                "wrapped storage object ciphertext must not be empty",
            ));
        }
        let object_tag = reader.read_fixed::<AEAD_TAG_LEN>()?;
        let digest_flag = reader.read_fixed::<1>()?[0];
        let protected_envelope_digest = match digest_flag {
            0 => {
                if payload_class.is_protected() {
                    return Err(SecretsError::StorageIntegrityFailure(
                        "protected wrapped storage object is missing protected_envelope_digest",
                    ));
                }
                None
            }
            1 => {
                if !payload_class.is_protected() {
                    return Err(SecretsError::StorageIntegrityFailure(
                        "unprotected wrapped storage object must not carry protected_envelope_digest",
                    ));
                }
                Some(Sha512Digest::from_bytes(reader.read_fixed::<64>()?))
            }
            _ => {
                return Err(SecretsError::StorageIntegrityFailure(
                    "wrapped storage object protected digest flag is invalid",
                ));
            }
        };
        if !reader.is_empty() {
            return Err(SecretsError::StorageIntegrityFailure(
                "wrapped storage object contains trailing bytes",
            ));
        }
        Ok(Self {
            aead_suite,
            tenant_id,
            key_name,
            object_id,
            payload_class,
            object_revision,
            kek_version,
            dek_wrap_salt,
            wrapped_dek,
            dek_wrap_tag,
            object_nonce,
            ciphertext,
            object_tag,
            protected_envelope_digest,
        })
    }
}

struct CanonicalByteReader<'a> {
    rest: &'a [u8],
}

impl<'a> CanonicalByteReader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { rest: bytes }
    }

    const fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    fn read_fixed<const N: usize>(&mut self) -> Result<[u8; N], SecretsError> {
        let Some((head, tail)) = self.rest.split_at_checked(N) else {
            return Err(SecretsError::StorageIntegrityFailure(
                "unexpected end of canonical wrapped storage object",
            ));
        };
        let arr: [u8; N] = head.try_into().map_err(|_| {
            SecretsError::StorageIntegrityFailure("fixed-width field length mismatch")
        })?;
        self.rest = tail;
        Ok(arr)
    }

    fn read_lp_bytes(&mut self, max_len: usize) -> Result<&'a [u8], SecretsError> {
        let len = usize::try_from(u32::from_be_bytes(self.read_fixed::<4>()?)).map_err(|_| {
            SecretsError::StorageIntegrityFailure("length-prefixed field length overflow")
        })?;
        if len > max_len {
            return Err(SecretsError::StorageIntegrityFailure(
                "length-prefixed field exceeds canonical bound",
            ));
        }
        let Some((head, tail)) = self.rest.split_at_checked(len) else {
            return Err(SecretsError::StorageIntegrityFailure(
                "truncated length-prefixed field in wrapped storage object",
            ));
        };
        self.rest = tail;
        Ok(head)
    }

    fn read_lp_str(&mut self, max_len: usize) -> Result<&'a str, SecretsError> {
        let bytes = self.read_lp_bytes(max_len)?;
        core::str::from_utf8(bytes).map_err(|_| {
            SecretsError::StorageIntegrityFailure("invalid UTF-8 in wrapped storage object")
        })
    }
}

/// Independently persisted monotonic freshness and integrity anchor required by
/// [`StorageKekRing::restore`].
///
/// # Independent anchor store security boundary
///
/// `RestoredKekAnchor` is intentionally non-secret metadata rather than an internally MACed blob,
/// because a signature alone cannot prevent replay of an older validly signed anchor. Production
/// integrations MUST persist and serve this anchor from an independent, authenticated,
/// access-controlled, monotonic control-plane store outside the KEK snapshot backup (for example,
/// consensus-backed metadata, a signed append-only audit log with monotonic sequence checks, or an
/// HSM/database monotonic counter) so an attacker who compromises or rolls back only the KEK
/// snapshot backup cannot simultaneously replace or rewind the anchor. Persisting this anchor
/// independently blocks stale-backup replay from rolling back `min_decryption_version` or
/// `latest_version`, resurrecting previously destroyed KEK versions, substituting key material for
/// retained versions, relaxing `clock_jump_policy`, or substituting the pinned
/// [`GovernanceTrustRootBinding`] used to authenticate key destruction and protected-envelope
/// wrapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoredKekAnchor {
    /// Cryptographic AEAD suite pinned to this KEK ring.
    pub aead_suite: StorageAeadSuite,
    /// Pinned governance trust-root binding for [`StorageKekRing::set_min_decryption_version`],
    /// [`StorageKekRing::destroy_version`], and [`StorageKekRing::wrap_protected_envelope`].
    pub governance_trust_root: GovernanceTrustRootBinding,
    /// Minimum permitted `controls.min_decryption_version` (`>= 1`).
    pub min_decryption_floor: u64,
    /// Minimum permitted `latest_version` (`>= min_decryption_floor`).
    pub latest_version_floor: u64,
    /// Activation timestamp (Unix seconds) of the current active `latest_version` KEK, anchored
    /// outside the snapshot so tampered restores cannot reset `auto_rotate_period_secs`.
    pub active_key_activated_at_secs: u64,
    /// Configured automatic rotation cadence in seconds
    /// (`MIN_AUTO_ROTATE_PERIOD_SECS..=MAX_AUTO_ROTATE_PERIOD_SECS`), anchored outside the
    /// snapshot so tampered restores cannot widen or exhaust the rotation deadline.
    pub auto_rotate_period_secs: u64,
    /// Persisted monotonic minimum approver revocation epoch (`>= 1`) enforced across all
    /// [`StorageKekRing::set_min_decryption_version`], [`StorageKekRing::destroy_version`], and
    /// [`StorageKekRing::wrap_protected_envelope`] checks so stale callers or restores cannot
    /// accept revoked authority epochs.
    pub min_authority_revocation_epoch: u64,
    /// Persisted monotonic trusted-clock floor (Unix seconds, `>= active_key_activated_at_secs`)
    /// enforced across ceremonies, rotations, and active-key freshness checks so rewound clocks
    /// cannot reopen expired approvals or delay KEK rotation.
    pub monotonic_clock_floor_secs: u64,
    /// Bounded forward clock-jump policy persisted across restarts so tightened jump or idle
    /// advance bounds are preserved by [`StorageKekRing::restore`].
    pub clock_jump_policy: ClockJumpPolicy,
    /// Cryptographic fingerprint of KEK version `1` computed at ring genesis and preserved across
    /// rotation and destruction so approvals cannot replay across a recreated ring reusing
    /// `(tenant_id, ring_instance_id, key_name)`.
    pub ring_genesis_fingerprint: Sha256Digest,
    /// Canonical domain-separated SHA-256 digest of the ring's consumed approval ID ledger
    /// ([`compute_consumed_approval_ids_digest`]), verified fail-closed during
    /// [`StorageKekRing::restore`] so stale or tampered callers cannot clear consumed approvals.
    pub consumed_approval_ids_digest: Sha256Digest,
    /// Set of KEK versions previously irreversibly destroyed (`1 <= v < min_decryption_floor`).
    pub destroyed_versions: BTreeSet<u64>,
    /// Non-secret, version-independent ring-scoped SHA-256 material fingerprints
    /// ([`compute_kek_material_fingerprint`]) of every destroyed KEK version, persisted so
    /// destroyed key bytes can never be silently reintroduced under a new version number during
    /// rotation or restoration.
    pub destroyed_key_fingerprints: BTreeSet<Sha256Digest>,
    /// Domain-separated SHA-256 fingerprints of all non-destroyed KEK versions in
    /// `1..=latest_version_floor`.
    pub key_fingerprints: BTreeMap<u64, Sha256Digest>,
}

#[expect(
    clippy::too_many_arguments,
    reason = "Restore anchor header validator explicitly checks every persisted monotonic floor and cardinality bound"
)]
pub(crate) const fn validate_restore_anchor_header(
    min_decryption_floor: u64,
    latest_version_floor: u64,
    active_key_activated_at_secs: u64,
    auto_rotate_period_secs: u64,
    min_authority_revocation_epoch: u64,
    monotonic_clock_floor_secs: u64,
    destroyed_len: usize,
    fingerprints_len: usize,
) -> Result<(), SecretsError> {
    if min_decryption_floor == 0 {
        return Err(SecretsError::StorageConfigurationError(
            "restored storage KEK anchor min_decryption_floor must be >= 1",
        ));
    }
    if latest_version_floor < min_decryption_floor || latest_version_floor > MAX_KEK_VERSIONS as u64
    {
        return Err(SecretsError::StorageConfigurationError(
            "restored storage KEK anchor latest_version_floor is out of bounds",
        ));
    }
    if auto_rotate_period_secs < MIN_AUTO_ROTATE_PERIOD_SECS
        || auto_rotate_period_secs > MAX_AUTO_ROTATE_PERIOD_SECS
    {
        return Err(SecretsError::StorageConfigurationError(
            "restored storage KEK anchor auto_rotate_period_secs must be within 3600..=31536000 seconds",
        ));
    }
    if active_key_activated_at_secs
        .checked_add(auto_rotate_period_secs)
        .is_none()
    {
        return Err(SecretsError::StorageConfigurationError(
            "restored storage KEK anchor rotation deadline overflows u64",
        ));
    }
    if min_authority_revocation_epoch == 0 {
        return Err(SecretsError::StorageConfigurationError(
            "restored storage KEK anchor min_authority_revocation_epoch must be >= 1",
        ));
    }
    if monotonic_clock_floor_secs < active_key_activated_at_secs {
        return Err(SecretsError::StorageConfigurationError(
            "restored storage KEK anchor monotonic_clock_floor_secs cannot precede active_key_activated_at_secs",
        ));
    }
    if destroyed_len > MAX_KEK_VERSIONS || fingerprints_len > MAX_KEK_VERSIONS {
        return Err(SecretsError::StorageConfigurationError(
            "restored storage KEK anchor metadata exceeds MAX_KEK_VERSIONS",
        ));
    }
    Ok(())
}

pub(crate) const fn validate_ceremony_monotonic_floors(
    caller_min_revocation_epoch: u64,
    persisted_min_revocation_epoch: u64,
    now_secs: u64,
    monotonic_clock_floor_secs: u64,
) -> Result<(), SecretsError> {
    if persisted_min_revocation_epoch == 0
        || caller_min_revocation_epoch < persisted_min_revocation_epoch
    {
        return Err(SecretsError::KeyRetirementUnapproved(
            "caller-supplied min_authority_revocation_epoch is below persisted ring floor",
        ));
    }
    if now_secs < monotonic_clock_floor_secs {
        return Err(SecretsError::KeyRetirementUnapproved(
            "trusted clock regressed below persisted ring monotonic clock floor",
        ));
    }
    Ok(())
}

impl RestoredKekAnchor {
    /// Validate internal consistency of this restore anchor fail-closed.
    ///
    /// Every version in `1..=latest_version_floor` must be accounted for as either destroyed
    /// (`< min_decryption_floor`) or fingerprinted in `key_fingerprints`, never both and never
    /// omitted.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::StorageConfigurationError`] if any bound, monotonicity, disjointness,
    /// or coverage invariant is violated.
    pub fn validate(&self) -> Result<(), SecretsError> {
        validate_restore_anchor_header(
            self.min_decryption_floor,
            self.latest_version_floor,
            self.active_key_activated_at_secs,
            self.auto_rotate_period_secs,
            self.min_authority_revocation_epoch,
            self.monotonic_clock_floor_secs,
            self.destroyed_versions.len(),
            self.key_fingerprints.len(),
        )?;
        for &version in &self.destroyed_versions {
            if version == 0 || version >= self.min_decryption_floor {
                return Err(SecretsError::StorageConfigurationError(
                    "restored storage KEK anchor destroyed version must be in 1..min_decryption_floor",
                ));
            }
            if self.key_fingerprints.contains_key(&version) {
                return Err(SecretsError::StorageConfigurationError(
                    "restored storage KEK anchor version cannot be both destroyed and fingerprinted",
                ));
            }
        }
        for &version in self.key_fingerprints.keys() {
            if version == 0 || version > self.latest_version_floor {
                return Err(SecretsError::StorageConfigurationError(
                    "restored storage KEK anchor key fingerprint version is out of bounds",
                ));
            }
        }
        let expected_total = usize::try_from(self.latest_version_floor).map_err(|_| {
            SecretsError::StorageConfigurationError("restored storage KEK anchor version overflow")
        })?;
        if self
            .destroyed_versions
            .len()
            .saturating_add(self.key_fingerprints.len())
            != expected_total
        {
            return Err(SecretsError::StorageConfigurationError(
                "restored storage KEK anchor must cover every version in 1..=latest_version_floor",
            ));
        }
        if self.destroyed_key_fingerprints.len() != self.destroyed_versions.len() {
            return Err(SecretsError::StorageConfigurationError(
                "restored storage KEK anchor destroyed_key_fingerprints count must match destroyed_versions",
            ));
        }
        for fp in &self.destroyed_key_fingerprints {
            if is_all_zero_ct(fp.as_bytes()) {
                return Err(SecretsError::StorageConfigurationError(
                    "restored storage KEK anchor destroyed_key_fingerprints must not contain all-zero digests",
                ));
            }
        }
        if is_all_zero_ct(self.ring_genesis_fingerprint.as_bytes()) {
            return Err(SecretsError::StorageConfigurationError(
                "restored storage KEK anchor ring_genesis_fingerprint must not be all-zero",
            ));
        }
        if is_all_zero_ct(self.consumed_approval_ids_digest.as_bytes()) {
            return Err(SecretsError::StorageConfigurationError(
                "restored storage KEK anchor consumed_approval_ids_digest must not be all-zero",
            ));
        }
        if let Some(v1_fp) = self.key_fingerprints.get(&1)
            && !ct_eq_slices(v1_fp.as_bytes(), self.ring_genesis_fingerprint.as_bytes())
        {
            return Err(SecretsError::StorageConfigurationError(
                "restored storage KEK anchor ring_genesis_fingerprint does not match version 1 fingerprint",
            ));
        }
        Ok(())
    }
}

/// Compute the canonical, domain-separated SHA-256 digest of a ring's consumed
/// tenant-authorization approval ID ledger (`BTreeSet<String>` in ascending lexicographic order).
///
/// Persisted in [`RestoredKekAnchor::consumed_approval_ids_digest`] and verified fail-closed
/// during [`StorageKekRing::restore`] so a stale or tampered restore cannot clear or modify
/// previously consumed approval IDs.
///
/// # Errors
///
/// Returns [`SecretsError::StorageConfigurationError`] if `consumed_approval_ids` exceeds
/// [`MAX_CONSUMED_APPROVAL_IDS`] or contains an invalid `approval_record_id`, or
/// [`SecretsError::StorageIntegrityFailure`] if canonical framing or SHA-256 fails.
pub fn compute_consumed_approval_ids_digest(
    consumed_approval_ids: &BTreeSet<String>,
) -> Result<Sha256Digest, SecretsError> {
    if consumed_approval_ids.len() > MAX_CONSUMED_APPROVAL_IDS {
        return Err(SecretsError::StorageConfigurationError(
            "storage KEK consumed approval ID set exceeds maximum bound",
        ));
    }
    let err = || {
        SecretsError::StorageIntegrityFailure(
            "failed to compute consumed approval ID ledger digest",
        )
    };
    let mut buf = Vec::new();
    write_lp(&mut buf, CONSUMED_APPROVAL_IDS_DIGEST_PREFIX).map_err(|_| err())?;
    let count = u64::try_from(consumed_approval_ids.len()).map_err(|_| err())?;
    buf.extend_from_slice(&count.to_be_bytes());
    for approval_id in consumed_approval_ids {
        validate_approval_record_id(approval_id).map_err(|_| {
            SecretsError::StorageConfigurationError(
                "storage KEK consumed approval_record_id is invalid",
            )
        })?;
        write_lp(&mut buf, approval_id.as_bytes()).map_err(|_| err())?;
    }
    try_sha256(&buf).map_err(|_| err())
}

/// Compute the non-secret, domain-separated one-way SHA-256 fingerprint of a KEK version bound to
/// `(tenant_id, ring_instance_id, key_name, version)` without copying secret material onto the
/// heap.
///
/// # Errors
///
/// Returns [`SecretsError::StorageIntegrityFailure`] if domain framing or HKDF-SHA-512 fails.
pub fn compute_kek_version_fingerprint(
    tenant_id: &TenantId,
    ring_instance_id: &str,
    key_name: &str,
    version: u64,
    key: &SecretBytes<32>,
) -> Result<Sha256Digest, SecretsError> {
    let err = || SecretsError::StorageIntegrityFailure("failed to compute KEK version fingerprint");
    let mut ctx = Vec::new();
    write_lp(&mut ctx, KEK_FINGERPRINT_PREFIX).map_err(|_| err())?;
    write_lp(&mut ctx, tenant_id.as_str().as_bytes()).map_err(|_| err())?;
    write_lp(&mut ctx, ring_instance_id.as_bytes()).map_err(|_| err())?;
    write_lp(&mut ctx, key_name.as_bytes()).map_err(|_| err())?;
    ctx.extend_from_slice(&version.to_be_bytes());
    let ctx_salt = try_sha256(&ctx).map_err(|_| err())?;
    let prk = hkdf_extract_sha512(ctx_salt.as_bytes(), key.as_slice()).map_err(|_| err())?;
    let mut out = [0u8; 32];
    hkdf_expand_sha512(prk.as_slice(), KEK_FINGERPRINT_PREFIX, &mut out).map_err(|_| err())?;
    Ok(Sha256Digest::from_bytes(out))
}

/// Compute the non-secret, version-independent, ring-scoped one-way SHA-256 material fingerprint
/// of a KEK bound to `(tenant_id, ring_instance_id, key_name)` without copying secret material
/// onto the heap.
///
/// Recorded when a retired version is destroyed in [`StorageKekRing::destroy_version`] and
/// persisted in [`RestoredKekAnchor::destroyed_key_fingerprints`] so previously destroyed key
/// bytes can never be reintroduced under a fresh version number during rotation or restoration.
///
/// # Errors
///
/// Returns [`SecretsError::StorageIntegrityFailure`] if domain framing or HKDF-SHA-512 fails.
pub fn compute_kek_material_fingerprint(
    tenant_id: &TenantId,
    ring_instance_id: &str,
    key_name: &str,
    key: &SecretBytes<32>,
) -> Result<Sha256Digest, SecretsError> {
    let err =
        || SecretsError::StorageIntegrityFailure("failed to compute KEK material fingerprint");
    let mut ctx = Vec::new();
    write_lp(&mut ctx, KEK_MATERIAL_FINGERPRINT_PREFIX).map_err(|_| err())?;
    write_lp(&mut ctx, tenant_id.as_str().as_bytes()).map_err(|_| err())?;
    write_lp(&mut ctx, ring_instance_id.as_bytes()).map_err(|_| err())?;
    write_lp(&mut ctx, key_name.as_bytes()).map_err(|_| err())?;
    let ctx_salt = try_sha256(&ctx).map_err(|_| err())?;
    let prk = hkdf_extract_sha512(ctx_salt.as_bytes(), key.as_slice()).map_err(|_| err())?;
    let mut out = [0u8; 32];
    hkdf_expand_sha512(prk.as_slice(), KEK_MATERIAL_FINGERPRINT_PREFIX, &mut out)
        .map_err(|_| err())?;
    Ok(Sha256Digest::from_bytes(out))
}

/// Persisted per-version KEK material and lifecycle state supplied to [`StorageKekRing::restore`].
///
/// KEK material is boxed on the heap (constructible directly in place via
/// [`SecretBytes::try_boxed_from_filled`]) so rotation and lifecycle state transitions never move
/// secret key bytes by value across stack frames. [`fmt::Debug`] is explicitly redacted so secret
/// KEK material never prints in logs.
pub enum RestoredKekVersion {
    /// Active encryption and decryption KEK version (valid only for `latest_version`).
    Active {
        /// Boxed 256-bit KEK material.
        key: Box<SecretBytes<32>>,
        /// Unix timestamp (seconds) when this active KEK version was activated.
        activated_at_secs: u64,
    },
    /// Rotated decryption-only KEK version (`version < latest_version`).
    DecryptOnly {
        /// Boxed 256-bit KEK material.
        key: Box<SecretBytes<32>>,
        /// Unix timestamp (seconds) when this KEK version was originally activated.
        activated_at_secs: u64,
    },
    /// Irreversibly destroyed KEK version (`version < min_decryption_version`).
    Destroyed,
}

impl fmt::Debug for RestoredKekVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Active {
                activated_at_secs, ..
            } => write!(
                f,
                "RestoredKekVersion::Active {{ key: [REDACTED], activated_at_secs: {activated_at_secs} }}"
            ),
            Self::DecryptOnly {
                activated_at_secs, ..
            } => write!(
                f,
                "RestoredKekVersion::DecryptOnly {{ key: [REDACTED], activated_at_secs: {activated_at_secs} }}"
            ),
            Self::Destroyed => f.write_str("RestoredKekVersion::Destroyed"),
        }
    }
}

/// Per-tenant, non-exportable storage KEK ring supporting rotation, `min_decryption_version`,
/// HKDF-derived one-time DEK wrap subkeys, ciphertext-preserving DEK rewrap, revision-advancing
/// re-encryption, and approved key destruction.
///
/// # Cryptographic dependency qualification (`AeadCipher`)
///
/// [`StorageKekRing`] checks [`AeadCipher::suite_id`] against its pinned [`StorageAeadSuite`] to
/// catch accidental cross-suite wiring, but cannot distinguish a sound AEAD implementation from a
/// broken stub at runtime. Production callers MUST treat the supplied [`AeadCipher`] as a trusted,
/// qualified cryptographic dependency implementing genuine authenticated encryption for
/// [`StorageAeadSuite::Aes256Gcm`] (NIST SP 800-38D / RFC 5116 AES-256-GCM with 256-bit keys,
/// 96-bit nonces, 128-bit tags, full AAD authentication, constant-time tag verification, and zero
/// plaintext release on authentication failure).
///
/// Multi-node deployments must refresh ring state from persistent control-plane metadata so
/// `min_decryption_version` advances and retired version destructions are observed promptly across
/// processes, and must supply the authoritative persisted
/// `(expected_object_id, expected_payload_class, expected_revision)` to
/// [`Self::unwrap_object`], [`Self::rewrap_dek`], and [`Self::reencrypt_object`].
pub struct StorageKekRing {
    aead_suite: StorageAeadSuite,
    tenant_id: TenantId,
    ring_instance_id: String,
    ring_genesis_fingerprint: Sha256Digest,
    key_name: String,
    governance_trust_root: GovernanceTrustRootBinding,
    controls: StorageEncryptionControls,
    latest_version: u64,
    active_activated_at_secs: u64,
    min_authority_revocation_epoch: u64,
    monotonic_clock_floor_secs: u64,
    observed_clock_high_water_secs: AtomicU64,
    clock_jump_policy: ClockJumpPolicy,
    versions: BTreeMap<u64, KekVersionEntry>,
    destroyed_key_fingerprints: BTreeSet<Sha256Digest>,
    consumed_approval_ids: BTreeSet<String>,
}

pub(crate) const fn validate_restore_version_bounds(
    version_count: u64,
    min_decryption_version: u64,
    min_encryption_version: u64,
    anchor_latest_floor: u64,
    anchor_min_decryption_floor: u64,
) -> Result<(), SecretsError> {
    if min_decryption_version == 0 || min_decryption_version > min_encryption_version {
        return Err(SecretsError::StorageConfigurationError(
            "restored storage KEK min version controls are out of order",
        ));
    }
    if min_decryption_version != anchor_min_decryption_floor {
        return Err(SecretsError::StorageConfigurationError(
            "restored storage KEK min_decryption_version must equal persisted anchor floor",
        ));
    }
    if version_count == 0 || version_count > MAX_KEK_VERSIONS as u64 {
        return Err(SecretsError::StorageConfigurationError(
            "restored storage KEK ring must contain 1..=10000 contiguous versions",
        ));
    }
    if version_count != anchor_latest_floor {
        return Err(SecretsError::StorageConfigurationError(
            "restored storage KEK latest_version must equal persisted anchor latest_version_floor",
        ));
    }
    if min_encryption_version > version_count {
        return Err(SecretsError::StorageConfigurationError(
            "restored storage KEK min version controls exceed latest_version",
        ));
    }
    Ok(())
}

const fn validate_restore_destroyed_anchor(
    version: u64,
    latest_version: u64,
    min_decryption_version: u64,
    in_anchor_destroyed: bool,
    in_anchor_fingerprints: bool,
) -> Result<(), SecretsError> {
    if version == latest_version {
        return Err(SecretsError::StorageConfigurationError(
            "latest_version cannot be restored in Destroyed state",
        ));
    }
    if version >= min_decryption_version {
        return Err(SecretsError::StorageConfigurationError(
            "destroyed KEK version must be strictly below min_decryption_version",
        ));
    }
    if !in_anchor_destroyed || in_anchor_fingerprints {
        return Err(SecretsError::StorageConfigurationError(
            "restored storage KEK cannot mark an anchor-retained version as destroyed without persisted anchor record",
        ));
    }
    Ok(())
}

pub(crate) const fn validate_restore_controls_parity(
    controls: StorageEncryptionControls,
    version_count: u64,
    anchor_latest_floor: u64,
    anchor_min_decryption_floor: u64,
    anchor_auto_rotate_period_secs: u64,
) -> Result<(), SecretsError> {
    if let Err(err) = controls.validate() {
        return Err(err);
    }
    if controls.auto_rotate_period_secs != anchor_auto_rotate_period_secs {
        return Err(SecretsError::StorageConfigurationError(
            "restored storage KEK auto_rotate_period_secs must equal persisted anchor",
        ));
    }
    validate_restore_version_bounds(
        version_count,
        controls.min_decryption_version,
        controls.min_encryption_version,
        anchor_latest_floor,
        anchor_min_decryption_floor,
    )
}

pub(crate) const fn validate_rotation_freshness(
    now_secs: u64,
    activated_at_secs: u64,
    auto_rotate_period_secs: u64,
    latest_version: u64,
) -> Result<(), SecretsError> {
    if auto_rotate_period_secs < MIN_AUTO_ROTATE_PERIOD_SECS
        || auto_rotate_period_secs > MAX_AUTO_ROTATE_PERIOD_SECS
    {
        return Err(SecretsError::StorageConfigurationError(
            "auto_rotate_period_secs must be within 3600..=31536000 seconds",
        ));
    }
    let Some(due_at_secs) = activated_at_secs.checked_add(auto_rotate_period_secs) else {
        return Err(SecretsError::StorageConfigurationError(
            "storage KEK rotation deadline overflows u64",
        ));
    };
    if now_secs < activated_at_secs {
        return Err(SecretsError::StorageConfigurationError(
            "trusted clock regressed before active storage KEK activation timestamp",
        ));
    }
    if now_secs >= due_at_secs {
        return Err(SecretsError::KeyRotationRequired(latest_version));
    }
    Ok(())
}

impl StorageKekRing {
    /// Initialize a storage KEK ring at version `1` with a unique persisted `ring_instance_id`,
    /// an initial activation timestamp read from `clock`, and a pinned
    /// [`GovernanceTrustRootBinding`] used to authenticate all future
    /// [`Self::set_min_decryption_version`] and [`Self::destroy_version`] ceremonies.
    ///
    /// # Initial clock trust assumption
    ///
    /// `clock.now_secs()` at ring genesis establishes the initial `monotonic_clock_floor_secs`
    /// and version-1 activation timestamp. Callers MUST supply an authenticated, synchronized
    /// [`TrustedClock`] at ring creation; across process restarts, [`Self::restore`] enforces the
    /// independently persisted [`RestoredKekAnchor::monotonic_clock_floor_secs`] fail-closed.
    ///
    /// Callers should construct `initial_key` directly on the heap via
    /// [`SecretBytes::try_boxed_from_filled`] so KEK bytes stay pinned at a single heap address
    /// until scrubbed on drop.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::InvalidSecretRef`], [`SecretsError::ForbiddenCustodyDomain`],
    /// [`SecretsError::ConvergentEncryptionForbidden`], or
    /// [`SecretsError::StorageConfigurationError`] if inputs or controls fail validation.
    pub fn new(
        tenant_id: TenantId,
        ring_instance_id: impl Into<String>,
        key_name: impl Into<String>,
        initial_key: Box<SecretBytes<32>>,
        controls: StorageEncryptionControls,
        governance_trust_root: GovernanceTrustRootBinding,
        clock: &dyn TrustedClock,
    ) -> Result<Self, SecretsError> {
        if tenant_id.is_nil() {
            return Err(SecretsError::InvalidSecretRef(
                "storage KEK tenant_id must not be nil",
            ));
        }
        let ring_instance_id = ring_instance_id.into();
        validate_secret_path(&ring_instance_id)?;
        let key_name = key_name.into();
        validate_secret_path(&key_name)?;
        controls.validate()?;
        if controls.min_decryption_version > 1 || controls.min_encryption_version > 1 {
            return Err(SecretsError::StorageConfigurationError(
                "initial storage KEK ring starts at version 1",
            ));
        }
        if is_all_zero_kek(&initial_key) {
            return Err(SecretsError::StorageConfigurationError(
                "storage KEK material must not be all-zero",
            ));
        }
        let activated_at_secs = clock.now_secs();
        if activated_at_secs
            .checked_add(controls.auto_rotate_period_secs)
            .is_none()
        {
            return Err(SecretsError::StorageConfigurationError(
                "storage KEK rotation deadline overflows u64",
            ));
        }
        let ring_genesis_fingerprint = compute_kek_version_fingerprint(
            &tenant_id,
            &ring_instance_id,
            &key_name,
            1,
            &initial_key,
        )?;
        let mut versions = BTreeMap::new();
        versions.insert(1, KekVersionEntry::active(initial_key, activated_at_secs));
        Ok(Self {
            aead_suite: StorageAeadSuite::Aes256Gcm,
            tenant_id,
            ring_instance_id,
            ring_genesis_fingerprint,
            key_name,
            governance_trust_root,
            controls,
            latest_version: 1,
            active_activated_at_secs: activated_at_secs,
            min_authority_revocation_epoch: 1,
            monotonic_clock_floor_secs: activated_at_secs,
            observed_clock_high_water_secs: AtomicU64::new(activated_at_secs),
            clock_jump_policy: ClockJumpPolicy::standard(),
            versions,
            destroyed_key_fingerprints: BTreeSet::new(),
            consumed_approval_ids: BTreeSet::new(),
        })
    }

    /// Cryptographic AEAD suite pinned to this storage KEK ring.
    #[must_use]
    pub const fn aead_suite(&self) -> StorageAeadSuite {
        self.aead_suite
    }

    /// Non-secret, version-independent material fingerprints of all KEK versions previously
    /// destroyed on this ring, blocking reintroduction of destroyed key bytes.
    #[must_use]
    pub const fn destroyed_key_fingerprints(&self) -> &BTreeSet<Sha256Digest> {
        &self.destroyed_key_fingerprints
    }

    /// Remaining KEK rotations available before this ring reaches [`MAX_KEK_VERSIONS`].
    ///
    /// When remaining capacity approaches zero, operators should provision a successor
    /// [`StorageKekRing`] with a fresh `ring_instance_id` / `key_name`, migrate or re-encrypt
    /// live objects onto the successor ring, and retire this ring once cutover completes.
    #[must_use]
    pub fn remaining_rotation_capacity(&self) -> usize {
        MAX_KEK_VERSIONS.saturating_sub(self.versions.len())
    }

    /// Owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Unique instance identifier binding signed key-destruction approvals to this specific ring
    /// incarnation.
    #[must_use]
    pub fn ring_instance_id(&self) -> &str {
        &self.ring_instance_id
    }

    /// Cryptographic fingerprint of version `1` computed at ring genesis and preserved across
    /// rotation and version destruction so approvals cannot replay across a recreated ring with
    /// reused identifiers.
    #[must_use]
    pub const fn ring_genesis_fingerprint(&self) -> Sha256Digest {
        self.ring_genesis_fingerprint
    }

    /// Logical KEK ring name.
    #[must_use]
    pub fn key_name(&self) -> &str {
        &self.key_name
    }

    /// Governance trust-root binding pinned for key-destruction ceremonies on this ring.
    #[must_use]
    pub const fn governance_trust_root(&self) -> GovernanceTrustRootBinding {
        self.governance_trust_root
    }

    /// Non-secret set of consumed key-destruction `approval_record_id` values that must be
    /// persisted and passed back to [`Self::restore`] to block cross-restart approval replay.
    #[must_use]
    pub const fn consumed_approval_ids(&self) -> &BTreeSet<String> {
        &self.consumed_approval_ids
    }

    /// Active security controls for this ring.
    #[must_use]
    pub const fn controls(&self) -> StorageEncryptionControls {
        self.controls
    }

    /// Latest KEK version number (`>= 1`).
    #[must_use]
    pub const fn latest_version(&self) -> u64 {
        self.latest_version
    }

    /// Unix timestamp (seconds) when the current active KEK version was activated.
    #[must_use]
    pub const fn active_version_activated_at_secs(&self) -> u64 {
        self.active_activated_at_secs
    }

    /// Unix timestamp (seconds) at which the current active KEK version reaches its configured
    /// `auto_rotate_period_secs` ceiling and refuses further encryption until rotated.
    #[must_use]
    pub const fn active_version_rotation_due_at_secs(&self) -> u64 {
        self.active_activated_at_secs
            .saturating_add(self.controls.auto_rotate_period_secs)
    }

    /// Tighten the bounded single-step forward clock-jump and idle-advance policy admitted by this
    /// ring's monotonic clock ratchet.
    ///
    /// This method is strictly **tighten-only**: once a ring is initialized or restored from a
    /// [`RestoredKekAnchor`], callers may lower `max_forward_jump_secs` or `max_idle_advance_secs`
    /// but may never relax either bound beyond the ring's active [`ClockJumpPolicy`].
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::StorageConfigurationError`] if either
    /// `policy.max_forward_jump_secs()` or `policy.max_idle_advance_secs()` exceeds the ring's
    /// current active policy.
    pub fn with_clock_jump_policy(mut self, policy: ClockJumpPolicy) -> Result<Self, SecretsError> {
        if policy.max_forward_jump_secs() > self.clock_jump_policy.max_forward_jump_secs()
            || policy.max_idle_advance_secs() > self.clock_jump_policy.max_idle_advance_secs()
        {
            return Err(SecretsError::StorageConfigurationError(
                "storage KEK clock jump policy can only be tightened, never relaxed beyond active or restored bounds",
            ));
        }
        self.clock_jump_policy = policy;
        Ok(self)
    }

    /// Active bounded forward clock-jump policy enforced on this ring's monotonic clock ratchet.
    #[must_use]
    pub const fn clock_jump_policy(&self) -> ClockJumpPolicy {
        self.clock_jump_policy
    }

    /// Explicitly advance the ring's monotonic clock floor to `clock.now_secs()` after a deliberate
    /// idle gap longer than [`ClockJumpPolicy::max_forward_jump_secs`], returning an
    /// [`IdleClockAdvanceAudit`] describing the admitted delta.
    ///
    /// Rejects any clock reading strictly below the current [`Self::monotonic_clock_floor_secs`]
    /// or exceeding [`ClockJumpPolicy::max_idle_advance_secs`] without mutating ring state so
    /// idle-advance calls can neither rewind the monotonic floor nor admit an unbounded far-future
    /// jump.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::StorageConfigurationError`] if `clock.now_secs()` is earlier than
    /// the ring's current monotonic clock floor or exceeds `max_idle_advance_secs`.
    pub fn acknowledge_idle_clock_advance(
        &mut self,
        clock: &dyn TrustedClock,
    ) -> Result<IdleClockAdvanceAudit, SecretsError> {
        let now_secs = clock.now_secs();
        let current_floor = self.monotonic_clock_floor_secs();
        if now_secs < current_floor {
            return Err(SecretsError::StorageConfigurationError(
                "trusted clock regressed below persisted storage KEK monotonic clock floor",
            ));
        }
        if !self
            .clock_jump_policy
            .admits_idle_advance(current_floor, now_secs)
        {
            return Err(SecretsError::StorageConfigurationError(
                "trusted clock idle advance exceeds configured storage KEK max_idle_advance_secs",
            ));
        }
        self.observed_clock_high_water_secs
            .fetch_max(now_secs, Ordering::AcqRel);
        self.monotonic_clock_floor_secs = self.monotonic_clock_floor_secs.max(now_secs);
        Ok(IdleClockAdvanceAudit::new(current_floor, now_secs))
    }

    /// Sample `clock` and validate its forward step against [`Self::clock_jump_policy`] without
    /// mutating the ring's monotonic high-water mark. Callers commit the observed timestamp via
    /// [`Self::commit_clock_secs`] only after authorization, policy, and cryptographic validation
    /// succeed (or clamp to the active KEK rotation deadline when an overdue key is detected).
    fn sample_clock_secs(&self, clock: &dyn TrustedClock) -> Result<(u64, u64), SecretsError> {
        let raw_now = clock.now_secs();
        let baseline = self.monotonic_clock_floor_secs();
        if !self
            .clock_jump_policy
            .admits_forward_step(baseline, raw_now)
        {
            return Err(SecretsError::StorageConfigurationError(
                "trusted clock jumped forward beyond configured storage KEK clock jump policy",
            ));
        }
        Ok((raw_now, baseline))
    }

    fn commit_clock_secs(&self, committed_secs: u64) {
        self.observed_clock_high_water_secs
            .fetch_max(committed_secs, Ordering::AcqRel);
    }

    /// Return `true` iff the ring's monotonic clock floor or `clock.now_secs()` has reached or
    /// passed the active KEK's automatic rotation deadline
    /// (`active_version_activated_at_secs + auto_rotate_period_secs`).
    ///
    /// Strictly observational: calling this method never mutates the ring's monotonic clock
    /// high-water mark so transient or unauthenticated probes cannot poison ring state.
    #[must_use]
    pub fn is_rotation_due(&self, clock: &dyn TrustedClock) -> bool {
        self.monotonic_clock_floor_secs().max(clock.now_secs())
            >= self.active_version_rotation_due_at_secs()
    }

    /// Activation timestamp (Unix seconds) of `version`, if present and not destroyed.
    #[must_use]
    pub fn version_activated_at_secs(&self, version: u64) -> Option<u64> {
        self.versions
            .get(&version)
            .and_then(KekVersionEntry::activated_at_secs)
    }

    /// Persisted monotonic minimum approver revocation epoch (`>= 1`) enforced across all
    /// [`Self::set_min_decryption_version`] and [`Self::destroy_version`] ceremonies.
    #[must_use]
    pub const fn min_authority_revocation_epoch(&self) -> u64 {
        self.min_authority_revocation_epoch
    }

    /// Monotonic trusted-clock floor (Unix seconds) combining the persisted floor and the highest
    /// trusted-clock timestamp observed in process, enforced across ceremonies, rotations, and
    /// active-key freshness checks so a clock rewind cannot revive an overdue KEK.
    #[must_use]
    pub fn monotonic_clock_floor_secs(&self) -> u64 {
        self.monotonic_clock_floor_secs
            .max(self.observed_clock_high_water_secs.load(Ordering::Acquire))
    }

    /// Advance the ring's persisted monotonic minimum approver revocation epoch (`>= 1`) once a
    /// non-expired, cryptographically verified [`AuthorityRevocationFloorApproval`] signed by the
    /// ring's pinned [`GovernanceTrustRoot`] in [`SignatureDomain::CustodyAuthorityRegistration`]
    /// authorizes `next_min_epoch`.
    ///
    /// Callers MUST persist the updated [`Self::export_restore_anchor`] after advancing this floor
    /// so restarts enforce the new minimum epoch fail-closed.
    ///
    /// # Recovery after advancing past provisioned approver authorities
    ///
    /// If governance advances `min_authority_revocation_epoch` above every currently provisioned
    /// [`TenantKeyDestructionAuthority`], all retirement ceremonies (`set_min_decryption_version`,
    /// `destroy_version`) fail closed until governance signs and registers a fresh
    /// [`TenantKeyDestructionAuthority`] with `revocation_epoch >= min_authority_revocation_epoch`
    /// under the same pinned [`GovernanceTrustRoot`].
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::KeyRetirementUnapproved`] if `next_min_epoch` is zero or strictly
    /// below [`Self::min_authority_revocation_epoch`], `trust_root` does not match the ring's
    /// pinned [`GovernanceTrustRootBinding`], the governance root suite is not admitted for
    /// `profile`, the trusted clock regresses or falls outside `approval`'s validity window, or
    /// governance signature verification fails.
    #[expect(
        clippy::too_many_arguments,
        reason = "Explicit governance trust-root, crypto profile, approval attestation, verifier, and clock inputs authenticate monotonic authority revocation floor advances"
    )]
    pub fn advance_min_authority_revocation_epoch(
        &mut self,
        next_min_epoch: u64,
        approval: &AuthorityRevocationFloorApproval,
        trust_root: &GovernanceTrustRoot,
        profile: CryptoProfile,
        profile_epoch: u64,
        selection: Option<&VerifiedProfileSelection>,
        exception: Option<&VerifiedProfileException>,
        observed_assurance_label: Option<AssuranceLabel>,
        verifier: &dyn SignatureVerifier,
        clock: &dyn TrustedClock,
    ) -> Result<(), SecretsError> {
        approval.validate()?;
        if next_min_epoch < self.min_authority_revocation_epoch {
            return Err(SecretsError::KeyRetirementUnapproved(
                "minimum approver revocation epoch cannot regress below persisted ring floor",
            ));
        }
        if trust_root.binding() != self.governance_trust_root {
            return Err(SecretsError::KeyRetirementUnapproved(
                "authority revocation floor trust root does not match pinned ring governance trust root",
            ));
        }
        if !governance_suite_admits_profile(trust_root.governance_suite(), profile) {
            return Err(SecretsError::KeyRetirementUnapproved(
                "governance trust root suite is not admitted for target crypto profile",
            ));
        }
        let (now_secs, current_floor) = self.sample_clock_secs(clock)?;
        validate_ceremony_monotonic_floors(
            next_min_epoch,
            self.min_authority_revocation_epoch,
            now_secs,
            current_floor,
        )?;
        if now_secs < approval.issued_at_secs || now_secs >= approval.expires_at_secs {
            return Err(SecretsError::KeyRetirementUnapproved(
                "authority revocation floor approval is expired or not yet valid",
            ));
        }
        let expected_subject = encode_authority_revocation_floor_approval_subject(
            &self.tenant_id,
            &self.ring_instance_id,
            self.ring_genesis_fingerprint,
            &self.key_name,
            &self.governance_trust_root,
            next_min_epoch,
            approval.issued_at_secs,
            approval.expires_at_secs,
        )?;
        if approval.governance_signature.canonical_subject != expected_subject {
            return Err(SecretsError::KeyRetirementUnapproved(
                "authority revocation floor approval signature subject does not match ring and target epoch",
            ));
        }
        verify_cosignature_envelope_with_policy(
            &approval.governance_signature,
            profile,
            SignatureDomain::CustodyAuthorityRegistration,
            trust_root.governance_suite(),
            profile_epoch,
            selection,
            exception,
            Some(&self.governance_trust_root),
            observed_assurance_label,
            trust_root.trusted_keys(),
            verifier,
        )
        .map_err(|_| {
            SecretsError::KeyRetirementUnapproved(
                "authority revocation floor governance signature verification failed",
            )
        })?;
        self.min_authority_revocation_epoch = next_min_epoch;
        self.commit_clock_secs(now_secs);
        self.monotonic_clock_floor_secs = self.monotonic_clock_floor_secs.max(now_secs);
        Ok(())
    }

    /// Export a non-secret [`RestoredKekAnchor`] capturing the current monotonic floors, clock
    /// jump policy, active KEK activation timestamp, destroyed version set, and per-version KEK
    /// fingerprints for persistence in an independent, authenticated, monotonic control-plane
    /// anchor store outside the KEK snapshot backup.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::StorageIntegrityFailure`] if fingerprint computation fails.
    pub fn export_restore_anchor(&self) -> Result<RestoredKekAnchor, SecretsError> {
        let mut destroyed_versions = BTreeSet::new();
        let mut key_fingerprints = BTreeMap::new();
        for (&version, entry) in &self.versions {
            if let Some(key) = entry.key() {
                let fp = compute_kek_version_fingerprint(
                    &self.tenant_id,
                    &self.ring_instance_id,
                    &self.key_name,
                    version,
                    key,
                )?;
                key_fingerprints.insert(version, fp);
            } else {
                destroyed_versions.insert(version);
            }
        }
        let consumed_approval_ids_digest =
            compute_consumed_approval_ids_digest(&self.consumed_approval_ids)?;
        Ok(RestoredKekAnchor {
            aead_suite: self.aead_suite,
            governance_trust_root: self.governance_trust_root,
            min_decryption_floor: self.controls.min_decryption_version,
            latest_version_floor: self.latest_version,
            active_key_activated_at_secs: self.active_activated_at_secs,
            auto_rotate_period_secs: self.controls.auto_rotate_period_secs,
            min_authority_revocation_epoch: self.min_authority_revocation_epoch,
            monotonic_clock_floor_secs: self.monotonic_clock_floor_secs(),
            clock_jump_policy: self.clock_jump_policy,
            ring_genesis_fingerprint: self.ring_genesis_fingerprint,
            consumed_approval_ids_digest,
            destroyed_versions,
            destroyed_key_fingerprints: self.destroyed_key_fingerprints.clone(),
            key_fingerprints,
        })
    }

    /// Restore a [`StorageKekRing`] across a process restart from persisted ring metadata and
    /// custody-rehydrated per-version KEK material.
    ///
    /// Callers MUST supply `expected_governance_trust_root` from configured trust-root state and
    /// `anchor` ([`RestoredKekAnchor`]) from an independent monotonic control-plane store outside
    /// the KEK snapshot backup so replaying a stale or tampered backup cannot roll back
    /// `min_decryption_version` or `latest_version`, resurrect previously destroyed KEK versions,
    /// substitute key material for retained versions, or substitute the pinned governance trust
    /// root.
    ///
    /// Enforces all ring invariants fail-closed:
    /// - Non-nil `tenant_id`, valid `ring_instance_id`, valid `key_name`, valid
    ///   [`StorageEncryptionControls`]
    /// - Valid `anchor`, `anchor.governance_trust_root == expected_governance_trust_root`,
    ///   exact `controls.min_decryption_version == anchor.min_decryption_floor`, and exact
    ///   `latest_version == anchor.latest_version_floor` (callers must durably persist the updated
    ///   [`Self::export_restore_anchor`] after every rotation, floor advance, or approved key
    ///   destruction before enabling the mutated ring)
    /// - Exact destroyed-version parity: a version may be restored as
    ///   [`RestoredKekVersion::Destroyed`] if and only if it is recorded in
    ///   `anchor.destroyed_versions` (blocking unauthorized destruction of anchor-retained KEKs and
    ///   blocking resurrection of destroyed KEKs)
    /// - Every retained version in `1..=latest_version` must appear in `anchor.key_fingerprints`
    ///   and match its constant-time domain fingerprint (blocking both key substitution and
    ///   unanchored forward-extension of newer active keys)
    /// - Contiguous version keys `1..=latest_version` within bounded version limits
    /// - `min_decryption_version <= latest_version` and `min_encryption_version <= latest_version`
    /// - Exact lifecycle consistency (`latest_version` is [`RestoredKekVersion::Active`], all
    ///   older versions are [`RestoredKekVersion::DecryptOnly`] or [`RestoredKekVersion::Destroyed`],
    ///   and every [`RestoredKekVersion::Destroyed`] version is strictly `< min_decryption_version`)
    /// - Non-zero, constant-time-unique key material across all retained versions
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::InvalidSecretRef`], [`SecretsError::ForbiddenCustodyDomain`],
    /// [`SecretsError::ConvergentEncryptionForbidden`],
    /// [`SecretsError::StorageConfigurationError`], or [`SecretsError::StorageIntegrityFailure`]
    /// on any invariant violation.
    #[expect(
        clippy::too_many_arguments,
        reason = "Explicit governance trust-root pin, anti-rollback anchor, controls, key map, and consumed approval set prevent stale or tampered ring restoration"
    )]
    pub fn restore(
        tenant_id: TenantId,
        ring_instance_id: impl Into<String>,
        key_name: impl Into<String>,
        controls: StorageEncryptionControls,
        expected_governance_trust_root: GovernanceTrustRootBinding,
        anchor: &RestoredKekAnchor,
        versions: BTreeMap<u64, RestoredKekVersion>,
        consumed_approval_ids: BTreeSet<String>,
    ) -> Result<Self, SecretsError> {
        if tenant_id.is_nil() {
            return Err(SecretsError::InvalidSecretRef(
                "storage KEK tenant_id must not be nil",
            ));
        }
        let ring_instance_id = ring_instance_id.into();
        validate_secret_path(&ring_instance_id)?;
        let key_name = key_name.into();
        validate_secret_path(&key_name)?;
        controls.validate()?;
        anchor.validate()?;
        if anchor.governance_trust_root != expected_governance_trust_root {
            return Err(SecretsError::StorageConfigurationError(
                "restored storage KEK anchor governance_trust_root does not match expected trust root",
            ));
        }
        let actual_consumed_digest = compute_consumed_approval_ids_digest(&consumed_approval_ids)?;
        if !ct_eq_slices(
            actual_consumed_digest.as_bytes(),
            anchor.consumed_approval_ids_digest.as_bytes(),
        ) {
            return Err(SecretsError::StorageIntegrityFailure(
                "restored storage KEK consumed approval ledger does not match persisted anchor",
            ));
        }
        let latest_version = u64::try_from(versions.len()).map_err(|_| {
            SecretsError::StorageConfigurationError("restored storage KEK version count overflow")
        })?;
        validate_restore_controls_parity(
            controls,
            latest_version,
            anchor.latest_version_floor,
            anchor.min_decryption_floor,
            anchor.auto_rotate_period_secs,
        )?;

        let mut internal_versions: BTreeMap<u64, KekVersionEntry> = BTreeMap::new();
        for expected_v in 1..=latest_version {
            if !versions.contains_key(&expected_v) {
                return Err(SecretsError::StorageConfigurationError(
                    "restored storage KEK versions must be contiguous from 1..=latest_version",
                ));
            }
        }
        let mut prev_retained_activated_at: Option<u64> = None;
        let mut active_activated_at_secs: Option<u64> = None;
        for (version, restored) in versions {
            let entry = match restored {
                RestoredKekVersion::Active {
                    key,
                    activated_at_secs,
                } => {
                    if version != latest_version {
                        return Err(SecretsError::StorageConfigurationError(
                            "only latest_version may be restored in Active state",
                        ));
                    }
                    if is_all_zero_kek(&key) {
                        return Err(SecretsError::StorageConfigurationError(
                            "storage KEK material must not be all-zero",
                        ));
                    }
                    if let Some(prev_ts) = prev_retained_activated_at
                        && activated_at_secs < prev_ts
                    {
                        return Err(SecretsError::StorageConfigurationError(
                            "restored storage KEK activation timestamps must be non-decreasing across versions",
                        ));
                    }
                    if activated_at_secs != anchor.active_key_activated_at_secs {
                        return Err(SecretsError::StorageConfigurationError(
                            "restored active storage KEK activation timestamp does not match persisted anchor",
                        ));
                    }
                    prev_retained_activated_at = Some(activated_at_secs);
                    active_activated_at_secs = Some(activated_at_secs);
                    KekVersionEntry::active(key, activated_at_secs)
                }
                RestoredKekVersion::DecryptOnly {
                    key,
                    activated_at_secs,
                } => {
                    if version == latest_version {
                        return Err(SecretsError::StorageConfigurationError(
                            "latest_version must be restored in Active state",
                        ));
                    }
                    if is_all_zero_kek(&key) {
                        return Err(SecretsError::StorageConfigurationError(
                            "storage KEK material must not be all-zero",
                        ));
                    }
                    if let Some(prev_ts) = prev_retained_activated_at
                        && activated_at_secs < prev_ts
                    {
                        return Err(SecretsError::StorageConfigurationError(
                            "restored storage KEK activation timestamps must be non-decreasing across versions",
                        ));
                    }
                    prev_retained_activated_at = Some(activated_at_secs);
                    KekVersionEntry::decrypt_only(key, activated_at_secs)
                }
                RestoredKekVersion::Destroyed => {
                    validate_restore_destroyed_anchor(
                        version,
                        latest_version,
                        controls.min_decryption_version,
                        anchor.destroyed_versions.contains(&version),
                        anchor.key_fingerprints.contains_key(&version),
                    )?;
                    KekVersionEntry::destroyed()
                }
            };
            if anchor.destroyed_versions.contains(&version)
                && entry.state() != KeyLifecycleState::Destroyed
            {
                return Err(SecretsError::StorageConfigurationError(
                    "restored storage KEK cannot resurrect a version recorded as destroyed in anchor",
                ));
            }
            if let Some(candidate) = entry.key() {
                let Some(expected_fp) = anchor.key_fingerprints.get(&version) else {
                    return Err(SecretsError::StorageIntegrityFailure(
                        "restored storage KEK version is missing persisted anchor fingerprint",
                    ));
                };
                let actual_fp = compute_kek_version_fingerprint(
                    &tenant_id,
                    &ring_instance_id,
                    &key_name,
                    version,
                    candidate,
                )?;
                if !ct_eq_slices(actual_fp.as_bytes(), expected_fp.as_bytes()) {
                    return Err(SecretsError::StorageIntegrityFailure(
                        "restored storage KEK version fingerprint does not match persisted anchor",
                    ));
                }
                let candidate_material_fp = compute_kek_material_fingerprint(
                    &tenant_id,
                    &ring_instance_id,
                    &key_name,
                    candidate,
                )?;
                let mut matches_destroyed = false;
                for destroyed_fp in &anchor.destroyed_key_fingerprints {
                    matches_destroyed |=
                        ct_eq_slices(destroyed_fp.as_bytes(), candidate_material_fp.as_bytes());
                }
                if matches_destroyed {
                    return Err(SecretsError::StorageConfigurationError(
                        "restored storage KEK must not reintroduce previously destroyed key material",
                    ));
                }
                let mut duplicate = false;
                for existing in internal_versions.values() {
                    if let Some(k) = existing.key() {
                        duplicate |= ct_eq_slices(k.as_slice(), candidate.as_slice());
                    }
                }
                if duplicate {
                    return Err(SecretsError::StorageConfigurationError(
                        "restored storage KEK versions must not reuse identical key material",
                    ));
                }
            }
            internal_versions.insert(version, entry);
        }

        let Some(active_activated_at_secs) = active_activated_at_secs else {
            return Err(SecretsError::StorageConfigurationError(
                "restored storage KEK ring is missing active version activation timestamp",
            ));
        };

        Ok(Self {
            aead_suite: anchor.aead_suite,
            tenant_id,
            ring_instance_id,
            ring_genesis_fingerprint: anchor.ring_genesis_fingerprint,
            key_name,
            governance_trust_root: expected_governance_trust_root,
            controls,
            latest_version,
            active_activated_at_secs,
            min_authority_revocation_epoch: anchor.min_authority_revocation_epoch,
            monotonic_clock_floor_secs: anchor.monotonic_clock_floor_secs,
            observed_clock_high_water_secs: AtomicU64::new(anchor.monotonic_clock_floor_secs),
            clock_jump_policy: anchor.clock_jump_policy,
            versions: internal_versions,
            destroyed_key_fingerprints: anchor.destroyed_key_fingerprints.clone(),
            consumed_approval_ids,
        })
    }

    /// Lifecycle state of `version`, if present in this ring.
    #[must_use]
    pub fn version_state(&self, version: u64) -> Option<KeyLifecycleState> {
        self.versions.get(&version).map(KekVersionEntry::state)
    }

    /// Complete non-secret map of KEK version numbers (`1..=latest_version`) to their current
    /// [`KeyLifecycleState`] for persistent metadata synchronization and auditing.
    #[must_use]
    pub fn version_states(&self) -> BTreeMap<u64, KeyLifecycleState> {
        self.versions
            .iter()
            .map(|(&version, entry)| (version, entry.state()))
            .collect()
    }

    /// Rotate the ring to a new active KEK version, transitioning the previous active version to
    /// [`KeyLifecycleState::DecryptOnly`] in place without moving secret key bytes across stack
    /// frames.
    ///
    /// Integrations MUST durably persist the updated [`Self::export_restore_anchor`] to the
    /// independent control-plane anchor store before enabling the newly rotated active KEK for
    /// object wrapping, because [`Self::restore`] enforces exact version and fingerprint parity
    /// with the persisted anchor.
    ///
    /// Rejects all-zero key material, any key reusing an active or retained `DecryptOnly` KEK
    /// version in constant time, or a trusted clock reading earlier than the current active KEK's
    /// activation timestamp without mutating ring state.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::StorageConfigurationError`] if `next_key` is all-zero, matches an
    /// active or retained KEK version, or if `clock` regressed before the current active KEK
    /// activation timestamp; returns [`SecretsError::StorageRevisionConflict`] on version counter
    /// overflow.
    pub fn rotate(
        &mut self,
        next_key: Box<SecretBytes<32>>,
        clock: &dyn TrustedClock,
    ) -> Result<u64, SecretsError> {
        if self.versions.len() >= MAX_KEK_VERSIONS {
            return Err(SecretsError::StorageConfigurationError(
                "storage KEK ring has reached maximum supported version count (10000)",
            ));
        }
        let (now_secs, current_floor) = self.sample_clock_secs(clock)?;
        if now_secs < current_floor {
            return Err(SecretsError::StorageConfigurationError(
                "trusted clock regressed before persisted storage KEK monotonic floor",
            ));
        }
        if now_secs
            .checked_add(self.controls.auto_rotate_period_secs)
            .is_none()
        {
            return Err(SecretsError::StorageConfigurationError(
                "storage KEK rotation deadline overflows u64",
            ));
        }
        if is_all_zero_kek(&next_key) {
            return Err(SecretsError::StorageConfigurationError(
                "storage KEK material must not be all-zero",
            ));
        }
        let mut reused = false;
        for entry in self.versions.values() {
            if let Some(existing) = entry.key() {
                reused |= ct_eq_slices(existing.as_slice(), next_key.as_slice());
            }
        }
        if reused {
            return Err(SecretsError::StorageConfigurationError(
                "rotated storage KEK must not reuse an active or retained KEK version",
            ));
        }
        let candidate_material_fp = compute_kek_material_fingerprint(
            &self.tenant_id,
            &self.ring_instance_id,
            &self.key_name,
            &next_key,
        )?;
        let mut reused_destroyed = false;
        for destroyed_fp in &self.destroyed_key_fingerprints {
            reused_destroyed |=
                ct_eq_slices(destroyed_fp.as_bytes(), candidate_material_fp.as_bytes());
        }
        if reused_destroyed {
            return Err(SecretsError::StorageConfigurationError(
                "rotated storage KEK must not reintroduce previously destroyed key material",
            ));
        }
        let next_version =
            self.latest_version
                .checked_add(1)
                .ok_or(SecretsError::StorageRevisionConflict(
                    "storage KEK version overflow",
                ))?;
        if let Some(prev) = self.versions.get_mut(&self.latest_version) {
            prev.state = KeyLifecycleState::DecryptOnly;
        }
        self.versions
            .insert(next_version, KekVersionEntry::active(next_key, now_secs));
        self.latest_version = next_version;
        self.active_activated_at_secs = now_secs;
        self.commit_clock_secs(now_secs);
        self.monotonic_clock_floor_secs = self.monotonic_clock_floor_secs.max(now_secs);
        Ok(next_version)
    }

    fn verify_tenant_authorization_ceremony(
        &self,
        approval_record_id: &str,
        issued_at_secs: u64,
        expires_at_secs: u64,
        authority: &TenantKeyDestructionAuthority,
        min_authority_revocation_epoch: u64,
        clock: &dyn TrustedClock,
    ) -> Result<u64, SecretsError> {
        let (now_secs, current_floor) = self.sample_clock_secs(clock)?;
        validate_ceremony_monotonic_floors(
            min_authority_revocation_epoch,
            self.min_authority_revocation_epoch,
            now_secs,
            current_floor,
        )?;
        if !authority.is_valid_at(now_secs, min_authority_revocation_epoch) {
            return Err(SecretsError::KeyRetirementUnapproved(
                "tenant key-retirement authority is expired, not yet valid, or revoked",
            ));
        }
        if authority.trust_root_binding() != self.governance_trust_root {
            return Err(SecretsError::KeyRetirementUnapproved(
                "tenant key-retirement authority trust root does not match pinned ring governance trust root",
            ));
        }
        if now_secs < issued_at_secs || now_secs >= expires_at_secs {
            return Err(SecretsError::KeyRetirementUnapproved(
                "key retirement approval is expired or not yet valid",
            ));
        }
        if issued_at_secs < authority.issued_at_unix_secs()
            || expires_at_secs > authority.expires_at_unix_secs()
        {
            return Err(SecretsError::KeyRetirementUnapproved(
                "key retirement approval validity window falls outside authority registration window",
            ));
        }
        if self.consumed_approval_ids.contains(approval_record_id) {
            return Err(SecretsError::KeyRetirementUnapproved(
                "key retirement approval_record_id has already been consumed",
            ));
        }
        if self.consumed_approval_ids.len() >= MAX_CONSUMED_APPROVAL_IDS {
            return Err(SecretsError::KeyRetirementUnapproved(
                "consumed key retirement approval ledger has reached capacity",
            ));
        }
        if authority.tenant_id() != &self.tenant_id {
            return Err(SecretsError::TenantMismatch);
        }
        Ok(now_secs)
    }

    /// Advance `min_decryption_version` monotonically (and bump `min_encryption_version` if needed)
    /// once a non-expired, unconsumed, cryptographically verified
    /// [`SignatureDomain::TenantAuthorization`] [`MinDecryptionFloorApproval`] bound to
    /// `(tenant_id, ring_instance_id, key_name, current_min_decryption_version, version,
    /// approval_record_id, issued_at_secs, expires_at_secs)` is presented and authenticated against
    /// a governance-registered [`TenantKeyDestructionAuthority`].
    ///
    /// Advancing the decryption floor immediately renders objects wrapped under KEK versions
    /// `< version` unreadable, so it requires the same cryptographic tenant-authorization ceremony
    /// as [`Self::destroy_version`], separated by a dedicated subject prefix to prevent
    /// cross-ceremony replay.
    ///
    /// The caller-supplied `min_authority_revocation_epoch` is validated against the ring's
    /// persisted governance revocation floor (and applied to `authority`), but this tenant
    /// ceremony does NOT mutate the ring's persisted `min_authority_revocation_epoch`. Only a
    /// governance-signed [`Self::advance_min_authority_revocation_epoch`] call advances the
    /// persisted governance revocation floor.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::TenantMismatch`], [`SecretsError::KeyRetirementUnapproved`], or
    /// [`SecretsError::KeyVersionUnavailable`] if `version` does not strictly advance within
    /// `(controls.min_decryption_version..=latest_version]` or authorization fails.
    #[expect(
        clippy::too_many_arguments,
        reason = "Explicit cryptographic policy, governance-bound approver authority, revocation floor, clock, and verifier inputs authenticate monotonic min_decryption_version advances"
    )]
    pub fn set_min_decryption_version(
        &mut self,
        version: u64,
        approval: &MinDecryptionFloorApproval,
        profile: CryptoProfile,
        signature_suite: SignatureSuite,
        profile_epoch: u64,
        selection: Option<&VerifiedProfileSelection>,
        exception: Option<&VerifiedProfileException>,
        observed_assurance_label: Option<AssuranceLabel>,
        authority: &TenantKeyDestructionAuthority,
        min_authority_revocation_epoch: u64,
        verifier: &dyn SignatureVerifier,
        clock: &dyn TrustedClock,
    ) -> Result<(), SecretsError> {
        approval.validate()?;
        let ceremony_now_secs = self.verify_tenant_authorization_ceremony(
            &approval.approval_record_id,
            approval.issued_at_secs,
            approval.expires_at_secs,
            authority,
            min_authority_revocation_epoch,
            clock,
        )?;
        if version <= self.controls.min_decryption_version || version > self.latest_version {
            return Err(SecretsError::KeyVersionUnavailable(version));
        }
        let expected_subject = encode_min_decryption_floor_approval_subject(
            &self.tenant_id,
            &self.ring_instance_id,
            self.ring_genesis_fingerprint,
            &self.key_name,
            self.controls.min_decryption_version,
            version,
            &approval.approval_record_id,
            approval.issued_at_secs,
            approval.expires_at_secs,
        )?;
        if approval.approval_signature.canonical_subject != expected_subject {
            return Err(SecretsError::KeyRetirementUnapproved(
                "min_decryption_version approval signature subject does not match ring and floor transition",
            ));
        }
        verify_cosignature_envelope_with_policy(
            &approval.approval_signature,
            profile,
            SignatureDomain::TenantAuthorization,
            signature_suite,
            profile_epoch,
            selection,
            exception,
            Some(&self.governance_trust_root),
            observed_assurance_label,
            authority.trusted_keys(),
            verifier,
        )
        .map_err(|_| {
            SecretsError::KeyRetirementUnapproved(
                "min_decryption_version tenant-authorization signature verification failed",
            )
        })?;
        self.controls.min_decryption_version = version;
        self.controls.min_encryption_version = self.controls.min_encryption_version.max(version);
        self.commit_clock_secs(ceremony_now_secs);
        self.monotonic_clock_floor_secs = self.monotonic_clock_floor_secs.max(ceremony_now_secs);
        self.consumed_approval_ids
            .insert(approval.approval_record_id.clone());
        Ok(())
    }

    /// Irreversibly destroy a retired KEK version strictly below `min_decryption_version` once
    /// a non-expired, unconsumed, cryptographically verified
    /// [`SignatureDomain::TenantAuthorization`] approval bound to `(tenant_id, ring_instance_id,
    /// key_name, version, min_decryption_version, approval_record_id, issued_at_secs,
    /// expires_at_secs)` is presented and authenticated against a governance-registered
    /// [`TenantKeyDestructionAuthority`].
    ///
    /// # Local erasure vs. external custody copies
    ///
    /// Destruction zeroes and drops the key material held inside this in-memory [`StorageKekRing`]
    /// and records its non-secret, version-independent [`compute_kek_material_fingerprint`] in
    /// [`Self::destroyed_key_fingerprints`] so those key bytes cannot be reintroduced via
    /// [`Self::rotate`] or [`Self::restore`]. Operators MUST also persist the updated
    /// [`Self::export_restore_anchor`] and purge any external encrypted backups, HSM slots, or
    /// key-custody replicas holding the retired version according to their external key-retirement
    /// runbook.
    ///
    /// As in [`Self::set_min_decryption_version`], `min_authority_revocation_epoch` is checked
    /// against the ring's persisted governance revocation floor without advancing it; only
    /// governance-signed [`Self::advance_min_authority_revocation_epoch`] may raise the persisted
    /// floor.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::TenantMismatch`], [`SecretsError::KeyRetirementUnapproved`],
    /// [`SecretsError::KeyVersionUnavailable`], or [`SecretsError::KeyVersionDestroyed`].
    #[expect(
        clippy::too_many_arguments,
        reason = "Explicit cryptographic policy, governance-bound approver authority, revocation floor, clock, and verifier inputs authenticate irreversible key destruction"
    )]
    pub fn destroy_version(
        &mut self,
        version: u64,
        approval: &KeyDestructionApproval,
        profile: CryptoProfile,
        signature_suite: SignatureSuite,
        profile_epoch: u64,
        selection: Option<&VerifiedProfileSelection>,
        exception: Option<&VerifiedProfileException>,
        observed_assurance_label: Option<AssuranceLabel>,
        authority: &TenantKeyDestructionAuthority,
        min_authority_revocation_epoch: u64,
        verifier: &dyn SignatureVerifier,
        clock: &dyn TrustedClock,
    ) -> Result<(), SecretsError> {
        approval.validate()?;
        let ceremony_now_secs = self.verify_tenant_authorization_ceremony(
            &approval.approval_record_id,
            approval.issued_at_secs,
            approval.expires_at_secs,
            authority,
            min_authority_revocation_epoch,
            clock,
        )?;
        if version == self.latest_version {
            return Err(SecretsError::KeyRetirementUnapproved(
                "active latest KEK version cannot be destroyed; rotate first",
            ));
        }
        if version >= self.controls.min_decryption_version {
            return Err(SecretsError::KeyRetirementUnapproved(
                "raise min_decryption_version above retired version before destruction",
            ));
        }
        let Some(is_destroyed) = self
            .versions
            .get(&version)
            .map(|entry| entry.state() == KeyLifecycleState::Destroyed)
        else {
            return Err(SecretsError::KeyVersionUnavailable(version));
        };
        let expected_subject = encode_key_destruction_approval_subject(
            &self.tenant_id,
            &self.ring_instance_id,
            self.ring_genesis_fingerprint,
            &self.key_name,
            version,
            self.controls.min_decryption_version,
            &approval.approval_record_id,
            approval.issued_at_secs,
            approval.expires_at_secs,
            approval.dependency_inventory_verified,
            approval.backup_restore_verified,
        )?;
        if approval.approval_signature.canonical_subject != expected_subject {
            return Err(SecretsError::KeyRetirementUnapproved(
                "key destruction approval signature subject does not match ring and version",
            ));
        }
        verify_cosignature_envelope_with_policy(
            &approval.approval_signature,
            profile,
            SignatureDomain::TenantAuthorization,
            signature_suite,
            profile_epoch,
            selection,
            exception,
            Some(&self.governance_trust_root),
            observed_assurance_label,
            authority.trusted_keys(),
            verifier,
        )
        .map_err(|_| {
            SecretsError::KeyRetirementUnapproved(
                "key destruction tenant-authorization signature verification failed",
            )
        })?;
        if is_destroyed {
            return Err(SecretsError::KeyVersionDestroyed(version));
        }
        let destroyed_material_fp = {
            let Some(existing_key) = self.versions.get(&version).and_then(KekVersionEntry::key)
            else {
                return Err(SecretsError::KeyVersionUnavailable(version));
            };
            compute_kek_material_fingerprint(
                &self.tenant_id,
                &self.ring_instance_id,
                &self.key_name,
                existing_key,
            )?
        };
        if let Some(entry) = self.versions.get_mut(&version) {
            entry.state = KeyLifecycleState::Destroyed;
            entry.key = None;
            entry.activated_at_secs = None;
        }
        self.destroyed_key_fingerprints
            .insert(destroyed_material_fp);
        self.commit_clock_secs(ceremony_now_secs);
        self.monotonic_clock_floor_secs = self.monotonic_clock_floor_secs.max(ceremony_now_secs);
        self.consumed_approval_ids
            .insert(approval.approval_record_id.clone());
        Ok(())
    }

    /// Encrypt an [`PayloadClass::Unprotected`] storage object under a freshly generated per-object
    /// DEK and wrap that DEK under a one-time HKDF-derived subkey from the active KEK version.
    ///
    /// Pass `prior_revision = None` when creating a new object (assigns `object_revision = 1`) or
    /// `prior_revision = Some(existing_revision)` when overwriting an existing `object_id` so
    /// `object_revision` advances monotonically to `existing_revision + 1` and binds into the
    /// object AEAD AAD and HKDF key-derivation context.
    ///
    /// Protected payload classes are unconditionally refused with
    /// [`SecretsError::ProtectedClassRequiresMne3`]; callers must seal them via `munio-custody`,
    /// verify the sealed envelope into a [`VerifiedProtectedEnvelope`], and then call
    /// [`Self::wrap_protected_envelope`].
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::ProtectedClassRequiresMne3`] for any protected class,
    /// [`SecretsError::KeyRotationRequired`] if the active KEK has reached or exceeded
    /// `auto_rotate_period_secs`, [`SecretsError::StorageRevisionConflict`] if `prior_revision`
    /// is `Some(0)` or overflows, or [`SecretsError::StorageConfigurationError`] /
    /// [`SecretsError::StorageIntegrityFailure`] / [`SecretsError::KeyVersionUnavailable`] on
    /// input, entropy, or cryptographic failure.
    #[expect(
        clippy::too_many_arguments,
        reason = "Storage wrapping explicitly binds AEAD cipher, CSPRNG entropy, trusted clock, object identity, payload class, plaintext, and monotonic revision"
    )]
    pub fn wrap_unprotected_object(
        &self,
        aead: &dyn AeadCipher,
        entropy: &dyn StorageEntropySource,
        clock: &dyn TrustedClock,
        object_id: &str,
        payload_class: PayloadClass,
        plaintext: &[u8],
        prior_revision: Option<u64>,
    ) -> Result<WrappedStorageObject, SecretsError> {
        if payload_class.is_protected() {
            return Err(SecretsError::ProtectedClassRequiresMne3);
        }
        let next_revision = resolve_next_revision(prior_revision)?;
        self.seal_object_inner(
            aead,
            entropy,
            clock,
            object_id,
            payload_class,
            next_revision,
            plaintext,
            None,
        )
    }

    /// Apply defense-in-depth storage encryption around a payload that is **already** sealed under
    /// `mne3-x25519-mlkem768-hqc3-r20261012-01` and verified by `munio-custody` into an opaque
    /// [`VerifiedProtectedEnvelope`].
    ///
    /// Pass `prior_revision = None` for a newly created object (`object_revision = 1`) or
    /// `prior_revision = Some(existing_revision)` when overwriting an existing `object_id` so
    /// `object_revision` advances monotonically and blocks rollback to superseded ciphertexts.
    ///
    /// # Shared governance root and revocation floor policy
    ///
    /// Accepting only [`VerifiedProtectedEnvelope`] guarantees that arbitrary caller-fabricated
    /// bytes can never enter protected-class storage wrapping without first passing structural
    /// `mne3` header, digest, suite, and custody-attestation verification. Because storage rings
    /// and custody-authority attestations for a tenant share the same pinned
    /// [`GovernanceTrustRootBinding`] and monotonic revocation epoch floor, this method additionally
    /// revalidates `verified` against `self.governance_trust_root`,
    /// `self.min_authority_revocation_epoch`, and the current trusted clock (and monotonic clock
    /// floor) before sealing or advancing clock state.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::TenantMismatch`] if `verified` belongs to another tenant,
    /// [`SecretsError::AuthPolicyViolation`] if `verified` was attested under a different
    /// governance trust root, a revoked authority epoch, or an expired/not-yet-valid custody
    /// attestation window, [`SecretsError::KeyRotationRequired`] if the active KEK has reached or
    /// exceeded `auto_rotate_period_secs`, [`SecretsError::StorageRevisionConflict`] if
    /// `prior_revision` is `Some(0)` or overflows, or [`SecretsError::StorageConfigurationError`] /
    /// [`SecretsError::StorageIntegrityFailure`] / [`SecretsError::KeyVersionUnavailable`] on
    /// input, entropy, or cryptographic failure.
    pub fn wrap_protected_envelope(
        &self,
        aead: &dyn AeadCipher,
        entropy: &dyn StorageEntropySource,
        clock: &dyn TrustedClock,
        object_id: &str,
        verified: &VerifiedProtectedEnvelope,
        prior_revision: Option<u64>,
    ) -> Result<WrappedStorageObject, SecretsError> {
        if verified.tenant_id() != &self.tenant_id {
            return Err(SecretsError::TenantMismatch);
        }
        let next_revision = resolve_next_revision(prior_revision)?;
        let (raw_now, current_floor) = self.sample_clock_secs(clock)?;
        if !verified.is_valid_for_policy(
            self.governance_trust_root,
            self.min_authority_revocation_epoch,
            raw_now,
        ) || !verified.is_valid_for_policy(
            self.governance_trust_root,
            self.min_authority_revocation_epoch,
            raw_now.max(current_floor),
        ) {
            return Err(SecretsError::AuthPolicyViolation(
                "verified protected envelope governance root, revocation epoch, or attestation validity window is not valid for this storage KEK ring",
            ));
        }
        self.seal_object_inner_with_sample(
            aead,
            entropy,
            raw_now,
            current_floor,
            object_id,
            verified.payload_class(),
            next_revision,
            verified.canonical_bytes(),
            Some(*verified.envelope_digest()),
        )
    }

    /// Unwrap the per-object DEK and decrypt a [`WrappedStorageObject`] after verifying that its
    /// authenticated `object_id`, `payload_class`, and `object_revision` match the caller's
    /// authoritative `(expected_object_id, expected_payload_class, expected_revision)`.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::TenantMismatch`], [`SecretsError::KeyVersionUnavailable`],
    /// [`SecretsError::KeyVersionDestroyed`], [`SecretsError::StorageRevisionConflict`], or
    /// [`SecretsError::StorageIntegrityFailure`] if object identity, payload-class, or revision
    /// binding, KEK state, or AEAD authentication fails.
    pub fn unwrap_object(
        &self,
        aead: &dyn AeadCipher,
        object: &WrappedStorageObject,
        expected_object_id: &str,
        expected_payload_class: PayloadClass,
        expected_revision: u64,
    ) -> Result<SecretMaterial, SecretsError> {
        self.verify_aead_suite(aead)?;
        self.verify_object_binding(object)?;
        verify_expected_object_binding(object, expected_object_id, expected_payload_class)?;
        verify_expected_revision(object, expected_revision)?;
        let dek = self.unwrap_dek_only(aead, object)?;
        let obj_aad = encode_object_aad(
            self.aead_suite,
            &self.tenant_id,
            &self.key_name,
            &object.object_id,
            object.payload_class,
            object.object_revision,
            object.protected_envelope_digest.as_ref(),
        )?;
        let plaintext = aead
            .open(
                &dek,
                &object.object_nonce,
                &obj_aad,
                &object.ciphertext,
                &object.object_tag,
            )
            .map_err(|_| SecretsError::StorageIntegrityFailure("object AEAD open failed"))?;
        if let Some(expected_digest) = object.protected_envelope_digest.as_ref() {
            let actual_digest = try_sha512(plaintext.as_slice()).map_err(|_| {
                SecretsError::StorageIntegrityFailure(
                    "failed to hash unwrapped protected envelope plaintext",
                )
            })?;
            if !ct_eq_slices(actual_digest.as_bytes(), expected_digest.as_bytes()) {
                return Err(SecretsError::StorageIntegrityFailure(
                    "unwrapped protected envelope plaintext does not match authenticated digest",
                ));
            }
        }
        SecretMaterial::from_secret_vec(plaintext)
    }

    /// Rewrap an object's DEK under a fresh HKDF-derived subkey from the latest active KEK version
    /// after verifying `(expected_object_id, expected_payload_class, expected_revision)`,
    /// **without** modifying object ciphertext, object nonce, object tag, or `object_revision`.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::TenantMismatch`], [`SecretsError::KeyVersionUnavailable`],
    /// [`SecretsError::KeyVersionDestroyed`], [`SecretsError::KeyRotationRequired`],
    /// [`SecretsError::StorageRevisionConflict`], or [`SecretsError::StorageIntegrityFailure`].
    #[expect(
        clippy::too_many_arguments,
        reason = "DEK rewrap explicitly binds AEAD cipher, CSPRNG entropy, trusted clock, wrapped object, and authoritative object identity/class/revision expectations"
    )]
    pub fn rewrap_dek(
        &self,
        aead: &dyn AeadCipher,
        entropy: &dyn StorageEntropySource,
        clock: &dyn TrustedClock,
        object: &WrappedStorageObject,
        expected_object_id: &str,
        expected_payload_class: PayloadClass,
        expected_revision: u64,
    ) -> Result<WrappedStorageObject, SecretsError> {
        self.verify_aead_suite(aead)?;
        self.verify_object_binding(object)?;
        verify_expected_object_binding(object, expected_object_id, expected_payload_class)?;
        verify_expected_revision(object, expected_revision)?;
        let dek = self.unwrap_dek_only(aead, object)?;
        let (raw_now, current_floor) = self.sample_clock_secs(clock)?;
        let (active_version, active_kek) =
            self.active_encryption_key_from_sample(raw_now, current_floor)?;
        let raw_entropy = SecretBytes::<64>::try_boxed_from_filled(|dst| entropy.fill_random(dst))?;
        let new_wrap_salt = derive_rewrap_salt(
            &raw_entropy,
            &object.dek_wrap_salt,
            &self.tenant_id,
            &self.ring_instance_id,
            &self.key_name,
            active_version,
            &object.object_id,
            object.object_revision,
        )?;
        drop(raw_entropy);
        let (wrap_key, wrap_nonce) = derive_kek_wrap_material(
            active_kek,
            &new_wrap_salt,
            &self.tenant_id,
            &self.ring_instance_id,
            &self.key_name,
            active_version,
            &object.object_id,
            object.object_revision,
        )?;
        let dek_aad = encode_dek_aad(
            self.aead_suite,
            &self.tenant_id,
            &self.key_name,
            active_version,
            &new_wrap_salt,
            &object.object_id,
            object.object_revision,
            object.payload_class,
            object.protected_envelope_digest.as_ref(),
        )?;
        let (wrapped_dek, dek_wrap_tag) = aead
            .seal(&wrap_key, &wrap_nonce, &dek_aad, dek.as_slice())
            .map_err(|_| SecretsError::StorageIntegrityFailure("DEK rewrap AEAD seal failed"))?;
        self.commit_clock_secs(raw_now);
        Ok(WrappedStorageObject {
            aead_suite: self.aead_suite,
            tenant_id: object.tenant_id.clone(),
            key_name: object.key_name.clone(),
            object_id: object.object_id.clone(),
            payload_class: object.payload_class,
            object_revision: object.object_revision,
            kek_version: active_version,
            dek_wrap_salt: new_wrap_salt,
            wrapped_dek,
            dek_wrap_tag,
            object_nonce: object.object_nonce,
            ciphertext: object.ciphertext.clone(),
            object_tag: object.object_tag,
            protected_envelope_digest: object.protected_envelope_digest,
        })
    }

    /// Re-encrypt an [`PayloadClass::Unprotected`] storage object under a fresh per-object DEK and
    /// latest KEK version after verifying `(expected_object_id, expected_payload_class,
    /// expected_revision)`, advancing `object_revision` by `1` and generating new ciphertext.
    ///
    /// Protected payload classes (and any object carrying a `protected_envelope_digest`) are
    /// unconditionally refused with [`SecretsError::AuthPolicyViolation`]; callers must pass a
    /// policy-valid [`VerifiedProtectedEnvelope`] to [`Self::reencrypt_protected_envelope`] so
    /// governance root, authority revocation epoch, and custody attestation validity windows are
    /// revalidated before sealing a new revision.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::TenantMismatch`], [`SecretsError::AuthPolicyViolation`],
    /// [`SecretsError::KeyVersionUnavailable`], [`SecretsError::KeyVersionDestroyed`],
    /// [`SecretsError::KeyRotationRequired`], [`SecretsError::StorageRevisionConflict`],
    /// [`SecretsError::StorageConfigurationError`], or [`SecretsError::StorageIntegrityFailure`].
    #[expect(
        clippy::too_many_arguments,
        reason = "Object re-encryption explicitly binds AEAD cipher, CSPRNG entropy, trusted clock, wrapped object, and authoritative object identity/class/revision expectations"
    )]
    pub fn reencrypt_object(
        &self,
        aead: &dyn AeadCipher,
        entropy: &dyn StorageEntropySource,
        clock: &dyn TrustedClock,
        object: &WrappedStorageObject,
        expected_object_id: &str,
        expected_payload_class: PayloadClass,
        expected_revision: u64,
    ) -> Result<WrappedStorageObject, SecretsError> {
        self.verify_aead_suite(aead)?;
        self.verify_object_binding(object)?;
        if expected_payload_class.is_protected()
            || object.payload_class.is_protected()
            || object.protected_envelope_digest.is_some()
        {
            return Err(SecretsError::AuthPolicyViolation(
                "protected storage objects must be re-encrypted via reencrypt_protected_envelope with a policy-valid VerifiedProtectedEnvelope",
            ));
        }
        let plaintext = self.unwrap_object(
            aead,
            object,
            expected_object_id,
            expected_payload_class,
            expected_revision,
        )?;
        let next_revision =
            object
                .object_revision
                .checked_add(1)
                .ok_or(SecretsError::StorageRevisionConflict(
                    "object revision counter overflow",
                ))?;
        self.seal_object_inner(
            aead,
            entropy,
            clock,
            &object.object_id,
            object.payload_class,
            next_revision,
            plaintext.expose_bytes(),
            None,
        )
    }

    /// Re-encrypt a defense-in-depth wrapped protected envelope under a fresh per-object DEK and
    /// latest KEK version after verifying `(expected_object_id, expected_revision)`, matching both
    /// `protected_envelope_digest` and unwrapped canonical bytes against `verified`, and
    /// revalidating `verified` against this ring's pinned [`GovernanceTrustRootBinding`],
    /// `min_authority_revocation_epoch`, and current trusted clock (and monotonic clock floor).
    ///
    /// Advances `object_revision` by `1` and generates new ciphertext without advancing clock state
    /// on policy, digest, or integrity rejection.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::TenantMismatch`], [`SecretsError::AuthPolicyViolation`],
    /// [`SecretsError::KeyVersionUnavailable`], [`SecretsError::KeyVersionDestroyed`],
    /// [`SecretsError::KeyRotationRequired`], [`SecretsError::StorageRevisionConflict`],
    /// [`SecretsError::StorageConfigurationError`], or [`SecretsError::StorageIntegrityFailure`].
    #[expect(
        clippy::too_many_arguments,
        reason = "Protected envelope re-encryption explicitly binds AEAD cipher, CSPRNG entropy, trusted clock, wrapped object, authoritative object identity/revision expectations, and verified protected envelope"
    )]
    pub fn reencrypt_protected_envelope(
        &self,
        aead: &dyn AeadCipher,
        entropy: &dyn StorageEntropySource,
        clock: &dyn TrustedClock,
        object: &WrappedStorageObject,
        expected_object_id: &str,
        expected_revision: u64,
        verified: &VerifiedProtectedEnvelope,
    ) -> Result<WrappedStorageObject, SecretsError> {
        if verified.tenant_id() != &self.tenant_id {
            return Err(SecretsError::TenantMismatch);
        }
        self.verify_aead_suite(aead)?;
        self.verify_object_binding(object)?;
        if object.protected_envelope_digest != Some(*verified.envelope_digest()) {
            return Err(SecretsError::StorageIntegrityFailure(
                "wrapped protected object digest does not match verified protected envelope",
            ));
        }
        let (raw_now, current_floor) = self.sample_clock_secs(clock)?;
        if !verified.is_valid_for_policy(
            self.governance_trust_root,
            self.min_authority_revocation_epoch,
            raw_now,
        ) || !verified.is_valid_for_policy(
            self.governance_trust_root,
            self.min_authority_revocation_epoch,
            raw_now.max(current_floor),
        ) {
            return Err(SecretsError::AuthPolicyViolation(
                "verified protected envelope governance root, revocation epoch, or attestation validity window is not valid for this storage KEK ring",
            ));
        }
        let plaintext = self.unwrap_object(
            aead,
            object,
            expected_object_id,
            verified.payload_class(),
            expected_revision,
        )?;
        if !ct_eq_slices(plaintext.expose_bytes(), verified.canonical_bytes()) {
            return Err(SecretsError::StorageIntegrityFailure(
                "wrapped protected object plaintext does not match verified protected envelope",
            ));
        }
        let next_revision =
            object
                .object_revision
                .checked_add(1)
                .ok_or(SecretsError::StorageRevisionConflict(
                    "object revision counter overflow",
                ))?;
        self.seal_object_inner_with_sample(
            aead,
            entropy,
            raw_now,
            current_floor,
            &object.object_id,
            verified.payload_class(),
            next_revision,
            verified.canonical_bytes(),
            Some(*verified.envelope_digest()),
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Internal storage sealing helper keeps explicit clock, revision, and protected digest binding"
    )]
    fn seal_object_inner(
        &self,
        aead: &dyn AeadCipher,
        entropy: &dyn StorageEntropySource,
        clock: &dyn TrustedClock,
        object_id: &str,
        payload_class: PayloadClass,
        object_revision: u64,
        plaintext: &[u8],
        protected_envelope_digest: Option<Sha512Digest>,
    ) -> Result<WrappedStorageObject, SecretsError> {
        let (raw_now, current_floor) = self.sample_clock_secs(clock)?;
        self.seal_object_inner_with_sample(
            aead,
            entropy,
            raw_now,
            current_floor,
            object_id,
            payload_class,
            object_revision,
            plaintext,
            protected_envelope_digest,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Internal storage sealing helper keeps pre-sampled clock bounds, revision, and protected digest binding"
    )]
    fn seal_object_inner_with_sample(
        &self,
        aead: &dyn AeadCipher,
        entropy: &dyn StorageEntropySource,
        raw_now: u64,
        current_floor: u64,
        object_id: &str,
        payload_class: PayloadClass,
        object_revision: u64,
        plaintext: &[u8],
        protected_envelope_digest: Option<Sha512Digest>,
    ) -> Result<WrappedStorageObject, SecretsError> {
        self.verify_aead_suite(aead)?;
        if object_id.is_empty() || object_id.len() > MAX_STORAGE_OBJECT_ID_LEN {
            return Err(SecretsError::StorageConfigurationError(
                "storage object_id must be non-empty and within 512 bytes",
            ));
        }
        if plaintext.is_empty() || plaintext.len() > MAX_STORAGE_CIPHERTEXT_BYTES {
            return Err(SecretsError::StorageConfigurationError(
                "storage object plaintext must be non-empty and within 16 MiB",
            ));
        }
        let (kek_version, kek) = self.active_encryption_key_from_sample(raw_now, current_floor)?;
        // Relies on `StorageEntropySource` being backed by a non-repeating CSPRNG/HSM RNG so every
        // seal derives an independent `(DEK, object_nonce)` and KEK-wrap salt without unbounded
        // in-memory nonce tracking; `derive_object_key_material` rejects degenerate/duplicate draws
        // and `derive_effective_wrap_salt` binds the full 64-byte draw into the stored wrap salt.
        let raw_entropy = SecretBytes::<64>::try_boxed_from_filled(|dst| entropy.fill_random(dst))?;
        let object_seed = SecretBytes::<32>::try_boxed_from_filled(|dst| {
            dst.copy_from_slice(&raw_entropy.as_slice()[..32]);
            Ok::<(), SecretsError>(())
        })?;
        let raw_wrap_salt: &[u8; 32] = raw_entropy.as_slice()[32..].try_into().map_err(|_| {
            SecretsError::StorageIntegrityFailure("storage entropy wrap-salt slice mismatch")
        })?;
        let (dek, object_nonce) = derive_object_key_material(
            &object_seed,
            raw_wrap_salt,
            &self.tenant_id,
            &self.ring_instance_id,
            &self.key_name,
            object_id,
            object_revision,
        )?;
        let dek_wrap_salt = derive_effective_wrap_salt(
            &raw_entropy,
            &self.tenant_id,
            &self.ring_instance_id,
            &self.key_name,
            object_id,
            object_revision,
        )?;
        drop(object_seed);
        drop(raw_entropy);
        validate_derived_object_key_material(&dek, &object_nonce, &dek_wrap_salt)?;
        let (wrap_key, wrap_nonce) = derive_kek_wrap_material(
            kek,
            &dek_wrap_salt,
            &self.tenant_id,
            &self.ring_instance_id,
            &self.key_name,
            kek_version,
            object_id,
            object_revision,
        )?;
        let dek_aad = encode_dek_aad(
            self.aead_suite,
            &self.tenant_id,
            &self.key_name,
            kek_version,
            &dek_wrap_salt,
            object_id,
            object_revision,
            payload_class,
            protected_envelope_digest.as_ref(),
        )?;
        let (wrapped_dek, dek_wrap_tag) = aead
            .seal(&wrap_key, &wrap_nonce, &dek_aad, dek.as_slice())
            .map_err(|_| SecretsError::StorageIntegrityFailure("DEK wrap AEAD seal failed"))?;
        let obj_aad = encode_object_aad(
            self.aead_suite,
            &self.tenant_id,
            &self.key_name,
            object_id,
            payload_class,
            object_revision,
            protected_envelope_digest.as_ref(),
        )?;
        let (ciphertext, object_tag) = aead
            .seal(&dek, &object_nonce, &obj_aad, plaintext)
            .map_err(|_| SecretsError::StorageIntegrityFailure("object AEAD seal failed"))?;
        self.commit_clock_secs(raw_now);
        Ok(WrappedStorageObject {
            aead_suite: self.aead_suite,
            tenant_id: self.tenant_id.clone(),
            key_name: self.key_name.clone(),
            object_id: String::from(object_id),
            payload_class,
            object_revision,
            kek_version,
            dek_wrap_salt,
            wrapped_dek,
            dek_wrap_tag,
            object_nonce,
            ciphertext,
            object_tag,
            protected_envelope_digest,
        })
    }

    fn verify_aead_suite(&self, aead: &dyn AeadCipher) -> Result<(), SecretsError> {
        if aead.suite_id() != self.aead_suite.as_str() {
            return Err(SecretsError::StorageIntegrityFailure(
                "supplied AEAD cipher suite does not match storage KEK ring suite",
            ));
        }
        Ok(())
    }

    fn verify_object_binding(&self, object: &WrappedStorageObject) -> Result<(), SecretsError> {
        if object.aead_suite != self.aead_suite {
            return Err(SecretsError::StorageIntegrityFailure(
                "wrapped object AEAD suite does not match KEK ring suite",
            ));
        }
        if object.tenant_id != self.tenant_id {
            return Err(SecretsError::TenantMismatch);
        }
        if object.key_name != self.key_name {
            return Err(SecretsError::StorageIntegrityFailure(
                "wrapped object belongs to a different KEK ring",
            ));
        }
        Ok(())
    }

    fn active_encryption_key_from_sample(
        &self,
        raw_now: u64,
        current_floor: u64,
    ) -> Result<(u64, &SecretBytes<32>), SecretsError> {
        if raw_now < current_floor {
            return Err(SecretsError::StorageConfigurationError(
                "trusted clock regressed below storage KEK monotonic clock floor",
            ));
        }
        if let Err(err) = validate_rotation_freshness(
            raw_now,
            self.active_activated_at_secs,
            self.controls.auto_rotate_period_secs,
            self.latest_version,
        ) {
            self.commit_clock_secs(self.active_version_rotation_due_at_secs());
            return Err(err);
        }
        if self.latest_version < self.controls.min_encryption_version {
            return Err(SecretsError::KeyVersionUnavailable(self.latest_version));
        }
        let Some(entry) = self.versions.get(&self.latest_version) else {
            return Err(SecretsError::KeyVersionUnavailable(self.latest_version));
        };
        if entry.state() != KeyLifecycleState::Active {
            return Err(SecretsError::KeyVersionUnavailable(self.latest_version));
        }
        let Some(key) = entry.key() else {
            return Err(SecretsError::KeyVersionUnavailable(self.latest_version));
        };
        Ok((self.latest_version, key))
    }

    fn decryption_key(&self, version: u64) -> Result<&SecretBytes<32>, SecretsError> {
        match self.versions.get(&version) {
            Some(entry) if entry.state() == KeyLifecycleState::Destroyed => {
                Err(SecretsError::KeyVersionDestroyed(version))
            }
            Some(entry) => {
                if version < self.controls.min_decryption_version {
                    return Err(SecretsError::KeyVersionUnavailable(version));
                }
                entry
                    .key()
                    .ok_or(SecretsError::KeyVersionUnavailable(version))
            }
            None => Err(SecretsError::KeyVersionUnavailable(version)),
        }
    }

    fn unwrap_dek_only(
        &self,
        aead: &dyn AeadCipher,
        object: &WrappedStorageObject,
    ) -> Result<Box<SecretBytes<32>>, SecretsError> {
        let kek = self.decryption_key(object.kek_version)?;
        let (wrap_key, wrap_nonce) = derive_kek_wrap_material(
            kek,
            &object.dek_wrap_salt,
            &self.tenant_id,
            &self.ring_instance_id,
            &self.key_name,
            object.kek_version,
            &object.object_id,
            object.object_revision,
        )?;
        let dek_aad = encode_dek_aad(
            self.aead_suite,
            &self.tenant_id,
            &self.key_name,
            object.kek_version,
            &object.dek_wrap_salt,
            &object.object_id,
            object.object_revision,
            object.payload_class,
            object.protected_envelope_digest.as_ref(),
        )?;
        let raw_dek = aead
            .open(
                &wrap_key,
                &wrap_nonce,
                &dek_aad,
                &object.wrapped_dek,
                &object.dek_wrap_tag,
            )
            .map_err(|_| SecretsError::StorageIntegrityFailure("DEK unwrap AEAD open failed"))?;
        SecretBytes::<32>::try_boxed_from_filled(|dst| {
            let src = raw_dek.as_slice();
            if src.len() != dst.len() {
                return Err(SecretsError::StorageIntegrityFailure(
                    "unwrapped DEK length mismatch",
                ));
            }
            dst.copy_from_slice(src);
            Ok(())
        })
    }
}

const fn resolve_next_revision(prior_revision: Option<u64>) -> Result<u64, SecretsError> {
    match prior_revision {
        None => Ok(1),
        Some(0) => Err(SecretsError::StorageRevisionConflict(
            "prior_revision must be >= 1 when overwriting an existing object",
        )),
        Some(prev) => match prev.checked_add(1) {
            Some(next) => Ok(next),
            None => Err(SecretsError::StorageRevisionConflict(
                "object revision counter overflow",
            )),
        },
    }
}

fn verify_expected_object_binding(
    object: &WrappedStorageObject,
    expected_object_id: &str,
    expected_payload_class: PayloadClass,
) -> Result<(), SecretsError> {
    if expected_object_id.is_empty() || object.object_id != expected_object_id {
        return Err(SecretsError::StorageIntegrityFailure(
            "wrapped storage object_id does not match expected_object_id",
        ));
    }
    if object.payload_class != expected_payload_class {
        return Err(SecretsError::StorageIntegrityFailure(
            "wrapped storage object payload_class does not match expected_payload_class",
        ));
    }
    Ok(())
}

const fn verify_expected_revision(
    object: &WrappedStorageObject,
    expected_revision: u64,
) -> Result<(), SecretsError> {
    if expected_revision == 0 || object.object_revision != expected_revision {
        return Err(SecretsError::StorageRevisionConflict(
            "wrapped storage object revision does not match expected_revision",
        ));
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "DEK AAD explicitly binds AEAD suite, tenant, key name, KEK version, wrap salt, object_id, object_revision, payload class, and protected digest"
)]
fn encode_dek_aad(
    aead_suite: StorageAeadSuite,
    tenant_id: &TenantId,
    key_name: &str,
    kek_version: u64,
    dek_wrap_salt: &[u8; 32],
    object_id: &str,
    object_revision: u64,
    payload_class: PayloadClass,
    protected_digest: Option<&Sha512Digest>,
) -> Result<Vec<u8>, SecretsError> {
    let err = || SecretsError::StorageIntegrityFailure("failed to encode DEK AAD");
    let mut out = Vec::new();
    write_lp(&mut out, STORAGE_DEK_AAD_PREFIX).map_err(|_| err())?;
    write_lp(&mut out, aead_suite.as_str().as_bytes()).map_err(|_| err())?;
    write_lp(&mut out, tenant_id.as_str().as_bytes()).map_err(|_| err())?;
    write_lp(&mut out, key_name.as_bytes()).map_err(|_| err())?;
    out.extend_from_slice(&kek_version.to_be_bytes());
    write_lp(&mut out, dek_wrap_salt).map_err(|_| err())?;
    write_lp(&mut out, object_id.as_bytes()).map_err(|_| err())?;
    out.extend_from_slice(&object_revision.to_be_bytes());
    write_lp(&mut out, payload_class.as_str().as_bytes()).map_err(|_| err())?;
    if let Some(digest) = protected_digest {
        out.push(1);
        write_lp(&mut out, digest.as_bytes()).map_err(|_| err())?;
    } else {
        out.push(0);
    }
    Ok(out)
}

fn encode_object_aad(
    aead_suite: StorageAeadSuite,
    tenant_id: &TenantId,
    key_name: &str,
    object_id: &str,
    payload_class: PayloadClass,
    object_revision: u64,
    protected_digest: Option<&Sha512Digest>,
) -> Result<Vec<u8>, SecretsError> {
    let err = || SecretsError::StorageIntegrityFailure("failed to encode object AAD");
    let mut out = Vec::new();
    write_lp(&mut out, STORAGE_OBJECT_AAD_PREFIX).map_err(|_| err())?;
    write_lp(&mut out, aead_suite.as_str().as_bytes()).map_err(|_| err())?;
    write_lp(&mut out, tenant_id.as_str().as_bytes()).map_err(|_| err())?;
    write_lp(&mut out, key_name.as_bytes()).map_err(|_| err())?;
    write_lp(&mut out, object_id.as_bytes()).map_err(|_| err())?;
    write_lp(&mut out, payload_class.as_str().as_bytes()).map_err(|_| err())?;
    out.extend_from_slice(&object_revision.to_be_bytes());
    if let Some(digest) = protected_digest {
        out.push(1);
        write_lp(&mut out, digest.as_bytes()).map_err(|_| err())?;
    } else {
        out.push(0);
    }
    Ok(out)
}

/// Delegate escrow-secret sealing exclusively through [`munio_custody::protection::seal_protected_payload`].
///
/// Storage encryption can never replace `mne3`; in production builds this call propagates the
/// fail-closed HQC stop gate (`LIM-PROTECTED-CLASS-HQC`, exit code `8`).
///
/// # Errors
///
/// Returns [`SecretsError::Protection`] for any custody policy, stop-gate, keyset, or envelope
/// refusal.
#[expect(
    clippy::too_many_arguments,
    reason = "Direct security-boundary delegation to munio_custody::protection::seal_protected_payload"
)]
pub fn seal_escrow_secret(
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
) -> Result<(Sealed<EscrowSecret>, EncryptedEnvelope), SecretsError> {
    seal_protected_payload::<EscrowSecret>(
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
    )
    .map_err(SecretsError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_derived_wrap_material_rejects_either_all_zero_input() {
        let zero_key = [0u8; 32];
        let nonzero_key = [0x11u8; 32];
        let zero_nonce = [0u8; 12];
        let nonzero_nonce = [0x22u8; 12];

        assert!(validate_derived_wrap_material(&zero_key, &nonzero_nonce).is_err());
        assert!(validate_derived_wrap_material(&nonzero_key, &zero_nonce).is_err());
        assert!(validate_derived_wrap_material(&nonzero_key, &nonzero_nonce).is_ok());
    }

    #[test]
    fn hkdf_sha512_kek_wrap_and_aad_match_independent_oracle_vector()
    -> Result<(), Box<dyn std::error::Error>> {
        use munio_crypto::digest::try_sha256;

        // Independent RFC 5869 HKDF-SHA-512 and LP-framed SHA-256 oracle vector generated outside
        // Rust to freeze byte-level compatibility of wrap key, wrap nonce, per-object DEK,
        // per-object nonce, DEK AAD, and object AAD.
        const EXPECTED_WRAP_KEY_HEX: &str =
            "ecaf9f22726e5e6d62ec12c62fc025a360dd1efd784c7782226912380077a37e";
        const EXPECTED_WRAP_NONCE_HEX: &str = "2d838702fa115d3879d0302c";
        const EXPECTED_OBJ_DEK_HEX: &str =
            "137255b677c1c7ee85ce69801f66699fc63922b894ce7805c90fd6ae6eb1b947";
        const EXPECTED_OBJ_NONCE_HEX: &str = "a00d61c65cc27d9b344f68b4";
        const EXPECTED_DEK_AAD_SHA256: &str =
            "0243e4b3ab580d779d5cddbbdf21980cc9a4ef220fcc6b04987d3a03232d575e";
        const EXPECTED_OBJ_AAD_SHA256: &str =
            "da17b13b181b1237acbd235844b8b0c44809df864231152f58a4dfe89eb3ad37";

        let to_hex = |bytes: &[u8]| -> String {
            bytes
                .iter()
                .fold(String::with_capacity(bytes.len() * 2), |mut acc, b| {
                    use std::fmt::Write as _;
                    let _ = write!(acc, "{b:02x}");
                    acc
                })
        };

        let tenant_id = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let other_tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-ffffffffffff")?;
        let kek_bytes = SecretBytes::from_array([0x41u8; 32]);
        let salt: [u8; 32] = core::array::from_fn(|idx| 0x10u8 + u8::try_from(idx).unwrap_or(0));
        let seed = SecretBytes::from_array(core::array::from_fn(|idx| {
            0x20u8 + u8::try_from(idx).unwrap_or(0)
        }));

        let (wrap_key, wrap_nonce) = derive_kek_wrap_material(
            &kek_bytes,
            &salt,
            &tenant_id,
            "ring/compatibility-oracle-01",
            "tenant/storage-primary",
            1,
            "obj/compatibility-oracle-01",
            1,
        )?;
        assert_eq!(to_hex(wrap_key.as_slice()), EXPECTED_WRAP_KEY_HEX);
        assert_eq!(to_hex(&wrap_nonce), EXPECTED_WRAP_NONCE_HEX);

        let (obj_dek, obj_nonce) = derive_object_key_material(
            &seed,
            &salt,
            &tenant_id,
            "ring/compatibility-oracle-01",
            "tenant/storage-primary",
            "obj/compatibility-oracle-01",
            1,
        )?;
        assert_eq!(to_hex(obj_dek.as_slice()), EXPECTED_OBJ_DEK_HEX);
        assert_eq!(to_hex(&obj_nonce), EXPECTED_OBJ_NONCE_HEX);

        // Domain separation: varying any context field changes derived wrap and object material.
        let (wk_tenant, wn_tenant) = derive_kek_wrap_material(
            &kek_bytes,
            &salt,
            &other_tenant,
            "ring/compatibility-oracle-01",
            "tenant/storage-primary",
            1,
            "obj/compatibility-oracle-01",
            1,
        )?;
        assert_ne!(wk_tenant.as_slice(), wrap_key.as_slice());
        assert_ne!(wn_tenant, wrap_nonce);

        let (wk_ring, wn_ring) = derive_kek_wrap_material(
            &kek_bytes,
            &salt,
            &tenant_id,
            "ring/other-incarnation",
            "tenant/storage-primary",
            1,
            "obj/compatibility-oracle-01",
            1,
        )?;
        assert_ne!(wk_ring.as_slice(), wrap_key.as_slice());
        assert_ne!(wn_ring, wrap_nonce);

        let (wk_ver, wn_ver) = derive_kek_wrap_material(
            &kek_bytes,
            &salt,
            &tenant_id,
            "ring/compatibility-oracle-01",
            "tenant/storage-primary",
            2,
            "obj/compatibility-oracle-01",
            1,
        )?;
        assert_ne!(wk_ver.as_slice(), wrap_key.as_slice());
        assert_ne!(wn_ver, wrap_nonce);

        let (wk_obj, wn_obj) = derive_kek_wrap_material(
            &kek_bytes,
            &salt,
            &tenant_id,
            "ring/compatibility-oracle-01",
            "tenant/storage-primary",
            1,
            "obj/other-object",
            1,
        )?;
        assert_ne!(wk_obj.as_slice(), wrap_key.as_slice());
        assert_ne!(wn_obj, wrap_nonce);

        let (wk_rev, wn_rev) = derive_kek_wrap_material(
            &kek_bytes,
            &salt,
            &tenant_id,
            "ring/compatibility-oracle-01",
            "tenant/storage-primary",
            1,
            "obj/compatibility-oracle-01",
            2,
        )?;
        assert_ne!(wk_rev.as_slice(), wrap_key.as_slice());
        assert_ne!(wn_rev, wrap_nonce);

        let (od_rev, on_rev) = derive_object_key_material(
            &seed,
            &salt,
            &tenant_id,
            "ring/compatibility-oracle-01",
            "tenant/storage-primary",
            "obj/compatibility-oracle-01",
            2,
        )?;
        assert_ne!(od_rev.as_slice(), obj_dek.as_slice());
        assert_ne!(on_rev, obj_nonce);

        let dek_aad = encode_dek_aad(
            StorageAeadSuite::Aes256Gcm,
            &tenant_id,
            "tenant/storage-primary",
            1,
            &salt,
            "obj/compatibility-oracle-01",
            1,
            PayloadClass::Unprotected,
            None,
        )?;
        let dek_aad_digest = try_sha256(&dek_aad)?;
        assert_eq!(dek_aad_digest.to_hex(), EXPECTED_DEK_AAD_SHA256);

        let dek_aad_rev2 = encode_dek_aad(
            StorageAeadSuite::Aes256Gcm,
            &tenant_id,
            "tenant/storage-primary",
            1,
            &salt,
            "obj/compatibility-oracle-01",
            2,
            PayloadClass::Unprotected,
            None,
        )?;
        assert_ne!(dek_aad_rev2, dek_aad);

        let obj_aad = encode_object_aad(
            StorageAeadSuite::Aes256Gcm,
            &tenant_id,
            "tenant/storage-primary",
            "obj/compatibility-oracle-01",
            PayloadClass::Unprotected,
            1,
            None,
        )?;
        let obj_aad_digest = try_sha256(&obj_aad)?;
        assert_eq!(obj_aad_digest.to_hex(), EXPECTED_OBJ_AAD_SHA256);

        // Domain separation: changing protected_digest alters both DEK AAD and object AAD.
        let digest = Sha512Digest::from_bytes([0xAB; 64]);
        let dek_aad_protected = encode_dek_aad(
            StorageAeadSuite::Aes256Gcm,
            &tenant_id,
            "tenant/storage-primary",
            1,
            &salt,
            "obj/compatibility-oracle-01",
            1,
            PayloadClass::EscrowSecret,
            Some(&digest),
        )?;
        assert_ne!(dek_aad_protected, dek_aad);
        let obj_aad_protected = encode_object_aad(
            StorageAeadSuite::Aes256Gcm,
            &tenant_id,
            "tenant/storage-primary",
            "obj/compatibility-oracle-01",
            PayloadClass::EscrowSecret,
            1,
            Some(&digest),
        )?;
        assert_ne!(obj_aad_protected, obj_aad);
        Ok(())
    }

    struct FastStubAead;

    impl AeadCipher for FastStubAead {
        fn suite_id(&self) -> &str {
            AEAD_SUITE_AES_256_GCM
        }

        fn seal(
            &self,
            key: &SecretBytes<32>,
            nonce: &[u8; 12],
            _aad: &[u8],
            plaintext: &[u8],
        ) -> Result<(Vec<u8>, [u8; AEAD_TAG_LEN]), munio_custody::mne::CustodyEnvelopeError>
        {
            let key_bytes = key.as_bytes();
            let ciphertext = plaintext
                .iter()
                .enumerate()
                .map(|(i, &b)| b ^ key_bytes[i % key_bytes.len()] ^ nonce[i % nonce.len()])
                .collect();
            Ok((ciphertext, [0xA5u8; AEAD_TAG_LEN]))
        }

        fn open(
            &self,
            key: &SecretBytes<32>,
            nonce: &[u8; 12],
            _aad: &[u8],
            ciphertext: &[u8],
            _tag: &[u8; AEAD_TAG_LEN],
        ) -> Result<munio_custody::secret::SecretVec, munio_custody::mne::CustodyEnvelopeError>
        {
            let key_bytes = key.as_bytes();
            munio_custody::secret::SecretVec::try_from_filled(ciphertext.len(), |dst| {
                for (i, (out, &b)) in dst.iter_mut().zip(ciphertext.iter()).enumerate() {
                    *out = b ^ key_bytes[i % key_bytes.len()] ^ nonce[i % nonce.len()];
                }
                Ok::<(), munio_custody::mne::CustodyEnvelopeError>(())
            })
        }
    }

    struct FixedClock(u64);
    impl TrustedClock for FixedClock {
        fn now_secs(&self) -> u64 {
            self.0
        }
    }

    struct StepEntropy(std::cell::Cell<u8>);

    impl StepEntropy {
        const fn new(seed: u8) -> Self {
            Self(std::cell::Cell::new(seed))
        }
    }

    impl StorageEntropySource for StepEntropy {
        fn fill_random(&self, out: &mut [u8]) -> Result<(), SecretsError> {
            let base = self.0.get().wrapping_add(1);
            self.0.set(base);
            for (idx, slot) in out.iter_mut().enumerate() {
                *slot = base.wrapping_add(u8::try_from(idx & 0xFF).unwrap_or(0));
            }
            Ok(())
        }
    }

    struct FixedNonZeroEntropy(u8);

    impl StorageEntropySource for FixedNonZeroEntropy {
        fn fill_random(&self, out: &mut [u8]) -> Result<(), SecretsError> {
            out.fill(self.0);
            Ok(())
        }
    }

    struct RepeatingHalfEntropy;

    impl StorageEntropySource for RepeatingHalfEntropy {
        fn fill_random(&self, out: &mut [u8]) -> Result<(), SecretsError> {
            for (idx, slot) in out.iter_mut().enumerate() {
                *slot = u8::try_from((idx % 32) + 1).unwrap_or(1);
            }
            Ok(())
        }
    }

    #[test]
    fn canonical_byte_reader_read_lp_bytes_enforces_exact_max_len_boundary()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut ok_buf = Vec::new();
        ok_buf.extend_from_slice(&4u32.to_be_bytes());
        ok_buf.extend_from_slice(b"abcd");
        let mut reader = CanonicalByteReader::new(&ok_buf);
        assert_eq!(reader.read_lp_bytes(4)?, b"abcd");

        let mut plus_one = Vec::new();
        plus_one.extend_from_slice(&5u32.to_be_bytes());
        plus_one.extend_from_slice(b"abcde");
        let mut reader = CanonicalByteReader::new(&plus_one);
        assert!(reader.read_lp_bytes(4).is_err());

        let mut plus_two = Vec::new();
        plus_two.extend_from_slice(&6u32.to_be_bytes());
        plus_two.extend_from_slice(b"abcdef");
        let mut reader = CanonicalByteReader::new(&plus_two);
        assert!(reader.read_lp_bytes(4).is_err());
        Ok(())
    }

    fn test_gov_root_binding(
        seed: u8,
    ) -> Result<GovernanceTrustRootBinding, Box<dyn std::error::Error>> {
        use munio_crypto::registry::SignatureSuite;
        use munio_crypto::verify::{
            GovernanceTrustRootEntry, GovernanceTrustRootRegister, TrustedComponentKey,
        };
        let sig_suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let keys: Vec<TrustedComponentKey> = sig_suite
            .component_algorithms()
            .iter()
            .enumerate()
            .map(|(idx, alg)| TrustedComponentKey {
                algorithm: String::from(*alg),
                key_id: format!("test-gov-{seed}-{idx}"),
                public_key: vec![seed.wrapping_add(u8::try_from(idx).unwrap_or(0)); 32],
            })
            .collect();
        let reg =
            GovernanceTrustRootRegister::from_configured_entries(vec![GovernanceTrustRootEntry {
                root_epoch: 1,
                governance_suite: sig_suite,
                trusted_keys: keys,
            }])?;
        Ok(reg.active_root().binding())
    }

    fn boxed_kek(byte: u8) -> Result<Box<SecretBytes<32>>, SecretsError> {
        SecretBytes::<32>::try_boxed_from_filled(|dst| {
            dst.fill(byte);
            Ok(())
        })
    }

    #[test]
    fn storage_kek_ring_restore_enforces_version_count_and_min_version_boundaries()
    -> Result<(), Box<dyn std::error::Error>> {
        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let base_controls = StorageEncryptionControls::standard(86_400);
        let gov_binding = test_gov_root_binding(0x51)?;
        let other_gov_binding = test_gov_root_binding(0x99)?;
        let fp_v1 = compute_kek_version_fingerprint(
            &tenant,
            "ring-inst-test",
            "tenant/storage-key",
            1,
            &SecretBytes::from_array([0x31u8; 32]),
        )?;
        let fp_v2 = compute_kek_version_fingerprint(
            &tenant,
            "ring-inst-test",
            "tenant/storage-key",
            2,
            &SecretBytes::from_array([0x32u8; 32]),
        )?;
        let mat_fp_v1 = compute_kek_material_fingerprint(
            &tenant,
            "ring-inst-test",
            "tenant/storage-key",
            &SecretBytes::from_array([0x31u8; 32]),
        )?;
        let empty_ledger_digest = compute_consumed_approval_ids_digest(&BTreeSet::new())?;
        let anchor_v1 = RestoredKekAnchor {
            aead_suite: StorageAeadSuite::Aes256Gcm,
            governance_trust_root: gov_binding,
            ring_genesis_fingerprint: fp_v1,
            consumed_approval_ids_digest: empty_ledger_digest,
            min_decryption_floor: 1,
            latest_version_floor: 1,
            active_key_activated_at_secs: 1_000,
            auto_rotate_period_secs: 86_400,
            min_authority_revocation_epoch: 1,
            monotonic_clock_floor_secs: 1_000,
            clock_jump_policy: ClockJumpPolicy::standard(),
            destroyed_versions: BTreeSet::new(),
            destroyed_key_fingerprints: BTreeSet::new(),
            key_fingerprints: BTreeMap::from([(1u64, fp_v1)]),
        };

        // Empty version map rejected.
        assert!(
            StorageKekRing::restore(
                tenant.clone(),
                "ring-inst-test",
                "tenant/storage-key",
                base_controls,
                gov_binding,
                &anchor_v1,
                BTreeMap::new(),
                BTreeSet::new(),
            )
            .is_err()
        );

        // Mismatched governance trust root binding on restore is rejected fail-closed.
        assert!(
            StorageKekRing::restore(
                tenant.clone(),
                "ring-inst-test",
                "tenant/storage-key",
                base_controls,
                other_gov_binding,
                &anchor_v1,
                BTreeMap::from([(
                    1u64,
                    RestoredKekVersion::Active {
                        key: boxed_kek(0x31)?,
                        activated_at_secs: 1_000,
                    },
                )]),
                BTreeSet::new(),
            )
            .is_err()
        );

        // Zero min_decryption_floor, floor regressions, latest_version regressions, resurrected
        // destroyed versions, and substituted key material are all rejected fail-closed.
        let zero_anchor = RestoredKekAnchor {
            aead_suite: StorageAeadSuite::Aes256Gcm,
            governance_trust_root: gov_binding,
            ring_genesis_fingerprint: fp_v1,
            consumed_approval_ids_digest: empty_ledger_digest,
            min_decryption_floor: 0,
            latest_version_floor: 1,
            active_key_activated_at_secs: 1_000,
            auto_rotate_period_secs: 86_400,
            min_authority_revocation_epoch: 1,
            monotonic_clock_floor_secs: 1_000,
            clock_jump_policy: ClockJumpPolicy::standard(),
            destroyed_versions: BTreeSet::new(),
            destroyed_key_fingerprints: BTreeSet::new(),
            key_fingerprints: BTreeMap::from([(1u64, fp_v1)]),
        };
        assert!(
            StorageKekRing::restore(
                tenant.clone(),
                "ring-inst-test",
                "tenant/storage-key",
                base_controls,
                gov_binding,
                &zero_anchor,
                BTreeMap::from([(
                    1u64,
                    RestoredKekVersion::Active {
                        key: boxed_kek(0x31)?,
                        activated_at_secs: 1_000,
                    },
                )]),
                BTreeSet::new(),
            )
            .is_err()
        );
        let floor_v2_anchor = RestoredKekAnchor {
            aead_suite: StorageAeadSuite::Aes256Gcm,
            governance_trust_root: gov_binding,
            ring_genesis_fingerprint: fp_v1,
            consumed_approval_ids_digest: empty_ledger_digest,
            min_decryption_floor: 2,
            latest_version_floor: 2,
            active_key_activated_at_secs: 1_100,
            auto_rotate_period_secs: 86_400,
            min_authority_revocation_epoch: 1,
            monotonic_clock_floor_secs: 1_100,
            clock_jump_policy: ClockJumpPolicy::standard(),
            destroyed_versions: BTreeSet::from([1u64]),
            destroyed_key_fingerprints: BTreeSet::from([mat_fp_v1]),
            key_fingerprints: BTreeMap::from([(2u64, fp_v2)]),
        };
        assert!(
            StorageKekRing::restore(
                tenant.clone(),
                "ring-inst-test",
                "tenant/storage-key",
                base_controls,
                gov_binding,
                &floor_v2_anchor,
                BTreeMap::from([
                    (
                        1u64,
                        RestoredKekVersion::DecryptOnly {
                            key: boxed_kek(0x31)?,
                            activated_at_secs: 1_000,
                        },
                    ),
                    (
                        2u64,
                        RestoredKekVersion::Active {
                            key: boxed_kek(0x32)?,
                            activated_at_secs: 1_100,
                        },
                    ),
                ]),
                BTreeSet::new(),
            )
            .is_err()
        );
        // Resurrecting a destroyed version even when controls meet floor is rejected.
        let mut floor_v2_controls = base_controls;
        floor_v2_controls.min_decryption_version = 2;
        floor_v2_controls.min_encryption_version = 2;
        assert!(
            StorageKekRing::restore(
                tenant.clone(),
                "ring-inst-test",
                "tenant/storage-key",
                floor_v2_controls,
                gov_binding,
                &floor_v2_anchor,
                BTreeMap::from([
                    (
                        1u64,
                        RestoredKekVersion::DecryptOnly {
                            key: boxed_kek(0x31)?,
                            activated_at_secs: 1_000,
                        },
                    ),
                    (
                        2u64,
                        RestoredKekVersion::Active {
                            key: boxed_kek(0x32)?,
                            activated_at_secs: 1_100,
                        },
                    ),
                ]),
                BTreeSet::new(),
            )
            .is_err()
        );
        // Substituting key material for a fingerprinted version is rejected.
        assert!(
            StorageKekRing::restore(
                tenant.clone(),
                "ring-inst-test",
                "tenant/storage-key",
                base_controls,
                gov_binding,
                &anchor_v1,
                BTreeMap::from([(
                    1u64,
                    RestoredKekVersion::Active {
                        key: boxed_kek(0x99)?,
                        activated_at_secs: 1_000,
                    },
                )]),
                BTreeSet::new(),
            )
            .is_err()
        );
        // Rolling back latest_version below anchor.latest_version_floor is rejected.
        let latest_v2_anchor = RestoredKekAnchor {
            aead_suite: StorageAeadSuite::Aes256Gcm,
            governance_trust_root: gov_binding,
            ring_genesis_fingerprint: fp_v1,
            consumed_approval_ids_digest: empty_ledger_digest,
            min_decryption_floor: 1,
            latest_version_floor: 2,
            active_key_activated_at_secs: 1_100,
            auto_rotate_period_secs: 86_400,
            min_authority_revocation_epoch: 1,
            monotonic_clock_floor_secs: 1_100,
            clock_jump_policy: ClockJumpPolicy::standard(),
            destroyed_versions: BTreeSet::new(),
            destroyed_key_fingerprints: BTreeSet::new(),
            key_fingerprints: BTreeMap::from([(1u64, fp_v1), (2u64, fp_v2)]),
        };
        assert!(
            StorageKekRing::restore(
                tenant.clone(),
                "ring-inst-test",
                "tenant/storage-key",
                base_controls,
                gov_binding,
                &latest_v2_anchor,
                BTreeMap::from([(
                    1u64,
                    RestoredKekVersion::Active {
                        key: boxed_kek(0x31)?,
                        activated_at_secs: 1_000,
                    },
                )]),
                BTreeSet::new(),
            )
            .is_err()
        );
        // Incomplete or contradictory anchors fail validation.
        assert!(
            RestoredKekAnchor {
                aead_suite: StorageAeadSuite::Aes256Gcm,
                governance_trust_root: gov_binding,
                ring_genesis_fingerprint: fp_v1,
                consumed_approval_ids_digest: empty_ledger_digest,
                min_decryption_floor: 2,
                latest_version_floor: 2,
                active_key_activated_at_secs: 1_100,
                auto_rotate_period_secs: 86_400,
                min_authority_revocation_epoch: 1,
                monotonic_clock_floor_secs: 1_100,
                clock_jump_policy: ClockJumpPolicy::standard(),
                destroyed_versions: BTreeSet::from([1u64]),
                destroyed_key_fingerprints: BTreeSet::from([mat_fp_v1]),
                key_fingerprints: BTreeMap::from([(1u64, fp_v1), (2u64, fp_v2)]),
            }
            .validate()
            .is_err()
        );
        assert!(
            RestoredKekAnchor {
                aead_suite: StorageAeadSuite::Aes256Gcm,
                governance_trust_root: gov_binding,
                ring_genesis_fingerprint: fp_v1,
                consumed_approval_ids_digest: empty_ledger_digest,
                min_decryption_floor: 1,
                latest_version_floor: 2,
                active_key_activated_at_secs: 1_100,
                auto_rotate_period_secs: 86_400,
                min_authority_revocation_epoch: 1,
                monotonic_clock_floor_secs: 1_100,
                clock_jump_policy: ClockJumpPolicy::standard(),
                destroyed_versions: BTreeSet::new(),
                destroyed_key_fingerprints: BTreeSet::new(),
                key_fingerprints: BTreeMap::from([(1u64, fp_v1)]),
            }
            .validate()
            .is_err()
        );

        // Exact single-version boundary where min_decryption_version == min_encryption_version == latest_version.
        let one_version = BTreeMap::from([(
            1u64,
            RestoredKekVersion::Active {
                key: boxed_kek(0x31)?,
                activated_at_secs: 1_000,
            },
        )]);
        let ok_restored = StorageKekRing::restore(
            tenant.clone(),
            "ring-inst-test",
            "tenant/storage-key",
            base_controls,
            gov_binding,
            &anchor_v1,
            one_version,
            BTreeSet::new(),
        )?;
        assert_eq!(ok_restored.governance_trust_root(), gov_binding);

        // min_encryption_version == latest_version + 1 and + 2 both rejected.
        for min_enc in [2u64, 3u64] {
            let mut over_controls = base_controls;
            over_controls.min_encryption_version = min_enc;
            let one_version = BTreeMap::from([(
                1u64,
                RestoredKekVersion::Active {
                    key: boxed_kek(0x31)?,
                    activated_at_secs: 1_000,
                },
            )]);
            assert!(
                StorageKekRing::restore(
                    tenant.clone(),
                    "ring-inst-test",
                    "tenant/storage-key",
                    over_controls,
                    gov_binding,
                    &anchor_v1,
                    one_version,
                    BTreeSet::new(),
                )
                .is_err()
            );
        }

        // Exact maximum version count (10_000) accepted when controls and anchor match latest_version.
        let max_count = u64::try_from(MAX_KEK_VERSIONS)?;
        let mut max_versions = BTreeMap::new();
        let mut max_destroyed = BTreeSet::new();
        let mut max_destroyed_fps = BTreeSet::new();
        for v in 1..max_count {
            max_versions.insert(v, RestoredKekVersion::Destroyed);
            max_destroyed.insert(v);
            let mut fp_bytes = [0u8; 32];
            fp_bytes[..8].copy_from_slice(&v.to_be_bytes());
            fp_bytes[8] = 0xD1;
            max_destroyed_fps.insert(Sha256Digest::from_bytes(fp_bytes));
        }
        let max_active_key = boxed_kek(0x32)?;
        let max_active_fp = compute_kek_version_fingerprint(
            &tenant,
            "ring-inst-test",
            "tenant/storage-key",
            max_count,
            &max_active_key,
        )?;
        max_versions.insert(
            max_count,
            RestoredKekVersion::Active {
                key: max_active_key,
                activated_at_secs: 1_000,
            },
        );
        let max_anchor = RestoredKekAnchor {
            aead_suite: StorageAeadSuite::Aes256Gcm,
            governance_trust_root: gov_binding,
            ring_genesis_fingerprint: fp_v1,
            consumed_approval_ids_digest: empty_ledger_digest,
            min_decryption_floor: max_count,
            latest_version_floor: max_count,
            active_key_activated_at_secs: 1_000,
            auto_rotate_period_secs: 86_400,
            min_authority_revocation_epoch: 1,
            monotonic_clock_floor_secs: 1_000,
            clock_jump_policy: ClockJumpPolicy::standard(),
            destroyed_versions: max_destroyed,
            destroyed_key_fingerprints: max_destroyed_fps,
            key_fingerprints: BTreeMap::from([(max_count, max_active_fp)]),
        };
        let mut max_controls = base_controls;
        max_controls.min_decryption_version = max_count;
        max_controls.min_encryption_version = max_count;
        let max_restored = StorageKekRing::restore(
            tenant.clone(),
            "ring-inst-test",
            "tenant/storage-key",
            max_controls,
            gov_binding,
            &max_anchor,
            max_versions,
            BTreeSet::new(),
        )?;
        assert_eq!(max_restored.export_restore_anchor()?, max_anchor);

        // Exceeding maximum version count by +1 and +2 both rejected.
        for extra in [1u64, 2u64] {
            let count = max_count + extra;
            let mut over_versions = BTreeMap::new();
            for v in 1..count {
                over_versions.insert(v, RestoredKekVersion::Destroyed);
            }
            over_versions.insert(
                count,
                RestoredKekVersion::Active {
                    key: boxed_kek(0x33)?,
                    activated_at_secs: 1_000,
                },
            );
            let mut over_controls = base_controls;
            over_controls.min_decryption_version = count;
            over_controls.min_encryption_version = count;
            assert!(
                StorageKekRing::restore(
                    tenant.clone(),
                    "ring-inst-test",
                    "tenant/storage-key",
                    over_controls,
                    gov_binding,
                    &max_anchor,
                    over_versions,
                    BTreeSet::new(),
                )
                .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn seal_object_inner_enforces_exact_object_id_and_16_mib_plaintext_boundaries()
    -> Result<(), Box<dyn std::error::Error>> {
        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let gov_binding = test_gov_root_binding(0x52)?;
        let ring = StorageKekRing::new(
            tenant,
            "ring-inst-test",
            "tenant/storage-key",
            boxed_kek(0x44)?,
            StorageEncryptionControls::standard(86_400),
            gov_binding,
            &FixedClock(1_000),
        )?;
        let aead = FastStubAead;
        let entropy = StepEntropy::new(0x55);
        let clock = FixedClock(1_000);

        // Stuck / repeating entropy sources are rejected fail-closed on seal and rewrap.
        assert!(
            ring.wrap_unprotected_object(
                &aead,
                &FixedNonZeroEntropy(0x55),
                &clock,
                "obj/stuck",
                PayloadClass::Unprotected,
                b"ok",
                None,
            )
            .is_err()
        );
        assert!(
            ring.wrap_unprotected_object(
                &aead,
                &RepeatingHalfEntropy,
                &clock,
                "obj/repeat-half",
                PayloadClass::Unprotected,
                b"ok",
                None,
            )
            .is_err()
        );

        // Overwrite prior_revision checks: Some(0) and Some(u64::MAX) rejected; Some(r) advances to r+1.
        assert!(matches!(
            ring.wrap_unprotected_object(
                &aead,
                &entropy,
                &clock,
                "obj/rev-zero",
                PayloadClass::Unprotected,
                b"ok",
                Some(0),
            ),
            Err(SecretsError::StorageRevisionConflict(_))
        ));
        assert!(matches!(
            ring.wrap_unprotected_object(
                &aead,
                &entropy,
                &clock,
                "obj/rev-overflow",
                PayloadClass::Unprotected,
                b"ok",
                Some(u64::MAX),
            ),
            Err(SecretsError::StorageRevisionConflict(_))
        ));

        // Exact 512-byte object_id accepted.
        let exact_id = "a".repeat(MAX_STORAGE_OBJECT_ID_LEN);
        let wrapped = ring.wrap_unprotected_object(
            &aead,
            &entropy,
            &clock,
            &exact_id,
            PayloadClass::Unprotected,
            b"ok",
            None,
        )?;
        assert_eq!(wrapped.object_revision(), 1);
        let overwritten = ring.wrap_unprotected_object(
            &aead,
            &entropy,
            &clock,
            &exact_id,
            PayloadClass::Unprotected,
            b"ok-v2",
            Some(wrapped.object_revision()),
        )?;
        assert_eq!(overwritten.object_revision(), 2);
        assert_eq!(
            ring.unwrap_object(&aead, &overwritten, &exact_id, PayloadClass::Unprotected, 2,)?
                .expose_bytes(),
            b"ok-v2"
        );
        assert!(matches!(
            ring.unwrap_object(&aead, &wrapped, &exact_id, PayloadClass::Unprotected, 2),
            Err(SecretsError::StorageRevisionConflict(_))
        ));

        // Same-revision record substitution (wrong object_id, empty object_id, or wrong
        // payload_class) fails closed before DEK unwrap across unwrap, rewrap, and reencrypt.
        assert!(matches!(
            ring.unwrap_object(&aead, &wrapped, "obj/other", PayloadClass::Unprotected, 1),
            Err(SecretsError::StorageIntegrityFailure(_))
        ));
        assert!(matches!(
            ring.unwrap_object(&aead, &wrapped, "", PayloadClass::Unprotected, 1),
            Err(SecretsError::StorageIntegrityFailure(_))
        ));
        let mut empty_id_obj = wrapped.clone();
        empty_id_obj.object_id.clear();
        assert!(matches!(
            ring.unwrap_object(&aead, &empty_id_obj, "", PayloadClass::Unprotected, 1),
            Err(SecretsError::StorageIntegrityFailure(_))
        ));
        assert!(matches!(
            ring.unwrap_object(&aead, &wrapped, &exact_id, PayloadClass::EscrowSecret, 1),
            Err(SecretsError::StorageIntegrityFailure(_))
        ));
        assert!(matches!(
            ring.rewrap_dek(
                &aead,
                &entropy,
                &clock,
                &wrapped,
                "obj/other",
                PayloadClass::Unprotected,
                1,
            ),
            Err(SecretsError::StorageIntegrityFailure(_))
        ));
        assert!(matches!(
            ring.rewrap_dek(
                &aead,
                &entropy,
                &clock,
                &wrapped,
                &exact_id,
                PayloadClass::EscrowSecret,
                1,
            ),
            Err(SecretsError::StorageIntegrityFailure(_))
        ));
        assert!(matches!(
            ring.reencrypt_object(
                &aead,
                &entropy,
                &clock,
                &wrapped,
                "obj/other",
                PayloadClass::Unprotected,
                1,
            ),
            Err(SecretsError::StorageIntegrityFailure(_))
        ));
        assert!(matches!(
            ring.reencrypt_object(
                &aead,
                &entropy,
                &clock,
                &wrapped,
                &exact_id,
                PayloadClass::EscrowSecret,
                1,
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        // Rewrap rejects revision mismatch, degenerate salt, and identical salt reuse.
        assert!(matches!(
            ring.rewrap_dek(
                &aead,
                &entropy,
                &clock,
                &wrapped,
                &exact_id,
                PayloadClass::Unprotected,
                0,
            ),
            Err(SecretsError::StorageRevisionConflict(_))
        ));
        assert!(matches!(
            ring.rewrap_dek(
                &aead,
                &entropy,
                &clock,
                &wrapped,
                &exact_id,
                PayloadClass::Unprotected,
                2,
            ),
            Err(SecretsError::StorageRevisionConflict(_))
        ));
        assert!(
            ring.rewrap_dek(
                &aead,
                &FixedNonZeroEntropy(0x55),
                &clock,
                &wrapped,
                &exact_id,
                PayloadClass::Unprotected,
                1,
            )
            .is_err()
        );
        struct ExactSaltEntropy {
            salt: [u8; 32],
            repeat_second_half: bool,
        }
        impl StorageEntropySource for ExactSaltEntropy {
            fn fill_random(&self, out: &mut [u8]) -> Result<(), SecretsError> {
                let distinct: [u8; 32] =
                    core::array::from_fn(|i| 0xB0u8.wrapping_add(u8::try_from(i).unwrap_or(0)));
                if self.repeat_second_half {
                    out[..32].copy_from_slice(&distinct);
                    out[32..].copy_from_slice(&self.salt);
                } else {
                    out[..32].copy_from_slice(&self.salt);
                    out[32..].copy_from_slice(&distinct);
                }
                Ok(())
            }
        }
        for repeat_second_half in [false, true] {
            assert!(
                ring.rewrap_dek(
                    &aead,
                    &ExactSaltEntropy {
                        salt: *wrapped.dek_wrap_salt(),
                        repeat_second_half,
                    },
                    &clock,
                    &wrapped,
                    &exact_id,
                    PayloadClass::Unprotected,
                    1,
                )
                .is_err()
            );
        }
        assert!(
            ring.rewrap_dek(
                &aead,
                &RepeatingHalfEntropy,
                &clock,
                &wrapped,
                &exact_id,
                PayloadClass::Unprotected,
                1,
            )
            .is_err()
        );

        // Exact 16 MiB (16_777_216 bytes) plaintext accepted; +1 and +2 bytes rejected.
        let exact_16_mib = vec![0x42u8; 16_777_216];
        assert!(
            ring.wrap_unprotected_object(
                &aead,
                &entropy,
                &clock,
                "obj/max-size",
                PayloadClass::Unprotected,
                &exact_16_mib,
                None,
            )
            .is_ok()
        );
        let over_by_one = vec![0x42u8; 16_777_217];
        assert!(
            ring.wrap_unprotected_object(
                &aead,
                &entropy,
                &clock,
                "obj/over-1",
                PayloadClass::Unprotected,
                &over_by_one,
                None,
            )
            .is_err()
        );
        let over_by_two = vec![0x42u8; 16_777_218];
        assert!(
            ring.wrap_unprotected_object(
                &aead,
                &entropy,
                &clock,
                "obj/over-2",
                PayloadClass::Unprotected,
                &over_by_two,
                None,
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn key_destruction_approval_and_restore_boundary_conditions()
    -> Result<(), Box<dyn std::error::Error>> {
        use munio_crypto::digest::{try_sha256, try_sha512};
        use munio_crypto::registry::{CryptoProfile, SignatureDomain, SignatureSuite};
        use munio_crypto::roles::SignatureVerifier;
        use munio_crypto::verify::{
            CoSignatureEnvelope, ComponentSignature, GovernanceTrustRootEntry,
            GovernanceTrustRootRegister, TrustedComponentKey,
        };

        struct AcceptAllVerifier;
        impl SignatureVerifier for AcceptAllVerifier {
            fn verify_component(
                &self,
                _algorithm: &str,
                _public_key: &[u8],
                _message: &[u8],
                _context: Option<&[u8]>,
                _signature: &[u8],
            ) -> bool {
                true
            }
        }

        let sig_suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let make_trusted_keys = |prefix: &str, seed: u8| -> Vec<TrustedComponentKey> {
            sig_suite
                .component_algorithms()
                .iter()
                .enumerate()
                .map(|(idx, alg)| TrustedComponentKey {
                    algorithm: String::from(*alg),
                    key_id: format!("{prefix}-{idx}"),
                    public_key: vec![seed.wrapping_add(u8::try_from(idx).unwrap_or(0)); 32],
                })
                .collect()
        };
        let make_envelope = |domain: SignatureDomain,
                             subject: Vec<u8>,
                             keys: &[TrustedComponentKey]|
         -> Result<CoSignatureEnvelope, Box<dyn std::error::Error>> {
            Ok(CoSignatureEnvelope {
                domain,
                suite: sig_suite,
                subject_sha256: try_sha256(&subject)?,
                subject_sha512: try_sha512(&subject)?,
                canonical_subject: subject,
                components: keys
                    .iter()
                    .map(|k| ComponentSignature {
                        algorithm: k.algorithm.clone(),
                        key_id: k.key_id.clone(),
                        signature: vec![0x5Au8; 64],
                    })
                    .collect(),
            })
        };

        // validate_approval_record_id boundaries: empty, exact max len, max+1, non-graphic ASCII.
        assert!(validate_approval_record_id("").is_err());
        let max_id = "a".repeat(MAX_APPROVAL_RECORD_ID_LEN);
        validate_approval_record_id(&max_id)?;
        let over_id = "a".repeat(MAX_APPROVAL_RECORD_ID_LEN + 1);
        assert!(validate_approval_record_id(&over_id).is_err());
        assert!(validate_approval_record_id("has space").is_err());

        let tenant_id = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let gov_keys = make_trusted_keys("gov", 0x51);
        let approver_keys = make_trusted_keys("apr", 0x21);

        // encode_key_destruction_approval_subject exact TTL ceiling and +1 rejection.
        let sample_genesis_fp = Sha256Digest::from_bytes([0x66; 32]);
        let subject_at_max = encode_key_destruction_approval_subject(
            &tenant_id,
            "ring-01",
            sample_genesis_fp,
            "tenant/kek",
            1,
            2,
            &max_id,
            1_000,
            1_000 + MAX_KEY_DESTRUCTION_APPROVAL_TTL_SECS,
            true,
            true,
        )?;
        assert!(!subject_at_max.is_empty());
        assert!(
            encode_key_destruction_approval_subject(
                &tenant_id,
                "ring-01",
                sample_genesis_fp,
                "tenant/kek",
                1,
                2,
                &max_id,
                1_000,
                1_000 + MAX_KEY_DESTRUCTION_APPROVAL_TTL_SECS + 1,
                true,
                true,
            )
            .is_err()
        );

        // KeyDestructionApproval::validate exact boundaries.
        let dummy_env = make_envelope(
            SignatureDomain::TenantAuthorization,
            subject_at_max,
            &approver_keys,
        )?;
        let make_raw_approval = |issued: u64, expires: u64| KeyDestructionApproval {
            approval_record_id: max_id.clone(),
            issued_at_secs: issued,
            expires_at_secs: expires,
            dependency_inventory_verified: true,
            backup_restore_verified: true,
            approval_signature: dummy_env.clone(),
        };
        assert!(make_raw_approval(1_000, 1_000).validate().is_err());
        make_raw_approval(1_000, 1_000 + MAX_KEY_DESTRUCTION_APPROVAL_TTL_SECS).validate()?;
        assert!(
            make_raw_approval(1_000, 1_000 + MAX_KEY_DESTRUCTION_APPROVAL_TTL_SECS + 1)
                .validate()
                .is_err()
        );

        // StorageKekRing::restore consumed_approval_ids exact ceiling MAX_KEK_VERSIONS vs +1.
        let gov_register =
            GovernanceTrustRootRegister::from_configured_entries(vec![GovernanceTrustRootEntry {
                root_epoch: 1,
                governance_suite: sig_suite,
                trusted_keys: gov_keys.clone(),
            }])?;
        let gov_root = gov_register.active_root();
        let rogue_gov_keys = make_trusted_keys("rogue-gov", 0x77);
        let rogue_gov_register =
            GovernanceTrustRootRegister::from_configured_entries(vec![GovernanceTrustRootEntry {
                root_epoch: 1,
                governance_suite: sig_suite,
                trusted_keys: rogue_gov_keys.clone(),
            }])?;
        let rogue_gov_root = rogue_gov_register.active_root();

        let base_controls = StorageEncryptionControls::standard(86_400);
        let mut exact_consumed = BTreeSet::new();
        for idx in 0..MAX_CONSUMED_APPROVAL_IDS {
            exact_consumed.insert(format!("ap-{idx}"));
        }
        let key_11 = boxed_kek(0x11)?;
        let fp_11 =
            compute_kek_version_fingerprint(&tenant_id, "ring-01", "tenant/kek", 1, &key_11)?;
        let exact_consumed_digest = compute_consumed_approval_ids_digest(&exact_consumed)?;
        let anchor_11 = RestoredKekAnchor {
            aead_suite: StorageAeadSuite::Aes256Gcm,
            governance_trust_root: gov_root.binding(),
            ring_genesis_fingerprint: fp_11,
            consumed_approval_ids_digest: exact_consumed_digest,
            min_decryption_floor: 1,
            latest_version_floor: 1,
            active_key_activated_at_secs: 1_000,
            auto_rotate_period_secs: 86_400,
            min_authority_revocation_epoch: 1,
            monotonic_clock_floor_secs: 1_000,
            clock_jump_policy: ClockJumpPolicy::standard(),
            destroyed_versions: BTreeSet::new(),
            destroyed_key_fingerprints: BTreeSet::new(),
            key_fingerprints: BTreeMap::from([(1u64, fp_11)]),
        };
        let mut versions = BTreeMap::new();
        versions.insert(
            1,
            RestoredKekVersion::Active {
                key: key_11,
                activated_at_secs: 1_000,
            },
        );
        let restored = StorageKekRing::restore(
            tenant_id.clone(),
            "ring-01",
            "tenant/kek",
            base_controls,
            gov_root.binding(),
            &anchor_11,
            versions,
            exact_consumed.clone(),
        )?;
        assert_eq!(
            restored.consumed_approval_ids.len(),
            MAX_CONSUMED_APPROVAL_IDS
        );

        let mut over_consumed = exact_consumed;
        over_consumed.insert("ap-overflow".to_owned());
        let key_22 = boxed_kek(0x22)?;
        let fp_22 =
            compute_kek_version_fingerprint(&tenant_id, "ring-01", "tenant/kek", 1, &key_22)?;
        let anchor_22 = RestoredKekAnchor {
            aead_suite: StorageAeadSuite::Aes256Gcm,
            governance_trust_root: gov_root.binding(),
            ring_genesis_fingerprint: fp_22,
            consumed_approval_ids_digest: exact_consumed_digest,
            min_decryption_floor: 1,
            latest_version_floor: 1,
            active_key_activated_at_secs: 1_000,
            auto_rotate_period_secs: 86_400,
            min_authority_revocation_epoch: 1,
            monotonic_clock_floor_secs: 1_000,
            clock_jump_policy: ClockJumpPolicy::standard(),
            destroyed_versions: BTreeSet::new(),
            destroyed_key_fingerprints: BTreeSet::new(),
            key_fingerprints: BTreeMap::from([(1u64, fp_22)]),
        };
        let mut versions_over = BTreeMap::new();
        versions_over.insert(
            1,
            RestoredKekVersion::Active {
                key: key_22,
                activated_at_secs: 1_000,
            },
        );
        assert!(
            StorageKekRing::restore(
                tenant_id.clone(),
                "ring-01",
                "tenant/kek",
                base_controls,
                gov_root.binding(),
                &anchor_22,
                versions_over,
                over_consumed,
            )
            .is_err()
        );

        // StorageKekRing::set_min_decryption_version and destroy_version enforce domain separation,
        // pinned governance trust root, authority window nesting, revocation epoch, and accept
        // `now == issued_at_secs` while rejecting `now < issued_at_secs`.
        let mut ring = StorageKekRing::new(
            tenant_id.clone(),
            "ring-01",
            "tenant/kek",
            boxed_kek(0x31)?,
            base_controls,
            gov_root.binding(),
            &FixedClock(900),
        )?;
        let _ = ring.rotate(boxed_kek(0x32)?, &FixedClock(950))?;
        let reg_subject = encode_custody_authority_registration_subject(
            &tenant_id,
            CustodyAuthorityRole::TenantApprover,
            &approver_keys,
            &gov_root.binding(),
            900,
            2_000,
            3,
        )?;
        // Wrong domain (TrustRootUpdate) must be rejected fail-closed.
        let wrong_domain_env = make_envelope(
            SignatureDomain::TrustRootUpdate,
            reg_subject.clone(),
            &gov_keys,
        )?;
        assert!(
            TenantKeyDestructionAuthority::from_governance_registration(
                tenant_id.clone(),
                approver_keys.clone(),
                900,
                2_000,
                3,
                1_000,
                3,
                &wrong_domain_env,
                gov_root,
                CryptoProfile::HybridDefenseInDepth,
                0,
                None,
                None,
                None,
                &AcceptAllVerifier,
            )
            .is_err()
        );
        let reg_env = make_envelope(
            SignatureDomain::CustodyAuthorityRegistration,
            reg_subject,
            &gov_keys,
        )?;
        // Revocation epoch below floor or zero floor is rejected at registration.
        assert!(
            TenantKeyDestructionAuthority::from_governance_registration(
                tenant_id.clone(),
                approver_keys.clone(),
                900,
                2_000,
                3,
                1_000,
                4,
                &reg_env,
                gov_root,
                CryptoProfile::HybridDefenseInDepth,
                0,
                None,
                None,
                None,
                &AcceptAllVerifier,
            )
            .is_err()
        );
        let authority = TenantKeyDestructionAuthority::from_governance_registration(
            tenant_id.clone(),
            approver_keys.clone(),
            900,
            2_000,
            3,
            1_000,
            3,
            &reg_env,
            gov_root,
            CryptoProfile::HybridDefenseInDepth,
            0,
            None,
            None,
            None,
            &AcceptAllVerifier,
        )?;
        assert_eq!(authority.issued_at_unix_secs(), 900);
        assert_eq!(authority.expires_at_unix_secs(), 2_000);
        assert_eq!(authority.revocation_epoch(), 3);
        assert!(authority.is_valid_at(900, 3));
        assert!(!authority.is_valid_at(899, 3));
        assert!(!authority.is_valid_at(2_000, 3));
        assert!(!authority.is_valid_at(1_000, 4));
        assert!(!authority.is_valid_at(1_000, 0));

        // Advance min_decryption_version via signed tenant-authorization ceremony.
        let ring_genesis_fp = ring.ring_genesis_fingerprint();
        let floor_subject = encode_min_decryption_floor_approval_subject(
            &tenant_id,
            "ring-01",
            ring_genesis_fp,
            "tenant/kek",
            1,
            2,
            "ap-floor-v2",
            1_000,
            1_600,
        )?;
        let floor_approval = MinDecryptionFloorApproval {
            approval_record_id: String::from("ap-floor-v2"),
            issued_at_secs: 1_000,
            expires_at_secs: 1_600,
            approval_signature: make_envelope(
                SignatureDomain::TenantAuthorization,
                floor_subject,
                &approver_keys,
            )?,
        };
        ring.set_min_decryption_version(
            2,
            &floor_approval,
            CryptoProfile::HybridDefenseInDepth,
            sig_suite,
            0,
            None,
            None,
            None,
            &authority,
            3,
            &AcceptAllVerifier,
            &FixedClock(1_000),
        )?;

        // Authority registered under an unpinned/rogue governance trust root must be rejected
        // fail-closed by destroy_version.
        let rogue_reg_subject = encode_custody_authority_registration_subject(
            &tenant_id,
            CustodyAuthorityRole::TenantApprover,
            &approver_keys,
            &rogue_gov_root.binding(),
            900,
            2_000,
            3,
        )?;
        let rogue_reg_env = make_envelope(
            SignatureDomain::CustodyAuthorityRegistration,
            rogue_reg_subject,
            &rogue_gov_keys,
        )?;
        let rogue_authority = TenantKeyDestructionAuthority::from_governance_registration(
            tenant_id.clone(),
            approver_keys.clone(),
            900,
            2_000,
            3,
            1_000,
            3,
            &rogue_reg_env,
            rogue_gov_root,
            CryptoProfile::HybridDefenseInDepth,
            0,
            None,
            None,
            None,
            &AcceptAllVerifier,
        )?;

        let live_subject = encode_key_destruction_approval_subject(
            &tenant_id,
            "ring-01",
            ring_genesis_fp,
            "tenant/kek",
            1,
            2,
            &max_id,
            1_000,
            1_600,
            true,
            true,
        )?;
        let approval = KeyDestructionApproval {
            approval_record_id: max_id.clone(),
            issued_at_secs: 1_000,
            expires_at_secs: 1_600,
            dependency_inventory_verified: true,
            backup_restore_verified: true,
            approval_signature: make_envelope(
                SignatureDomain::TenantAuthorization,
                live_subject,
                &approver_keys,
            )?,
        };
        assert!(
            ring.destroy_version(
                1,
                &approval,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &rogue_authority,
                3,
                &AcceptAllVerifier,
                &FixedClock(1_000),
            )
            .is_err()
        );

        // Approvals whose validity window extends before authority.issued_at or past
        // authority.expires_at must be rejected fail-closed even when `now` is inside both.
        let early_subject = encode_key_destruction_approval_subject(
            &tenant_id,
            "ring-01",
            ring_genesis_fp,
            "tenant/kek",
            1,
            2,
            "ap-early-window",
            899,
            1_600,
            true,
            true,
        )?;
        let early_approval = KeyDestructionApproval {
            approval_record_id: String::from("ap-early-window"),
            issued_at_secs: 899,
            expires_at_secs: 1_600,
            dependency_inventory_verified: true,
            backup_restore_verified: true,
            approval_signature: make_envelope(
                SignatureDomain::TenantAuthorization,
                early_subject,
                &approver_keys,
            )?,
        };
        assert!(
            ring.destroy_version(
                1,
                &early_approval,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &authority,
                3,
                &AcceptAllVerifier,
                &FixedClock(1_000),
            )
            .is_err()
        );
        let late_subject = encode_key_destruction_approval_subject(
            &tenant_id,
            "ring-01",
            ring_genesis_fp,
            "tenant/kek",
            1,
            2,
            "ap-late-window",
            1_000,
            2_001,
            true,
            true,
        )?;
        let late_approval = KeyDestructionApproval {
            approval_record_id: String::from("ap-late-window"),
            issued_at_secs: 1_000,
            expires_at_secs: 2_001,
            dependency_inventory_verified: true,
            backup_restore_verified: true,
            approval_signature: make_envelope(
                SignatureDomain::TenantAuthorization,
                late_subject,
                &approver_keys,
            )?,
        };
        assert!(
            ring.destroy_version(
                1,
                &late_approval,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &authority,
                3,
                &AcceptAllVerifier,
                &FixedClock(1_000),
            )
            .is_err()
        );

        // Revoked authority at destruction time is rejected even when approval itself is valid.
        assert!(
            ring.destroy_version(
                1,
                &approval,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &authority,
                4,
                &AcceptAllVerifier,
                &FixedClock(1_000),
            )
            .is_err()
        );
        assert!(
            ring.destroy_version(
                1,
                &approval,
                CryptoProfile::HybridDefenseInDepth,
                sig_suite,
                0,
                None,
                None,
                None,
                &authority,
                3,
                &AcceptAllVerifier,
                &FixedClock(999),
            )
            .is_err()
        );
        ring.destroy_version(
            1,
            &approval,
            CryptoProfile::HybridDefenseInDepth,
            sig_suite,
            0,
            None,
            None,
            None,
            &authority,
            3,
            &AcceptAllVerifier,
            &FixedClock(1_000),
        )?;
        assert_eq!(ring.version_state(1), Some(KeyLifecycleState::Destroyed));

        Ok(())
    }

    #[test]
    fn derive_and_validate_object_key_material_rejects_every_degenerate_condition()
    -> Result<(), Box<dyn std::error::Error>> {
        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let mut good_seed_raw = [0u8; 32];
        let mut good_salt = [0u8; 32];
        for i in 0..32 {
            good_seed_raw[i] = u8::try_from(i).unwrap_or(0).wrapping_add(1);
            good_salt[i] = u8::try_from(i).unwrap_or(0).wrapping_add(0x40);
        }
        let good_seed = SecretBytes::from_array(good_seed_raw);
        let degen_zero = SecretBytes::from_array([0u8; 32]);
        let degen_repeat = SecretBytes::from_array([0xAA; 32]);
        let same_as_salt_seed = SecretBytes::from_array(good_salt);

        assert!(
            derive_object_key_material(
                &degen_zero,
                &good_salt,
                &tenant,
                "ring-01",
                "tenant/kek",
                "obj/1",
                1
            )
            .is_err()
        );
        assert!(
            derive_object_key_material(
                &degen_repeat,
                &good_salt,
                &tenant,
                "ring-01",
                "tenant/kek",
                "obj/1",
                1
            )
            .is_err()
        );
        assert!(
            derive_object_key_material(
                &good_seed,
                &[0u8; 32],
                &tenant,
                "ring-01",
                "tenant/kek",
                "obj/1",
                1
            )
            .is_err()
        );
        assert!(
            derive_object_key_material(
                &good_seed,
                &[0xAA; 32],
                &tenant,
                "ring-01",
                "tenant/kek",
                "obj/1",
                1
            )
            .is_err()
        );
        assert!(
            derive_object_key_material(
                &same_as_salt_seed,
                &good_salt,
                &tenant,
                "ring-01",
                "tenant/kek",
                "obj/1",
                1
            )
            .is_err()
        );
        let (dek, nonce) = derive_object_key_material(
            &good_seed,
            &good_salt,
            &tenant,
            "ring-01",
            "tenant/kek",
            "obj/1",
            1,
        )?;
        validate_derived_object_key_material(&dek, &nonce, &good_salt)?;

        let zero_dek = SecretBytes::from_array([0u8; 32]);
        let same_as_salt = SecretBytes::from_array(good_salt);
        assert!(validate_derived_object_key_material(&zero_dek, &nonce, &good_salt).is_err());
        assert!(validate_derived_object_key_material(&dek, &[0u8; 12], &good_salt).is_err());
        assert!(validate_derived_object_key_material(&same_as_salt, &nonce, &good_salt).is_err());
        Ok(())
    }

    #[test]
    fn restore_blocks_unapproved_destruction_of_retained_kek_and_unanchored_forward_extension()
    -> Result<(), Box<dyn std::error::Error>> {
        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let gov_root = test_gov_root_binding(0x51)?;
        let base_controls = StorageEncryptionControls::standard(86_400);
        let mut ring = StorageKekRing::new(
            tenant.clone(),
            "ring-anchor-guards",
            "tenant/kek-guards",
            boxed_kek(0x11)?,
            base_controls,
            gov_root,
            &FixedClock(1_000),
        )?;
        let v2 = ring.rotate(boxed_kek(0x22)?, &FixedClock(1_100))?;
        assert_eq!(v2, 2);
        let anchor_v2 = ring.export_restore_anchor()?;
        assert_eq!(anchor_v2.latest_version_floor, 2);
        assert_eq!(anchor_v2.min_decryption_floor, 1);
        assert_eq!(anchor_v2.active_key_activated_at_secs, 1_100);
        assert!(anchor_v2.destroyed_versions.is_empty());

        // 1. Attempting to destroy anchor-retained v1 during restore by raising min_decryption_version
        //    to 2 without an anchor destruction record MUST fail closed.
        let mut forged_destroyed = BTreeMap::new();
        forged_destroyed.insert(1, RestoredKekVersion::Destroyed);
        forged_destroyed.insert(
            2,
            RestoredKekVersion::Active {
                key: boxed_kek(0x22)?,
                activated_at_secs: 1_100,
            },
        );
        let mut raised_controls = base_controls;
        raised_controls.min_decryption_version = 2;
        raised_controls.min_encryption_version = 2;
        assert!(matches!(
            StorageKekRing::restore(
                tenant.clone(),
                "ring-anchor-guards",
                "tenant/kek-guards",
                raised_controls,
                gov_root,
                &anchor_v2,
                forged_destroyed,
                BTreeSet::new(),
            ),
            Err(SecretsError::StorageConfigurationError(_))
        ));

        // 2. Attempting to raise min_decryption_version during restore while keeping v1 DecryptOnly
        //    MUST also fail closed because min_decryption_version must equal anchor.min_decryption_floor.
        let mut raised_floor = BTreeMap::new();
        raised_floor.insert(
            1,
            RestoredKekVersion::DecryptOnly {
                key: boxed_kek(0x11)?,
                activated_at_secs: 1_000,
            },
        );
        raised_floor.insert(
            2,
            RestoredKekVersion::Active {
                key: boxed_kek(0x22)?,
                activated_at_secs: 1_100,
            },
        );
        assert!(matches!(
            StorageKekRing::restore(
                tenant.clone(),
                "ring-anchor-guards",
                "tenant/kek-guards",
                raised_controls,
                gov_root,
                &anchor_v2,
                raised_floor,
                BTreeSet::new(),
            ),
            Err(SecretsError::StorageConfigurationError(_))
        ));

        // 3. Attempting to append an unanchored newer active KEK v3 against the v2 anchor MUST
        //    fail closed (blocks forward-extension attacks on restore).
        let mut forward_extended = BTreeMap::new();
        forward_extended.insert(
            1,
            RestoredKekVersion::DecryptOnly {
                key: boxed_kek(0x11)?,
                activated_at_secs: 1_000,
            },
        );
        forward_extended.insert(
            2,
            RestoredKekVersion::DecryptOnly {
                key: boxed_kek(0x22)?,
                activated_at_secs: 1_100,
            },
        );
        forward_extended.insert(
            3,
            RestoredKekVersion::Active {
                key: boxed_kek(0x33)?,
                activated_at_secs: 1_200,
            },
        );
        assert!(matches!(
            StorageKekRing::restore(
                tenant.clone(),
                "ring-anchor-guards",
                "tenant/kek-guards",
                base_controls,
                gov_root,
                &anchor_v2,
                forward_extended,
                BTreeSet::new(),
            ),
            Err(SecretsError::StorageConfigurationError(_))
        ));

        // 4. Legitimate rotation + updated anchor restores cleanly.
        let v3 = ring.rotate(boxed_kek(0x33)?, &FixedClock(1_200))?;
        assert_eq!(v3, 3);
        let anchor_v3 = ring.export_restore_anchor()?;
        let mut valid_v3 = BTreeMap::new();
        valid_v3.insert(
            1,
            RestoredKekVersion::DecryptOnly {
                key: boxed_kek(0x11)?,
                activated_at_secs: 1_000,
            },
        );
        valid_v3.insert(
            2,
            RestoredKekVersion::DecryptOnly {
                key: boxed_kek(0x22)?,
                activated_at_secs: 1_100,
            },
        );
        valid_v3.insert(
            3,
            RestoredKekVersion::Active {
                key: boxed_kek(0x33)?,
                activated_at_secs: 1_200,
            },
        );
        let restored = StorageKekRing::restore(
            tenant,
            "ring-anchor-guards",
            "tenant/kek-guards",
            base_controls,
            gov_root,
            &anchor_v3,
            valid_v3,
            BTreeSet::new(),
        )?;
        assert_eq!(restored.latest_version(), 3);
        assert_eq!(restored.active_version_activated_at_secs(), 1_200);

        // 5. Direct helper boundary verification for restore guards.
        assert!(validate_restore_version_bounds(0, 1, 1, 0, 1).is_err());
        assert!(validate_restore_version_bounds(2, 0, 1, 2, 0).is_err());
        assert!(validate_restore_version_bounds(2, 2, 1, 2, 2).is_err());
        assert!(validate_restore_version_bounds(2, 1, 3, 2, 1).is_err());
        assert!(validate_restore_destroyed_anchor(2, 2, 3, true, false).is_err());
        assert!(validate_restore_destroyed_anchor(1, 2, 1, true, false).is_err());
        assert!(validate_restore_destroyed_anchor(1, 2, 2, false, false).is_err());
        assert!(validate_restore_destroyed_anchor(1, 2, 2, true, true).is_err());
        assert!(validate_restore_destroyed_anchor(1, 2, 2, true, false).is_ok());
        Ok(())
    }

    #[test]
    fn wrapped_dek_binds_object_revision_even_under_identical_salt_and_nonce()
    -> Result<(), Box<dyn std::error::Error>> {
        struct ConstantEntropy {
            bytes: [u8; 64],
        }
        impl StorageEntropySource for ConstantEntropy {
            fn fill_random(&self, dest: &mut [u8]) -> Result<(), SecretsError> {
                for (idx, slot) in dest.iter_mut().enumerate() {
                    *slot = self.bytes[idx % self.bytes.len()];
                }
                Ok(())
            }
        }
        struct KeyAndAadBindingTestAead;
        impl KeyAndAadBindingTestAead {
            fn keystream_and_tag(
                key: &SecretBytes<32>,
                nonce: &[u8; 12],
                aad: &[u8],
                ciphertext: &[u8],
            ) -> Result<([u8; 64], [u8; AEAD_TAG_LEN]), munio_custody::mne::CustodyEnvelopeError>
            {
                let mut ks_in = Vec::with_capacity(64 + aad.len());
                ks_in.extend_from_slice(b"test-aead-ks");
                ks_in.extend_from_slice(key.as_slice());
                ks_in.extend_from_slice(nonce);
                ks_in.extend_from_slice(aad);
                let ks = munio_crypto::digest::try_sha512(&ks_in)
                    .map_err(|_| munio_custody::mne::CustodyEnvelopeError::Integrity)?;
                let mut mac_in = Vec::with_capacity(64 + aad.len() + ciphertext.len());
                mac_in.extend_from_slice(b"test-aead-tag");
                mac_in.extend_from_slice(key.as_slice());
                mac_in.extend_from_slice(nonce);
                mac_in.extend_from_slice(aad);
                mac_in.extend_from_slice(ciphertext);
                let mac = munio_crypto::digest::try_sha512(&mac_in)
                    .map_err(|_| munio_custody::mne::CustodyEnvelopeError::Integrity)?;
                let mut tag = [0u8; AEAD_TAG_LEN];
                tag.copy_from_slice(&mac.as_bytes()[..AEAD_TAG_LEN]);
                Ok((*ks.as_bytes(), tag))
            }
        }
        impl AeadCipher for KeyAndAadBindingTestAead {
            fn suite_id(&self) -> &str {
                AEAD_SUITE_AES_256_GCM
            }

            fn seal(
                &self,
                key: &SecretBytes<32>,
                nonce: &[u8; 12],
                aad: &[u8],
                plaintext: &[u8],
            ) -> Result<(Vec<u8>, [u8; AEAD_TAG_LEN]), munio_custody::mne::CustodyEnvelopeError>
            {
                let (ks, _) = Self::keystream_and_tag(key, nonce, aad, &[])?;
                let ct: Vec<u8> = plaintext
                    .iter()
                    .enumerate()
                    .map(|(i, &b)| b ^ ks[i % ks.len()])
                    .collect();
                let (_, tag) = Self::keystream_and_tag(key, nonce, aad, &ct)?;
                Ok((ct, tag))
            }

            fn open(
                &self,
                key: &SecretBytes<32>,
                nonce: &[u8; 12],
                aad: &[u8],
                ciphertext: &[u8],
                tag: &[u8; AEAD_TAG_LEN],
            ) -> Result<munio_custody::secret::SecretVec, munio_custody::mne::CustodyEnvelopeError>
            {
                let (ks, expected_tag) = Self::keystream_and_tag(key, nonce, aad, ciphertext)?;
                if !ct_eq_slices(&expected_tag, tag) {
                    return Err(munio_custody::mne::CustodyEnvelopeError::Integrity);
                }
                let pt: Vec<u8> = ciphertext
                    .iter()
                    .enumerate()
                    .map(|(i, &b)| b ^ ks[i % ks.len()])
                    .collect();
                Ok(munio_custody::secret::SecretVec::new(pt))
            }
        }

        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let gov_root = test_gov_root_binding(0x61)?;
        let clock = FixedClock(1_000);
        let ring = StorageKekRing::new(
            tenant,
            "ring-rev-bind",
            "tenant/kek-rev-bind",
            boxed_kek(0x44)?,
            StorageEncryptionControls::standard(86_400),
            gov_root,
            &clock,
        )?;
        let entropy = ConstantEntropy {
            bytes: [
                0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED,
                0xFE, 0x0F, 0x1E, 0x2D, 0x3C, 0x4B, 0x5A, 0x69, 0x78, 0x87, 0x96, 0xA5, 0xB4, 0xC3,
                0xD2, 0xE1, 0xF0, 0x01, 0x91, 0x82, 0x73, 0x64, 0x55, 0x46, 0x37, 0x28, 0x19, 0x0A,
                0xFB, 0xEC, 0xDD, 0xCE, 0xBF, 0xA0, 0x8F, 0x7E, 0x6D, 0x5C, 0x4B, 0x3A, 0x29, 0x18,
                0x07, 0xF6, 0xE5, 0xD4, 0xC3, 0xB2, 0xA1, 0x90,
            ],
        };
        let aead = KeyAndAadBindingTestAead;
        let obj_rev1 = ring.wrap_unprotected_object(
            &aead,
            &entropy,
            &clock,
            "obj/rev-bound-01",
            PayloadClass::Unprotected,
            b"same-plaintext-for-rev-binding",
            None,
        )?;
        assert_eq!(obj_rev1.object_revision(), 1);
        let obj_rev2 = ring.wrap_unprotected_object(
            &aead,
            &entropy,
            &clock,
            "obj/rev-bound-01",
            PayloadClass::Unprotected,
            b"same-plaintext-for-rev-binding",
            Some(1),
        )?;
        assert_eq!(obj_rev2.object_revision(), 2);
        // Identical RNG output across revisions MUST still produce distinct derived wrap salts,
        // wrapped DEK ciphertexts, and tags because `object_revision` is bound into effective wrap
        // salt derivation, wrap HKDF info, and DEK AAD.
        assert_ne!(obj_rev1.dek_wrap_salt, obj_rev2.dek_wrap_salt);
        assert_ne!(obj_rev1.wrapped_dek, obj_rev2.wrapped_dek);
        assert_ne!(obj_rev1.dek_wrap_tag, obj_rev2.dek_wrap_tag);

        // Transplanting rev1's wrapped DEK into rev2 MUST fail authentication.
        let mut cross_rev = obj_rev2.clone();
        cross_rev.wrapped_dek = obj_rev1.wrapped_dek.clone();
        cross_rev.dek_wrap_tag = obj_rev1.dek_wrap_tag;
        assert!(
            ring.unwrap_object(
                &aead,
                &cross_rev,
                "obj/rev-bound-01",
                PayloadClass::Unprotected,
                2,
            )
            .is_err()
        );

        // Original objects unseal cleanly.
        assert_eq!(
            ring.unwrap_object(
                &aead,
                &obj_rev1,
                "obj/rev-bound-01",
                PayloadClass::Unprotected,
                1,
            )?
            .expose_bytes(),
            b"same-plaintext-for-rev-binding"
        );
        assert_eq!(
            ring.unwrap_object(
                &aead,
                &obj_rev2,
                "obj/rev-bound-01",
                PayloadClass::Unprotected,
                2,
            )?
            .expose_bytes(),
            b"same-plaintext-for-rev-binding"
        );
        Ok(())
    }

    #[test]
    fn rotation_cadence_ceiling_restore_anchor_parity_and_deadline_overflow_enforced()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(MIN_AUTO_ROTATE_PERIOD_SECS, 3_600);
        assert_eq!(MAX_AUTO_ROTATE_PERIOD_SECS, 31_536_000);
        assert!(StorageEncryptionControls::standard(0).validate().is_err());
        assert!(
            StorageEncryptionControls::standard(MIN_AUTO_ROTATE_PERIOD_SECS - 1)
                .validate()
                .is_err()
        );
        StorageEncryptionControls::standard(MIN_AUTO_ROTATE_PERIOD_SECS).validate()?;
        StorageEncryptionControls::standard(MAX_AUTO_ROTATE_PERIOD_SECS).validate()?;
        assert!(
            StorageEncryptionControls::standard(MAX_AUTO_ROTATE_PERIOD_SECS + 1)
                .validate()
                .is_err()
        );

        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let gov_root = test_gov_root_binding(0x62)?;
        let near_max_clock = FixedClock(u64::MAX - 5);

        // StorageKekRing::new fails closed when initial rotation deadline overflows u64.
        assert!(matches!(
            StorageKekRing::new(
                tenant.clone(),
                "ring-cadence",
                "tenant/kek-cadence",
                boxed_kek(0x41)?,
                StorageEncryptionControls::standard(MIN_AUTO_ROTATE_PERIOD_SECS),
                gov_root,
                &near_max_clock,
            ),
            Err(SecretsError::StorageConfigurationError(_))
        ));

        // StorageKekRing::rotate fails closed when next rotation deadline overflows u64.
        let mut ring = StorageKekRing::new(
            tenant.clone(),
            "ring-cadence",
            "tenant/kek-cadence",
            boxed_kek(0x41)?,
            StorageEncryptionControls::standard(MIN_AUTO_ROTATE_PERIOD_SECS),
            gov_root,
            &FixedClock(1_000),
        )?;
        assert_eq!(ring.remaining_rotation_capacity(), MAX_KEK_VERSIONS - 1);
        assert!(matches!(
            ring.rotate(boxed_kek(0x42)?, &near_max_clock),
            Err(SecretsError::StorageConfigurationError(_))
        ));

        // validate_rotation_freshness rejects below minimum, > MAX_AUTO_ROTATE_PERIOD_SECS, and u64 deadline overflow.
        assert!(matches!(
            validate_rotation_freshness(1_000, 1_000, 0, 1),
            Err(SecretsError::StorageConfigurationError(_))
        ));
        assert!(matches!(
            validate_rotation_freshness(1_000, 1_000, MIN_AUTO_ROTATE_PERIOD_SECS - 1, 1),
            Err(SecretsError::StorageConfigurationError(_))
        ));
        assert!(matches!(
            validate_rotation_freshness(1_000, 1_000, MAX_AUTO_ROTATE_PERIOD_SECS + 1, 1),
            Err(SecretsError::StorageConfigurationError(_))
        ));
        assert!(matches!(
            validate_rotation_freshness(u64::MAX, u64::MAX - 5, MIN_AUTO_ROTATE_PERIOD_SECS, 1),
            Err(SecretsError::StorageConfigurationError(_))
        ));
        assert!(validate_rotation_freshness(1_000, 1_000, MAX_AUTO_ROTATE_PERIOD_SECS, 1).is_ok());
        assert_eq!(
            validate_rotation_freshness(
                1_000 + MAX_AUTO_ROTATE_PERIOD_SECS,
                1_000,
                MAX_AUTO_ROTATE_PERIOD_SECS,
                1,
            ),
            Err(SecretsError::KeyRotationRequired(1))
        );

        // RestoredKekAnchor binds auto_rotate_period_secs and rejects tampered controls or overflow.
        let exported = ring.export_restore_anchor()?;
        assert_eq!(
            exported.auto_rotate_period_secs,
            MIN_AUTO_ROTATE_PERIOD_SECS
        );
        exported.validate()?;

        let mut bad_zero = exported.clone();
        bad_zero.auto_rotate_period_secs = 0;
        assert!(bad_zero.validate().is_err());

        let mut bad_below_min = exported.clone();
        bad_below_min.auto_rotate_period_secs = MIN_AUTO_ROTATE_PERIOD_SECS - 1;
        assert!(bad_below_min.validate().is_err());

        let mut ok_max = exported.clone();
        ok_max.auto_rotate_period_secs = MAX_AUTO_ROTATE_PERIOD_SECS;
        ok_max.validate()?;

        let mut bad_over = exported.clone();
        bad_over.auto_rotate_period_secs = MAX_AUTO_ROTATE_PERIOD_SECS + 1;
        assert!(bad_over.validate().is_err());

        let mut bad_overflow = exported.clone();
        bad_overflow.active_key_activated_at_secs = u64::MAX - 5;
        bad_overflow.auto_rotate_period_secs = MIN_AUTO_ROTATE_PERIOD_SECS;
        assert!(bad_overflow.validate().is_err());

        // Attempting to widen or narrow controls.auto_rotate_period_secs against unchanged anchor fails closed.
        for tampered_period in [
            MIN_AUTO_ROTATE_PERIOD_SECS + 1,
            86_400u64,
            MAX_AUTO_ROTATE_PERIOD_SECS,
        ] {
            let versions = BTreeMap::from([(
                1u64,
                RestoredKekVersion::Active {
                    key: boxed_kek(0x41)?,
                    activated_at_secs: 1_000,
                },
            )]);
            assert!(matches!(
                StorageKekRing::restore(
                    tenant.clone(),
                    "ring-cadence",
                    "tenant/kek-cadence",
                    StorageEncryptionControls::standard(tampered_period),
                    gov_root,
                    &exported,
                    versions,
                    BTreeSet::new(),
                ),
                Err(SecretsError::StorageConfigurationError(_))
            ));
        }

        // Exact cadence parity restores cleanly.
        let versions = BTreeMap::from([(
            1u64,
            RestoredKekVersion::Active {
                key: boxed_kek(0x41)?,
                activated_at_secs: 1_000,
            },
        )]);
        let restored = StorageKekRing::restore(
            tenant,
            "ring-cadence",
            "tenant/kek-cadence",
            StorageEncryptionControls::standard(MIN_AUTO_ROTATE_PERIOD_SECS),
            gov_root,
            &exported,
            versions,
            BTreeSet::new(),
        )?;
        assert_eq!(restored.export_restore_anchor()?, exported);
        Ok(())
    }

    #[test]
    fn restore_anchor_commits_consumed_approval_ledger_and_genesis_fingerprint_blocks_recreated_ring_replay()
    -> Result<(), Box<dyn std::error::Error>> {
        use munio_crypto::digest::{try_sha256, try_sha512};
        use munio_crypto::registry::{CryptoProfile, SignatureDomain, SignatureSuite};
        use munio_crypto::roles::SignatureVerifier;
        use munio_crypto::verify::{
            CoSignatureEnvelope, ComponentSignature, GovernanceTrustRootEntry,
            GovernanceTrustRootRegister, TrustedComponentKey,
        };

        struct AcceptAllVerifier;
        impl SignatureVerifier for AcceptAllVerifier {
            fn verify_component(
                &self,
                _algorithm: &str,
                _public_key: &[u8],
                _message: &[u8],
                _context: Option<&[u8]>,
                _signature: &[u8],
            ) -> bool {
                true
            }
        }

        let sig_suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let make_trusted_keys = |prefix: &str, seed: u8| -> Vec<TrustedComponentKey> {
            sig_suite
                .component_algorithms()
                .iter()
                .enumerate()
                .map(|(idx, alg)| TrustedComponentKey {
                    algorithm: String::from(*alg),
                    key_id: format!("{prefix}-{idx}"),
                    public_key: vec![seed.wrapping_add(u8::try_from(idx).unwrap_or(0)); 32],
                })
                .collect()
        };
        let make_envelope = |domain: SignatureDomain,
                             subject: Vec<u8>,
                             keys: &[TrustedComponentKey]|
         -> Result<CoSignatureEnvelope, Box<dyn std::error::Error>> {
            Ok(CoSignatureEnvelope {
                domain,
                suite: sig_suite,
                subject_sha256: try_sha256(&subject)?,
                subject_sha512: try_sha512(&subject)?,
                canonical_subject: subject,
                components: keys
                    .iter()
                    .map(|k| ComponentSignature {
                        algorithm: k.algorithm.clone(),
                        key_id: k.key_id.clone(),
                        signature: vec![0x5Au8; 64],
                    })
                    .collect(),
            })
        };

        let tenant_id = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let gov_keys = make_trusted_keys("gov", 0x51);
        let approver_keys = make_trusted_keys("apr", 0x21);
        let gov_register =
            GovernanceTrustRootRegister::from_configured_entries(vec![GovernanceTrustRootEntry {
                root_epoch: 1,
                governance_suite: sig_suite,
                trusted_keys: gov_keys.clone(),
            }])?;
        let gov_root = gov_register.active_root();
        let reg_subject = encode_custody_authority_registration_subject(
            &tenant_id,
            CustodyAuthorityRole::TenantApprover,
            &approver_keys,
            &gov_root.binding(),
            900,
            2_000,
            1,
        )?;
        let reg_env = make_envelope(
            SignatureDomain::CustodyAuthorityRegistration,
            reg_subject,
            &gov_keys,
        )?;
        let authority = TenantKeyDestructionAuthority::from_governance_registration(
            tenant_id.clone(),
            approver_keys.clone(),
            900,
            2_000,
            1,
            1_000,
            1,
            &reg_env,
            gov_root,
            CryptoProfile::HybridDefenseInDepth,
            0,
            None,
            None,
            None,
            &AcceptAllVerifier,
        )?;

        let controls = StorageEncryptionControls::standard(86_400);
        let mut ring_orig = StorageKekRing::new(
            tenant_id.clone(),
            "ring-same-id",
            "tenant/kek-same",
            boxed_kek(0x11)?,
            controls,
            gov_root.binding(),
            &FixedClock(900),
        )?;
        let _ = ring_orig.rotate(boxed_kek(0x22)?, &FixedClock(950))?;

        // Sign a floor-advance approval and a destruction approval bound to ring_orig's genesis fp.
        let floor_subject = encode_min_decryption_floor_approval_subject(
            &tenant_id,
            "ring-same-id",
            ring_orig.ring_genesis_fingerprint(),
            "tenant/kek-same",
            1,
            2,
            "ap-floor-orig",
            1_000,
            1_600,
        )?;
        let floor_approval = MinDecryptionFloorApproval {
            approval_record_id: String::from("ap-floor-orig"),
            issued_at_secs: 1_000,
            expires_at_secs: 1_600,
            approval_signature: make_envelope(
                SignatureDomain::TenantAuthorization,
                floor_subject,
                &approver_keys,
            )?,
        };
        let destroy_subject = encode_key_destruction_approval_subject(
            &tenant_id,
            "ring-same-id",
            ring_orig.ring_genesis_fingerprint(),
            "tenant/kek-same",
            1,
            2,
            "ap-destroy-orig",
            1_000,
            1_600,
            true,
            true,
        )?;
        let destroy_approval = KeyDestructionApproval {
            approval_record_id: String::from("ap-destroy-orig"),
            issued_at_secs: 1_000,
            expires_at_secs: 1_600,
            dependency_inventory_verified: true,
            backup_restore_verified: true,
            approval_signature: make_envelope(
                SignatureDomain::TenantAuthorization,
                destroy_subject,
                &approver_keys,
            )?,
        };

        // Execute floor advance on ring_orig and export its restore anchor.
        ring_orig.set_min_decryption_version(
            2,
            &floor_approval,
            CryptoProfile::HybridDefenseInDepth,
            sig_suite,
            0,
            None,
            None,
            None,
            &authority,
            1,
            &AcceptAllVerifier,
            &FixedClock(1_000),
        )?;
        let anchor = ring_orig.export_restore_anchor()?;
        let mut expected_controls = controls;
        expected_controls.min_decryption_version = 2;
        expected_controls.min_encryption_version = 2;

        // 1. Restoring with a cleared or altered consumed_approval_ids ledger MUST fail closed
        //    with StorageIntegrityFailure because anchor.consumed_approval_ids_digest commits it.
        for bad_ledger in [
            BTreeSet::new(),
            BTreeSet::from([String::from("ap-floor-different")]),
        ] {
            let versions = BTreeMap::from([
                (
                    1u64,
                    RestoredKekVersion::DecryptOnly {
                        key: boxed_kek(0x11)?,
                        activated_at_secs: 900,
                    },
                ),
                (
                    2u64,
                    RestoredKekVersion::Active {
                        key: boxed_kek(0x22)?,
                        activated_at_secs: 950,
                    },
                ),
            ]);
            assert!(matches!(
                StorageKekRing::restore(
                    tenant_id.clone(),
                    "ring-same-id",
                    "tenant/kek-same",
                    expected_controls,
                    gov_root.binding(),
                    &anchor,
                    versions,
                    bad_ledger,
                ),
                Err(SecretsError::StorageIntegrityFailure(_))
            ));
        }

        // Exact ledger restores cleanly and preserves ring_genesis_fingerprint.
        let versions_ok = BTreeMap::from([
            (
                1u64,
                RestoredKekVersion::DecryptOnly {
                    key: boxed_kek(0x11)?,
                    activated_at_secs: 900,
                },
            ),
            (
                2u64,
                RestoredKekVersion::Active {
                    key: boxed_kek(0x22)?,
                    activated_at_secs: 950,
                },
            ),
        ]);
        let restored = StorageKekRing::restore(
            tenant_id.clone(),
            "ring-same-id",
            "tenant/kek-same",
            expected_controls,
            gov_root.binding(),
            &anchor,
            versions_ok,
            BTreeSet::from([String::from("ap-floor-orig")]),
        )?;
        assert_eq!(
            restored.ring_genesis_fingerprint(),
            ring_orig.ring_genesis_fingerprint()
        );

        // 2. Recreating a brand-new ring with the exact same (tenant_id, ring_instance_id,
        //    key_name) but fresh v1 key material MUST reject both approvals from ring_orig.
        let mut ring_recreated = StorageKekRing::new(
            tenant_id.clone(),
            "ring-same-id",
            "tenant/kek-same",
            boxed_kek(0x77)?,
            controls,
            gov_root.binding(),
            &FixedClock(900),
        )?;
        let _ = ring_recreated.rotate(boxed_kek(0x88)?, &FixedClock(950))?;
        assert_ne!(
            ring_recreated.ring_genesis_fingerprint(),
            ring_orig.ring_genesis_fingerprint()
        );
        assert!(
            ring_recreated
                .set_min_decryption_version(
                    2,
                    &floor_approval,
                    CryptoProfile::HybridDefenseInDepth,
                    sig_suite,
                    0,
                    None,
                    None,
                    None,
                    &authority,
                    1,
                    &AcceptAllVerifier,
                    &FixedClock(1_000),
                )
                .is_err()
        );
        // Even after legitimately advancing ring_recreated's floor with its own genesis fp,
        // ring_orig's destruction approval MUST still be rejected.
        let recreated_floor_subject = encode_min_decryption_floor_approval_subject(
            &tenant_id,
            "ring-same-id",
            ring_recreated.ring_genesis_fingerprint(),
            "tenant/kek-same",
            1,
            2,
            "ap-floor-recreated",
            1_000,
            1_600,
        )?;
        let recreated_floor = MinDecryptionFloorApproval {
            approval_record_id: String::from("ap-floor-recreated"),
            issued_at_secs: 1_000,
            expires_at_secs: 1_600,
            approval_signature: make_envelope(
                SignatureDomain::TenantAuthorization,
                recreated_floor_subject,
                &approver_keys,
            )?,
        };
        ring_recreated.set_min_decryption_version(
            2,
            &recreated_floor,
            CryptoProfile::HybridDefenseInDepth,
            sig_suite,
            0,
            None,
            None,
            None,
            &authority,
            1,
            &AcceptAllVerifier,
            &FixedClock(1_000),
        )?;
        assert!(
            ring_recreated
                .destroy_version(
                    1,
                    &destroy_approval,
                    CryptoProfile::HybridDefenseInDepth,
                    sig_suite,
                    0,
                    None,
                    None,
                    None,
                    &authority,
                    1,
                    &AcceptAllVerifier,
                    &FixedClock(1_000),
                )
                .is_err()
        );

        // 3. All-zero genesis fingerprint is rejected by both encoders and RestoredKekAnchor::validate.
        let zero_fp = Sha256Digest::from_bytes([0u8; 32]);
        assert!(
            encode_min_decryption_floor_approval_subject(
                &tenant_id,
                "ring-same-id",
                zero_fp,
                "tenant/kek-same",
                1,
                2,
                "ap-zero",
                1_000,
                1_600,
            )
            .is_err()
        );
        assert!(
            encode_key_destruction_approval_subject(
                &tenant_id,
                "ring-same-id",
                zero_fp,
                "tenant/kek-same",
                1,
                2,
                "ap-zero",
                1_000,
                1_600,
                true,
                true,
            )
            .is_err()
        );
        let mut zero_gen_anchor = anchor.clone();
        zero_gen_anchor.ring_genesis_fingerprint = zero_fp;
        assert!(zero_gen_anchor.validate().is_err());
        let mut zero_ledger_anchor = anchor.clone();
        zero_ledger_anchor.consumed_approval_ids_digest = zero_fp;
        assert!(zero_ledger_anchor.validate().is_err());
        let mut mismatch_gen_anchor = anchor;
        mismatch_gen_anchor.ring_genesis_fingerprint = Sha256Digest::from_bytes([0xAB; 32]);
        assert!(mismatch_gen_anchor.validate().is_err());

        Ok(())
    }

    #[test]
    fn repeated_seals_of_identical_plaintext_produce_distinct_salts_nonces_and_ciphertexts()
    -> Result<(), Box<dyn std::error::Error>> {
        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let gov_binding = test_gov_root_binding(0x63)?;
        let ring = StorageKekRing::new(
            tenant,
            "ring-inst-distinct",
            "tenant/storage-key",
            boxed_kek(0x45)?,
            StorageEncryptionControls::standard(86_400),
            gov_binding,
            &FixedClock(1_000),
        )?;
        let aead = FastStubAead;
        let entropy = StepEntropy::new(0x11);
        let clock = FixedClock(1_000);

        let seal_a = ring.wrap_unprotected_object(
            &aead,
            &entropy,
            &clock,
            "obj/identical",
            PayloadClass::Unprotected,
            b"identical-plaintext-payload",
            None,
        )?;
        let seal_b = ring.wrap_unprotected_object(
            &aead,
            &entropy,
            &clock,
            "obj/identical",
            PayloadClass::Unprotected,
            b"identical-plaintext-payload",
            None,
        )?;
        assert_ne!(seal_a.dek_wrap_salt(), seal_b.dek_wrap_salt());
        assert_ne!(seal_a.object_nonce(), seal_b.object_nonce());
        assert_ne!(seal_a.wrapped_dek, seal_b.wrapped_dek);
        assert_ne!(seal_a.ciphertext(), seal_b.ciphertext());
        assert_eq!(
            ring.unwrap_object(
                &aead,
                &seal_a,
                "obj/identical",
                PayloadClass::Unprotected,
                1,
            )?
            .expose_bytes(),
            b"identical-plaintext-payload"
        );
        assert_eq!(
            ring.unwrap_object(
                &aead,
                &seal_b,
                "obj/identical",
                PayloadClass::Unprotected,
                1,
            )?
            .expose_bytes(),
            b"identical-plaintext-payload"
        );
        Ok(())
    }

    #[test]
    fn overdue_kek_clock_rewind_cannot_revive_active_key_and_persists_in_restore_anchor()
    -> Result<(), Box<dyn std::error::Error>> {
        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let gov_binding = test_gov_root_binding(0x64)?;
        let mut ring = StorageKekRing::new(
            tenant.clone(),
            "ring-inst-rewind",
            "tenant/storage-key",
            boxed_kek(0x46)?,
            StorageEncryptionControls::standard(MIN_AUTO_ROTATE_PERIOD_SECS),
            gov_binding,
            &FixedClock(1_000),
        )?;
        let aead = FastStubAead;
        let entropy = StepEntropy::new(0x21);

        // Fresh before deadline (t = 4_599 < 4_600).
        assert!(!ring.is_rotation_due(&FixedClock(4_599)));
        let obj = ring.wrap_unprotected_object(
            &aead,
            &entropy,
            &FixedClock(4_599),
            "obj/rewind",
            PayloadClass::Unprotected,
            b"before-due",
            None,
        )?;
        assert_eq!(ring.monotonic_clock_floor_secs(), 4_599);

        // Observe overdue deadline (t = 4_600 >= 4_600): fails closed with KeyRotationRequired(1)
        // and ratchets the in-process monotonic clock high-water mark.
        assert_eq!(
            ring.wrap_unprotected_object(
                &aead,
                &entropy,
                &FixedClock(4_600),
                "obj/overdue",
                PayloadClass::Unprotected,
                b"overdue",
                None,
            )
            .err(),
            Some(SecretsError::KeyRotationRequired(1))
        );
        assert_eq!(ring.monotonic_clock_floor_secs(), 4_600);

        // Clock rewinds back to t = 1_200 (>= activated_at 1_000, < due_at 4_600):
        // active KEK v1 MUST stay overdue (is_rotation_due) and fail closed on clock regression
        // across wrap, rewrap, reencrypt, and rotate.
        let rewound = FixedClock(1_200);
        assert!(ring.is_rotation_due(&rewound));
        assert_eq!(
            ring.wrap_unprotected_object(
                &aead,
                &entropy,
                &rewound,
                "obj/revived",
                PayloadClass::Unprotected,
                b"must-not-revive",
                None,
            )
            .err(),
            Some(SecretsError::StorageConfigurationError(
                "trusted clock regressed below storage KEK monotonic clock floor"
            ))
        );
        assert_eq!(
            ring.rewrap_dek(
                &aead,
                &entropy,
                &rewound,
                &obj,
                "obj/rewind",
                PayloadClass::Unprotected,
                1,
            )
            .err(),
            Some(SecretsError::StorageConfigurationError(
                "trusted clock regressed below storage KEK monotonic clock floor"
            ))
        );
        assert_eq!(
            ring.reencrypt_object(
                &aead,
                &entropy,
                &rewound,
                &obj,
                "obj/rewind",
                PayloadClass::Unprotected,
                1,
            )
            .err(),
            Some(SecretsError::StorageConfigurationError(
                "trusted clock regressed below storage KEK monotonic clock floor"
            ))
        );
        assert!(matches!(
            ring.rotate(boxed_kek(0x47)?, &rewound),
            Err(SecretsError::StorageConfigurationError(_))
        ));

        // Exported restore anchor persists the ratcheted floor (4_600), blocking revival across restart.
        let anchor = ring.export_restore_anchor()?;
        assert_eq!(anchor.monotonic_clock_floor_secs, 4_600);
        let restored = StorageKekRing::restore(
            tenant,
            "ring-inst-rewind",
            "tenant/storage-key",
            StorageEncryptionControls::standard(MIN_AUTO_ROTATE_PERIOD_SECS),
            gov_binding,
            &anchor,
            BTreeMap::from([(
                1,
                RestoredKekVersion::Active {
                    key: boxed_kek(0x46)?,
                    activated_at_secs: 1_000,
                },
            )]),
            BTreeSet::new(),
        )?;
        assert!(restored.is_rotation_due(&rewound));
        assert!(matches!(
            restored.wrap_unprotected_object(
                &aead,
                &entropy,
                &rewound,
                "obj/post-restart",
                PayloadClass::Unprotected,
                b"blocked",
                None,
            ),
            Err(SecretsError::StorageConfigurationError(_))
        ));

        // Rotating at t = 4_600 (>= floor) activates v2 and unblocks encryption cleanly.
        assert_eq!(ring.rotate(boxed_kek(0x47)?, &FixedClock(4_600))?, 2);
        let rewrapped = ring.rewrap_dek(
            &aead,
            &entropy,
            &FixedClock(4_600),
            &obj,
            "obj/rewind",
            PayloadClass::Unprotected,
            1,
        )?;
        assert_eq!(rewrapped.kek_version(), 2);
        Ok(())
    }

    #[test]
    fn storage_aead_suite_full_entropy_salt_and_destroyed_material_fingerprint_guards()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            StorageAeadSuite::parse(AEAD_SUITE_AES_256_GCM),
            Some(StorageAeadSuite::Aes256Gcm)
        );
        assert_eq!(StorageAeadSuite::parse("chacha20-poly1305"), None);
        assert_eq!(StorageAeadSuite::parse(""), None);

        struct WrongSuiteAead;
        impl AeadCipher for WrongSuiteAead {
            fn suite_id(&self) -> &str {
                "chacha20-poly1305"
            }
            fn seal(
                &self,
                key: &SecretBytes<32>,
                nonce: &[u8; 12],
                aad: &[u8],
                plaintext: &[u8],
            ) -> Result<(Vec<u8>, [u8; AEAD_TAG_LEN]), munio_custody::mne::CustodyEnvelopeError>
            {
                FastStubAead.seal(key, nonce, aad, plaintext)
            }
            fn open(
                &self,
                key: &SecretBytes<32>,
                nonce: &[u8; 12],
                aad: &[u8],
                ciphertext: &[u8],
                tag: &[u8; AEAD_TAG_LEN],
            ) -> Result<munio_custody::secret::SecretVec, munio_custody::mne::CustodyEnvelopeError>
            {
                FastStubAead.open(key, nonce, aad, ciphertext, tag)
            }
        }

        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let gov_root = test_gov_root_binding(0x69)?;
        let clock = FixedClock(10_000);
        let ring = StorageKekRing::new(
            tenant.clone(),
            "ring-suite-guard",
            "tenant/suite-guard",
            boxed_kek(0x41)?,
            StorageEncryptionControls::standard(86_400),
            gov_root,
            &clock,
        )?;
        assert_eq!(ring.aead_suite(), StorageAeadSuite::Aes256Gcm);
        assert_eq!(ring.remaining_rotation_capacity(), MAX_KEK_VERSIONS - 1);
        assert!(ring.destroyed_key_fingerprints().is_empty());

        let entropy = StepEntropy::new(0x11);
        let good_aead = FastStubAead;
        let bad_aead = WrongSuiteAead;

        // Wrong AEAD suite is rejected on wrap, unwrap, rewrap, and reencrypt.
        assert!(
            ring.wrap_unprotected_object(
                &bad_aead,
                &entropy,
                &clock,
                "obj/suite",
                PayloadClass::Unprotected,
                b"secret",
                None,
            )
            .is_err()
        );
        let wrapped = ring.wrap_unprotected_object(
            &good_aead,
            &entropy,
            &clock,
            "obj/suite",
            PayloadClass::Unprotected,
            b"secret",
            None,
        )?;
        assert_eq!(wrapped.aead_suite(), StorageAeadSuite::Aes256Gcm);
        assert!(
            ring.unwrap_object(
                &bad_aead,
                &wrapped,
                "obj/suite",
                PayloadClass::Unprotected,
                1,
            )
            .is_err()
        );
        assert!(
            ring.rewrap_dek(
                &bad_aead,
                &entropy,
                &clock,
                &wrapped,
                "obj/suite",
                PayloadClass::Unprotected,
                1,
            )
            .is_err()
        );
        assert!(
            ring.reencrypt_object(
                &bad_aead,
                &entropy,
                &clock,
                &wrapped,
                "obj/suite",
                PayloadClass::Unprotected,
                1,
            )
            .is_err()
        );

        // Wire encoding includes aead_suite and rejects tampered suite strings fail-closed.
        let mut wire = wrapped.encode_canonical()?;
        let decoded = WrappedStorageObject::decode_canonical(&wire)?;
        assert_eq!(decoded, wrapped);
        // Bytes 0..8 = magic, 8..10 = version, 10..14 = lp_len(11), 14..25 = "aes-256-gcm".
        wire[14] ^= 0x01;
        assert!(WrappedStorageObject::decode_canonical(&wire).is_err());

        // Full 64-byte entropy draw is bound into effective wrap salt: flipping any byte in
        // either half changes dek_wrap_salt.
        let mut raw_a = [0u8; 64];
        for (i, b) in raw_a.iter_mut().enumerate() {
            *b = 0x10u8.wrapping_add(u8::try_from(i).unwrap_or(0));
        }
        let mut raw_b = raw_a;
        raw_b[0] ^= 0x80; // flip byte in first half (object_seed)
        let mut raw_c = raw_a;
        raw_c[63] ^= 0x80; // flip byte in second half (raw_wrap_salt)
        let salt_a = derive_effective_wrap_salt(
            &SecretBytes::from_array(raw_a),
            &tenant,
            "ring-suite-guard",
            "tenant/suite-guard",
            "obj/suite",
            1,
        )?;
        let salt_b = derive_effective_wrap_salt(
            &SecretBytes::from_array(raw_b),
            &tenant,
            "ring-suite-guard",
            "tenant/suite-guard",
            "obj/suite",
            1,
        )?;
        let salt_c = derive_effective_wrap_salt(
            &SecretBytes::from_array(raw_c),
            &tenant,
            "ring-suite-guard",
            "tenant/suite-guard",
            "obj/suite",
            1,
        )?;
        assert_ne!(salt_a, salt_b);
        assert_ne!(salt_a, salt_c);
        assert_ne!(salt_b, salt_c);
        assert_ne!(&salt_a[..], &raw_a[32..]);

        // Anchor validation rejects mismatched destroyed_key_fingerprints count or all-zero digest.
        let mut bad_anchor = ring.export_restore_anchor()?;
        bad_anchor
            .destroyed_key_fingerprints
            .insert(Sha256Digest::from_bytes([0x55; 32]));
        assert!(bad_anchor.validate().is_err());

        let fp_v2 = compute_kek_version_fingerprint(
            &tenant,
            "ring-suite-guard",
            "tenant/suite-guard",
            2,
            &SecretBytes::from_array([0x42; 32]),
        )?;
        let mut zero_destroyed_fp_anchor = RestoredKekAnchor {
            aead_suite: StorageAeadSuite::Aes256Gcm,
            governance_trust_root: gov_root,
            min_decryption_floor: 2,
            latest_version_floor: 2,
            active_key_activated_at_secs: 10_000,
            auto_rotate_period_secs: 86_400,
            min_authority_revocation_epoch: 1,
            monotonic_clock_floor_secs: 10_000,
            clock_jump_policy: ClockJumpPolicy::standard(),
            ring_genesis_fingerprint: ring.ring_genesis_fingerprint(),
            consumed_approval_ids_digest: compute_consumed_approval_ids_digest(&BTreeSet::new())?,
            destroyed_versions: BTreeSet::from([1u64]),
            destroyed_key_fingerprints: BTreeSet::from([Sha256Digest::from_bytes([0u8; 32])]),
            key_fingerprints: BTreeMap::from([(2u64, fp_v2)]),
        };
        assert!(zero_destroyed_fp_anchor.validate().is_err());

        // Attempting to restore v2 with key bytes whose material fingerprint matches destroyed v1
        // is rejected fail-closed.
        let mat_fp_reused = compute_kek_material_fingerprint(
            &tenant,
            "ring-suite-guard",
            "tenant/suite-guard",
            &SecretBytes::from_array([0x42; 32]),
        )?;
        zero_destroyed_fp_anchor.destroyed_key_fingerprints = BTreeSet::from([mat_fp_reused]);
        zero_destroyed_fp_anchor.validate()?;
        let mut ctrl_v2 = StorageEncryptionControls::standard(86_400);
        ctrl_v2.min_decryption_version = 2;
        ctrl_v2.min_encryption_version = 2;
        assert!(matches!(
            StorageKekRing::restore(
                tenant,
                "ring-suite-guard",
                "tenant/suite-guard",
                ctrl_v2,
                gov_root,
                &zero_destroyed_fp_anchor,
                BTreeMap::from([
                    (1u64, RestoredKekVersion::Destroyed),
                    (
                        2u64,
                        RestoredKekVersion::Active {
                            key: boxed_kek(0x42)?,
                            activated_at_secs: 10_000,
                        },
                    ),
                ]),
                BTreeSet::new(),
            ),
            Err(SecretsError::StorageConfigurationError(_))
        ));
        Ok(())
    }

    #[test]
    fn rewrap_salt_entropy_and_postcondition_guards_reject_degenerate_halves_and_repeats()
    -> Result<(), Box<dyn std::error::Error>> {
        let tenant = TenantId::parse("0193b5a4-7c21-7d98-9c34-123456789abc")?;
        let mut prior_salt = [0u8; 32];
        let mut good_a = [0u8; 32];
        let mut good_b = [0u8; 32];
        for (idx, b) in prior_salt.iter_mut().enumerate() {
            *b = u8::try_from(idx + 1)?;
        }
        for (idx, b) in good_a.iter_mut().enumerate() {
            *b = u8::try_from(idx + 40)?;
        }
        for (idx, b) in good_b.iter_mut().enumerate() {
            *b = u8::try_from(idx + 80)?;
        }

        // Half A degenerate with non-degenerate Half B must fail.
        let mut half_a_bad = [0u8; 64];
        half_a_bad[..32].fill(0x00);
        half_a_bad[32..].copy_from_slice(&good_b);
        assert!(matches!(
            derive_rewrap_salt(
                &SecretBytes::from_array(half_a_bad),
                &prior_salt,
                &tenant,
                "ring-1",
                "k1",
                2,
                "obj-1",
                1,
            ),
            Err(SecretsError::StorageIntegrityFailure(_))
        ));

        // Non-degenerate Half A with degenerate Half B must fail.
        let mut half_b_bad = [0u8; 64];
        half_b_bad[..32].copy_from_slice(&good_a);
        half_b_bad[32..].fill(0xAA);
        assert!(matches!(
            derive_rewrap_salt(
                &SecretBytes::from_array(half_b_bad),
                &prior_salt,
                &tenant,
                "ring-1",
                "k1",
                2,
                "obj-1",
                1,
            ),
            Err(SecretsError::StorageIntegrityFailure(_))
        ));

        // Postcondition helper rejects degenerate derived salt distinct from prior salt,
        // rejects non-degenerate salt equal to prior salt, and accepts distinct non-degenerate salt.
        assert!(matches!(
            validate_derived_rewrap_salt(&[0x55; 32], &prior_salt),
            Err(SecretsError::StorageIntegrityFailure(_))
        ));
        assert!(matches!(
            validate_derived_rewrap_salt(&prior_salt, &prior_salt),
            Err(SecretsError::StorageIntegrityFailure(_))
        ));
        validate_derived_rewrap_salt(&good_a, &prior_salt)?;
        Ok(())
    }

    #[test]
    fn failed_operations_do_not_poison_clock_floor_and_restore_preserves_clock_jump_policy()
    -> Result<(), Box<dyn std::error::Error>> {
        use munio_custody::mne::CustodyEnvelopeError;
        use munio_custody::secret::SecretVec;
        struct FailingSealAead;
        impl AeadCipher for FailingSealAead {
            fn suite_id(&self) -> &str {
                AEAD_SUITE_AES_256_GCM
            }
            fn seal(
                &self,
                _key: &SecretBytes<32>,
                _nonce: &[u8; 12],
                _aad: &[u8],
                _plaintext: &[u8],
            ) -> Result<(Vec<u8>, [u8; 16]), CustodyEnvelopeError> {
                Err(CustodyEnvelopeError::Integrity)
            }
            fn open(
                &self,
                _key: &SecretBytes<32>,
                _nonce: &[u8; 12],
                _aad: &[u8],
                _ciphertext: &[u8],
                _tag: &[u8; 16],
            ) -> Result<SecretVec, CustodyEnvelopeError> {
                Err(CustodyEnvelopeError::Integrity)
            }
        }

        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let gov_binding = test_gov_root_binding(0x65)?;
        let aead = FastStubAead;
        let entropy = StepEntropy::new(0x71);

        let mut ring = StorageKekRing::new(
            tenant.clone(),
            "ring-no-poison",
            "tenant/no-poison",
            boxed_kek(0x41)?,
            StorageEncryptionControls::standard(MIN_AUTO_ROTATE_PERIOD_SECS),
            gov_binding,
            &FixedClock(1_000),
        )?;
        let obj = ring.wrap_unprotected_object(
            &aead,
            &entropy,
            &FixedClock(1_500),
            "obj/base",
            PayloadClass::Unprotected,
            b"initial",
            None,
        )?;
        assert_eq!(ring.monotonic_clock_floor_secs(), 1_500);

        // Failing AEAD seal at a later timestamp does not advance the monotonic clock floor.
        assert!(matches!(
            ring.wrap_unprotected_object(
                &FailingSealAead,
                &entropy,
                &FixedClock(2_500),
                "obj/fail-aead",
                PayloadClass::Unprotected,
                b"fail",
                None,
            ),
            Err(SecretsError::StorageIntegrityFailure(_))
        ));
        assert_eq!(ring.monotonic_clock_floor_secs(), 1_500);

        // Failed rotate (zero key and reused active key) at a later timestamp does not advance floor.
        assert!(matches!(
            ring.rotate(
                Box::new(SecretBytes::from_array([0u8; 32])),
                &FixedClock(2_600)
            ),
            Err(SecretsError::StorageConfigurationError(_))
        ));
        assert_eq!(ring.monotonic_clock_floor_secs(), 1_500);
        assert!(matches!(
            ring.rotate(boxed_kek(0x41)?, &FixedClock(2_700)),
            Err(SecretsError::StorageConfigurationError(_))
        ));
        assert_eq!(ring.monotonic_clock_floor_secs(), 1_500);

        // Repeated overdue calls far past due_at (1_000 + 3_600 = 4_600) clamp the clock floor
        // strictly at due_at (4_600) and never ratchet it to 50_000 or 100_000.
        for future_ts in [50_000u64, 80_000u64] {
            assert_eq!(
                ring.wrap_unprotected_object(
                    &aead,
                    &entropy,
                    &FixedClock(future_ts),
                    "obj/overdue-probe",
                    PayloadClass::Unprotected,
                    b"probe",
                    None,
                )
                .err(),
                Some(SecretsError::KeyRotationRequired(1))
            );
            assert_eq!(ring.monotonic_clock_floor_secs(), 4_600);
            assert_eq!(
                ring.rewrap_dek(
                    &aead,
                    &entropy,
                    &FixedClock(future_ts),
                    &obj,
                    "obj/base",
                    PayloadClass::Unprotected,
                    1,
                )
                .err(),
                Some(SecretsError::KeyRotationRequired(1))
            );
            assert_eq!(ring.monotonic_clock_floor_secs(), 4_600);
        }

        // Because rejected overdue probes never ratcheted past due_at, an honest rotate at due_at succeeds.
        assert_eq!(ring.rotate(boxed_kek(0x42)?, &FixedClock(4_600))?, 2);
        assert_eq!(ring.monotonic_clock_floor_secs(), 4_600);

        // Custom tightened ClockJumpPolicy is exported in RestoredKekAnchor and enforced after restore.
        let tight_policy = ClockJumpPolicy::new(60)?;
        let ring = ring.with_clock_jump_policy(tight_policy)?;
        let exported_anchor = ring.export_restore_anchor()?;
        assert_eq!(exported_anchor.clock_jump_policy, tight_policy);
        let restore_ring = || -> Result<StorageKekRing, SecretsError> {
            StorageKekRing::restore(
                tenant.clone(),
                "ring-no-poison",
                "tenant/no-poison",
                ring.controls(),
                gov_binding,
                &exported_anchor,
                BTreeMap::from([
                    (
                        1u64,
                        RestoredKekVersion::DecryptOnly {
                            key: boxed_kek(0x41)?,
                            activated_at_secs: 1_000,
                        },
                    ),
                    (
                        2u64,
                        RestoredKekVersion::Active {
                            key: boxed_kek(0x42)?,
                            activated_at_secs: 4_600,
                        },
                    ),
                ]),
                BTreeSet::new(),
            )
        };
        // Restored ClockJumpPolicy accepts exact equality and tightening, but cannot be relaxed.
        let same_policy = restore_ring()?.with_clock_jump_policy(tight_policy)?;
        assert_eq!(same_policy.clock_jump_policy(), tight_policy);
        assert!(matches!(
            restore_ring()?.with_clock_jump_policy(ClockJumpPolicy::new(61)?),
            Err(SecretsError::StorageConfigurationError(_))
        ));
        assert!(matches!(
            restore_ring()?.with_clock_jump_policy(
                ClockJumpPolicy::new(60)?
                    .with_max_idle_advance_secs(tight_policy.max_idle_advance_secs() + 1)?
            ),
            Err(SecretsError::StorageConfigurationError(_))
        ));
        let tighter_policy = ClockJumpPolicy::new(30)?
            .with_max_idle_advance_secs(tight_policy.max_idle_advance_secs() - 60)?;
        let tightened = restore_ring()?.with_clock_jump_policy(tighter_policy)?;
        assert_eq!(tightened.clock_jump_policy(), tighter_policy);
        assert_eq!(
            tightened.export_restore_anchor()?.clock_jump_policy,
            tighter_policy
        );

        let restored = restore_ring()?;
        assert_eq!(restored.clock_jump_policy(), tight_policy);
        assert_eq!(restored.monotonic_clock_floor_secs(), 4_600);
        // Step within 60s succeeds; jump of 61s beyond floor is rejected fail-closed without mutating floor.
        assert!(matches!(
            restored.wrap_unprotected_object(
                &aead,
                &entropy,
                &FixedClock(4_661),
                "obj/jump-reject",
                PayloadClass::Unprotected,
                b"too-far",
                None,
            ),
            Err(SecretsError::StorageConfigurationError(_))
        ));
        assert_eq!(restored.monotonic_clock_floor_secs(), 4_600);
        let ok_after_restore = restored.wrap_unprotected_object(
            &aead,
            &entropy,
            &FixedClock(4_660),
            "obj/jump-ok",
            PayloadClass::Unprotected,
            b"within-limit",
            None,
        )?;
        assert_eq!(ok_after_restore.kek_version(), 2);
        assert_eq!(restored.monotonic_clock_floor_secs(), 4_660);

        // Regression between persisted floor (4_600) and in-process observed high-water mark (4_660)
        // must fail closed across wrap, rewrap, and reencrypt, while exact equality (4_660) succeeds.
        assert!(matches!(
            restored.wrap_unprotected_object(
                &aead,
                &entropy,
                &FixedClock(4_630),
                "obj/rewind-wrap",
                PayloadClass::Unprotected,
                b"rewound",
                None,
            ),
            Err(SecretsError::StorageConfigurationError(_))
        ));
        assert!(matches!(
            restored.rewrap_dek(
                &aead,
                &entropy,
                &FixedClock(4_630),
                &ok_after_restore,
                "obj/jump-ok",
                PayloadClass::Unprotected,
                1,
            ),
            Err(SecretsError::StorageConfigurationError(_))
        ));
        assert!(matches!(
            restored.reencrypt_object(
                &aead,
                &entropy,
                &FixedClock(4_630),
                &ok_after_restore,
                "obj/jump-ok",
                PayloadClass::Unprotected,
                1,
            ),
            Err(SecretsError::StorageConfigurationError(_))
        ));
        let reenc_at_hwm = restored.reencrypt_object(
            &aead,
            &entropy,
            &FixedClock(4_660),
            &ok_after_restore,
            "obj/jump-ok",
            PayloadClass::Unprotected,
            1,
        )?;
        assert_eq!(reenc_at_hwm.object_revision(), 2);

        // Each disjunct of the protected-class guard in `reencrypt_object` rejects independently:
        // 1. Protected expected class against an unprotected object (no digest).
        assert!(matches!(
            restored.reencrypt_object(
                &aead,
                &entropy,
                &FixedClock(4_660),
                &ok_after_restore,
                "obj/jump-ok",
                PayloadClass::EscrowSecret,
                1,
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        // 2. Protected object class with no digest against unprotected expected class.
        let mut crafted_prot_class = ok_after_restore.clone();
        crafted_prot_class.payload_class = PayloadClass::EscrowSecret;
        assert!(matches!(
            restored.reencrypt_object(
                &aead,
                &entropy,
                &FixedClock(4_660),
                &crafted_prot_class,
                "obj/jump-ok",
                PayloadClass::Unprotected,
                1,
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        // 3. Unprotected object carrying a protected_envelope_digest against unprotected expected class.
        let mut crafted_stray_digest = ok_after_restore;
        crafted_stray_digest.protected_envelope_digest = Some(Sha512Digest::from_bytes([0xAB; 64]));
        assert!(matches!(
            restored.reencrypt_object(
                &aead,
                &entropy,
                &FixedClock(4_660),
                &crafted_stray_digest,
                "obj/jump-ok",
                PayloadClass::Unprotected,
                1,
            ),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        Ok(())
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(33)]
    fn kani_storage_entropy_and_zero_ct_match_reference() {
        let bytes32: [u8; 32] = kani::any();
        let ref_all_zero_32 = bytes32.iter().all(|&b| b == 0);
        assert_eq!(is_all_zero_ct(&bytes32), ref_all_zero_32);

        let ref_degenerate = bytes32.iter().all(|&b| b == bytes32[0]);
        assert_eq!(is_degenerate_entropy(&bytes32), ref_degenerate);

        let bytes12: [u8; 12] = kani::any();
        let ref_all_zero_12 = bytes12.iter().all(|&b| b == 0);
        assert_eq!(is_all_zero_ct(&bytes12), ref_all_zero_12);

        kani::cover!(ref_all_zero_32);
        kani::cover!(ref_degenerate && !ref_all_zero_32);
        kani::cover!(!ref_degenerate);
        kani::cover!(ref_all_zero_12);
        kani::cover!(!ref_all_zero_12);
    }

    #[kani::proof]
    fn kani_kek_restore_anchor_guards_block_silent_destruction_and_forward_extension() {
        let version_count: u64 = kani::any();
        let min_dec: u64 = kani::any();
        let min_enc: u64 = kani::any();
        let anchor_latest: u64 = kani::any();
        let anchor_min_dec: u64 = kani::any();

        let bounds_ok = validate_restore_version_bounds(
            version_count,
            min_dec,
            min_enc,
            anchor_latest,
            anchor_min_dec,
        )
        .is_ok();
        let expected_bounds_ok = version_count >= 1
            && version_count <= MAX_KEK_VERSIONS as u64
            && min_dec >= 1
            && min_dec <= min_enc
            && min_enc <= version_count
            && version_count == anchor_latest
            && min_dec == anchor_min_dec;
        assert_eq!(bounds_ok, expected_bounds_ok);

        // No forward extension or floor mismatch can ever be admitted.
        if version_count != anchor_latest || min_dec != anchor_min_dec {
            assert!(!bounds_ok);
        }

        let version: u64 = kani::any();
        let latest: u64 = kani::any();
        let floor: u64 = kani::any();
        let in_destroyed: bool = kani::any();
        let in_fingerprints: bool = kani::any();

        let destroyed_ok = validate_restore_destroyed_anchor(
            version,
            latest,
            floor,
            in_destroyed,
            in_fingerprints,
        )
        .is_ok();
        let expected_destroyed_ok =
            version != latest && version < floor && in_destroyed && !in_fingerprints;
        assert_eq!(destroyed_ok, expected_destroyed_ok);

        // An anchor-retained version (fingerprinted or absent from destroyed_versions) can NEVER
        // be silently restored as Destroyed.
        if !in_destroyed || in_fingerprints {
            assert!(!destroyed_ok);
        }

        kani::cover!(bounds_ok);
        kani::cover!(!bounds_ok && version_count > anchor_latest);
        kani::cover!(!bounds_ok && min_dec > anchor_min_dec);
        kani::cover!(destroyed_ok);
        kani::cover!(!destroyed_ok && in_fingerprints);
    }

    #[kani::proof]
    fn kani_rotation_freshness_enforces_exact_due_boundary_and_clock_monotonicity() {
        let now_secs: u64 = kani::any();
        let activated_at_secs: u64 = kani::any();
        let period_secs: u64 = kani::any();
        let latest_version: u64 = kani::any();

        let res =
            validate_rotation_freshness(now_secs, activated_at_secs, period_secs, latest_version);
        if !(MIN_AUTO_ROTATE_PERIOD_SECS..=MAX_AUTO_ROTATE_PERIOD_SECS).contains(&period_secs) {
            assert!(matches!(
                res,
                Err(SecretsError::StorageConfigurationError(_))
            ));
        } else if now_secs < activated_at_secs {
            assert!(matches!(
                res,
                Err(SecretsError::StorageConfigurationError(_))
            ));
        } else if let Some(due_at) = activated_at_secs.checked_add(period_secs) {
            if now_secs >= due_at {
                assert_eq!(res, Err(SecretsError::KeyRotationRequired(latest_version)));
            } else {
                assert!(res.is_ok());
            }
            kani::cover!(now_secs < due_at);
            kani::cover!(now_secs >= due_at);
        } else {
            assert!(matches!(
                res,
                Err(SecretsError::StorageConfigurationError(_))
            ));
        }

        kani::cover!(period_secs < MIN_AUTO_ROTATE_PERIOD_SECS);
        kani::cover!(period_secs > MAX_AUTO_ROTATE_PERIOD_SECS);
        kani::cover!(
            period_secs >= MIN_AUTO_ROTATE_PERIOD_SECS
                && period_secs <= MAX_AUTO_ROTATE_PERIOD_SECS
                && activated_at_secs.checked_add(period_secs).is_none()
        );
        kani::cover!(
            period_secs >= MIN_AUTO_ROTATE_PERIOD_SECS
                && period_secs <= MAX_AUTO_ROTATE_PERIOD_SECS
                && now_secs < activated_at_secs
        );
    }

    #[kani::proof]
    fn kani_storage_controls_and_bounded_restore_anchor_invariants() {
        let min_dec: u64 = kani::any();
        let min_enc: u64 = kani::any();
        let period: u64 = kani::any();
        let convergent: bool = kani::any();
        let exportable: bool = kani::any();
        let plaintext_backup: bool = kani::any();
        let controls = StorageEncryptionControls {
            min_decryption_version: min_dec,
            min_encryption_version: min_enc,
            auto_rotate_period_secs: period,
            convergent_encryption: convergent,
            exportable,
            allow_plaintext_backup: plaintext_backup,
        };
        let expected_controls_ok = !convergent
            && !exportable
            && !plaintext_backup
            && min_dec >= 1
            && min_enc >= min_dec
            && period >= MIN_AUTO_ROTATE_PERIOD_SECS
            && period <= MAX_AUTO_ROTATE_PERIOD_SECS;
        assert_eq!(controls.validate().is_ok(), expected_controls_ok);

        let anchor_min_dec: u64 = kani::any();
        let anchor_latest: u64 = kani::any();
        let anchor_activated: u64 = kani::any();
        let anchor_period: u64 = kani::any();
        let anchor_min_rev_epoch: u64 = kani::any();
        let anchor_clock_floor: u64 = kani::any();
        let destroyed_len: usize = kani::any();
        let fingerprints_len: usize = kani::any();
        let header_ok = validate_restore_anchor_header(
            anchor_min_dec,
            anchor_latest,
            anchor_activated,
            anchor_period,
            anchor_min_rev_epoch,
            anchor_clock_floor,
            destroyed_len,
            fingerprints_len,
        )
        .is_ok();
        let expected_header_ok = anchor_min_dec >= 1
            && anchor_latest >= anchor_min_dec
            && anchor_latest <= MAX_KEK_VERSIONS as u64
            && anchor_period >= MIN_AUTO_ROTATE_PERIOD_SECS
            && anchor_period <= MAX_AUTO_ROTATE_PERIOD_SECS
            && anchor_activated.checked_add(anchor_period).is_some()
            && anchor_min_rev_epoch >= 1
            && anchor_clock_floor >= anchor_activated
            && destroyed_len <= MAX_KEK_VERSIONS
            && fingerprints_len <= MAX_KEK_VERSIONS;
        assert_eq!(header_ok, expected_header_ok);

        let caller_rev_epoch: u64 = kani::any();
        let ceremony_now: u64 = kani::any();
        let ceremony_floors_ok = validate_ceremony_monotonic_floors(
            caller_rev_epoch,
            anchor_min_rev_epoch,
            ceremony_now,
            anchor_clock_floor,
        )
        .is_ok();
        let expected_ceremony_floors_ok = anchor_min_rev_epoch >= 1
            && caller_rev_epoch >= anchor_min_rev_epoch
            && ceremony_now >= anchor_clock_floor;
        assert_eq!(ceremony_floors_ok, expected_ceremony_floors_ok);
        if caller_rev_epoch < anchor_min_rev_epoch || ceremony_now < anchor_clock_floor {
            assert!(!ceremony_floors_ok);
        }

        let version_count: u64 = kani::any();
        let parity_ok = validate_restore_controls_parity(
            controls,
            version_count,
            anchor_latest,
            anchor_min_dec,
            anchor_period,
        )
        .is_ok();
        let expected_parity_ok = expected_controls_ok
            && period == anchor_period
            && version_count >= 1
            && version_count <= MAX_KEK_VERSIONS as u64
            && min_dec == anchor_min_dec
            && version_count == anchor_latest
            && min_enc <= version_count;
        assert_eq!(parity_ok, expected_parity_ok);
        if period != anchor_period {
            assert!(!parity_ok);
        }

        // Bounded 4-version bitmask model of destroyed/fingerprint partition invariants (zero heap).
        let latest4: u8 = kani::any();
        let floor4: u8 = kani::any();
        kani::assume((1..=4).contains(&latest4));
        kani::assume((1..=latest4).contains(&floor4));
        let destroyed_mask: u8 = kani::any();
        let fp_mask: u8 = kani::any();
        kani::assume(destroyed_mask < 16 && fp_mask < 16);
        let all_versions_mask: u8 = (1u8 << latest4) - 1;
        let below_floor_mask: u8 = (1u8 << (floor4 - 1)) - 1;
        let valid_partition = (destroyed_mask & !below_floor_mask) == 0
            && (fp_mask & !all_versions_mask) == 0
            && (destroyed_mask & fp_mask) == 0
            && (destroyed_mask | fp_mask) == all_versions_mask;
        if valid_partition {
            assert_eq!(
                destroyed_mask.count_ones() + fp_mask.count_ones(),
                u32::from(latest4)
            );
            let mut v = 1u8;
            while v <= latest4 {
                let bit = 1u8 << (v - 1);
                let is_destroyed = (destroyed_mask & bit) != 0;
                let is_fp = (fp_mask & bit) != 0;
                assert!(is_destroyed ^ is_fp);
                if is_destroyed {
                    assert!(
                        validate_restore_destroyed_anchor(
                            u64::from(v),
                            u64::from(latest4),
                            u64::from(floor4),
                            true,
                            false,
                        )
                        .is_ok()
                    );
                } else {
                    assert!(
                        validate_restore_destroyed_anchor(
                            u64::from(v),
                            u64::from(latest4),
                            u64::from(floor4),
                            false,
                            true,
                        )
                        .is_err()
                    );
                }
                v += 1;
            }
        }

        kani::cover!(parity_ok);
        kani::cover!(!parity_ok && expected_controls_ok && period != anchor_period);
        kani::cover!(!header_ok && anchor_activated.checked_add(anchor_period).is_none());
        kani::cover!(!header_ok && anchor_min_rev_epoch == 0);
        kani::cover!(!header_ok && anchor_clock_floor < anchor_activated);
        kani::cover!(ceremony_floors_ok);
        kani::cover!(!ceremony_floors_ok && caller_rev_epoch < anchor_min_rev_epoch);
        kani::cover!(!ceremony_floors_ok && ceremony_now < anchor_clock_floor);
        kani::cover!(valid_partition && destroyed_mask != 0);
    }
}

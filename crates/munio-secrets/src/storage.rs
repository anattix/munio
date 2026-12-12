//! Per-object storage key wrapping, KEK rotation, ciphertext-preserving rewrap, revision-advancing
//! re-encryption, approved irreversible key destruction, and `mne3` escrow delegation.
//!
//! Storage encryption protects unprotected storage objects and adds defense-in-depth wrapping
//! around already-`mne3`-sealed protected envelopes. It **never** substitutes for
//! `mne3-x25519-mlkem768-hqc3-r20261012-01` end-to-end payload protection.

use std::collections::BTreeMap;

use munio_contracts::digest::Sha512Digest;
use munio_contracts::envelope_frame::write_lp;
use munio_contracts::ids::TenantId;
use munio_contracts::protection::{EncryptedEnvelopeRef, EscrowSecret, PayloadClass, Sealed};
use munio_crypto::digest::try_sha512;
use munio_crypto::registry::{
    AssuranceLabel, CryptoProfile, EnvelopeSuite, GovernanceTrustRootBinding,
    VerifiedProfileException, VerifiedProfileSelection,
};
use munio_custody::keyset::RecipientCustodyStore;
use munio_custody::mne::{AEAD_TAG_LEN, AeadCipher, EncryptedEnvelope};
use munio_custody::protection::{ProtectedEnvelopeBackend, seal_protected_payload};
use munio_custody::secret::SecretBytes;

use crate::error::SecretsError;
use crate::reference::{SecretMaterial, validate_secret_path};

const STORAGE_DEK_AAD_PREFIX: &[u8] = b"munio/secrets/storage-dek/01";
const STORAGE_OBJECT_AAD_PREFIX: &[u8] = b"munio/secrets/storage-obj/01";

/// Typed security controls enforced on every storage KEK ring.
///
/// Convergent encryption, key export, and plaintext key backup are unconditionally forbidden.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageEncryptionControls {
    /// Lowest KEK version permitted to decrypt existing objects (`>= 1`).
    pub min_decryption_version: u64,
    /// Lowest KEK version permitted to wrap new objects (`>= min_decryption_version`).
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
    /// or [`SecretsError::StorageCryptoFailure`] if exportable/plaintext-backup/version/rotation
    /// constraints are violated.
    pub const fn validate(self) -> Result<(), SecretsError> {
        if self.convergent_encryption {
            return Err(SecretsError::ConvergentEncryptionForbidden);
        }
        if self.exportable {
            return Err(SecretsError::StorageCryptoFailure(
                "storage KEKs must not be exportable",
            ));
        }
        if self.allow_plaintext_backup {
            return Err(SecretsError::StorageCryptoFailure(
                "plaintext backup of storage KEKs is forbidden",
            ));
        }
        if self.min_decryption_version == 0 {
            return Err(SecretsError::StorageCryptoFailure(
                "min_decryption_version must be >= 1",
            ));
        }
        if self.min_encryption_version < self.min_decryption_version {
            return Err(SecretsError::StorageCryptoFailure(
                "min_encryption_version must be >= min_decryption_version",
            ));
        }
        if self.auto_rotate_period_secs == 0 {
            return Err(SecretsError::StorageCryptoFailure(
                "auto_rotate_period_secs must be > 0",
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

/// Explicit approval attestation required before irreversibly destroying a retired KEK version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyDestructionApproval {
    /// Confirmed no live objects depend on this KEK version.
    pub dependency_inventory_verified: bool,
    /// Confirmed surviving backup restore posture after key destruction.
    pub backup_restore_verified: bool,
    /// Non-empty governance or change-approval identifier.
    pub approval_record_id: String,
}

impl KeyDestructionApproval {
    /// Validate that all prerequisites for irreversible KEK destruction are met.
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
        if self.approval_record_id.is_empty() {
            return Err(SecretsError::KeyRetirementUnapproved(
                "key destruction requires a non-empty approval_record_id",
            ));
        }
        Ok(())
    }
}

enum KekVersionEntry {
    Active(SecretBytes<32>),
    DecryptOnly(SecretBytes<32>),
    Destroyed,
}

impl KekVersionEntry {
    const fn state(&self) -> KeyLifecycleState {
        match self {
            Self::Active(_) => KeyLifecycleState::Active,
            Self::DecryptOnly(_) => KeyLifecycleState::DecryptOnly,
            Self::Destroyed => KeyLifecycleState::Destroyed,
        }
    }
}

/// Ciphertext envelope of a storage object encrypted with a per-object DEK wrapped under a KEK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedStorageObject {
    tenant_id: TenantId,
    key_name: String,
    object_id: String,
    payload_class: PayloadClass,
    object_revision: u64,
    kek_version: u64,
    dek_wrap_nonce: [u8; 12],
    wrapped_dek: Vec<u8>,
    dek_wrap_tag: [u8; AEAD_TAG_LEN],
    object_nonce: [u8; 12],
    ciphertext: Vec<u8>,
    object_tag: [u8; AEAD_TAG_LEN],
    protected_envelope_digest: Option<Sha512Digest>,
}

impl WrappedStorageObject {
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
}

/// Per-tenant, non-exportable storage KEK ring supporting rotation, `min_decryption_version`,
/// ciphertext-preserving DEK rewrap, revision-advancing re-encryption, and approved key
/// destruction.
pub struct StorageKekRing {
    tenant_id: TenantId,
    key_name: String,
    controls: StorageEncryptionControls,
    latest_version: u64,
    versions: BTreeMap<u64, KekVersionEntry>,
}

impl StorageKekRing {
    /// Initialize a storage KEK ring at version `1`.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::InvalidSecretRef`], [`SecretsError::ForbiddenCustodyDomain`],
    /// [`SecretsError::ConvergentEncryptionForbidden`], or [`SecretsError::StorageCryptoFailure`]
    /// if inputs or controls fail validation.
    pub fn new(
        tenant_id: TenantId,
        key_name: impl Into<String>,
        initial_key: SecretBytes<32>,
        controls: StorageEncryptionControls,
    ) -> Result<Self, SecretsError> {
        if tenant_id.is_nil() {
            return Err(SecretsError::InvalidSecretRef(
                "storage KEK tenant_id must not be nil",
            ));
        }
        let key_name = key_name.into();
        validate_secret_path(&key_name)?;
        controls.validate()?;
        if controls.min_decryption_version > 1 || controls.min_encryption_version > 1 {
            return Err(SecretsError::StorageCryptoFailure(
                "initial storage KEK ring starts at version 1",
            ));
        }
        let mut versions = BTreeMap::new();
        versions.insert(1, KekVersionEntry::Active(initial_key));
        Ok(Self {
            tenant_id,
            key_name,
            controls,
            latest_version: 1,
            versions,
        })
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

    /// Lifecycle state of `version`, if present in this ring.
    #[must_use]
    pub fn version_state(&self, version: u64) -> Option<KeyLifecycleState> {
        self.versions.get(&version).map(KekVersionEntry::state)
    }

    /// Rotate the ring to a new active KEK version, transitioning the previous active version to
    /// [`KeyLifecycleState::DecryptOnly`].
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::StorageCryptoFailure`] on version counter overflow.
    pub fn rotate(&mut self, next_key: SecretBytes<32>) -> Result<u64, SecretsError> {
        let next_version =
            self.latest_version
                .checked_add(1)
                .ok_or(SecretsError::StorageCryptoFailure(
                    "storage KEK version overflow",
                ))?;
        if let Some(KekVersionEntry::Active(key)) = self.versions.remove(&self.latest_version) {
            self.versions
                .insert(self.latest_version, KekVersionEntry::DecryptOnly(key));
        }
        self.versions
            .insert(next_version, KekVersionEntry::Active(next_key));
        self.latest_version = next_version;
        Ok(next_version)
    }

    /// Advance `min_decryption_version` monotonically (and bump `min_encryption_version` if needed).
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::KeyVersionUnavailable`] if `version` is out of bounds or decreases
    /// the existing minimum decryption version.
    pub fn set_min_decryption_version(&mut self, version: u64) -> Result<(), SecretsError> {
        if version < self.controls.min_decryption_version || version > self.latest_version {
            return Err(SecretsError::KeyVersionUnavailable(version));
        }
        self.controls.min_decryption_version = version;
        self.controls.min_encryption_version = self.controls.min_encryption_version.max(version);
        Ok(())
    }

    /// Irreversibly destroy a retired KEK version strictly below `min_decryption_version` once
    /// explicit dependency and restore approval is presented.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::KeyRetirementUnapproved`], [`SecretsError::KeyVersionUnavailable`],
    /// or [`SecretsError::KeyVersionDestroyed`].
    pub fn destroy_version(
        &mut self,
        version: u64,
        approval: &KeyDestructionApproval,
    ) -> Result<(), SecretsError> {
        approval.validate()?;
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
        let Some(entry) = self.versions.get_mut(&version) else {
            return Err(SecretsError::KeyVersionUnavailable(version));
        };
        if matches!(entry, KekVersionEntry::Destroyed) {
            return Err(SecretsError::KeyVersionDestroyed(version));
        }
        *entry = KekVersionEntry::Destroyed;
        Ok(())
    }

    /// Encrypt an [`PayloadClass::Unprotected`] storage object under a fresh per-object DEK and
    /// wrap that DEK under the active KEK version.
    ///
    /// Protected payload classes are unconditionally refused with
    /// [`SecretsError::ProtectedClassRequiresMne3`]; callers must seal them via `munio-custody`
    /// first and then call [`Self::wrap_protected_envelope`].
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::ProtectedClassRequiresMne3`] for any protected class, or
    /// [`SecretsError::StorageCryptoFailure`] / [`SecretsError::KeyVersionUnavailable`] on input
    /// or cryptographic failure.
    #[expect(
        clippy::too_many_arguments,
        reason = "Explicit nonces, per-object DEK, and payload class prevent implicit randomness or class confusion"
    )]
    pub fn wrap_unprotected_object(
        &self,
        aead: &dyn AeadCipher,
        object_id: &str,
        payload_class: PayloadClass,
        dek: &SecretBytes<32>,
        dek_wrap_nonce: [u8; 12],
        object_nonce: [u8; 12],
        plaintext: &[u8],
    ) -> Result<WrappedStorageObject, SecretsError> {
        if payload_class.is_protected() {
            return Err(SecretsError::ProtectedClassRequiresMne3);
        }
        self.seal_object_inner(
            aead,
            object_id,
            payload_class,
            1,
            dek,
            dek_wrap_nonce,
            object_nonce,
            plaintext,
            None,
        )
    }

    /// Apply defense-in-depth storage encryption around a payload that is **already** sealed under
    /// `mne3-x25519-mlkem768-hqc3-r20261012-01` and referenced by a validated
    /// [`EncryptedEnvelopeRef`] (which type-enforces `MNE3_SUITE_ID` and a protected
    /// [`PayloadClass`], for example from [`Sealed::envelope`]).
    ///
    /// Verifies tenant binding and the SHA-512 digest of `sealed_envelope_bytes` before wrapping.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::TenantMismatch`] if `envelope_ref` belongs to another tenant, or
    /// [`SecretsError::StorageCryptoFailure`] / [`SecretsError::KeyVersionUnavailable`] on digest
    /// mismatch, input, or cryptographic failure.
    #[expect(
        clippy::too_many_arguments,
        reason = "Explicit EncryptedEnvelopeRef and nonces preserve the mne3 custody boundary"
    )]
    pub fn wrap_protected_envelope(
        &self,
        aead: &dyn AeadCipher,
        object_id: &str,
        envelope_ref: &EncryptedEnvelopeRef,
        sealed_envelope_bytes: &[u8],
        dek: &SecretBytes<32>,
        dek_wrap_nonce: [u8; 12],
        object_nonce: [u8; 12],
    ) -> Result<WrappedStorageObject, SecretsError> {
        if envelope_ref.tenant_id() != &self.tenant_id {
            return Err(SecretsError::TenantMismatch);
        }
        let actual_digest = try_sha512(sealed_envelope_bytes)
            .map_err(|_| SecretsError::StorageCryptoFailure("failed to hash sealed envelope"))?;
        if &actual_digest != envelope_ref.envelope_digest() {
            return Err(SecretsError::StorageCryptoFailure(
                "sealed envelope bytes do not match envelope_ref SHA-512 digest",
            ));
        }
        self.seal_object_inner(
            aead,
            object_id,
            envelope_ref.payload_class(),
            1,
            dek,
            dek_wrap_nonce,
            object_nonce,
            sealed_envelope_bytes,
            Some(*envelope_ref.envelope_digest()),
        )
    }

    /// Unwrap the per-object DEK and decrypt a [`WrappedStorageObject`].
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::TenantMismatch`], [`SecretsError::KeyVersionUnavailable`],
    /// [`SecretsError::KeyVersionDestroyed`], or [`SecretsError::StorageCryptoFailure`].
    pub fn unwrap_object(
        &self,
        aead: &dyn AeadCipher,
        object: &WrappedStorageObject,
    ) -> Result<SecretMaterial, SecretsError> {
        self.verify_object_binding(object)?;
        let dek = self.unwrap_dek_only(aead, object)?;
        let obj_aad = encode_object_aad(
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
            .map_err(|_| SecretsError::StorageCryptoFailure("object AEAD open failed"))?;
        SecretMaterial::new(plaintext.as_slice().to_vec())
    }

    /// Rewrap an object's DEK under the latest active KEK version **without** modifying object
    /// ciphertext, object nonce, object tag, or `object_revision`.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::TenantMismatch`], [`SecretsError::KeyVersionUnavailable`],
    /// [`SecretsError::KeyVersionDestroyed`], or [`SecretsError::StorageCryptoFailure`].
    pub fn rewrap_dek(
        &self,
        aead: &dyn AeadCipher,
        object: &WrappedStorageObject,
        new_dek_wrap_nonce: [u8; 12],
    ) -> Result<WrappedStorageObject, SecretsError> {
        self.verify_object_binding(object)?;
        let dek = self.unwrap_dek_only(aead, object)?;
        let (active_version, active_kek) = self.active_encryption_key()?;
        let dek_aad = encode_dek_aad(
            &self.tenant_id,
            &self.key_name,
            active_version,
            &object.object_id,
            object.payload_class,
            object.protected_envelope_digest.as_ref(),
        )?;
        let (wrapped_dek, dek_wrap_tag) = aead
            .seal(active_kek, &new_dek_wrap_nonce, &dek_aad, dek.as_slice())
            .map_err(|_| SecretsError::StorageCryptoFailure("DEK rewrap AEAD seal failed"))?;
        Ok(WrappedStorageObject {
            tenant_id: object.tenant_id.clone(),
            key_name: object.key_name.clone(),
            object_id: object.object_id.clone(),
            payload_class: object.payload_class,
            object_revision: object.object_revision,
            kek_version: active_version,
            dek_wrap_nonce: new_dek_wrap_nonce,
            wrapped_dek,
            dek_wrap_tag,
            object_nonce: object.object_nonce,
            ciphertext: object.ciphertext.clone(),
            object_tag: object.object_tag,
            protected_envelope_digest: object.protected_envelope_digest,
        })
    }

    /// Re-encrypt an object under a fresh per-object DEK and latest KEK version, advancing
    /// `object_revision` by `1` and generating new ciphertext.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::TenantMismatch`], [`SecretsError::KeyVersionUnavailable`],
    /// [`SecretsError::KeyVersionDestroyed`], or [`SecretsError::StorageCryptoFailure`].
    pub fn reencrypt_object(
        &self,
        aead: &dyn AeadCipher,
        object: &WrappedStorageObject,
        new_dek: &SecretBytes<32>,
        new_dek_wrap_nonce: [u8; 12],
        new_object_nonce: [u8; 12],
    ) -> Result<WrappedStorageObject, SecretsError> {
        let plaintext = self.unwrap_object(aead, object)?;
        let next_revision =
            object
                .object_revision
                .checked_add(1)
                .ok_or(SecretsError::StorageCryptoFailure(
                    "object revision counter overflow",
                ))?;
        self.seal_object_inner(
            aead,
            &object.object_id,
            object.payload_class,
            next_revision,
            new_dek,
            new_dek_wrap_nonce,
            new_object_nonce,
            plaintext.expose_bytes(),
            object.protected_envelope_digest,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Internal storage sealing helper mirrors explicit nonces and revision inputs"
    )]
    fn seal_object_inner(
        &self,
        aead: &dyn AeadCipher,
        object_id: &str,
        payload_class: PayloadClass,
        object_revision: u64,
        dek: &SecretBytes<32>,
        dek_wrap_nonce: [u8; 12],
        object_nonce: [u8; 12],
        plaintext: &[u8],
        protected_envelope_digest: Option<Sha512Digest>,
    ) -> Result<WrappedStorageObject, SecretsError> {
        if object_id.is_empty() {
            return Err(SecretsError::StorageCryptoFailure(
                "storage object_id must not be empty",
            ));
        }
        if plaintext.is_empty() {
            return Err(SecretsError::StorageCryptoFailure(
                "storage object plaintext must not be empty",
            ));
        }
        let (kek_version, kek) = self.active_encryption_key()?;
        let dek_aad = encode_dek_aad(
            &self.tenant_id,
            &self.key_name,
            kek_version,
            object_id,
            payload_class,
            protected_envelope_digest.as_ref(),
        )?;
        let (wrapped_dek, dek_wrap_tag) = aead
            .seal(kek, &dek_wrap_nonce, &dek_aad, dek.as_slice())
            .map_err(|_| SecretsError::StorageCryptoFailure("DEK wrap AEAD seal failed"))?;
        let obj_aad = encode_object_aad(
            &self.tenant_id,
            &self.key_name,
            object_id,
            payload_class,
            object_revision,
            protected_envelope_digest.as_ref(),
        )?;
        let (ciphertext, object_tag) = aead
            .seal(dek, &object_nonce, &obj_aad, plaintext)
            .map_err(|_| SecretsError::StorageCryptoFailure("object AEAD seal failed"))?;
        Ok(WrappedStorageObject {
            tenant_id: self.tenant_id.clone(),
            key_name: self.key_name.clone(),
            object_id: String::from(object_id),
            payload_class,
            object_revision,
            kek_version,
            dek_wrap_nonce,
            wrapped_dek,
            dek_wrap_tag,
            object_nonce,
            ciphertext,
            object_tag,
            protected_envelope_digest,
        })
    }

    fn verify_object_binding(&self, object: &WrappedStorageObject) -> Result<(), SecretsError> {
        if object.tenant_id != self.tenant_id {
            return Err(SecretsError::TenantMismatch);
        }
        if object.key_name != self.key_name {
            return Err(SecretsError::StorageCryptoFailure(
                "wrapped object belongs to a different KEK ring",
            ));
        }
        Ok(())
    }

    fn active_encryption_key(&self) -> Result<(u64, &SecretBytes<32>), SecretsError> {
        if self.latest_version < self.controls.min_encryption_version {
            return Err(SecretsError::KeyVersionUnavailable(self.latest_version));
        }
        let Some(KekVersionEntry::Active(key)) = self.versions.get(&self.latest_version) else {
            return Err(SecretsError::KeyVersionUnavailable(self.latest_version));
        };
        Ok((self.latest_version, key))
    }

    fn decryption_key(&self, version: u64) -> Result<&SecretBytes<32>, SecretsError> {
        match self.versions.get(&version) {
            Some(KekVersionEntry::Destroyed) => Err(SecretsError::KeyVersionDestroyed(version)),
            Some(KekVersionEntry::Active(key) | KekVersionEntry::DecryptOnly(key)) => {
                if version < self.controls.min_decryption_version {
                    return Err(SecretsError::KeyVersionUnavailable(version));
                }
                Ok(key)
            }
            None => Err(SecretsError::KeyVersionUnavailable(version)),
        }
    }

    fn unwrap_dek_only(
        &self,
        aead: &dyn AeadCipher,
        object: &WrappedStorageObject,
    ) -> Result<SecretBytes<32>, SecretsError> {
        let kek = self.decryption_key(object.kek_version)?;
        let dek_aad = encode_dek_aad(
            &self.tenant_id,
            &self.key_name,
            object.kek_version,
            &object.object_id,
            object.payload_class,
            object.protected_envelope_digest.as_ref(),
        )?;
        let raw_dek = aead
            .open(
                kek,
                &object.dek_wrap_nonce,
                &dek_aad,
                &object.wrapped_dek,
                &object.dek_wrap_tag,
            )
            .map_err(|_| SecretsError::StorageCryptoFailure("DEK unwrap AEAD open failed"))?;
        let dek_array: [u8; 32] = raw_dek
            .as_slice()
            .try_into()
            .map_err(|_| SecretsError::StorageCryptoFailure("unwrapped DEK length mismatch"))?;
        Ok(SecretBytes::from_array(dek_array))
    }
}

fn encode_dek_aad(
    tenant_id: &TenantId,
    key_name: &str,
    kek_version: u64,
    object_id: &str,
    payload_class: PayloadClass,
    protected_digest: Option<&Sha512Digest>,
) -> Result<Vec<u8>, SecretsError> {
    let err = || SecretsError::StorageCryptoFailure("failed to encode DEK AAD");
    let mut out = Vec::new();
    write_lp(&mut out, STORAGE_DEK_AAD_PREFIX).map_err(|_| err())?;
    write_lp(&mut out, tenant_id.as_str().as_bytes()).map_err(|_| err())?;
    write_lp(&mut out, key_name.as_bytes()).map_err(|_| err())?;
    out.extend_from_slice(&kek_version.to_be_bytes());
    write_lp(&mut out, object_id.as_bytes()).map_err(|_| err())?;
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
    tenant_id: &TenantId,
    key_name: &str,
    object_id: &str,
    payload_class: PayloadClass,
    object_revision: u64,
    protected_digest: Option<&Sha512Digest>,
) -> Result<Vec<u8>, SecretsError> {
    let err = || SecretsError::StorageCryptoFailure("failed to encode object AAD");
    let mut out = Vec::new();
    write_lp(&mut out, STORAGE_OBJECT_AAD_PREFIX).map_err(|_| err())?;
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

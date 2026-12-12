//! Tenant-scoped recipient key-set custody storage and validation.
//!
//! Enforces strict tenant isolation, recipient key-set identifier admission, exact suite component
//! ordering, and non-empty public encapsulation keys before any envelope sealing operation.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use munio_contracts::envelope_frame::check_component_order;
use munio_contracts::ids::TenantId;
use munio_contracts::protection::MAX_RECIPIENT_KEYSET_ID_LEN;
use munio_crypto::registry::EnvelopeSuite;

use crate::mne::{RecipientPublicComponent, expected_public_key_len};

/// Error returned when validating, registering, or resolving a [`RecipientKeySet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CustodyKeysetError {
    /// Recipient key-set identifier is empty.
    EmptyKeysetId,
    /// Recipient key-set identifier exceeds `MAX_RECIPIENT_KEYSET_ID_LEN` or uses disallowed syntax.
    InvalidKeysetId,
    /// Key-set component algorithms do not match the declared [`EnvelopeSuite`] in exact order.
    ComponentMismatch,
    /// One or more component public keys are empty.
    EmptyPublicKey,
    /// A component public key does not match the exact standardized byte length for its algorithm.
    InvalidPublicKeyLength,
    /// No key-set exists for `(tenant_id, keyset_id)`.
    NotFound,
    /// A key-set with `(tenant_id, keyset_id)` is already registered.
    AlreadyExists,
    /// Requested key-set belongs to a different tenant or different envelope suite.
    BindingMismatch,
    /// Key-set rotation attempted without a strictly increasing `keyset_epoch`.
    NonMonotonicEpoch,
}

impl fmt::Display for CustodyKeysetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyKeysetId => f.write_str("recipient key-set identifier is empty"),
            Self::InvalidKeysetId => f.write_str("recipient key-set identifier is invalid"),
            Self::ComponentMismatch => {
                f.write_str("recipient key-set components do not match envelope suite order")
            }
            Self::EmptyPublicKey => f.write_str("recipient key-set contains an empty public key"),
            Self::InvalidPublicKeyLength => {
                f.write_str("recipient key-set contains a public key with an invalid length")
            }
            Self::NotFound => f.write_str("recipient key-set not found"),
            Self::AlreadyExists => f.write_str("recipient key-set already registered"),
            Self::BindingMismatch => {
                f.write_str("recipient key-set tenant or suite binding mismatch")
            }
            Self::NonMonotonicEpoch => {
                f.write_str("recipient key-set rotation requires a strictly increasing epoch")
            }
        }
    }
}

impl core::error::Error for CustodyKeysetError {}

fn validate_keyset_id(raw: &str) -> Result<(), CustodyKeysetError> {
    if raw.is_empty() {
        return Err(CustodyKeysetError::EmptyKeysetId);
    }
    let bytes = raw.as_bytes();
    if bytes.len() > MAX_RECIPIENT_KEYSET_ID_LEN
        || !bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'/'))
        || !raw
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
    {
        return Err(CustodyKeysetError::InvalidKeysetId);
    }
    Ok(())
}

/// Validated recipient public key-set bound to one tenant, one logical identifier, one key-set
/// epoch, and one registered [`EnvelopeSuite`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientKeySet {
    tenant_id: TenantId,
    keyset_id: String,
    keyset_epoch: u64,
    suite: EnvelopeSuite,
    components: Vec<RecipientPublicComponent>,
}

impl RecipientKeySet {
    /// Construct and validate a [`RecipientKeySet`].
    ///
    /// # Errors
    ///
    /// Returns [`CustodyKeysetError`] if `keyset_id` is empty or invalid, if `components` do not
    /// match `suite.component_algorithms()` in exact order, or if any component key is empty.
    pub fn new(
        tenant_id: TenantId,
        keyset_id: String,
        keyset_epoch: u64,
        suite: EnvelopeSuite,
        components: Vec<RecipientPublicComponent>,
    ) -> Result<Self, CustodyKeysetError> {
        validate_keyset_id(&keyset_id)?;
        let observed: Vec<&str> = components.iter().map(|c| c.algorithm.as_str()).collect();
        check_component_order(suite.component_algorithms(), &observed)
            .map_err(|_| CustodyKeysetError::ComponentMismatch)?;
        for component in &components {
            if component.public_key.is_empty() {
                return Err(CustodyKeysetError::EmptyPublicKey);
            }
            if expected_public_key_len(&component.algorithm)
                .is_some_and(|expected| component.public_key.len() != expected)
            {
                return Err(CustodyKeysetError::InvalidPublicKeyLength);
            }
        }
        Ok(Self {
            tenant_id,
            keyset_id,
            keyset_epoch,
            suite,
            components,
        })
    }

    /// Owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Logical recipient key-set identifier.
    #[must_use]
    pub fn keyset_id(&self) -> &str {
        &self.keyset_id
    }

    /// Monotonic key-set epoch.
    #[must_use]
    pub const fn keyset_epoch(&self) -> u64 {
        self.keyset_epoch
    }

    /// Bound application-envelope suite.
    #[must_use]
    pub const fn suite(&self) -> EnvelopeSuite {
        self.suite
    }

    /// Ordered public KEM encapsulation components.
    #[must_use]
    pub fn components(&self) -> &[RecipientPublicComponent] {
        &self.components
    }
}

/// Custody store interface for resolving tenant-scoped recipient public key-sets across active and
/// retained historical epochs.
pub trait RecipientCustodyStore {
    /// Resolve the active (latest rotated) [`RecipientKeySet`] for `(tenant_id, keyset_id)` and
    /// verify it is bound to `expected_suite`.
    ///
    /// # Errors
    ///
    /// Returns [`CustodyKeysetError::NotFound`] if absent or [`CustodyKeysetError::BindingMismatch`]
    /// if the stored key-set has a different suite or tenant binding.
    fn resolve_current(
        &self,
        tenant_id: &TenantId,
        keyset_id: &str,
        expected_suite: EnvelopeSuite,
    ) -> Result<&RecipientKeySet, CustodyKeysetError>;

    /// Resolve a specific historical or active [`RecipientKeySet`] for
    /// `(tenant_id, keyset_id, keyset_epoch)` and verify it is bound to `expected_suite`.
    ///
    /// # Errors
    ///
    /// Returns [`CustodyKeysetError::NotFound`] if that exact epoch is absent or
    /// [`CustodyKeysetError::BindingMismatch`] if the stored key-set has a different tenant,
    /// suite, or epoch binding.
    fn resolve_epoch(
        &self,
        tenant_id: &TenantId,
        keyset_id: &str,
        keyset_epoch: u64,
        expected_suite: EnvelopeSuite,
    ) -> Result<&RecipientKeySet, CustodyKeysetError>;
}

/// In-memory tenant-scoped recipient key-set custody store retaining all historical epochs across
/// monotonic rotations so previously sealed envelopes remain decryptable after key rotation.
#[derive(Debug, Default)]
pub struct InMemoryCustodyStore {
    current_epochs: BTreeMap<(String, String), u64>,
    versions: BTreeMap<(String, String, u64), RecipientKeySet>,
}

impl InMemoryCustodyStore {
    /// Create an empty in-memory recipient key-set store.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            current_epochs: BTreeMap::new(),
            versions: BTreeMap::new(),
        }
    }

    /// Insert an initial validated [`RecipientKeySet`], refusing overwrites of an existing
    /// `(tenant_id, keyset_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`CustodyKeysetError::AlreadyExists`] if `(tenant_id, keyset_id)` is already present.
    pub fn insert(&mut self, keyset: RecipientKeySet) -> Result<(), CustodyKeysetError> {
        let tenant = String::from(keyset.tenant_id().as_str());
        let id = String::from(keyset.keyset_id());
        let epoch = keyset.keyset_epoch();
        let logical_key = (tenant.clone(), id.clone());
        if self.current_epochs.contains_key(&logical_key) {
            return Err(CustodyKeysetError::AlreadyExists);
        }
        self.current_epochs.insert(logical_key, epoch);
        self.versions.insert((tenant, id, epoch), keyset);
        Ok(())
    }

    /// Rotate an existing `(tenant_id, keyset_id)` entry to a strictly higher `keyset_epoch` while
    /// retaining every prior epoch for historical envelope unsealing.
    ///
    /// Preserves tenant and suite binding: rotating an unknown key-set fails with
    /// [`CustodyKeysetError::NotFound`], changing the bound envelope suite fails with
    /// [`CustodyKeysetError::BindingMismatch`], and reusing or lowering `keyset_epoch` fails with
    /// [`CustodyKeysetError::NonMonotonicEpoch`].
    ///
    /// # Errors
    ///
    /// Returns [`CustodyKeysetError`] on any missing entry, suite mismatch, or non-monotonic epoch.
    pub fn rotate(&mut self, keyset: RecipientKeySet) -> Result<(), CustodyKeysetError> {
        let tenant = String::from(keyset.tenant_id().as_str());
        let id = String::from(keyset.keyset_id());
        let logical_key = (tenant.clone(), id.clone());
        let current_epoch = *self
            .current_epochs
            .get(&logical_key)
            .ok_or(CustodyKeysetError::NotFound)?;
        let existing = self
            .versions
            .get(&(tenant.clone(), id.clone(), current_epoch))
            .ok_or(CustodyKeysetError::NotFound)?;
        if existing.tenant_id() != keyset.tenant_id() || existing.suite() != keyset.suite() {
            return Err(CustodyKeysetError::BindingMismatch);
        }
        let next_epoch = keyset.keyset_epoch();
        if next_epoch <= current_epoch {
            return Err(CustodyKeysetError::NonMonotonicEpoch);
        }
        self.versions.insert((tenant, id, next_epoch), keyset);
        self.current_epochs.insert(logical_key, next_epoch);
        Ok(())
    }
}

impl RecipientCustodyStore for InMemoryCustodyStore {
    fn resolve_current(
        &self,
        tenant_id: &TenantId,
        keyset_id: &str,
        expected_suite: EnvelopeSuite,
    ) -> Result<&RecipientKeySet, CustodyKeysetError> {
        let logical_key = (String::from(tenant_id.as_str()), String::from(keyset_id));
        let current_epoch = *self
            .current_epochs
            .get(&logical_key)
            .ok_or(CustodyKeysetError::NotFound)?;
        self.resolve_epoch(tenant_id, keyset_id, current_epoch, expected_suite)
    }

    fn resolve_epoch(
        &self,
        tenant_id: &TenantId,
        keyset_id: &str,
        keyset_epoch: u64,
        expected_suite: EnvelopeSuite,
    ) -> Result<&RecipientKeySet, CustodyKeysetError> {
        let version_key = (
            String::from(tenant_id.as_str()),
            String::from(keyset_id),
            keyset_epoch,
        );
        let entry = self
            .versions
            .get(&version_key)
            .ok_or(CustodyKeysetError::NotFound)?;
        if entry.tenant_id() != tenant_id
            || entry.suite() != expected_suite
            || entry.keyset_epoch() != keyset_epoch
        {
            return Err(CustodyKeysetError::BindingMismatch);
        }
        Ok(entry)
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::vec;

    use munio_contracts::ids::TenantIdError;

    use super::*;

    use crate::mne::{
        ML_KEM_768_ENCAPSULATION_KEY_LEN, ML_KEM_1024_ENCAPSULATION_KEY_LEN, X25519_PUBLIC_KEY_LEN,
    };

    fn sample_mne3_components() -> Vec<RecipientPublicComponent> {
        vec![
            RecipientPublicComponent {
                algorithm: String::from("x25519"),
                public_key: vec![0x11; X25519_PUBLIC_KEY_LEN],
            },
            RecipientPublicComponent {
                algorithm: String::from("ml-kem-768"),
                public_key: vec![0x22; ML_KEM_768_ENCAPSULATION_KEY_LEN],
            },
            RecipientPublicComponent {
                algorithm: String::from("hqc-3-r20261012"),
                public_key: vec![0x33; 32],
            },
        ]
    }

    #[test]
    fn keyset_validation_and_tenant_isolated_store_lookup() -> Result<(), TenantIdError> {
        let tenant_a = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let tenant_b = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ac")?;

        assert_eq!(
            RecipientKeySet::new(
                tenant_a.clone(),
                String::new(),
                1,
                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                sample_mne3_components(),
            ),
            Err(CustodyKeysetError::EmptyKeysetId)
        );
        for bad_id in ["ks bad", "/ks", "ks/", "a/../b", "a/./b", "ks@1"] {
            assert_eq!(
                RecipientKeySet::new(
                    tenant_a.clone(),
                    String::from(bad_id),
                    1,
                    EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                    sample_mne3_components(),
                ),
                Err(CustodyKeysetError::InvalidKeysetId)
            );
        }

        // Exact length boundary: 128 accepted, 129 and 130 rejected.
        let exact_max_id = "k".repeat(MAX_RECIPIENT_KEYSET_ID_LEN);
        assert!(
            RecipientKeySet::new(
                tenant_a.clone(),
                exact_max_id,
                1,
                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                sample_mne3_components(),
            )
            .is_ok()
        );
        for over_len in [
            MAX_RECIPIENT_KEYSET_ID_LEN + 1,
            MAX_RECIPIENT_KEYSET_ID_LEN + 2,
        ] {
            assert_eq!(
                RecipientKeySet::new(
                    tenant_a.clone(),
                    "k".repeat(over_len),
                    1,
                    EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                    sample_mne3_components(),
                ),
                Err(CustodyKeysetError::InvalidKeysetId)
            );
        }

        // Reordered components rejected.
        let mut wrong_order = sample_mne3_components();
        wrong_order.swap(0, 1);
        assert_eq!(
            RecipientKeySet::new(
                tenant_a.clone(),
                String::from("ks-1"),
                1,
                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                wrong_order,
            ),
            Err(CustodyKeysetError::ComponentMismatch)
        );

        // Empty public key rejected.
        let mut empty_pk = sample_mne3_components();
        empty_pk[2].public_key.clear();
        assert_eq!(
            RecipientKeySet::new(
                tenant_a.clone(),
                String::from("ks-1"),
                1,
                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                empty_pk,
            ),
            Err(CustodyKeysetError::EmptyPublicKey)
        );

        // Wrong standardized public key lengths rejected (X25519, ML-KEM-768, ML-KEM-1024).
        let mut short_x25519 = sample_mne3_components();
        short_x25519[0].public_key = vec![0x11; X25519_PUBLIC_KEY_LEN - 1];
        assert_eq!(
            RecipientKeySet::new(
                tenant_a.clone(),
                String::from("ks-1"),
                1,
                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                short_x25519,
            ),
            Err(CustodyKeysetError::InvalidPublicKeyLength)
        );

        let mut short_mlkem768 = sample_mne3_components();
        short_mlkem768[1].public_key = vec![0x22; ML_KEM_768_ENCAPSULATION_KEY_LEN - 1];
        assert_eq!(
            RecipientKeySet::new(
                tenant_a.clone(),
                String::from("ks-1"),
                1,
                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                short_mlkem768,
            ),
            Err(CustodyKeysetError::InvalidPublicKeyLength)
        );

        assert_eq!(
            RecipientKeySet::new(
                tenant_a.clone(),
                String::from("ks-cnsa"),
                1,
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                vec![RecipientPublicComponent {
                    algorithm: String::from("ml-kem-1024"),
                    public_key: vec![0x44; ML_KEM_1024_ENCAPSULATION_KEY_LEN - 1],
                }],
            ),
            Err(CustodyKeysetError::InvalidPublicKeyLength)
        );
        assert!(
            RecipientKeySet::new(
                tenant_a.clone(),
                String::from("ks-cnsa"),
                1,
                EnvelopeSuite::Cnsa2MlKem1024Aes256Gcm,
                vec![RecipientPublicComponent {
                    algorithm: String::from("ml-kem-1024"),
                    public_key: vec![0x44; ML_KEM_1024_ENCAPSULATION_KEY_LEN],
                }],
            )
            .is_ok()
        );

        let ks = RecipientKeySet::new(
            tenant_a.clone(),
            String::from("ks:prod/custody-1"),
            7,
            EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            sample_mne3_components(),
        );
        assert!(ks.is_ok());
        if let Ok(keyset) = ks {
            assert_eq!(keyset.tenant_id(), &tenant_a);
            assert_eq!(keyset.keyset_id(), "ks:prod/custody-1");
            assert_eq!(keyset.keyset_epoch(), 7);
            assert_eq!(keyset.suite(), EnvelopeSuite::Mne3X25519MlKem768Hqc3);
            assert_eq!(keyset.components().len(), 3);

            let mut store = InMemoryCustodyStore::new();
            assert_eq!(store.insert(keyset.clone()), Ok(()));
            assert_eq!(store.insert(keyset), Err(CustodyKeysetError::AlreadyExists));

            // Matching tenant + suite resolves.
            let found = store.resolve_current(
                &tenant_a,
                "ks:prod/custody-1",
                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            );
            assert_eq!(found.map(RecipientKeySet::keyset_epoch), Ok(7));
            let found_epoch = store.resolve_epoch(
                &tenant_a,
                "ks:prod/custody-1",
                7,
                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
            );
            assert_eq!(found_epoch.map(RecipientKeySet::keyset_epoch), Ok(7));

            // Different tenant cannot resolve tenant A's key-set (current or historical epoch).
            assert_eq!(
                store.resolve_current(
                    &tenant_b,
                    "ks:prod/custody-1",
                    EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                ),
                Err(CustodyKeysetError::NotFound)
            );
            assert_eq!(
                store.resolve_epoch(
                    &tenant_b,
                    "ks:prod/custody-1",
                    7,
                    EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                ),
                Err(CustodyKeysetError::NotFound)
            );

            // Wrong suite binding fails closed.
            assert_eq!(
                store.resolve_current(
                    &tenant_a,
                    "ks:prod/custody-1",
                    EnvelopeSuite::Mne2X25519MlKem768,
                ),
                Err(CustodyKeysetError::BindingMismatch)
            );
            assert_eq!(
                store.resolve_epoch(
                    &tenant_a,
                    "ks:prod/custody-1",
                    7,
                    EnvelopeSuite::Mne2X25519MlKem768,
                ),
                Err(CustodyKeysetError::BindingMismatch)
            );

            // Monotonic epoch rotation: missing keyset, equal/lower epoch, and suite change fail;
            // strictly higher epochs succeed while retaining every historical epoch's key material.
            if let Ok(unknown) = RecipientKeySet::new(
                tenant_b.clone(),
                String::from("ks:prod/custody-1"),
                8,
                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                sample_mne3_components(),
            ) {
                assert_eq!(store.rotate(unknown), Err(CustodyKeysetError::NotFound));
            }
            if let Ok(same_epoch) = RecipientKeySet::new(
                tenant_a.clone(),
                String::from("ks:prod/custody-1"),
                7,
                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                sample_mne3_components(),
            ) {
                assert_eq!(
                    store.rotate(same_epoch),
                    Err(CustodyKeysetError::NonMonotonicEpoch)
                );
            }
            if let Ok(lower_epoch) = RecipientKeySet::new(
                tenant_a.clone(),
                String::from("ks:prod/custody-1"),
                6,
                EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                sample_mne3_components(),
            ) {
                assert_eq!(
                    store.rotate(lower_epoch),
                    Err(CustodyKeysetError::NonMonotonicEpoch)
                );
            }
            if let Ok(wrong_suite) = RecipientKeySet::new(
                tenant_a.clone(),
                String::from("ks:prod/custody-1"),
                8,
                EnvelopeSuite::Mne2X25519MlKem768,
                vec![
                    RecipientPublicComponent {
                        algorithm: String::from("x25519"),
                        public_key: vec![0x11; X25519_PUBLIC_KEY_LEN],
                    },
                    RecipientPublicComponent {
                        algorithm: String::from("ml-kem-768"),
                        public_key: vec![0x22; ML_KEM_768_ENCAPSULATION_KEY_LEN],
                    },
                ],
            ) {
                assert_eq!(
                    store.rotate(wrong_suite),
                    Err(CustodyKeysetError::BindingMismatch)
                );
            }
            let mut epoch8_components = sample_mne3_components();
            epoch8_components[0].public_key = vec![0x88; X25519_PUBLIC_KEY_LEN];
            let mut epoch9_components = sample_mne3_components();
            epoch9_components[0].public_key = vec![0x99; X25519_PUBLIC_KEY_LEN];
            if let (Ok(epoch8), Ok(epoch9)) = (
                RecipientKeySet::new(
                    tenant_a.clone(),
                    String::from("ks:prod/custody-1"),
                    8,
                    EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                    epoch8_components,
                ),
                RecipientKeySet::new(
                    tenant_a.clone(),
                    String::from("ks:prod/custody-1"),
                    9,
                    EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                    epoch9_components,
                ),
            ) {
                assert_eq!(store.rotate(epoch8), Ok(()));
                assert_eq!(store.rotate(epoch9), Ok(()));
                let current = store.resolve_current(
                    &tenant_a,
                    "ks:prod/custody-1",
                    EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                );
                assert_eq!(current.map(RecipientKeySet::keyset_epoch), Ok(9));
                assert_eq!(current.map(|ks| ks.components()[0].public_key[0]), Ok(0x99));

                // Every historical epoch remains resolvable with its exact original key material.
                for (epoch, marker) in [(7, 0x11u8), (8, 0x88u8), (9, 0x99u8)] {
                    let resolved = store.resolve_epoch(
                        &tenant_a,
                        "ks:prod/custody-1",
                        epoch,
                        EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                    );
                    assert_eq!(resolved.map(RecipientKeySet::keyset_epoch), Ok(epoch));
                    assert_eq!(
                        resolved.map(|ks| ks.components()[0].public_key[0]),
                        Ok(marker)
                    );
                }

                // Missing epoch fails closed with NotFound.
                assert_eq!(
                    store.resolve_epoch(
                        &tenant_a,
                        "ks:prod/custody-1",
                        10,
                        EnvelopeSuite::Mne3X25519MlKem768Hqc3,
                    ),
                    Err(CustodyKeysetError::NotFound)
                );
            }
        }

        for err in [
            CustodyKeysetError::EmptyKeysetId,
            CustodyKeysetError::InvalidKeysetId,
            CustodyKeysetError::ComponentMismatch,
            CustodyKeysetError::EmptyPublicKey,
            CustodyKeysetError::InvalidPublicKeyLength,
            CustodyKeysetError::NotFound,
            CustodyKeysetError::AlreadyExists,
            CustodyKeysetError::BindingMismatch,
            CustodyKeysetError::NonMonotonicEpoch,
        ] {
            assert!(!format!("{err}").is_empty());
            let dyn_err: &dyn core::error::Error = &err;
            assert!(dyn_err.source().is_none());
        }
        Ok(())
    }
}

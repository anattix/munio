//! Closed protected-payload classes and typed clear/sealed carriers.
//!
//! Six payload classes are protected end to end with `mne3-x25519-mlkem768-hqc3-r20261012-01`
//! to the named recipient key-set. `munio-contracts` defines only the closed class register
//! and typed carriers with zero cryptographic implementation.

use alloc::string::String;
use core::fmt;
use core::marker::PhantomData;

use crate::digest::Sha512Digest;
use crate::ids::TenantId;

/// Normative suite identifier required for all six protected payload classes.
pub const MNE3_SUITE_ID: &str = "mne3-x25519-mlkem768-hqc3-r20261012-01";

/// Closed register of payload protection classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PayloadClass {
    /// Escrowed secret material.
    EscrowSecret,
    /// Sealed resource value inside a desired-state definition or plan.
    SealedResourceValue,
    /// Offline bundle stored at rest.
    BundleAtRest,
    /// Control-plane or self-mode backup payload.
    Backup,
    /// Evidence record carrying personally identifiable information.
    EvidenceWithPii,
    /// Execution plan referencing one or more sealed payloads.
    PlanWithSealedRefs,
    /// Non-protected payload permitted in clear carriers.
    Unprotected,
}

impl PayloadClass {
    /// Canonical wire string for this payload class.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EscrowSecret => "escrow-secret",
            Self::SealedResourceValue => "sealed-resource-value",
            Self::BundleAtRest => "bundle-at-rest",
            Self::Backup => "backup",
            Self::EvidenceWithPii => "evidence-with-PII",
            Self::PlanWithSealedRefs => "plan-with-sealed-refs",
            Self::Unprotected => "unprotected",
        }
    }

    /// Returns `true` for the six protected payload classes and `false` only for `Unprotected`.
    #[must_use]
    pub const fn is_protected(self) -> bool {
        !matches!(self, Self::Unprotected)
    }

    /// Parse a canonical wire string into a [`PayloadClass`].
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "escrow-secret" => Some(Self::EscrowSecret),
            "sealed-resource-value" => Some(Self::SealedResourceValue),
            "bundle-at-rest" => Some(Self::BundleAtRest),
            "backup" => Some(Self::Backup),
            "evidence-with-PII" => Some(Self::EvidenceWithPii),
            "plan-with-sealed-refs" => Some(Self::PlanWithSealedRefs),
            "unprotected" => Some(Self::Unprotected),
            _ => None,
        }
    }
}

/// Carrier mode derived strictly from [`PayloadClass`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PayloadMode {
    /// Clear carrier permitted only for [`PayloadClass::Unprotected`].
    Clear,
    /// Sealed carrier mandatory for all six protected payload classes.
    Sealed,
}

impl PayloadMode {
    /// Canonical wire string for this payload mode.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Clear => "clear",
            Self::Sealed => "sealed",
        }
    }
}

/// Required cryptographic envelope suite derived from [`PayloadClass`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RequiredSuite {
    /// No mandatory application-envelope suite.
    None,
    /// Three-family hybrid KEM envelope `mne3-x25519-mlkem768-hqc3-r20261012-01`.
    Mne3,
}

impl RequiredSuite {
    /// Canonical suite identifier when a suite is required.
    #[must_use]
    pub const fn suite_id(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Mne3 => Some(MNE3_SUITE_ID),
        }
    }
}

/// Error returned when validating an [`EncryptedEnvelopeRef`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectionError {
    /// Suite identifier is not [`MNE3_SUITE_ID`].
    InvalidSuite,
    /// Recipient key-set identifier is empty.
    EmptyRecipientKeyset,
}

impl fmt::Display for ProtectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSuite => f.write_str("protected payload requires suite mne3"),
            Self::EmptyRecipientKeyset => f.write_str("recipient key-set identifier is empty"),
        }
    }
}

/// Validated reference to an `mne3`-sealed encrypted envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedEnvelopeRef {
    suite_id: String,
    tenant_id: TenantId,
    recipient_keyset_id: String,
    envelope_digest: Sha512Digest,
}

impl EncryptedEnvelopeRef {
    /// Construct a validated reference bound to [`MNE3_SUITE_ID`].
    ///
    /// # Errors
    ///
    /// Returns [`ProtectionError::InvalidSuite`] if `suite_id != MNE3_SUITE_ID` or
    /// [`ProtectionError::EmptyRecipientKeyset`] if `recipient_keyset_id` is empty.
    pub fn new(
        suite_id: &str,
        tenant_id: TenantId,
        recipient_keyset_id: String,
        envelope_digest: Sha512Digest,
    ) -> Result<Self, ProtectionError> {
        if suite_id != MNE3_SUITE_ID {
            return Err(ProtectionError::InvalidSuite);
        }
        if recipient_keyset_id.is_empty() {
            return Err(ProtectionError::EmptyRecipientKeyset);
        }
        Ok(Self {
            suite_id: String::from(suite_id),
            tenant_id,
            recipient_keyset_id,
            envelope_digest,
        })
    }

    /// Suite identifier (`MNE3_SUITE_ID`).
    #[must_use]
    pub fn suite_id(&self) -> &str {
        &self.suite_id
    }

    /// Owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Named recipient key-set identifier.
    #[must_use]
    pub fn recipient_keyset_id(&self) -> &str {
        &self.recipient_keyset_id
    }

    /// Canonical SHA-512 digest of the sealed envelope bytes.
    #[must_use]
    pub const fn envelope_digest(&self) -> &Sha512Digest {
        &self.envelope_digest
    }
}

/// Marker trait for the six protected payload classes.
pub trait ProtectedClass {
    /// Corresponding [`PayloadClass`] variant.
    const CLASS: PayloadClass;
}

/// Marker type for [`PayloadClass::EscrowSecret`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EscrowSecret;
impl ProtectedClass for EscrowSecret {
    const CLASS: PayloadClass = PayloadClass::EscrowSecret;
}

/// Marker type for [`PayloadClass::SealedResourceValue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealedResourceValue;
impl ProtectedClass for SealedResourceValue {
    const CLASS: PayloadClass = PayloadClass::SealedResourceValue;
}

/// Marker type for [`PayloadClass::BundleAtRest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BundleAtRest;
impl ProtectedClass for BundleAtRest {
    const CLASS: PayloadClass = PayloadClass::BundleAtRest;
}

/// Marker type for [`PayloadClass::Backup`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backup;
impl ProtectedClass for Backup {
    const CLASS: PayloadClass = PayloadClass::Backup;
}

/// Marker type for [`PayloadClass::EvidenceWithPii`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvidenceWithPii;
impl ProtectedClass for EvidenceWithPii {
    const CLASS: PayloadClass = PayloadClass::EvidenceWithPii;
}

/// Marker type for [`PayloadClass::PlanWithSealedRefs`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanWithSealedRefs;
impl ProtectedClass for PlanWithSealedRefs {
    const CLASS: PayloadClass = PayloadClass::PlanWithSealedRefs;
}

/// Marker trait for payloads explicitly permitted in [`Clear<T>`] carriers.
pub trait Unprotected {}

/// Typed sealed carrier wrapping a validated [`EncryptedEnvelopeRef`] for protected class `C`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed<C: ProtectedClass> {
    envelope: EncryptedEnvelopeRef,
    _class: PhantomData<C>,
}

impl<C: ProtectedClass> Sealed<C> {
    /// Construct a typed sealed carrier from a validated `mne3` envelope reference.
    ///
    /// Callers in custody crates are the sole sealing gate permitted to invoke this constructor.
    #[must_use]
    pub const fn new_unchecked(envelope: EncryptedEnvelopeRef) -> Self {
        Self {
            envelope,
            _class: PhantomData,
        }
    }

    /// Borrow the underlying validated envelope reference.
    #[must_use]
    pub const fn envelope(&self) -> &EncryptedEnvelopeRef {
        &self.envelope
    }

    /// Protected class carried by this sealed value.
    #[must_use]
    pub const fn class(&self) -> PayloadClass {
        C::CLASS
    }
}

/// Typed clear carrier restricted at compile time to [`Unprotected`] payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clear<T: Unprotected>(T);

impl<T: Unprotected> Clear<T> {
    /// Wrap an unprotected value in a clear carrier.
    #[must_use]
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    /// Borrow the inner unprotected value.
    #[must_use]
    pub const fn get(&self) -> &T {
        &self.0
    }

    /// Unwrap the inner unprotected value.
    #[must_use]
    pub fn into_inner(self) -> T {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use crate::ids::TenantIdError;

    use super::*;

    #[derive(Debug, PartialEq, Eq)]
    struct DummyPublic(u32);
    impl Unprotected for DummyPublic {}

    #[test]
    fn payload_classes_modes_suites_and_carriers_roundtrip() -> Result<(), TenantIdError> {
        let all = [
            PayloadClass::EscrowSecret,
            PayloadClass::SealedResourceValue,
            PayloadClass::BundleAtRest,
            PayloadClass::Backup,
            PayloadClass::EvidenceWithPii,
            PayloadClass::PlanWithSealedRefs,
            PayloadClass::Unprotected,
        ];
        for class in all {
            assert_eq!(PayloadClass::parse(class.as_str()), Some(class));
            assert_eq!(class.is_protected(), class != PayloadClass::Unprotected);
        }
        assert_eq!(PayloadClass::parse("unknown"), None);
        assert_eq!(PayloadMode::Clear.as_str(), "clear");
        assert_eq!(PayloadMode::Sealed.as_str(), "sealed");
        assert_eq!(RequiredSuite::None.suite_id(), None);
        assert_eq!(RequiredSuite::Mne3.suite_id(), Some(MNE3_SUITE_ID));

        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let digest = Sha512Digest::from_bytes([0xAB; 64]);
        assert_eq!(
            EncryptedEnvelopeRef::new("mne2-wrong", tenant.clone(), String::from("ks-1"), digest),
            Err(ProtectionError::InvalidSuite)
        );
        assert_eq!(
            EncryptedEnvelopeRef::new(MNE3_SUITE_ID, tenant.clone(), String::new(), digest),
            Err(ProtectionError::EmptyRecipientKeyset)
        );
        let env =
            EncryptedEnvelopeRef::new(MNE3_SUITE_ID, tenant.clone(), String::from("ks-1"), digest);
        assert!(env.is_ok());
        if let Ok(env_ref) = env {
            assert_eq!(env_ref.suite_id(), MNE3_SUITE_ID);
            assert_eq!(env_ref.tenant_id(), &tenant);
            assert_eq!(env_ref.recipient_keyset_id(), "ks-1");
            assert_eq!(env_ref.envelope_digest(), &digest);

            let sealed: Sealed<PlanWithSealedRefs> = Sealed::new_unchecked(env_ref);
            assert_eq!(sealed.class(), PayloadClass::PlanWithSealedRefs);
            assert_eq!(sealed.envelope().suite_id(), MNE3_SUITE_ID);
        }

        let clear = Clear::new(DummyPublic(42));
        assert_eq!(clear.get(), &DummyPublic(42));
        assert_eq!(clear.into_inner(), DummyPublic(42));

        assert_eq!(
            format!("{}", ProtectionError::InvalidSuite),
            "protected payload requires suite mne3"
        );
        assert_eq!(
            format!("{}", ProtectionError::EmptyRecipientKeyset),
            "recipient key-set identifier is empty"
        );
        Ok(())
    }
}

//! Closed protected-payload classes and typed clear/sealed carriers.
//!
//! Six payload classes are protected end to end with `mne3-x25519-mlkem768-hqc3-r20261012-01`
//! to the named recipient key-set. `munio-contracts` defines only the closed class register
//! and typed carriers with zero cryptographic implementation.

use alloc::string::String;
use core::fmt;
use core::marker::PhantomData;

use crate::digest::{Sha3_512Digest, Sha256Digest, Sha384Digest, Sha512Digest};
use crate::ids::{PrincipalId, TenantId};

/// Normative suite identifier required for all six protected payload classes.
pub const MNE3_SUITE_ID: &str = "mne3-x25519-mlkem768-hqc3-r20261012-01";

/// Maximum admitted byte length of a recipient key-set identifier.
pub const MAX_RECIPIENT_KEYSET_ID_LEN: usize = 128;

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

/// Error returned when validating an [`EncryptedEnvelopeRef`] or constructing a [`Sealed`] carrier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProtectionError {
    /// Suite identifier is not [`MNE3_SUITE_ID`].
    InvalidSuite,
    /// Envelope payload class is [`PayloadClass::Unprotected`], which cannot be sealed as a protected class.
    UnprotectedClass,
    /// Recipient key-set identifier is empty.
    EmptyRecipientKeyset,
    /// Recipient key-set identifier exceeds [`MAX_RECIPIENT_KEYSET_ID_LEN`] or contains disallowed characters.
    InvalidRecipientKeyset,
    /// Envelope payload class does not match the target [`Sealed`] marker class `C`.
    ClassMismatch,
}

impl fmt::Display for ProtectionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSuite => f.write_str("protected payload requires suite mne3"),
            Self::UnprotectedClass => {
                f.write_str("encrypted envelope ref cannot carry unprotected payload class")
            }
            Self::EmptyRecipientKeyset => f.write_str("recipient key-set identifier is empty"),
            Self::InvalidRecipientKeyset => f.write_str(
                "recipient key-set identifier must be 1..=128 ASCII bytes ([a-zA-Z0-9._:/-]) with non-empty, non-dot slash segments",
            ),
            Self::ClassMismatch => {
                f.write_str("envelope payload class does not match target sealed carrier class")
            }
        }
    }
}

impl core::error::Error for ProtectionError {}

/// Validate an opaque recipient key-set identifier.
///
/// Identifiers are treated as opaque logical lookup keys (adapters must never interpolate them
/// directly into filesystem paths or unescaped URLs), and defensively reject leading/trailing
/// `'/'`, empty (`//`), `.`, and `..` segments.
fn is_valid_recipient_keyset_id(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_RECIPIENT_KEYSET_ID_LEN {
        return false;
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'/'))
    {
        return false;
    }
    raw.split('/')
        .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

/// Validated reference to an `mne3`-sealed encrypted envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedEnvelopeRef {
    suite_id: String,
    payload_class: PayloadClass,
    tenant_id: TenantId,
    recipient_keyset_id: String,
    recipient_keyset_epoch: u64,
    envelope_digest: Sha512Digest,
}

impl EncryptedEnvelopeRef {
    /// Construct a validated reference bound to [`MNE3_SUITE_ID`], a protected [`PayloadClass`],
    /// and an immutable `(recipient_keyset_id, recipient_keyset_epoch)` version.
    ///
    /// # Errors
    ///
    /// Returns [`ProtectionError::InvalidSuite`] if `suite_id != MNE3_SUITE_ID`,
    /// [`ProtectionError::UnprotectedClass`] if `!payload_class.is_protected()`,
    /// [`ProtectionError::EmptyRecipientKeyset`] if `recipient_keyset_id` is empty, or
    /// [`ProtectionError::InvalidRecipientKeyset`] if `recipient_keyset_id` exceeds
    /// [`MAX_RECIPIENT_KEYSET_ID_LEN`] or contains characters outside `[a-zA-Z0-9._:/-]`.
    pub fn new(
        suite_id: &str,
        payload_class: PayloadClass,
        tenant_id: TenantId,
        recipient_keyset_id: String,
        recipient_keyset_epoch: u64,
        envelope_digest: Sha512Digest,
    ) -> Result<Self, ProtectionError> {
        if suite_id != MNE3_SUITE_ID {
            return Err(ProtectionError::InvalidSuite);
        }
        if !payload_class.is_protected() {
            return Err(ProtectionError::UnprotectedClass);
        }
        if recipient_keyset_id.is_empty() {
            return Err(ProtectionError::EmptyRecipientKeyset);
        }
        if !is_valid_recipient_keyset_id(&recipient_keyset_id) {
            return Err(ProtectionError::InvalidRecipientKeyset);
        }
        Ok(Self {
            suite_id: String::from(suite_id),
            payload_class,
            tenant_id,
            recipient_keyset_id,
            recipient_keyset_epoch,
            envelope_digest,
        })
    }

    /// Suite identifier (`MNE3_SUITE_ID`).
    #[must_use]
    pub fn suite_id(&self) -> &str {
        &self.suite_id
    }

    /// Protected payload class bound to this sealed envelope reference.
    #[must_use]
    pub const fn payload_class(&self) -> PayloadClass {
        self.payload_class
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

    /// Immutable recipient key-set epoch bound to this sealed envelope reference.
    #[must_use]
    pub const fn recipient_keyset_epoch(&self) -> u64 {
        self.recipient_keyset_epoch
    }

    /// Canonical SHA-512 digest of the sealed envelope bytes.
    #[must_use]
    pub const fn envelope_digest(&self) -> &Sha512Digest {
        &self.envelope_digest
    }
}

mod sealed {
    pub trait ProtectedSealed {}
    pub trait UnprotectedSealed {}
}

/// Sealed marker trait for the six protected payload classes.
///
/// Downstream crates cannot implement `ProtectedClass`:
///
/// ```compile_fail
/// use munio_contracts::protection::{PayloadClass, ProtectedClass};
///
/// struct ForgedClass;
/// impl ProtectedClass for ForgedClass {
///     const CLASS: PayloadClass = PayloadClass::Unprotected;
/// }
/// ```
pub trait ProtectedClass: sealed::ProtectedSealed {
    /// Corresponding [`PayloadClass`] variant.
    const CLASS: PayloadClass;
}

/// Marker type for [`PayloadClass::EscrowSecret`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EscrowSecret;
impl sealed::ProtectedSealed for EscrowSecret {}
impl ProtectedClass for EscrowSecret {
    const CLASS: PayloadClass = PayloadClass::EscrowSecret;
}

/// Marker type for [`PayloadClass::SealedResourceValue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealedResourceValue;
impl sealed::ProtectedSealed for SealedResourceValue {}
impl ProtectedClass for SealedResourceValue {
    const CLASS: PayloadClass = PayloadClass::SealedResourceValue;
}

/// Marker type for [`PayloadClass::BundleAtRest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BundleAtRest;
impl sealed::ProtectedSealed for BundleAtRest {}
impl ProtectedClass for BundleAtRest {
    const CLASS: PayloadClass = PayloadClass::BundleAtRest;
}

/// Marker type for [`PayloadClass::Backup`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backup;
impl sealed::ProtectedSealed for Backup {}
impl ProtectedClass for Backup {
    const CLASS: PayloadClass = PayloadClass::Backup;
}

/// Marker type for [`PayloadClass::EvidenceWithPii`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvidenceWithPii;
impl sealed::ProtectedSealed for EvidenceWithPii {}
impl ProtectedClass for EvidenceWithPii {
    const CLASS: PayloadClass = PayloadClass::EvidenceWithPii;
}

/// Marker type for [`PayloadClass::PlanWithSealedRefs`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanWithSealedRefs;
impl sealed::ProtectedSealed for PlanWithSealedRefs {}
impl ProtectedClass for PlanWithSealedRefs {
    const CLASS: PayloadClass = PayloadClass::PlanWithSealedRefs;
}

/// Sealed marker trait for contract types explicitly admitted into [`Clear<T>`] carriers.
///
/// Downstream crates cannot implement `Unprotected` for arbitrary or secret-bearing types:
///
/// ```compile_fail
/// use munio_contracts::protection::Unprotected;
///
/// struct ArbitrarySecret(String);
/// impl Unprotected for ArbitrarySecret {}
/// ```
pub trait Unprotected: sealed::UnprotectedSealed {}

impl sealed::UnprotectedSealed for TenantId {}
impl Unprotected for TenantId {}

impl sealed::UnprotectedSealed for PrincipalId {}
impl Unprotected for PrincipalId {}

impl sealed::UnprotectedSealed for Sha256Digest {}
impl Unprotected for Sha256Digest {}

impl sealed::UnprotectedSealed for Sha384Digest {}
impl Unprotected for Sha384Digest {}

impl sealed::UnprotectedSealed for Sha512Digest {}
impl Unprotected for Sha512Digest {}

impl sealed::UnprotectedSealed for Sha3_512Digest {}
impl Unprotected for Sha3_512Digest {}

impl sealed::UnprotectedSealed for PayloadClass {}
impl Unprotected for PayloadClass {}

impl sealed::UnprotectedSealed for PayloadMode {}
impl Unprotected for PayloadMode {}

impl sealed::UnprotectedSealed for RequiredSuite {}
impl Unprotected for RequiredSuite {}

impl sealed::UnprotectedSealed for u64 {}
impl Unprotected for u64 {}

impl sealed::UnprotectedSealed for bool {}
impl Unprotected for bool {}

/// Opt-in API-surface caller-assertion token passed to [`Sealed::seal_with_assertion`].
///
/// # Boundary Semantics
///
/// Enabling the Cargo feature `custody-seal-gate` exposes `AssertedCustodySeal::ASSERTED_SEAL`
/// publicly across the unified Cargo feature graph. Because Cargo unifies crate features across a
/// build, this token is a build-time API-surface caller assertion rather than a Rust-compiler
/// crate-identity authorization barrier; cryptographic sealing authority belongs to the custody
/// boundary.
///
/// Within the workspace, `cargo xtask policy-check` enforces feature-activation, repository
/// `.cargo/config.toml`, workspace unsafe-boundary, and source-usage checks (including
/// `munio-contracts` token-construction integrity) against `[gates.custody_seal_gate]` in
/// `ci/gates.toml`; `xtask/src/policy/` specifies the inspected boundaries and exclusions, while
/// candidate-checkout CI remains a fast-feedback check subject to the trust-boundary limitations
/// documented in `CONTRIBUTING.md`. External downstream crates compiled against a unified feature
/// graph remain outside workspace source inspection and must uphold the custody boundary through
/// their own governance controls.
///
/// Direct struct literal construction is always prevented by the unconditional private field:
///
/// ```compile_fail
/// use munio_contracts::protection::AssertedCustodySeal;
///
/// let _cap = AssertedCustodySeal { _private: () };
/// ```
///
/// Empty-braced struct literal construction is also prevented under both default features and
/// `custody-seal-gate`:
///
/// ```compile_fail
/// use munio_contracts::protection::AssertedCustodySeal;
///
/// let _cap = AssertedCustodySeal {};
/// ```
///
/// The private unit-test helper is unavailable in production and downstream builds:
///
/// ```compile_fail
/// use munio_contracts::protection::AssertedCustodySeal;
///
/// let _cap = AssertedCustodySeal::for_unit_tests();
/// ```
#[cfg_attr(
    not(feature = "custody-seal-gate"),
    doc = "Under default features (`custody-seal-gate` disabled), `ASSERTED_SEAL` is absent:\n\n```compile_fail\nuse munio_contracts::protection::AssertedCustodySeal;\n\nlet _cap = AssertedCustodySeal::ASSERTED_SEAL;\n```"
)]
#[cfg_attr(
    feature = "custody-seal-gate",
    doc = "When `custody-seal-gate` is enabled, callers that assert a validated custody envelope can construct [`Sealed`] explicitly:\n\n```rust\n# fn main() -> Result<(), Box<dyn std::error::Error>> {\nuse munio_contracts::digest::Sha512Digest;\nuse munio_contracts::ids::TenantId;\nuse munio_contracts::protection::{\n    AssertedCustodySeal, EncryptedEnvelopeRef, EscrowSecret, MNE3_SUITE_ID, PayloadClass, Sealed,\n};\n\nlet tenant = TenantId::parse(\"0193a8b2-7c4d-7e01-8a9b-0123456789ab\")?;\nlet env = EncryptedEnvelopeRef::new(\n    MNE3_SUITE_ID,\n    PayloadClass::EscrowSecret,\n    tenant,\n    String::from(\"ks-custody\"),\n    1,\n    Sha512Digest::from_bytes([0xAB; 64]),\n)?;\nlet sealed = Sealed::<EscrowSecret>::seal_with_assertion(\n    env,\n    &AssertedCustodySeal::ASSERTED_SEAL,\n)?;\nassert_eq!(sealed.class(), PayloadClass::EscrowSecret);\n# Ok(())\n# }\n```"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssertedCustodySeal {
    _private: (),
}

impl AssertedCustodySeal {
    /// Opt-in caller-assertion token exposed when the `custody-seal-gate` Cargo feature is enabled.
    ///
    /// Callers using this constant assert that `envelope` was produced by an authorized custody
    /// sealing path; Cargo feature unification makes this constant visible to all dependents of
    /// the unified feature graph.
    #[cfg(feature = "custody-seal-gate")]
    pub const ASSERTED_SEAL: Self = Self { _private: () };

    #[cfg(test)]
    const fn for_unit_tests() -> Self {
        Self { _private: () }
    }
}

/// Typed sealed carrier wrapping a validated [`EncryptedEnvelopeRef`] for protected class `C`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed<C: ProtectedClass> {
    envelope: EncryptedEnvelopeRef,
    _class: PhantomData<C>,
}

impl<C: ProtectedClass> Sealed<C> {
    /// Construct a typed sealed carrier from a validated `mne3` envelope reference using an
    /// explicit [`AssertedCustodySeal`] caller assertion.
    ///
    /// # Errors
    ///
    /// Returns [`ProtectionError::ClassMismatch`] if `envelope.payload_class() != C::CLASS`.
    pub fn seal_with_assertion(
        envelope: EncryptedEnvelopeRef,
        _assertion: &AssertedCustodySeal,
    ) -> Result<Self, ProtectionError> {
        if envelope.payload_class() != C::CLASS {
            return Err(ProtectionError::ClassMismatch);
        }
        Ok(Self {
            envelope,
            _class: PhantomData,
        })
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

/// Typed clear carrier restricted at compile time to sealed [`Unprotected`] contract types.
///
/// Arbitrary or protected structs cannot be placed inside `Clear<T>`:
///
/// ```compile_fail
/// use munio_contracts::protection::{Clear, EscrowSecret};
///
/// let _forbidden = Clear::new(EscrowSecret);
/// ```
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
            EncryptedEnvelopeRef::new(
                "mne2-wrong",
                PayloadClass::PlanWithSealedRefs,
                tenant.clone(),
                String::from("ks-1"),
                1,
                digest,
            ),
            Err(ProtectionError::InvalidSuite)
        );
        assert_eq!(
            EncryptedEnvelopeRef::new(
                MNE3_SUITE_ID,
                PayloadClass::Unprotected,
                tenant.clone(),
                String::from("ks-1"),
                1,
                digest,
            ),
            Err(ProtectionError::UnprotectedClass)
        );
        assert_eq!(
            EncryptedEnvelopeRef::new(
                MNE3_SUITE_ID,
                PayloadClass::PlanWithSealedRefs,
                tenant.clone(),
                String::new(),
                1,
                digest,
            ),
            Err(ProtectionError::EmptyRecipientKeyset)
        );
        // Oversized and disallowed characters in recipient key-set identifier are rejected.
        let max_ks = "K".repeat(MAX_RECIPIENT_KEYSET_ID_LEN);
        assert!(
            EncryptedEnvelopeRef::new(
                MNE3_SUITE_ID,
                PayloadClass::Backup,
                tenant.clone(),
                max_ks,
                1,
                digest,
            )
            .is_ok()
        );
        let too_long_ks = "K".repeat(MAX_RECIPIENT_KEYSET_ID_LEN + 1);
        assert_eq!(
            EncryptedEnvelopeRef::new(
                MNE3_SUITE_ID,
                PayloadClass::Backup,
                tenant.clone(),
                too_long_ks,
                1,
                digest,
            ),
            Err(ProtectionError::InvalidRecipientKeyset)
        );
        for bad_ks in [
            "ks 1", "ks\n1", "ks\0", "ks?1", "ks@1", "/ks", "ks/", "ks//1", ".", "..", "../ks",
            "ks/..", "a/../b", "a/./b",
        ] {
            assert_eq!(
                EncryptedEnvelopeRef::new(
                    MNE3_SUITE_ID,
                    PayloadClass::Backup,
                    tenant.clone(),
                    String::from(bad_ks),
                    1,
                    digest,
                ),
                Err(ProtectionError::InvalidRecipientKeyset)
            );
        }

        let env = EncryptedEnvelopeRef::new(
            MNE3_SUITE_ID,
            PayloadClass::PlanWithSealedRefs,
            tenant.clone(),
            String::from("ks:prod/key_1.v2-a"),
            7,
            digest,
        );
        assert!(env.is_ok());
        if let Ok(env_ref) = env {
            assert_eq!(env_ref.suite_id(), MNE3_SUITE_ID);
            assert_eq!(env_ref.payload_class(), PayloadClass::PlanWithSealedRefs);
            assert_eq!(env_ref.tenant_id(), &tenant);
            assert_eq!(env_ref.recipient_keyset_id(), "ks:prod/key_1.v2-a");
            assert_eq!(env_ref.recipient_keyset_epoch(), 7);
            assert_eq!(env_ref.envelope_digest(), &digest);

            let assertion = AssertedCustodySeal::for_unit_tests();
            let mismatched: Result<Sealed<EscrowSecret>, ProtectionError> =
                Sealed::seal_with_assertion(env_ref.clone(), &assertion);
            assert_eq!(mismatched, Err(ProtectionError::ClassMismatch));

            let sealed: Result<Sealed<PlanWithSealedRefs>, ProtectionError> =
                Sealed::seal_with_assertion(env_ref, &assertion);
            assert!(sealed.is_ok());
            if let Ok(sealed_ok) = sealed {
                assert_eq!(sealed_ok.class(), PayloadClass::PlanWithSealedRefs);
                assert_eq!(sealed_ok.envelope().suite_id(), MNE3_SUITE_ID);
            }
        }

        // All six protected marker types bind their canonical class constants.
        assert_eq!(EscrowSecret::CLASS, PayloadClass::EscrowSecret);
        assert_eq!(
            SealedResourceValue::CLASS,
            PayloadClass::SealedResourceValue
        );
        assert_eq!(BundleAtRest::CLASS, PayloadClass::BundleAtRest);
        assert_eq!(Backup::CLASS, PayloadClass::Backup);
        assert_eq!(EvidenceWithPii::CLASS, PayloadClass::EvidenceWithPii);
        assert_eq!(PlanWithSealedRefs::CLASS, PayloadClass::PlanWithSealedRefs);

        let clear = Clear::new(tenant.clone());
        assert_eq!(clear.get(), &tenant);
        assert_eq!(clear.into_inner(), tenant);
        let clear_u64 = Clear::new(42u64);
        assert_eq!(clear_u64.get(), &42u64);
        assert_eq!(clear_u64.into_inner(), 42u64);

        for err in [
            ProtectionError::InvalidSuite,
            ProtectionError::UnprotectedClass,
            ProtectionError::EmptyRecipientKeyset,
            ProtectionError::InvalidRecipientKeyset,
            ProtectionError::ClassMismatch,
        ] {
            assert!(!format!("{err}").is_empty());
            let dyn_err: &dyn core::error::Error = &err;
            assert!(dyn_err.source().is_none());
        }
        Ok(())
    }

    #[cfg(feature = "custody-seal-gate")]
    #[test]
    fn custody_seal_gate_feature_exposes_assertion_token() -> Result<(), TenantIdError> {
        let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let digest = Sha512Digest::from_bytes([0xCD; 64]);
        let env = EncryptedEnvelopeRef::new(
            MNE3_SUITE_ID,
            PayloadClass::EscrowSecret,
            tenant,
            String::from("ks-custody"),
            3,
            digest,
        );
        assert!(env.is_ok());
        if let Ok(env_ref) = env {
            let assertion = AssertedCustodySeal::ASSERTED_SEAL;
            let sealed: Result<Sealed<EscrowSecret>, ProtectionError> =
                Sealed::seal_with_assertion(env_ref, &assertion);
            assert!(sealed.is_ok());
        }
        Ok(())
    }
}

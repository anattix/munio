//! Canonical identifiers, transaction context-binding markers, exit codes, and protection carriers.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::marker::PhantomData;

/// Maximum byte length for a canonical [`PrincipalId`].
pub const MAX_PRINCIPAL_ID_LEN: usize = 128;

/// Maximum byte length for canonical plan, action, and target identifiers.
pub const MAX_CANONICAL_IDENTIFIER_LEN: usize = 256;

/// Canonical lowercase UUID tenant identifier (`8-4-4-4-12`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TenantId(String);

/// Error returned when parsing a [`TenantId`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TenantIdError {
    /// Input did not match the canonical 36-character lowercase UUID format.
    InvalidFormat,
}

impl fmt::Display for TenantIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("tenant id must be a canonical lowercase UUID (8-4-4-4-12)")
    }
}

impl TenantId {
    /// Parse a canonical lowercase UUID tenant identifier.
    ///
    /// # Errors
    ///
    /// Returns [`TenantIdError::InvalidFormat`] if `raw` is not 36-byte lowercase hex with hyphens
    /// at positions 8, 13, 18, and 23.
    pub fn parse(raw: &str) -> Result<Self, TenantIdError> {
        let bytes = raw.as_bytes();
        if bytes.len() != 36 {
            return Err(TenantIdError::InvalidFormat);
        }
        for (idx, &b) in bytes.iter().enumerate() {
            if matches!(idx, 8 | 13 | 18 | 23) {
                if b != b'-' {
                    return Err(TenantIdError::InvalidFormat);
                }
            } else if !(b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
                return Err(TenantIdError::InvalidFormat);
            }
        }
        Ok(Self(String::from(raw)))
    }

    /// Return the canonical string representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TenantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Canonical lowercase ASCII principal identifier for quorum and audit attribution.
///
/// Rejects uppercase ASCII, whitespace, control characters, zero-width code points,
/// and non-ASCII characters so cosmetic variants cannot bypass distinct-principal checks.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrincipalId(String);

/// Error returned when parsing a [`PrincipalId`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrincipalIdError {
    /// Input was empty, exceeded [`MAX_PRINCIPAL_ID_LEN`], or contained non-canonical characters.
    InvalidFormat,
}

impl fmt::Display for PrincipalIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("principal id must be 1..=128 canonical lowercase ASCII bytes ([a-z0-9._:@/-])")
    }
}

impl PrincipalId {
    /// Parse a canonical lowercase ASCII principal identifier without trimming or case folding.
    ///
    /// # Errors
    ///
    /// Returns [`PrincipalIdError::InvalidFormat`] if `raw` is empty, longer than
    /// [`MAX_PRINCIPAL_ID_LEN`], or contains any byte outside `[a-z0-9._:@/-]`.
    pub fn parse(raw: &str) -> Result<Self, PrincipalIdError> {
        let bytes = raw.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_PRINCIPAL_ID_LEN {
            return Err(PrincipalIdError::InvalidFormat);
        }
        if !bytes.iter().all(|&b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'.' | b'_' | b'-' | b'@' | b':' | b'/')
        }) {
            return Err(PrincipalIdError::InvalidFormat);
        }
        Ok(Self(String::from(raw)))
    }

    /// Return the canonical string representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PrincipalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Return `true` iff `raw` is a canonical lowercase ASCII identifier (`1..=256` bytes,
/// strictly `[a-z0-9._:/-]`, with no whitespace, uppercase, control, or non-ASCII characters).
#[must_use]
pub fn is_canonical_identifier(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_CANONICAL_IDENTIFIER_LEN {
        return false;
    }
    bytes.iter().all(|&b| {
        b.is_ascii_lowercase()
            || b.is_ascii_digit()
            || matches!(b, b'.' | b'_' | b'-' | b':' | b'/')
    })
}

/// Escape control/non-printable characters and bound output length for safe terminal diagnostics.
#[must_use]
pub fn format_escaped_bounded(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut truncated = false;
    for (count, ch) in raw.chars().enumerate() {
        if count >= max_chars {
            truncated = true;
            break;
        }
        if ch.is_ascii_graphic() || ch == ' ' {
            out.push(ch);
        } else {
            for esc in ch.escape_debug() {
                out.push(esc);
            }
        }
    }
    if truncated {
        out.push_str("[truncated]");
    }
    out
}

/// Logical transaction-scoped context binding operations (storage adapters supply backend SQL).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextGucStatement {
    /// Bind the active tenant identifier for the current transaction.
    SetTenantId,
    /// Bind the active principal identifier for the current transaction.
    SetPrincipalId,
}

/// Stable Munio CLI exit-code registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MunioExitCode {
    /// Operation completed successfully.
    Ok = 0,
    /// General runtime failure.
    GeneralError = 1,
    /// Invalid CLI usage or arguments.
    UsageError = 2,
    /// Input or canonical validation failure.
    ValidationError = 3,
    /// Requested resource not found.
    NotFound = 4,
    /// Authentication or authorization denied.
    AuthDenied = 5,
    /// Optimistic concurrency or state conflict.
    Conflict = 6,
    /// Policy, trust-floor, or safety gate refusal.
    PolicyRefused = 7,
    /// Required cryptographic profile is unavailable.
    CryptoProfileUnavailable = 8,
}

impl MunioExitCode {
    /// Return the numeric POSIX exit code.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }
}

/// Payload sensitivity classification for protection carriers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PayloadClass {
    /// Non-sensitive operational metadata.
    PublicMetadata,
    /// Bundle-at-rest archive payload.
    BundleAtRest,
    /// Secret or credential material.
    SecretMaterial,
    /// Evidence payload containing personally identifiable information.
    EvidenceWithPii,
}

/// Explicit cleartext value carrier whose [`fmt::Debug`] output is always redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct Clear<T>(T);

impl<T> fmt::Debug for Clear<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Clear(<redacted>)")
    }
}

impl<T> Clear<T> {
    /// Wrap a cleartext value.
    #[must_use]
    pub const fn new(value: T) -> Self {
        Self(value)
    }

    /// Borrow the inner cleartext value.
    #[must_use]
    pub const fn as_inner(&self) -> &T {
        &self.0
    }

    /// Consume the carrier and return the inner value.
    #[must_use]
    pub fn into_inner(self) -> T {
        self.0
    }
}

mod sealed_private {
    pub trait SealedClassification {}
}

/// Sealed marker trait implemented only by approved Munio payload classification markers.
pub trait PayloadClassification: sealed_private::SealedClassification {
    /// Runtime payload classification corresponding to this marker type.
    const CLASS: PayloadClass;
}

/// Marker type for [`PayloadClass::PublicMetadata`] sealed payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicMetadataMarker;

/// Marker type for [`PayloadClass::BundleAtRest`] sealed payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BundleAtRestMarker;

/// Marker type for [`PayloadClass::SecretMaterial`] sealed payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecretMaterialMarker;

/// Marker type for [`PayloadClass::EvidenceWithPii`] sealed payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvidenceWithPiiMarker;

impl sealed_private::SealedClassification for PublicMetadataMarker {}
impl sealed_private::SealedClassification for BundleAtRestMarker {}
impl sealed_private::SealedClassification for SecretMaterialMarker {}
impl sealed_private::SealedClassification for EvidenceWithPiiMarker {}

impl PayloadClassification for PublicMetadataMarker {
    const CLASS: PayloadClass = PayloadClass::PublicMetadata;
}

impl PayloadClassification for BundleAtRestMarker {
    const CLASS: PayloadClass = PayloadClass::BundleAtRest;
}

impl PayloadClassification for SecretMaterialMarker {
    const CLASS: PayloadClass = PayloadClass::SecretMaterial;
}

impl PayloadClassification for EvidenceWithPiiMarker {
    const CLASS: PayloadClass = PayloadClass::EvidenceWithPii;
}

/// Opaque sealed-ciphertext carrier parameterized by a sealed [`PayloadClassification`] marker `C`.
///
/// Construction is intentionally restricted so arbitrary unencrypted bytes cannot be wrapped as
/// verified ciphertext by external callers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed<C: PayloadClassification> {
    class: PayloadClass,
    ciphertext: Vec<u8>,
    _marker: PhantomData<C>,
}

impl<C: PayloadClassification> Sealed<C> {
    /// Return the payload classification.
    #[must_use]
    pub const fn class(&self) -> PayloadClass {
        self.class
    }

    /// Borrow the sealed ciphertext bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.ciphertext
    }

    #[cfg(test)]
    fn from_verified_test_bytes(ciphertext: Vec<u8>) -> Self {
        Self {
            class: C::CLASS,
            ciphertext,
            _marker: PhantomData,
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::borrow::ToOwned;
    use alloc::format;

    use super::*;

    #[test]
    fn tenant_id_accepts_canonical_lowercase_uuid_and_rejects_malformed() {
        let valid = "0193a8b2-7c4d-7e01-8a9b-0123456789ab";
        assert_eq!(
            TenantId::parse(valid).map(|t| t.as_str().to_owned()),
            Ok(String::from(valid))
        );
        assert_eq!(
            TenantId::parse(valid).map(|t| format!("{t}")),
            Ok(String::from(valid))
        );
        assert_eq!(TenantId::parse("short"), Err(TenantIdError::InvalidFormat));
        assert_eq!(
            TenantId::parse("0193A8B2-7c4d-7e01-8a9b-0123456789ab"),
            Err(TenantIdError::InvalidFormat)
        );
        assert_eq!(
            TenantId::parse("0193a8b2_7c4d-7e01-8a9b-0123456789ab"),
            Err(TenantIdError::InvalidFormat)
        );
        assert_eq!(
            TenantId::parse("0193a8b2-7c4d_7e01-8a9b-0123456789ab"),
            Err(TenantIdError::InvalidFormat)
        );
        assert_eq!(
            TenantId::parse("0193a8b2-7c4d-7e01_8a9b-0123456789ab"),
            Err(TenantIdError::InvalidFormat)
        );
        assert_eq!(
            TenantId::parse("0193a8b2-7c4d-7e01-8a9b_0123456789ab"),
            Err(TenantIdError::InvalidFormat)
        );
        assert_eq!(
            format!("{}", TenantIdError::InvalidFormat),
            "tenant id must be a canonical lowercase UUID (8-4-4-4-12)"
        );
    }

    #[test]
    fn principal_id_enforces_strict_canonical_lowercase_ascii() {
        assert_eq!(
            PrincipalId::parse("alice@anattix.example").map(|p| format!("{p}")),
            Ok(String::from("alice@anattix.example"))
        );
        assert_eq!(
            PrincipalId::parse("spiffe:ops/lead_1-a").map(|p| p.as_str().to_owned()),
            Ok(String::from("spiffe:ops/lead_1-a"))
        );
        let max_valid = "a".repeat(MAX_PRINCIPAL_ID_LEN);
        assert!(PrincipalId::parse(&max_valid).is_ok());
        let too_long = "a".repeat(MAX_PRINCIPAL_ID_LEN + 1);
        assert_eq!(
            PrincipalId::parse(&too_long),
            Err(PrincipalIdError::InvalidFormat)
        );
        for bad in [
            "",
            "Alice",
            " alice",
            "alice ",
            "alice\u{200b}",
            "\u{ff41}lice",
            "alice\nbob",
            "alice\t",
        ] {
            assert_eq!(
                PrincipalId::parse(bad),
                Err(PrincipalIdError::InvalidFormat),
                "bad principal: {bad:?}"
            );
        }
        assert!(format!("{}", PrincipalIdError::InvalidFormat).contains("1..=128"));
    }

    #[test]
    fn canonical_identifier_and_escaped_formatting_behave_strictly() {
        assert!(is_canonical_identifier("pkg:openssh-server/9.8_p1"));
        assert!(is_canonical_identifier(
            &"a".repeat(MAX_CANONICAL_IDENTIFIER_LEN)
        ));
        assert!(!is_canonical_identifier(""));
        assert!(!is_canonical_identifier(
            &"a".repeat(MAX_CANONICAL_IDENTIFIER_LEN + 1)
        ));
        assert!(!is_canonical_identifier("PKG:curl"));
        assert!(!is_canonical_identifier("pkg:curl "));
        assert!(!is_canonical_identifier(" pkg:curl"));
        assert!(!is_canonical_identifier("pkg:curl\u{200b}"));

        assert_eq!(format_escaped_bounded("a b", 16), "a b");
        let sanitized = format_escaped_bounded("ok\x1b[31m\r\n", 16);
        assert!(!sanitized.contains('\x1b'));
        assert!(!sanitized.contains('\r'));
        assert!(!sanitized.contains('\n'));
        assert!(sanitized.starts_with("ok"));

        let truncated = format_escaped_bounded("abcdefghij", 4);
        assert_eq!(truncated, "abcd[truncated]");
    }

    #[test]
    fn context_guc_exit_codes_and_protection_carriers_hold_invariants() {
        assert_ne!(
            ContextGucStatement::SetTenantId,
            ContextGucStatement::SetPrincipalId
        );
        assert_eq!(MunioExitCode::Ok.code(), 0);
        assert_eq!(MunioExitCode::GeneralError.code(), 1);
        assert_eq!(MunioExitCode::UsageError.code(), 2);
        assert_eq!(MunioExitCode::ValidationError.code(), 3);
        assert_eq!(MunioExitCode::NotFound.code(), 4);
        assert_eq!(MunioExitCode::AuthDenied.code(), 5);
        assert_eq!(MunioExitCode::Conflict.code(), 6);
        assert_eq!(MunioExitCode::PolicyRefused.code(), 7);
        assert_eq!(MunioExitCode::CryptoProfileUnavailable.code(), 8);

        let secret = Clear::new("super-secret-token");
        assert_eq!(format!("{secret:?}"), "Clear(<redacted>)");
        assert_eq!(*secret.as_inner(), "super-secret-token");
        assert_eq!(secret.into_inner(), "super-secret-token");

        let sealed = Sealed::<SecretMaterialMarker>::from_verified_test_bytes(alloc::vec![1, 2, 3]);
        assert_eq!(sealed.class(), PayloadClass::SecretMaterial);
        assert_eq!(sealed.as_bytes(), &[1, 2, 3]);
        assert_eq!(PublicMetadataMarker::CLASS, PayloadClass::PublicMetadata);
        assert_eq!(BundleAtRestMarker::CLASS, PayloadClass::BundleAtRest);
        assert_eq!(EvidenceWithPiiMarker::CLASS, PayloadClass::EvidenceWithPii);
    }
}

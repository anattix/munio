//! Canonical identifiers, fixed PostgreSQL context-GUC statements, exit codes, and protection carriers.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::marker::PhantomData;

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

/// Fixed PostgreSQL transaction-scoped context GUC statements (never dynamic SQL).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextGucStatement {
    /// Bind the active tenant identifier for the current transaction.
    SetTenantId,
    /// Bind the active principal identifier for the current transaction.
    SetPrincipalId,
}

impl ContextGucStatement {
    /// Return the immutable parameterized SQL statement text.
    #[must_use]
    pub const fn as_sql(self) -> &'static str {
        match self {
            Self::SetTenantId => "SELECT set_config('munio.tenant_id', $1, true)",
            Self::SetPrincipalId => "SELECT set_config('munio.principal_id', $1, true)",
        }
    }
}

/// Stable Munio CLI exit-code registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ExitCode {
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

impl ExitCode {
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

/// Explicit cleartext value carrier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Clear<T>(T);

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

/// Opaque sealed-ciphertext carrier parameterized by classification marker `C`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed<C> {
    class: PayloadClass,
    ciphertext: Vec<u8>,
    _marker: PhantomData<C>,
}

impl<C> Sealed<C> {
    /// Construct a sealed carrier from verified ciphertext bytes.
    #[must_use]
    pub fn from_ciphertext(class: PayloadClass, ciphertext: Vec<u8>) -> Self {
        Self {
            class,
            ciphertext,
            _marker: PhantomData,
        }
    }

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
}

#[cfg(test)]
mod tests {
    use alloc::borrow::ToOwned;

    use super::*;

    #[test]
    fn tenant_id_accepts_canonical_lowercase_uuid_and_rejects_malformed() {
        let valid = "0193a8b2-7c4d-7e01-8a9b-0123456789ab";
        assert_eq!(
            TenantId::parse(valid).map(|t| t.as_str().to_owned()),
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
    }

    #[test]
    fn context_guc_and_exit_codes_are_fixed() {
        assert_eq!(
            ContextGucStatement::SetTenantId.as_sql(),
            "SELECT set_config('munio.tenant_id', $1, true)"
        );
        assert_eq!(ExitCode::Ok.code(), 0);
        assert_eq!(ExitCode::CryptoProfileUnavailable.code(), 8);
    }
}

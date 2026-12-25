//! Canonical identifiers, transaction context-binding markers, and CLI exit codes.

use alloc::string::String;
use core::fmt;

/// Maximum byte length for a canonical [`PrincipalId`].
pub const MAX_PRINCIPAL_ID_LEN: usize = 128;

/// Maximum byte length for canonical plan, action, and target identifiers.
pub const MAX_CANONICAL_IDENTIFIER_LEN: usize = 256;

/// Canonical directory marker file identifying a local management-plane store root.
///
/// Both local management-plane stores (`munio-store-local`) and isolated freshness-anchor
/// directories (`munio-trust-anchor`) reference this shared constant so neither store can ever
/// initialize inside or overlap with the other's storage hierarchy.
pub const MANAGEMENT_STORE_KIND_FILE: &str = ".munio-store-kind";

/// Canonical directory marker file identifying an isolated freshness-anchor authority root.
///
/// Both local management-plane stores (`munio-store-local`) and isolated freshness-anchor
/// directories (`munio-trust-anchor`) reference this shared constant so neither store can ever
/// initialize inside or overlap with the other's storage hierarchy.
pub const TRUST_ANCHOR_KIND_FILE: &str = ".munio-anchor-kind";

/// Canonical contents of [`TRUST_ANCHOR_KIND_FILE`] identifying an isolated freshness-anchor
/// authority root.
pub const TRUST_ANCHOR_KIND_VALUE: &str = "munio-freshness-anchor-v1\n";

/// Canonical directory marker file identifying an isolated out-of-domain high-water store root.
///
/// Both local management-plane stores (`munio-store-local`) and isolated high-water rollback
/// stores (`munio-trust-anchor`) reference this shared constant so neither store can ever
/// initialize inside or overlap with the other's storage hierarchy.
pub const HIGH_WATER_KIND_FILE: &str = ".munio-highwater-kind";

/// Canonical contents of [`HIGH_WATER_KIND_FILE`] identifying an isolated out-of-domain
/// high-water rollback store root.
pub const HIGH_WATER_KIND_VALUE: &str = "munio-highwater-store-v1\n";

/// Canonical lowercase UUID tenant identifier (`8-4-4-4-12`).
///
/// Constructible only via [`TenantId::parse`], [`TenantId::parse_bytes`],
/// [`TenantId::from_bytes`], or [`TenantId::nil`].
/// Equality, ordering, and hashing are defined strictly over the underlying 16-byte UUID value.
#[derive(Debug, Clone)]
pub struct TenantId {
    bytes: [u8; 16],
    canonical: String,
}

/// Error returned when parsing a [`TenantId`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TenantIdError {
    /// Input did not match the canonical 36-character lowercase UUID format.
    InvalidFormat,
}

impl fmt::Display for TenantIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("tenant id must be a canonical lowercase UUID (8-4-4-4-12)")
    }
}

impl core::error::Error for TenantIdError {}

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

const fn parse_lower_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

pub(crate) const fn parse_canonical_uuid_bytes(input: &[u8]) -> Result<[u8; 16], TenantIdError> {
    if input.len() != 36 {
        return Err(TenantIdError::InvalidFormat);
    }
    if input[8] != b'-' || input[13] != b'-' || input[18] != b'-' || input[23] != b'-' {
        return Err(TenantIdError::InvalidFormat);
    }
    let mut out = [0u8; 16];
    let mut byte_idx = 0usize;
    let mut pos = 0usize;
    while byte_idx < 16 {
        if matches!(pos, 8 | 13 | 18 | 23) {
            pos += 1;
        }
        let Some(hi) = parse_lower_hex_nibble(input[pos]) else {
            return Err(TenantIdError::InvalidFormat);
        };
        let Some(lo) = parse_lower_hex_nibble(input[pos + 1]) else {
            return Err(TenantIdError::InvalidFormat);
        };
        out[byte_idx] = (hi << 4) + lo;
        byte_idx += 1;
        pos += 2;
    }
    Ok(out)
}

pub(crate) const fn format_canonical_uuid_bytes(bytes: &[u8; 16]) -> [u8; 36] {
    let mut out = [0u8; 36];
    let mut byte_idx = 0usize;
    let mut pos = 0usize;
    while byte_idx < 16 {
        if matches!(byte_idx, 4 | 6 | 8 | 10) {
            out[pos] = b'-';
            pos += 1;
        }
        let byte = bytes[byte_idx];
        out[pos] = HEX_LOWER[(byte >> 4) as usize];
        out[pos + 1] = HEX_LOWER[(byte & 0x0f) as usize];
        pos += 2;
        byte_idx += 1;
    }
    out
}

impl TenantId {
    /// Parse a canonical lowercase UUID tenant identifier.
    ///
    /// # Errors
    ///
    /// Returns [`TenantIdError::InvalidFormat`] if `raw` is not 36-byte lowercase hex with hyphens
    /// at positions 8, 13, 18, and 23.
    pub fn parse(raw: &str) -> Result<Self, TenantIdError> {
        let bytes = parse_canonical_uuid_bytes(raw.as_bytes())?;
        Ok(Self {
            bytes,
            canonical: String::from(raw),
        })
    }

    /// Parse a canonical 36-byte lowercase ASCII UUID tenant identifier directly from raw bytes.
    ///
    /// # Errors
    ///
    /// Returns [`TenantIdError::InvalidFormat`] if `raw` is not 36-byte lowercase hex with hyphens
    /// at positions 8, 13, 18, and 23.
    pub fn parse_bytes(raw: &[u8]) -> Result<Self, TenantIdError> {
        let bytes = parse_canonical_uuid_bytes(raw)?;
        Ok(Self::from_bytes(bytes))
    }

    /// Construct a [`TenantId`] from its canonical 16-byte big-endian UUID representation.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        let formatted = format_canonical_uuid_bytes(&bytes);
        let mut canonical = String::with_capacity(36);
        for b in formatted {
            canonical.push(char::from(b));
        }
        Self { bytes, canonical }
    }

    /// Return the canonical all-zero nil tenant identifier (`00000000-0000-0000-0000-000000000000`).
    #[must_use]
    pub fn nil() -> Self {
        Self::from_bytes([0u8; 16])
    }

    /// Return `true` iff this identifier is the all-zero nil UUID sentinel.
    #[must_use]
    pub const fn is_nil(&self) -> bool {
        u128::from_be_bytes(self.bytes) == 0
    }

    /// Return the underlying 16-byte UUID value in canonical big-endian order.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.bytes
    }

    /// Return the canonical 36-byte lowercase ASCII UUID representation (`8-4-4-4-12`) without
    /// heap allocation.
    #[must_use]
    pub const fn canonical_bytes(&self) -> [u8; 36] {
        format_canonical_uuid_bytes(&self.bytes)
    }

    /// Return the canonical lowercase string representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.canonical
    }
}

impl PartialEq for TenantId {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for TenantId {}

impl PartialOrd for TenantId {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for TenantId {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.bytes.cmp(&other.bytes)
    }
}

impl core::hash::Hash for TenantId {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.bytes.hash(state);
    }
}

impl fmt::Display for TenantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use core::fmt::Write;

        for byte in format_canonical_uuid_bytes(&self.bytes) {
            f.write_char(char::from(byte))?;
        }
        Ok(())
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
#[non_exhaustive]
pub enum PrincipalIdError {
    /// Input was empty, exceeded [`MAX_PRINCIPAL_ID_LEN`], or contained non-canonical characters.
    InvalidFormat,
}

impl fmt::Display for PrincipalIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("principal id must be 1..=128 canonical lowercase ASCII bytes ([a-z0-9._:@/-])")
    }
}

impl core::error::Error for PrincipalIdError {}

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

/// Logical transaction-scoped context binding operations (storage adapters supply backend statements).
///
/// This is the minimal two-operation logical abstraction used by storage-neutral ports. Concrete
/// PostgreSQL adapters implementing row-level security MUST bind every entry in
/// [`crate::tenancy::ContextGucStatement::all`] (all transaction-local `munio.*` GUCs, populated
/// from a verified tenant context within the same transaction) and deploy the full table/role/policy
/// contract generated by [`crate::tenancy::TenantRlsDdl`] referencing
/// [`crate::tenancy::RLS_RESTRICTIVE_TENANT_PREDICATE`] rather than binding only tenant and
/// principal identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TenantContextBinding {
    /// Bind the active tenant identifier for the current transaction
    /// (maps to [`crate::tenancy::ContextGucStatement::TenantId`] on PostgreSQL).
    SetTenantId,
    /// Bind the active principal identifier for the current transaction
    /// (maps to [`crate::tenancy::ContextGucStatement::PrincipalId`] on PostgreSQL).
    SetPrincipalId,
}

/// Stable Munio CLI exit-code registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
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

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(10)]
    #[kani::solver(cadical)]
    fn principal_id_parse_admits_only_canonical_ascii() {
        let raw: [u8; 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= raw.len());
        let slice = &raw[..len];
        let mut accepted = false;
        let mut rejected = false;
        if let Ok(s) = core::str::from_utf8(slice) {
            let is_canonical = !slice.is_empty()
                && slice.len() <= MAX_PRINCIPAL_ID_LEN
                && slice.iter().all(|&b| {
                    b.is_ascii_lowercase()
                        || b.is_ascii_digit()
                        || matches!(b, b'.' | b'_' | b'-' | b'@' | b':' | b'/')
                });
            match PrincipalId::parse(s) {
                Ok(parsed) => {
                    accepted = true;
                    assert!(is_canonical);
                    assert_eq!(parsed.as_str(), s);
                }
                Err(PrincipalIdError::InvalidFormat) => {
                    rejected = true;
                    assert!(!is_canonical);
                }
            }
        }
        kani::cover!(accepted);
        kani::cover!(rejected);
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

        let parsed = TenantId::parse(valid);
        assert!(parsed.is_ok());
        if let Ok(t) = parsed {
            let expected_bytes = [
                0x01, 0x93, 0xa8, 0xb2, 0x7c, 0x4d, 0x7e, 0x01, 0x8a, 0x9b, 0x01, 0x23, 0x45, 0x67,
                0x89, 0xab,
            ];
            assert_eq!(t.as_bytes(), &expected_bytes);
            assert!(!t.is_nil());
            let from_bytes = TenantId::from_bytes(expected_bytes);
            assert_eq!(from_bytes, t);
            assert_eq!(from_bytes.as_str(), valid);
            assert_eq!(&from_bytes.canonical_bytes(), valid.as_bytes());
            assert_eq!(TenantId::parse_bytes(valid.as_bytes()), Ok(t.clone()));
            assert_eq!(format!("{from_bytes}"), valid);
            assert!(TenantId::nil() < t);
            assert_eq!(t.partial_cmp(&from_bytes), Some(core::cmp::Ordering::Equal));
        }

        let nil = TenantId::nil();
        assert!(nil.is_nil());
        assert_eq!(nil.as_bytes(), &[0u8; 16]);
        assert_eq!(nil.as_str(), "00000000-0000-0000-0000-000000000000");
        assert_eq!(
            &nil.canonical_bytes(),
            b"00000000-0000-0000-0000-000000000000"
        );
        assert_eq!(TenantId::parse_bytes(&nil.canonical_bytes()), Ok(nil));

        // Reject invalid low nibble, high nibble, wrong length, missing hyphen, and non-UTF-8.
        assert_eq!(
            TenantId::parse("0g93a8b2-7c4d-7e01-8a9b-0123456789ab"),
            Err(TenantIdError::InvalidFormat)
        );
        assert_eq!(
            TenantId::parse("g093a8b2-7c4d-7e01-8a9b-0123456789ab"),
            Err(TenantIdError::InvalidFormat)
        );
        let valid_bytes = *b"0193a8b2-7c4d-7e01-8a9b-0123456789ab";
        assert_eq!(
            TenantId::parse_bytes(&valid_bytes[..35]),
            Err(TenantIdError::InvalidFormat)
        );
        for dash_idx in [8usize, 13, 18, 23] {
            let mut mutated = valid_bytes;
            mutated[dash_idx] = b'0';
            assert_eq!(
                TenantId::parse_bytes(&mutated),
                Err(TenantIdError::InvalidFormat)
            );
        }
        let mut non_utf8 = valid_bytes;
        non_utf8[0] = 0xff;
        assert_eq!(
            TenantId::parse_bytes(&non_utf8),
            Err(TenantIdError::InvalidFormat)
        );
    }

    #[test]
    fn principal_id_enforces_strict_canonical_lowercase_ascii() {
        assert_eq!(
            PrincipalId::parse("alice@example.org").map(|p| format!("{p}")),
            Ok(String::from("alice@example.org"))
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
        assert_eq!(format_escaped_bounded("a\"b\\c'", 16), "a\"b\\c'");
        let sanitized = format_escaped_bounded("ok\x1b[31m\r\n", 16);
        assert!(!sanitized.contains('\x1b'));
        assert!(!sanitized.contains('\r'));
        assert!(!sanitized.contains('\n'));
        assert!(sanitized.starts_with("ok"));

        let truncated = format_escaped_bounded("abcdefghij", 4);
        assert_eq!(truncated, "abcd[truncated]");
    }

    #[test]
    fn tenant_context_and_exit_codes_hold_invariants() {
        assert_ne!(
            TenantContextBinding::SetTenantId,
            TenantContextBinding::SetPrincipalId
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

        let err: &dyn core::error::Error = &TenantIdError::InvalidFormat;
        assert!(err.source().is_none());
        let perr: &dyn core::error::Error = &PrincipalIdError::InvalidFormat;
        assert!(perr.source().is_none());

        let nil = TenantId::nil();
        assert_eq!(nil.as_str(), "00000000-0000-0000-0000-000000000000");
        assert!(nil.is_nil());
        assert_eq!(TenantId::parse(nil.as_str()), Ok(nil));
        if let Ok(non_nil) = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab") {
            assert!(!non_nil.is_nil());
        }
    }
}

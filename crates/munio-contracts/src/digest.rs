//! Digest value types and domain-separation constants (no hash implementation).

use alloc::string::String;
use core::fmt;

/// Canonical profile identifier for MCJ-1 plan SHA-512 digests (domain tag without trailing NUL).
pub const PLAN_CANONICAL_DIGEST_PROFILE: &str = "munio:plan:mcj1:sha512:v1";

/// Domain-separation prefix for canonical MCJ-1 plan SHA-512 digests.
pub const DOMAIN_PLAN_CANONICAL_SHA512: &[u8] = b"munio:plan:mcj1:sha512:v1\0";

/// Canonical profile identifier for content-addressed storage SHA-256 object digests
/// (domain tag without trailing NUL).
pub const CAS_OBJECT_DIGEST_PROFILE: &str = "munio:cas:object:sha256:v1";

/// Domain-separation prefix for content-addressed storage SHA-256 object digests.
pub const DOMAIN_CAS_OBJECT_SHA256: &[u8] = b"munio:cas:object:sha256:v1\0";

/// Error returned when parsing a hex-encoded digest string.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DigestParseError {
    /// Hex string length did not match `2 * N`.
    InvalidLength {
        /// Expected hexadecimal character count.
        expected: usize,
        /// Observed hexadecimal character count.
        actual: usize,
    },
    /// Non-lowercase-hexadecimal byte encountered.
    InvalidHexByte {
        /// Byte index in the input string.
        index: usize,
    },
}

impl fmt::Display for DigestParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength { expected, actual } => {
                write!(
                    f,
                    "digest length mismatch: expected {expected} hex chars, got {actual}"
                )
            }
            Self::InvalidHexByte { index } => {
                write!(f, "invalid lowercase hex byte at index {index}")
            }
        }
    }
}

impl core::error::Error for DigestParseError {}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0F)]));
    }
    out
}

fn decode_nibble(b: u8, index: usize) -> Result<u8, DigestParseError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(DigestParseError::InvalidHexByte { index }),
    }
}

fn decode_lower_hex<const N: usize>(hex: &str) -> Result<[u8; N], DigestParseError> {
    let raw = hex.as_bytes();
    if raw.len() != N * 2 {
        return Err(DigestParseError::InvalidLength {
            expected: N * 2,
            actual: raw.len(),
        });
    }
    let mut out = [0u8; N];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = decode_nibble(raw[idx * 2], idx * 2)?;
        let lo = decode_nibble(raw[idx * 2 + 1], idx * 2 + 1)?;
        *slot = hi * 16 + lo;
    }
    Ok(out)
}

/// 32-byte SHA-256 digest value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sha256Digest([u8; 32]);

impl Sha256Digest {
    /// Construct from raw 32-byte digest output.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw 32-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Format as a 64-character lowercase hex string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_lower_hex(&self.0)
    }

    /// Parse a strict 64-character lowercase hex string.
    ///
    /// # Errors
    ///
    /// Returns [`DigestParseError`] if length or hex characters are invalid.
    pub fn from_hex(hex: &str) -> Result<Self, DigestParseError> {
        decode_lower_hex::<32>(hex).map(Self)
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// 64-byte SHA-512 digest value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sha512Digest([u8; 64]);

impl Sha512Digest {
    /// Construct from raw 64-byte digest output.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw 64-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }

    /// Format as a 128-character lowercase hex string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_lower_hex(&self.0)
    }

    /// Parse a strict 128-character lowercase hex string.
    ///
    /// # Errors
    ///
    /// Returns [`DigestParseError`] if length or hex characters are invalid.
    pub fn from_hex(hex: &str) -> Result<Self, DigestParseError> {
        decode_lower_hex::<64>(hex).map(Self)
    }
}

impl fmt::Display for Sha512Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// 64-byte SHA3-512 digest value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sha3_512Digest([u8; 64]);

impl Sha3_512Digest {
    /// Construct from raw 64-byte digest output.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    /// Borrow the raw 64-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }

    /// Format as a 128-character lowercase hex string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_lower_hex(&self.0)
    }

    /// Parse a strict 128-character lowercase hex string.
    ///
    /// # Errors
    ///
    /// Returns [`DigestParseError`] if length or hex characters are invalid.
    pub fn from_hex(hex: &str) -> Result<Self, DigestParseError> {
        decode_lower_hex::<64>(hex).map(Self)
    }
}

impl fmt::Display for Sha3_512Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::solver(cadical)]
    fn digest_byte_hex_roundtrip() {
        let b: u8 = kani::any();
        let bytes = [b];
        let hex = encode_lower_hex(&bytes);
        let decoded = decode_lower_hex::<1>(&hex);
        assert_eq!(decoded, Ok([b]));
    }

    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::solver(cadical)]
    fn digest_nibble_rejects_uppercase_and_non_hex() {
        let b: u8 = kani::any();
        let res = decode_nibble(b, 0);
        if b.is_ascii_digit() || (b'a'..=b'f').contains(&b) {
            assert!(res.is_ok());
        } else {
            assert_eq!(res, Err(DigestParseError::InvalidHexByte { index: 0 }));
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;

    #[test]
    fn sha256_sha512_and_sha3_512_round_trip_hex() -> Result<(), DigestParseError> {
        let h256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let d256 = Sha256Digest::from_hex(h256)?;
        assert_eq!(d256.to_hex(), h256);
        assert_eq!(format!("{d256}"), h256);
        assert_eq!(Sha256Digest::from_bytes(*d256.as_bytes()), d256);
        assert_eq!(
            Sha256Digest::from_hex("abcd"),
            Err(DigestParseError::InvalidLength {
                expected: 64,
                actual: 4,
            })
        );
        assert_eq!(
            format!(
                "{}",
                DigestParseError::InvalidLength {
                    expected: 64,
                    actual: 4,
                }
            ),
            "digest length mismatch: expected 64 hex chars, got 4"
        );
        assert_eq!(
            Sha256Digest::from_hex(
                "0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef"
            ),
            Err(DigestParseError::InvalidHexByte { index: 10 })
        );
        assert_eq!(
            Sha256Digest::from_hex(
                "0123456789aBCDEF0123456789abcdef0123456789abcdef0123456789abcdef"
            ),
            Err(DigestParseError::InvalidHexByte { index: 11 })
        );
        assert_eq!(
            format!("{}", DigestParseError::InvalidHexByte { index: 10 }),
            "invalid lowercase hex byte at index 10"
        );

        let h512 = format!("{h256}{h256}");
        let d512 = Sha512Digest::from_hex(&h512)?;
        assert_eq!(d512.to_hex(), h512);
        assert_eq!(format!("{d512}"), h512);
        assert_eq!(Sha512Digest::from_bytes(*d512.as_bytes()), d512);

        let d3 = Sha3_512Digest::from_hex(&h512)?;
        assert_eq!(d3.to_hex(), h512);
        assert_eq!(format!("{d3}"), h512);
        assert_eq!(Sha3_512Digest::from_bytes(*d3.as_bytes()), d3);
        Ok(())
    }

    #[test]
    fn domain_separation_prefixes_match_profile_labels() {
        assert_eq!(
            DOMAIN_PLAN_CANONICAL_SHA512,
            format!("{PLAN_CANONICAL_DIGEST_PROFILE}\0").as_bytes()
        );
        assert_eq!(
            DOMAIN_CAS_OBJECT_SHA256,
            format!("{CAS_OBJECT_DIGEST_PROFILE}\0").as_bytes()
        );
    }
}

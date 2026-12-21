//! Public digest functions and domain-separated hashing helpers.

use core::fmt;

pub use munio_contracts::digest::{DomainTag, DomainTagError};

use munio_contracts::digest::{
    DOMAIN_AUTHZ_ENTITIES_SNAPSHOT_SHA256_TAG, DOMAIN_AUTHZ_INPUT_SHA256_TAG,
    DOMAIN_AUTHZ_POLICY_SNAPSHOT_SHA256_TAG, DOMAIN_AUTHZ_SCHEMA_SNAPSHOT_SHA256_TAG,
    DOMAIN_CAS_OBJECT_SHA256_TAG, DOMAIN_PLAN_CANONICAL_SHA512_TAG, Sha3_512Digest, Sha256Digest,
    Sha384Digest, Sha512Digest,
};

use crate::sha3::Sha3_512Hasher;
use crate::sha256::{MAX_SHA256_BYTES, Sha256Hasher};
use crate::sha512::{MAX_SHA512_BYTES, Sha384Hasher, Sha512Hasher};

/// Error returned when a digest input violates the algorithm's FIPS 180-4 length contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DigestError {
    /// The cumulative byte length (including any domain-separation prefix) exceeds the
    /// algorithm's maximum supported input length (`< 2^61` bytes for SHA-256; `< 2^125` bytes
    /// for SHA-512).
    InputTooLong,
}

impl fmt::Display for DigestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputTooLong => {
                f.write_str("digest input exceeds the algorithm's maximum supported byte length")
            }
        }
    }
}

impl core::error::Error for DigestError {}

/// Checked streaming domain-separated SHA-256 hasher (FIPS 180-4 algorithm; not CMVP-validated).
///
/// Feeds the validated NUL-terminated [`DomainTag`] prefix upon initialization and propagates
/// [`DigestError::InputTooLong`] whenever the cumulative byte count (including the domain tag)
/// exceeds `(2^64 - 1) / 8` bytes. Overflow latches permanently so callers never observe an
/// all-zero sentinel digest.
///
/// # Debug & Input-Sensitivity Limitations
///
/// [`core::fmt::Debug`] is intentionally opaque (`Sha256DomainHasher { .. }`) so formatting never
/// discloses internal chaining state or buffered input bytes, and completed 64-byte blocks are
/// cleared from the internal staging buffer immediately after compression. Because `munio-crypto`
/// forbids `unsafe` code (`#![forbid(unsafe_code)]`), [`Clone`] and [`Self::try_finalize_snapshot`]
/// duplicate internal chaining state and pending bytes in ordinary memory without compiler-barrier
/// volatile zeroization on drop; callers hashing high-sensitivity secrets must manage secret
/// lifetime and scrubbing outside this public digest wrapper.
#[derive(Clone)]
pub struct Sha256DomainHasher {
    inner: Sha256Hasher,
}

impl core::fmt::Debug for Sha256DomainHasher {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sha256DomainHasher").finish_non_exhaustive()
    }
}

impl Sha256DomainHasher {
    /// Construct a streaming SHA-256 hasher initialized with `domain`.
    ///
    /// # Errors
    ///
    /// Returns [`DigestError::InputTooLong`] if `domain.as_bytes()` exceeds `(2^64 - 1) / 8`
    /// bytes.
    pub fn try_new(domain: DomainTag<'_>) -> Result<Self, DigestError> {
        Self::try_with_max_bytes(domain, MAX_SHA256_BYTES)
    }

    fn try_with_max_bytes(domain: DomainTag<'_>, max_bytes: u64) -> Result<Self, DigestError> {
        let mut inner = Sha256Hasher::with_max_bytes(max_bytes);
        inner.try_update(domain.as_bytes())?;
        Ok(Self { inner })
    }

    /// Feed `bytes` into the running domain-separated SHA-256 state.
    ///
    /// # Errors
    ///
    /// Returns [`DigestError::InputTooLong`] if the cumulative byte count (including the domain
    /// prefix) exceeds `(2^64 - 1) / 8` bytes, or if an earlier update already overflowed.
    pub fn try_update(&mut self, bytes: &[u8]) -> Result<(), DigestError> {
        self.inner.try_update(bytes)
    }

    /// Finalize and return the [`Sha256Digest`], consuming this hasher.
    ///
    /// # Errors
    ///
    /// Returns [`DigestError::InputTooLong`] if any update overflowed the FIPS 180-4 length bound.
    pub fn try_finalize(self) -> Result<Sha256Digest, DigestError> {
        self.inner.try_finalize().map(Sha256Digest::from_bytes)
    }

    /// Compute the [`Sha256Digest`] of all bytes fed so far without consuming or mutating the
    /// streaming state, allowing subsequent [`Self::try_update`] calls to continue incrementally.
    ///
    /// # Errors
    ///
    /// Returns [`DigestError::InputTooLong`] if any update overflowed the FIPS 180-4 length bound.
    pub fn try_finalize_snapshot(&self) -> Result<Sha256Digest, DigestError> {
        self.inner
            .clone()
            .try_finalize()
            .map(Sha256Digest::from_bytes)
    }
}

/// Checked streaming SHA-512 hasher (FIPS 180-4 algorithm; not CMVP-validated).
///
/// Feeds arbitrary byte slices incrementally without requiring a concatenated intermediate buffer
/// and propagates [`DigestError::InputTooLong`] whenever the cumulative byte count exceeds
/// `(2^128 - 1) / 8` bytes. Overflow latches permanently so callers never observe an all-zero
/// sentinel digest.
///
/// Internal chaining state and staging buffers are scrubbed on drop using best-effort safe-Rust
/// zeroization (`fill(0)` + [`core::hint::black_box`]), and [`core::fmt::Debug`] is opaque
/// (`Sha512StreamHasher { .. }`).
pub struct Sha512StreamHasher {
    inner: Sha512Hasher,
}

impl Default for Sha512StreamHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for Sha512StreamHasher {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sha512StreamHasher").finish_non_exhaustive()
    }
}

impl Sha512StreamHasher {
    /// Construct an empty streaming SHA-512 hasher.
    #[must_use]
    pub const fn new() -> Self {
        Self::with_max_bytes(MAX_SHA512_BYTES)
    }

    #[must_use]
    const fn with_max_bytes(max_bytes: u128) -> Self {
        Self {
            inner: Sha512Hasher::with_max_bytes(max_bytes),
        }
    }

    /// Feed `bytes` into the running SHA-512 state.
    ///
    /// # Errors
    ///
    /// Returns [`DigestError::InputTooLong`] if the cumulative byte count exceeds
    /// `(2^128 - 1) / 8` bytes, or if an earlier update already overflowed.
    pub fn try_update(&mut self, bytes: &[u8]) -> Result<(), DigestError> {
        self.inner.try_update(bytes)
    }

    /// Finalize and return the [`Sha512Digest`], consuming this hasher.
    ///
    /// # Errors
    ///
    /// Returns [`DigestError::InputTooLong`] if any update overflowed the FIPS 180-4 length bound.
    pub fn try_finalize(self) -> Result<Sha512Digest, DigestError> {
        self.inner.try_finalize().map(Sha512Digest::from_bytes)
    }
}

fn try_sha256_with_max_bytes(bytes: &[u8], max_bytes: u64) -> Result<Sha256Digest, DigestError> {
    let mut hasher = Sha256Hasher::with_max_bytes(max_bytes);
    hasher.try_update(bytes)?;
    hasher.try_finalize().map(Sha256Digest::from_bytes)
}

fn try_sha256_domain_with_max_bytes(
    domain: DomainTag<'_>,
    bytes: &[u8],
    max_bytes: u64,
) -> Result<Sha256Digest, DigestError> {
    let mut hasher = Sha256DomainHasher::try_with_max_bytes(domain, max_bytes)?;
    hasher.try_update(bytes)?;
    hasher.try_finalize()
}

fn try_sha512_with_max_bytes(bytes: &[u8], max_bytes: u128) -> Result<Sha512Digest, DigestError> {
    let mut hasher = Sha512Hasher::with_max_bytes(max_bytes);
    hasher.try_update(bytes)?;
    hasher.try_finalize().map(Sha512Digest::from_bytes)
}

fn try_sha384_with_max_bytes(bytes: &[u8], max_bytes: u128) -> Result<Sha384Digest, DigestError> {
    let mut hasher = Sha384Hasher::with_max_bytes(max_bytes);
    hasher.try_update(bytes)?;
    hasher.try_finalize().map(Sha384Digest::from_bytes)
}

fn try_sha512_parts_into_with_max_bytes(
    parts: &[&[u8]],
    out: &mut [u8; 64],
    max_bytes: u128,
) -> Result<(), DigestError> {
    let mut hasher = Sha512Hasher::with_max_bytes(max_bytes);
    for part in parts {
        hasher.try_update(part)?;
    }
    hasher.try_finalize_into(out)
}

fn try_sha384_parts_into_with_max_bytes(
    parts: &[&[u8]],
    out: &mut [u8; 48],
    max_bytes: u128,
) -> Result<(), DigestError> {
    let mut hasher = Sha384Hasher::with_max_bytes(max_bytes);
    for part in parts {
        hasher.try_update(part)?;
    }
    hasher.try_finalize_into(out)
}

fn try_sha512_parts_with_max_bytes(
    parts: &[&[u8]],
    max_bytes: u128,
) -> Result<Sha512Digest, DigestError> {
    let mut out = [0u8; 64];
    try_sha512_parts_into_with_max_bytes(parts, &mut out, max_bytes)?;
    Ok(Sha512Digest::from_bytes(out))
}

fn try_sha384_parts_with_max_bytes(
    parts: &[&[u8]],
    max_bytes: u128,
) -> Result<Sha384Digest, DigestError> {
    let mut out = [0u8; 48];
    try_sha384_parts_into_with_max_bytes(parts, &mut out, max_bytes)?;
    Ok(Sha384Digest::from_bytes(out))
}

fn try_sha512_domain_with_max_bytes(
    domain: DomainTag<'_>,
    bytes: &[u8],
    max_bytes: u128,
) -> Result<Sha512Digest, DigestError> {
    let mut hasher = Sha512Hasher::with_max_bytes(max_bytes);
    hasher.try_update(domain.as_bytes())?;
    hasher.try_update(bytes)?;
    hasher.try_finalize().map(Sha512Digest::from_bytes)
}

fn try_sha512_domain_parts_with_max_bytes(
    domain: DomainTag<'_>,
    parts: &[&[u8]],
    max_bytes: u128,
) -> Result<Sha512Digest, DigestError> {
    let mut hasher = Sha512Hasher::with_max_bytes(max_bytes);
    hasher.try_update(domain.as_bytes())?;
    for part in parts {
        hasher.try_update(part)?;
    }
    hasher.try_finalize().map(Sha512Digest::from_bytes)
}

/// Compute the SHA-256 digest of `bytes` (FIPS 180-4 algorithm; not CMVP-validated), returning
/// an error instead of a sentinel digest if `bytes` exceeds the FIPS 180-4 length bound.
///
/// # Errors
///
/// Returns [`DigestError::InputTooLong`] if `bytes.len()` exceeds `(2^64 - 1) / 8` bytes.
pub fn try_sha256(bytes: &[u8]) -> Result<Sha256Digest, DigestError> {
    try_sha256_with_max_bytes(bytes, MAX_SHA256_BYTES)
}

/// Compute a streaming domain-separated SHA-256 digest over a validated NUL-terminated
/// [`DomainTag`] without allocating a combined buffer, counting the domain-prefix bytes toward
/// the FIPS 180-4 length bound.
///
/// # Errors
///
/// Returns [`DigestError::InputTooLong`] if `domain.as_bytes().len() + bytes.len()` exceeds
/// `(2^64 - 1) / 8` bytes.
pub fn try_sha256_domain(domain: DomainTag<'_>, bytes: &[u8]) -> Result<Sha256Digest, DigestError> {
    try_sha256_domain_with_max_bytes(domain, bytes, MAX_SHA256_BYTES)
}

/// Compute the domain-separated SHA-256 digest of a content-addressed storage object, preserving
/// length-overflow errors.
///
/// # Errors
///
/// Returns [`DigestError::InputTooLong`] if the domain prefix plus `payload` exceeds
/// `(2^64 - 1) / 8` bytes.
pub fn try_digest_cas_object(payload: &[u8]) -> Result<Sha256Digest, DigestError> {
    try_sha256_domain(DOMAIN_CAS_OBJECT_SHA256_TAG, payload)
}

/// Compute the domain-separated SHA-256 digest of canonical MCJ-1 authorization input bytes,
/// preserving length-overflow errors.
///
/// # Errors
///
/// Returns [`DigestError::InputTooLong`] if the domain prefix plus `canonical_bytes` exceeds
/// `(2^64 - 1) / 8` bytes.
pub fn try_digest_authz_input(canonical_bytes: &[u8]) -> Result<Sha256Digest, DigestError> {
    try_sha256_domain(DOMAIN_AUTHZ_INPUT_SHA256_TAG, canonical_bytes)
}

/// Compute the domain-separated SHA-256 digest of canonical MCJ-1 authorization policy-set
/// snapshot bytes, preserving length-overflow errors.
///
/// # Errors
///
/// Returns [`DigestError::InputTooLong`] if the domain prefix plus `canonical_bytes` exceeds
/// `(2^64 - 1) / 8` bytes.
pub fn try_digest_authz_policy_snapshot(
    canonical_bytes: &[u8],
) -> Result<Sha256Digest, DigestError> {
    try_sha256_domain(DOMAIN_AUTHZ_POLICY_SNAPSHOT_SHA256_TAG, canonical_bytes)
}

/// Compute the domain-separated SHA-256 digest of canonical MCJ-1 authorization schema snapshot
/// bytes, preserving length-overflow errors.
///
/// # Errors
///
/// Returns [`DigestError::InputTooLong`] if the domain prefix plus `canonical_bytes` exceeds
/// `(2^64 - 1) / 8` bytes.
pub fn try_digest_authz_schema_snapshot(
    canonical_bytes: &[u8],
) -> Result<Sha256Digest, DigestError> {
    try_sha256_domain(DOMAIN_AUTHZ_SCHEMA_SNAPSHOT_SHA256_TAG, canonical_bytes)
}

/// Compute the domain-separated SHA-256 digest of canonical MCJ-1 authorization entity-store
/// snapshot bytes, preserving length-overflow errors.
///
/// # Errors
///
/// Returns [`DigestError::InputTooLong`] if the domain prefix plus `canonical_bytes` exceeds
/// `(2^64 - 1) / 8` bytes.
pub fn try_digest_authz_entities_snapshot(
    canonical_bytes: &[u8],
) -> Result<Sha256Digest, DigestError> {
    try_sha256_domain(DOMAIN_AUTHZ_ENTITIES_SNAPSHOT_SHA256_TAG, canonical_bytes)
}

/// Compute the SHA-512 digest of `bytes` (FIPS 180-4 algorithm; not CMVP-validated), returning
/// an error instead of a sentinel digest if `bytes` exceeds the FIPS 180-4 128-bit bit-length
/// bound.
///
/// # Errors
///
/// Returns [`DigestError::InputTooLong`] if `bytes.len()` exceeds `(2^128 - 1) / 8` bytes.
pub fn try_sha512(bytes: &[u8]) -> Result<Sha512Digest, DigestError> {
    try_sha512_with_max_bytes(bytes, MAX_SHA512_BYTES)
}

/// Compute the SHA-384 digest of `bytes` (FIPS 180-4 algorithm; not CMVP-validated), returning
/// an error instead of a sentinel digest if `bytes` exceeds the FIPS 180-4 128-bit bit-length
/// bound.
///
/// # Errors
///
/// Returns [`DigestError::InputTooLong`] if `bytes.len()` exceeds `(2^128 - 1) / 8` bytes.
pub fn try_sha384(bytes: &[u8]) -> Result<Sha384Digest, DigestError> {
    try_sha384_with_max_bytes(bytes, MAX_SHA512_BYTES)
}

/// Compute a streaming SHA-512 digest over multiple byte slices and write the 64-byte result
/// directly into caller-owned storage `out`.
///
/// Internal hasher state and staging buffers are scrubbed on drop (safe-Rust best effort) so
/// callers deriving key material can target a drop-scrubbed output buffer without copying through
/// an unguarded digest value. On error, `out` is left unmodified.
///
/// # Errors
///
/// Returns [`DigestError::InputTooLong`] if the cumulative byte length across `parts` exceeds
/// `(2^128 - 1) / 8` bytes.
pub fn try_sha512_parts_into(parts: &[&[u8]], out: &mut [u8; 64]) -> Result<(), DigestError> {
    try_sha512_parts_into_with_max_bytes(parts, out, MAX_SHA512_BYTES)
}

/// Compute a streaming SHA-384 digest over multiple byte slices and write the 48-byte result
/// directly into caller-owned storage `out`.
///
/// Internal hasher state and staging buffers are scrubbed on drop (safe-Rust best effort) so
/// callers deriving key material can target a drop-scrubbed output buffer without copying through
/// an unguarded digest value. On error, `out` is left unmodified.
///
/// # Errors
///
/// Returns [`DigestError::InputTooLong`] if the cumulative byte length across `parts` exceeds
/// `(2^128 - 1) / 8` bytes.
pub fn try_sha384_parts_into(parts: &[&[u8]], out: &mut [u8; 48]) -> Result<(), DigestError> {
    try_sha384_parts_into_with_max_bytes(parts, out, MAX_SHA512_BYTES)
}

/// Compute a streaming SHA-512 digest over multiple byte slices without allocating a concatenated
/// buffer.
///
/// # Errors
///
/// Returns [`DigestError::InputTooLong`] if the cumulative byte length across `parts` exceeds
/// `(2^128 - 1) / 8` bytes.
pub fn try_sha512_parts(parts: &[&[u8]]) -> Result<Sha512Digest, DigestError> {
    try_sha512_parts_with_max_bytes(parts, MAX_SHA512_BYTES)
}

/// Compute a streaming SHA-384 digest over multiple byte slices without allocating a concatenated
/// buffer.
///
/// # Errors
///
/// Returns [`DigestError::InputTooLong`] if the cumulative byte length across `parts` exceeds
/// `(2^128 - 1) / 8` bytes.
pub fn try_sha384_parts(parts: &[&[u8]]) -> Result<Sha384Digest, DigestError> {
    try_sha384_parts_with_max_bytes(parts, MAX_SHA512_BYTES)
}

/// Compute a streaming domain-separated SHA-512 digest over a validated NUL-terminated
/// [`DomainTag`] without allocating a combined buffer, counting the domain-prefix bytes toward
/// the FIPS 180-4 128-bit bit-length bound.
///
/// # Errors
///
/// Returns [`DigestError::InputTooLong`] if `domain.as_bytes().len() + bytes.len()` exceeds
/// `(2^128 - 1) / 8` bytes.
pub fn try_sha512_domain(domain: DomainTag<'_>, bytes: &[u8]) -> Result<Sha512Digest, DigestError> {
    try_sha512_domain_with_max_bytes(domain, bytes, MAX_SHA512_BYTES)
}

/// Compute a streaming domain-separated SHA-512 digest over a validated NUL-terminated
/// [`DomainTag`] followed by `parts`, without allocating a combined buffer, counting the
/// domain-prefix bytes and every part toward the FIPS 180-4 128-bit bit-length bound.
///
/// # Framing contract
///
/// `parts` are fed consecutively into the hasher with **no automatic delimiters or length
/// prefixes** inserted between elements. For structured inputs with variable-length fields,
/// callers must supply unambiguous framing (for example, explicit length prefixes or fixed-size
/// encodings) so distinct field tuples cannot collide on identical concatenated bytes.
///
/// # Errors
///
/// Returns [`DigestError::InputTooLong`] if `domain.as_bytes().len()` plus the cumulative length
/// of `parts` exceeds `(2^128 - 1) / 8` bytes.
pub fn try_sha512_domain_parts(
    domain: DomainTag<'_>,
    parts: &[&[u8]],
) -> Result<Sha512Digest, DigestError> {
    try_sha512_domain_parts_with_max_bytes(domain, parts, MAX_SHA512_BYTES)
}

/// Compute the domain-separated SHA-512 digest of canonical MCJ-1 plan bytes, preserving
/// length-overflow errors.
///
/// # Errors
///
/// Returns [`DigestError::InputTooLong`] if the domain prefix plus `canonical_bytes` exceeds
/// `(2^128 - 1) / 8` bytes.
pub fn try_digest_plan_canonical(canonical_bytes: &[u8]) -> Result<Sha512Digest, DigestError> {
    try_sha512_domain(DOMAIN_PLAN_CANONICAL_SHA512_TAG, canonical_bytes)
}

/// Compute the SHA-256 digest of `bytes` (FIPS 180-4 algorithm; not CMVP-validated).
///
/// # Bounded-Use Compatibility Note
///
/// This infallible entry point is retained for source compatibility with size-capped in-memory
/// callers only. If the input length ever exceeds the FIPS 180-4 limit (`(2^64 - 1) / 8` bytes),
/// finalization falls back to an all-zero sentinel digest rather than reporting an error.
/// Prefer [`try_sha256`] for new callers and any unrestricted or streaming interface; downstream
/// caller migration is tracked separately.
#[must_use]
pub fn sha256(bytes: &[u8]) -> Sha256Digest {
    let mut hasher = Sha256Hasher::new();
    hasher.update(bytes);
    Sha256Digest::from_bytes(hasher.finalize())
}

/// Compute the SHA-512 digest of `bytes` (FIPS 180-4 algorithm; not CMVP-validated).
///
/// # Bounded-Use Compatibility Note
///
/// This infallible entry point is retained for source compatibility with size-capped in-memory
/// callers. On 64-bit platforms a single in-memory slice cannot reach the FIPS 180-4 SHA-512
/// ceiling (`(2^128 - 1) / 8` bytes), and the underlying hasher uses checked arithmetic that
/// falls back to an all-zero sentinel digest only on overflow. Prefer [`try_sha512`] for new
/// callers and any unrestricted or streaming interface; downstream caller migration is tracked
/// separately.
#[must_use]
pub fn sha512(bytes: &[u8]) -> Sha512Digest {
    let mut hasher = Sha512Hasher::new();
    hasher.update(bytes);
    Sha512Digest::from_bytes(hasher.finalize())
}

/// Compute the SHA-384 digest of `bytes` (FIPS 180-4 algorithm; not CMVP-validated).
///
/// Prefer [`try_sha384`] for new callers and streaming interfaces.
#[must_use]
pub fn sha384(bytes: &[u8]) -> Sha384Digest {
    let mut hasher = Sha384Hasher::new();
    hasher.update(bytes);
    Sha384Digest::from_bytes(hasher.finalize())
}

/// Compute the SHA3-512 digest of `bytes` (FIPS 202 algorithm; not CMVP-validated) and write the
/// 64-byte result directly into caller-owned storage `out`.
///
/// Internal sponge state and staging buffers are scrubbed on drop (safe-Rust best effort) so
/// callers combining secret material can target a drop-scrubbed output buffer without copying
/// through an unguarded digest value.
pub fn sha3_512_into(bytes: &[u8], out: &mut [u8; 64]) {
    let mut hasher = Sha3_512Hasher::new();
    hasher.update(bytes);
    hasher.finalize_into(out);
}

/// Compute the SHA3-512 digest of `bytes` (FIPS 202 algorithm; not CMVP-validated).
#[must_use]
pub fn sha3_512(bytes: &[u8]) -> Sha3_512Digest {
    let mut out = [0u8; 64];
    sha3_512_into(bytes, &mut out);
    Sha3_512Digest::from_bytes(out)
}

/// Compute a streaming domain-separated SHA-512 digest over a validated NUL-terminated
/// [`DomainTag`] without allocating a combined buffer.
///
/// # Bounded-Use Compatibility Note
///
/// This infallible entry point is retained for source compatibility with size-capped in-memory
/// callers. On 64-bit platforms two in-memory slices cannot reach the FIPS 180-4 SHA-512 ceiling
/// (`(2^128 - 1) / 8` bytes), and the underlying hasher uses checked arithmetic that falls back
/// to an all-zero sentinel digest only on overflow. Prefer [`try_sha512_domain`] for new callers
/// and any unrestricted or streaming interface; downstream caller migration is tracked separately.
#[must_use]
pub fn sha512_domain(domain: DomainTag<'_>, bytes: &[u8]) -> Sha512Digest {
    let mut hasher = Sha512Hasher::new();
    hasher.update(domain.as_bytes());
    hasher.update(bytes);
    Sha512Digest::from_bytes(hasher.finalize())
}

/// Compute the domain-separated SHA-512 digest of canonical MCJ-1 plan bytes.
///
/// # Bounded-Use Compatibility Note
///
/// Retained for source compatibility with size-capped plan payloads; see [`sha512_domain`] and
/// prefer [`try_digest_plan_canonical`] for new callers.
#[must_use]
pub fn digest_plan_canonical(canonical_bytes: &[u8]) -> Sha512Digest {
    sha512_domain(DOMAIN_PLAN_CANONICAL_SHA512_TAG, canonical_bytes)
}

/// Compute a streaming domain-separated SHA-256 digest over a validated NUL-terminated
/// [`DomainTag`] without allocating a combined buffer.
///
/// # Bounded-Use Compatibility Note
///
/// This infallible entry point is retained for source compatibility with size-capped in-memory
/// callers only. If the combined domain prefix and payload length ever exceeds the FIPS 180-4
/// limit (`(2^64 - 1) / 8` bytes), finalization falls back to an all-zero sentinel digest rather
/// than reporting an error. Prefer [`try_sha256_domain`] for new callers and any unrestricted or
/// streaming interface; downstream caller migration is tracked separately.
#[must_use]
pub fn sha256_domain(domain: DomainTag<'_>, bytes: &[u8]) -> Sha256Digest {
    let mut hasher = Sha256Hasher::new();
    hasher.update(domain.as_bytes());
    hasher.update(bytes);
    Sha256Digest::from_bytes(hasher.finalize())
}

/// Compute the domain-separated SHA-256 digest of a content-addressed storage object.
///
/// # Bounded-Use Compatibility Note
///
/// Retained for source compatibility with size-capped object payloads; see [`sha256_domain`] and
/// prefer [`try_digest_cas_object`] for new callers.
#[must_use]
pub fn digest_cas_object(payload: &[u8]) -> Sha256Digest {
    sha256_domain(DOMAIN_CAS_OBJECT_SHA256_TAG, payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        assert_eq!(
            sha256(b"").to_hex(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256(b"abc").to_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").to_hex(),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn sha512_matches_nist_fips_180_4_vectors() {
        assert_eq!(
            sha512(b"").to_hex(),
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        );
        assert_eq!(
            sha512(b"abc").to_hex(),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(
            sha512(b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu").to_hex(),
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
        );
    }

    #[test]
    fn sha3_512_matches_nist_fips_202_vectors() {
        assert_eq!(
            sha3_512(b"").to_hex(),
            "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
        );
        assert_eq!(
            sha3_512(b"abc").to_hex(),
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        );
        // 200-byte multi-block input (crosses 72-byte rate boundary twice).
        let msg = [0xa3u8; 200];
        assert_eq!(
            sha3_512(&msg).to_hex(),
            "e76dfad22084a8b1467fcf2ffa58361bec7628edf5f3fdc0e4805dc48caeeca81b7c13c30adf52a3659584739a2df46be589c51ca1a4a8416df6545a1ce8ba00"
        );
    }

    #[test]
    fn domain_separated_digests_match_exact_independent_kats() {
        assert_eq!(
            digest_plan_canonical(b"").to_hex(),
            "5250a024edc716c4576a4de376b73b349989bb72b6dc2bb94568970e493bb1d149c48ec1329df7e7c8e923bf237e5823db679e666f7a77aaf89128b6abb93831"
        );
        let payload = b"{\"schema_version\":1}";
        assert_eq!(
            digest_plan_canonical(payload).to_hex(),
            "8717b820fdf2bbc0fed0faf98805b43a9915ea68d45307183e0295de4ec71a3e230d8a80835039d90090d5c71230380dacca82dd0cfd71a6b9882c7fb4b157c8"
        );
        assert_ne!(digest_plan_canonical(payload), sha512(payload));
        assert_eq!(
            sha512_domain(DOMAIN_PLAN_CANONICAL_SHA512_TAG, payload),
            digest_plan_canonical(payload)
        );
        assert_eq!(
            sha256_domain(DOMAIN_CAS_OBJECT_SHA256_TAG, payload),
            digest_cas_object(payload)
        );
        let mut combined = alloc::vec::Vec::with_capacity(
            DOMAIN_CAS_OBJECT_SHA256_TAG.as_bytes().len() + payload.len(),
        );
        combined.extend_from_slice(DOMAIN_CAS_OBJECT_SHA256_TAG.as_bytes());
        combined.extend_from_slice(payload);
        assert_eq!(
            sha256_domain(DOMAIN_CAS_OBJECT_SHA256_TAG, payload),
            sha256(&combined)
        );
        assert_ne!(
            sha256_domain(DOMAIN_CAS_OBJECT_SHA256_TAG, payload),
            sha256(payload)
        );
        let tag_a = DomainTag::new(b"munio:test:a:sha256:v1\0");
        let tag_b = DomainTag::new(b"munio:test:b:sha256:v1\0");
        assert!(tag_a.is_ok());
        assert!(tag_b.is_ok());
        if let (Ok(a), Ok(b)) = (tag_a, tag_b) {
            assert_ne!(sha256_domain(a, payload), sha256_domain(b, payload));
            assert_ne!(sha512_domain(a, payload), sha512_domain(b, payload));
        }
        assert_eq!(
            DomainTag::new(b"munio:test:unterminated"),
            Err(DomainTagError::MissingPrefixOrTrailingNul)
        );
        assert_eq!(
            DomainTag::new(b"munio:test\0interior\0"),
            Err(DomainTagError::InteriorNul { index: 10 })
        );

        assert_eq!(
            digest_cas_object(b"").to_hex(),
            "607bf03f48054224b037ab4ad40dfee7d603576ffba07e50e94c87a843cad2d9"
        );
        assert_eq!(
            digest_cas_object(b"hello").to_hex(),
            "c3ac29c9ae9d7b2be464ea2767ade435b66e56bc27233607db7bc34158912138"
        );
        assert_ne!(digest_cas_object(payload), sha256(payload));
    }

    #[test]
    fn padding_and_rate_boundary_lengths_match_independent_kats() {
        assert_eq!(
            sha256(&[b'a'; 55]).to_hex(),
            "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"
        );
        assert_eq!(
            sha256(&[b'a'; 56]).to_hex(),
            "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"
        );
        assert_eq!(
            sha256(&[b'a'; 63]).to_hex(),
            "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34"
        );
        assert_eq!(
            sha256(&[b'a'; 64]).to_hex(),
            "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"
        );
        assert_eq!(
            sha256(&[b'a'; 65]).to_hex(),
            "635361c48bb9eab14198e76ea8ab7f1a41685d6ad62aa9146d301d4f17eb0ae0"
        );

        assert_eq!(
            sha512(&[b'b'; 111]).to_hex(),
            "419c4a5a61a60515b115bc4c67f412b9d5e3a9b044451cccf91fd9cf917ff1488c05942ea6598d2fc40183befd85786cff8ac0bcd5fd7fff666968a198f22e21"
        );
        assert_eq!(
            sha512(&[b'b'; 112]).to_hex(),
            "fd29e3caf85c0e469f0f157a3d8dad942e776c4cf8fcd1e10fc5592af6024ade7e2c163a127cee9f6053311cae50c40d682260c8f1d4d2b63608a55a66e44f1d"
        );
        assert_eq!(
            sha512(&[b'b'; 127]).to_hex(),
            "1fb5054735807a95088312066bdd2acec2eb8f65454bf77873cdf93998f79c75fc0f229ab4a8ffe0bfd5310a3357272adcecb378d1f310ee43ed4a0634c6e5b8"
        );
        assert_eq!(
            sha512(&[b'b'; 128]).to_hex(),
            "fef679bea370b59c774dc497fa4435b9bd0e1d7f54dc24b4d0a55c16190d6e17da48c744ce7475b13565f533aab813430258db6734fb6acabc8549f9c35a7d1a"
        );
        assert_eq!(
            sha512(&[b'b'; 129]).to_hex(),
            "f2614faf8a38a9f4a8724556fb3757459e1e8a4780edb8cd071b5c57177019225fb06a530b88d0ab3639a62bf9b8e80bbe127cb23ce7e836c10cf8dbada192d5"
        );

        assert_eq!(
            sha3_512(&[b'c'; 71]).to_hex(),
            "1ce902a1b74ff0bae8f074e36b67823b15330dde7ca5c06bca266afecbaf5c6549c55e95be2cf6598b32358b79efcdc2a9d8685b554731b127f18c88834659c0"
        );
        assert_eq!(
            sha3_512(&[b'c'; 72]).to_hex(),
            "5f8bf33d230993483383cb13309189a753a339ed96790f79b456e1ae0bc3666006c566223cb44b6cfad75d5d8a582016360fb287c836f603a6735731e3866082"
        );
        assert_eq!(
            sha3_512(&[b'c'; 73]).to_hex(),
            "4f79776137117fd4dfbf65adbb1249af2309351f187193ece1f2ab6fe803597556a35d148debf1d303942fdfc0d06e157051cd10b5322ca2f11e8e42f1d9906b"
        );
    }

    #[test]
    fn streaming_multi_chunk_and_empty_updates_match_single_shot() {
        let data = b"0123456789abcdef".repeat(20);
        for chunk_size in [1usize, 7, 13, 64, 72, 128] {
            let mut h256 = Sha256Hasher::new();
            let mut h512 = Sha512Hasher::new();
            let mut h3 = Sha3_512Hasher::new();
            h256.update(b"");
            h512.update(b"");
            h3.update(b"");
            for chunk in data.chunks(chunk_size) {
                h256.update(chunk);
                h256.update(b"");
                h512.update(chunk);
                h512.update(b"");
                h3.update(chunk);
                h3.update(b"");
            }
            assert_eq!(Sha256Digest::from_bytes(h256.finalize()), sha256(&data));
            assert_eq!(Sha512Digest::from_bytes(h512.finalize()), sha512(&data));
            assert_eq!(Sha3_512Digest::from_bytes(h3.finalize()), sha3_512(&data));
        }
    }

    #[test]
    fn nist_cavp_one_million_a_long_message_vectors() {
        let chunk = [b'a'; 1000];
        let mut h256 = Sha256Hasher::new();
        let mut h512 = Sha512Hasher::new();
        let mut h3 = Sha3_512Hasher::new();
        for _ in 0..1000 {
            h256.update(&chunk);
            h512.update(&chunk);
            h3.update(&chunk);
        }
        assert_eq!(
            Sha256Digest::from_bytes(h256.finalize()).to_hex(),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
        assert_eq!(
            Sha512Digest::from_bytes(h512.finalize()).to_hex(),
            "e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973ebde0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b"
        );
        assert_eq!(
            Sha3_512Digest::from_bytes(h3.finalize()).to_hex(),
            "3c3a876da14034ab60627c077bb98f7e120a2a5370212dffb3385a18d4f38859ed311d0a9d5141ce9cc5c66ee689b266a8aa18ace8282a0e0db596c90b0a7b87"
        );
    }

    #[test]
    fn boundary_length_byte_vectors_match_reference_digests() {
        // Cross-check SHA-256 (64-byte block, 55/56 padding split),
        // SHA-512 (128-byte block, 111/112 padding split), and
        // SHA3-512 (72-byte Keccak rate) across every block/rate boundary.
        let cases: &[(usize, &str, &str, &str)] = &[
            (
                55,
                "bf914f015cb740a4f6e96e8fa7f74f2176690cbd8a680c31edaabe960010aac2",
                "eaf2985b1b655227ae381b5b98c0930f05fd867bdf3b961b62dd2652ead9dcb3a811b579595212bc375c61e52b473f5a4022e3a62a670b105750472d5d4b01ac",
                "5c875c29ee6521d4780ef6f3c8749cd08608ed3b5382f6b2fe41a8cd8aa7603f621f42974c640761c4ecb36624e801ae27da06895f0ea7ab2d8f5363f12149a6",
            ),
            (
                56,
                "00d0a20468c67ad008bc2eedefc80807244fe8ac10cd8b80daf4a4131507c7b9",
                "05aa0eb32a14358b57683cd4f1960109d99c6ee413337181e79f3a3da7bd5123020c1662eaf733db817a7beef3a64d0322bc2a3ee9b9dfb36fc9dac410ed127c",
                "93ecc8805ee9c008182934aeb18010a73e6112e0ca82ffe1972773086d447d409bd96608e5fa0d7f5a381fb0ff214d4ffa82d92bde69d1a281912d383293d876",
            ),
            (
                63,
                "3c1b4a8e85b28e59cebfd68ebd452e369762511123db8b33ca25c2b48c87e4e7",
                "bcafb584320bf979339888613a7c7879176e0c77f48cc97e3d2817a164992e53cd9cdbf1a4a36cb637949797bb9278ce5bf3679c1554ba45d3acbf807d704bc8",
                "3cbac76f6ce6ffa3c71fc0a7cacbed20c7ee9f3706c2dcd98406ec648839a73593b67f270683118c41f4ad665b9c0411f765d6087563900c1c4b750acc798a5c",
            ),
            (
                64,
                "b3789bd66f7c59090ef934647fa6fd1b0c559d4b883df09800c88e543cc538c0",
                "1470a5ccb4a4b9c650ae8b3ec4cfa37e367014b2a4dc0ff674eb9367b73458da85411eef90c30856c03d6a277d24ab3b78c3670f04ed9aa3835d0747c400c46f",
                "a8d35888b8080f4a54e9a3f6807f8110ce1aa72c92d52b1e467283ced031633dab902f9624b3f74f875119e43dfbf7e9528166e25c4814b585d8101f8c5b950d",
            ),
            (
                65,
                "a003c517e5f4e35f2ab551b38a0e68389f8bb3073c8abe920d4d7e9d4a7324e2",
                "fa97f72b65f0195b50d5a6f31dc572861aee91cc96154a6622140b89e35b37cf7df22e7abf27fe9a28c4a480d2b42caf8b61bf018bdf94bd772d9f7335398a22",
                "04322a49a8bce6a5d5bc98f9b7039e4de477be9251380e3119ad0c44969d6a712b557a5936e43f729be731c4767a9950f23b3a586a64612ff1c34d63aa28eed8",
            ),
            (
                71,
                "ab922da907960cd4e4e61927a23b2579f4173dc4f6892e0bee2d344700f0cc46",
                "e8c9f4c24c8e104f4f229d07e44bc02f39e10b0797ed9954e7746a9e66afaa3b4e6e0fefae934ea01f30893bcffcd10b7f98733edaf93c5c1f703479e0adbf81",
                "cee5e3ec5306fe9eebf716ae8e10bd5b91f1116822f0a87813af422af64c64f4ae492cfdd77ba7e208422391c76147e01356a8b7204fbbb84cab1b2de9aacbf4",
            ),
            (
                72,
                "a5bdc1c733f46f93fa7b9cf424a6c423b6c9d6a5ea9290297ec3e70eabb160e0",
                "2ffb0cfce06fe89abdb0108c4fbf98e50e8fbc740b8443c04b9b930d7720cdfcdf47828ab5a3026c3de7d7e9abdc6473e5ec178c4cee7bc177994d1099cbc569",
                "6c5a18a2fb7a69098818b4a3db68098ac28191af44c4bf8f38501e8ad249613edef4b5bd3f2b4ac1fbceff32f98f33418c7c86820fc70d6f898f46e1fda9078a",
            ),
            (
                73,
                "f14b6b85061cff95fb351835655db4747d86ac4073e1d7357ae9b4f0ffb27e41",
                "5bb45954d1c0af5bc44241a75877c9db0a68ee596fbe2ecb5af9cd3bdfe7e715a4833c6f0beadf6d9cfa7a621373e9e8cad3310aac7bc85531a39a23a6dc1de9",
                "ac0c6c9f1d71d71040db68279f4143bb7e98039249d842e84771978338da7bc5834e41f2f03944399961108f0da82ee3fe5f782b60f1525235962c9e1a338c4e",
            ),
            (
                111,
                "3c4c57337292b844062ab0c2dab52807ec8d4bd57376a6dad7e8586a4da946d6",
                "ba6a4a162e1af6202dbec059473edc7abe16c7503c43b88fbdd5c441d9eac0376aede3db9c423fff276073c08bb20b106fe17e147911f1565d2ea135a41c5f07",
                "f4fa7a77b61de65df8fc8ee9a6e50725b1405ac4390737636d4c759445150ee2feac08821a7835d7e41754a02644a497cf220b1277694d17da7b3d5b2722b74b",
            ),
            (
                112,
                "ddc95cd64d6a370d82339ee7d18cbcca28a19c594d47aa53a6d0c307a3af6e6c",
                "ec57c7981e53d79c7c37ed042af6cc3bbef5479def17d34049243312e0dfad04469ce856da3f03794272f9b9dcf8925aafa65b2c179875aa5b0649be5678e26e",
                "93447229bc0813a1671689e868f7f07307d1d783835c33cb54cb09f6798eee5c271f615b765b4be4300dfb9166e5e63cd20d92f04c12d8b4514e0ae3ef3a1176",
            ),
            (
                127,
                "99cbfc255a5517b9c493a8a2b214b7f27bbf67d26b9df946ef19cf31a1490988",
                "a957264dccd762c660c1b14c587ef3adf7813ea20a15ecc87b4b6355400d3be507a254eaa7d5847620fc76ba1444a7a0de9fccd2c77f85e4362d3f8b34263fd4",
                "b687eeede932ef3d953eaf8d6c767ca1667401cd49512fa7162bdfc63069c3432fc62c4821ac1ad2ef7674ca51c23d3e8262b5fa7cb7655720f5648f9f075778",
            ),
            (
                128,
                "88d13d4dadf6d93ee67daf4dba4a7dd9c99ffde5629cc0b986a48dbfb641f536",
                "a7356640cbe6b8d32a24effb945b4ba9fbebd053af0ac77dbcf00811c181cbe751b408469a40baadd3be78bd4a24f54b8ab3e5a6c13cc22b92b99b554ccab462",
                "17ee11ac85681b0e9d2271a4af6149c6d51d4b91f03a242f93072a94f1c80c02042d7086b8b3772b8cb63a3d1a429cdfc27dd10cb1e7a244de431fbd5e9f9035",
            ),
            (
                129,
                "6650615569f0ad8efb248abe2d04e951e947a07404be85d464ec947899e01ebd",
                "0f592932b7dfb69d7d06692fea79c2713dc5cc610768c27fc0ef48487f24648f99ed54cbf50e42fcdf5fb304dfef9b925dbaf284984b0c6bcb3062017067ddf3",
                "2e0b5ff3c723767d59cafcdfbbf6fbdf9972a6b6813208021c08f812747f3857a67ad05dd3882ef9cdebd01863991de0dc472162b4bbf556e2d55b662c6d224c",
            ),
            (
                144,
                "a3be26f3927af8e116b45621f9fa3b65b0d6b4d4538306df501aab722c1776f7",
                "ca3cd7b119267f7fb11de2ab2d08bf8b832d3ee2473de86405b911949b051c4260d6678bc759c7d068b4783c9a8d36162ed66f55aa63f7bef3e787fb5efd9723",
                "8838da0f4b46915df58168754c31c6053880f5c1065b7ac9a2d15378cb8ef4a49b251995299d4ed940e07e135c5a7ac72d25193b081da120716a3e132da510f0",
            ),
            (
                145,
                "3a8d4d48191a5a8e5817109514853e5a977b3058b3136012f5525affc83608f1",
                "14056afe13d3f564ace92325026e706f11ba1133f9a39b1fd46a214534bc41ad7f79c24c251dfe6d2e5b0f79817e958507bf561f8805053ffecbe0ac1bc0c0b0",
                "2a592cc841b7f542f5c2cd5a2ee1e4616e160acb166ade0bb18deaccc9cd63292e7d963af52da5da4c082bf7d2b0ddd7957fb3a9c940eadc88f94dee505e3195",
            ),
        ];

        for &(len, expected_256, expected_512, expected_3_512) in cases {
            let msg: alloc::vec::Vec<u8> = (0..len)
                .map(|i| u8::try_from((i * 37 + 13) & 0xff).unwrap_or(0))
                .collect();
            assert_eq!(sha256(&msg).to_hex(), expected_256, "sha256 len={len}");
            assert_eq!(sha512(&msg).to_hex(), expected_512, "sha512 len={len}");
            assert_eq!(
                sha3_512(&msg).to_hex(),
                expected_3_512,
                "sha3_512 len={len}"
            );
        }
    }

    #[test]
    fn chained_1000_round_regression_vectors() {
        // SHA-256 1000-round chained regression vector.
        let seed256 = *sha256(b"munio-cavp-monte-carlo-seed").as_bytes();
        let mut md256 = [seed256, seed256, seed256];
        for _ in 0..1000 {
            let mut h = Sha256Hasher::new();
            h.update(&md256[0]);
            h.update(&md256[1]);
            h.update(&md256[2]);
            let nxt = h.finalize();
            md256 = [md256[1], md256[2], nxt];
        }
        assert_eq!(
            Sha256Digest::from_bytes(md256[2]).to_hex(),
            "7e3a35b26bf22804f748f9a2854ce8bccb41adf1364b0a9ce5d570047705666d"
        );

        // SHA-512 1000-round chained regression vector.
        let seed512 = *sha512(b"munio-cavp-monte-carlo-seed").as_bytes();
        let mut md512 = [seed512, seed512, seed512];
        for _ in 0..1000 {
            let mut h = Sha512Hasher::new();
            h.update(&md512[0]);
            h.update(&md512[1]);
            h.update(&md512[2]);
            let nxt = h.finalize();
            md512 = [md512[1], md512[2], nxt];
        }
        assert_eq!(
            Sha512Digest::from_bytes(md512[2]).to_hex(),
            "c5e316bdda3f57e9a99a145d2102e648b9241b67504788b67af86264123930dd2f08538fc0967584ac4117714c874904efcb3582afb35d3e9f90ec9c63ebc45f"
        );

        // SHA3-512 1000-round chained regression vector.
        let mut md3 = *sha3_512(b"munio-cavp-monte-carlo-seed").as_bytes();
        for _ in 0..1000 {
            md3 = *sha3_512(&md3).as_bytes();
        }
        assert_eq!(
            Sha3_512Digest::from_bytes(md3).to_hex(),
            "cbcf58320c99ab244964ca4f93ebc99515f0cd4b7413962e7d0edf57a1d96c71c9a752be85eb1bda7d4ea0ec0eeb776c1e2170255ee1e042953545aa46abe8f4"
        );
    }

    #[test]
    fn shavs_and_sha3vs_procedure_multi_checkpoint_regression_vectors() {
        // Two consecutive 1000-iteration SHAVS §6.4 procedure regression checkpoints for SHA-256
        // (self-seeded, cross-verified against FIPS 180-4 reference implementations).
        let mut seed256: [u8; 32] = [
            0x69, 0x91, 0x16, 0x75, 0x80, 0x94, 0x27, 0x01, 0x2c, 0x94, 0x93, 0x34, 0x17, 0x63,
            0x21, 0x00, 0x69, 0x91, 0x16, 0x75, 0x80, 0x94, 0x27, 0x01, 0x2c, 0x94, 0x93, 0x34,
            0x17, 0x63, 0x21, 0x00,
        ];
        let expected_sha256 = [
            "c996be5f524873b0f309c10afec2b71f5f4e9eb5f0b54f18041fddc2deb64dc0",
            "b712698e9866048d66f62e22aa6f4df83d73edfbe2ee1963dce4b8d920b15324",
        ];
        for expected in expected_sha256 {
            let mut md = [seed256, seed256, seed256];
            for _ in 0..1000 {
                let mut h = Sha256Hasher::new();
                h.update(&md[0]);
                h.update(&md[1]);
                h.update(&md[2]);
                let nxt = h.finalize();
                md = [md[1], md[2], nxt];
            }
            seed256 = md[2];
            assert_eq!(Sha256Digest::from_bytes(seed256).to_hex(), expected);
        }

        // Two consecutive 1000-iteration SHAVS §6.4 procedure regression checkpoints for SHA-512
        // (self-seeded, cross-verified against FIPS 180-4 reference implementations).
        let mut seed512 = [0u8; 64];
        for (idx, slot) in seed512.iter_mut().enumerate() {
            *slot = u8::try_from(idx).unwrap_or(0);
        }
        let expected_sha512 = [
            "705eb05e5ead3dc93a48ae3cd520a4e55039d211c5c918b01acc9dc771a975e373db56450bd86669d91bc778d0ff787126d65a7c4488726d282ddec806e579a7",
            "6509b027d011a9040c8f5f950a03a9deded7394f4cc76dc19d8d41a42971903f7853def9853f2a2ac3fb44d3333fcc5e90d79ab785b6d2f8e334e51a9ec80dea",
        ];
        for expected in expected_sha512 {
            let mut md = [seed512, seed512, seed512];
            for _ in 0..1000 {
                let mut h = Sha512Hasher::new();
                h.update(&md[0]);
                h.update(&md[1]);
                h.update(&md[2]);
                let nxt = h.finalize();
                md = [md[1], md[2], nxt];
            }
            seed512 = md[2];
            assert_eq!(Sha512Digest::from_bytes(seed512).to_hex(), expected);
        }

        // Two consecutive 1000-iteration SHA3VS §6.2.3 procedure regression checkpoints for SHA3-512
        // (self-seeded, cross-verified against FIPS 202 reference implementations).
        let mut seed3 = [0u8; 64];
        for (idx, slot) in seed3.iter_mut().enumerate() {
            *slot = u8::try_from(idx).unwrap_or(0);
        }
        let expected_sha3 = [
            "02f6ddb90085c1b49d453884477f50264b8cfbaa52a8c8d82fe9aa1adc4704ecd13b03cf2c3779d2746084b9089cc4d23cb66b704dac16263c3603f3ad6914b6",
            "744feace4870ebc43fd4b585bee10752de228184bfc78c78227a4fc015c55cc6ef473661206ee284327f39b62eb1b67d12ee6c2cc886ea119f723607619330e9",
        ];
        for expected in expected_sha3 {
            let mut md = seed3;
            for _ in 0..1000 {
                md = *sha3_512(&md).as_bytes();
            }
            seed3 = md;
            assert_eq!(Sha3_512Digest::from_bytes(seed3).to_hex(), expected);
        }
    }

    #[test]
    fn independent_hashlib_differential_corpus_and_streaming_boundaries() {
        fn xorshift64star_bytes(len: usize) -> alloc::vec::Vec<u8> {
            let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
            let mut out = alloc::vec::Vec::with_capacity(len);
            for _ in 0..len {
                state ^= state >> 12;
                state ^= state << 25;
                state ^= state >> 27;
                let byte =
                    u8::try_from(state.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56).unwrap_or(0);
                out.push(byte);
            }
            out
        }

        // Precomputed against an independent OpenSSL / Python hashlib implementation.
        let corpus: &[(usize, &str, &str, &str, &str)] = &[
            (
                0,
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
                "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
                "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26",
            ),
            (
                1,
                "9d1e0e2d9459d06523ad13e28a4093c2316baafe7aec5b25f30eba2e113599c4",
                "7d5d757ae15b98de35a81e794a617420734f4ab8ef87622a104bbfe5c299132ebc15b0e415f3c1db8d4e10e9afd15458",
                "9f7102ccf37b042af0a2f9d84ff258807b205c5c0d99da7ccd44ce0e7ee4d27465c19f66198a2afef699e0db38b5dfca0437df66e7f9140612296930a4881b2c",
                "e3c07e0dcd7b408668e011ad21385f8b74b384162f409cea0639b7672e30acf6d0b98141e35ee6316c3dce1014cea2acad2844e047a0a95e581a1d13c5329da8",
            ),
            (
                2,
                "b2e389f259b2094efe9ff16044c9e8a2b9f6159b13efad78dbee7fe90523d429",
                "9e0b5e247b861aa3f012cf247d38ff411691ce7e9280701756308bc7a5b51ed7a3b1848ab3b03f5c46f4f9b48d3fb775",
                "37f8acd56b6529e6426783a0d0f34e521d637b451ec955b4bb908d55d326dc9da6cb6df6e4b6814e1185b4e47dd739c4aac0b831a7ed42e80c45c16465e87a6c",
                "e911ed3addb64e6d19d65fe32366ca14224a1372cdc542f02ef3df0a2a090ad23804ee3c5a6c8b96b19fee707866305038f033f2858c005cd20d4961d91e398c",
            ),
            (
                7,
                "fe500bd0c8c73cf0c5a28cb48312fb4937a7b6ca862f9f42b9fde1f8fd0a58c3",
                "8a13ae598f3605357af04abe22c33b7a70ccbddccd0db65306dc5bff3a26b78c7eed90f5766e376f1876227e68916441",
                "4272500877c94e7a1817d1682137ef7145ca88c3680de9c2e82b11e51977ca9f83d14382749b7c559b586cde23609b23930b1269560b93633ccb768b0a2de41a",
                "b9f65fccc9b50d53f0621318054269d169140a6d2b0f3e4b999f8db1955b24e8f06611b0afbaf7208e6898e274e898cc435b943da8557759e4e5a4c6033e9a4d",
            ),
            (
                15,
                "a135fb6cff411ce7686661e59f4724af91b7ae644aee65d04320a2a5b04acbb6",
                "57cbe50d4d5bc9fe85bb4259144b0fcd6431d049eee684c55d713ab022acf19197bab227883ddd6027d7bfbd38395f78",
                "6b414e2824ab38e0dbbc111254a5df62f08002c908f6a4c6e0c54bd99ba03d6d35bde638b12df130de32ee7a74d20e61d653cdb492a7215a44e9e2182d861c9e",
                "7dc843cca83c7f223671699241d167b106187908b48ed69436db16b0fc3cd68872de7ddae4385e8c57fbf72bbd3e3ff75187ae70651bf88a1e81a5cc5bcc99bf",
            ),
            (
                31,
                "2cd076b75dc2a82643fea5d92bc75d801b3ed70c89d72c8426ff761772890768",
                "933f25a3c069282fe06bb9965409a117a578abd8a27a018f5ce721ba8a3eb4a54d5e86bffd91cff686bfb490031f99ba",
                "92e96f86743b03d7469300d229022ff91aec59575c64fd5639a21be0b37c19db91dd0ad179fcb6e58ba6a1899e86195ff7ff4214f5d1833605765a8ba2ed5b0c",
                "6cfa4d1e9471be5e6cc0425cc02a4b9f9eb05cdf29952dfb87c5875b6c2a7446ac0efb0718f4a0203a17fc67dcbfca9e3be7f168025407ba66ae404b4489af24",
            ),
            (
                55,
                "ef78f9727a25b6323f4ddfc1697fd8141720daf4fb25e704d8180719027cfbbe",
                "cd37ece13bf7548186a5388e394bf805143ae5823021a6dbbeed029fc14a05876b14229f52f8847a9cfc1b7268038be1",
                "5db1ca5efe09fa854751368411974b6143b5e9c3232f790d54945d794b7543caa5700d7b5d0dc06a3f6acf934c1f1876c158cb9102e763ac87959b6011bc9f1c",
                "9ffced81933609a343481e3880e74bbdeaccf9d0cddbe06853d717e84d1214d373eb3e26b0701dc461a6277ba611cc81a2079abe4c15a463c6371bc86794ca2b",
            ),
            (
                56,
                "b5d0510be758a696c7531d5a68389070640a8621e53e7204729ca46799a0470e",
                "bf41c7c6624fd856bc33945fc62dd87076b205b5bec4149dfbba2377d320ca5af4cb5a5a15a85ffb17986213e0496c31",
                "d32250212e362d616ba097fa4562f48da6651893a142f51a7aec7c321c46fe779c406d261e347fbdc9cb5a9858fa46bb52a62d4bac3fd935270d9eb4070b9a01",
                "22ab8b1f591c5a40ae22fc7c6d7bae027528e97a0b5a91f5f320aba1311c4228eb435ce9b2e7ad95fb45a317952f15a27dbe463e123bbf11a4e76ab1661af824",
            ),
            (
                63,
                "ea941ded3e82cd2699de4837e2ff06d074e5c6bdf543d04cf268ff5510a5de41",
                "d92a89c28bdbb0bd0ee4ad4d2c3470efb1baadf0e51f4ab93f49c4992191b005066422becacaf86b37b80507b9058e7c",
                "ec9fcb87e97e9317bde417a9bcbbdaebcb8d9278eca2220bf80999883a192dcb3f60cff1e8a5d6d2da7e30cb7540a08ce8b2cf1a9fecd16c3463731a024a820c",
                "89fdd73940a513a148abff0d1d1e4b5f1e1a715a3947d82ed94ef3a3a518f7090472f28a1b8dfa3613744120ef42ca29b88d207eb847b0776e465ef007c7a3dc",
            ),
            (
                64,
                "2e1d064ac109719f56ec15dd4a737863f644c3f5ba3c00b183648126f26cc03c",
                "57ff1f7f908a1a6c8251fe57ad55f66d2a126679485c80c8ee2ff3ee20f4925ecedde8d85fafc0f169b076145b51c53a",
                "11cc5b21a3ee070b9cd91a3051a985decb9a41a17cca22ccee6f400d89062d17fdb8780d94c3d0b1949d5fddef27c4753df999eb93135b46823cf5a46f976ef6",
                "cc07c7b4f82602b2c1ea2c09bd0f9f387750c54b8180ba356034c579949a3637be52788f612c600b5dbb076a1888bc65bd4c06b53c5311e90987149f76336b5a",
            ),
            (
                65,
                "4a697c1d58bb542d29d8b463aca87e57c6325bcf83095b7c2bc0557560bb2e1f",
                "880ff9d3d84e3878af8c714ecbc7de94b4910f1d1e9040a4231b00d463c1725cc5d56735df209d85da719a673c6eba68",
                "06b613c9e3afc4ebf240513a7efc9580203b62c75fac798088db66c4483fcf519d3e8ed0ad8d21e0f917523eccaffc9bdb31896ae9fcb1b68c3a829ad57ec6a8",
                "795bb47e0157f3dcec61d4784be10eedc12b54dad18148673c1186710509c07ac3434529b8ad3f9a3cc6d2e90e5f0b2426f387752003b58486dcf66926f60431",
            ),
            (
                71,
                "8f3e9a9daaeb2479ecd5a80bed5f31d3061ceb0c0c47237d9309722895aebc4b",
                "222bdb7cd4e67312074273e6d768cf2b6e9cd0222ea807d19ebe861c81f5db9983231625639b64e2b957573e7489209b",
                "7774c46a33940ab3594ce612aab994b2a99be685ffe8ba0e8c7cc877e3429069f644e9f7c74dd21ff58d30ad0f62abe0d88e2bbbeec831238590f91c0a9c5302",
                "9f94e3751aad729c00ef0c14c4b07ec761089fb79f1d4d11dfc30ed42574bdd4b8f3aa1597945b98e33ac28d895ff9d2ce818427c83e8cd2541528e99ead00a5",
            ),
            (
                72,
                "dd1bb338b03a9ed6db038262d1b0fc4c711126b800567dab09ecb143f976a6d2",
                "50419e95a1255eccdbc49bc66ba3b16073c1304155e42c450e172de3496d5103d8dc4035e8b08d35cfcc4e3807528bf7",
                "3282e5a7efb886cb94d336937594971aa135b72b16b4be02dc677e579c5d2a06b8d2341dc1482cf9c067bcee776b02cee981bec0ae75c7e6706cf2f16bebf338",
                "9765c2cb003c9a2a0999cb78a5c21ae52768b9a6d767ffb186781336573f29fbfb293bc97e269e1deb4006713d5443c66f391c5f68e02fafd52870bfc4a2f1f1",
            ),
            (
                73,
                "0310b9c8ea695aef11952885f9cc02ec21c241f8907245e15c97d0d01a80f887",
                "c9a1ba3b23b3bc5adee957865a716dee5218c938075c789d72c9d98292c778fc7bb793e23f5f0e3fc712da304a74dfe0",
                "58fc86481c45c2b6408d5fc290fb7c4fc37c01eb8fe96ef384d864d14e8a694ff31057dc0c087db3c2465049ea744ca0b246a1f910aff5fc767b83232c465967",
                "b0322ed49b67c8995685cfd3b20d99630f675a244da1eebee3f60f36d67a04c17a2b1b3e4dd8ad5cee36e60b55a60408e0e96c1275ce41e0609382e31aab5a83",
            ),
            (
                111,
                "7bc804b15b15566056ac594bc17ae333841a98138c1e2be853c28b971f27cd6f",
                "1337e9bf447e6c4d6f405c7a36efec5d7ad8d4eb0664603a736a4c7217bc2d09278c42cab066f7c799b450ba5733c6fd",
                "62da92151182fa3b6fd9b3b24f0eca569807ca8fa09771bf6c61c937bc583047175403c76aa35be5a489327062e41bd1badd819e11b9ca48f1d183d0a80a5d78",
                "dedca15e99b154303c9fcc1e4071b3254e54215b716b018c830cdf3edaf998deb3eb7fd3e4fca690d9f71722ef6551c050355ded41aace357bbec9eff79ffb40",
            ),
            (
                112,
                "88c9e8e97cf45959092295b83546e513d627af4112f7d5415bcda054443f79f4",
                "52002141a668679eebddfb766dc0d5be5f3837d5bff9a4ac95d2adf977803d8e9727fb4233377b3a3d05526c3722b887",
                "bf7ecb116e29c7b459a379090a0494936483b00422d8374300c6c0d46d47220f0763783ada531570e5ee5a9bcd3b1d5858aabcdca53a7da6714bee9cf922274a",
                "448fba18f3976f3cb5f41e017647e8db3d2dc4c9127f5e32e173179b5cc9ad184cfdffca73de47c3f521d4e36ce1d9d0ec2845087b6be47cd17d91ecd28c4dc6",
            ),
            (
                127,
                "09a3ad9bda13d190a22e881fda56a55b212429c6b6a5f691dd9837a7d767b9be",
                "46b8719085472088ace4667256c6975b4ab2f9bf23ebe0f2be10f7a69f7e24259bb11ee73cecc3e79f4c53f87803a833",
                "1b68b263e5752cf5c3e5ef267ea8d8e0c195b49c906e194b46f4f98048fdc181e2dd08c552b5d4ce6780792e693942b754a742677fff1ff5cf855a99d9ad29c0",
                "ba1101181889f5cf67f8abe15d53e2f3a75510e63e20c5d8418a1a7a13e3bb94b8da76cedfc0a0ce3b4e8a20b5b297150b373fb46a44f055ac101a3d1b5fe647",
            ),
            (
                128,
                "fa0e31e9e01ecc6c9475d0bb08e99e5776cfed0beaa5e824ef16188a9c56cf54",
                "b5658bea554f72f74b44154ccf29c65c21700e41c51893c7282b102330218e3579308104338a66e14f5f3e4340dd4ad9",
                "9317764228210562b2b0abd0e97bedd1a842dfeb13dcf62e26aca799095f68b7ae824814f8b4b5bab0c8724b407182618d09ac53ab82b9c992a8068bb1450ec3",
                "7ace9184ec43bf627abcd2c32706276ad648459a86cdbd627dc1bfb515bddcde1c744262d9b4152a35e526d280e98da5d5bc6dc68ef76927e60ae1385dec53e4",
            ),
            (
                129,
                "16f8b77850eb5bd27efe2a0b83268bd40ea4c20199ebe1acfada23a23e93b6ea",
                "607b64c58a2d18be45968627d5f66845723e28e0ebb2f513dc8aa3b6315887e970b916aa1c1edd319c5cc3b0104194c8",
                "47f41bb9b1f361c10261d4404a9edc0cc361ebbef9c201c948bb4dc1e8baae9c03ab4f8a807aa30e4091a5a68aa637a3057c71dfb160ee165624a3b7f2d35b0e",
                "2743e546df3eca5453a9090084a617f59ebac9d061fc837930e3cadffd5d43bf4761dd0a217c5f6b7a85a2c99630be4c0e5c311373dc44e80d53d005fae17ecc",
            ),
            (
                135,
                "4126a1b775c7b67b53092195d11a4b901f03432319878c16a85893015b7db710",
                "4f851f1b444e3428c7d730116872e46a6355f3fe803b1f267d78987e24a6e3551333c064e96c26524bba04273a32b54e",
                "6a1e2c92800a35edfc6ce85a43b6c1d37fa417f141c297bd9f813772cf055ec392ce797c496a60788f39b23f6766f4ee042110bb579a671a82dacf9b767c5699",
                "1804d298eefd46bb62bc9a65e7dcdb29cc20ebc85f5b012bfda0d21c168a61ea94d66cb90655b3e1df17881248d7fab04668337a9ed90c5e455171d375d3254f",
            ),
            (
                136,
                "83b5da2b64c3e57c8394d2baeb57f8758c8e2c6dbee3eed5b0c583b47885a25c",
                "b0cdbeabb90619fc4c5385329e9aa8d119fa2decce67eb48981be930747d402e9da515bcc2ce4b3904fe79bf7a0386e7",
                "0434e16380cc2a672d4b0a3c913e2f6b5f5d6e642ca1e6957bc6a7f202df07458bf36aba485bad8deaba140e286fd1d0ae48aa0bd04639743837182b0d84ad73",
                "5badb5cdac4bc4be75fd7aa3e69d9ea1d5d390aa8dbf3999804d282466d3c6c48565a6b79bb056fdee4fde50e4cc8929cc74e32525940eb2bbe657d60be7fa19",
            ),
            (
                137,
                "b4d35a6ed8542030f916756f21bf2108fcb98ae0aa181109416cedd724b6a6eb",
                "0ce6c97b4539e10bc55aa1b4a832b82d2cd27e9a0a17e70bcec36fa4dc1fed231c408afb3c99aa9ece8cbea2b2631556",
                "857fd7de398449298ed0e77588208ef5375696aa6591f96c5f13322f91720513d46a0f4fd857b68d3e90135cf78ffc3f7ae2d9d18434753db06b1737a804c622",
                "edcd6ef5f0e0ee4741e028b29070caa209350d359d98190425fead7d02e447b5ccc1e17e491e531bd2ad9c536dbf32bc95f4e7585df9205e259d3424510d8ec1",
            ),
            (
                255,
                "ed862d9377c454d98de8739cdae4d993c367060ce2a6daef47656a7b6489ec22",
                "7a93283fc211a39f68df7fab65919de48e9752faf8531c1764b82835deee0734866b36b13e0c69d7c7102dd06e4760d2",
                "6bacdbd764176fb65f0299c41e04215f596933e272609f9e9db3065993909e478a1d49e7071dbb13f532950e3e79feae608b1acae20b347a5d0bd19840ced3e3",
                "52c167c9f74872c9a64ba0d9c75e2e212b35225925c28bd98ab753493dd56235ce1fa4f1c560a4fcf1cc9c104af88ba7270cd2ccd9de2bf2a7b7f0570572c38d",
            ),
            (
                513,
                "4132347cf09abd5bbf3c903f2b5c54b27b8aedaa3fe7b1ef1488d642d3b26ce4",
                "f0c2eede28a3cf4bd52dc9227dd5761f40889801ed2fd4921e2f7cb0437a91743c626a1b13b4afbc85f88dd3296894bf",
                "515754a267895c2443a39a89495d654936d43bafd61fb447f2ba68f759fbf55a937ed1b2fd201e32a2d65cacea702f025e37ab5bb886ee0bcfa66ead6f25b846",
                "31ffd30c0c58624e55518454ebb4eb486c94c2e00214c16d4098639fc2610f7dee0cad6d1b3a6d3ae9cfac9eaf0e755e095458f90aa59153d4bc5f963be91aac",
            ),
        ];

        for &(len, expected_256, expected_384, expected_512, expected_3_512) in corpus {
            let msg = xorshift64star_bytes(len);
            assert_eq!(sha256(&msg).to_hex(), expected_256, "sha256 len={len}");
            assert_eq!(sha384(&msg).to_hex(), expected_384, "sha384 len={len}");
            assert_eq!(sha512(&msg).to_hex(), expected_512, "sha512 len={len}");
            assert_eq!(
                sha3_512(&msg).to_hex(),
                expected_3_512,
                "sha3_512 len={len}"
            );

            for chunk_size in [1usize, 3, 7, 13, 31, 64, 72, 128, 136] {
                let mut h256 = Sha256Hasher::new();
                let mut h512 = Sha512Hasher::new();
                let mut h3 = Sha3_512Hasher::new();
                let chunks: alloc::vec::Vec<&[u8]> = msg.chunks(chunk_size).collect();
                for chunk in &chunks {
                    h256.update(chunk);
                    h512.update(chunk);
                    h3.update(chunk);
                }
                assert_eq!(
                    Sha256Digest::from_bytes(h256.finalize()).to_hex(),
                    expected_256,
                    "streaming sha256 len={len} chunk={chunk_size}"
                );
                assert_eq!(
                    try_sha384_parts(&chunks)
                        .map(|d| d.to_hex())
                        .unwrap_or_default(),
                    expected_384,
                    "streaming sha384 len={len} chunk={chunk_size}"
                );
                assert_eq!(
                    Sha512Digest::from_bytes(h512.finalize()).to_hex(),
                    expected_512,
                    "streaming sha512 len={len} chunk={chunk_size}"
                );
                assert_eq!(
                    Sha3_512Digest::from_bytes(h3.finalize()).to_hex(),
                    expected_3_512,
                    "streaming sha3_512 len={len} chunk={chunk_size}"
                );
            }
        }
    }

    #[test]
    fn checked_digest_helpers_match_kats_and_reject_length_overflow_without_sentinel() {
        let payload = b"{\"schema_version\":1}";
        assert_eq!(try_sha256(b""), Ok(sha256(b"")));
        assert_eq!(try_sha256(b"abc"), Ok(sha256(b"abc")));
        assert_eq!(
            try_sha256_domain(DOMAIN_CAS_OBJECT_SHA256_TAG, payload),
            Ok(sha256_domain(DOMAIN_CAS_OBJECT_SHA256_TAG, payload))
        );
        assert_eq!(
            try_digest_cas_object(payload),
            Ok(digest_cas_object(payload))
        );
        // Independently precomputed fixed known-answer vectors for every authorization digest domain.
        assert_eq!(
            try_digest_authz_input(b"").map(|d| d.to_hex()),
            Ok(alloc::string::String::from(
                "8d0b2d9a24894e585685206e5c22d7fc500dcffc8e3f7780b58f6a8a7d7e818c"
            ))
        );
        assert_eq!(
            try_digest_authz_input(b"abc").map(|d| d.to_hex()),
            Ok(alloc::string::String::from(
                "2ae1c4aaab947496ca1295982acca44970081febd5631fc5fda65d86e1f213e3"
            ))
        );
        assert_eq!(
            try_digest_authz_policy_snapshot(b"").map(|d| d.to_hex()),
            Ok(alloc::string::String::from(
                "66f80dc8deb5799f775312fc830c8670935daf9aa3f403869a61356552cd6b1f"
            ))
        );
        assert_eq!(
            try_digest_authz_policy_snapshot(b"abc").map(|d| d.to_hex()),
            Ok(alloc::string::String::from(
                "383d16d1002c35a5ddd68c5fa9797a3db5d9965c9ab76670707b0eda646e683f"
            ))
        );
        assert_eq!(
            try_digest_authz_schema_snapshot(b"").map(|d| d.to_hex()),
            Ok(alloc::string::String::from(
                "4e107bcf97953c734de1156563e5271b6d8df6e050384bde87182c8527e2c6b2"
            ))
        );
        assert_eq!(
            try_digest_authz_schema_snapshot(b"abc").map(|d| d.to_hex()),
            Ok(alloc::string::String::from(
                "ac3fe843d8ebe055134f79940ed811541fbead1e65b74cccd5b19a11e19bf4f5"
            ))
        );
        assert_eq!(
            try_digest_authz_entities_snapshot(b"").map(|d| d.to_hex()),
            Ok(alloc::string::String::from(
                "e5c8622b09071e78c82dc55d533986fbb2ac2f7fb83cd3d2f99861034639560c"
            ))
        );
        assert_eq!(
            try_digest_authz_entities_snapshot(b"abc").map(|d| d.to_hex()),
            Ok(alloc::string::String::from(
                "498966b08a31dc065209826cf2a2212db5bde5c4f97f862eaef709fb3552cd8d"
            ))
        );

        let authz_input_d = try_digest_authz_input(payload);
        let authz_policy_d = try_digest_authz_policy_snapshot(payload);
        let authz_schema_d = try_digest_authz_schema_snapshot(payload);
        let authz_entities_d = try_digest_authz_entities_snapshot(payload);
        assert_eq!(
            authz_input_d,
            try_sha256_domain(DOMAIN_AUTHZ_INPUT_SHA256_TAG, payload)
        );
        assert_eq!(
            authz_policy_d,
            try_sha256_domain(DOMAIN_AUTHZ_POLICY_SNAPSHOT_SHA256_TAG, payload)
        );
        assert_eq!(
            authz_schema_d,
            try_sha256_domain(DOMAIN_AUTHZ_SCHEMA_SNAPSHOT_SHA256_TAG, payload)
        );
        assert_eq!(
            authz_entities_d,
            try_sha256_domain(DOMAIN_AUTHZ_ENTITIES_SNAPSHOT_SHA256_TAG, payload)
        );
        assert_ne!(authz_input_d, authz_policy_d);
        assert_ne!(authz_input_d, authz_schema_d);
        assert_ne!(authz_input_d, authz_entities_d);
        assert_ne!(authz_policy_d, authz_schema_d);
        assert_ne!(authz_policy_d, authz_entities_d);
        assert_ne!(authz_schema_d, authz_entities_d);
        assert_ne!(authz_input_d, Ok(sha256(payload)));
        assert_ne!(authz_policy_d, Ok(sha256(payload)));
        assert_ne!(authz_schema_d, Ok(sha256(payload)));
        assert_ne!(authz_entities_d, Ok(sha256(payload)));
        assert_eq!(try_sha512(b""), Ok(sha512(b"")));
        assert_eq!(try_sha512(b"abc"), Ok(sha512(b"abc")));
        assert_eq!(
            try_sha512_domain(DOMAIN_PLAN_CANONICAL_SHA512_TAG, payload),
            Ok(sha512_domain(DOMAIN_PLAN_CANONICAL_SHA512_TAG, payload))
        );
        assert_eq!(
            try_digest_plan_canonical(payload),
            Ok(digest_plan_canonical(payload))
        );

        assert_eq!(
            alloc::format!("{}", DigestError::InputTooLong),
            "digest input exceeds the algorithm's maximum supported byte length"
        );

        // Controllable length boundary tests for SHA-256 (plain and domain-separated).
        assert_eq!(try_sha256_with_max_bytes(b"abc", 3), Ok(sha256(b"abc")));
        let sha256_overflow = try_sha256_with_max_bytes(b"abc", 2);
        assert_eq!(sha256_overflow, Err(DigestError::InputTooLong));
        assert_ne!(sha256_overflow, Ok(Sha256Digest::from_bytes([0u8; 32])));

        let cas_tag_len = DOMAIN_CAS_OBJECT_SHA256_TAG.as_bytes().len() as u64;
        let cas_combined_len = cas_tag_len + payload.len() as u64;
        assert_eq!(
            try_sha256_domain_with_max_bytes(
                DOMAIN_CAS_OBJECT_SHA256_TAG,
                payload,
                cas_combined_len,
            ),
            Ok(digest_cas_object(payload))
        );
        // Domain-prefix bytes count toward the bound (payload alone fits, combined overflows).
        assert_eq!(
            try_sha256_domain_with_max_bytes(
                DOMAIN_CAS_OBJECT_SHA256_TAG,
                payload,
                cas_combined_len - 1,
            ),
            Err(DigestError::InputTooLong)
        );
        // Domain prefix alone exceeding the bound fails immediately.
        assert_eq!(
            try_sha256_domain_with_max_bytes(
                DOMAIN_CAS_OBJECT_SHA256_TAG,
                payload,
                cas_tag_len - 1,
            ),
            Err(DigestError::InputTooLong)
        );

        // Controllable length boundary tests for SHA-512 (plain and domain-separated).
        assert_eq!(try_sha512_with_max_bytes(b"abc", 3), Ok(sha512(b"abc")));
        let sha512_overflow = try_sha512_with_max_bytes(b"abc", 2);
        assert_eq!(sha512_overflow, Err(DigestError::InputTooLong));
        assert_ne!(sha512_overflow, Ok(Sha512Digest::from_bytes([0u8; 64])));

        let plan_tag_len = DOMAIN_PLAN_CANONICAL_SHA512_TAG.as_bytes().len() as u128;
        let plan_combined_len = plan_tag_len + payload.len() as u128;
        assert_eq!(
            try_sha512_domain_with_max_bytes(
                DOMAIN_PLAN_CANONICAL_SHA512_TAG,
                payload,
                plan_combined_len,
            ),
            Ok(digest_plan_canonical(payload))
        );
        assert_eq!(
            try_sha512_domain_with_max_bytes(
                DOMAIN_PLAN_CANONICAL_SHA512_TAG,
                payload,
                plan_combined_len - 1,
            ),
            Err(DigestError::InputTooLong)
        );
        assert_eq!(
            try_sha512_domain_with_max_bytes(
                DOMAIN_PLAN_CANONICAL_SHA512_TAG,
                payload,
                plan_tag_len - 1,
            ),
            Err(DigestError::InputTooLong)
        );
    }

    #[test]
    fn streaming_sha256_domain_hasher_matches_single_shot_and_enforces_length_bounds()
    -> Result<(), DigestError> {
        let payload: alloc::vec::Vec<u8> = (0..517usize)
            .map(|i| u8::try_from((i * 41 + 9) & 0xff).unwrap_or(0))
            .collect();
        let expected_empty = try_sha256_domain(DOMAIN_CAS_OBJECT_SHA256_TAG, b"")?;
        let expected_full = try_sha256_domain(DOMAIN_CAS_OBJECT_SHA256_TAG, &payload)?;

        for chunk_size in [1usize, 7, 13, 55, 56, 63, 64, 65, 128, 257] {
            let mut hasher = Sha256DomainHasher::try_new(DOMAIN_CAS_OBJECT_SHA256_TAG)?;
            assert_eq!(hasher.try_finalize_snapshot()?, expected_empty);
            hasher.try_update(b"")?;
            assert_eq!(hasher.try_finalize_snapshot()?, expected_empty);

            let mut fed = 0usize;
            for chunk in payload.chunks(chunk_size) {
                hasher.try_update(chunk)?;
                fed += chunk.len();
                assert_eq!(
                    hasher.try_finalize_snapshot()?,
                    try_sha256_domain(DOMAIN_CAS_OBJECT_SHA256_TAG, &payload[..fed])?
                );
            }
            assert_eq!(hasher.try_finalize()?, expected_full);
        }

        // Distinct domain tags isolate identical streamed payloads.
        let alt_tag = DomainTag::new(b"munio:test:stream-alt:sha256:v1\0");
        assert!(alt_tag.is_ok());
        if let Ok(tag) = alt_tag {
            let mut alt = Sha256DomainHasher::try_new(tag)?;
            alt.try_update(&payload)?;
            assert_ne!(alt.try_finalize()?, expected_full);
        }

        // Controllable length ceiling counts domain prefix bytes and latches overflow permanently.
        let tag_len = DOMAIN_CAS_OBJECT_SHA256_TAG.as_bytes().len() as u64;
        assert_eq!(
            Sha256DomainHasher::try_with_max_bytes(DOMAIN_CAS_OBJECT_SHA256_TAG, tag_len - 1).err(),
            Some(DigestError::InputTooLong)
        );
        let mut exact =
            Sha256DomainHasher::try_with_max_bytes(DOMAIN_CAS_OBJECT_SHA256_TAG, tag_len + 4)?;
        exact.try_update(b"ab")?;
        exact.try_update(b"cd")?;
        assert_eq!(
            exact.try_finalize_snapshot()?,
            try_sha256_domain(DOMAIN_CAS_OBJECT_SHA256_TAG, b"abcd")?
        );
        assert_eq!(exact.try_update(b"e"), Err(DigestError::InputTooLong));
        assert_eq!(exact.try_update(b""), Err(DigestError::InputTooLong));
        assert_eq!(
            exact.try_finalize_snapshot(),
            Err(DigestError::InputTooLong)
        );
        assert_eq!(exact.try_finalize(), Err(DigestError::InputTooLong));

        Ok(())
    }

    #[test]
    fn streaming_sha256_hashers_redact_debug_output_and_clear_compressed_blocks()
    -> Result<(), DigestError> {
        let mut raw = Sha256Hasher::new();
        assert_eq!(alloc::format!("{raw:?}"), "Sha256Hasher { .. }");
        assert_eq!(alloc::format!("{raw:#?}"), "Sha256Hasher { .. }");

        // Pending input bytes (< 64 bytes) must not appear in Debug output.
        let pending = b"pending-secret-marker-219-243";
        raw.try_update(pending)?;
        for formatted in [alloc::format!("{raw:?}"), alloc::format!("{raw:#?}")] {
            assert_eq!(formatted, "Sha256Hasher { .. }");
            assert!(!formatted.contains("219"));
            assert!(!formatted.contains("pending"));
        }

        // Filling and compressing a full 64-byte block clears the internal staging buffer and
        // retains no bytes from the already-compressed block.
        let rest_to_block = [0xA5u8; 64];
        raw.try_update(&rest_to_block[..64 - pending.len()])?;
        assert_eq!(alloc::format!("{raw:?}"), "Sha256Hasher { .. }");
        assert_eq!(alloc::format!("{raw:#?}"), "Sha256Hasher { .. }");

        // Feed a short trailing byte and verify Debug remains opaque for both the pending byte
        // and the previously compressed block.
        raw.try_update(&[0x5Au8])?;
        assert_eq!(alloc::format!("{raw:?}"), "Sha256Hasher { .. }");
        assert_eq!(alloc::format!("{raw:#?}"), "Sha256Hasher { .. }");

        let mut domain = Sha256DomainHasher::try_new(DOMAIN_CAS_OBJECT_SHA256_TAG)?;
        assert_eq!(alloc::format!("{domain:?}"), "Sha256DomainHasher { .. }");
        assert_eq!(alloc::format!("{domain:#?}"), "Sha256DomainHasher { .. }");
        domain.try_update(b"short-pending-bytes")?;
        assert_eq!(alloc::format!("{domain:?}"), "Sha256DomainHasher { .. }");
        assert_eq!(alloc::format!("{domain:#?}"), "Sha256DomainHasher { .. }");
        domain.try_update(&[0xEFu8; 96])?;
        assert_eq!(alloc::format!("{domain:?}"), "Sha256DomainHasher { .. }");
        assert_eq!(alloc::format!("{domain:#?}"), "Sha256DomainHasher { .. }");
        let _ = domain.try_finalize()?;

        Ok(())
    }

    #[test]
    fn sha384_and_multi_part_helpers_match_fips_180_4_vectors() -> Result<(), DigestError> {
        assert_eq!(
            sha384(b"").to_hex(),
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
        );
        assert_eq!(
            try_sha384(b"abc")?.to_hex(),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
        let two_block = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
        assert_eq!(
            try_sha384(two_block)?.to_hex(),
            "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039"
        );
        assert_eq!(
            try_sha384_parts(&[&two_block[..19], b"", &two_block[19..71], &two_block[71..]])?,
            try_sha384(two_block)?
        );
        assert_eq!(
            try_sha512_parts(&[&two_block[..19], b"", &two_block[19..71], &two_block[71..]])?,
            try_sha512(two_block)?
        );
        assert_eq!(
            try_sha384_with_max_bytes(b"abc", 2),
            Err(DigestError::InputTooLong)
        );
        assert_eq!(
            try_sha384_parts_with_max_bytes(&[b"ab", b"cd"], 3),
            Err(DigestError::InputTooLong)
        );
        assert_eq!(
            try_sha512_parts_with_max_bytes(&[b"ab", b"cd"], 3),
            Err(DigestError::InputTooLong)
        );
        let mut out512 = [0u8; 64];
        try_sha512_parts_into(
            &[&two_block[..19], b"", &two_block[19..71], &two_block[71..]],
            &mut out512,
        )?;
        assert_eq!(out512, *try_sha512(two_block)?.as_bytes());
        let mut out384 = [0u8; 48];
        try_sha384_parts_into(
            &[&two_block[..19], b"", &two_block[19..71], &two_block[71..]],
            &mut out384,
        )?;
        assert_eq!(out384, *try_sha384(two_block)?.as_bytes());
        let mut out_sha3 = [0u8; 64];
        sha3_512_into(two_block, &mut out_sha3);
        assert_eq!(out_sha3, *sha3_512(two_block).as_bytes());

        let mut untouched512 = [0xCCu8; 64];
        assert_eq!(
            try_sha512_parts_into_with_max_bytes(&[b"ab", b"cd"], &mut untouched512, 3),
            Err(DigestError::InputTooLong)
        );
        assert_eq!(untouched512, [0xCCu8; 64]);

        let mut untouched384 = [0xDDu8; 48];
        assert_eq!(
            try_sha384_parts_into_with_max_bytes(&[b"ab", b"cd"], &mut untouched384, 3),
            Err(DigestError::InputTooLong)
        );
        assert_eq!(untouched384, [0xDDu8; 48]);

        // Sha512StreamHasher matches single-shot try_sha512 across arbitrary slice splits,
        // latches overflow, and keeps Debug formatting opaque.
        let mut stream = Sha512StreamHasher::default();
        assert_eq!(alloc::format!("{stream:?}"), "Sha512StreamHasher { .. }");
        stream.try_update(&two_block[..19])?;
        stream.try_update(b"")?;
        stream.try_update(&two_block[19..71])?;
        stream.try_update(&two_block[71..])?;
        assert_eq!(stream.try_finalize()?, try_sha512(two_block)?);

        let mut bounded = Sha512StreamHasher::with_max_bytes(3);
        bounded.try_update(b"ab")?;
        assert_eq!(bounded.try_update(b"cd"), Err(DigestError::InputTooLong));
        assert_eq!(bounded.try_finalize(), Err(DigestError::InputTooLong));

        // NIST FIPS 180-4 SHA-384 1,000,000 'a' long-message vector.
        let one_million_a = alloc::vec![b'a'; 1_000_000];
        assert_eq!(
            try_sha384(&one_million_a)?.to_hex(),
            "9d0e1809716474cb086e834e310a4a1ced149e9c00f248527972cec5704c2a5b07b8b3dc38ecc4ebae97ddd87f3d8985"
        );

        // NIST SHAVS §6.4 iterated-hash regression checkpoints for SHA-384 (2 x 1000 rounds),
        // cross-checked against OpenSSL / Python hashlib.
        let mut seed = try_sha384(b"munio-fips-180-4-sha384-shavs-seed")?;
        let expected_checkpoints = [
            "6e31f15b80f1755d41bfebbd4a418cfd99b3f78be47e76da46fd4e6967e76cb2b305e938ccb7ecb11404ff07fe9fdd78",
            "e0b7b93e7cbb6047f568122e3164c59017d4f225bd303035849c5417fb7bb8f5c5e1a07dbe4614ef6916ef8281982330",
        ];
        for expected in expected_checkpoints {
            let mut md = [seed, seed, seed];
            for _ in 0..1_000 {
                let next =
                    try_sha384_parts(&[md[0].as_bytes(), md[1].as_bytes(), md[2].as_bytes()])?;
                md = [md[1], md[2], next];
            }
            seed = md[2];
            assert_eq!(seed.to_hex(), expected);
        }
        Ok(())
    }

    #[test]
    fn sha512_domain_parts_matches_unwrapped_parts_and_enforces_length_bounds()
    -> Result<(), DigestError> {
        let tag = DOMAIN_PLAN_CANONICAL_SHA512_TAG;
        let parts: [&[u8]; 4] = [b"alpha", b"", b"beta-gamma", b"delta"];
        let expected = try_sha512_parts(&[tag.as_bytes(), parts[0], parts[1], parts[2], parts[3]])?;
        assert_eq!(try_sha512_domain_parts(tag, &parts)?, expected);
        assert_eq!(
            try_sha512_domain_parts(tag, &[])?,
            try_sha512_domain(tag, b"")?
        );

        let tag_len = tag.as_bytes().len() as u128;
        assert_eq!(
            try_sha512_domain_parts_with_max_bytes(tag, &[], tag_len - 1),
            Err(DigestError::InputTooLong)
        );
        assert_eq!(
            try_sha512_domain_parts_with_max_bytes(tag, &[b"ab", b"cd"], tag_len + 3),
            Err(DigestError::InputTooLong)
        );
        assert_eq!(
            try_sha512_domain_parts_with_max_bytes(tag, &[b"ab", b"cd"], tag_len + 4)?,
            try_sha512_parts(&[tag.as_bytes(), b"ab", b"cd"])?
        );
        Ok(())
    }
}

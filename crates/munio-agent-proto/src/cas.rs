//! Content-addressed storage (CAS) domain-separated SHA-256 / SHA-512 digests, fixed 1 MiB chunk
//! manifest validation, Merkle nodes, tenant-scoped capability verification, and corrupt-peer
//! quarantine.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use munio_contracts::digest::{
    DOMAIN_CAS_CHUNK_SHA256_TAG, DOMAIN_CAS_CHUNK_SHA512_TAG, DOMAIN_CAS_FILE_SHA256_TAG,
    DOMAIN_CAS_FILE_SHA512_TAG, DOMAIN_CAS_NODE_SHA256_TAG, DOMAIN_CAS_NODE_SHA512_TAG,
    Sha256Digest, Sha512Digest,
};
use munio_contracts::mcj1::{JsonValue, MCJ1_MAX_SAFE_INT, parse as parse_mcj1};
use munio_crypto::digest::{
    Sha256DomainHasher, try_sha256_domain, try_sha512_domain, try_sha512_domain_parts,
};
use munio_crypto::registry::CryptoProfile;

use crate::error::ProtoError;
use crate::limits::{CAS_CHUNK_BYTES, MAX_FIELD_STRING_BYTES};
use crate::rpc::CasRpcMethod;
use crate::session::AuthenticatedPeerIdentity;
use crate::wire::{
    CanonicalCarrier, DigestAlgorithm, ErrorCarrier, ErrorDetail, ProtoFieldCursor,
    RawResponseOutcome, WireType, ct_eq_bytes, decode_response_outcome_fields, encode_bytes_field,
};

/// Canonical `CanonicalCarrier.schema_id` for [`CasChunkCarrier::metadata_carrier`].
pub const CAS_CHUNK_SCHEMA_ID: &str = "CasChunk";

/// Maximum chunk entries permitted in a single inline [`CasManifest`] (`4 GiB` at 1 MiB chunks).
///
/// Sized so the canonical MCJ-1 JSON representation stays strictly within `MCJ1_MAX_STRING_BYTES`
/// (`1 MiB`) and fits inside a single [`crate::wire::CanonicalCarrier`] for BOTH SHA-256
/// (`4_096 * 81 + 27 = 331_803` decoded string bytes; ~442 KiB raw JSON) and CNSA 2.0 SHA-512
/// (`4_096 * 145 + 27 = 593_947` decoded string bytes; ~704 KiB raw JSON). Multi-TiB/PiB objects
/// compose ordered [`CasManifest`] slices under a [`CasMerkleNode`] tree where level-`1` nodes
/// hash ordered [`CasManifest`] file digests (`munio:cas:file:sha{256,512}:v1\0`) and level-`>= 2`
/// nodes hash ordered child [`CasMerkleNode`] digests (`munio:cas:node:sha{256,512}:v1\0`)
/// strictly at `level - 1`.
pub const MAX_CAS_MANIFEST_CHUNKS: usize = 4_096;

/// Exact byte length of a full inline [`CasManifest`] leaf (`4 GiB` = `MAX_CAS_MANIFEST_CHUNKS *
/// CAS_CHUNK_BYTES`).
///
/// Every non-final leaf manifest in a canonical composed [`CasMerkleNode`] tree MUST span
/// exactly `FULL_CAS_MANIFEST_BYTES`.
pub const FULL_CAS_MANIFEST_BYTES: u64 =
    (MAX_CAS_MANIFEST_CHUNKS as u64) * (CAS_CHUNK_BYTES as u64);

/// Maximum child digests permitted in a single [`CasMerkleNode`].
pub const MAX_MERKLE_NODE_CHILDREN: usize = 1024;

/// Maximum permitted [`CasMerkleNode::level`] depth (`1..=16`).
pub const MAX_MERKLE_TREE_DEPTH: u16 = 16;

/// Maximum distinct offending peer entries tracked simultaneously by [`CasPeerQuarantine`].
pub const MAX_TRACKED_CAS_PEERS: usize = 4096;

/// Maximum distinct overflow offender identities retained for promotion when
/// [`CasPeerQuarantine`] overflows [`MAX_TRACKED_CAS_PEERS`].
pub const MAX_OVERFLOW_OFFENDER_EVIDENCE: usize = 64;

/// Maximum distinct healthy admitted peers retained simultaneously by [`CasPeerQuarantine`].
pub const MAX_ADMITTED_CAS_PEERS: usize = 4096;

/// Default maximum validity window (in seconds) permitted by [`CasCapabilityScope::verify_token`]
/// (`1 hour`).
pub const DEFAULT_MAX_CAS_CAPABILITY_LIFETIME_SECS: u64 = 3_600;

/// Hard upper ceiling (in seconds) on any configurable capability validity window passed to
/// [`CasCapabilityScope::verify_token_with_max_lifetime`] (`24 hours`), preventing practically
/// unbounded capability tokens (such as `u64::MAX` expiries).
pub const MAX_CAS_CAPABILITY_LIFETIME_CEILING_SECS: u64 = 86_400;

/// Maximum raw byte length of a serialized CAS capability token passed to
/// [`CasCapabilityScope::verify_token`] (`16 KiB`).
pub const MAX_CAS_CAPABILITY_TOKEN_BYTES: usize = 16_384;

/// Maximum number of admitted issuer key identifiers accepted in a single CAS capability
/// verification or authorization policy set.
pub const MAX_ADMITTED_CAS_ISSUERS: usize = 64;

/// Encode a canonical MCJ-1 JSON object into UTF-8 bytes.
fn encode_cas_mcj1(
    obj: BTreeMap<String, JsonValue>,
    reason: &'static str,
) -> Result<Vec<u8>, ProtoError> {
    JsonValue::Object(obj)
        .to_canonical_string()
        .map(String::into_bytes)
        .map_err(|_| ProtoError::InvalidCanonicalJson { reason })
}

/// Strictly parse exact canonical MCJ-1 JSON object bytes, rejecting non-UTF-8 input,
/// non-canonical formatting, or non-object top-level values.
fn decode_cas_mcj1_object(
    bytes: &[u8],
    reason: &'static str,
) -> Result<BTreeMap<String, JsonValue>, ProtoError> {
    let text =
        core::str::from_utf8(bytes).map_err(|_| ProtoError::InvalidCanonicalJson { reason })?;
    let parsed = parse_mcj1(text).map_err(|_| ProtoError::InvalidCanonicalJson { reason })?;
    let canonical = parsed
        .to_canonical_string()
        .map_err(|_| ProtoError::InvalidCanonicalJson { reason })?;
    if canonical.as_bytes() != bytes {
        return Err(ProtoError::InvalidCanonicalJson { reason });
    }
    match parsed {
        JsonValue::Object(map) => Ok(map),
        _ => Err(ProtoError::InvalidCanonicalJson { reason }),
    }
}

/// Content-addressed storage (CAS) digest supporting SHA-256 (standard hybrid profile) and
/// SHA-512 (hybrid and CNSA 2.0 profiles).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CasDigest {
    /// 32-byte SHA-256 digest (`64` lowercase hexadecimal characters).
    Sha256(Sha256Digest),
    /// 64-byte SHA-512 digest (`128` lowercase hexadecimal characters).
    Sha512(Sha512Digest),
}

impl CasDigest {
    /// Return the [`DigestAlgorithm`] of this CAS digest.
    #[must_use]
    pub const fn algorithm(self) -> DigestAlgorithm {
        match self {
            Self::Sha256(_) => DigestAlgorithm::Sha256,
            Self::Sha512(_) => DigestAlgorithm::Sha512,
        }
    }

    /// Return `true` iff this digest's algorithm is admitted under `profile`.
    #[must_use]
    pub const fn is_admitted_for(self, profile: CryptoProfile) -> bool {
        self.algorithm().is_admitted_for(profile)
    }

    /// Enforce that this digest's algorithm is admitted under `profile`, failing closed with
    /// [`ProtoError::CryptoPolicyViolation`] when rejected (for example SHA-256 under
    /// [`CryptoProfile::Cnsa2_0`]).
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::CryptoPolicyViolation`] if the digest algorithm is not admitted for
    /// `profile`.
    pub const fn enforce_profile(self, profile: CryptoProfile) -> Result<(), ProtoError> {
        self.algorithm().enforce_profile(profile)
    }

    /// Borrow the raw digest bytes (`32` bytes for SHA-256, `64` bytes for SHA-512).
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Sha256(d) => d.as_bytes().as_slice(),
            Self::Sha512(d) => d.as_bytes().as_slice(),
        }
    }

    /// Format as a strict lowercase hexadecimal string (`64` chars for SHA-256, `128` chars for
    /// SHA-512).
    #[must_use]
    pub fn to_hex(&self) -> String {
        match self {
            Self::Sha256(d) => d.to_hex(),
            Self::Sha512(d) => d.to_hex(),
        }
    }

    /// Parse a strict canonical lowercase hexadecimal CAS digest (`64` hex chars for SHA-256 or
    /// `128` hex chars for SHA-512).
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidCanonicalJson`] if `hex` is neither a valid 64-char SHA-256
    /// nor a valid 128-char SHA-512 lowercase hexadecimal string.
    pub fn from_hex(hex: &str) -> Result<Self, ProtoError> {
        match hex.len() {
            64 => Sha256Digest::from_hex(hex).map(Self::Sha256).map_err(|_| {
                ProtoError::InvalidCanonicalJson {
                    reason: "invalid_cas_digest_hex",
                }
            }),
            128 => Sha512Digest::from_hex(hex).map(Self::Sha512).map_err(|_| {
                ProtoError::InvalidCanonicalJson {
                    reason: "invalid_cas_digest_hex",
                }
            }),
            _ => Err(ProtoError::InvalidCanonicalJson {
                reason: "invalid_cas_digest_hex",
            }),
        }
    }
}

impl fmt::Display for CasDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl From<Sha256Digest> for CasDigest {
    fn from(value: Sha256Digest) -> Self {
        Self::Sha256(value)
    }
}

impl From<Sha512Digest> for CasDigest {
    fn from(value: Sha512Digest) -> Self {
        Self::Sha512(value)
    }
}

fn parse_canonical_cas_digest_hex(
    value: &JsonValue,
    reason: &'static str,
) -> Result<CasDigest, ProtoError> {
    let JsonValue::String(hex) = value else {
        return Err(ProtoError::InvalidCanonicalJson { reason });
    };
    CasDigest::from_hex(hex).map_err(|_| ProtoError::InvalidCanonicalJson { reason })
}

fn parse_non_negative_u64(value: &JsonValue, reason: &'static str) -> Result<u64, ProtoError> {
    let JsonValue::Int(n) = *value else {
        return Err(ProtoError::InvalidCanonicalJson { reason });
    };
    u64::try_from(n).map_err(|_| ProtoError::InvalidCanonicalJson { reason })
}

fn parse_non_negative_u32(value: &JsonValue, reason: &'static str) -> Result<u32, ProtoError> {
    let JsonValue::Int(n) = *value else {
        return Err(ProtoError::InvalidCanonicalJson { reason });
    };
    u32::try_from(n).map_err(|_| ProtoError::InvalidCanonicalJson { reason })
}

fn parse_non_negative_u16(value: &JsonValue, reason: &'static str) -> Result<u16, ProtoError> {
    let JsonValue::Int(n) = *value else {
        return Err(ProtoError::InvalidCanonicalJson { reason });
    };
    u16::try_from(n).map_err(|_| ProtoError::InvalidCanonicalJson { reason })
}

fn validate_admitted_issuers(admitted_issuers: &[&str]) -> Result<(), ProtoError> {
    if admitted_issuers.is_empty() || admitted_issuers.len() > MAX_ADMITTED_CAS_ISSUERS {
        return Err(ProtoError::CasCapabilityDenied {
            reason: "invalid_admitted_issuers",
        });
    }
    for &issuer in admitted_issuers {
        if issuer.is_empty() || issuer.len() > MAX_FIELD_STRING_BYTES {
            return Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_admitted_issuers",
            });
        }
    }
    Ok(())
}

fn is_issuer_admitted(issuer_key_id: &str, admitted_issuers: &[&str]) -> bool {
    let mut matched = false;
    for &admitted in admitted_issuers {
        if ct_eq_bytes(issuer_key_id.as_bytes(), admitted.as_bytes()) {
            matched = true;
        }
    }
    matched
}

/// Compute the domain-separated digest of a non-empty CAS chunk (`1..=1 MiB`) under `algorithm`
/// using streaming hashing with zero combined-buffer allocation:
/// - [`DigestAlgorithm::Sha256`]:
///   `SHA-256("munio:cas:chunk:sha256:v1\0" || u64_be(chunk_bytes.len()) || chunk_bytes)`
/// - [`DigestAlgorithm::Sha512`]:
///   `SHA-512("munio:cas:chunk:sha512:v1\0" || u64_be(chunk_bytes.len()) || chunk_bytes)`
///
/// Cryptographically distinct from `munio_crypto::digest::try_digest_cas_object`, which addresses
/// generic unchunked local-store CAS objects under `DOMAIN_CAS_OBJECT_SHA256_TAG`.
///
/// # Errors
///
/// Returns [`ProtoError::CasLayoutViolation`] if `chunk_bytes` is empty or exceeds
/// [`CAS_CHUNK_BYTES`], or [`ProtoError::LimitExceeded`] if hashing fails length bounds.
pub fn digest_cas_chunk(
    chunk_bytes: &[u8],
    algorithm: DigestAlgorithm,
) -> Result<CasDigest, ProtoError> {
    if chunk_bytes.is_empty() || chunk_bytes.len() > CAS_CHUNK_BYTES as usize {
        return Err(ProtoError::CasLayoutViolation {
            reason: "chunk_size_out_of_bounds",
        });
    }
    let map_err = |_| ProtoError::LimitExceeded {
        limit: "cas_chunk_digest_input",
    };
    let len_be = (chunk_bytes.len() as u64).to_be_bytes();
    match algorithm {
        DigestAlgorithm::Sha256 => {
            let mut hasher =
                Sha256DomainHasher::try_new(DOMAIN_CAS_CHUNK_SHA256_TAG).map_err(map_err)?;
            hasher.try_update(&len_be).map_err(map_err)?;
            hasher.try_update(chunk_bytes).map_err(map_err)?;
            hasher
                .try_finalize()
                .map(CasDigest::Sha256)
                .map_err(map_err)
        }
        DigestAlgorithm::Sha512 => {
            try_sha512_domain_parts(DOMAIN_CAS_CHUNK_SHA512_TAG, &[&len_be, chunk_bytes])
                .map(CasDigest::Sha512)
                .map_err(map_err)
        }
    }
}

/// Compute the domain-separated digest of canonical MCJ-1 CAS file manifest bytes under
/// `algorithm` using streaming hashing:
/// - [`DigestAlgorithm::Sha256`]: `SHA-256("munio:cas:file:sha256:v1\0" || canonical_manifest_bytes)`
/// - [`DigestAlgorithm::Sha512`]: `SHA-512("munio:cas:file:sha512:v1\0" || canonical_manifest_bytes)`
///
/// Cryptographically distinct from `DOMAIN_CAS_OBJECT_SHA256_TAG`, chunk tags, and Merkle node
/// tags.
///
/// # Errors
///
/// Returns [`ProtoError::CasLayoutViolation`] if `canonical_manifest_bytes` is empty, or
/// [`ProtoError::LimitExceeded`] if hashing fails length bounds.
pub fn digest_cas_file_manifest(
    canonical_manifest_bytes: &[u8],
    algorithm: DigestAlgorithm,
) -> Result<CasDigest, ProtoError> {
    if canonical_manifest_bytes.is_empty() {
        return Err(ProtoError::CasLayoutViolation {
            reason: "empty_manifest_bytes",
        });
    }
    let map_err = |_| ProtoError::LimitExceeded {
        limit: "cas_file_digest_input",
    };
    match algorithm {
        DigestAlgorithm::Sha256 => {
            try_sha256_domain(DOMAIN_CAS_FILE_SHA256_TAG, canonical_manifest_bytes)
                .map(CasDigest::Sha256)
                .map_err(map_err)
        }
        DigestAlgorithm::Sha512 => {
            try_sha512_domain(DOMAIN_CAS_FILE_SHA512_TAG, canonical_manifest_bytes)
                .map(CasDigest::Sha512)
                .map_err(map_err)
        }
    }
}

/// Compute the domain-separated digest of canonical MCJ-1 CAS Merkle node bytes under `algorithm`
/// using streaming hashing:
/// - [`DigestAlgorithm::Sha256`]: `SHA-256("munio:cas:node:sha256:v1\0" || canonical_node_bytes)`
/// - [`DigestAlgorithm::Sha512`]: `SHA-512("munio:cas:node:sha512:v1\0" || canonical_node_bytes)`
///
/// Cryptographically distinct from `DOMAIN_CAS_OBJECT_SHA256_TAG`, chunk tags, and file manifest
/// tags.
///
/// # Errors
///
/// Returns [`ProtoError::CasLayoutViolation`] if `canonical_node_bytes` is empty, or
/// [`ProtoError::LimitExceeded`] if hashing fails length bounds.
pub fn digest_cas_merkle_node(
    canonical_node_bytes: &[u8],
    algorithm: DigestAlgorithm,
) -> Result<CasDigest, ProtoError> {
    if canonical_node_bytes.is_empty() {
        return Err(ProtoError::CasLayoutViolation {
            reason: "empty_merkle_node_bytes",
        });
    }
    let map_err = |_| ProtoError::LimitExceeded {
        limit: "cas_node_digest_input",
    };
    match algorithm {
        DigestAlgorithm::Sha256 => {
            try_sha256_domain(DOMAIN_CAS_NODE_SHA256_TAG, canonical_node_bytes)
                .map(CasDigest::Sha256)
                .map_err(map_err)
        }
        DigestAlgorithm::Sha512 => {
            try_sha512_domain(DOMAIN_CAS_NODE_SHA512_TAG, canonical_node_bytes)
                .map(CasDigest::Sha512)
                .map_err(map_err)
        }
    }
}

/// Single chunk descriptor inside a [`CasManifest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CasChunkEntry {
    /// Zero-based contiguous chunk index.
    pub index: u32,
    /// Domain-separated SHA-256 or SHA-512 digest of the chunk (prefix
    /// `"munio:cas:chunk:sha{256,512}:v1\0"`, including the trailing NUL byte).
    pub digest: CasDigest,
    /// Exact byte length of the chunk (`CAS_CHUNK_BYTES` for non-final chunks; `1..=CAS_CHUNK_BYTES`
    /// for the final chunk).
    pub length: u32,
}

/// Content-addressed file manifest specifying fixed 1 MiB chunking and exact byte length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasManifest {
    /// Total file size in bytes (`0` iff `chunks` is empty).
    pub total_bytes: u64,
    /// Fixed chunk size in bytes (must equal [`CAS_CHUNK_BYTES`]).
    pub chunk_size: u32,
    /// Ordered chunk descriptors (`0..n`).
    pub chunks: Vec<CasChunkEntry>,
}

impl CasManifest {
    /// Validate the fixed 1 MiB chunking layout, contiguous indexing, and exact total-byte sum.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::CasLayoutViolation`] if any invariant is violated.
    pub fn validate(&self) -> Result<(), ProtoError> {
        self.validate_and_total_i64().map(|_| ())
    }

    fn validate_and_total_i64(&self) -> Result<i64, ProtoError> {
        if self.chunk_size != CAS_CHUNK_BYTES {
            return Err(ProtoError::CasLayoutViolation {
                reason: "invalid_chunk_size",
            });
        }
        if self.chunks.len() > MAX_CAS_MANIFEST_CHUNKS {
            return Err(ProtoError::CasLayoutViolation {
                reason: "too_many_chunks",
            });
        }
        let total_i64 =
            i64::try_from(self.total_bytes).map_err(|_| ProtoError::CasLayoutViolation {
                reason: "total_bytes_exceeds_mcj1_safe_int",
            })?;
        if total_i64 > MCJ1_MAX_SAFE_INT {
            return Err(ProtoError::CasLayoutViolation {
                reason: "total_bytes_exceeds_mcj1_safe_int",
            });
        }
        if self.chunks.is_empty() {
            if self.total_bytes != 0 {
                return Err(ProtoError::CasLayoutViolation {
                    reason: "empty_chunks_with_nonzero_total",
                });
            }
            return Ok(0);
        }

        let last_idx = self.chunks.len() - 1;
        let first_algorithm = self.chunks[0].digest.algorithm();
        let mut sum = 0u64;
        let mut expected_index = 0u32;
        for (pos, entry) in self.chunks.iter().enumerate() {
            if entry.digest.algorithm() != first_algorithm {
                return Err(ProtoError::CasLayoutViolation {
                    reason: "mixed_cas_digest_algorithms",
                });
            }
            if entry.index != expected_index {
                return Err(ProtoError::CasLayoutViolation {
                    reason: "non_contiguous_chunk_index",
                });
            }
            expected_index = expected_index.saturating_add(1);
            if pos < last_idx {
                if entry.length != CAS_CHUNK_BYTES {
                    return Err(ProtoError::CasLayoutViolation {
                        reason: "non_final_chunk_not_full_size",
                    });
                }
            } else if entry.length == 0 || entry.length > CAS_CHUNK_BYTES {
                return Err(ProtoError::CasLayoutViolation {
                    reason: "final_chunk_size_out_of_bounds",
                });
            }
            sum =
                sum.checked_add(u64::from(entry.length))
                    .ok_or(ProtoError::CasLayoutViolation {
                        reason: "total_bytes_overflow",
                    })?;
        }
        if sum != self.total_bytes {
            return Err(ProtoError::CasLayoutViolation {
                reason: "total_bytes_mismatch",
            });
        }
        Ok(total_i64)
    }

    /// Serialize this validated manifest into canonical MCJ-1 JSON UTF-8 bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] when layout validation or MCJ-1 serialization fails.
    pub fn to_canonical_json_bytes(&self) -> Result<Vec<u8>, ProtoError> {
        let total_i64 = self.validate_and_total_i64()?;
        let mut chunk_values = Vec::with_capacity(self.chunks.len());
        for entry in &self.chunks {
            let mut c = BTreeMap::new();
            c.insert("index".to_string(), JsonValue::Int(i64::from(entry.index)));
            c.insert(
                "digest".to_string(),
                JsonValue::String(entry.digest.to_hex()),
            );
            c.insert(
                "length".to_string(),
                JsonValue::Int(i64::from(entry.length)),
            );
            chunk_values.push(JsonValue::Object(c));
        }

        let mut obj = BTreeMap::new();
        obj.insert("total_bytes".to_string(), JsonValue::Int(total_i64));
        obj.insert(
            "chunk_size".to_string(),
            JsonValue::Int(i64::from(self.chunk_size)),
        );
        obj.insert("chunks".to_string(), JsonValue::Array(chunk_values));

        encode_cas_mcj1(obj, "cas_manifest_mcj1_failed")
    }

    /// Strictly decode a [`CasManifest`] from exact canonical MCJ-1 JSON UTF-8 bytes, rejecting
    /// non-canonical formatting, unknown members, wrong value types, out-of-range integers,
    /// non-canonical digest hex, and invalid chunk layouts.
    ///
    /// To also authenticate the exact received bytes against an expected file digest, check
    /// [`digest_cas_file_manifest`] or call [`Self::verify_into`].
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidCanonicalJson`] or [`ProtoError::CasLayoutViolation`].
    pub fn from_canonical_json_bytes(bytes: &[u8]) -> Result<Self, ProtoError> {
        const REASON: &str = "cas_manifest_invalid_json";
        let mut map = decode_cas_mcj1_object(bytes, REASON)?;
        if map.len() != 3 {
            return Err(ProtoError::InvalidCanonicalJson { reason: REASON });
        }
        let total_val = map
            .remove("total_bytes")
            .ok_or(ProtoError::InvalidCanonicalJson { reason: REASON })?;
        let chunk_size_val = map
            .remove("chunk_size")
            .ok_or(ProtoError::InvalidCanonicalJson { reason: REASON })?;
        let chunks_val = map
            .remove("chunks")
            .ok_or(ProtoError::InvalidCanonicalJson { reason: REASON })?;

        let total_bytes = parse_non_negative_u64(&total_val, REASON)?;
        let chunk_size = parse_non_negative_u32(&chunk_size_val, REASON)?;
        let JsonValue::Array(chunk_items) = chunks_val else {
            return Err(ProtoError::InvalidCanonicalJson { reason: REASON });
        };
        if chunk_items.len() > MAX_CAS_MANIFEST_CHUNKS {
            return Err(ProtoError::CasLayoutViolation {
                reason: "too_many_chunks",
            });
        }
        let mut chunks = Vec::with_capacity(chunk_items.len());
        for item in chunk_items {
            let JsonValue::Object(mut entry_map) = item else {
                return Err(ProtoError::InvalidCanonicalJson { reason: REASON });
            };
            if entry_map.len() != 3 {
                return Err(ProtoError::InvalidCanonicalJson { reason: REASON });
            }
            let idx_val = entry_map
                .remove("index")
                .ok_or(ProtoError::InvalidCanonicalJson { reason: REASON })?;
            let digest_val = entry_map
                .remove("digest")
                .ok_or(ProtoError::InvalidCanonicalJson { reason: REASON })?;
            let len_val = entry_map
                .remove("length")
                .ok_or(ProtoError::InvalidCanonicalJson { reason: REASON })?;
            chunks.push(CasChunkEntry {
                index: parse_non_negative_u32(&idx_val, REASON)?,
                digest: parse_canonical_cas_digest_hex(&digest_val, REASON)?,
                length: parse_non_negative_u32(&len_val, REASON)?,
            });
        }

        let manifest = Self {
            total_bytes,
            chunk_size,
            chunks,
        };
        manifest.validate()?;
        Ok(manifest)
    }

    /// Compute the domain-separated file manifest digest under `algorithm` (prefix
    /// `"munio:cas:file:sha{256,512}:v1\0"`, including the trailing NUL byte).
    ///
    /// For non-empty manifests, `algorithm` MUST match the uniform algorithm of all chunk digests
    /// in `self.chunks`; otherwise fails closed with [`ProtoError::CasLayoutViolation`].
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] if manifest validation, algorithm uniformity, or canonical hashing
    /// fails.
    pub fn file_digest(&self, algorithm: DigestAlgorithm) -> Result<CasDigest, ProtoError> {
        let canonical = self.to_canonical_json_bytes()?;
        if let Some(first) = self.chunks.first()
            && first.digest.algorithm() != algorithm
        {
            return Err(ProtoError::CasLayoutViolation {
                reason: "mixed_cas_digest_algorithms",
            });
        }
        digest_cas_file_manifest(&canonical, algorithm)
    }

    /// Verify that this manifest is valid, that `expected_file_digest` is admitted under
    /// `profile`, and that the computed file digest matches `expected_file_digest` in constant
    /// time.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::CryptoPolicyViolation`], [`ProtoError::CasLayoutViolation`], or
    /// [`ProtoError::CasIntegrityFailure`].
    pub fn verify_against_file_digest(
        &self,
        expected_file_digest: &CasDigest,
        profile: CryptoProfile,
    ) -> Result<(), ProtoError> {
        expected_file_digest.enforce_profile(profile)?;
        let computed = self.file_digest(expected_file_digest.algorithm())?;
        if !ct_eq_bytes(computed.as_bytes(), expected_file_digest.as_bytes()) {
            return Err(ProtoError::CasIntegrityFailure {
                reason: "manifest_digest_mismatch",
            });
        }
        Ok(())
    }

    /// Consume and verify `self` once against `expected_file_digest` under `profile`, returning a
    /// [`VerifiedCasManifest`] suitable for repeated `O(1)` chunk verifications without
    /// re-serializing or re-hashing the manifest.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::CryptoPolicyViolation`], [`ProtoError::CasLayoutViolation`], or
    /// [`ProtoError::CasIntegrityFailure`].
    pub fn verify_into(
        self,
        expected_file_digest: &CasDigest,
        profile: CryptoProfile,
    ) -> Result<VerifiedCasManifest, ProtoError> {
        self.verify_against_file_digest(expected_file_digest, profile)?;
        Ok(VerifiedCasManifest {
            manifest: self,
            file_digest: *expected_file_digest,
            crypto_profile: profile,
        })
    }
}

/// Authenticated [`CasManifest`] paired with its pre-verified domain-separated file digest and
/// active [`CryptoProfile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCasManifest {
    manifest: CasManifest,
    file_digest: CasDigest,
    crypto_profile: CryptoProfile,
}

impl VerifiedCasManifest {
    /// Borrow the verified [`CasManifest`].
    #[must_use]
    pub const fn manifest(&self) -> &CasManifest {
        &self.manifest
    }

    /// Borrow the verified domain-separated file manifest digest.
    #[must_use]
    pub const fn file_digest(&self) -> &CasDigest {
        &self.file_digest
    }

    /// Active [`CryptoProfile`] under which this manifest was verified.
    #[must_use]
    pub const fn crypto_profile(&self) -> CryptoProfile {
        self.crypto_profile
    }
}

/// Interior Merkle tree node hashing an ordered list of uniform-algorithm child digests under
/// domain prefix `"munio:cas:node:sha{256,512}:v1\0"` (including the trailing NUL byte).
///
/// # Normative Composition Rule
///
/// Objects up to [`FULL_CAS_MANIFEST_BYTES`] (`4 GiB`, including empty `0`-byte objects) MUST be
/// represented as a single standalone [`CasManifest`] without an enclosing [`CasMerkleNode`].
/// Objects strictly larger than [`FULL_CAS_MANIFEST_BYTES`] are canonically partitioned into
/// left-packed [`FULL_CAS_MANIFEST_BYTES`] leaves followed by one non-empty final leaf
/// (`1..=FULL_CAS_MANIFEST_BYTES`) and grouped bottom-up in blocks of
/// [`MAX_MERKLE_NODE_CHILDREN`] (`1024`):
///
/// - `level == 1`: `children` are ordered [`CasManifest`] digests computed under
///   `"munio:cas:file:sha{256,512}:v1\0"`, representing ordered manifest slices of a composed CAS
///   object. Verify each child with [`VerifiedCasMerkleNode::verify_leaf_manifest`].
/// - `level >= 2` (up to [`MAX_MERKLE_TREE_DEPTH`]): `children` are ordered [`CasMerkleNode`]
///   digests computed under `"munio:cas:node:sha{256,512}:v1\0"`, each strictly at
///   `child.level == parent.level - 1`. Verify each child with
///   [`VerifiedCasMerkleNode::verify_child_node`].
/// - Canonical root and fullness invariants enforced by
///   [`VerifiedCasMerkleNode::verify_composed_tree_total_bytes`]:
///   1. The root node MUST have at least `2` children (prohibiting redundant single-child root
///      wrappers and guaranteeing minimal height `ceil(log_1024(leaf_count))`).
///   2. Every non-rightmost interior node MUST be full (`children.len() == MAX_MERKLE_NODE_CHILDREN`).
///      Non-root rightmost interior nodes may have `1..=MAX_MERKLE_NODE_CHILDREN` children.
///   3. Every leaf [`CasManifest`] MUST be non-empty (`total_bytes >= 1`).
///   4. Every globally non-final leaf [`CasManifest`] MUST be full
///      (`total_bytes == FULL_CAS_MANIFEST_BYTES`).
/// - Because the partition and tree shape are uniquely determined by byte length, any given
///   composed object byte stream has a single canonical root digest. Total byte length is derived
///   with checked `u64` addition across all verified descendant [`VerifiedCasManifest`] leaves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasMerkleNode {
    /// Tree level (`1` above [`CasManifest`] leaves; `2..=MAX_MERKLE_TREE_DEPTH` above child
    /// [`CasMerkleNode`]s at `level - 1`).
    pub level: u16,
    /// Non-empty ordered uniform-algorithm child digests (`1..=MAX_MERKLE_NODE_CHILDREN`).
    pub children: Vec<CasDigest>,
}

impl CasMerkleNode {
    /// Validate Merkle node level (`1..=MAX_MERKLE_TREE_DEPTH`), bounded fanout, and uniform
    /// child digest algorithm.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::CasLayoutViolation`] if `level == 0`,
    /// `level > MAX_MERKLE_TREE_DEPTH`, `children` is empty,
    /// `children.len() > MAX_MERKLE_NODE_CHILDREN`, or `children` mixes SHA-256 and SHA-512
    /// digests.
    pub fn validate(&self) -> Result<(), ProtoError> {
        self.validate_and_algorithm().map(|_| ())
    }

    fn validate_and_algorithm(&self) -> Result<DigestAlgorithm, ProtoError> {
        if self.level == 0 {
            return Err(ProtoError::CasLayoutViolation {
                reason: "merkle_node_level_zero",
            });
        }
        if self.level > MAX_MERKLE_TREE_DEPTH {
            return Err(ProtoError::CasLayoutViolation {
                reason: "merkle_node_level_exceeds_max_depth",
            });
        }
        let Some(first) = self.children.first() else {
            return Err(ProtoError::CasLayoutViolation {
                reason: "merkle_node_children_bounds",
            });
        };
        if self.children.len() > MAX_MERKLE_NODE_CHILDREN {
            return Err(ProtoError::CasLayoutViolation {
                reason: "merkle_node_children_bounds",
            });
        }
        let first_algorithm = first.algorithm();
        if self
            .children
            .iter()
            .skip(1)
            .any(|child| child.algorithm() != first_algorithm)
        {
            return Err(ProtoError::CasLayoutViolation {
                reason: "mixed_cas_digest_algorithms",
            });
        }
        Ok(first_algorithm)
    }

    fn encode_validated_mcj1(&self) -> Result<Vec<u8>, ProtoError> {
        let children = self
            .children
            .iter()
            .map(|d| JsonValue::String(d.to_hex()))
            .collect();
        let mut obj = BTreeMap::new();
        obj.insert("level".to_string(), JsonValue::Int(i64::from(self.level)));
        obj.insert("children".to_string(), JsonValue::Array(children));
        encode_cas_mcj1(obj, "cas_node_mcj1_failed")
    }

    /// Serialize this Merkle node into canonical MCJ-1 JSON UTF-8 bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] if validation or MCJ-1 serialization fails.
    pub fn to_canonical_json_bytes(&self) -> Result<Vec<u8>, ProtoError> {
        self.validate_and_algorithm()?;
        self.encode_validated_mcj1()
    }

    /// Strictly decode a [`CasMerkleNode`] from exact canonical MCJ-1 JSON UTF-8 bytes,
    /// rejecting non-canonical formatting, unknown members, wrong value types, out-of-range
    /// levels, non-canonical digest hex, mixed digest algorithms, and invalid fanout bounds.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidCanonicalJson`] or [`ProtoError::CasLayoutViolation`].
    pub fn from_canonical_json_bytes(bytes: &[u8]) -> Result<Self, ProtoError> {
        const REASON: &str = "cas_node_invalid_json";
        let mut map = decode_cas_mcj1_object(bytes, REASON)?;
        if map.len() != 2 {
            return Err(ProtoError::InvalidCanonicalJson { reason: REASON });
        }
        let level_val = map
            .remove("level")
            .ok_or(ProtoError::InvalidCanonicalJson { reason: REASON })?;
        let children_val = map
            .remove("children")
            .ok_or(ProtoError::InvalidCanonicalJson { reason: REASON })?;

        let level = parse_non_negative_u16(&level_val, REASON)?;
        let JsonValue::Array(child_items) = children_val else {
            return Err(ProtoError::InvalidCanonicalJson { reason: REASON });
        };
        if child_items.is_empty() || child_items.len() > MAX_MERKLE_NODE_CHILDREN {
            return Err(ProtoError::CasLayoutViolation {
                reason: "merkle_node_children_bounds",
            });
        }
        let mut children = Vec::with_capacity(child_items.len());
        for item in &child_items {
            children.push(parse_canonical_cas_digest_hex(item, REASON)?);
        }
        let node = Self { level, children };
        node.validate()?;
        Ok(node)
    }

    /// Compute the domain-separated Merkle node digest under the node's uniform child digest
    /// algorithm (prefix `"munio:cas:node:sha{256,512}:v1\0"`, including the trailing NUL byte).
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] if validation or hashing fails.
    pub fn node_digest(&self) -> Result<CasDigest, ProtoError> {
        let algorithm = self.validate_and_algorithm()?;
        let canonical = self.encode_validated_mcj1()?;
        digest_cas_merkle_node(&canonical, algorithm)
    }

    /// Verify that `expected_digest` is admitted under `profile` and that this Merkle node matches
    /// `expected_digest` in constant time.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::CryptoPolicyViolation`], [`ProtoError::CasLayoutViolation`], or
    /// [`ProtoError::CasIntegrityFailure`].
    pub fn verify_against_digest(
        &self,
        expected_digest: &CasDigest,
        profile: CryptoProfile,
    ) -> Result<(), ProtoError> {
        expected_digest.enforce_profile(profile)?;
        let computed = self.node_digest()?;
        if !ct_eq_bytes(computed.as_bytes(), expected_digest.as_bytes()) {
            return Err(ProtoError::CasIntegrityFailure {
                reason: "merkle_node_digest_mismatch",
            });
        }
        Ok(())
    }

    /// Consume and verify `self` against `expected_digest` under `profile`, returning a
    /// [`VerifiedCasMerkleNode`] for strict level-checked child traversal.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::CryptoPolicyViolation`], [`ProtoError::CasLayoutViolation`], or
    /// [`ProtoError::CasIntegrityFailure`].
    pub fn verify_into(
        self,
        expected_digest: &CasDigest,
        profile: CryptoProfile,
    ) -> Result<VerifiedCasMerkleNode, ProtoError> {
        self.verify_against_digest(expected_digest, profile)?;
        Ok(VerifiedCasMerkleNode {
            node: self,
            node_digest: *expected_digest,
            crypto_profile: profile,
        })
    }
}

/// Authenticated [`CasMerkleNode`] paired with its verified domain-separated node digest and
/// active [`CryptoProfile`], enforcing the normative CAS Merkle composition rules during tree
/// traversal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCasMerkleNode {
    node: CasMerkleNode,
    node_digest: CasDigest,
    crypto_profile: CryptoProfile,
}

impl VerifiedCasMerkleNode {
    /// Borrow the verified [`CasMerkleNode`].
    #[must_use]
    pub const fn node(&self) -> &CasMerkleNode {
        &self.node
    }

    /// Borrow the verified domain-separated node digest (`"munio:cas:node:sha{256,512}:v1\0"`).
    #[must_use]
    pub const fn node_digest(&self) -> &CasDigest {
        &self.node_digest
    }

    /// Active [`CryptoProfile`] under which this node was verified.
    #[must_use]
    pub const fn crypto_profile(&self) -> CryptoProfile {
        self.crypto_profile
    }

    /// Tree level of this verified node (`1..=MAX_MERKLE_TREE_DEPTH`).
    #[must_use]
    pub const fn level(&self) -> u16 {
        self.node.level
    }

    /// Ordered child digests committed by this verified node.
    #[must_use]
    pub fn children(&self) -> &[CasDigest] {
        &self.node.children
    }

    /// Verify an interior child [`CasMerkleNode`] at `child_index`.
    ///
    /// Enforces `self.level() >= 2`, `child_index < self.children().len()`,
    /// `child.level == self.level() - 1`, active [`CryptoProfile`] admission, and constant-time
    /// match against `self.children()[child_index]` under `"munio:cas:node:sha{256,512}:v1\0"`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::CasLayoutViolation`] if `self.level() < 2`, `child_index` is out of
    /// bounds, or `child` fails layout/level validation, [`ProtoError::CryptoPolicyViolation`] if
    /// profile admission fails, or [`ProtoError::CasIntegrityFailure`] if the child digest
    /// mismatches.
    pub fn verify_child_node(
        &self,
        child_index: usize,
        child: CasMerkleNode,
    ) -> Result<Self, ProtoError> {
        if self.node.level < 2 {
            return Err(ProtoError::CasLayoutViolation {
                reason: "merkle_level_one_requires_manifest_children",
            });
        }
        let Some(expected_digest) = self.node.children.get(child_index) else {
            return Err(ProtoError::CasLayoutViolation {
                reason: "merkle_child_index_out_of_range",
            });
        };
        child.validate()?;
        if child.level != self.node.level - 1 {
            return Err(ProtoError::CasLayoutViolation {
                reason: "merkle_child_level_mismatch",
            });
        }
        child.verify_into(expected_digest, self.crypto_profile)
    }

    /// Verify a leaf [`CasManifest`] at `child_index` under a level-`1` Merkle node.
    ///
    /// Enforces `self.level() == 1`, `child_index < self.children().len()`, manifest layout
    /// validity, active [`CryptoProfile`] admission, and constant-time match against
    /// `self.children()[child_index]` under `"munio:cas:file:sha{256,512}:v1\0"`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::CasLayoutViolation`] if `self.level() != 1`, `child_index` is out
    /// of bounds, or `manifest` fails layout validation, [`ProtoError::CryptoPolicyViolation`] if
    /// profile admission fails, or [`ProtoError::CasIntegrityFailure`] if the file manifest
    /// digest mismatches.
    pub fn verify_leaf_manifest(
        &self,
        child_index: usize,
        manifest: CasManifest,
    ) -> Result<VerifiedCasManifest, ProtoError> {
        if self.node.level != 1 {
            return Err(ProtoError::CasLayoutViolation {
                reason: "merkle_interior_node_requires_node_children",
            });
        }
        let Some(expected_digest) = self.node.children.get(child_index) else {
            return Err(ProtoError::CasLayoutViolation {
                reason: "merkle_child_index_out_of_range",
            });
        };
        manifest.verify_into(expected_digest, self.crypto_profile)
    }

    /// Traverse and cryptographically verify the entire canonical composed Merkle tree rooted at
    /// `self`, enforcing the normative left-packed layout rules and deriving the exact composed
    /// object byte length via checked `u64` addition across all verified descendant
    /// [`VerifiedCasManifest`] leaves in left-to-right order.
    ///
    /// Canonical layout invariants enforced during traversal:
    /// - The root node MUST have at least `2` children (`"composed_root_redundant_wrapper"`).
    /// - Every non-rightmost interior child node MUST have exactly [`MAX_MERKLE_NODE_CHILDREN`]
    ///   children (`"composed_non_rightmost_node_not_full"`).
    /// - Every descendant leaf [`CasManifest`] MUST be non-empty (`"composed_empty_leaf"`).
    /// - Every non-final leaf [`CasManifest`] MUST have `total_bytes == FULL_CAS_MANIFEST_BYTES`
    ///   (`"composed_non_final_leaf_not_full"`).
    ///
    /// Total visited entries (this root node plus every verified child node and leaf manifest)
    /// are strictly bounded by `max_visits` to prevent DAG-sharing expansion amplification.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::LimitExceeded`] if `max_visits` is exceeded,
    /// [`ProtoError::CasLayoutViolation`] on canonical layout/level violations or `u64` length
    /// overflow, [`ProtoError::CasIntegrityFailure`] on any digest mismatch, or any error
    /// returned by `load_node` / `load_manifest`.
    pub fn verify_composed_tree_total_bytes<FN, FM>(
        &self,
        max_visits: usize,
        load_node: &mut FN,
        load_manifest: &mut FM,
    ) -> Result<u64, ProtoError>
    where
        FN: FnMut(&CasDigest) -> Result<CasMerkleNode, ProtoError>,
        FM: FnMut(&CasDigest) -> Result<CasManifest, ProtoError>,
    {
        self.verify_composed_tree_total_bytes_with_fanout(
            max_visits,
            MAX_MERKLE_NODE_CHILDREN,
            load_node,
            load_manifest,
        )
    }

    fn verify_composed_tree_total_bytes_with_fanout<FN, FM>(
        &self,
        max_visits: usize,
        max_node_children: usize,
        load_node: &mut FN,
        load_manifest: &mut FM,
    ) -> Result<u64, ProtoError>
    where
        FN: FnMut(&CasDigest) -> Result<CasMerkleNode, ProtoError>,
        FM: FnMut(&CasDigest) -> Result<CasManifest, ProtoError>,
    {
        if self.node.children.len() < 2 {
            return Err(ProtoError::CasLayoutViolation {
                reason: "composed_root_redundant_wrapper",
            });
        }
        // The root has at least two children, so the child loop immediately checks
        // `*visits > max_visits` before the first loader call (including when `max_visits <= 1`).
        let mut visits = 1usize;
        self.verify_subtree_total_bytes(
            max_visits,
            &mut visits,
            true,
            max_node_children,
            load_node,
            load_manifest,
        )
    }

    fn verify_subtree_total_bytes<FN, FM>(
        &self,
        max_visits: usize,
        visits: &mut usize,
        is_rightmost: bool,
        max_node_children: usize,
        load_node: &mut FN,
        load_manifest: &mut FM,
    ) -> Result<u64, ProtoError>
    where
        FN: FnMut(&CasDigest) -> Result<CasMerkleNode, ProtoError>,
        FM: FnMut(&CasDigest) -> Result<CasManifest, ProtoError>,
    {
        let mut total = 0u64;
        let child_count = self.node.children.len();
        if self.node.level == 1 {
            for (idx, digest) in self.node.children.iter().enumerate() {
                *visits = visits.saturating_add(1);
                if *visits > max_visits {
                    return Err(ProtoError::LimitExceeded {
                        limit: "max_merkle_traversal_visits",
                    });
                }
                let manifest = load_manifest(digest)?;
                let verified_manifest = self.verify_leaf_manifest(idx, manifest)?;
                let leaf_total = verified_manifest.manifest().total_bytes;
                if leaf_total == 0 {
                    return Err(ProtoError::CasLayoutViolation {
                        reason: "composed_empty_leaf",
                    });
                }
                let child_is_rightmost = is_rightmost && idx + 1 == child_count;
                if !child_is_rightmost && leaf_total != FULL_CAS_MANIFEST_BYTES {
                    return Err(ProtoError::CasLayoutViolation {
                        reason: "composed_non_final_leaf_not_full",
                    });
                }
                total = total
                    .checked_add(leaf_total)
                    .ok_or(ProtoError::CasLayoutViolation {
                        reason: "composed_total_bytes_overflow",
                    })?;
            }
        } else {
            for (idx, digest) in self.node.children.iter().enumerate() {
                *visits = visits.saturating_add(1);
                if *visits > max_visits {
                    return Err(ProtoError::LimitExceeded {
                        limit: "max_merkle_traversal_visits",
                    });
                }
                let child = load_node(digest)?;
                let verified_child = self.verify_child_node(idx, child)?;
                let child_is_rightmost = is_rightmost && idx + 1 == child_count;
                if !child_is_rightmost && verified_child.children().len() != max_node_children {
                    return Err(ProtoError::CasLayoutViolation {
                        reason: "composed_non_rightmost_node_not_full",
                    });
                }
                let sub_total = verified_child.verify_subtree_total_bytes(
                    max_visits,
                    visits,
                    child_is_rightmost,
                    max_node_children,
                    load_node,
                    load_manifest,
                )?;
                total = total
                    .checked_add(sub_total)
                    .ok_or(ProtoError::CasLayoutViolation {
                        reason: "composed_total_bytes_overflow",
                    })?;
            }
        }
        Ok(total)
    }
}

/// Shared `O(1)` verification of chunk bytes against an authenticated [`VerifiedCasManifest`].
///
/// When `precomputed_digest` is `Some(digest)`, the caller guarantees that `digest` was locally
/// computed via [`digest_cas_chunk`] over the exact immutable `data` slice (never an untrusted
/// peer-declared digest), avoiding a duplicate full-chunk hash while still checking manifest
/// digest, chunk index, exact byte length, and constant-time digest equality against the trusted
/// manifest entry.
fn verify_chunk_bytes_against_manifest(
    manifest_digest: &CasDigest,
    chunk_index: u32,
    data: &[u8],
    precomputed_digest: Option<CasDigest>,
    verified: &VerifiedCasManifest,
) -> Result<CasDigest, ProtoError> {
    if !ct_eq_bytes(
        manifest_digest.as_bytes(),
        verified.file_digest().as_bytes(),
    ) {
        return Err(ProtoError::CasIntegrityFailure {
            reason: "manifest_digest_mismatch",
        });
    }
    let Some(entry) = verified.manifest().chunks.get(chunk_index as usize) else {
        return Err(ProtoError::CasLayoutViolation {
            reason: "chunk_index_out_of_range",
        });
    };
    if data.len() != entry.length as usize {
        return Err(ProtoError::CasIntegrityFailure {
            reason: "chunk_length_mismatch",
        });
    }
    let computed = match precomputed_digest {
        Some(digest) => digest,
        None => digest_cas_chunk(data, entry.digest.algorithm())?,
    };
    if !ct_eq_bytes(computed.as_bytes(), entry.digest.as_bytes()) {
        return Err(ProtoError::CasIntegrityFailure {
            reason: "chunk_digest_mismatch",
        });
    }
    Ok(computed)
}

/// Chunk bytes cryptographically bound to an authenticated [`VerifiedCasManifest`].
///
/// Constructible ONLY through manifest-binding verification
/// ([`UnboundCasChunkCarrier::bind_to_manifest`], [`UnboundCasChunkPayload::bind_to_manifest`],
/// or [`CasChunkCarrier::bind_to_manifest`]), making it a compile-time error for downstream
/// callers to read raw chunk bytes before verifying them against a trusted manifest.
///
/// ```compile_fail
/// use munio_agent_proto::cas::{CasDigest, VerifiedCasChunk};
/// use munio_contracts::digest::Sha256Digest;
///
/// let _forged = VerifiedCasChunk {
///     manifest_digest: CasDigest::from(Sha256Digest::from_bytes([0u8; 32])),
///     chunk_index: 0,
///     chunk_digest: CasDigest::from(Sha256Digest::from_bytes([0u8; 32])),
///     data: vec![1, 2, 3],
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCasChunk {
    manifest_digest: CasDigest,
    chunk_index: u32,
    chunk_digest: CasDigest,
    data: Vec<u8>,
}

impl VerifiedCasChunk {
    /// Domain-separated digest of the owning [`VerifiedCasManifest`].
    #[must_use]
    pub const fn manifest_digest(&self) -> &CasDigest {
        &self.manifest_digest
    }

    /// Zero-based chunk index verified against the owning manifest.
    #[must_use]
    pub const fn chunk_index(&self) -> u32 {
        self.chunk_index
    }

    /// Domain-separated digest of the verified chunk bytes.
    #[must_use]
    pub const fn chunk_digest(&self) -> &CasDigest {
        &self.chunk_digest
    }

    /// Borrow the manifest-verified raw chunk bytes (`1..=CAS_CHUNK_BYTES`).
    #[must_use]
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Consume this verified chunk and return its manifest-verified raw bytes without copying.
    #[must_use]
    pub fn into_data(self) -> Vec<u8> {
        self.data
    }
}

/// Unverified chunk payload received from a CAS peer that has NOT yet been bound to an
/// authenticated [`VerifiedCasManifest`].
///
/// Raw chunk bytes are intentionally inaccessible until [`Self::bind_to_manifest`] succeeds and
/// returns a [`VerifiedCasChunk`].
///
/// ```compile_fail
/// use munio_agent_proto::cas::{CasDigest, UnboundCasChunkPayload};
/// use munio_contracts::digest::Sha256Digest;
///
/// let unbound = UnboundCasChunkPayload::new(
///     CasDigest::from(Sha256Digest::from_bytes([0u8; 32])),
///     0,
///     vec![1, 2, 3],
/// );
/// let _bytes = &unbound.data;
/// ```
///
/// ```compile_fail
/// use munio_agent_proto::cas::{CasDigest, UnboundCasChunkPayload};
/// use munio_contracts::digest::Sha256Digest;
///
/// let unbound = UnboundCasChunkPayload::new(
///     CasDigest::from(Sha256Digest::from_bytes([0u8; 32])),
///     0,
///     vec![1, 2, 3],
/// );
/// let _bytes = unbound.data();
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct UnboundCasChunkPayload {
    manifest_digest: CasDigest,
    chunk_index: u32,
    data: Vec<u8>,
    verified_chunk_digest: Option<CasDigest>,
}

impl fmt::Debug for UnboundCasChunkPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnboundCasChunkPayload")
            .field("manifest_digest", &self.manifest_digest)
            .field("chunk_index", &self.chunk_index)
            .field("data_len", &self.data.len())
            .finish()
    }
}

impl UnboundCasChunkPayload {
    /// Construct an unbound chunk payload for subsequent verification via
    /// [`Self::bind_to_manifest`].
    #[must_use]
    pub const fn new(manifest_digest: CasDigest, chunk_index: u32, data: Vec<u8>) -> Self {
        Self {
            manifest_digest,
            chunk_index,
            data,
            verified_chunk_digest: None,
        }
    }

    /// Declared file manifest digest (not yet verified against a trusted manifest).
    #[must_use]
    pub const fn manifest_digest(&self) -> &CasDigest {
        &self.manifest_digest
    }

    /// Declared zero-based chunk index (not yet verified against a trusted manifest).
    #[must_use]
    pub const fn chunk_index(&self) -> u32 {
        self.chunk_index
    }

    /// Declared raw byte length of the unbound chunk payload.
    #[must_use]
    pub fn data_len(&self) -> usize {
        self.data.len()
    }

    /// Verify `self` against an already-authenticated [`VerifiedCasManifest`] in `O(1)` manifest
    /// overhead (constant-time digest match against `verified.file_digest()`), checking chunk
    /// index, exact declared byte length, and constant-time domain-separated chunk digest, and
    /// promoting the payload into a [`VerifiedCasChunk`] without copying chunk bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::CasIntegrityFailure`] or [`ProtoError::CasLayoutViolation`] on any
    /// mismatch.
    pub fn bind_to_manifest(
        self,
        verified: &VerifiedCasManifest,
    ) -> Result<VerifiedCasChunk, ProtoError> {
        let chunk_digest = verify_chunk_bytes_against_manifest(
            &self.manifest_digest,
            self.chunk_index,
            &self.data,
            self.verified_chunk_digest,
            verified,
        )?;
        Ok(VerifiedCasChunk {
            manifest_digest: self.manifest_digest,
            chunk_index: self.chunk_index,
            chunk_digest,
            data: self.data,
        })
    }
}

/// Canonical MCJ-1 metadata bound inside [`CasChunkCarrier::metadata_carrier`] for
/// `munio.cas.v1.CasService/GetChunk`.
///
/// Carrying only fixed-size metadata inside MCJ-1 JSON while transporting raw chunk bytes in
/// Proto3 `bytes chunk_data = 2` keeps the MCJ-1 document ~210 bytes (well under
/// `MCJ1_MAX_STRING_BYTES`) while supporting full [`CAS_CHUNK_BYTES`] (`1 MiB`) chunks without
/// base64 or JSON expansion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CasChunkMetadata {
    /// Domain-separated SHA-256 or SHA-512 digest of the owning [`CasManifest`].
    pub manifest_digest: CasDigest,
    /// Zero-based chunk index (`0..MAX_CAS_MANIFEST_CHUNKS`).
    pub chunk_index: u32,
    /// Exact byte length of `chunk_data` (`1..=CAS_CHUNK_BYTES`).
    pub chunk_length: u32,
    /// Domain-separated SHA-256 or SHA-512 digest of `chunk_data` under
    /// `"munio:cas:chunk:sha{256,512}:v1\0"`.
    pub chunk_digest: CasDigest,
}

impl CasChunkMetadata {
    /// Validate algorithm uniformity, chunk index, and length bounds.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::CasLayoutViolation`] if `manifest_digest` and `chunk_digest` use
    /// different algorithms, `chunk_index >= MAX_CAS_MANIFEST_CHUNKS`, or `chunk_length` is
    /// outside `1..=CAS_CHUNK_BYTES`.
    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.manifest_digest.algorithm() != self.chunk_digest.algorithm() {
            return Err(ProtoError::CasLayoutViolation {
                reason: "mixed_cas_digest_algorithms",
            });
        }
        if self.chunk_index as usize >= MAX_CAS_MANIFEST_CHUNKS {
            return Err(ProtoError::CasLayoutViolation {
                reason: "chunk_index_out_of_range",
            });
        }
        if self.chunk_length == 0 || self.chunk_length > CAS_CHUNK_BYTES {
            return Err(ProtoError::CasLayoutViolation {
                reason: "chunk_size_out_of_bounds",
            });
        }
        Ok(())
    }

    /// Serialize this validated chunk metadata into canonical MCJ-1 JSON UTF-8 bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] when validation or MCJ-1 serialization fails.
    pub fn to_canonical_json_bytes(&self) -> Result<Vec<u8>, ProtoError> {
        self.validate()?;
        let mut obj = BTreeMap::new();
        obj.insert(
            "manifest_digest".to_string(),
            JsonValue::String(self.manifest_digest.to_hex()),
        );
        obj.insert(
            "chunk_index".to_string(),
            JsonValue::Int(i64::from(self.chunk_index)),
        );
        obj.insert(
            "chunk_length".to_string(),
            JsonValue::Int(i64::from(self.chunk_length)),
        );
        obj.insert(
            "chunk_digest".to_string(),
            JsonValue::String(self.chunk_digest.to_hex()),
        );
        encode_cas_mcj1(obj, "cas_chunk_metadata_mcj1_failed")
    }

    /// Strictly decode [`CasChunkMetadata`] from exact canonical MCJ-1 JSON UTF-8 bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::InvalidCanonicalJson`] or [`ProtoError::CasLayoutViolation`].
    pub fn from_canonical_json_bytes(bytes: &[u8]) -> Result<Self, ProtoError> {
        const REASON: &str = "cas_chunk_metadata_invalid_json";
        let mut map = decode_cas_mcj1_object(bytes, REASON)?;
        if map.len() != 4 {
            return Err(ProtoError::InvalidCanonicalJson { reason: REASON });
        }
        let manifest_digest_val = map
            .remove("manifest_digest")
            .ok_or(ProtoError::InvalidCanonicalJson { reason: REASON })?;
        let chunk_index_val = map
            .remove("chunk_index")
            .ok_or(ProtoError::InvalidCanonicalJson { reason: REASON })?;
        let chunk_length_val = map
            .remove("chunk_length")
            .ok_or(ProtoError::InvalidCanonicalJson { reason: REASON })?;
        let chunk_digest_val = map
            .remove("chunk_digest")
            .ok_or(ProtoError::InvalidCanonicalJson { reason: REASON })?;

        let metadata = Self {
            manifest_digest: parse_canonical_cas_digest_hex(&manifest_digest_val, REASON)?,
            chunk_index: parse_non_negative_u32(&chunk_index_val, REASON)?,
            chunk_length: parse_non_negative_u32(&chunk_length_val, REASON)?,
            chunk_digest: parse_canonical_cas_digest_hex(&chunk_digest_val, REASON)?,
        };
        metadata.validate()?;
        Ok(metadata)
    }
}

fn encode_chunk_carrier_fields(metadata_carrier: &CanonicalCarrier, chunk_data: &[u8]) -> Vec<u8> {
    let inner = metadata_carrier.encode();
    let mut out = Vec::with_capacity(inner.len() + chunk_data.len() + 32);
    encode_bytes_field(1, &inner, &mut out);
    encode_bytes_field(2, chunk_data, &mut out);
    out
}

/// Self-consistent Proto3 `munio.cas.v1.CasChunkCarrier` decoded from an untrusted peer that has
/// NOT yet been authenticated against a trusted [`VerifiedCasManifest`].
///
/// Wire decoding verifies only peer-controlled self-consistency (framing, canonical
/// [`CasChunkMetadata`], and `chunk_data` matching `metadata.chunk_digest`). Raw chunk bytes are
/// intentionally inaccessible on this type until [`Self::bind_to_manifest`] succeeds and returns
/// a [`VerifiedCasChunk`].
///
/// ```compile_fail
/// use munio_agent_proto::cas::UnboundCasChunkCarrier;
///
/// fn reject_raw_read(carrier: &UnboundCasChunkCarrier) -> &[u8] {
///     carrier.chunk_data()
/// }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct UnboundCasChunkCarrier {
    metadata_carrier: CanonicalCarrier,
    metadata: CasChunkMetadata,
    chunk_data: Vec<u8>,
    computed_chunk_digest: CasDigest,
}

impl fmt::Debug for UnboundCasChunkCarrier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnboundCasChunkCarrier")
            .field("manifest_digest", &self.metadata.manifest_digest)
            .field("chunk_index", &self.metadata.chunk_index)
            .field("chunk_data_len", &self.chunk_data.len())
            .finish()
    }
}

impl UnboundCasChunkCarrier {
    /// Encode this unbound carrier back into Proto3 wire bytes (`1=metadata`, `2=chunk_data`).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        encode_chunk_carrier_fields(&self.metadata_carrier, &self.chunk_data)
    }

    /// Borrow the verified [`CanonicalCarrier`] carrying peer-declared [`CasChunkMetadata`].
    #[must_use]
    pub const fn metadata_carrier(&self) -> &CanonicalCarrier {
        &self.metadata_carrier
    }

    /// Borrow the parsed peer-declared [`CasChunkMetadata`] (not yet bound to a trusted manifest).
    #[must_use]
    pub const fn metadata(&self) -> &CasChunkMetadata {
        &self.metadata
    }

    /// Convert this unbound carrier into an [`UnboundCasChunkPayload`] without copying chunk bytes
    /// while preserving the locally computed chunk digest so subsequent manifest binding does not
    /// re-hash the immutable chunk payload.
    #[must_use]
    pub fn into_unbound_payload(self) -> UnboundCasChunkPayload {
        UnboundCasChunkPayload {
            manifest_digest: self.metadata.manifest_digest,
            chunk_index: self.metadata.chunk_index,
            data: self.chunk_data,
            verified_chunk_digest: Some(self.computed_chunk_digest),
        }
    }

    /// Verify this unbound carrier against an already-authenticated [`VerifiedCasManifest`] in
    /// `O(1)` manifest overhead and promote it into a [`VerifiedCasChunk`] without copying chunk
    /// bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::CasIntegrityFailure`] or [`ProtoError::CasLayoutViolation`] on any
    /// manifest, index, length, or digest mismatch.
    pub fn bind_to_manifest(
        self,
        verified: &VerifiedCasManifest,
    ) -> Result<VerifiedCasChunk, ProtoError> {
        self.into_unbound_payload().bind_to_manifest(verified)
    }
}

/// Producer-side Proto3 `munio.cas.v1.CasChunkCarrier` (`1=metadata`, `2=chunk_data`) carrying
/// canonical [`CasChunkMetadata`] bound cryptographically to raw binary chunk bytes up to
/// [`CAS_CHUNK_BYTES`] (`1 MiB`).
///
/// Decoding untrusted wire bytes via [`Self::decode_unbound`] produces an
/// [`UnboundCasChunkCarrier`] whose raw bytes remain inaccessible until bound to an authenticated
/// [`VerifiedCasManifest`].
#[derive(Clone, PartialEq, Eq)]
pub struct CasChunkCarrier {
    metadata_carrier: CanonicalCarrier,
    metadata: CasChunkMetadata,
    chunk_data: Vec<u8>,
    computed_chunk_digest: CasDigest,
}

impl fmt::Debug for CasChunkCarrier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CasChunkCarrier")
            .field("manifest_digest", &self.metadata.manifest_digest)
            .field("chunk_index", &self.metadata.chunk_index)
            .field("chunk_data_len", &self.chunk_data.len())
            .finish()
    }
}

impl CasChunkCarrier {
    /// Build and self-verify a [`CasChunkCarrier`] over raw `chunk_data` (`1..=CAS_CHUNK_BYTES`).
    ///
    /// Computes the domain-separated chunk digest matching `manifest_digest.algorithm()` under
    /// `"munio:cas:chunk:sha{256,512}:v1\0"`, encodes [`CasChunkMetadata`] as canonical MCJ-1 JSON
    /// inside a [`CanonicalCarrier`] with schema [`CAS_CHUNK_SCHEMA_ID`], and retains `chunk_data`
    /// as raw bytes without base64 or JSON expansion.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] if `chunk_data` is empty or exceeds [`CAS_CHUNK_BYTES`],
    /// `chunk_index` is out of range, or canonical carrier construction fails.
    pub fn build_verified(
        manifest_digest: CasDigest,
        chunk_index: u32,
        chunk_data: Vec<u8>,
        digest_algorithm: DigestAlgorithm,
        request_id: &str,
        critical_extensions: &[&str],
    ) -> Result<Self, ProtoError> {
        let chunk_digest = digest_cas_chunk(&chunk_data, manifest_digest.algorithm())?;
        let chunk_length =
            u32::try_from(chunk_data.len()).map_err(|_| ProtoError::CasLayoutViolation {
                reason: "chunk_size_out_of_bounds",
            })?;
        let metadata = CasChunkMetadata {
            manifest_digest,
            chunk_index,
            chunk_length,
            chunk_digest,
        };
        let canonical_bytes = metadata.to_canonical_json_bytes()?;
        let canonical_str =
            core::str::from_utf8(&canonical_bytes).map_err(|_| ProtoError::InvalidUtf8)?;
        let get_chunk_rpc = CasRpcMethod::GetChunk.descriptor();
        let metadata_carrier = CanonicalCarrier::build_verified(
            &get_chunk_rpc,
            CAS_CHUNK_SCHEMA_ID,
            canonical_str,
            digest_algorithm,
            request_id,
            critical_extensions,
        )?;
        Ok(Self {
            metadata_carrier,
            metadata,
            chunk_data,
            computed_chunk_digest: chunk_digest,
        })
    }

    /// Encode this `CasChunkCarrier` into Proto3 wire bytes (`1=metadata`, `2=chunk_data`).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        encode_chunk_carrier_fields(&self.metadata_carrier, &self.chunk_data)
    }

    /// Decode and self-consistency-check a Proto3 `CasChunkCarrier` into an
    /// [`UnboundCasChunkCarrier`], enforcing `max_bytes`, canonical ascending wire field order,
    /// strict-schema rejection of any unrecognized field tag, unique required fields `1`
    /// (`metadata`) and `2` (`chunk_data`), active [`CryptoProfile`] digest admission on both the
    /// carrier envelope and CAS metadata digests, canonical [`CasChunkMetadata`] under schema
    /// [`CAS_CHUNK_SCHEMA_ID`], exact `chunk_data.len() == metadata.chunk_length`, and
    /// constant-time [`digest_cas_chunk`] equality against `metadata.chunk_digest`.
    ///
    /// Because wire bytes originate from an untrusted peer, callers MUST call
    /// [`UnboundCasChunkCarrier::bind_to_manifest`] against an authenticated
    /// [`VerifiedCasManifest`] before reading raw chunk bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] on size overflow, malformed Proto3 framing, non-canonical field
    /// ordering, unknown, duplicate, or missing fields, crypto-profile policy rejection,
    /// metadata/carrier verification failure, or chunk length/digest mismatch.
    pub fn decode_unbound(
        bytes: &[u8],
        max_bytes: u32,
        supported_critical_extensions: &[&str],
        profile: CryptoProfile,
    ) -> Result<UnboundCasChunkCarrier, ProtoError> {
        if bytes.len() > max_bytes as usize {
            return Err(ProtoError::MessageTooLarge {
                actual: bytes.len(),
                limit: max_bytes,
            });
        }

        let mut metadata_raw: Option<&[u8]> = None;
        let mut chunk_raw: Option<&[u8]> = None;
        let mut last_tag: u32 = 0;

        let mut cursor = ProtoFieldCursor::new(bytes);
        while let Some((tag, wire_type, raw)) = cursor.next_field()? {
            if tag < last_tag {
                return Err(ProtoError::MalformedProtobuf {
                    reason: "non_canonical_field_order",
                });
            }
            last_tag = tag;
            match tag {
                1 => {
                    if wire_type != WireType::LengthDelimited {
                        return Err(ProtoError::MalformedProtobuf {
                            reason: "unexpected_wire_type",
                        });
                    }
                    if metadata_raw.is_some() {
                        return Err(ProtoError::DuplicateCarrierField { tag: 1 });
                    }
                    metadata_raw = Some(raw);
                }
                2 => {
                    if wire_type != WireType::LengthDelimited {
                        return Err(ProtoError::MalformedProtobuf {
                            reason: "unexpected_wire_type",
                        });
                    }
                    if chunk_raw.is_some() {
                        return Err(ProtoError::DuplicateCarrierField { tag: 2 });
                    }
                    chunk_raw = Some(raw);
                }
                _ => {
                    return Err(ProtoError::UnknownCarrierField { tag });
                }
            }
        }

        let metadata_raw = metadata_raw
            .filter(|b| !b.is_empty())
            .ok_or(ProtoError::MissingRequiredField { field: "metadata" })?;
        let chunk_raw =
            chunk_raw
                .filter(|b| !b.is_empty())
                .ok_or(ProtoError::MissingRequiredField {
                    field: "chunk_data",
                })?;

        let get_chunk_rpc = CasRpcMethod::GetChunk.descriptor();
        let metadata_carrier = CanonicalCarrier::decode_and_verify(
            metadata_raw,
            max_bytes,
            &get_chunk_rpc,
            CAS_CHUNK_SCHEMA_ID,
            supported_critical_extensions,
            profile,
        )?;
        let metadata =
            CasChunkMetadata::from_canonical_json_bytes(metadata_carrier.canonical_bytes())?;
        metadata.manifest_digest.enforce_profile(profile)?;
        if chunk_raw.len() != metadata.chunk_length as usize {
            return Err(ProtoError::CasIntegrityFailure {
                reason: "chunk_length_mismatch",
            });
        }
        let computed = digest_cas_chunk(chunk_raw, metadata.chunk_digest.algorithm())?;
        if !ct_eq_bytes(computed.as_bytes(), metadata.chunk_digest.as_bytes()) {
            return Err(ProtoError::CasIntegrityFailure {
                reason: "chunk_digest_mismatch",
            });
        }

        Ok(UnboundCasChunkCarrier {
            metadata_carrier,
            metadata,
            chunk_data: chunk_raw.to_vec(),
            computed_chunk_digest: computed,
        })
    }

    /// Borrow the verified [`CanonicalCarrier`] carrying [`CasChunkMetadata`].
    #[must_use]
    pub const fn metadata_carrier(&self) -> &CanonicalCarrier {
        &self.metadata_carrier
    }

    /// Borrow the parsed and verified [`CasChunkMetadata`].
    #[must_use]
    pub const fn metadata(&self) -> &CasChunkMetadata {
        &self.metadata
    }

    /// Convert this producer-side carrier into an [`UnboundCasChunkCarrier`] without copying
    /// chunk bytes.
    #[must_use]
    pub fn into_unbound(self) -> UnboundCasChunkCarrier {
        UnboundCasChunkCarrier {
            metadata_carrier: self.metadata_carrier,
            metadata: self.metadata,
            chunk_data: self.chunk_data,
            computed_chunk_digest: self.computed_chunk_digest,
        }
    }

    /// Verify this chunk carrier against an already-authenticated [`VerifiedCasManifest`] in
    /// `O(1)` manifest overhead and promote it into a [`VerifiedCasChunk`] without copying chunk
    /// bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::CasIntegrityFailure`] or [`ProtoError::CasLayoutViolation`] on any
    /// manifest, index, length, or digest mismatch.
    pub fn bind_to_manifest(
        self,
        verified: &VerifiedCasManifest,
    ) -> Result<VerifiedCasChunk, ProtoError> {
        self.into_unbound().bind_to_manifest(verified)
    }
}

/// Verified outcome carried inside [`CasChunkResponseCarrier`] (`oneof outcome { 1=success,
/// 2=error }`).
#[derive(Clone, PartialEq, Eq)]
pub enum CasChunkResponseOutcome {
    /// Successful full-size CAS chunk payload (`tag 1`) awaiting manifest binding via
    /// [`UnboundCasChunkCarrier::bind_to_manifest`].
    Success(Box<UnboundCasChunkCarrier>),
    /// Structured application error response (`tag 2`).
    Error {
        /// Encoded Proto3 `ErrorCarrier`.
        carrier: ErrorCarrier,
        /// Verified parsed `ErrorDetail`.
        detail: ErrorDetail,
    },
}

impl fmt::Debug for CasChunkResponseOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Success(carrier) => f
                .debug_struct("CasChunkResponseOutcome::Success")
                .field("manifest_digest", &carrier.metadata.manifest_digest)
                .field("chunk_index", &carrier.metadata.chunk_index)
                .field("chunk_data_len", &carrier.chunk_data.len())
                .finish(),
            Self::Error { carrier, detail } => f
                .debug_struct("CasChunkResponseOutcome::Error")
                .field("carrier", carrier)
                .field("detail", detail)
                .finish(),
        }
    }
}

/// Decoded `munio.cas.v1.CasChunkResponseCarrier` carrying an exclusive
/// [`CasChunkResponseOutcome`].
///
/// Strict-schema wire policy: decoding rejects any unrecognized field tag outside `outcome`
/// (`1`, `2`) fail-closed rather than preserving or relaying opaque fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasChunkResponseCarrier {
    outcome: CasChunkResponseOutcome,
}

impl CasChunkResponseCarrier {
    /// Wrap a producer-side [`CasChunkCarrier`] as a success response.
    #[must_use]
    pub fn success(carrier: CasChunkCarrier) -> Self {
        Self {
            outcome: CasChunkResponseOutcome::Success(Box::new(carrier.into_unbound())),
        }
    }

    /// Wrap a verified [`ErrorDetail`] as an application error response.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] when `detail` fails validation or MCJ-1 serialization.
    pub fn error(detail: ErrorDetail) -> Result<Self, ProtoError> {
        let carrier = ErrorCarrier::from_detail(&detail)?;
        Ok(Self {
            outcome: CasChunkResponseOutcome::Error { carrier, detail },
        })
    }

    /// Encode this `CasChunkResponseCarrier` into Proto3 wire bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match &self.outcome {
            CasChunkResponseOutcome::Success(carrier) => {
                let inner = carrier.encode();
                encode_bytes_field(1, &inner, &mut out);
            }
            CasChunkResponseOutcome::Error { carrier, .. } => {
                let inner = carrier.encode();
                encode_bytes_field(2, &inner, &mut out);
            }
        }
        out
    }

    /// Decode and self-consistency-check a Proto3 `CasChunkResponseCarrier`, rejecting empty
    /// outcomes, ambiguous outcomes carrying both `success` and `error`, duplicate or unknown
    /// tags, and invalid inner chunk/error carriers.
    ///
    /// A [`CasChunkResponseOutcome::Success`] variant wraps an [`UnboundCasChunkCarrier`] whose
    /// raw bytes cannot be accessed until bound against an authenticated [`VerifiedCasManifest`].
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] on size overflow, malformed Proto3 framing, unknown tags,
    /// empty/ambiguous oneof, or inner carrier verification failure.
    pub fn decode_unbound(
        bytes: &[u8],
        max_bytes: u32,
        supported_critical_extensions: &[&str],
        profile: CryptoProfile,
    ) -> Result<Self, ProtoError> {
        let raw_outcome = decode_response_outcome_fields(bytes, max_bytes)?;
        let outcome = match raw_outcome {
            RawResponseOutcome::Success(raw) => {
                let carrier = CasChunkCarrier::decode_unbound(
                    raw,
                    max_bytes,
                    supported_critical_extensions,
                    profile,
                )?;
                CasChunkResponseOutcome::Success(Box::new(carrier))
            }
            RawResponseOutcome::Error(raw) => {
                let (carrier, detail) = ErrorCarrier::decode_and_verify(raw, max_bytes)?;
                CasChunkResponseOutcome::Error { carrier, detail }
            }
        };

        Ok(Self { outcome })
    }

    /// Borrow the verified [`CasChunkResponseOutcome`].
    #[must_use]
    pub const fn outcome(&self) -> &CasChunkResponseOutcome {
        &self.outcome
    }

    /// Consume this response carrier and return its [`CasChunkResponseOutcome`] without copying.
    #[must_use]
    pub fn into_outcome(self) -> CasChunkResponseOutcome {
        self.outcome
    }
}

/// Claims extracted by a [`CasCapabilityVerifier`] after cryptographic signature verification of a
/// raw CAS read capability token.
///
/// # Holder- and Audience-Bound Semantics
///
/// These claims bind every capability to a specific `(tenant_id, holder_agent_id,
/// audience_peer_id, object_digest)` tuple over the explicit bounded window
/// `[not_before_unix_secs, expires_at_unix_secs)`, preventing both cross-tenant probing and
/// replay of a leaked token by another agent within the same tenant, against a different serving
/// CAS peer, before activation, or with an unbounded lifetime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCasCapabilityClaims {
    /// Key identifier of the signing issuer whose signature was cryptographically verified.
    pub issuer_key_id: String,
    /// Authorized tenant identifier bound inside the signed token.
    pub tenant_id: String,
    /// Authorized holder agent identifier bound inside the signed token.
    pub holder_agent_id: String,
    /// Intended serving peer / audience identifier bound inside the signed token.
    pub audience_peer_id: String,
    /// Authorized CAS object digest bound inside the signed token.
    pub object_digest: CasDigest,
    /// Inclusive activation timestamp in Unix seconds bound inside the signed token (`> 0`).
    pub not_before_unix_secs: u64,
    /// Exclusive expiry timestamp in Unix seconds bound inside the signed token
    /// (`not_before_unix_secs < expires_at_unix_secs` with bounded lifetime).
    pub expires_at_unix_secs: u64,
}

/// Cryptographic verification boundary for raw CAS read capability tokens.
///
/// `munio-agent-proto` is transport- and keystore-neutral; callers supply an implementation of this
/// trait that verifies the ML-DSA / hybrid signature over `token_bytes` before returning
/// [`VerifiedCasCapabilityClaims`]. [`CasCapabilityScope::verify_token`] then enforces issuer
/// admission against an explicit allowlist, claim validation, and
/// tenant/holder/audience/object/expiry authorization.
pub trait CasCapabilityVerifier {
    /// Cryptographically verify `token_bytes` and return the signed capability claims.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::CasCapabilityDenied`] if the token encoding or cryptographic
    /// signature is invalid.
    fn verify_capability_token(
        &self,
        token_bytes: &[u8],
    ) -> Result<VerifiedCasCapabilityClaims, ProtoError>;
}

/// Tenant-, holder-, and audience-bound, issuer-checked, time-bounded CAS read capability
/// preventing cross-tenant existence oracles and intra-tenant or cross-peer capability replay.
///
/// Construction requires passing raw token bytes through a [`CasCapabilityVerifier`] boundary and
/// an explicit `admitted_issuers` allowlist via [`Self::verify_token`]. Issuer admission is
/// enforced both at verification time and on every [`Self::authorize`] / [`Self::authorize_peer`]
/// call so issuer revocation takes effect immediately.
///
/// # Capability Granularity (Single Manifest vs Composed Merkle Tree)
///
/// - **Single-manifest objects (`<= 4 GiB`):** `object_digest` is the leaf [`CasManifest`] file
///   digest (`munio:cas:file:sha{256,512}:v1\0`), authorized directly via [`Self::authorize`] or
///   [`Self::authorize_peer`].
/// - **Composed Merkle-tree objects (`> 4 GiB`):** `object_digest` is the root [`CasMerkleNode`]
///   digest (`munio:cas:node:sha{256,512}:v1\0`). Direct [`Self::authorize`] /
///   [`Self::authorize_peer`] admits only the root node itself; descendant leaf manifests MUST be
///   authorized via [`Self::authorize_descendant`] or [`Self::authorize_peer_descendant`], which
///   verify a [`VerifiedCasMerkleNode`] ancestor chain rooted at `self.object_digest` down to a
///   level-`1` node and authenticate the target leaf [`CasManifest`] via
///   [`VerifiedCasMerkleNode::verify_leaf_manifest`]. Once a leaf [`VerifiedCasManifest`] is
///   returned, chunks belonging to that manifest are bound cryptographically via
///   [`UnboundCasChunkCarrier::bind_to_manifest`] / [`UnboundCasChunkPayload::bind_to_manifest`].
///
/// # Security Boundary
///
/// Callers MUST source `requested_tenant` and `requested_holder` exclusively from a
/// transport-authenticated peer identity (preferring [`Self::authorize_peer`] with
/// [`AuthenticatedPeerIdentity`]) and `serving_audience` from the local serving node's own
/// configured peer identity, NEVER from untrusted wire metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasCapabilityScope {
    issuer_key_id: String,
    tenant_id: String,
    holder_agent_id: String,
    audience_peer_id: String,
    object_digest: CasDigest,
    not_before_unix_secs: u64,
    expires_at_unix_secs: u64,
}

impl CasCapabilityScope {
    /// Verify `token_bytes` through `verifier`, enforce that the verified issuer is present in
    /// `admitted_issuers`, enforce active [`CryptoProfile`] admission on the bound object digest,
    /// enforce the default maximum capability lifetime
    /// ([`DEFAULT_MAX_CAS_CAPABILITY_LIFETIME_SECS`]), and construct a validated
    /// [`CasCapabilityScope`].
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::CasCapabilityDenied`] if `token_bytes` is empty or exceeds
    /// [`MAX_CAS_CAPABILITY_TOKEN_BYTES`], `admitted_issuers` is empty/invalid, signature
    /// verification fails, claims are malformed, the validity window is invalid or exceeds
    /// [`DEFAULT_MAX_CAS_CAPABILITY_LIFETIME_SECS`], or the token issuer is not in
    /// `admitted_issuers`; returns [`ProtoError::CryptoPolicyViolation`] if `object_digest` is
    /// not admitted for `profile`.
    pub fn verify_token<V: CasCapabilityVerifier>(
        verifier: &V,
        token_bytes: &[u8],
        admitted_issuers: &[&str],
        profile: CryptoProfile,
    ) -> Result<Self, ProtoError> {
        Self::verify_token_with_max_lifetime(
            verifier,
            token_bytes,
            admitted_issuers,
            DEFAULT_MAX_CAS_CAPABILITY_LIFETIME_SECS,
            profile,
        )
    }

    /// Verify `token_bytes` through `verifier` with an explicit caller-selected maximum
    /// capability validity window `max_lifetime_secs` (`1..=MAX_CAS_CAPABILITY_LIFETIME_CEILING_SECS`)
    /// and active [`CryptoProfile`] digest admission policy.
    ///
    /// Enforces `not_before_unix_secs > 0`, `expires_at_unix_secs > not_before_unix_secs`, and
    /// `expires_at_unix_secs - not_before_unix_secs <= max_lifetime_secs` using checked
    /// arithmetic so practically unrestricted expiries (such as `u64::MAX`) are rejected
    /// fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::CasCapabilityDenied`] if `max_lifetime_secs` is zero or exceeds
    /// [`MAX_CAS_CAPABILITY_LIFETIME_CEILING_SECS`], or if token, issuer, scope, or window
    /// validation fails; returns [`ProtoError::CryptoPolicyViolation`] if `object_digest` is not
    /// admitted for `profile`.
    pub fn verify_token_with_max_lifetime<V: CasCapabilityVerifier>(
        verifier: &V,
        token_bytes: &[u8],
        admitted_issuers: &[&str],
        max_lifetime_secs: u64,
        profile: CryptoProfile,
    ) -> Result<Self, ProtoError> {
        if max_lifetime_secs == 0 || max_lifetime_secs > MAX_CAS_CAPABILITY_LIFETIME_CEILING_SECS {
            return Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_max_lifetime_policy",
            });
        }
        if token_bytes.is_empty() || token_bytes.len() > MAX_CAS_CAPABILITY_TOKEN_BYTES {
            return Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_capability_token_length",
            });
        }
        validate_admitted_issuers(admitted_issuers)?;
        let claims = verifier.verify_capability_token(token_bytes)?;
        claims.object_digest.enforce_profile(profile)?;
        if claims.issuer_key_id.is_empty() || claims.issuer_key_id.len() > MAX_FIELD_STRING_BYTES {
            return Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_issuer_key_id",
            });
        }
        if !is_issuer_admitted(&claims.issuer_key_id, admitted_issuers) {
            return Err(ProtoError::CasCapabilityDenied {
                reason: "issuer_not_admitted",
            });
        }
        if claims.tenant_id.is_empty() || claims.tenant_id.len() > MAX_FIELD_STRING_BYTES {
            return Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_tenant_scope",
            });
        }
        if claims.holder_agent_id.is_empty()
            || claims.holder_agent_id.len() > MAX_FIELD_STRING_BYTES
        {
            return Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_holder_scope",
            });
        }
        if claims.audience_peer_id.is_empty()
            || claims.audience_peer_id.len() > MAX_FIELD_STRING_BYTES
        {
            return Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_audience_scope",
            });
        }
        if claims.not_before_unix_secs == 0 {
            return Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_capability_window",
            });
        }
        let Some(lifetime_secs) = claims
            .expires_at_unix_secs
            .checked_sub(claims.not_before_unix_secs)
        else {
            return Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_capability_window",
            });
        };
        if lifetime_secs == 0 {
            return Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_capability_window",
            });
        }
        if lifetime_secs > max_lifetime_secs {
            return Err(ProtoError::CasCapabilityDenied {
                reason: "capability_lifetime_exceeded",
            });
        }
        Ok(Self {
            issuer_key_id: claims.issuer_key_id,
            tenant_id: claims.tenant_id,
            holder_agent_id: claims.holder_agent_id,
            audience_peer_id: claims.audience_peer_id,
            object_digest: claims.object_digest,
            not_before_unix_secs: claims.not_before_unix_secs,
            expires_at_unix_secs: claims.expires_at_unix_secs,
        })
    }

    /// Key identifier of the verified capability issuer.
    #[must_use]
    pub fn issuer_key_id(&self) -> &str {
        &self.issuer_key_id
    }

    /// Authorized tenant identifier.
    #[must_use]
    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    /// Authorized holder agent identifier.
    #[must_use]
    pub fn holder_agent_id(&self) -> &str {
        &self.holder_agent_id
    }

    /// Intended serving peer / audience identifier.
    #[must_use]
    pub fn audience_peer_id(&self) -> &str {
        &self.audience_peer_id
    }

    /// Authorized CAS object digest.
    #[must_use]
    pub const fn object_digest(&self) -> &CasDigest {
        &self.object_digest
    }

    /// Inclusive activation timestamp in Unix seconds.
    #[must_use]
    pub const fn not_before_unix_secs(&self) -> u64 {
        self.not_before_unix_secs
    }

    /// Exclusive expiry timestamp in Unix seconds.
    #[must_use]
    pub const fn expires_at_unix_secs(&self) -> u64 {
        self.expires_at_unix_secs
    }

    /// Authorize a read of `requested_object` by `(requested_tenant, requested_holder)` on
    /// `serving_audience` at `now_unix_secs` against the current `admitted_issuers` allowlist.
    ///
    /// `requested_tenant` and `requested_holder` MUST be derived from a transport-authenticated
    /// peer identity (see [`Self::authorize_peer`]) and `serving_audience` from the local serving
    /// peer's own identity, NEVER from untrusted wire input.
    ///
    /// Tenant, holder, audience, and object-digest mismatches all return the same opaque
    /// `CasCapabilityDenied { reason: "scope_mismatch" }` without short-circuiting so peers cannot
    /// probe cross-tenant or cross-holder object existence.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::CasCapabilityDenied`] if `admitted_issuers` is invalid, the token's
    /// issuer is no longer admitted, any scope parameter is malformed, the capability is expired,
    /// or `(requested_tenant, requested_holder, serving_audience, requested_object)` does not
    /// match.
    pub fn authorize(
        &self,
        admitted_issuers: &[&str],
        requested_tenant: &str,
        requested_holder: &str,
        serving_audience: &str,
        requested_object: &CasDigest,
        now_unix_secs: u64,
    ) -> Result<(), ProtoError> {
        validate_admitted_issuers(admitted_issuers)?;
        if !is_issuer_admitted(&self.issuer_key_id, admitted_issuers) {
            return Err(ProtoError::CasCapabilityDenied {
                reason: "issuer_not_admitted",
            });
        }
        if requested_tenant.is_empty() || requested_tenant.len() > MAX_FIELD_STRING_BYTES {
            return Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_tenant_scope",
            });
        }
        if requested_holder.is_empty() || requested_holder.len() > MAX_FIELD_STRING_BYTES {
            return Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_holder_scope",
            });
        }
        if serving_audience.is_empty() || serving_audience.len() > MAX_FIELD_STRING_BYTES {
            return Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_audience_scope",
            });
        }
        if now_unix_secs < self.not_before_unix_secs {
            return Err(ProtoError::CasCapabilityDenied {
                reason: "capability_not_yet_active",
            });
        }
        if now_unix_secs >= self.expires_at_unix_secs {
            return Err(ProtoError::CasCapabilityDenied {
                reason: "capability_expired",
            });
        }
        let tenant_ok = ct_eq_bytes(self.tenant_id.as_bytes(), requested_tenant.as_bytes());
        let holder_ok = ct_eq_bytes(self.holder_agent_id.as_bytes(), requested_holder.as_bytes());
        let audience_ok = ct_eq_bytes(
            self.audience_peer_id.as_bytes(),
            serving_audience.as_bytes(),
        );
        let object_ok = ct_eq_bytes(self.object_digest.as_bytes(), requested_object.as_bytes());
        if !(tenant_ok & holder_ok & audience_ok & object_ok) {
            return Err(ProtoError::CasCapabilityDenied {
                reason: "scope_mismatch",
            });
        }
        Ok(())
    }

    /// Authorize a read of `requested_object` on `serving_audience` using a validated
    /// transport-authenticated [`AuthenticatedPeerIdentity`] at `now_unix_secs` against
    /// `admitted_issuers`.
    ///
    /// Validates `authenticated_peer` before delegating to [`Self::authorize`] with
    /// `(authenticated_peer.tenant_id, authenticated_peer.agent_id, serving_audience)`, ensuring
    /// callers cannot pass unvalidated or wire-supplied tenant/holder identifiers.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] if `authenticated_peer` fails validation or [`Self::authorize`]
    /// denies the read.
    pub fn authorize_peer(
        &self,
        admitted_issuers: &[&str],
        authenticated_peer: &AuthenticatedPeerIdentity,
        serving_audience: &str,
        requested_object: &CasDigest,
        now_unix_secs: u64,
    ) -> Result<(), ProtoError> {
        authenticated_peer.validate()?;
        self.authorize(
            admitted_issuers,
            &authenticated_peer.tenant_id,
            &authenticated_peer.agent_id,
            serving_audience,
            requested_object,
            now_unix_secs,
        )
    }

    /// Authorize a descendant leaf [`CasManifest`] under a composed Merkle-tree capability rooted
    /// at `self.object_digest`.
    ///
    /// `ancestor_chain` MUST be a non-empty top-down sequence of `(verified_node, child_index)`
    /// pairs starting at the granted root [`VerifiedCasMerkleNode`] and ending at the level-`1`
    /// parent of `leaf_manifest`. Every hop is verified in strict descending level order under a
    /// uniform [`CryptoProfile`] with constant-time child digest equality, and the target leaf is
    /// authenticated via [`VerifiedCasMerkleNode::verify_leaf_manifest`].
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::CasLayoutViolation`] if `ancestor_chain` is empty or violates level
    /// or child-index bounds, [`ProtoError::CasCapabilityDenied`] if capability authorization
    /// against the root node fails, [`ProtoError::CryptoPolicyViolation`] if nodes in the chain
    /// disagree on [`CryptoProfile`] or profile admission fails, or
    /// [`ProtoError::CasIntegrityFailure`] if any Merkle link or leaf manifest digest mismatches.
    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors authorize() parameters plus explicit Merkle chain and leaf manifest"
    )]
    pub fn authorize_descendant(
        &self,
        admitted_issuers: &[&str],
        requested_tenant: &str,
        requested_holder: &str,
        serving_audience: &str,
        ancestor_chain: &[(&VerifiedCasMerkleNode, usize)],
        leaf_manifest: CasManifest,
        now_unix_secs: u64,
    ) -> Result<VerifiedCasManifest, ProtoError> {
        let Some((&(root_node, root_child_index), rest)) = ancestor_chain.split_first() else {
            return Err(ProtoError::CasLayoutViolation {
                reason: "empty_merkle_chain",
            });
        };
        self.authorize(
            admitted_issuers,
            requested_tenant,
            requested_holder,
            serving_audience,
            root_node.node_digest(),
            now_unix_secs,
        )?;

        let mut parent = root_node;
        let mut child_index = root_child_index;
        for &(child, next_child_index) in rest {
            if parent.level() < 2 {
                return Err(ProtoError::CasLayoutViolation {
                    reason: "merkle_level_one_requires_manifest_children",
                });
            }
            if child.level() != parent.level() - 1 {
                return Err(ProtoError::CasLayoutViolation {
                    reason: "merkle_child_level_mismatch",
                });
            }
            if child.crypto_profile() != parent.crypto_profile() {
                return Err(ProtoError::CryptoPolicyViolation {
                    reason: "merkle_chain_crypto_profile_mismatch",
                });
            }
            let Some(expected_child_digest) = parent.children().get(child_index) else {
                return Err(ProtoError::CasLayoutViolation {
                    reason: "merkle_child_index_out_of_range",
                });
            };
            if !ct_eq_bytes(
                child.node_digest().as_bytes(),
                expected_child_digest.as_bytes(),
            ) {
                return Err(ProtoError::CasIntegrityFailure {
                    reason: "merkle_node_digest_mismatch",
                });
            }
            parent = child;
            child_index = next_child_index;
        }

        parent.verify_leaf_manifest(child_index, leaf_manifest)
    }

    /// Authorize a descendant leaf [`CasManifest`] using a validated transport-authenticated
    /// [`AuthenticatedPeerIdentity`].
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] if `authenticated_peer` fails validation or
    /// [`Self::authorize_descendant`] denies or fails to verify the Merkle descendant chain.
    pub fn authorize_peer_descendant(
        &self,
        admitted_issuers: &[&str],
        authenticated_peer: &AuthenticatedPeerIdentity,
        serving_audience: &str,
        ancestor_chain: &[(&VerifiedCasMerkleNode, usize)],
        leaf_manifest: CasManifest,
        now_unix_secs: u64,
    ) -> Result<VerifiedCasManifest, ProtoError> {
        authenticated_peer.validate()?;
        self.authorize_descendant(
            admitted_issuers,
            &authenticated_peer.tenant_id,
            &authenticated_peer.agent_id,
            serving_audience,
            ancestor_chain,
            leaf_manifest,
            now_unix_secs,
        )
    }
}

fn format_peer_label(peer: &AuthenticatedPeerIdentity) -> String {
    crate::error::bound_diagnostic_string(&alloc::format!("{}/{}", peer.tenant_id, peer.agent_id))
}

/// Fail-closed quarantine and bounded admission ledger for transport-authenticated CAS peers.
///
/// Every entry point requires a validated [`AuthenticatedPeerIdentity`] derived from verified
/// transport credentials (mTLS / SPIFFE), preventing unauthenticated wire strings from polluting
/// the ledger.
///
/// - **Quarantine:** Any verified cryptographic integrity mismatch immediately revokes any prior
///   admission for that peer, quarantines the offending peer, and increments its violation count
///   (capped at [`MAX_TRACKED_CAS_PEERS`]).
/// - **Bounded Healthy Admission:** Transport-authenticated peers previously accepted via
///   [`Self::admit_peer`] are tracked in a separate bounded set (capped at
///   [`MAX_ADMITTED_CAS_PEERS`]).
/// - **Saturation Overflow Policy & Offender Accountability:** If distinct offending peers
///   overflow [`MAX_TRACKED_CAS_PEERS`], the ledger latches into [`Self::is_saturated`]
///   fail-closed mode:
///   - Known offenders (and overflow offenders retained in the bounded overflow evidence buffer of
///     up to [`MAX_OVERFLOW_OFFENDER_EVIDENCE`] distinct peers) continue returning
///     [`ProtoError::PeerQuarantined`].
///   - Previously admitted healthy peers remain usable ([`Self::check_peer`] returns `Ok(())`),
///     preventing offender-ledger overflow from causing an availability outage against healthy
///     peers.
///   - Unadmitted / newly arriving identities fail closed on both [`Self::check_peer`] and
///     [`Self::admit_peer`] with `Err(ProtoError::LimitExceeded { limit: "quarantine_ledger_saturated" })`.
///   - If a previously admitted peer serves corrupt data while saturated,
///     [`Self::record_corruption`] revokes its admission immediately and records it in the
///     overflow offender evidence buffer (or increments [`Self::untracked_overflow_events`] if the
///     buffer is full).
///
/// Operators can recover without discarding unrelated quarantines or admitted peers ONLY while all
/// overflow offender identities remain retained (`untracked_overflow_events() == 0`): reclaim
/// enough offender capacity with [`Self::release_peer`] so retained overflow offenders can be
/// promoted with at least one slot remaining below [`MAX_TRACKED_CAS_PEERS`], then call
/// [`Self::clear_saturation`]. Once overflow exceeds [`MAX_OVERFLOW_OFFENDER_EVIDENCE`]
/// (`untracked_overflow_events() > 0`), at least one offender identity could not be retained, so
/// partial saturation recovery refuses fail-closed and an explicit full reset via
/// [`Self::clear_all`] is required so no forgotten offender can silently regain eligibility.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CasPeerQuarantine {
    admitted: BTreeSet<AuthenticatedPeerIdentity>,
    quarantined: BTreeSet<AuthenticatedPeerIdentity>,
    violation_counts: BTreeMap<AuthenticatedPeerIdentity, u32>,
    overflow_offenders: BTreeSet<AuthenticatedPeerIdentity>,
    untracked_overflow_events: u64,
    saturated_denial: bool,
}

impl CasPeerQuarantine {
    /// Construct an empty quarantine and admission ledger.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            admitted: BTreeSet::new(),
            quarantined: BTreeSet::new(),
            violation_counts: BTreeMap::new(),
            overflow_offenders: BTreeSet::new(),
            untracked_overflow_events: 0,
            saturated_denial: false,
        }
    }

    /// Record a transport-authenticated healthy `peer` in the bounded admitted-peer set so it
    /// remains usable if the offender quarantine ledger later saturates.
    ///
    /// Re-admitting an already-admitted peer is idempotent and succeeds even while saturated.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::MissingRequiredField`] or [`ProtoError::LimitExceeded`] if `peer`
    /// fails identity validation, [`ProtoError::PeerQuarantined`] if `peer` is currently
    /// quarantined (including retained overflow offenders), or [`ProtoError::LimitExceeded`]
    /// (`"quarantine_ledger_saturated"` or `"max_admitted_cas_peers"`) when rejecting a new
    /// identity under saturation or full admission capacity.
    pub fn admit_peer(&mut self, peer: &AuthenticatedPeerIdentity) -> Result<(), ProtoError> {
        peer.validate()?;
        if self.quarantined.contains(peer) || self.overflow_offenders.contains(peer) {
            return Err(ProtoError::PeerQuarantined(format_peer_label(peer)));
        }
        if self.admitted.contains(peer) {
            return Ok(());
        }
        if self.saturated_denial {
            return Err(ProtoError::LimitExceeded {
                limit: "quarantine_ledger_saturated",
            });
        }
        if self.admitted.len() >= MAX_ADMITTED_CAS_PEERS {
            return Err(ProtoError::LimitExceeded {
                limit: "max_admitted_cas_peers",
            });
        }
        self.admitted.insert(peer.clone());
        Ok(())
    }

    /// Remove `peer` from the admitted-peer set and reclaim its admission slot, returning `true`
    /// if it was admitted.
    pub fn revoke_admitted_peer(&mut self, peer: &AuthenticatedPeerIdentity) -> bool {
        self.admitted.remove(peer)
    }

    /// Whether `peer` is currently retained in the bounded admitted-peer set.
    #[must_use]
    pub fn is_admitted(&self, peer: &AuthenticatedPeerIdentity) -> bool {
        self.admitted.contains(peer)
    }

    /// Number of distinct healthy peers currently retained in the admitted-peer set.
    #[must_use]
    pub fn admitted_peer_count(&self) -> usize {
        self.admitted.len()
    }

    /// Record a cryptographic corruption event from `peer`, immediately revoke any prior
    /// admission, and quarantine the peer.
    ///
    /// If `peer` is unseen in the offender ledger and tracking it would exceed
    /// [`MAX_TRACKED_CAS_PEERS`], revokes any prior admission for `peer`, latches
    /// [`Self::is_saturated`] fail-closed, retains `peer` in the bounded overflow evidence buffer
    /// (up to [`MAX_OVERFLOW_OFFENDER_EVIDENCE`] distinct peers, incrementing
    /// [`Self::untracked_overflow_events`] if full), and returns
    /// `Err(ProtoError::LimitExceeded { limit: "max_tracked_cas_peers" })`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::MissingRequiredField`] or [`ProtoError::LimitExceeded`] if `peer`
    /// fails identity validation or if tracking a new offender overflows
    /// [`MAX_TRACKED_CAS_PEERS`].
    pub fn record_corruption(
        &mut self,
        peer: &AuthenticatedPeerIdentity,
    ) -> Result<u32, ProtoError> {
        peer.validate()?;
        self.admitted.remove(peer);
        if !self.violation_counts.contains_key(peer)
            && self.violation_counts.len() >= MAX_TRACKED_CAS_PEERS
        {
            self.saturated_denial = true;
            if !self.overflow_offenders.contains(peer) {
                if self.overflow_offenders.len() < MAX_OVERFLOW_OFFENDER_EVIDENCE {
                    self.overflow_offenders.insert(peer.clone());
                } else {
                    self.untracked_overflow_events =
                        self.untracked_overflow_events.saturating_add(1);
                }
            }
            return Err(ProtoError::LimitExceeded {
                limit: "max_tracked_cas_peers",
            });
        }
        let overflow_prior = u32::from(self.overflow_offenders.remove(peer));
        let next = self
            .violation_counts
            .get(peer)
            .copied()
            .unwrap_or(overflow_prior)
            .saturating_add(1);
        self.violation_counts.insert(peer.clone(), next);
        self.quarantined.insert(peer.clone());
        Ok(next)
    }

    /// Check whether `peer` is permitted to serve CAS traffic.
    ///
    /// - Quarantined offenders (including retained overflow offenders) always fail with
    ///   [`ProtoError::PeerQuarantined`].
    /// - When [`Self::is_saturated`] is set, previously admitted healthy peers succeed while
    ///   unadmitted identities fail closed with
    ///   `Err(ProtoError::LimitExceeded { limit: "quarantine_ledger_saturated" })`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] if `peer` fails identity validation, is quarantined, or is an
    /// unadmitted identity while the quarantine ledger is saturated.
    pub fn check_peer(&self, peer: &AuthenticatedPeerIdentity) -> Result<(), ProtoError> {
        peer.validate()?;
        if self.quarantined.contains(peer) || self.overflow_offenders.contains(peer) {
            return Err(ProtoError::PeerQuarantined(format_peer_label(peer)));
        }
        if self.saturated_denial && !self.admitted.contains(peer) {
            return Err(ProtoError::LimitExceeded {
                limit: "quarantine_ledger_saturated",
            });
        }
        Ok(())
    }

    /// Release a previously quarantined peer (or retained overflow offender) after operator/health
    /// remediation and reclaim its capacity, returning its recorded violation count if tracked.
    ///
    /// Does not automatically re-admit the peer or clear [`Self::is_saturated`]; call
    /// [`Self::clear_saturation`] once sufficient capacity has been reclaimed to promote any
    /// remaining overflow offenders and restore service for new identities, or
    /// [`Self::clear_all`] for a full reset.
    pub fn release_peer(&mut self, peer: &AuthenticatedPeerIdentity) -> Option<u32> {
        self.quarantined.remove(peer);
        if let Some(count) = self.violation_counts.remove(peer) {
            return Some(count);
        }
        if self.overflow_offenders.remove(peer) {
            return Some(1);
        }
        None
    }

    /// Clear fail-closed saturation denial for new identities after operator triage **without**
    /// discarding retained peer quarantines or admitted peers, promoting all retained overflow
    /// offenders into the main quarantine ledger provided at least one slot remains free below
    /// [`MAX_TRACKED_CAS_PEERS`] and zero untracked overflow events occurred.
    ///
    /// When [`Self::untracked_overflow_events`] is non-zero, offender identities were lost after
    /// the overflow evidence buffer reached capacity; partial recovery fails closed so no
    /// forgotten offender can silently regain eligibility, and operators must perform an explicit
    /// full reset via [`Self::clear_all`].
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::LimitExceeded`] (`"quarantine_untracked_overflow_events"`) if
    /// overflow events exceeded [`MAX_OVERFLOW_OFFENDER_EVIDENCE`] (requiring [`Self::clear_all`]),
    /// or [`ProtoError::LimitExceeded`] (`"quarantine_ledger_at_capacity"`) if promoting retained
    /// overflow offenders would leave the ledger at or above [`MAX_TRACKED_CAS_PEERS`].
    pub fn clear_saturation(&mut self) -> Result<(), ProtoError> {
        if self.untracked_overflow_events > 0 {
            return Err(ProtoError::LimitExceeded {
                limit: "quarantine_untracked_overflow_events",
            });
        }
        if self
            .violation_counts
            .len()
            .saturating_add(self.overflow_offenders.len())
            >= MAX_TRACKED_CAS_PEERS
        {
            return Err(ProtoError::LimitExceeded {
                limit: "quarantine_ledger_at_capacity",
            });
        }
        for offender in core::mem::take(&mut self.overflow_offenders) {
            self.violation_counts.insert(offender.clone(), 1);
            self.quarantined.insert(offender);
        }
        self.saturated_denial = false;
        Ok(())
    }

    /// Whether the offender quarantine ledger has overflowed [`MAX_TRACKED_CAS_PEERS`] and
    /// latched into fail-closed saturation mode for new/unadmitted identities.
    #[must_use]
    pub const fn is_saturated(&self) -> bool {
        self.saturated_denial
    }

    /// Number of distinct offending peers currently tracked in the main quarantine ledger.
    #[must_use]
    pub fn tracked_peer_count(&self) -> usize {
        self.violation_counts.len()
    }

    /// Number of peers currently quarantined in the main quarantine ledger.
    #[must_use]
    pub fn quarantined_peer_count(&self) -> usize {
        self.quarantined.len()
    }

    /// Number of distinct overflow offenders currently retained in the bounded overflow buffer
    /// awaiting promotion into the main quarantine ledger.
    #[must_use]
    pub fn overflow_offender_count(&self) -> usize {
        self.overflow_offenders.len()
    }

    /// Number of distinct overflow corruption events that arrived after the bounded overflow
    /// buffer reached [`MAX_OVERFLOW_OFFENDER_EVIDENCE`].
    #[must_use]
    pub const fn untracked_overflow_events(&self) -> u64 {
        self.untracked_overflow_events
    }

    /// Clear all admitted peers, quarantine entries, overflow offender evidence, violation
    /// counts, and saturation denial after explicit operator recovery.
    pub fn clear_all(&mut self) {
        self.admitted.clear();
        self.quarantined.clear();
        self.violation_counts.clear();
        self.overflow_offenders.clear();
        self.untracked_overflow_events = 0;
        self.saturated_denial = false;
    }

    /// Cumulative corruption count observed for `peer` (returns `1` for peers retained in the
    /// overflow offender buffer prior to promotion).
    #[must_use]
    pub fn violation_count(&self, peer: &AuthenticatedPeerIdentity) -> u32 {
        self.violation_counts
            .get(peer)
            .copied()
            .unwrap_or_else(|| u32::from(self.overflow_offenders.contains(peer)))
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(4)]
    fn kani_cas_manifest_chunk_layout_invariants() {
        let len0: u32 = kani::any();
        let len1: u32 = kani::any();
        let total: u64 = kani::any();
        kani::assume(len0 <= CAS_CHUNK_BYTES + 2);
        kani::assume(len1 <= CAS_CHUNK_BYTES + 2);
        kani::assume(total <= (CAS_CHUNK_BYTES as u64) * 3);

        let manifest = CasManifest {
            total_bytes: total,
            chunk_size: CAS_CHUNK_BYTES,
            chunks: alloc::vec![
                CasChunkEntry {
                    index: 0,
                    digest: CasDigest::Sha256(Sha256Digest::from_bytes([0x11; 32])),
                    length: len0,
                },
                CasChunkEntry {
                    index: 1,
                    digest: CasDigest::Sha256(Sha256Digest::from_bytes([0x22; 32])),
                    length: len1,
                },
            ],
        };

        let res = manifest.validate();
        let expected_ok = len0 == CAS_CHUNK_BYTES
            && len1 >= 1
            && len1 <= CAS_CHUNK_BYTES
            && u64::from(len0) + u64::from(len1) == total;
        assert_eq!(res.is_ok(), expected_ok);
        kani::cover!(res.is_ok(), "valid two-chunk manifest accepted");
        kani::cover!(res.is_err(), "invalid two-chunk manifest rejected");
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use munio_contracts::mcj1::MCJ1_MAX_STRING_BYTES;
    use munio_crypto::digest::try_digest_cas_object;

    use crate::framing::{decode_grpc_frame, encode_grpc_frame};
    use crate::limits::{DEFAULT_MAX_CONTROL_BYTES, DEFAULT_MAX_MESSAGE_BYTES};
    use crate::wire::{CanonicalCarrier, DigestAlgorithm, RetryClass, encode_varint_u64};

    use super::*;

    struct StubCapabilityVerifier {
        expected_token: Vec<u8>,
        claims: VerifiedCasCapabilityClaims,
    }

    impl CasCapabilityVerifier for StubCapabilityVerifier {
        fn verify_capability_token(
            &self,
            token_bytes: &[u8],
        ) -> Result<VerifiedCasCapabilityClaims, ProtoError> {
            if ct_eq_bytes(token_bytes, &self.expected_token) {
                Ok(self.claims.clone())
            } else {
                Err(ProtoError::CasCapabilityDenied {
                    reason: "invalid_signature",
                })
            }
        }
    }

    fn auth_peer(tenant: &str, agent: &str) -> AuthenticatedPeerIdentity {
        AuthenticatedPeerIdentity {
            tenant_id: tenant.to_string(),
            agent_id: agent.to_string(),
        }
    }

    const HYBRID: CryptoProfile = CryptoProfile::HybridDefenseInDepth;
    const CNSA: CryptoProfile = CryptoProfile::Cnsa2_0;

    fn verify_test_cap_window(
        object_digest: CasDigest,
        not_before_unix_secs: u64,
        expires_at_unix_secs: u64,
        max_lifetime_secs: u64,
    ) -> Result<CasCapabilityScope, ProtoError> {
        let verifier = StubCapabilityVerifier {
            expected_token: b"signed-cap-token".to_vec(),
            claims: VerifiedCasCapabilityClaims {
                issuer_key_id: "iss".to_string(),
                tenant_id: "t".to_string(),
                holder_agent_id: "h".to_string(),
                audience_peer_id: "aud".to_string(),
                object_digest,
                not_before_unix_secs,
                expires_at_unix_secs,
            },
        };
        CasCapabilityScope::verify_token_with_max_lifetime(
            &verifier,
            b"signed-cap-token",
            &["iss"],
            max_lifetime_secs,
            HYBRID,
        )
    }

    fn verify_test_cap(
        issuer_key_id: &str,
        tenant_id: &str,
        holder_agent_id: &str,
        audience_peer_id: &str,
        object_digest: CasDigest,
        expires_at_unix_secs: u64,
        admitted_issuers: &[&str],
    ) -> Result<CasCapabilityScope, ProtoError> {
        let not_before_unix_secs = expires_at_unix_secs
            .saturating_sub(DEFAULT_MAX_CAS_CAPABILITY_LIFETIME_SECS)
            .max(1);
        let verifier = StubCapabilityVerifier {
            expected_token: b"signed-cap-token".to_vec(),
            claims: VerifiedCasCapabilityClaims {
                issuer_key_id: issuer_key_id.to_string(),
                tenant_id: tenant_id.to_string(),
                holder_agent_id: holder_agent_id.to_string(),
                audience_peer_id: audience_peer_id.to_string(),
                object_digest,
                not_before_unix_secs,
                expires_at_unix_secs,
            },
        };
        CasCapabilityScope::verify_token(&verifier, b"signed-cap-token", admitted_issuers, HYBRID)
    }

    #[test]
    fn cas_domain_separation_matches_independent_kats_and_separates_from_cas_object() {
        let chunk = b"hello cas chunk";
        let d_chunk = digest_cas_chunk(chunk, DigestAlgorithm::Sha256);
        assert!(d_chunk.is_ok());
        if let Ok(d) = d_chunk {
            assert_eq!(
                d.to_hex(),
                "71d94932d73101a351e5f8c0d726cd085ffab864dbf03b13a44e0babce3576fe"
            );
            // Must never collide with generic unchunked CAS object digest.
            let mut framed = Vec::with_capacity(8 + chunk.len());
            framed.extend_from_slice(&(chunk.len() as u64).to_be_bytes());
            framed.extend_from_slice(chunk);
            assert_ne!(Ok(d), try_digest_cas_object(&framed).map(CasDigest::from));
        }

        // Empty and > 1 MiB chunks rejected for both SHA-256 and SHA-512.
        for alg in [DigestAlgorithm::Sha256, DigestAlgorithm::Sha512] {
            assert_eq!(
                digest_cas_chunk(b"", alg),
                Err(ProtoError::CasLayoutViolation {
                    reason: "chunk_size_out_of_bounds"
                })
            );
            let oversized = vec![0u8; CAS_CHUNK_BYTES as usize + 1];
            assert_eq!(
                digest_cas_chunk(&oversized, alg),
                Err(ProtoError::CasLayoutViolation {
                    reason: "chunk_size_out_of_bounds"
                })
            );
        }

        // Domain separation between file, node, and generic CAS object digests over identical bytes.
        let payload = br#"{"x":1}"#;
        let d_file = digest_cas_file_manifest(payload, DigestAlgorithm::Sha256);
        let d_node = digest_cas_merkle_node(payload, DigestAlgorithm::Sha256);
        let d_obj = try_digest_cas_object(payload).map(CasDigest::from);
        assert!(d_file.is_ok());
        assert!(d_node.is_ok());
        assert!(d_obj.is_ok());
        if let (Ok(df), Ok(dn), Ok(do_)) = (d_file, d_node, d_obj) {
            assert_eq!(
                df.to_hex(),
                "27f6624d99ccf75cf5d30c83ad8bf02227138e343526b10cdc66d799be230908"
            );
            assert_eq!(
                dn.to_hex(),
                "7d69b8dc10cc0c00730d2e5428f0d3b057d93ff1b8e232ec6faf103bddcea80c"
            );
            assert_ne!(df, dn);
            assert_ne!(df, do_);
            assert_ne!(dn, do_);
        }
        // SHA-512 domain separation between chunk, file, and node over identical bytes.
        let d512_chunk = digest_cas_chunk(payload, DigestAlgorithm::Sha512);
        let d512_file = digest_cas_file_manifest(payload, DigestAlgorithm::Sha512);
        let d512_node = digest_cas_merkle_node(payload, DigestAlgorithm::Sha512);
        assert!(d512_chunk.is_ok() && d512_file.is_ok() && d512_node.is_ok());
        if let (Ok(dc), Ok(df), Ok(dn)) = (d512_chunk, d512_file, d512_node) {
            assert_eq!(dc.as_bytes().len(), 64);
            assert_eq!(df.as_bytes().len(), 64);
            assert_eq!(dn.as_bytes().len(), 64);
            assert_ne!(dc, df);
            assert_ne!(dc, dn);
            assert_ne!(df, dn);
        }
        for alg in [DigestAlgorithm::Sha256, DigestAlgorithm::Sha512] {
            assert_eq!(
                digest_cas_file_manifest(b"", alg),
                Err(ProtoError::CasLayoutViolation {
                    reason: "empty_manifest_bytes"
                })
            );
            assert_eq!(
                digest_cas_merkle_node(b"", alg),
                Err(ProtoError::CasLayoutViolation {
                    reason: "empty_merkle_node_bytes"
                })
            );
        }
    }

    #[test]
    fn cas_manifest_merkle_chunk_capability_and_quarantine_end_to_end() {
        // Empty file manifest is valid with 0 chunks.
        let empty_manifest = CasManifest {
            total_bytes: 0,
            chunk_size: CAS_CHUNK_BYTES,
            chunks: Vec::new(),
        };
        assert_eq!(empty_manifest.validate(), Ok(()));
        let empty_digest = empty_manifest.file_digest(DigestAlgorithm::Sha256);
        assert!(empty_digest.is_ok());
        if let Ok(d) = empty_digest {
            assert_eq!(
                empty_manifest.verify_against_file_digest(&d, HYBRID),
                Ok(())
            );
        }

        // Empty chunks with non-zero total rejected.
        let bad_empty = CasManifest {
            total_bytes: 1,
            chunk_size: CAS_CHUNK_BYTES,
            chunks: Vec::new(),
        };
        assert_eq!(
            bad_empty.validate(),
            Err(ProtoError::CasLayoutViolation {
                reason: "empty_chunks_with_nonzero_total"
            })
        );

        // Two-chunk file (1 MiB + 12 bytes).
        let chunk0_data = vec![0xABu8; CAS_CHUNK_BYTES as usize];
        let chunk1_data = b"final-12byte".to_vec();
        let d0 = digest_cas_chunk(&chunk0_data, DigestAlgorithm::Sha256);
        let d1 = digest_cas_chunk(&chunk1_data, DigestAlgorithm::Sha256);
        assert!(d0.is_ok() && d1.is_ok());
        if let (Ok(d0), Ok(d1)) = (d0, d1) {
            let manifest = CasManifest {
                total_bytes: u64::from(CAS_CHUNK_BYTES) + 12,
                chunk_size: CAS_CHUNK_BYTES,
                chunks: vec![
                    CasChunkEntry {
                        index: 0,
                        digest: d0,
                        length: CAS_CHUNK_BYTES,
                    },
                    CasChunkEntry {
                        index: 1,
                        digest: d1,
                        length: 12,
                    },
                ],
            };
            assert_eq!(manifest.validate(), Ok(()));
            let file_digest = manifest.file_digest(DigestAlgorithm::Sha256);
            assert!(file_digest.is_ok());
            if let Ok(fd) = file_digest {
                assert_eq!(manifest.verify_against_file_digest(&fd, HYBRID), Ok(()));
                let wrong_fd = CasDigest::from(Sha256Digest::from_bytes([0u8; 32]));
                assert_eq!(
                    manifest.verify_against_file_digest(&wrong_fd, HYBRID),
                    Err(ProtoError::CasIntegrityFailure {
                        reason: "manifest_digest_mismatch"
                    })
                );

                // Verify once into VerifiedCasManifest for O(1) per-chunk checks.
                assert_eq!(
                    manifest.clone().verify_into(&wrong_fd, HYBRID),
                    Err(ProtoError::CasIntegrityFailure {
                        reason: "manifest_digest_mismatch"
                    })
                );
                let verified_manifest = manifest.clone().verify_into(&fd, HYBRID);
                assert!(verified_manifest.is_ok());
                if let Ok(vm) = verified_manifest {
                    assert_eq!(vm.file_digest(), &fd);
                    assert_eq!(vm.manifest(), &manifest);
                    assert_eq!(vm.crypto_profile(), HYBRID);

                    // Valid chunk verification promotes UnboundCasChunkPayload into VerifiedCasChunk.
                    let payload0 = UnboundCasChunkPayload::new(fd, 0, chunk0_data.clone());
                    assert_eq!(payload0.manifest_digest(), &fd);
                    assert_eq!(payload0.chunk_index(), 0);
                    assert_eq!(payload0.data_len(), chunk0_data.len());
                    let verified_chunk0 = payload0.bind_to_manifest(&vm);
                    assert!(verified_chunk0.is_ok());
                    if let Ok(vc0) = verified_chunk0 {
                        assert_eq!(vc0.chunk_index(), 0);
                        assert_eq!(vc0.chunk_digest(), &d0);
                    }

                    let payload = UnboundCasChunkPayload::new(fd, 1, chunk1_data.clone());
                    assert_eq!(payload.manifest_digest(), &fd);
                    assert_eq!(payload.chunk_index(), 1);
                    assert_eq!(payload.data_len(), chunk1_data.len());
                    let verified_chunk = payload.bind_to_manifest(&vm);
                    assert!(verified_chunk.is_ok());
                    if let Ok(vc) = verified_chunk {
                        assert_eq!(vc.manifest_digest(), &fd);
                        assert_eq!(vc.chunk_index(), 1);
                        assert_eq!(vc.chunk_digest(), &d1);
                        assert_eq!(vc.data(), chunk1_data.as_slice());
                        assert_eq!(vc.into_data(), chunk1_data);
                    }

                    // Wrong manifest digest rejected in O(1).
                    assert_eq!(
                        UnboundCasChunkPayload::new(wrong_fd, 1, chunk1_data.clone())
                            .bind_to_manifest(&vm),
                        Err(ProtoError::CasIntegrityFailure {
                            reason: "manifest_digest_mismatch"
                        })
                    );

                    // Tampered chunk byte rejected.
                    let mut tampered = chunk1_data.clone();
                    tampered[0] ^= 0x01;
                    assert_eq!(
                        UnboundCasChunkPayload::new(fd, 1, tampered).bind_to_manifest(&vm),
                        Err(ProtoError::CasIntegrityFailure {
                            reason: "chunk_digest_mismatch"
                        })
                    );

                    // Wrong chunk length rejected.
                    let mut short = chunk1_data.clone();
                    short.pop();
                    assert_eq!(
                        UnboundCasChunkPayload::new(fd, 1, short).bind_to_manifest(&vm),
                        Err(ProtoError::CasIntegrityFailure {
                            reason: "chunk_length_mismatch"
                        })
                    );

                    // Out-of-range chunk index rejected.
                    assert_eq!(
                        UnboundCasChunkPayload::new(fd, 2, chunk1_data).bind_to_manifest(&vm),
                        Err(ProtoError::CasLayoutViolation {
                            reason: "chunk_index_out_of_range"
                        })
                    );
                }

                // Merkle node verification.
                let node = CasMerkleNode {
                    level: 1,
                    children: vec![d0, d1],
                };
                let nd = node.node_digest();
                assert!(nd.is_ok());
                if let Ok(nd) = nd {
                    assert_eq!(node.verify_against_digest(&nd, HYBRID), Ok(()));
                    assert_eq!(
                        node.verify_against_digest(&wrong_fd, HYBRID),
                        Err(ProtoError::CasIntegrityFailure {
                            reason: "merkle_node_digest_mismatch"
                        })
                    );
                }

                // Capability scope: cryptographic verifier boundary, issuer admission, revocation
                // at authorize time, valid, expired, cross-tenant, cross-holder, wrong-audience,
                // wrong-object (uniform opaque scope_mismatch error).
                let admitted = ["issuer-key-1", "issuer-key-2"];
                let cap_res = verify_test_cap(
                    "issuer-key-1",
                    "tenant-a",
                    "agent-1",
                    "cas-peer-eu-1",
                    fd,
                    1_800_000_000,
                    &admitted,
                );
                assert!(cap_res.is_ok());
                if let Ok(cap) = cap_res {
                    assert_eq!(cap.issuer_key_id(), "issuer-key-1");
                    assert_eq!(cap.tenant_id(), "tenant-a");
                    assert_eq!(cap.holder_agent_id(), "agent-1");
                    assert_eq!(cap.audience_peer_id(), "cas-peer-eu-1");
                    assert_eq!(cap.object_digest(), &fd);
                    assert_eq!(
                        cap.not_before_unix_secs(),
                        1_800_000_000 - DEFAULT_MAX_CAS_CAPABILITY_LIFETIME_SECS
                    );
                    assert_eq!(cap.expires_at_unix_secs(), 1_800_000_000);
                    assert_eq!(
                        cap.authorize(
                            &admitted,
                            "tenant-a",
                            "agent-1",
                            "cas-peer-eu-1",
                            &fd,
                            cap.not_before_unix_secs() - 1
                        ),
                        Err(ProtoError::CasCapabilityDenied {
                            reason: "capability_not_yet_active"
                        })
                    );
                    assert_eq!(
                        cap.authorize(
                            &admitted,
                            "tenant-a",
                            "agent-1",
                            "cas-peer-eu-1",
                            &fd,
                            cap.not_before_unix_secs()
                        ),
                        Ok(())
                    );
                    assert_eq!(
                        cap.authorize(
                            &admitted,
                            "tenant-a",
                            "agent-1",
                            "cas-peer-eu-1",
                            &fd,
                            1_799_999_999
                        ),
                        Ok(())
                    );
                    // Revoking issuer takes effect immediately at authorize time.
                    assert_eq!(
                        cap.authorize(
                            &["issuer-key-2"],
                            "tenant-a",
                            "agent-1",
                            "cas-peer-eu-1",
                            &fd,
                            1_799_999_999
                        ),
                        Err(ProtoError::CasCapabilityDenied {
                            reason: "issuer_not_admitted"
                        })
                    );
                    assert_eq!(
                        cap.authorize(
                            &admitted,
                            "tenant-a",
                            "agent-1",
                            "cas-peer-eu-1",
                            &fd,
                            1_800_000_000
                        ),
                        Err(ProtoError::CasCapabilityDenied {
                            reason: "capability_expired"
                        })
                    );
                    assert_eq!(
                        cap.authorize(
                            &admitted,
                            "tenant-b",
                            "agent-1",
                            "cas-peer-eu-1",
                            &fd,
                            1_799_999_999
                        ),
                        Err(ProtoError::CasCapabilityDenied {
                            reason: "scope_mismatch"
                        })
                    );
                    assert_eq!(
                        cap.authorize(
                            &admitted,
                            "tenant-a",
                            "agent-2",
                            "cas-peer-eu-1",
                            &fd,
                            1_799_999_999
                        ),
                        Err(ProtoError::CasCapabilityDenied {
                            reason: "scope_mismatch"
                        })
                    );
                    assert_eq!(
                        cap.authorize(
                            &admitted,
                            "tenant-a",
                            "agent-1",
                            "cas-peer-us-2",
                            &fd,
                            1_799_999_999
                        ),
                        Err(ProtoError::CasCapabilityDenied {
                            reason: "scope_mismatch"
                        })
                    );
                    assert_eq!(
                        cap.authorize(
                            &admitted,
                            "tenant-a",
                            "agent-1",
                            "cas-peer-eu-1",
                            &wrong_fd,
                            1_799_999_999
                        ),
                        Err(ProtoError::CasCapabilityDenied {
                            reason: "scope_mismatch"
                        })
                    );
                }
            }

            // Layout violations: wrong chunk_size, non-final short chunk, non-contiguous index, sum mismatch.
            let mut bad_cs = manifest.clone();
            bad_cs.chunk_size = 512;
            assert_eq!(
                bad_cs.validate(),
                Err(ProtoError::CasLayoutViolation {
                    reason: "invalid_chunk_size"
                })
            );
            let mut bad_non_final = manifest.clone();
            bad_non_final.chunks[0].length = 100;
            assert_eq!(
                bad_non_final.validate(),
                Err(ProtoError::CasLayoutViolation {
                    reason: "non_final_chunk_not_full_size"
                })
            );
            let mut bad_idx = manifest.clone();
            bad_idx.chunks[1].index = 5;
            assert_eq!(
                bad_idx.validate(),
                Err(ProtoError::CasLayoutViolation {
                    reason: "non_contiguous_chunk_index"
                })
            );
            let mut bad_sum = manifest;
            bad_sum.total_bytes += 1;
            assert_eq!(
                bad_sum.validate(),
                Err(ProtoError::CasLayoutViolation {
                    reason: "total_bytes_mismatch"
                })
            );
        }

        // Merkle node layout rejections.
        assert_eq!(
            CasMerkleNode {
                level: 0,
                children: vec![CasDigest::from(Sha256Digest::from_bytes([1; 32]))],
            }
            .validate(),
            Err(ProtoError::CasLayoutViolation {
                reason: "merkle_node_level_zero"
            })
        );
        assert_eq!(
            CasMerkleNode {
                level: 1,
                children: Vec::new(),
            }
            .validate(),
            Err(ProtoError::CasLayoutViolation {
                reason: "merkle_node_children_bounds"
            })
        );

        // Corrupt-peer quarantine keyed by validated transport-authenticated peer identity.
        let mut q = CasPeerQuarantine::new();
        let peer1 = auth_peer("tenant-a", "peer-1");
        assert!(!q.is_saturated());
        assert!(!q.is_admitted(&peer1));
        assert_eq!(q.check_peer(&peer1), Ok(()));
        assert_eq!(q.admit_peer(&peer1), Ok(()));
        assert!(q.is_admitted(&peer1));
        assert_eq!(q.admitted_peer_count(), 1);
        assert_eq!(q.record_corruption(&peer1), Ok(1));
        assert!(!q.is_admitted(&peer1));
        assert_eq!(q.admitted_peer_count(), 0);
        assert_eq!(q.violation_count(&peer1), 1);
        assert_eq!(
            q.check_peer(&peer1),
            Err(ProtoError::PeerQuarantined("tenant-a/peer-1".to_string()))
        );
        assert_eq!(
            q.admit_peer(&peer1),
            Err(ProtoError::PeerQuarantined("tenant-a/peer-1".to_string()))
        );
        assert_eq!(q.record_corruption(&peer1), Ok(2));
        assert_eq!(q.release_peer(&peer1), Some(2));
        assert_eq!(q.release_peer(&peer1), None);
        assert_eq!(q.check_peer(&peer1), Ok(()));
        assert_eq!(q.violation_count(&peer1), 0);
    }

    #[test]
    fn cas_bounds_and_validation_edge_cases() {
        let dummy_digest = CasDigest::from(Sha256Digest::from_bytes([0x42; 32]));
        let oversized_str = "z".repeat(MAX_FIELD_STRING_BYTES + 1);

        // Manifest too_many_chunks.
        let too_many_chunks = CasManifest {
            total_bytes: 0,
            chunk_size: CAS_CHUNK_BYTES,
            chunks: vec![
                CasChunkEntry {
                    index: 0,
                    digest: dummy_digest,
                    length: CAS_CHUNK_BYTES,
                };
                MAX_CAS_MANIFEST_CHUNKS + 1
            ],
        };
        assert_eq!(
            too_many_chunks.validate(),
            Err(ProtoError::CasLayoutViolation {
                reason: "too_many_chunks"
            })
        );

        // Manifest total_bytes > MCJ1_MAX_SAFE_INT and > i64::MAX.
        let unsafe_total = CasManifest {
            total_bytes: (MCJ1_MAX_SAFE_INT as u64) + 1,
            chunk_size: CAS_CHUNK_BYTES,
            chunks: Vec::new(),
        };
        assert_eq!(
            unsafe_total.validate(),
            Err(ProtoError::CasLayoutViolation {
                reason: "total_bytes_exceeds_mcj1_safe_int"
            })
        );
        let u64_max_total = CasManifest {
            total_bytes: u64::MAX,
            chunk_size: CAS_CHUNK_BYTES,
            chunks: Vec::new(),
        };
        assert_eq!(
            u64_max_total.validate(),
            Err(ProtoError::CasLayoutViolation {
                reason: "total_bytes_exceeds_mcj1_safe_int"
            })
        );

        // Final chunk length == 0 and > CAS_CHUNK_BYTES.
        let zero_final = CasManifest {
            total_bytes: 0,
            chunk_size: CAS_CHUNK_BYTES,
            chunks: vec![CasChunkEntry {
                index: 0,
                digest: dummy_digest,
                length: 0,
            }],
        };
        assert_eq!(
            zero_final.validate(),
            Err(ProtoError::CasLayoutViolation {
                reason: "final_chunk_size_out_of_bounds"
            })
        );
        let over_final = CasManifest {
            total_bytes: u64::from(CAS_CHUNK_BYTES) + 1,
            chunk_size: CAS_CHUNK_BYTES,
            chunks: vec![CasChunkEntry {
                index: 0,
                digest: dummy_digest,
                length: CAS_CHUNK_BYTES + 1,
            }],
        };
        assert_eq!(
            over_final.validate(),
            Err(ProtoError::CasLayoutViolation {
                reason: "final_chunk_size_out_of_bounds"
            })
        );

        // Merkle node fanout > MAX_MERKLE_NODE_CHILDREN.
        let big_node = CasMerkleNode {
            level: 1,
            children: vec![dummy_digest; MAX_MERKLE_NODE_CHILDREN + 1],
        };
        assert_eq!(
            big_node.validate(),
            Err(ProtoError::CasLayoutViolation {
                reason: "merkle_node_children_bounds"
            })
        );

        // CasCapabilityScope verified-token validation (token length, verifier signature,
        // issuer allowlist, tenant, holder, audience, activation/expiry window, max lifetime) &
        // authorize bounds.
        let valid_verifier = StubCapabilityVerifier {
            expected_token: b"signed-cap-token".to_vec(),
            claims: VerifiedCasCapabilityClaims {
                issuer_key_id: "iss".to_string(),
                tenant_id: "t".to_string(),
                holder_agent_id: "h".to_string(),
                audience_peer_id: "aud".to_string(),
                object_digest: dummy_digest,
                not_before_unix_secs: 10,
                expires_at_unix_secs: 100,
            },
        };
        assert_eq!(
            CasCapabilityScope::verify_token(&valid_verifier, b"", &["iss"], HYBRID),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_capability_token_length"
            })
        );
        let oversized_token = vec![0xAAu8; MAX_CAS_CAPABILITY_TOKEN_BYTES + 1];
        assert_eq!(
            CasCapabilityScope::verify_token(&valid_verifier, &oversized_token, &["iss"], HYBRID),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_capability_token_length"
            })
        );
        assert_eq!(
            CasCapabilityScope::verify_token(&valid_verifier, b"tampered", &["iss"], HYBRID),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_signature"
            })
        );
        assert_eq!(
            CasCapabilityScope::verify_token(&valid_verifier, b"signed-cap-token", &[], HYBRID),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_admitted_issuers"
            })
        );
        let too_many_issuers = vec!["iss"; MAX_ADMITTED_CAS_ISSUERS + 1];
        assert_eq!(
            CasCapabilityScope::verify_token(
                &valid_verifier,
                b"signed-cap-token",
                &too_many_issuers,
                HYBRID,
            ),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_admitted_issuers"
            })
        );
        assert_eq!(
            CasCapabilityScope::verify_token(&valid_verifier, b"signed-cap-token", &[""], HYBRID),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_admitted_issuers"
            })
        );
        assert_eq!(
            CasCapabilityScope::verify_token(
                &valid_verifier,
                b"signed-cap-token",
                &[oversized_str.as_str()],
                HYBRID,
            ),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_admitted_issuers"
            })
        );
        assert_eq!(
            verify_test_cap(
                "unadmitted-iss",
                "t",
                "h",
                "aud",
                dummy_digest,
                100,
                &["iss"]
            ),
            Err(ProtoError::CasCapabilityDenied {
                reason: "issuer_not_admitted"
            })
        );
        assert_eq!(
            verify_test_cap("", "t", "h", "aud", dummy_digest, 100, &["iss"]),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_issuer_key_id"
            })
        );
        assert_eq!(
            verify_test_cap(&oversized_str, "t", "h", "aud", dummy_digest, 100, &["iss"]),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_issuer_key_id"
            })
        );
        assert_eq!(
            verify_test_cap("iss", "", "h", "aud", dummy_digest, 100, &["iss"]),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_tenant_scope"
            })
        );
        assert_eq!(
            verify_test_cap(
                "iss",
                &oversized_str,
                "h",
                "aud",
                dummy_digest,
                100,
                &["iss"]
            ),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_tenant_scope"
            })
        );
        assert_eq!(
            verify_test_cap("iss", "t", "", "aud", dummy_digest, 100, &["iss"]),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_holder_scope"
            })
        );
        assert_eq!(
            verify_test_cap(
                "iss",
                "t",
                &oversized_str,
                "aud",
                dummy_digest,
                100,
                &["iss"]
            ),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_holder_scope"
            })
        );
        assert_eq!(
            verify_test_cap("iss", "t", "h", "", dummy_digest, 100, &["iss"]),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_audience_scope"
            })
        );
        assert_eq!(
            verify_test_cap("iss", "t", "h", &oversized_str, dummy_digest, 100, &["iss"]),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_audience_scope"
            })
        );
        assert_eq!(
            verify_test_cap("iss", "t", "h", "aud", dummy_digest, 0, &["iss"]),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_capability_window"
            })
        );
        // Activation, ordering, and lifetime ceiling policy boundaries.
        assert_eq!(
            verify_test_cap_window(
                dummy_digest,
                0,
                100,
                DEFAULT_MAX_CAS_CAPABILITY_LIFETIME_SECS
            ),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_capability_window"
            })
        );
        assert_eq!(
            verify_test_cap_window(
                dummy_digest,
                100,
                100,
                DEFAULT_MAX_CAS_CAPABILITY_LIFETIME_SECS
            ),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_capability_window"
            })
        );
        assert_eq!(
            verify_test_cap_window(
                dummy_digest,
                101,
                100,
                DEFAULT_MAX_CAS_CAPABILITY_LIFETIME_SECS
            ),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_capability_window"
            })
        );
        assert_eq!(
            verify_test_cap_window(dummy_digest, 10, 20, 0),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_max_lifetime_policy"
            })
        );
        assert_eq!(
            verify_test_cap_window(
                dummy_digest,
                10,
                20,
                MAX_CAS_CAPABILITY_LIFETIME_CEILING_SECS + 1
            ),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_max_lifetime_policy"
            })
        );
        assert!(verify_test_cap_window(dummy_digest, 10, 11, 1).is_ok());
        assert_eq!(
            verify_test_cap_window(dummy_digest, 10, 12, 1),
            Err(ProtoError::CasCapabilityDenied {
                reason: "capability_lifetime_exceeded"
            })
        );
        assert!(
            verify_test_cap_window(
                dummy_digest,
                100,
                100 + MAX_CAS_CAPABILITY_LIFETIME_CEILING_SECS,
                MAX_CAS_CAPABILITY_LIFETIME_CEILING_SECS,
            )
            .is_ok()
        );
        assert_eq!(
            verify_test_cap_window(
                dummy_digest,
                100,
                100 + MAX_CAS_CAPABILITY_LIFETIME_CEILING_SECS + 1,
                MAX_CAS_CAPABILITY_LIFETIME_CEILING_SECS,
            ),
            Err(ProtoError::CasCapabilityDenied {
                reason: "capability_lifetime_exceeded"
            })
        );
        assert_eq!(
            verify_test_cap_window(
                dummy_digest,
                1,
                u64::MAX,
                MAX_CAS_CAPABILITY_LIFETIME_CEILING_SECS
            ),
            Err(ProtoError::CasCapabilityDenied {
                reason: "capability_lifetime_exceeded"
            })
        );
        if let Ok(valid_cap) = verify_test_cap("iss", "t", "h", "aud", dummy_digest, 100, &["iss"])
        {
            assert_eq!(
                valid_cap.authorize(&[], "t", "h", "aud", &dummy_digest, 50),
                Err(ProtoError::CasCapabilityDenied {
                    reason: "invalid_admitted_issuers"
                })
            );
            assert_eq!(
                valid_cap.authorize(&["iss"], "", "h", "aud", &dummy_digest, 50),
                Err(ProtoError::CasCapabilityDenied {
                    reason: "invalid_tenant_scope"
                })
            );
            assert_eq!(
                valid_cap.authorize(&["iss"], &oversized_str, "h", "aud", &dummy_digest, 50),
                Err(ProtoError::CasCapabilityDenied {
                    reason: "invalid_tenant_scope"
                })
            );
            assert_eq!(
                valid_cap.authorize(&["iss"], "t", "", "aud", &dummy_digest, 50),
                Err(ProtoError::CasCapabilityDenied {
                    reason: "invalid_holder_scope"
                })
            );
            assert_eq!(
                valid_cap.authorize(&["iss"], "t", &oversized_str, "aud", &dummy_digest, 50),
                Err(ProtoError::CasCapabilityDenied {
                    reason: "invalid_holder_scope"
                })
            );
            assert_eq!(
                valid_cap.authorize(&["iss"], "t", "h", "", &dummy_digest, 50),
                Err(ProtoError::CasCapabilityDenied {
                    reason: "invalid_audience_scope"
                })
            );
            assert_eq!(
                valid_cap.authorize(&["iss"], "t", "h", &oversized_str, &dummy_digest, 50),
                Err(ProtoError::CasCapabilityDenied {
                    reason: "invalid_audience_scope"
                })
            );
        }

        // CasPeerQuarantine validation, bounded admission set, offender-ledger saturation
        // preserving admitted healthy peers while denying known offenders and unknown peers,
        // corrupt admitted-peer revocation under saturation, capacity reclamation, non-destructive
        // clear_saturation, and clear_all.
        let mut q = CasPeerQuarantine::default();
        assert_eq!(q.admitted_peer_count(), 0);
        assert_eq!(q.tracked_peer_count(), 0);
        assert_eq!(q.quarantined_peer_count(), 0);
        let empty_agent = auth_peer("tenant-a", "");
        let empty_tenant = auth_peer("", "peer-1");
        let oversized_peer = auth_peer("tenant-a", &oversized_str);
        assert_eq!(
            q.admit_peer(&empty_agent),
            Err(ProtoError::MissingRequiredField { field: "agent_id" })
        );
        assert_eq!(
            q.check_peer(&empty_tenant),
            Err(ProtoError::MissingRequiredField { field: "tenant_id" })
        );
        assert_eq!(
            q.record_corruption(&empty_agent),
            Err(ProtoError::MissingRequiredField { field: "agent_id" })
        );
        assert_eq!(
            q.record_corruption(&oversized_peer),
            Err(ProtoError::LimitExceeded { limit: "agent_id" })
        );

        // Admit two healthy authenticated peers before saturating the offender ledger.
        let healthy_keep = auth_peer("tenant-a", "healthy-keep");
        let healthy_turns_bad = auth_peer("tenant-a", "healthy-turns-bad");
        let unseen_peer = auth_peer("tenant-a", "unseen-peer");
        assert_eq!(q.admit_peer(&healthy_keep), Ok(()));
        assert_eq!(q.admit_peer(&healthy_keep), Ok(()));
        assert_eq!(q.admit_peer(&healthy_turns_bad), Ok(()));
        assert_eq!(q.admitted_peer_count(), 2);
        assert!(q.is_admitted(&healthy_keep));

        for i in 0..MAX_TRACKED_CAS_PEERS {
            let pid = auth_peer("tenant-offender", &alloc::format!("peer-{i}"));
            assert_eq!(q.record_corruption(&pid), Ok(1));
        }
        assert_eq!(q.tracked_peer_count(), MAX_TRACKED_CAS_PEERS);
        assert_eq!(q.quarantined_peer_count(), MAX_TRACKED_CAS_PEERS);
        assert!(!q.is_saturated());
        assert_eq!(q.check_peer(&unseen_peer), Ok(()));

        // Releasing one peer reclaims capacity before saturation.
        let peer0 = auth_peer("tenant-offender", "peer-0");
        let peer1 = auth_peer("tenant-offender", "peer-1");
        let peer2 = auth_peer("tenant-offender", "peer-2");
        let peer3 = auth_peer("tenant-offender", "peer-3");
        let peer4 = auth_peer("tenant-offender", "peer-4");
        let peer_reclaimed = auth_peer("tenant-offender", "peer-reclaimed");
        let peer_overflow = auth_peer("tenant-offender", "peer-overflow");
        assert_eq!(q.release_peer(&peer0), Some(1));
        assert_eq!(q.tracked_peer_count(), MAX_TRACKED_CAS_PEERS - 1);
        assert_eq!(q.record_corruption(&peer_reclaimed), Ok(1));
        assert!(!q.is_saturated());
        assert_eq!(q.overflow_offender_count(), 0);
        assert_eq!(q.untracked_overflow_events(), 0);

        // Overflow latches saturation fail-closed for new identities, retains overflow offenders
        // for promotion, preserves admitted healthy peers, and keeps known offenders quarantined.
        assert_eq!(
            q.record_corruption(&peer_overflow),
            Err(ProtoError::LimitExceeded {
                limit: "max_tracked_cas_peers"
            })
        );
        // Repeated corruption from an already-buffered overflow offender does not duplicate or
        // increment untracked_overflow_events.
        assert_eq!(
            q.record_corruption(&peer_overflow),
            Err(ProtoError::LimitExceeded {
                limit: "max_tracked_cas_peers"
            })
        );
        assert!(q.is_saturated());
        assert_eq!(q.overflow_offender_count(), 1);
        assert_eq!(q.untracked_overflow_events(), 0);
        assert_eq!(q.violation_count(&peer_overflow), 1);
        assert_eq!(
            q.check_peer(&peer_overflow),
            Err(ProtoError::PeerQuarantined(
                "tenant-offender/peer-overflow".to_string()
            ))
        );
        assert_eq!(
            q.admit_peer(&peer_overflow),
            Err(ProtoError::PeerQuarantined(
                "tenant-offender/peer-overflow".to_string()
            ))
        );
        // clear_saturation refuses while still at capacity.
        assert_eq!(
            q.clear_saturation(),
            Err(ProtoError::LimitExceeded {
                limit: "quarantine_ledger_at_capacity"
            })
        );
        assert!(q.is_saturated());
        // Admitted healthy peers remain usable during offender-ledger saturation, and idempotent
        // re-admission succeeds.
        assert_eq!(q.check_peer(&healthy_keep), Ok(()));
        assert_eq!(q.admit_peer(&healthy_keep), Ok(()));
        assert_eq!(q.check_peer(&healthy_turns_bad), Ok(()));
        // Quarantined offender still reports PeerQuarantined; unseen peer fails closed on both
        // check_peer and admit_peer.
        assert_eq!(
            q.check_peer(&peer1),
            Err(ProtoError::PeerQuarantined(
                "tenant-offender/peer-1".to_string()
            ))
        );
        assert_eq!(
            q.check_peer(&unseen_peer),
            Err(ProtoError::LimitExceeded {
                limit: "quarantine_ledger_saturated"
            })
        );
        assert_eq!(
            q.admit_peer(&unseen_peer),
            Err(ProtoError::LimitExceeded {
                limit: "quarantine_ledger_saturated"
            })
        );
        // If a previously admitted peer serves corrupt data while the offender ledger is saturated,
        // its admission MUST be revoked immediately and it MUST be retained in the overflow
        // offender buffer so it reports PeerQuarantined and survives clear_saturation!
        assert_eq!(
            q.record_corruption(&healthy_turns_bad),
            Err(ProtoError::LimitExceeded {
                limit: "max_tracked_cas_peers"
            })
        );
        assert!(!q.is_admitted(&healthy_turns_bad));
        assert_eq!(q.overflow_offender_count(), 2);
        assert_eq!(
            q.check_peer(&healthy_turns_bad),
            Err(ProtoError::PeerQuarantined(
                "tenant-a/healthy-turns-bad".to_string()
            ))
        );
        assert_eq!(
            q.admit_peer(&healthy_turns_bad),
            Err(ProtoError::PeerQuarantined(
                "tenant-a/healthy-turns-bad".to_string()
            ))
        );
        assert_eq!(q.check_peer(&healthy_keep), Ok(()));

        // Existing offender can still increment even at capacity.
        assert_eq!(q.record_corruption(&peer1), Ok(2));
        // release_peer does NOT automatically clear saturation latch or re-admit.
        assert_eq!(q.release_peer(&peer1), Some(2));
        assert!(q.is_saturated());
        assert_eq!(
            q.check_peer(&peer1),
            Err(ProtoError::LimitExceeded {
                limit: "quarantine_ledger_saturated"
            })
        );
        // Releasing 1 or 2 peers is still insufficient while 2 overflow offenders await promotion
        // (4094 + 2 == MAX_TRACKED_CAS_PEERS -> still at capacity).
        assert_eq!(q.release_peer(&peer3), Some(1));
        assert_eq!(
            q.clear_saturation(),
            Err(ProtoError::LimitExceeded {
                limit: "quarantine_ledger_at_capacity"
            })
        );
        assert!(q.is_saturated());
        // Releasing a 3rd peer drops tracked + overflow to MAX_TRACKED_CAS_PEERS - 1, so
        // clear_saturation promotes both overflow offenders into the main ledger while restoring
        // service for clean/new peers and preserving retained quarantines (peer2) and admitted
        // peers (healthy_keep).
        assert_eq!(q.release_peer(&peer4), Some(1));
        assert_eq!(q.clear_saturation(), Ok(()));
        assert!(!q.is_saturated());
        assert_eq!(q.overflow_offender_count(), 0);
        assert_eq!(q.tracked_peer_count(), MAX_TRACKED_CAS_PEERS - 1);
        assert_eq!(q.quarantined_peer_count(), MAX_TRACKED_CAS_PEERS - 1);
        assert!(q.is_admitted(&healthy_keep));
        assert_eq!(q.check_peer(&unseen_peer), Ok(()));
        assert_eq!(q.check_peer(&peer1), Ok(()));
        assert_eq!(
            q.check_peer(&healthy_turns_bad),
            Err(ProtoError::PeerQuarantined(
                "tenant-a/healthy-turns-bad".to_string()
            ))
        );
        assert_eq!(q.violation_count(&healthy_turns_bad), 1);
        assert_eq!(
            q.check_peer(&peer_overflow),
            Err(ProtoError::PeerQuarantined(
                "tenant-offender/peer-overflow".to_string()
            ))
        );
        assert_eq!(q.violation_count(&peer_overflow), 1);
        assert_eq!(
            q.check_peer(&peer2),
            Err(ProtoError::PeerQuarantined(
                "tenant-offender/peer-2".to_string()
            ))
        );
        assert_eq!(q.violation_count(&peer2), 1);

        // Overflow buffer exhaustion (> MAX_OVERFLOW_OFFENDER_EVIDENCE) increments
        // untracked_overflow_events and permanently blocks partial clear_saturation recovery
        // (even after reclaiming main-ledger slots) so forgotten offenders cannot silently regain
        // eligibility; only an explicit full reset via clear_all can clear saturation.
        let fill_slot = auth_peer("tenant-offender", "fill-slot");
        assert_eq!(q.record_corruption(&fill_slot), Ok(1));
        assert_eq!(q.tracked_peer_count(), MAX_TRACKED_CAS_PEERS);
        for i in 0..MAX_OVERFLOW_OFFENDER_EVIDENCE {
            let ov = auth_peer("tenant-overflow", &alloc::format!("ov-{i}"));
            assert_eq!(
                q.record_corruption(&ov),
                Err(ProtoError::LimitExceeded {
                    limit: "max_tracked_cas_peers"
                })
            );
        }
        assert_eq!(q.overflow_offender_count(), MAX_OVERFLOW_OFFENDER_EVIDENCE);
        assert_eq!(q.untracked_overflow_events(), 0);
        let beyond_buffer = auth_peer("tenant-overflow", "ov-beyond-buffer");
        assert_eq!(
            q.record_corruption(&beyond_buffer),
            Err(ProtoError::LimitExceeded {
                limit: "max_tracked_cas_peers"
            })
        );
        assert_eq!(q.overflow_offender_count(), MAX_OVERFLOW_OFFENDER_EVIDENCE);
        assert_eq!(q.untracked_overflow_events(), 1);
        // Releasing a buffered overflow offender directly works and returns Some(1).
        let ov0 = auth_peer("tenant-overflow", "ov-0");
        assert_eq!(q.release_peer(&ov0), Some(1));
        assert_eq!(q.release_peer(&ov0), None);
        assert_eq!(
            q.overflow_offender_count(),
            MAX_OVERFLOW_OFFENDER_EVIDENCE - 1
        );
        // Re-recording corruption for a buffered overflow offender once a main-ledger slot is free
        // carries forward its prior overflow offense (violation count becomes 2).
        let ov1 = auth_peer("tenant-overflow", "ov-1");
        assert_eq!(q.release_peer(&fill_slot), Some(1));
        assert_eq!(q.record_corruption(&ov1), Ok(2));
        assert_eq!(
            q.overflow_offender_count(),
            MAX_OVERFLOW_OFFENDER_EVIDENCE - 2
        );
        // Even after reclaiming plenty of main-ledger slots, partial clear_saturation MUST still
        // refuse while untracked_overflow_events > 0 so `beyond_buffer` cannot silently regain
        // eligibility; saturation remains latched and retained overflow offenders stay quarantined.
        for i in 10..(10 + MAX_OVERFLOW_OFFENDER_EVIDENCE) {
            let p = auth_peer("tenant-offender", &alloc::format!("peer-{i}"));
            assert_eq!(q.release_peer(&p), Some(1));
        }
        assert_eq!(
            q.clear_saturation(),
            Err(ProtoError::LimitExceeded {
                limit: "quarantine_untracked_overflow_events"
            })
        );
        assert!(q.is_saturated());
        assert_eq!(
            q.overflow_offender_count(),
            MAX_OVERFLOW_OFFENDER_EVIDENCE - 2
        );
        assert_eq!(q.untracked_overflow_events(), 1);
        assert_eq!(
            q.check_peer(&beyond_buffer),
            Err(ProtoError::LimitExceeded {
                limit: "quarantine_ledger_saturated"
            })
        );
        assert_eq!(
            q.admit_peer(&beyond_buffer),
            Err(ProtoError::LimitExceeded {
                limit: "quarantine_ledger_saturated"
            })
        );
        let ov2 = auth_peer("tenant-overflow", "ov-2");
        assert_eq!(
            q.check_peer(&ov2),
            Err(ProtoError::PeerQuarantined(
                "tenant-overflow/ov-2".to_string()
            ))
        );
        // Previously admitted healthy peer remains usable while awaiting full reset.
        assert_eq!(q.check_peer(&healthy_keep), Ok(()));

        // Revoking an admitted peer frees its slot cleanly.
        assert!(q.revoke_admitted_peer(&healthy_keep));
        assert!(!q.revoke_admitted_peer(&healthy_keep));
        assert_eq!(q.admitted_peer_count(), 0);
        // Operator clear_all recovers cleanly.
        q.clear_all();
        assert!(!q.is_saturated());
        assert_eq!(q.admitted_peer_count(), 0);
        assert_eq!(q.tracked_peer_count(), 0);
        assert_eq!(q.quarantined_peer_count(), 0);
        assert_eq!(q.overflow_offender_count(), 0);
        assert_eq!(q.untracked_overflow_events(), 0);
        assert_eq!(q.check_peer(&unseen_peer), Ok(()));
        assert_eq!(q.violation_count(&peer2), 0);

        // Admitted-peer set enforces MAX_ADMITTED_CAS_PEERS cap and reclaims slots on revocation.
        for i in 0..MAX_ADMITTED_CAS_PEERS {
            let p = auth_peer("tenant-admitted", &alloc::format!("healthy-{i}"));
            assert_eq!(q.admit_peer(&p), Ok(()));
        }
        assert_eq!(q.admitted_peer_count(), MAX_ADMITTED_CAS_PEERS);
        let extra_admitted = auth_peer("tenant-admitted", "healthy-overflow");
        assert_eq!(
            q.admit_peer(&extra_admitted),
            Err(ProtoError::LimitExceeded {
                limit: "max_admitted_cas_peers"
            })
        );
        let first_admitted = auth_peer("tenant-admitted", "healthy-0");
        assert!(q.revoke_admitted_peer(&first_admitted));
        assert_eq!(q.admit_peer(&extra_admitted), Ok(()));
    }

    #[test]
    fn cas_manifest_and_merkle_node_canonical_json_decode_roundtrip_and_strict_rejections() {
        let d0 = CasDigest::from(Sha256Digest::from_bytes([0x1a; 32]));
        let d1 = CasDigest::from(Sha256Digest::from_bytes([0x2b; 32]));
        let manifest = CasManifest {
            total_bytes: u64::from(CAS_CHUNK_BYTES) + 7,
            chunk_size: CAS_CHUNK_BYTES,
            chunks: vec![
                CasChunkEntry {
                    index: 0,
                    digest: d0,
                    length: CAS_CHUNK_BYTES,
                },
                CasChunkEntry {
                    index: 1,
                    digest: d1,
                    length: 7,
                },
            ],
        };
        let encoded = manifest.to_canonical_json_bytes();
        assert!(encoded.is_ok());
        if let Ok(bytes) = encoded {
            assert_eq!(
                CasManifest::from_canonical_json_bytes(&bytes),
                Ok(manifest.clone())
            );
            // Non-canonical whitespace rejected.
            let mut spaced = bytes.clone();
            spaced.push(b' ');
            assert_eq!(
                CasManifest::from_canonical_json_bytes(&spaced),
                Err(ProtoError::InvalidCanonicalJson {
                    reason: "cas_manifest_invalid_json"
                })
            );
            // Uppercase digest hex rejected.
            let upper = core::str::from_utf8(&bytes)
                .unwrap_or("")
                .replace(&d0.to_hex(), &d0.to_hex().to_uppercase());
            assert_eq!(
                CasManifest::from_canonical_json_bytes(upper.as_bytes()),
                Err(ProtoError::InvalidCanonicalJson {
                    reason: "cas_manifest_invalid_json"
                })
            );
        }

        // Empty manifest round-trips cleanly.
        let empty = CasManifest {
            total_bytes: 0,
            chunk_size: CAS_CHUNK_BYTES,
            chunks: Vec::new(),
        };
        if let Ok(bytes) = empty.to_canonical_json_bytes() {
            assert_eq!(CasManifest::from_canonical_json_bytes(&bytes), Ok(empty));
        }

        // Invalid UTF-8, non-object root, extra member, missing member, bad types, negative ints.
        for bad in [
            &[0xFFu8, 0xFE][..],
            b"[]",
            br#"{"chunk_size":1048576,"chunks":[],"extra":1,"total_bytes":0}"#,
            br#"{"chunk_size":1048576,"total_bytes":0}"#,
            br#"{"chunk_size":"1048576","chunks":[],"total_bytes":0}"#,
            br#"{"chunk_size":1048576,"chunks":{},"total_bytes":0}"#,
            br#"{"chunk_size":1048576,"chunks":[],"total_bytes":-1}"#,
            br#"{"chunk_size":-1,"chunks":[],"total_bytes":0}"#,
            br#"{"chunk_size":4294967296,"chunks":[],"total_bytes":0}"#,
            br#"{"chunk_size":1048576,"chunks":[1],"total_bytes":0}"#,
            br#"{"chunk_size":1048576,"chunks":[{"digest":"00","extra":1,"index":0,"length":1}],"total_bytes":1}"#,
            br#"{"chunk_size":1048576,"chunks":[{"digest":123,"index":0,"length":1}],"total_bytes":1}"#,
            br#"{"chunk_size":1048576,"chunks":[{"digest":"00","index":0,"length":1}],"total_bytes":1}"#,
        ] {
            assert_eq!(
                CasManifest::from_canonical_json_bytes(bad),
                Err(ProtoError::InvalidCanonicalJson {
                    reason: "cas_manifest_invalid_json"
                })
            );
        }
        // Valid canonical JSON that violates layout invariants fails with CasLayoutViolation.
        assert_eq!(
            CasManifest::from_canonical_json_bytes(
                br#"{"chunk_size":1048576,"chunks":[],"total_bytes":1}"#
            ),
            Err(ProtoError::CasLayoutViolation {
                reason: "empty_chunks_with_nonzero_total"
            })
        );
        // Pre-allocation chunk count guard fires at strictly > MAX_CAS_MANIFEST_CHUNKS before
        // per-element schema decoding, while exact == MAX_CAS_MANIFEST_CHUNKS proceeds to element
        // validation.
        let mut at_max_chunks = String::from(r#"{"chunk_size":1048576,"chunks":["#);
        for i in 0..MAX_CAS_MANIFEST_CHUNKS {
            if i > 0 {
                at_max_chunks.push(',');
            }
            at_max_chunks.push('1');
        }
        let mut over_max_chunks = at_max_chunks.clone();
        at_max_chunks.push_str(r#"],"total_bytes":0}"#);
        over_max_chunks.push_str(r#",1],"total_bytes":0}"#);
        assert_eq!(
            CasManifest::from_canonical_json_bytes(at_max_chunks.as_bytes()),
            Err(ProtoError::InvalidCanonicalJson {
                reason: "cas_manifest_invalid_json"
            })
        );
        assert_eq!(
            CasManifest::from_canonical_json_bytes(over_max_chunks.as_bytes()),
            Err(ProtoError::CasLayoutViolation {
                reason: "too_many_chunks"
            })
        );

        // CasMerkleNode canonical JSON round-trip and strict rejections.
        let node = CasMerkleNode {
            level: 2,
            children: vec![d0, d1],
        };
        let encoded_node = node.to_canonical_json_bytes();
        assert!(encoded_node.is_ok());
        if let Ok(bytes) = encoded_node {
            assert_eq!(CasMerkleNode::from_canonical_json_bytes(&bytes), Ok(node));
            let mut spaced = bytes.clone();
            spaced.push(b'\n');
            assert_eq!(
                CasMerkleNode::from_canonical_json_bytes(&spaced),
                Err(ProtoError::InvalidCanonicalJson {
                    reason: "cas_node_invalid_json"
                })
            );
        }
        // Pre-allocation empty/fanout guard fires before `node.validate()` (which checks level == 0
        // first) and before element decoding for strictly > MAX_MERKLE_NODE_CHILDREN.
        assert_eq!(
            CasMerkleNode::from_canonical_json_bytes(br#"{"children":[],"level":0}"#),
            Err(ProtoError::CasLayoutViolation {
                reason: "merkle_node_children_bounds"
            })
        );
        let mut at_max_children = String::from(r#"{"children":["#);
        for i in 0..MAX_MERKLE_NODE_CHILDREN {
            if i > 0 {
                at_max_children.push(',');
            }
            at_max_children.push('1');
        }
        let mut over_max_children = at_max_children.clone();
        at_max_children.push_str(r#"],"level":1}"#);
        over_max_children.push_str(r#",1],"level":1}"#);
        assert_eq!(
            CasMerkleNode::from_canonical_json_bytes(at_max_children.as_bytes()),
            Err(ProtoError::InvalidCanonicalJson {
                reason: "cas_node_invalid_json"
            })
        );
        assert_eq!(
            CasMerkleNode::from_canonical_json_bytes(over_max_children.as_bytes()),
            Err(ProtoError::CasLayoutViolation {
                reason: "merkle_node_children_bounds"
            })
        );
        for bad_node in [
            &[0xFFu8][..],
            b"123",
            br#"{"children":[],"extra":1,"level":1}"#,
            br#"{"children":[]}"#,
            br#"{"children":"not-array","level":1}"#,
            br#"{"children":["00"],"level":1}"#,
            br#"{"children":[1],"level":1}"#,
            br#"{"children":["1010101010101010101010101010101010101010101010101010101010101010"],"level":-1}"#,
            br#"{"children":["1010101010101010101010101010101010101010101010101010101010101010"],"level":65536}"#,
        ] {
            assert_eq!(
                CasMerkleNode::from_canonical_json_bytes(bad_node),
                Err(ProtoError::InvalidCanonicalJson {
                    reason: "cas_node_invalid_json"
                })
            );
        }
        assert_eq!(
            CasMerkleNode::from_canonical_json_bytes(br#"{"children":[],"level":1}"#),
            Err(ProtoError::CasLayoutViolation {
                reason: "merkle_node_children_bounds"
            })
        );
        assert_eq!(
            CasMerkleNode::from_canonical_json_bytes(
                br#"{"children":["1010101010101010101010101010101010101010101010101010101010101010"],"level":0}"#
            ),
            Err(ProtoError::CasLayoutViolation {
                reason: "merkle_node_level_zero"
            })
        );
    }

    #[test]
    fn cas_exact_upper_boundaries_succeed_and_fit_mcj1_and_carrier_limits() {
        let dummy_digest = match digest_cas_chunk(b"x", DigestAlgorithm::Sha256) {
            Ok(d) => d,
            Err(_) => return,
        };
        let dummy_sha512 = match digest_cas_chunk(b"x", DigestAlgorithm::Sha512) {
            Ok(d) => d,
            Err(_) => return,
        };

        // Real full-boundary CasManifest at exact MAX_CAS_MANIFEST_CHUNKS (4_096) validates,
        // serializes within MCJ1_MAX_STRING_BYTES (1 MiB), computes file_digest, and fits in a
        // CanonicalCarrier for BOTH SHA-256 and CNSA 2.0 SHA-512!
        for (alg, digest, profile) in [
            (DigestAlgorithm::Sha256, dummy_digest, HYBRID),
            (DigestAlgorithm::Sha512, dummy_sha512, CNSA),
        ] {
            let max_chunks: Vec<CasChunkEntry> = (0..MAX_CAS_MANIFEST_CHUNKS)
                .map(|i| CasChunkEntry {
                    index: i as u32,
                    length: CAS_CHUNK_BYTES,
                    digest,
                })
                .collect();
            let exact_max_manifest = CasManifest {
                chunk_size: CAS_CHUNK_BYTES,
                total_bytes: (MAX_CAS_MANIFEST_CHUNKS as u64) * u64::from(CAS_CHUNK_BYTES),
                chunks: max_chunks,
            };
            assert_eq!(exact_max_manifest.validate(), Ok(()));
            let manifest_json = exact_max_manifest.to_canonical_json_bytes();
            assert!(manifest_json.is_ok());
            if let Ok(bytes) = manifest_json {
                assert!(bytes.len() <= MCJ1_MAX_STRING_BYTES);
                assert!(bytes.len() <= DEFAULT_MAX_MESSAGE_BYTES as usize);
                let json_str = core::str::from_utf8(&bytes).unwrap_or("");
                let get_manifest_rpc = CasRpcMethod::GetManifest.descriptor();
                let carrier = CanonicalCarrier::build_verified(
                    &get_manifest_rpc,
                    "CasManifest",
                    json_str,
                    alg,
                    "req-max-manifest",
                    &[],
                );
                assert!(carrier.is_ok());
                if let Ok(c) = carrier {
                    assert!(
                        CanonicalCarrier::decode_and_verify(
                            &c.encode(),
                            DEFAULT_MAX_MESSAGE_BYTES,
                            &get_manifest_rpc,
                            "CasManifest",
                            &[],
                            profile,
                        )
                        .is_ok()
                    );
                }
            }
            let fd = exact_max_manifest.file_digest(alg);
            assert!(fd.is_ok());
            if let Ok(fd) = fd {
                assert_eq!(
                    exact_max_manifest.verify_against_file_digest(&fd, profile),
                    Ok(())
                );
            }
        }

        // Exact MCJ1_MAX_SAFE_INT total_bytes is NOT rejected as total_bytes_exceeds_mcj1_safe_int.
        let exact_safe_int = CasManifest {
            chunk_size: CAS_CHUNK_BYTES,
            total_bytes: MCJ1_MAX_SAFE_INT as u64,
            chunks: Vec::new(),
        };
        assert_eq!(
            exact_safe_int.validate(),
            Err(ProtoError::CasLayoutViolation {
                reason: "empty_chunks_with_nonzero_total"
            })
        );

        // Exact CAS_CHUNK_BYTES on the final (single) chunk succeeds.
        let full_final = CasManifest {
            chunk_size: CAS_CHUNK_BYTES,
            total_bytes: u64::from(CAS_CHUNK_BYTES),
            chunks: alloc::vec![CasChunkEntry {
                index: 0,
                length: CAS_CHUNK_BYTES,
                digest: dummy_digest,
            }],
        };
        assert_eq!(full_final.validate(), Ok(()));

        // Exact MAX_MERKLE_NODE_CHILDREN succeeds through node_digest and CanonicalCarrier.
        let full_node = CasMerkleNode {
            level: 1,
            children: alloc::vec![dummy_digest; MAX_MERKLE_NODE_CHILDREN],
        };
        assert_eq!(full_node.validate(), Ok(()));
        assert!(full_node.node_digest().is_ok());
        if let Ok(node_json) = full_node.to_canonical_json_bytes() {
            assert!(node_json.len() <= MCJ1_MAX_STRING_BYTES);
            let json_str = core::str::from_utf8(&node_json).unwrap_or("");
            let get_manifest_rpc = CasRpcMethod::GetManifest.descriptor();
            assert!(
                CanonicalCarrier::build_verified(
                    &get_manifest_rpc,
                    "CasMerkleNode",
                    json_str,
                    DigestAlgorithm::Sha256,
                    "req-max-node",
                    &[],
                )
                .is_ok()
            );
        }

        // Exact MAX_FIELD_STRING_BYTES on CasCapabilityScope issuer, tenant, holder, and audience succeeds.
        let max_str = "t".repeat(MAX_FIELD_STRING_BYTES);
        let max_token = vec![0xBBu8; MAX_CAS_CAPABILITY_TOKEN_BYTES];
        let max_verifier = StubCapabilityVerifier {
            expected_token: max_token.clone(),
            claims: VerifiedCasCapabilityClaims {
                issuer_key_id: max_str.clone(),
                tenant_id: max_str.clone(),
                holder_agent_id: max_str.clone(),
                audience_peer_id: max_str.clone(),
                object_digest: dummy_digest,
                not_before_unix_secs: 1,
                expires_at_unix_secs: 100,
            },
        };
        let max_issuers = [max_str.as_str()];
        let cap = CasCapabilityScope::verify_token(&max_verifier, &max_token, &max_issuers, HYBRID);
        assert!(cap.is_ok());
        if let Ok(c) = cap {
            assert_eq!(
                c.authorize(
                    &max_issuers,
                    &max_str,
                    &max_str,
                    &max_str,
                    &dummy_digest,
                    99
                ),
                Ok(())
            );
        }

        // Exact MAX_ADMITTED_CAS_ISSUERS succeeds.
        let exact_issuers = vec!["iss"; MAX_ADMITTED_CAS_ISSUERS];
        let cap_exact_issuers =
            verify_test_cap("iss", "t", "h", "aud", dummy_digest, 100, &exact_issuers);
        assert!(cap_exact_issuers.is_ok());
        if let Ok(c) = cap_exact_issuers {
            assert_eq!(
                c.authorize(&exact_issuers, "t", "h", "aud", &dummy_digest, 99),
                Ok(())
            );
        }

        // Exact MAX_FIELD_STRING_BYTES on CasPeerQuarantine authenticated peer identity succeeds.
        let mut q = CasPeerQuarantine::new();
        let max_peer = auth_peer(&max_str, &max_str);
        assert_eq!(q.admit_peer(&max_peer), Ok(()));
        assert_eq!(q.record_corruption(&max_peer), Ok(1));
    }

    #[test]
    fn verified_merkle_tree_composition_traversal_and_rejections() -> Result<(), ProtoError> {
        let c0 = digest_cas_chunk(b"slice-0", DigestAlgorithm::Sha256)?;
        let c1 = digest_cas_chunk(b"slice-1", DigestAlgorithm::Sha256)?;
        let c2 = digest_cas_chunk(b"slice-2", DigestAlgorithm::Sha256)?;

        let m0 = CasManifest {
            total_bytes: 7,
            chunk_size: CAS_CHUNK_BYTES,
            chunks: vec![CasChunkEntry {
                index: 0,
                digest: c0,
                length: 7,
            }],
        };
        let m1 = CasManifest {
            total_bytes: 7,
            chunk_size: CAS_CHUNK_BYTES,
            chunks: vec![CasChunkEntry {
                index: 0,
                digest: c1,
                length: 7,
            }],
        };
        let m2 = CasManifest {
            total_bytes: 7,
            chunk_size: CAS_CHUNK_BYTES,
            chunks: vec![CasChunkEntry {
                index: 0,
                digest: c2,
                length: 7,
            }],
        };

        let md0 = m0.file_digest(DigestAlgorithm::Sha256)?;
        let md1 = m1.file_digest(DigestAlgorithm::Sha256)?;
        let md2 = m2.file_digest(DigestAlgorithm::Sha256)?;

        // Level-1 Merkle nodes compose ordered CasManifest digests.
        let l1_a = CasMerkleNode {
            level: 1,
            children: vec![md0, md1],
        };
        let l1_b = CasMerkleNode {
            level: 1,
            children: vec![md2],
        };
        let l1_a_digest = l1_a.node_digest()?;
        let l1_b_digest = l1_b.node_digest()?;

        // Level-2 Merkle root composes ordered level-1 CasMerkleNode digests.
        let l2_root = CasMerkleNode {
            level: 2,
            children: vec![l1_a_digest, l1_b_digest],
        };
        let l2_root_digest = l2_root.node_digest()?;

        // Level-3 Merkle node composes level-2 nodes (distinguishes level - 1 from level / 1 and + 1).
        let l3_root = CasMerkleNode {
            level: 3,
            children: vec![l2_root_digest],
        };
        let l3_root_digest = l3_root.node_digest()?;
        let v_l3 = l3_root.clone().verify_into(&l3_root_digest, HYBRID)?;
        assert_eq!(v_l3.crypto_profile(), HYBRID);
        let v_l2_from_l3 = v_l3.verify_child_node(0, l2_root.clone())?;
        assert_eq!(v_l2_from_l3.level(), 2);
        assert_eq!(
            v_l3.verify_child_node(0, l1_a.clone()),
            Err(ProtoError::CasLayoutViolation {
                reason: "merkle_child_level_mismatch"
            })
        );
        assert_eq!(
            v_l3.verify_child_node(0, l3_root),
            Err(ProtoError::CasLayoutViolation {
                reason: "merkle_child_level_mismatch"
            })
        );
        let l4_node = CasMerkleNode {
            level: 4,
            children: vec![l3_root_digest],
        };
        assert_eq!(
            v_l3.verify_child_node(0, l4_node),
            Err(ProtoError::CasLayoutViolation {
                reason: "merkle_child_level_mismatch"
            })
        );

        let wrong_digest = CasDigest::from(Sha256Digest::from_bytes([0x99; 32]));
        assert_eq!(
            l2_root.clone().verify_into(&wrong_digest, HYBRID),
            Err(ProtoError::CasIntegrityFailure {
                reason: "merkle_node_digest_mismatch"
            })
        );

        let v_root = l2_root.clone().verify_into(&l2_root_digest, HYBRID)?;
        assert_eq!(v_root.node(), &l2_root);
        assert_eq!(v_root.node_digest(), &l2_root_digest);
        assert_eq!(v_root.level(), 2);
        assert_eq!(v_root.children(), &[l1_a_digest, l1_b_digest]);

        // Direct step-by-step verification: L2 -> L1 -> leaf manifests.
        let v_l1_a = v_root.verify_child_node(0, l1_a.clone())?;
        assert_eq!(v_l1_a.level(), 1);
        assert_eq!(v_l1_a.node_digest(), &l1_a_digest);
        let vm0 = v_l1_a.verify_leaf_manifest(0, m0.clone())?;
        assert_eq!(vm0.file_digest(), &md0);

        // Reject mixed child kinds: manifest under level >= 2 and node under level == 1.
        assert_eq!(
            v_root.verify_leaf_manifest(0, m0.clone()),
            Err(ProtoError::CasLayoutViolation {
                reason: "merkle_interior_node_requires_node_children"
            })
        );
        assert_eq!(
            v_l1_a.verify_child_node(0, l1_b.clone()),
            Err(ProtoError::CasLayoutViolation {
                reason: "merkle_level_one_requires_manifest_children"
            })
        );

        // Reject out-of-range child indices on both methods.
        assert_eq!(
            v_root.verify_child_node(2, l1_a.clone()),
            Err(ProtoError::CasLayoutViolation {
                reason: "merkle_child_index_out_of_range"
            })
        );
        assert_eq!(
            v_l1_a.verify_leaf_manifest(2, m0.clone()),
            Err(ProtoError::CasLayoutViolation {
                reason: "merkle_child_index_out_of_range"
            })
        );

        // Reject invalid level transitions (L2 -> L2) and digest mismatch.
        assert_eq!(
            v_root.verify_child_node(0, l2_root),
            Err(ProtoError::CasLayoutViolation {
                reason: "merkle_child_level_mismatch"
            })
        );
        assert_eq!(
            v_root.verify_child_node(0, l1_b.clone()),
            Err(ProtoError::CasIntegrityFailure {
                reason: "merkle_node_digest_mismatch"
            })
        );
        assert_eq!(
            v_l1_a.verify_leaf_manifest(0, m1.clone()),
            Err(ProtoError::CasIntegrityFailure {
                reason: "manifest_digest_mismatch"
            })
        );

        // Level depth ceiling enforcement: exact MAX_MERKLE_TREE_DEPTH valid; +1 rejected.
        let at_max_depth = CasMerkleNode {
            level: MAX_MERKLE_TREE_DEPTH,
            children: vec![l2_root_digest],
        };
        assert_eq!(at_max_depth.validate(), Ok(()));
        let over_max_depth = CasMerkleNode {
            level: MAX_MERKLE_TREE_DEPTH + 1,
            children: vec![l2_root_digest],
        };
        assert_eq!(
            over_max_depth.validate(),
            Err(ProtoError::CasLayoutViolation {
                reason: "merkle_node_level_exceeds_max_depth"
            })
        );

        // Canonical composed tree traversal enforces left-packed full non-final leaves and full
        // non-rightmost interior nodes, and rejects redundant single-child root wrappers.
        let full_leaf_chunks: Vec<CasChunkEntry> = (0..MAX_CAS_MANIFEST_CHUNKS)
            .map(|i| CasChunkEntry {
                index: i as u32,
                digest: c0,
                length: CAS_CHUNK_BYTES,
            })
            .collect();
        let full_leaf = CasManifest {
            total_bytes: FULL_CAS_MANIFEST_BYTES,
            chunk_size: CAS_CHUNK_BYTES,
            chunks: full_leaf_chunks,
        };
        let full_leaf_md = full_leaf.file_digest(DigestAlgorithm::Sha256)?;

        // Level-1 canonical composed objects: [full, short] and [full, full].
        let l1_full_short = CasMerkleNode {
            level: 1,
            children: vec![full_leaf_md, md2],
        };
        let l1_full_short_digest = l1_full_short.node_digest()?;
        let v_l1_full_short = l1_full_short.verify_into(&l1_full_short_digest, HYBRID)?;

        let l1_full_full = CasMerkleNode {
            level: 1,
            children: vec![full_leaf_md, full_leaf_md],
        };
        let l1_full_full_digest = l1_full_full.node_digest()?;
        let v_l1_full_full = l1_full_full
            .clone()
            .verify_into(&l1_full_full_digest, HYBRID)?;

        let l1_final_short = CasMerkleNode {
            level: 1,
            children: vec![md2],
        };
        let l1_final_short_digest = l1_final_short.node_digest()?;

        let mut manifests = BTreeMap::new();
        manifests.insert(full_leaf_md, full_leaf.clone());
        manifests.insert(md0, m0);
        manifests.insert(md1, m1);
        manifests.insert(md2, m2);
        let empty_leaf = CasManifest {
            total_bytes: 0,
            chunk_size: CAS_CHUNK_BYTES,
            chunks: Vec::new(),
        };
        let empty_leaf_md = empty_leaf.file_digest(DigestAlgorithm::Sha256)?;
        manifests.insert(empty_leaf_md, empty_leaf);
        let mut short_last_chunk_leaf = full_leaf.clone();
        if let Some(last) = short_last_chunk_leaf.chunks.last_mut() {
            last.length = CAS_CHUNK_BYTES - 1;
        }
        short_last_chunk_leaf.total_bytes = FULL_CAS_MANIFEST_BYTES - 1;
        let short_last_chunk_md = short_last_chunk_leaf.file_digest(DigestAlgorithm::Sha256)?;
        manifests.insert(short_last_chunk_md, short_last_chunk_leaf);

        let mut no_nodes = |_: &CasDigest| {
            Err(ProtoError::CasIntegrityFailure {
                reason: "unexpected_node_load",
            })
        };
        let mut load_manifest = |d: &CasDigest| {
            manifests
                .get(d)
                .cloned()
                .ok_or(ProtoError::CasIntegrityFailure {
                    reason: "missing_manifest",
                })
        };

        assert_eq!(
            v_l1_full_short.verify_composed_tree_total_bytes(3, &mut no_nodes, &mut load_manifest),
            Ok(FULL_CAS_MANIFEST_BYTES + 7)
        );
        assert_eq!(
            v_l1_full_full.verify_composed_tree_total_bytes(3, &mut no_nodes, &mut load_manifest),
            Ok(2 * FULL_CAS_MANIFEST_BYTES)
        );

        // Redundant single-child root wrappers are rejected at both level 1 and level 2.
        let redundant_l1_root = CasMerkleNode {
            level: 1,
            children: vec![full_leaf_md],
        };
        let v_redundant_l1 = redundant_l1_root
            .clone()
            .verify_into(&redundant_l1_root.node_digest()?, HYBRID)?;
        assert_eq!(
            v_redundant_l1.verify_composed_tree_total_bytes(10, &mut no_nodes, &mut load_manifest),
            Err(ProtoError::CasLayoutViolation {
                reason: "composed_root_redundant_wrapper"
            })
        );
        let redundant_l2_root = CasMerkleNode {
            level: 2,
            children: vec![l1_full_full_digest],
        };
        let v_redundant_l2 = redundant_l2_root
            .clone()
            .verify_into(&redundant_l2_root.node_digest()?, HYBRID)?;
        assert_eq!(
            v_redundant_l2.verify_composed_tree_total_bytes(10, &mut no_nodes, &mut load_manifest),
            Err(ProtoError::CasLayoutViolation {
                reason: "composed_root_redundant_wrapper"
            })
        );

        // Empty leaf manifests are rejected in both non-final and final positions.
        let l1_empty_first = CasMerkleNode {
            level: 1,
            children: vec![empty_leaf_md, md2],
        };
        let v_l1_empty_first = l1_empty_first
            .clone()
            .verify_into(&l1_empty_first.node_digest()?, HYBRID)?;
        assert_eq!(
            v_l1_empty_first.verify_composed_tree_total_bytes(
                10,
                &mut no_nodes,
                &mut load_manifest
            ),
            Err(ProtoError::CasLayoutViolation {
                reason: "composed_empty_leaf"
            })
        );
        let l1_empty_final = CasMerkleNode {
            level: 1,
            children: vec![full_leaf_md, empty_leaf_md],
        };
        let v_l1_empty_final = l1_empty_final
            .clone()
            .verify_into(&l1_empty_final.node_digest()?, HYBRID)?;
        assert_eq!(
            v_l1_empty_final.verify_composed_tree_total_bytes(
                10,
                &mut no_nodes,
                &mut load_manifest
            ),
            Err(ProtoError::CasLayoutViolation {
                reason: "composed_empty_leaf"
            })
        );

        // Non-final short leaves (including alternative partitions of the same total size or
        // full-chunk-count leaves with a short last chunk) are rejected.
        let l1_short_non_final = CasMerkleNode {
            level: 1,
            children: vec![md0, md1],
        };
        let v_l1_short_non_final = l1_short_non_final
            .clone()
            .verify_into(&l1_short_non_final.node_digest()?, HYBRID)?;
        assert_eq!(
            v_l1_short_non_final.verify_composed_tree_total_bytes(
                10,
                &mut no_nodes,
                &mut load_manifest
            ),
            Err(ProtoError::CasLayoutViolation {
                reason: "composed_non_final_leaf_not_full"
            })
        );
        let l1_almost_full = CasMerkleNode {
            level: 1,
            children: vec![short_last_chunk_md, md2],
        };
        let v_l1_almost_full = l1_almost_full
            .clone()
            .verify_into(&l1_almost_full.node_digest()?, HYBRID)?;
        assert_eq!(
            v_l1_almost_full.verify_composed_tree_total_bytes(
                10,
                &mut no_nodes,
                &mut load_manifest
            ),
            Err(ProtoError::CasLayoutViolation {
                reason: "composed_non_final_leaf_not_full"
            })
        );

        // Real MAX_MERKLE_NODE_CHILDREN (1024) boundary on level-2 non-rightmost interior node:
        // 1023 children fails immediately with composed_non_rightmost_node_not_full, while 1024
        // children passes the fanout gate and advances into leaf traversal.
        let l1_1023 = CasMerkleNode {
            level: 1,
            children: vec![full_leaf_md; MAX_MERKLE_NODE_CHILDREN - 1],
        };
        let l1_1023_digest = l1_1023.node_digest()?;
        let l1_1024 = CasMerkleNode {
            level: 1,
            children: vec![full_leaf_md; MAX_MERKLE_NODE_CHILDREN],
        };
        let l1_1024_digest = l1_1024.node_digest()?;
        let l2_underfull = CasMerkleNode {
            level: 2,
            children: vec![l1_1023_digest, l1_final_short_digest],
        };
        let v_l2_underfull = l2_underfull
            .clone()
            .verify_into(&l2_underfull.node_digest()?, HYBRID)?;
        let l2_exact_full = CasMerkleNode {
            level: 2,
            children: vec![l1_1024_digest, l1_final_short_digest],
        };
        let v_l2_exact_full = l2_exact_full
            .clone()
            .verify_into(&l2_exact_full.node_digest()?, HYBRID)?;

        let mut real_fanout_nodes = BTreeMap::new();
        real_fanout_nodes.insert(l1_1023_digest, l1_1023);
        real_fanout_nodes.insert(l1_1024_digest, l1_1024);
        real_fanout_nodes.insert(l1_final_short_digest, l1_final_short.clone());
        let mut load_real_node = |d: &CasDigest| {
            real_fanout_nodes
                .get(d)
                .cloned()
                .ok_or(ProtoError::CasIntegrityFailure {
                    reason: "missing_merkle_node",
                })
        };
        assert_eq!(
            v_l2_underfull.verify_composed_tree_total_bytes(
                4,
                &mut load_real_node,
                &mut load_manifest
            ),
            Err(ProtoError::CasLayoutViolation {
                reason: "composed_non_rightmost_node_not_full"
            })
        );
        // Visit 1 = L2 root, visit 2 = full L1 (1024 children passes fanout check), visit 3 = leaf 0,
        // visit 4 = leaf 1, visit 5 > budget 4 -> hits visit limit instead of fanout error!
        assert_eq!(
            v_l2_exact_full.verify_composed_tree_total_bytes(
                4,
                &mut load_real_node,
                &mut load_manifest
            ),
            Err(ProtoError::LimitExceeded {
                limit: "max_merkle_traversal_visits"
            })
        );

        // Multi-level canonical traversal & visit-budget tests at fanout=2 (fast & deterministic):
        // Level-2 3-leaf tree: L2([L1([full, full]), L1([short])]) -> 2 * 4 GiB + 7, 6 visits.
        let l2_canonical_3 = CasMerkleNode {
            level: 2,
            children: vec![l1_full_full_digest, l1_final_short_digest],
        };
        let l2_canonical_3_digest = l2_canonical_3.node_digest()?;
        let v_l2_canonical_3 = l2_canonical_3.verify_into(&l2_canonical_3_digest, HYBRID)?;

        let l1_full_then_short_non_rightmost = CasMerkleNode {
            level: 1,
            children: vec![full_leaf_md, md1],
        };
        let l1_full_then_short_nr_digest = l1_full_then_short_non_rightmost.node_digest()?;
        let l2_short_right_of_left = CasMerkleNode {
            level: 2,
            children: vec![l1_full_then_short_nr_digest, l1_final_short_digest],
        };
        let v_l2_short_right_of_left = l2_short_right_of_left
            .clone()
            .verify_into(&l2_short_right_of_left.node_digest()?, HYBRID)?;

        let l1_two_shorts = CasMerkleNode {
            level: 1,
            children: vec![md1, md2],
        };
        let l1_two_shorts_digest = l1_two_shorts.node_digest()?;
        let l2_short_inside_rightmost = CasMerkleNode {
            level: 2,
            children: vec![l1_full_full_digest, l1_two_shorts_digest],
        };
        let v_l2_short_inside_rightmost = l2_short_inside_rightmost
            .clone()
            .verify_into(&l2_short_inside_rightmost.node_digest()?, HYBRID)?;

        let l2_full_2x2 = CasMerkleNode {
            level: 2,
            children: vec![l1_full_full_digest, l1_full_full_digest],
        };
        let l2_full_2x2_digest = l2_full_2x2.node_digest()?;
        let l2_single_rightmost = CasMerkleNode {
            level: 2,
            children: vec![l1_final_short_digest],
        };
        let l2_single_rightmost_digest = l2_single_rightmost.node_digest()?;
        let l3_canonical_5 = CasMerkleNode {
            level: 3,
            children: vec![l2_full_2x2_digest, l2_single_rightmost_digest],
        };
        let v_l3_canonical_5 = l3_canonical_5
            .clone()
            .verify_into(&l3_canonical_5.node_digest()?, HYBRID)?;
        let l3_underfull_left_l2 = CasMerkleNode {
            level: 3,
            children: vec![l2_single_rightmost_digest, l2_single_rightmost_digest],
        };
        let v_l3_underfull_left_l2 = l3_underfull_left_l2
            .clone()
            .verify_into(&l3_underfull_left_l2.node_digest()?, HYBRID)?;

        let mut nodes = BTreeMap::new();
        nodes.insert(l1_full_full_digest, l1_full_full);
        nodes.insert(l1_final_short_digest, l1_final_short);
        nodes.insert(
            l1_full_then_short_nr_digest,
            l1_full_then_short_non_rightmost,
        );
        nodes.insert(l1_two_shorts_digest, l1_two_shorts);
        nodes.insert(l2_full_2x2_digest, l2_full_2x2);
        nodes.insert(l2_single_rightmost_digest, l2_single_rightmost);

        let load_node_calls = core::cell::Cell::new(0usize);
        let mut load_node = |d: &CasDigest| {
            load_node_calls.set(load_node_calls.get() + 1);
            nodes
                .get(d)
                .cloned()
                .ok_or(ProtoError::CasIntegrityFailure {
                    reason: "missing_merkle_node",
                })
        };

        assert_eq!(
            v_l2_canonical_3.verify_composed_tree_total_bytes_with_fanout(
                6,
                2,
                &mut load_node,
                &mut load_manifest
            ),
            Ok(2 * FULL_CAS_MANIFEST_BYTES + 7)
        );
        assert_eq!(load_node_calls.get(), 2);

        // Visit budget exact boundaries: 0 and 1 stop before loading any interior node;
        // budget 5 loads both L1 nodes (visit 2 and visit 5) and stops before the 3rd leaf (visit 6).
        load_node_calls.set(0);
        assert_eq!(
            v_l2_canonical_3.verify_composed_tree_total_bytes_with_fanout(
                0,
                2,
                &mut load_node,
                &mut load_manifest
            ),
            Err(ProtoError::LimitExceeded {
                limit: "max_merkle_traversal_visits"
            })
        );
        assert_eq!(load_node_calls.get(), 0);

        load_node_calls.set(0);
        assert_eq!(
            v_l2_canonical_3.verify_composed_tree_total_bytes_with_fanout(
                1,
                2,
                &mut load_node,
                &mut load_manifest
            ),
            Err(ProtoError::LimitExceeded {
                limit: "max_merkle_traversal_visits"
            })
        );
        assert_eq!(load_node_calls.get(), 0);

        load_node_calls.set(0);
        assert_eq!(
            v_l2_canonical_3.verify_composed_tree_total_bytes_with_fanout(
                5,
                2,
                &mut load_node,
                &mut load_manifest
            ),
            Err(ProtoError::LimitExceeded {
                limit: "max_merkle_traversal_visits"
            })
        );
        assert_eq!(load_node_calls.get(), 2);

        // Short leaf at the rightmost slot of a NON-rightmost L1 subtree is rejected (proves
        // `is_rightmost` propagates downward accurately).
        assert_eq!(
            v_l2_short_right_of_left.verify_composed_tree_total_bytes_with_fanout(
                10,
                2,
                &mut load_node,
                &mut load_manifest
            ),
            Err(ProtoError::CasLayoutViolation {
                reason: "composed_non_final_leaf_not_full"
            })
        );
        // Short non-final leaf inside the rightmost L1 subtree is also rejected.
        assert_eq!(
            v_l2_short_inside_rightmost.verify_composed_tree_total_bytes_with_fanout(
                10,
                2,
                &mut load_node,
                &mut load_manifest
            ),
            Err(ProtoError::CasLayoutViolation {
                reason: "composed_non_final_leaf_not_full"
            })
        );
        // Level-3 canonical 5-leaf tree permits single-child rightmost interior nodes at L2 & L1.
        assert_eq!(
            v_l3_canonical_5.verify_composed_tree_total_bytes_with_fanout(
                16,
                2,
                &mut load_node,
                &mut load_manifest
            ),
            Ok(4 * FULL_CAS_MANIFEST_BYTES + 7)
        );
        // Level-3 rejects non-rightmost L2 child that is not full.
        assert_eq!(
            v_l3_underfull_left_l2.verify_composed_tree_total_bytes_with_fanout(
                16,
                2,
                &mut load_node,
                &mut load_manifest
            ),
            Err(ProtoError::CasLayoutViolation {
                reason: "composed_non_rightmost_node_not_full"
            })
        );

        // CasCapabilityScope::authorize_peer enforces validated transport-authenticated identity,
        // holder agent binding, and serving audience binding.
        let admitted = ["issuer-1"];
        let cap = verify_test_cap(
            "issuer-1",
            "tenant-a",
            "agent-1",
            "cas-node-1",
            l2_root_digest,
            500,
            &admitted,
        )?;
        let valid_peer = AuthenticatedPeerIdentity {
            tenant_id: "tenant-a".to_string(),
            agent_id: "agent-1".to_string(),
        };
        assert_eq!(
            cap.authorize_peer(&admitted, &valid_peer, "cas-node-1", &l2_root_digest, 499),
            Ok(())
        );
        let wrong_tenant_peer = AuthenticatedPeerIdentity {
            tenant_id: "tenant-b".to_string(),
            agent_id: "agent-1".to_string(),
        };
        assert_eq!(
            cap.authorize_peer(
                &admitted,
                &wrong_tenant_peer,
                "cas-node-1",
                &l2_root_digest,
                499
            ),
            Err(ProtoError::CasCapabilityDenied {
                reason: "scope_mismatch"
            })
        );
        let wrong_holder_peer = AuthenticatedPeerIdentity {
            tenant_id: "tenant-a".to_string(),
            agent_id: "agent-2".to_string(),
        };
        assert_eq!(
            cap.authorize_peer(
                &admitted,
                &wrong_holder_peer,
                "cas-node-1",
                &l2_root_digest,
                499
            ),
            Err(ProtoError::CasCapabilityDenied {
                reason: "scope_mismatch"
            })
        );
        assert_eq!(
            cap.authorize_peer(&admitted, &valid_peer, "cas-node-2", &l2_root_digest, 499),
            Err(ProtoError::CasCapabilityDenied {
                reason: "scope_mismatch"
            })
        );
        let invalid_peer = AuthenticatedPeerIdentity {
            tenant_id: "tenant-a".to_string(),
            agent_id: String::new(),
        };
        assert_eq!(
            cap.authorize_peer(&admitted, &invalid_peer, "cas-node-1", &l2_root_digest, 499),
            Err(ProtoError::MissingRequiredField { field: "agent_id" })
        );
        Ok(())
    }

    #[test]
    fn cas_chunk_carrier_and_response_full_1mib_roundtrip_and_strict_validation()
    -> Result<(), ProtoError> {
        // Full 1 MiB chunk (CAS_CHUNK_BYTES) round-trips cleanly through CasChunkCarrier,
        // CasChunkResponseCarrier, and gRPC framing without hitting MCJ1_MAX_STRING_BYTES!
        let full_chunk = vec![0x5Au8; CAS_CHUNK_BYTES as usize];
        let tail_chunk = b"tail-chunk-bytes".to_vec();
        let d0 = digest_cas_chunk(&full_chunk, DigestAlgorithm::Sha256)?;
        let d1 = digest_cas_chunk(&tail_chunk, DigestAlgorithm::Sha256)?;
        let manifest = CasManifest {
            total_bytes: u64::from(CAS_CHUNK_BYTES) + tail_chunk.len() as u64,
            chunk_size: CAS_CHUNK_BYTES,
            chunks: vec![
                CasChunkEntry {
                    index: 0,
                    digest: d0,
                    length: CAS_CHUNK_BYTES,
                },
                CasChunkEntry {
                    index: 1,
                    digest: d1,
                    length: tail_chunk.len() as u32,
                },
            ],
        };
        let manifest_digest = manifest.file_digest(DigestAlgorithm::Sha256)?;
        let verified_manifest = manifest.verify_into(&manifest_digest, HYBRID)?;

        let carrier = CasChunkCarrier::build_verified(
            manifest_digest,
            0,
            full_chunk.clone(),
            DigestAlgorithm::Sha256,
            "req-cas-1mib",
            &["cas.v1.chunk"],
        )?;
        assert_eq!(carrier.metadata_carrier().schema_id(), CAS_CHUNK_SCHEMA_ID);
        assert_eq!(carrier.metadata().manifest_digest, manifest_digest);
        assert_eq!(carrier.metadata().chunk_index, 0);
        assert_eq!(carrier.metadata().chunk_length, CAS_CHUNK_BYTES);
        assert_eq!(carrier.metadata().chunk_digest, d0);
        let bound_from_carrier = carrier.clone().bind_to_manifest(&verified_manifest)?;
        assert_eq!(bound_from_carrier.manifest_digest(), &manifest_digest);
        assert_eq!(bound_from_carrier.chunk_index(), 0);
        assert_eq!(bound_from_carrier.chunk_digest(), &d0);
        assert_eq!(bound_from_carrier.data().len(), CAS_CHUNK_BYTES as usize);
        assert_eq!(bound_from_carrier.into_data(), full_chunk);

        // Full 1 MiB chunk carrier exceeds 1 MiB control budget, fits comfortably in 16 MiB message budget.
        let encoded_chunk = carrier.encode();
        assert!(encoded_chunk.len() > DEFAULT_MAX_CONTROL_BYTES as usize);
        assert!(encoded_chunk.len() < DEFAULT_MAX_MESSAGE_BYTES as usize);
        assert_eq!(
            CasChunkCarrier::decode_unbound(
                &encoded_chunk,
                (encoded_chunk.len() - 1) as u32,
                &["cas.v1.chunk"],
                HYBRID,
            ),
            Err(ProtoError::MessageTooLarge {
                actual: encoded_chunk.len(),
                limit: (encoded_chunk.len() - 1) as u32,
            })
        );
        let decoded_exact = CasChunkCarrier::decode_unbound(
            &encoded_chunk,
            encoded_chunk.len() as u32,
            &["cas.v1.chunk"],
            HYBRID,
        )?;
        assert_eq!(decoded_exact, carrier.clone().into_unbound());
        assert_eq!(
            decoded_exact.metadata_carrier().schema_id(),
            CAS_CHUNK_SCHEMA_ID
        );
        assert_eq!(decoded_exact.metadata().chunk_digest, d0);

        // Self-consistent chunk from an untrusted peer for a different manifest fails binding.
        let wrong_manifest_digest = CasDigest::from(Sha256Digest::from_bytes([0xEE; 32]));
        let forged_peer_carrier = CasChunkCarrier::build_verified(
            wrong_manifest_digest,
            0,
            tail_chunk.clone(),
            DigestAlgorithm::Sha256,
            "req-forged",
            &[],
        )?;
        let forged_decoded = CasChunkCarrier::decode_unbound(
            &forged_peer_carrier.encode(),
            DEFAULT_MAX_MESSAGE_BYTES,
            &[],
            HYBRID,
        )?;
        assert_eq!(
            forged_decoded.bind_to_manifest(&verified_manifest),
            Err(ProtoError::CasIntegrityFailure {
                reason: "manifest_digest_mismatch"
            })
        );

        // Full gRPC frame round-trip through CasChunkResponseCarrier::success.
        let response = CasChunkResponseCarrier::success(carrier);
        let response_wire = response.encode();
        let grpc_frame = encode_grpc_frame(&response_wire, DEFAULT_MAX_MESSAGE_BYTES)?;
        let unwrapped_wire = decode_grpc_frame(&grpc_frame, DEFAULT_MAX_MESSAGE_BYTES)?;
        let decoded_resp = CasChunkResponseCarrier::decode_unbound(
            unwrapped_wire,
            DEFAULT_MAX_MESSAGE_BYTES,
            &["cas.v1.chunk"],
            HYBRID,
        )?;
        assert_eq!(decoded_resp, response);
        assert!(matches!(
            decoded_resp.outcome(),
            CasChunkResponseOutcome::Success(_)
        ));
        match decoded_resp.into_outcome() {
            CasChunkResponseOutcome::Success(c) => {
                let verified_from_resp = (*c).clone().bind_to_manifest(&verified_manifest)?;
                assert_eq!(verified_from_resp.chunk_digest(), &d0);
                assert_eq!(verified_from_resp.data(), full_chunk.as_slice());
                let verified_from_payload = (*c)
                    .into_unbound_payload()
                    .bind_to_manifest(&verified_manifest)?;
                assert_eq!(verified_from_payload.chunk_digest(), &d0);
                assert_eq!(verified_from_payload.into_data(), full_chunk);
            }
            CasChunkResponseOutcome::Error { .. } => {
                return Err(ProtoError::MalformedProtobuf {
                    reason: "expected_success_chunk_response",
                });
            }
        }

        // Exact max_bytes boundary on CasChunkResponseCarrier.
        assert_eq!(
            CasChunkResponseCarrier::decode_unbound(
                &response_wire,
                (response_wire.len() - 1) as u32,
                &["cas.v1.chunk"],
                HYBRID,
            ),
            Err(ProtoError::MessageTooLarge {
                actual: response_wire.len(),
                limit: (response_wire.len() - 1) as u32,
            })
        );
        assert!(
            CasChunkResponseCarrier::decode_unbound(
                &response_wire,
                response_wire.len() as u32,
                &["cas.v1.chunk"],
                HYBRID,
            )
            .is_ok()
        );

        // Error outcome round-trip on CasChunkResponseCarrier.
        let detail = ErrorDetail {
            code: "cas.chunk_not_found".to_string(),
            message_key: "errors.cas.chunk_not_found".to_string(),
            details: BTreeMap::new(),
            correlation_id: "corr-cas-404".to_string(),
            retry_class: RetryClass::Never,
            retry_after_ms: None,
        };
        let err_resp = CasChunkResponseCarrier::error(detail.clone())?;
        let err_wire = err_resp.encode();
        let decoded_err = CasChunkResponseCarrier::decode_unbound(
            &err_wire,
            DEFAULT_MAX_MESSAGE_BYTES,
            &[],
            HYBRID,
        )?;
        assert_eq!(decoded_err, err_resp);
        match decoded_err.outcome() {
            CasChunkResponseOutcome::Error { detail: d, .. } => assert_eq!(d, &detail),
            CasChunkResponseOutcome::Success(_) => {
                return Err(ProtoError::MalformedProtobuf {
                    reason: "expected_error_chunk_response",
                });
            }
        }

        // CasChunkMetadata validation & strict canonical JSON decode rejections.
        let valid_meta = CasChunkMetadata {
            manifest_digest,
            chunk_index: (MAX_CAS_MANIFEST_CHUNKS - 1) as u32,
            chunk_length: CAS_CHUNK_BYTES,
            chunk_digest: d0,
        };
        let meta_json = valid_meta.to_canonical_json_bytes()?;
        assert_eq!(
            CasChunkMetadata::from_canonical_json_bytes(&meta_json),
            Ok(valid_meta)
        );
        assert_eq!(
            CasChunkMetadata {
                chunk_index: MAX_CAS_MANIFEST_CHUNKS as u32,
                ..valid_meta
            }
            .validate(),
            Err(ProtoError::CasLayoutViolation {
                reason: "chunk_index_out_of_range"
            })
        );
        assert_eq!(
            CasChunkMetadata {
                chunk_length: 0,
                ..valid_meta
            }
            .validate(),
            Err(ProtoError::CasLayoutViolation {
                reason: "chunk_size_out_of_bounds"
            })
        );
        assert_eq!(
            CasChunkMetadata {
                chunk_length: CAS_CHUNK_BYTES + 1,
                ..valid_meta
            }
            .validate(),
            Err(ProtoError::CasLayoutViolation {
                reason: "chunk_size_out_of_bounds"
            })
        );
        for bad_meta in [
            &[0xFFu8][..],
            b"{}",
            br#"{"chunk_digest":"00","chunk_index":0,"chunk_length":1,"extra":1,"manifest_digest":"00"}"#,
            br#"{"chunk_digest":"00","chunk_index":0,"chunk_length":1,"manifest_digest":"00"}"#,
        ] {
            assert_eq!(
                CasChunkMetadata::from_canonical_json_bytes(bad_meta),
                Err(ProtoError::InvalidCanonicalJson {
                    reason: "cas_chunk_metadata_invalid_json"
                })
            );
        }

        // CasChunkCarrier build_verified rejects empty, >1 MiB, and out-of-range chunk_index.
        assert_eq!(
            CasChunkCarrier::build_verified(
                manifest_digest,
                0,
                Vec::new(),
                DigestAlgorithm::Sha256,
                "req-empty",
                &[],
            ),
            Err(ProtoError::CasLayoutViolation {
                reason: "chunk_size_out_of_bounds"
            })
        );
        assert_eq!(
            CasChunkCarrier::build_verified(
                manifest_digest,
                MAX_CAS_MANIFEST_CHUNKS as u32,
                tail_chunk.clone(),
                DigestAlgorithm::Sha256,
                "req-oob",
                &[],
            ),
            Err(ProtoError::CasLayoutViolation {
                reason: "chunk_index_out_of_range"
            })
        );

        // CasChunkCarrier decode_unbound rejections: missing fields, duplicate fields,
        // non-canonical field order, wrong wire types, wrong schema_id, unknown critical
        // extension, tampered data, mismatched length, and unknown tags.
        let small_carrier = CasChunkCarrier::build_verified(
            manifest_digest,
            1,
            tail_chunk.clone(),
            DigestAlgorithm::Sha256,
            "req-small",
            &[],
        )?;
        let meta_wire = small_carrier.metadata_carrier().encode();

        // Non-canonical descending field order [2, 1] is rejected fail-closed.
        let mut reversed_wire = Vec::new();
        encode_bytes_field(2, &tail_chunk, &mut reversed_wire);
        encode_bytes_field(1, &meta_wire, &mut reversed_wire);
        assert_eq!(
            CasChunkCarrier::decode_unbound(&reversed_wire, DEFAULT_MAX_MESSAGE_BYTES, &[], HYBRID),
            Err(ProtoError::MalformedProtobuf {
                reason: "non_canonical_field_order"
            })
        );

        // Missing metadata / missing chunk_data / empty fields.
        let mut only_chunk = Vec::new();
        encode_bytes_field(2, &tail_chunk, &mut only_chunk);
        assert_eq!(
            CasChunkCarrier::decode_unbound(&only_chunk, DEFAULT_MAX_MESSAGE_BYTES, &[], HYBRID),
            Err(ProtoError::MissingRequiredField { field: "metadata" })
        );
        let mut only_meta = Vec::new();
        encode_bytes_field(1, &meta_wire, &mut only_meta);
        assert_eq!(
            CasChunkCarrier::decode_unbound(&only_meta, DEFAULT_MAX_MESSAGE_BYTES, &[], HYBRID),
            Err(ProtoError::MissingRequiredField {
                field: "chunk_data"
            })
        );

        // Duplicate tag 1 and duplicate tag 2.
        let mut dup_meta = only_meta.clone();
        encode_bytes_field(1, &meta_wire, &mut dup_meta);
        assert_eq!(
            CasChunkCarrier::decode_unbound(&dup_meta, DEFAULT_MAX_MESSAGE_BYTES, &[], HYBRID),
            Err(ProtoError::DuplicateCarrierField { tag: 1 })
        );
        let mut dup_chunk = small_carrier.encode();
        encode_bytes_field(2, &tail_chunk, &mut dup_chunk);
        assert_eq!(
            CasChunkCarrier::decode_unbound(&dup_chunk, DEFAULT_MAX_MESSAGE_BYTES, &[], HYBRID),
            Err(ProtoError::DuplicateCarrierField { tag: 2 })
        );

        // Wrong wire type on tag 1 and tag 2 (varint instead of length-delimited).
        let mut bad_wt1 = Vec::new();
        encode_varint_u64(1u64 << 3, &mut bad_wt1);
        encode_varint_u64(7, &mut bad_wt1);
        assert_eq!(
            CasChunkCarrier::decode_unbound(&bad_wt1, DEFAULT_MAX_MESSAGE_BYTES, &[], HYBRID),
            Err(ProtoError::MalformedProtobuf {
                reason: "unexpected_wire_type"
            })
        );
        let mut bad_wt2 = only_meta.clone();
        encode_varint_u64(2u64 << 3, &mut bad_wt2);
        encode_varint_u64(7, &mut bad_wt2);
        assert_eq!(
            CasChunkCarrier::decode_unbound(&bad_wt2, DEFAULT_MAX_MESSAGE_BYTES, &[], HYBRID),
            Err(ProtoError::MalformedProtobuf {
                reason: "unexpected_wire_type"
            })
        );

        // Tampered chunk byte fails digest check; wrong chunk length fails length check.
        let mut tampered_bytes = tail_chunk.clone();
        tampered_bytes[0] ^= 0xFF;
        let mut tampered_wire = Vec::new();
        encode_bytes_field(1, &meta_wire, &mut tampered_wire);
        encode_bytes_field(2, &tampered_bytes, &mut tampered_wire);
        assert_eq!(
            CasChunkCarrier::decode_unbound(&tampered_wire, DEFAULT_MAX_MESSAGE_BYTES, &[], HYBRID),
            Err(ProtoError::CasIntegrityFailure {
                reason: "chunk_digest_mismatch"
            })
        );
        let mut short_wire = Vec::new();
        encode_bytes_field(1, &meta_wire, &mut short_wire);
        encode_bytes_field(2, &tail_chunk[..tail_chunk.len() - 1], &mut short_wire);
        assert_eq!(
            CasChunkCarrier::decode_unbound(&short_wire, DEFAULT_MAX_MESSAGE_BYTES, &[], HYBRID),
            Err(ProtoError::CasIntegrityFailure {
                reason: "chunk_length_mismatch"
            })
        );

        // Wrong inner schema_id fails SchemaMismatch; unknown critical extension fails closed.
        let get_chunk_rpc = CasRpcMethod::GetChunk.descriptor();
        let wrong_schema_cc = CanonicalCarrier::build_verified(
            &get_chunk_rpc,
            "WrongSchema",
            r#"{"a":1}"#,
            DigestAlgorithm::Sha256,
            "req-wrong-schema",
            &[],
        )?;
        let mut wrong_schema_wire = Vec::new();
        encode_bytes_field(1, &wrong_schema_cc.encode(), &mut wrong_schema_wire);
        encode_bytes_field(2, &tail_chunk, &mut wrong_schema_wire);
        assert_eq!(
            CasChunkCarrier::decode_unbound(
                &wrong_schema_wire,
                DEFAULT_MAX_MESSAGE_BYTES,
                &[],
                HYBRID,
            ),
            Err(ProtoError::SchemaMismatch {
                expected: CAS_CHUNK_SCHEMA_ID,
                actual: "WrongSchema".to_string(),
            })
        );
        assert_eq!(
            CasChunkCarrier::decode_unbound(&encoded_chunk, DEFAULT_MAX_MESSAGE_BYTES, &[], HYBRID),
            Err(ProtoError::UnknownCriticalExtension(
                "cas.v1.chunk".to_string()
            ))
        );

        // Unknown field tags are rejected fail-closed on CasChunkCarrier and
        // CasChunkResponseCarrier (strict-schema wire policy).
        let mut with_unknown = small_carrier.encode();
        encode_bytes_field(99, b"opaque-ext", &mut with_unknown);
        assert_eq!(
            CasChunkCarrier::decode_unbound(&with_unknown, DEFAULT_MAX_MESSAGE_BYTES, &[], HYBRID),
            Err(ProtoError::UnknownCarrierField { tag: 99 })
        );

        let mut resp_with_unknown = err_wire.clone();
        encode_bytes_field(42, b"resp-ext", &mut resp_with_unknown);
        assert_eq!(
            CasChunkResponseCarrier::decode_unbound(
                &resp_with_unknown,
                DEFAULT_MAX_MESSAGE_BYTES,
                &[],
                HYBRID,
            ),
            Err(ProtoError::UnknownCarrierField { tag: 42 })
        );

        // CasChunkResponseCarrier structural rejections: empty, ambiguous, duplicate, bad wire type.
        assert_eq!(
            CasChunkResponseCarrier::decode_unbound(&[], DEFAULT_MAX_MESSAGE_BYTES, &[], HYBRID),
            Err(ProtoError::EmptyResponseOutcome)
        );
        let mut ambiguous = Vec::new();
        encode_bytes_field(1, &small_carrier.encode(), &mut ambiguous);
        encode_bytes_field(
            2,
            &ErrorCarrier::from_detail(&detail)?.encode(),
            &mut ambiguous,
        );
        assert_eq!(
            CasChunkResponseCarrier::decode_unbound(
                &ambiguous,
                DEFAULT_MAX_MESSAGE_BYTES,
                &[],
                HYBRID,
            ),
            Err(ProtoError::AmbiguousResponseOutcome)
        );
        let mut dup_resp_1 = Vec::new();
        encode_bytes_field(1, &small_carrier.encode(), &mut dup_resp_1);
        encode_bytes_field(1, &small_carrier.encode(), &mut dup_resp_1);
        assert_eq!(
            CasChunkResponseCarrier::decode_unbound(
                &dup_resp_1,
                DEFAULT_MAX_MESSAGE_BYTES,
                &[],
                HYBRID,
            ),
            Err(ProtoError::DuplicateCarrierField { tag: 1 })
        );
        let mut dup_resp_2 = err_wire.clone();
        encode_bytes_field(
            2,
            &ErrorCarrier::from_detail(&detail)?.encode(),
            &mut dup_resp_2,
        );
        assert_eq!(
            CasChunkResponseCarrier::decode_unbound(
                &dup_resp_2,
                DEFAULT_MAX_MESSAGE_BYTES,
                &[],
                HYBRID,
            ),
            Err(ProtoError::DuplicateCarrierField { tag: 2 })
        );
        assert_eq!(
            CasChunkResponseCarrier::decode_unbound(
                &bad_wt1,
                DEFAULT_MAX_MESSAGE_BYTES,
                &[],
                HYBRID,
            ),
            Err(ProtoError::MalformedProtobuf {
                reason: "unexpected_wire_type"
            })
        );
        let mut bad_resp_wt2 = Vec::new();
        encode_varint_u64(2u64 << 3, &mut bad_resp_wt2);
        encode_varint_u64(5, &mut bad_resp_wt2);
        assert_eq!(
            CasChunkResponseCarrier::decode_unbound(
                &bad_resp_wt2,
                DEFAULT_MAX_MESSAGE_BYTES,
                &[],
                HYBRID,
            ),
            Err(ProtoError::MalformedProtobuf {
                reason: "unexpected_wire_type"
            })
        );
        Ok(())
    }

    #[test]
    fn decoded_chunk_carrier_reuses_locally_computed_digest_on_manifest_binding()
    -> Result<(), ProtoError> {
        let data = alloc::vec![0x5Au8; 64];
        let expected_digest = digest_cas_chunk(&data, DigestAlgorithm::Sha256)?;
        let manifest = CasManifest {
            total_bytes: 64,
            chunk_size: CAS_CHUNK_BYTES,
            chunks: alloc::vec![CasChunkEntry {
                index: 0,
                length: 64,
                digest: expected_digest,
            }],
        };
        let file_digest = manifest.file_digest(DigestAlgorithm::Sha256)?;
        let verified_manifest = manifest.verify_into(&file_digest, HYBRID)?;

        // Direct UnboundCasChunkPayload::new leaves verified_chunk_digest unset and computes it.
        let direct_payload = UnboundCasChunkPayload::new(file_digest, 0, data.clone());
        assert_eq!(direct_payload.verified_chunk_digest, None);
        let direct_verified = direct_payload.bind_to_manifest(&verified_manifest)?;
        assert_eq!(*direct_verified.chunk_digest(), expected_digest);

        // Producer carrier and decoded wire carrier both retain the locally computed digest.
        let producer = CasChunkCarrier::build_verified(
            file_digest,
            0,
            data.clone(),
            DigestAlgorithm::Sha256,
            "req-single-hash",
            &[],
        )?;
        let wire = producer.encode();
        let producer_payload = producer.into_unbound().into_unbound_payload();
        assert_eq!(
            producer_payload.verified_chunk_digest,
            Some(expected_digest)
        );
        let producer_verified = producer_payload.bind_to_manifest(&verified_manifest)?;
        assert_eq!(*producer_verified.chunk_digest(), expected_digest);

        let decoded =
            CasChunkCarrier::decode_unbound(&wire, DEFAULT_MAX_MESSAGE_BYTES, &[], HYBRID)?;
        assert_eq!(decoded.computed_chunk_digest, expected_digest);
        let decoded_payload = decoded.into_unbound_payload();
        assert_eq!(decoded_payload.verified_chunk_digest, Some(expected_digest));
        let decoded_verified = decoded_payload.bind_to_manifest(&verified_manifest)?;
        assert_eq!(*decoded_verified.chunk_digest(), expected_digest);
        assert_eq!(decoded_verified.data(), data.as_slice());

        // Proves verify_chunk_bytes_against_manifest consumes Some(precomputed_digest) directly
        // without re-hashing `data` while still enforcing manifest digest match.
        let wrong_digest = CasDigest::from(Sha256Digest::from_bytes([0xFFu8; 32]));
        assert_eq!(
            verify_chunk_bytes_against_manifest(
                &file_digest,
                0,
                &data,
                Some(wrong_digest),
                &verified_manifest,
            ),
            Err(ProtoError::CasIntegrityFailure {
                reason: "chunk_digest_mismatch",
            })
        );
        // A self-consistent carrier with different chunk bytes still fails against the trusted manifest.
        let other_data = alloc::vec![0xA5u8; 64];
        let other_carrier = CasChunkCarrier::build_verified(
            file_digest,
            0,
            other_data,
            DigestAlgorithm::Sha256,
            "req-mismatch-hash",
            &[],
        )?;
        let other_decoded = CasChunkCarrier::decode_unbound(
            &other_carrier.encode(),
            DEFAULT_MAX_MESSAGE_BYTES,
            &[],
            HYBRID,
        )?;
        assert_eq!(
            other_decoded.bind_to_manifest(&verified_manifest),
            Err(ProtoError::CasIntegrityFailure {
                reason: "chunk_digest_mismatch",
            })
        );

        // Quarantined peer labels bound stored & Debug diagnostics on both admit_peer and check_peer.
        let mut ledger = CasPeerQuarantine::new();
        let long_peer = AuthenticatedPeerIdentity {
            tenant_id: "€".repeat(50),
            agent_id: "é".repeat(60),
        };
        assert_eq!(ledger.record_corruption(&long_peer), Ok(1));
        for res in [ledger.admit_peer(&long_peer), ledger.check_peer(&long_peer)] {
            assert!(
                matches!(res, Err(ProtoError::PeerQuarantined(_))),
                "expected bounded PeerQuarantined, got {res:?}"
            );
            if let Err(ProtoError::PeerQuarantined(ref stored)) = res {
                assert!(stored.len() <= crate::error::MAX_DIAGNOSTIC_VALUE_BYTES);
                assert!(stored.ends_with("..."));
                let dbg = alloc::format!("{res:?}");
                assert!(dbg.len() < long_peer.tenant_id.len() + long_peer.agent_id.len());
            }
        }
        Ok(())
    }

    #[test]
    fn cas_digest_sha512_cnsa_profile_enforcement_and_algorithm_uniformity()
    -> Result<(), ProtoError> {
        let s256 = CasDigest::from(Sha256Digest::from_bytes([0x1a; 32]));
        let s512 = CasDigest::from(Sha512Digest::from_bytes([0x3f; 64]));

        assert_eq!(s256.algorithm(), DigestAlgorithm::Sha256);
        assert_eq!(s512.algorithm(), DigestAlgorithm::Sha512);
        assert!(s256.is_admitted_for(HYBRID));
        assert!(!s256.is_admitted_for(CNSA));
        assert!(s512.is_admitted_for(HYBRID));
        assert!(s512.is_admitted_for(CNSA));
        assert_eq!(s256.enforce_profile(HYBRID), Ok(()));
        assert_eq!(
            s256.enforce_profile(CNSA),
            Err(ProtoError::CryptoPolicyViolation {
                reason: "digest_algorithm_not_admitted_for_profile"
            })
        );
        assert_eq!(s512.enforce_profile(CNSA), Ok(()));
        assert_eq!(s256.as_bytes().len(), 32);
        assert_eq!(s512.as_bytes().len(), 64);
        assert_eq!(s256.to_hex().len(), 64);
        assert_eq!(s512.to_hex().len(), 128);
        assert_eq!(alloc::format!("{s256}"), s256.to_hex());
        assert_eq!(alloc::format!("{s512}"), s512.to_hex());
        assert_eq!(CasDigest::from_hex(&s256.to_hex()), Ok(s256));
        assert_eq!(CasDigest::from_hex(&s512.to_hex()), Ok(s512));
        for bad_hex in [
            "",
            "abcd",
            &s256.to_hex().to_uppercase(),
            &s512.to_hex().to_uppercase(),
            &"g".repeat(64),
            &"g".repeat(128),
            &"a".repeat(96),
        ] {
            assert_eq!(
                CasDigest::from_hex(bad_hex),
                Err(ProtoError::InvalidCanonicalJson {
                    reason: "invalid_cas_digest_hex"
                })
            );
        }

        // End-to-end CNSA 2.0 SHA-512 CAS manifest, Merkle node, chunk carrier, response
        // carrier, and capability verification.
        let chunk0 = vec![0x77u8; CAS_CHUNK_BYTES as usize];
        let chunk1 = b"cnsa-sha512-tail".to_vec();
        let d0 = digest_cas_chunk(&chunk0, DigestAlgorithm::Sha512)?;
        let d1 = digest_cas_chunk(&chunk1, DigestAlgorithm::Sha512)?;
        let manifest512 = CasManifest {
            total_bytes: u64::from(CAS_CHUNK_BYTES) + chunk1.len() as u64,
            chunk_size: CAS_CHUNK_BYTES,
            chunks: vec![
                CasChunkEntry {
                    index: 0,
                    digest: d0,
                    length: CAS_CHUNK_BYTES,
                },
                CasChunkEntry {
                    index: 1,
                    digest: d1,
                    length: chunk1.len() as u32,
                },
            ],
        };
        let manifest512_json = manifest512.to_canonical_json_bytes()?;
        assert_eq!(
            CasManifest::from_canonical_json_bytes(&manifest512_json),
            Ok(manifest512.clone())
        );
        let fd512 = manifest512.file_digest(DigestAlgorithm::Sha512)?;
        assert_eq!(fd512.algorithm(), DigestAlgorithm::Sha512);
        let vm512 = manifest512.clone().verify_into(&fd512, CNSA)?;
        assert_eq!(vm512.crypto_profile(), CNSA);

        // Requesting SHA-256 file_digest on a SHA-512 manifest fails closed.
        assert_eq!(
            manifest512.file_digest(DigestAlgorithm::Sha256),
            Err(ProtoError::CasLayoutViolation {
                reason: "mixed_cas_digest_algorithms"
            })
        );

        // Full CNSA 2.0 Merkle node + leaf verification.
        let node512 = CasMerkleNode {
            level: 1,
            children: vec![fd512],
        };
        let node512_json = node512.to_canonical_json_bytes()?;
        assert_eq!(
            CasMerkleNode::from_canonical_json_bytes(&node512_json),
            Ok(node512.clone())
        );
        let nd512 = node512.node_digest()?;
        assert_eq!(nd512.algorithm(), DigestAlgorithm::Sha512);
        let v_node512 = node512.verify_into(&nd512, CNSA)?;
        assert_eq!(v_node512.crypto_profile(), CNSA);
        let verified_leaf512 = v_node512.verify_leaf_manifest(0, manifest512)?;
        assert_eq!(verified_leaf512.file_digest(), &fd512);

        // Full CNSA 2.0 CasChunkCarrier + CasChunkResponseCarrier round-trip.
        let chunk_carrier512 = CasChunkCarrier::build_verified(
            fd512,
            1,
            chunk1.clone(),
            DigestAlgorithm::Sha512,
            "req-cnsa-512",
            &[],
        )?;
        let decoded512 = CasChunkCarrier::decode_unbound(
            &chunk_carrier512.encode(),
            DEFAULT_MAX_MESSAGE_BYTES,
            &[],
            CNSA,
        )?;
        let bound512 = decoded512.bind_to_manifest(&vm512)?;
        assert_eq!(bound512.chunk_digest(), &d1);
        assert_eq!(bound512.data(), chunk1.as_slice());
        // Direct payload binding under SHA-512 computes SHA-512 digest on demand.
        let direct512 =
            UnboundCasChunkPayload::new(fd512, 1, chunk1.clone()).bind_to_manifest(&vm512)?;
        assert_eq!(direct512.chunk_digest(), &d1);

        let resp512 = CasChunkResponseCarrier::success(chunk_carrier512);
        let decoded_resp512 = CasChunkResponseCarrier::decode_unbound(
            &resp512.encode(),
            DEFAULT_MAX_MESSAGE_BYTES,
            &[],
            CNSA,
        )?;
        assert_eq!(decoded_resp512, resp512);

        // CNSA 2.0 capability accepts SHA-512 object digest and rejects SHA-256 object digest.
        let verifier512 = StubCapabilityVerifier {
            expected_token: b"cnsa-cap".to_vec(),
            claims: VerifiedCasCapabilityClaims {
                issuer_key_id: "iss-cnsa".to_string(),
                tenant_id: "t".to_string(),
                holder_agent_id: "h".to_string(),
                audience_peer_id: "aud".to_string(),
                object_digest: fd512,
                not_before_unix_secs: 10,
                expires_at_unix_secs: 100,
            },
        };
        let cap512 =
            CasCapabilityScope::verify_token(&verifier512, b"cnsa-cap", &["iss-cnsa"], CNSA)?;
        assert_eq!(
            cap512.authorize(&["iss-cnsa"], "t", "h", "aud", &fd512, 50),
            Ok(())
        );
        assert_eq!(
            cap512.authorize(&["iss-cnsa"], "t", "h", "aud", &s256, 50),
            Err(ProtoError::CasCapabilityDenied {
                reason: "scope_mismatch"
            })
        );

        let verifier256 = StubCapabilityVerifier {
            expected_token: b"hybrid-cap".to_vec(),
            claims: VerifiedCasCapabilityClaims {
                issuer_key_id: "iss-h".to_string(),
                tenant_id: "t".to_string(),
                holder_agent_id: "h".to_string(),
                audience_peer_id: "aud".to_string(),
                object_digest: s256,
                not_before_unix_secs: 10,
                expires_at_unix_secs: 100,
            },
        };
        assert_eq!(
            CasCapabilityScope::verify_token(&verifier256, b"hybrid-cap", &["iss-h"], CNSA),
            Err(ProtoError::CryptoPolicyViolation {
                reason: "digest_algorithm_not_admitted_for_profile"
            })
        );

        // CNSA 2.0 rejects SHA-256 on manifest, Merkle node, chunk carrier (including a SHA-512
        // CanonicalCarrier wrapping SHA-256 CAS metadata), and chunk response carrier.
        let d256_tail = digest_cas_chunk(&chunk1, DigestAlgorithm::Sha256)?;
        let manifest256 = CasManifest {
            total_bytes: chunk1.len() as u64,
            chunk_size: CAS_CHUNK_BYTES,
            chunks: vec![CasChunkEntry {
                index: 0,
                digest: d256_tail,
                length: chunk1.len() as u32,
            }],
        };
        let fd256 = manifest256.file_digest(DigestAlgorithm::Sha256)?;
        assert_eq!(
            manifest256.verify_against_file_digest(&fd256, CNSA),
            Err(ProtoError::CryptoPolicyViolation {
                reason: "digest_algorithm_not_admitted_for_profile"
            })
        );
        let node256 = CasMerkleNode {
            level: 1,
            children: vec![fd256],
        };
        let nd256 = node256.node_digest()?;
        assert_eq!(
            node256.verify_against_digest(&nd256, CNSA),
            Err(ProtoError::CryptoPolicyViolation {
                reason: "digest_algorithm_not_admitted_for_profile"
            })
        );
        // SHA-512 outer CanonicalCarrier wrapping SHA-256 CAS metadata must STILL fail under CNSA!
        let mixed_carrier = CasChunkCarrier::build_verified(
            fd256,
            0,
            chunk1.clone(),
            DigestAlgorithm::Sha512,
            "req-cnsa-reject-inner-256",
            &[],
        )?;
        assert_eq!(
            CasChunkCarrier::decode_unbound(
                &mixed_carrier.encode(),
                DEFAULT_MAX_MESSAGE_BYTES,
                &[],
                CNSA,
            ),
            Err(ProtoError::CryptoPolicyViolation {
                reason: "digest_algorithm_not_admitted_for_profile"
            })
        );
        let mixed_resp = CasChunkResponseCarrier::success(mixed_carrier);
        assert_eq!(
            CasChunkResponseCarrier::decode_unbound(
                &mixed_resp.encode(),
                DEFAULT_MAX_MESSAGE_BYTES,
                &[],
                CNSA,
            ),
            Err(ProtoError::CryptoPolicyViolation {
                reason: "digest_algorithm_not_admitted_for_profile"
            })
        );

        // Mixed SHA-256 and SHA-512 within a single manifest, Merkle node, or chunk metadata is
        // rejected fail-closed with mixed_cas_digest_algorithms.
        let mixed_manifest = CasManifest {
            total_bytes: u64::from(CAS_CHUNK_BYTES) + chunk1.len() as u64,
            chunk_size: CAS_CHUNK_BYTES,
            chunks: vec![
                CasChunkEntry {
                    index: 0,
                    digest: s256,
                    length: CAS_CHUNK_BYTES,
                },
                CasChunkEntry {
                    index: 1,
                    digest: s512,
                    length: chunk1.len() as u32,
                },
            ],
        };
        assert_eq!(
            mixed_manifest.validate(),
            Err(ProtoError::CasLayoutViolation {
                reason: "mixed_cas_digest_algorithms"
            })
        );
        let mixed_node = CasMerkleNode {
            level: 1,
            children: vec![s256, s512],
        };
        assert_eq!(
            mixed_node.validate(),
            Err(ProtoError::CasLayoutViolation {
                reason: "mixed_cas_digest_algorithms"
            })
        );
        let mixed_meta = CasChunkMetadata {
            manifest_digest: s512,
            chunk_index: 0,
            chunk_length: 1,
            chunk_digest: s256,
        };
        assert_eq!(
            mixed_meta.validate(),
            Err(ProtoError::CasLayoutViolation {
                reason: "mixed_cas_digest_algorithms"
            })
        );
        Ok(())
    }

    #[test]
    fn unbound_cas_chunk_debug_redacts_raw_payload_bytes() -> Result<(), ProtoError> {
        let sentinel = vec![0xDEu8, 0xAD, 0xBE, 0xEF, 0x42, 0x99, 0x77, 0x13];
        let chunk_digest = digest_cas_chunk(&sentinel, DigestAlgorithm::Sha256)?;
        let manifest = CasManifest {
            chunk_size: CAS_CHUNK_BYTES,
            total_bytes: sentinel.len() as u64,
            chunks: alloc::vec![CasChunkEntry {
                index: 0,
                length: sentinel.len() as u32,
                digest: chunk_digest,
            }],
        };
        let manifest_digest = manifest.file_digest(DigestAlgorithm::Sha256)?;

        let unbound_payload = UnboundCasChunkPayload::new(manifest_digest, 0, sentinel.clone());
        let payload_dbg = alloc::format!("{unbound_payload:?}");
        assert!(payload_dbg.contains("UnboundCasChunkPayload"));
        assert!(payload_dbg.contains("manifest_digest"));
        assert!(payload_dbg.contains("chunk_index: 0"));
        assert!(payload_dbg.contains("data_len: 8"));
        assert!(!payload_dbg.contains("222, 173"));
        assert!(!payload_dbg.contains("190, 239"));

        let producer = CasChunkCarrier::build_verified(
            manifest_digest,
            0,
            sentinel,
            DigestAlgorithm::Sha256,
            "req-debug-redact",
            &[],
        )?;
        let producer_dbg = alloc::format!("{producer:?}");
        assert!(producer_dbg.contains("CasChunkCarrier"));
        assert!(producer_dbg.contains("chunk_index: 0"));
        assert!(producer_dbg.contains("chunk_data_len: 8"));
        assert!(!producer_dbg.contains("222, 173"));

        let wire = producer.encode();
        let unbound_carrier =
            CasChunkCarrier::decode_unbound(&wire, DEFAULT_MAX_MESSAGE_BYTES, &[], HYBRID)?;
        let carrier_dbg = alloc::format!("{unbound_carrier:?}");
        assert!(carrier_dbg.contains("UnboundCasChunkCarrier"));
        assert!(carrier_dbg.contains("chunk_index: 0"));
        assert!(carrier_dbg.contains("chunk_data_len: 8"));
        assert!(!carrier_dbg.contains("222, 173"));

        let resp_carrier = CasChunkResponseCarrier::success(producer);
        let resp_dbg = alloc::format!("{resp_carrier:?}");
        assert!(resp_dbg.contains("CasChunkResponseOutcome::Success"));
        assert!(resp_dbg.contains("chunk_index: 0"));
        assert!(resp_dbg.contains("chunk_data_len: 8"));
        assert!(!resp_dbg.contains("222, 173"));

        let err_resp = CasChunkResponseCarrier::error(ErrorDetail {
            code: "cas_denied".to_string(),
            message_key: "err.cas_denied".to_string(),
            details: BTreeMap::new(),
            correlation_id: "corr-dbg".to_string(),
            retry_class: RetryClass::Never,
            retry_after_ms: None,
        })?;
        let err_dbg = alloc::format!("{err_resp:?}");
        assert!(err_dbg.contains("CasChunkResponseOutcome::Error"));
        assert!(err_dbg.contains("cas_denied"));

        Ok(())
    }

    #[test]
    fn cas_capability_authorize_descendant_merkle_tree_in_tree_and_out_of_tree()
    -> Result<(), ProtoError> {
        let make_leaf =
            |byte: u8, alg: DigestAlgorithm| -> Result<(CasManifest, CasDigest), ProtoError> {
                let chunk = alloc::vec![byte; 16];
                let chunk_digest = digest_cas_chunk(&chunk, alg)?;
                let manifest = CasManifest {
                    chunk_size: CAS_CHUNK_BYTES,
                    total_bytes: chunk.len() as u64,
                    chunks: alloc::vec![CasChunkEntry {
                        index: 0,
                        length: chunk.len() as u32,
                        digest: chunk_digest,
                    }],
                };
                let fd = manifest.file_digest(alg)?;
                Ok((manifest, fd))
            };

        let (leaf_a, leaf_a_digest) = make_leaf(0x11, DigestAlgorithm::Sha512)?;
        let (leaf_b, leaf_b_digest) = make_leaf(0x22, DigestAlgorithm::Sha512)?;
        let (out_of_tree_leaf, out_of_tree_digest) = make_leaf(0x33, DigestAlgorithm::Sha512)?;

        let lvl1_left = CasMerkleNode {
            level: 1,
            children: alloc::vec![leaf_a_digest, leaf_b_digest],
        };
        let lvl1_left_digest = lvl1_left.node_digest()?;
        let verified_lvl1_left = lvl1_left.clone().verify_into(&lvl1_left_digest, CNSA)?;

        let lvl1_unrelated = CasMerkleNode {
            level: 1,
            children: alloc::vec![out_of_tree_digest],
        };
        let lvl1_unrelated_digest = lvl1_unrelated.node_digest()?;
        let verified_lvl1_unrelated = lvl1_unrelated.verify_into(&lvl1_unrelated_digest, CNSA)?;

        let lvl2_root = CasMerkleNode {
            level: 2,
            children: alloc::vec![lvl1_left_digest],
        };
        let lvl2_root_digest = lvl2_root.node_digest()?;
        let verified_lvl2_root = lvl2_root.clone().verify_into(&lvl2_root_digest, CNSA)?;

        let verified_lvl1_left_hybrid = lvl1_left.verify_into(&lvl1_left_digest, HYBRID)?;

        let token = b"signed-merkle-root-cap".to_vec();
        let verifier = StubCapabilityVerifier {
            expected_token: token.clone(),
            claims: VerifiedCasCapabilityClaims {
                issuer_key_id: "issuer-1".to_string(),
                tenant_id: "tenant-alpha".to_string(),
                holder_agent_id: "agent-01".to_string(),
                audience_peer_id: "cas-peer-1".to_string(),
                object_digest: lvl2_root_digest,
                not_before_unix_secs: 1_000,
                expires_at_unix_secs: 2_000,
            },
        };
        let cap = CasCapabilityScope::verify_token(&verifier, &token, &["issuer-1"], CNSA)?;
        let peer = AuthenticatedPeerIdentity {
            tenant_id: "tenant-alpha".to_string(),
            agent_id: "agent-01".to_string(),
        };

        // Direct authorize accepts the granted root digest, not an unchained descendant leaf.
        assert_eq!(
            cap.authorize_peer(&["issuer-1"], &peer, "cas-peer-1", &lvl2_root_digest, 1_500),
            Ok(())
        );
        assert_eq!(
            cap.authorize_peer(&["issuer-1"], &peer, "cas-peer-1", &leaf_a_digest, 1_500),
            Err(ProtoError::CasCapabilityDenied {
                reason: "scope_mismatch"
            })
        );

        // In-tree leaves (index 0 and index 1) verify and return VerifiedCasManifest.
        let verified_leaf_a = cap.authorize_peer_descendant(
            &["issuer-1"],
            &peer,
            "cas-peer-1",
            &[(&verified_lvl2_root, 0), (&verified_lvl1_left, 0)],
            leaf_a.clone(),
            1_500,
        )?;
        assert_eq!(verified_leaf_a.file_digest(), &leaf_a_digest);
        let verified_leaf_b = cap.authorize_descendant(
            &["issuer-1"],
            "tenant-alpha",
            "agent-01",
            "cas-peer-1",
            &[(&verified_lvl2_root, 0), (&verified_lvl1_left, 1)],
            leaf_b,
            1_500,
        )?;
        assert_eq!(verified_leaf_b.file_digest(), &leaf_b_digest);

        // Depth-1 capability rooted directly at level-1 node authorizes its in-tree leaf.
        let lvl1_verifier = StubCapabilityVerifier {
            expected_token: token.clone(),
            claims: VerifiedCasCapabilityClaims {
                object_digest: lvl1_left_digest,
                ..verifier.claims.clone()
            },
        };
        let lvl1_cap =
            CasCapabilityScope::verify_token(&lvl1_verifier, &token, &["issuer-1"], CNSA)?;
        let verified_direct_leaf = lvl1_cap.authorize_descendant(
            &["issuer-1"],
            "tenant-alpha",
            "agent-01",
            "cas-peer-1",
            &[(&verified_lvl1_left, 0)],
            leaf_a.clone(),
            1_500,
        )?;
        assert_eq!(verified_direct_leaf.file_digest(), &leaf_a_digest);

        // Out-of-tree leaf manifest fails fail-closed even with a valid ancestor chain.
        assert_eq!(
            cap.authorize_descendant(
                &["issuer-1"],
                "tenant-alpha",
                "agent-01",
                "cas-peer-1",
                &[(&verified_lvl2_root, 0), (&verified_lvl1_left, 0)],
                out_of_tree_leaf.clone(),
                1_500,
            ),
            Err(ProtoError::CasIntegrityFailure {
                reason: "manifest_digest_mismatch"
            })
        );

        // Unrelated level-1 node (validly self-verified, but not linked by granted root) fails.
        assert_eq!(
            cap.authorize_descendant(
                &["issuer-1"],
                "tenant-alpha",
                "agent-01",
                "cas-peer-1",
                &[(&verified_lvl2_root, 0), (&verified_lvl1_unrelated, 0)],
                out_of_tree_leaf,
                1_500,
            ),
            Err(ProtoError::CasIntegrityFailure {
                reason: "merkle_node_digest_mismatch"
            })
        );

        // Unrelated root node fails opaque scope_mismatch.
        assert_eq!(
            cap.authorize_descendant(
                &["issuer-1"],
                "tenant-alpha",
                "agent-01",
                "cas-peer-1",
                &[(&verified_lvl1_left, 0)],
                leaf_a.clone(),
                1_500,
            ),
            Err(ProtoError::CasCapabilityDenied {
                reason: "scope_mismatch"
            })
        );

        // Empty chain, truncated chain (stopping at level 2), over-deep chain (level 1 -> child),
        // skipped/equal level, out-of-range child index, and mixed CryptoProfile all fail closed.
        assert_eq!(
            cap.authorize_descendant(
                &["issuer-1"],
                "tenant-alpha",
                "agent-01",
                "cas-peer-1",
                &[],
                leaf_a.clone(),
                1_500,
            ),
            Err(ProtoError::CasLayoutViolation {
                reason: "empty_merkle_chain"
            })
        );
        assert_eq!(
            cap.authorize_descendant(
                &["issuer-1"],
                "tenant-alpha",
                "agent-01",
                "cas-peer-1",
                &[(&verified_lvl2_root, 0)],
                leaf_a.clone(),
                1_500,
            ),
            Err(ProtoError::CasLayoutViolation {
                reason: "merkle_interior_node_requires_node_children"
            })
        );
        assert_eq!(
            lvl1_cap.authorize_descendant(
                &["issuer-1"],
                "tenant-alpha",
                "agent-01",
                "cas-peer-1",
                &[(&verified_lvl1_left, 0), (&verified_lvl1_unrelated, 0)],
                leaf_a.clone(),
                1_500,
            ),
            Err(ProtoError::CasLayoutViolation {
                reason: "merkle_level_one_requires_manifest_children"
            })
        );
        assert_eq!(
            cap.authorize_descendant(
                &["issuer-1"],
                "tenant-alpha",
                "agent-01",
                "cas-peer-1",
                &[(&verified_lvl2_root, 0), (&verified_lvl2_root, 0)],
                leaf_a.clone(),
                1_500,
            ),
            Err(ProtoError::CasLayoutViolation {
                reason: "merkle_child_level_mismatch"
            })
        );
        assert_eq!(
            cap.authorize_descendant(
                &["issuer-1"],
                "tenant-alpha",
                "agent-01",
                "cas-peer-1",
                &[(&verified_lvl2_root, 5), (&verified_lvl1_left, 0)],
                leaf_a.clone(),
                1_500,
            ),
            Err(ProtoError::CasLayoutViolation {
                reason: "merkle_child_index_out_of_range"
            })
        );
        assert_eq!(
            cap.authorize_descendant(
                &["issuer-1"],
                "tenant-alpha",
                "agent-01",
                "cas-peer-1",
                &[(&verified_lvl2_root, 0), (&verified_lvl1_left_hybrid, 0)],
                leaf_a.clone(),
                1_500,
            ),
            Err(ProtoError::CryptoPolicyViolation {
                reason: "merkle_chain_crypto_profile_mismatch"
            })
        );

        // Invalid AuthenticatedPeerIdentity rejected before authorization.
        let invalid_peer = AuthenticatedPeerIdentity {
            tenant_id: String::new(),
            agent_id: "agent-01".to_string(),
        };
        assert_eq!(
            cap.authorize_peer_descendant(
                &["issuer-1"],
                &invalid_peer,
                "cas-peer-1",
                &[(&verified_lvl2_root, 0), (&verified_lvl1_left, 0)],
                leaf_a,
                1_500,
            ),
            Err(ProtoError::MissingRequiredField { field: "tenant_id" })
        );

        Ok(())
    }
}

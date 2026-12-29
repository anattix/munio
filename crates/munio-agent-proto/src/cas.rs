//! Content-addressed storage (CAS) domain-separated SHA-256 digests, fixed 1 MiB chunk manifest
//! validation, Merkle nodes, tenant-scoped capability verification, and corrupt-peer quarantine.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use munio_contracts::digest::{
    DOMAIN_CAS_CHUNK_SHA256_TAG, DOMAIN_CAS_FILE_SHA256_TAG, DOMAIN_CAS_NODE_SHA256_TAG,
    Sha256Digest,
};
use munio_contracts::mcj1::{JsonValue, MCJ1_MAX_SAFE_INT, parse as parse_mcj1};
use munio_crypto::digest::{Sha256DomainHasher, try_sha256_domain};

use crate::error::ProtoError;
use crate::limits::{CAS_CHUNK_BYTES, MAX_FIELD_STRING_BYTES};
use crate::session::AuthenticatedPeerIdentity;
use crate::wire::ct_eq_bytes;

/// Maximum chunk entries permitted in a single inline [`CasManifest`] (`8 GiB` at 1 MiB chunks).
///
/// Sized so the canonical MCJ-1 JSON representation (`8_192 * 108 + 66 = 884_802` bytes) stays
/// strictly within `MCJ1_MAX_STRING_BYTES` (`1 MiB`) and fits inside a single
/// [`crate::wire::CanonicalCarrier`]. Multi-TiB/PiB objects compose ordered [`CasManifest`]
/// slices under a [`CasMerkleNode`] tree where level-`1` nodes hash ordered [`CasManifest`] file
/// digests (`munio:cas:file:sha256:v1\0`) and level-`>= 2` nodes hash ordered child
/// [`CasMerkleNode`] digests (`munio:cas:node:sha256:v1\0`) strictly at `level - 1`.
pub const MAX_CAS_MANIFEST_CHUNKS: usize = 8_192;

/// Maximum child digests permitted in a single [`CasMerkleNode`].
pub const MAX_MERKLE_NODE_CHILDREN: usize = 1024;

/// Maximum permitted [`CasMerkleNode::level`] depth (`1..=16`).
pub const MAX_MERKLE_TREE_DEPTH: u16 = 16;

/// Maximum peer entries tracked simultaneously by [`CasPeerQuarantine`].
pub const MAX_TRACKED_CAS_PEERS: usize = 4096;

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

fn parse_canonical_sha256_hex(
    value: &JsonValue,
    reason: &'static str,
) -> Result<Sha256Digest, ProtoError> {
    let JsonValue::String(hex) = value else {
        return Err(ProtoError::InvalidCanonicalJson { reason });
    };
    let digest =
        Sha256Digest::from_hex(hex).map_err(|_| ProtoError::InvalidCanonicalJson { reason })?;
    if digest.to_hex() != *hex {
        return Err(ProtoError::InvalidCanonicalJson { reason });
    }
    Ok(digest)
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

/// Compute the domain-separated SHA-256 digest of a non-empty CAS chunk (`1..=1 MiB`) using
/// streaming hashing with zero combined-buffer allocation:
/// `SHA-256("munio:cas:chunk:sha256:v1\0" || u64_be(chunk_bytes.len()) || chunk_bytes)`.
///
/// Cryptographically distinct from `munio_crypto::digest::try_digest_cas_object`, which addresses
/// generic unchunked local-store CAS objects under `DOMAIN_CAS_OBJECT_SHA256_TAG`.
///
/// # Errors
///
/// Returns [`ProtoError::CasLayoutViolation`] if `chunk_bytes` is empty or exceeds
/// [`CAS_CHUNK_BYTES`], or [`ProtoError::LimitExceeded`] if hashing fails length bounds.
pub fn digest_cas_chunk(chunk_bytes: &[u8]) -> Result<Sha256Digest, ProtoError> {
    if chunk_bytes.is_empty() || chunk_bytes.len() > CAS_CHUNK_BYTES as usize {
        return Err(ProtoError::CasLayoutViolation {
            reason: "chunk_size_out_of_bounds",
        });
    }
    let map_err = |_| ProtoError::LimitExceeded {
        limit: "cas_chunk_digest_input",
    };
    let mut hasher = Sha256DomainHasher::try_new(DOMAIN_CAS_CHUNK_SHA256_TAG).map_err(map_err)?;
    hasher
        .try_update(&(chunk_bytes.len() as u64).to_be_bytes())
        .map_err(map_err)?;
    hasher.try_update(chunk_bytes).map_err(map_err)?;
    hasher.try_finalize().map_err(map_err)
}

/// Compute the domain-separated SHA-256 digest of canonical MCJ-1 CAS file manifest bytes using
/// streaming hashing:
/// `SHA-256("munio:cas:file:sha256:v1\0" || canonical_manifest_bytes)`.
///
/// Cryptographically distinct from `DOMAIN_CAS_OBJECT_SHA256_TAG`,
/// [`DOMAIN_CAS_CHUNK_SHA256_TAG`], and [`DOMAIN_CAS_NODE_SHA256_TAG`].
///
/// # Errors
///
/// Returns [`ProtoError::CasLayoutViolation`] if `canonical_manifest_bytes` is empty, or
/// [`ProtoError::LimitExceeded`] if hashing fails length bounds.
pub fn digest_cas_file_manifest(
    canonical_manifest_bytes: &[u8],
) -> Result<Sha256Digest, ProtoError> {
    if canonical_manifest_bytes.is_empty() {
        return Err(ProtoError::CasLayoutViolation {
            reason: "empty_manifest_bytes",
        });
    }
    try_sha256_domain(DOMAIN_CAS_FILE_SHA256_TAG, canonical_manifest_bytes).map_err(|_| {
        ProtoError::LimitExceeded {
            limit: "cas_file_digest_input",
        }
    })
}

/// Compute the domain-separated SHA-256 digest of canonical MCJ-1 CAS Merkle node bytes using
/// streaming hashing:
/// `SHA-256("munio:cas:node:sha256:v1\0" || canonical_node_bytes)`.
///
/// Cryptographically distinct from `DOMAIN_CAS_OBJECT_SHA256_TAG`,
/// [`DOMAIN_CAS_CHUNK_SHA256_TAG`], and [`DOMAIN_CAS_FILE_SHA256_TAG`].
///
/// # Errors
///
/// Returns [`ProtoError::CasLayoutViolation`] if `canonical_node_bytes` is empty, or
/// [`ProtoError::LimitExceeded`] if hashing fails length bounds.
pub fn digest_cas_merkle_node(canonical_node_bytes: &[u8]) -> Result<Sha256Digest, ProtoError> {
    if canonical_node_bytes.is_empty() {
        return Err(ProtoError::CasLayoutViolation {
            reason: "empty_merkle_node_bytes",
        });
    }
    try_sha256_domain(DOMAIN_CAS_NODE_SHA256_TAG, canonical_node_bytes).map_err(|_| {
        ProtoError::LimitExceeded {
            limit: "cas_node_digest_input",
        }
    })
}

/// Single chunk descriptor inside a [`CasManifest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CasChunkEntry {
    /// Zero-based contiguous chunk index.
    pub index: u32,
    /// Domain-separated SHA-256 digest of the chunk (prefix `"munio:cas:chunk:sha256:v1\0"`,
    /// including the trailing NUL byte).
    pub digest: Sha256Digest,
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
        let mut sum = 0u64;
        let mut expected_index = 0u32;
        for (pos, entry) in self.chunks.iter().enumerate() {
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
                digest: parse_canonical_sha256_hex(&digest_val, REASON)?,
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

    /// Compute the domain-separated file manifest digest (prefix `"munio:cas:file:sha256:v1\0"`,
    /// including the trailing NUL byte).
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] if manifest validation or canonical hashing fails.
    pub fn file_digest(&self) -> Result<Sha256Digest, ProtoError> {
        let canonical = self.to_canonical_json_bytes()?;
        digest_cas_file_manifest(&canonical)
    }

    /// Verify that this manifest is valid and matches `expected_file_digest` in constant time.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::CasLayoutViolation`] or [`ProtoError::CasIntegrityFailure`].
    pub fn verify_against_file_digest(
        &self,
        expected_file_digest: &Sha256Digest,
    ) -> Result<(), ProtoError> {
        let computed = self.file_digest()?;
        if !ct_eq_bytes(computed.as_bytes(), expected_file_digest.as_bytes()) {
            return Err(ProtoError::CasIntegrityFailure {
                reason: "manifest_digest_mismatch",
            });
        }
        Ok(())
    }

    /// Consume and verify `self` once against `expected_file_digest`, returning a
    /// [`VerifiedCasManifest`] suitable for repeated `O(1)` chunk verifications without
    /// re-serializing or re-hashing the manifest.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::CasLayoutViolation`] or [`ProtoError::CasIntegrityFailure`].
    pub fn verify_into(
        self,
        expected_file_digest: &Sha256Digest,
    ) -> Result<VerifiedCasManifest, ProtoError> {
        self.verify_against_file_digest(expected_file_digest)?;
        Ok(VerifiedCasManifest {
            manifest: self,
            file_digest: *expected_file_digest,
        })
    }
}

/// Authenticated [`CasManifest`] paired with its pre-verified domain-separated file digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCasManifest {
    manifest: CasManifest,
    file_digest: Sha256Digest,
}

impl VerifiedCasManifest {
    /// Borrow the verified [`CasManifest`].
    #[must_use]
    pub const fn manifest(&self) -> &CasManifest {
        &self.manifest
    }

    /// Borrow the verified domain-separated file manifest digest.
    #[must_use]
    pub const fn file_digest(&self) -> &Sha256Digest {
        &self.file_digest
    }
}

/// Interior Merkle tree node hashing an ordered list of child digests under domain prefix
/// `"munio:cas:node:sha256:v1\0"` (including the trailing NUL byte).
///
/// # Normative Composition Rule
///
/// - `level == 1`: `children` are ordered [`CasManifest`] digests computed under
///   `"munio:cas:file:sha256:v1\0"`, representing ordered manifest slices of a composed CAS
///   object. Verify each child with [`VerifiedCasMerkleNode::verify_leaf_manifest`].
/// - `level >= 2` (up to [`MAX_MERKLE_TREE_DEPTH`]): `children` are ordered [`CasMerkleNode`]
///   digests computed under `"munio:cas:node:sha256:v1\0"`, each strictly at
///   `child.level == parent.level - 1`. Verify each child with
///   [`VerifiedCasMerkleNode::verify_child_node`].
/// - The total byte length of a composed object is derived with checked `u64` addition across all
///   verified descendant [`VerifiedCasManifest`] leaves via
///   [`VerifiedCasMerkleNode::verify_composed_tree_total_bytes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasMerkleNode {
    /// Tree level (`1` above [`CasManifest`] leaves; `2..=MAX_MERKLE_TREE_DEPTH` above child
    /// [`CasMerkleNode`]s at `level - 1`).
    pub level: u16,
    /// Non-empty ordered child digests (`1..=MAX_MERKLE_NODE_CHILDREN`).
    pub children: Vec<Sha256Digest>,
}

impl CasMerkleNode {
    /// Validate Merkle node level (`1..=MAX_MERKLE_TREE_DEPTH`) and bounded fanout.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::CasLayoutViolation`] if `level == 0`,
    /// `level > MAX_MERKLE_TREE_DEPTH`, `children` is empty, or
    /// `children.len() > MAX_MERKLE_NODE_CHILDREN`.
    pub fn validate(&self) -> Result<(), ProtoError> {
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
        if self.children.is_empty() || self.children.len() > MAX_MERKLE_NODE_CHILDREN {
            return Err(ProtoError::CasLayoutViolation {
                reason: "merkle_node_children_bounds",
            });
        }
        Ok(())
    }

    /// Serialize this Merkle node into canonical MCJ-1 JSON UTF-8 bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] if validation or MCJ-1 serialization fails.
    pub fn to_canonical_json_bytes(&self) -> Result<Vec<u8>, ProtoError> {
        self.validate()?;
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

    /// Strictly decode a [`CasMerkleNode`] from exact canonical MCJ-1 JSON UTF-8 bytes,
    /// rejecting non-canonical formatting, unknown members, wrong value types, out-of-range
    /// levels, non-canonical digest hex, and invalid fanout bounds.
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
            children.push(parse_canonical_sha256_hex(item, REASON)?);
        }
        let node = Self { level, children };
        node.validate()?;
        Ok(node)
    }

    /// Compute the domain-separated Merkle node digest (prefix `"munio:cas:node:sha256:v1\0"`,
    /// including the trailing NUL byte).
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] if validation or hashing fails.
    pub fn node_digest(&self) -> Result<Sha256Digest, ProtoError> {
        let canonical = self.to_canonical_json_bytes()?;
        digest_cas_merkle_node(&canonical)
    }

    /// Verify that this Merkle node matches `expected_digest` in constant time.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::CasLayoutViolation`] or [`ProtoError::CasIntegrityFailure`].
    pub fn verify_against_digest(&self, expected_digest: &Sha256Digest) -> Result<(), ProtoError> {
        let computed = self.node_digest()?;
        if !ct_eq_bytes(computed.as_bytes(), expected_digest.as_bytes()) {
            return Err(ProtoError::CasIntegrityFailure {
                reason: "merkle_node_digest_mismatch",
            });
        }
        Ok(())
    }

    /// Consume and verify `self` against `expected_digest`, returning a
    /// [`VerifiedCasMerkleNode`] for strict level-checked child traversal.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::CasLayoutViolation`] or [`ProtoError::CasIntegrityFailure`].
    pub fn verify_into(
        self,
        expected_digest: &Sha256Digest,
    ) -> Result<VerifiedCasMerkleNode, ProtoError> {
        self.verify_against_digest(expected_digest)?;
        Ok(VerifiedCasMerkleNode {
            node: self,
            node_digest: *expected_digest,
        })
    }
}

/// Authenticated [`CasMerkleNode`] paired with its verified domain-separated node digest,
/// enforcing the normative CAS Merkle composition rules during tree traversal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCasMerkleNode {
    node: CasMerkleNode,
    node_digest: Sha256Digest,
}

impl VerifiedCasMerkleNode {
    /// Borrow the verified [`CasMerkleNode`].
    #[must_use]
    pub const fn node(&self) -> &CasMerkleNode {
        &self.node
    }

    /// Borrow the verified domain-separated node digest (`"munio:cas:node:sha256:v1\0"`).
    #[must_use]
    pub const fn node_digest(&self) -> &Sha256Digest {
        &self.node_digest
    }

    /// Tree level of this verified node (`1..=MAX_MERKLE_TREE_DEPTH`).
    #[must_use]
    pub const fn level(&self) -> u16 {
        self.node.level
    }

    /// Ordered child digests committed by this verified node.
    #[must_use]
    pub fn children(&self) -> &[Sha256Digest] {
        &self.node.children
    }

    /// Verify an interior child [`CasMerkleNode`] at `child_index`.
    ///
    /// Enforces `self.level() >= 2`, `child_index < self.children().len()`,
    /// `child.level == self.level() - 1`, and constant-time match against
    /// `self.children()[child_index]` under `"munio:cas:node:sha256:v1\0"`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::CasLayoutViolation`] if `self.level() < 2`, `child_index` is out of
    /// bounds, or `child` fails layout/level validation, or [`ProtoError::CasIntegrityFailure`]
    /// if the child digest mismatches.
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
        child.verify_into(expected_digest)
    }

    /// Verify a leaf [`CasManifest`] at `child_index` under a level-`1` Merkle node.
    ///
    /// Enforces `self.level() == 1`, `child_index < self.children().len()`, manifest layout
    /// validity, and constant-time match against `self.children()[child_index]` under
    /// `"munio:cas:file:sha256:v1\0"`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::CasLayoutViolation`] if `self.level() != 1`, `child_index` is out
    /// of bounds, or `manifest` fails layout validation, or [`ProtoError::CasIntegrityFailure`]
    /// if the file manifest digest mismatches.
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
        manifest.verify_into(expected_digest)
    }

    /// Traverse and cryptographically verify the entire composed Merkle tree rooted at `self`,
    /// deriving the exact composed object byte length via checked `u64` addition across all
    /// verified descendant [`VerifiedCasManifest`] leaves in left-to-right order.
    ///
    /// Total visited entries (this root node plus every verified child node and leaf manifest)
    /// are strictly bounded by `max_visits` to prevent DAG-sharing expansion amplification.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::LimitExceeded`] if `max_visits` is exceeded,
    /// [`ProtoError::CasLayoutViolation`] on level/layout violations or `u64` length overflow,
    /// [`ProtoError::CasIntegrityFailure`] on any digest mismatch, or any error returned by
    /// `load_node` / `load_manifest`.
    pub fn verify_composed_tree_total_bytes<FN, FM>(
        &self,
        max_visits: usize,
        load_node: &mut FN,
        load_manifest: &mut FM,
    ) -> Result<u64, ProtoError>
    where
        FN: FnMut(&Sha256Digest) -> Result<CasMerkleNode, ProtoError>,
        FM: FnMut(&Sha256Digest) -> Result<CasManifest, ProtoError>,
    {
        // VerifiedCasMerkleNode guarantees at least one child, so the child loop in
        // verify_subtree_total_bytes immediately checks `*visits > max_visits` before the
        // first loader call (including when `max_visits <= 1`).
        let mut visits = 1usize;
        self.verify_subtree_total_bytes(max_visits, &mut visits, load_node, load_manifest)
    }

    fn verify_subtree_total_bytes<FN, FM>(
        &self,
        max_visits: usize,
        visits: &mut usize,
        load_node: &mut FN,
        load_manifest: &mut FM,
    ) -> Result<u64, ProtoError>
    where
        FN: FnMut(&Sha256Digest) -> Result<CasMerkleNode, ProtoError>,
        FM: FnMut(&Sha256Digest) -> Result<CasManifest, ProtoError>,
    {
        let mut total = 0u64;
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
                total = total
                    .checked_add(verified_manifest.manifest().total_bytes)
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
                let sub_total = verified_child.verify_subtree_total_bytes(
                    max_visits,
                    visits,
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

/// Chunk payload received from a CAS peer for verification against an authenticated manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasChunkPayload {
    /// Expected file manifest digest.
    pub manifest_digest: Sha256Digest,
    /// Zero-based chunk index within the manifest.
    pub chunk_index: u32,
    /// Raw chunk bytes.
    pub data: Vec<u8>,
}

impl CasChunkPayload {
    /// Verify `self` against an already-authenticated [`VerifiedCasManifest`] in `O(1)` manifest
    /// overhead (constant-time digest match against `verified.file_digest()`), checking chunk
    /// index, exact declared byte length, and constant-time domain-separated chunk digest.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::CasIntegrityFailure`] or [`ProtoError::CasLayoutViolation`] on any
    /// mismatch.
    pub fn verify_against_manifest(
        &self,
        verified: &VerifiedCasManifest,
    ) -> Result<Sha256Digest, ProtoError> {
        if !ct_eq_bytes(
            self.manifest_digest.as_bytes(),
            verified.file_digest().as_bytes(),
        ) {
            return Err(ProtoError::CasIntegrityFailure {
                reason: "manifest_digest_mismatch",
            });
        }
        let Some(entry) = verified.manifest().chunks.get(self.chunk_index as usize) else {
            return Err(ProtoError::CasLayoutViolation {
                reason: "chunk_index_out_of_range",
            });
        };
        if self.data.len() != entry.length as usize {
            return Err(ProtoError::CasIntegrityFailure {
                reason: "chunk_length_mismatch",
            });
        }
        let computed = digest_cas_chunk(&self.data)?;
        if !ct_eq_bytes(computed.as_bytes(), entry.digest.as_bytes()) {
            return Err(ProtoError::CasIntegrityFailure {
                reason: "chunk_digest_mismatch",
            });
        }
        Ok(computed)
    }
}

/// Claims extracted by a [`CasCapabilityVerifier`] after cryptographic signature verification of a
/// raw CAS read capability token.
///
/// # Bearer Semantics
///
/// These claims model a **tenant-scoped bearer capability**: there is no holder or audience
/// binding inside the token itself. Any caller possessing a valid token for `(tenant_id,
/// object_digest)` can authorize reads for that tenant until `expires_at_unix_secs`. Preventing
/// token reuse by another peer within the same tenant requires transport admission controls or an
/// external holder-bound claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCasCapabilityClaims {
    /// Key identifier of the signing issuer whose signature was cryptographically verified.
    pub issuer_key_id: String,
    /// Authorized tenant identifier bound inside the signed token.
    pub tenant_id: String,
    /// Authorized CAS object digest bound inside the signed token.
    pub object_digest: Sha256Digest,
    /// Exclusive expiry timestamp in Unix seconds bound inside the signed token.
    pub expires_at_unix_secs: u64,
}

/// Cryptographic verification boundary for raw CAS read capability tokens.
///
/// `munio-agent-proto` is transport- and keystore-neutral; callers supply an implementation of this
/// trait that verifies the ML-DSA / hybrid signature over `token_bytes` before returning
/// [`VerifiedCasCapabilityClaims`]. [`CasCapabilityScope::verify_token`] then enforces issuer
/// admission against an explicit allowlist, claim validation, and tenant/object/expiry
/// authorization.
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

/// Tenant-scoped, issuer-checked, time-bounded CAS read capability preventing cross-tenant
/// existence oracles.
///
/// Construction requires passing raw token bytes through a [`CasCapabilityVerifier`] boundary and
/// an explicit `admitted_issuers` allowlist via [`Self::verify_token`]. Issuer admission is
/// enforced both at verification time and on every [`Self::authorize`] / [`Self::authorize_peer`]
/// call so issuer revocation takes effect immediately.
///
/// # Security Boundary (Tenant-Scoped Bearer Capability)
///
/// [`CasCapabilityScope`] enforces tenant-scoped bearer-capability semantics with no per-agent
/// holder or audience claim. Callers MUST source `requested_tenant` exclusively from a
/// transport-authenticated peer identity (preferring [`Self::authorize_peer`] with
/// [`AuthenticatedPeerIdentity`]) and NEVER from untrusted wire metadata. Preventing reuse of a
/// leaked capability by another peer within the same tenant requires transport-layer admission
/// controls or an additional holder-bound claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasCapabilityScope {
    issuer_key_id: String,
    tenant_id: String,
    object_digest: Sha256Digest,
    expires_at_unix_secs: u64,
}

impl CasCapabilityScope {
    /// Verify `token_bytes` through `verifier`, enforce that the verified issuer is present in
    /// `admitted_issuers`, and construct a validated [`CasCapabilityScope`].
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::CasCapabilityDenied`] if `token_bytes` is empty or exceeds
    /// [`MAX_CAS_CAPABILITY_TOKEN_BYTES`], `admitted_issuers` is empty/invalid, signature
    /// verification fails, claims are malformed or expired (`expires_at_unix_secs == 0`), or the
    /// token issuer is not in `admitted_issuers`.
    pub fn verify_token<V: CasCapabilityVerifier>(
        verifier: &V,
        token_bytes: &[u8],
        admitted_issuers: &[&str],
    ) -> Result<Self, ProtoError> {
        if token_bytes.is_empty() || token_bytes.len() > MAX_CAS_CAPABILITY_TOKEN_BYTES {
            return Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_capability_token_length",
            });
        }
        validate_admitted_issuers(admitted_issuers)?;
        let claims = verifier.verify_capability_token(token_bytes)?;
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
        if claims.expires_at_unix_secs == 0 {
            return Err(ProtoError::CasCapabilityDenied {
                reason: "capability_expired",
            });
        }
        Ok(Self {
            issuer_key_id: claims.issuer_key_id,
            tenant_id: claims.tenant_id,
            object_digest: claims.object_digest,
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

    /// Authorized CAS object digest.
    #[must_use]
    pub const fn object_digest(&self) -> &Sha256Digest {
        &self.object_digest
    }

    /// Exclusive expiry timestamp in Unix seconds.
    #[must_use]
    pub const fn expires_at_unix_secs(&self) -> u64 {
        self.expires_at_unix_secs
    }

    /// Authorize a read of `requested_object` by `requested_tenant` at `now_unix_secs` against the
    /// current `admitted_issuers` allowlist.
    ///
    /// `requested_tenant` MUST be derived from a transport-authenticated peer identity (see
    /// [`Self::authorize_peer`]) and NEVER from untrusted wire input. Because
    /// [`CasCapabilityScope`] is a tenant-scoped bearer capability without holder binding,
    /// same-tenant peer isolation relies on transport admission controls or external holder
    /// binding.
    ///
    /// Both tenant mismatch and object-digest mismatch return the same opaque
    /// `CasCapabilityDenied { reason: "scope_mismatch" }` so peers cannot probe cross-tenant
    /// object existence.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::CasCapabilityDenied`] if `admitted_issuers` is invalid, the token's
    /// issuer is no longer admitted, `requested_tenant` is malformed, the capability is expired,
    /// or `(requested_tenant, requested_object)` does not match.
    pub fn authorize(
        &self,
        admitted_issuers: &[&str],
        requested_tenant: &str,
        requested_object: &Sha256Digest,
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
        if now_unix_secs >= self.expires_at_unix_secs {
            return Err(ProtoError::CasCapabilityDenied {
                reason: "capability_expired",
            });
        }
        let tenant_ok = ct_eq_bytes(self.tenant_id.as_bytes(), requested_tenant.as_bytes());
        let object_ok = ct_eq_bytes(self.object_digest.as_bytes(), requested_object.as_bytes());
        if !(tenant_ok && object_ok) {
            return Err(ProtoError::CasCapabilityDenied {
                reason: "scope_mismatch",
            });
        }
        Ok(())
    }

    /// Authorize a read of `requested_object` using a validated transport-authenticated
    /// [`AuthenticatedPeerIdentity`] at `now_unix_secs` against `admitted_issuers`.
    ///
    /// Validates `authenticated_peer` before delegating to [`Self::authorize`] with
    /// `authenticated_peer.tenant_id`, ensuring callers cannot accidentally pass an unvalidated or
    /// wire-supplied tenant string.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError`] if `authenticated_peer` fails validation or [`Self::authorize`]
    /// denies the read.
    pub fn authorize_peer(
        &self,
        admitted_issuers: &[&str],
        authenticated_peer: &AuthenticatedPeerIdentity,
        requested_object: &Sha256Digest,
        now_unix_secs: u64,
    ) -> Result<(), ProtoError> {
        authenticated_peer.validate()?;
        self.authorize(
            admitted_issuers,
            &authenticated_peer.tenant_id,
            requested_object,
            now_unix_secs,
        )
    }
}

/// Fail-closed quarantine ledger for CAS peers that serve cryptographically corrupt chunks or
/// manifests.
///
/// Any verified cryptographic integrity mismatch immediately quarantines the offending peer and
/// records its violation count, capped at [`MAX_TRACKED_CAS_PEERS`]. If distinct offending peers
/// ever overflow [`MAX_TRACKED_CAS_PEERS`], the ledger latches into fail-closed saturation denial
/// so unrecorded malicious peers cannot bypass quarantine under Sybil flooding.
///
/// Operators can recover without discarding unrelated quarantines by reclaiming capacity with
/// [`Self::release_peer`] and then calling [`Self::clear_saturation`], or perform a full reset
/// via [`Self::clear_all`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CasPeerQuarantine {
    quarantined: BTreeSet<String>,
    violation_counts: BTreeMap<String, u32>,
    saturated_denial: bool,
}

impl CasPeerQuarantine {
    /// Construct an empty quarantine ledger.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            quarantined: BTreeSet::new(),
            violation_counts: BTreeMap::new(),
            saturated_denial: false,
        }
    }

    /// Record a cryptographic corruption event from `peer_id` and immediately quarantine the peer.
    ///
    /// If `peer_id` is unseen and tracking it would exceed [`MAX_TRACKED_CAS_PEERS`], latches
    /// [`Self::is_saturated`] fail-closed and returns
    /// `Err(ProtoError::LimitExceeded { limit: "max_tracked_cas_peers" })`.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::MissingRequiredField`] for an empty peer ID or
    /// [`ProtoError::LimitExceeded`] if `peer_id` exceeds [`MAX_FIELD_STRING_BYTES`] or tracking
    /// a new peer overflows [`MAX_TRACKED_CAS_PEERS`].
    pub fn record_corruption(&mut self, peer_id: &str) -> Result<u32, ProtoError> {
        if peer_id.is_empty() {
            return Err(ProtoError::MissingRequiredField { field: "peer_id" });
        }
        if peer_id.len() > MAX_FIELD_STRING_BYTES {
            return Err(ProtoError::LimitExceeded { limit: "peer_id" });
        }
        if !self.violation_counts.contains_key(peer_id)
            && self.violation_counts.len() >= MAX_TRACKED_CAS_PEERS
        {
            self.saturated_denial = true;
            return Err(ProtoError::LimitExceeded {
                limit: "max_tracked_cas_peers",
            });
        }
        let next = self
            .violation_counts
            .get(peer_id)
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        self.violation_counts.insert(peer_id.to_string(), next);
        self.quarantined.insert(peer_id.to_string());
        Ok(next)
    }

    /// Reject requests to a quarantined peer, or fail closed for all peers when the quarantine
    /// ledger has latched into saturation denial.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::PeerQuarantined`] if `peer_id` is quarantined, or
    /// [`ProtoError::LimitExceeded`] (`"quarantine_ledger_saturated"`) when saturated.
    pub fn check_peer(&self, peer_id: &str) -> Result<(), ProtoError> {
        if self.quarantined.contains(peer_id) {
            return Err(ProtoError::PeerQuarantined(peer_id.to_string()));
        }
        if self.saturated_denial {
            return Err(ProtoError::LimitExceeded {
                limit: "quarantine_ledger_saturated",
            });
        }
        Ok(())
    }

    /// Release a previously quarantined peer after operator/health remediation and reclaim its
    /// ledger capacity, returning its recorded violation count if it was tracked.
    ///
    /// Does not automatically clear [`Self::is_saturated`]; call [`Self::clear_saturation`] once
    /// sufficient capacity has been reclaimed to restore service while preserving all remaining
    /// quarantines, or [`Self::clear_all`] for a full reset.
    pub fn release_peer(&mut self, peer_id: &str) -> Option<u32> {
        self.quarantined.remove(peer_id);
        self.violation_counts.remove(peer_id)
    }

    /// Clear fail-closed saturation denial after operator triage **without** discarding retained
    /// peer quarantines, provided at least one ledger slot has been reclaimed below
    /// [`MAX_TRACKED_CAS_PEERS`].
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::LimitExceeded`] (`"quarantine_ledger_at_capacity"`) if the ledger is
    /// still at or above [`MAX_TRACKED_CAS_PEERS`].
    pub fn clear_saturation(&mut self) -> Result<(), ProtoError> {
        if self.violation_counts.len() >= MAX_TRACKED_CAS_PEERS {
            return Err(ProtoError::LimitExceeded {
                limit: "quarantine_ledger_at_capacity",
            });
        }
        self.saturated_denial = false;
        Ok(())
    }

    /// Whether the quarantine ledger has overflowed [`MAX_TRACKED_CAS_PEERS`] and latched into
    /// fail-closed saturation denial.
    #[must_use]
    pub const fn is_saturated(&self) -> bool {
        self.saturated_denial
    }

    /// Number of distinct peers currently tracked in the quarantine ledger.
    #[must_use]
    pub fn tracked_peer_count(&self) -> usize {
        self.violation_counts.len()
    }

    /// Number of peers currently quarantined.
    #[must_use]
    pub fn quarantined_peer_count(&self) -> usize {
        self.quarantined.len()
    }

    /// Clear all quarantine entries, violation counts, and saturation denial after explicit
    /// operator recovery.
    pub fn clear_all(&mut self) {
        self.quarantined.clear();
        self.violation_counts.clear();
        self.saturated_denial = false;
    }

    /// Cumulative corruption count observed for `peer_id`.
    #[must_use]
    pub fn violation_count(&self, peer_id: &str) -> u32 {
        self.violation_counts.get(peer_id).copied().unwrap_or(0)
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
                    digest: Sha256Digest::from_bytes([0x11; 32]),
                    length: len0,
                },
                CasChunkEntry {
                    index: 1,
                    digest: Sha256Digest::from_bytes([0x22; 32]),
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

    use crate::wire::{CanonicalCarrier, DigestAlgorithm};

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

    fn verify_test_cap(
        issuer_key_id: &str,
        tenant_id: &str,
        object_digest: Sha256Digest,
        expires_at_unix_secs: u64,
        admitted_issuers: &[&str],
    ) -> Result<CasCapabilityScope, ProtoError> {
        let verifier = StubCapabilityVerifier {
            expected_token: b"signed-cap-token".to_vec(),
            claims: VerifiedCasCapabilityClaims {
                issuer_key_id: issuer_key_id.to_string(),
                tenant_id: tenant_id.to_string(),
                object_digest,
                expires_at_unix_secs,
            },
        };
        CasCapabilityScope::verify_token(&verifier, b"signed-cap-token", admitted_issuers)
    }

    #[test]
    fn cas_domain_separation_matches_independent_kats_and_separates_from_cas_object() {
        let chunk = b"hello cas chunk";
        let d_chunk = digest_cas_chunk(chunk);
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
            assert_ne!(Ok(d), try_digest_cas_object(&framed));
        }

        // Empty and > 1 MiB chunks rejected.
        assert_eq!(
            digest_cas_chunk(b""),
            Err(ProtoError::CasLayoutViolation {
                reason: "chunk_size_out_of_bounds"
            })
        );
        let oversized = vec![0u8; CAS_CHUNK_BYTES as usize + 1];
        assert_eq!(
            digest_cas_chunk(&oversized),
            Err(ProtoError::CasLayoutViolation {
                reason: "chunk_size_out_of_bounds"
            })
        );

        // Domain separation between file, node, and generic CAS object digests over identical bytes.
        let payload = br#"{"x":1}"#;
        let d_file = digest_cas_file_manifest(payload);
        let d_node = digest_cas_merkle_node(payload);
        let d_obj = try_digest_cas_object(payload);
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
        assert_eq!(
            digest_cas_file_manifest(b""),
            Err(ProtoError::CasLayoutViolation {
                reason: "empty_manifest_bytes"
            })
        );
        assert_eq!(
            digest_cas_merkle_node(b""),
            Err(ProtoError::CasLayoutViolation {
                reason: "empty_merkle_node_bytes"
            })
        );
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
        let empty_digest = empty_manifest.file_digest();
        assert!(empty_digest.is_ok());
        if let Ok(d) = empty_digest {
            assert_eq!(empty_manifest.verify_against_file_digest(&d), Ok(()));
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
        let d0 = digest_cas_chunk(&chunk0_data);
        let d1 = digest_cas_chunk(&chunk1_data);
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
            let file_digest = manifest.file_digest();
            assert!(file_digest.is_ok());
            if let Ok(fd) = file_digest {
                assert_eq!(manifest.verify_against_file_digest(&fd), Ok(()));
                let wrong_fd = Sha256Digest::from_bytes([0u8; 32]);
                assert_eq!(
                    manifest.verify_against_file_digest(&wrong_fd),
                    Err(ProtoError::CasIntegrityFailure {
                        reason: "manifest_digest_mismatch"
                    })
                );

                // Verify once into VerifiedCasManifest for O(1) per-chunk checks.
                assert_eq!(
                    manifest.clone().verify_into(&wrong_fd),
                    Err(ProtoError::CasIntegrityFailure {
                        reason: "manifest_digest_mismatch"
                    })
                );
                let verified_manifest = manifest.clone().verify_into(&fd);
                assert!(verified_manifest.is_ok());
                if let Ok(vm) = verified_manifest {
                    assert_eq!(vm.file_digest(), &fd);
                    assert_eq!(vm.manifest(), &manifest);

                    // Valid chunk verification.
                    let payload = CasChunkPayload {
                        manifest_digest: fd,
                        chunk_index: 1,
                        data: chunk1_data.clone(),
                    };
                    assert_eq!(payload.verify_against_manifest(&vm), Ok(d1));

                    // Wrong manifest digest rejected in O(1).
                    let mut wrong_manifest = payload.clone();
                    wrong_manifest.manifest_digest = wrong_fd;
                    assert_eq!(
                        wrong_manifest.verify_against_manifest(&vm),
                        Err(ProtoError::CasIntegrityFailure {
                            reason: "manifest_digest_mismatch"
                        })
                    );

                    // Tampered chunk byte rejected.
                    let mut tampered = payload.clone();
                    tampered.data[0] ^= 0x01;
                    assert_eq!(
                        tampered.verify_against_manifest(&vm),
                        Err(ProtoError::CasIntegrityFailure {
                            reason: "chunk_digest_mismatch"
                        })
                    );

                    // Wrong chunk length rejected.
                    let mut short = payload.clone();
                    short.data.pop();
                    assert_eq!(
                        short.verify_against_manifest(&vm),
                        Err(ProtoError::CasIntegrityFailure {
                            reason: "chunk_length_mismatch"
                        })
                    );

                    // Out-of-range chunk index rejected.
                    let mut oob = payload;
                    oob.chunk_index = 2;
                    assert_eq!(
                        oob.verify_against_manifest(&vm),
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
                    assert_eq!(node.verify_against_digest(&nd), Ok(()));
                    assert_eq!(
                        node.verify_against_digest(&wrong_fd),
                        Err(ProtoError::CasIntegrityFailure {
                            reason: "merkle_node_digest_mismatch"
                        })
                    );
                }

                // Capability scope: cryptographic verifier boundary, issuer admission, revocation
                // at authorize time, valid, expired, cross-tenant, wrong-object (uniform error).
                let admitted = ["issuer-key-1", "issuer-key-2"];
                let cap_res =
                    verify_test_cap("issuer-key-1", "tenant-a", fd, 1_800_000_000, &admitted);
                assert!(cap_res.is_ok());
                if let Ok(cap) = cap_res {
                    assert_eq!(cap.issuer_key_id(), "issuer-key-1");
                    assert_eq!(cap.tenant_id(), "tenant-a");
                    assert_eq!(cap.object_digest(), &fd);
                    assert_eq!(cap.expires_at_unix_secs(), 1_800_000_000);
                    assert_eq!(
                        cap.authorize(&admitted, "tenant-a", &fd, 1_799_999_999),
                        Ok(())
                    );
                    // Revoking issuer takes effect immediately at authorize time.
                    assert_eq!(
                        cap.authorize(&["issuer-key-2"], "tenant-a", &fd, 1_799_999_999),
                        Err(ProtoError::CasCapabilityDenied {
                            reason: "issuer_not_admitted"
                        })
                    );
                    assert_eq!(
                        cap.authorize(&admitted, "tenant-a", &fd, 1_800_000_000),
                        Err(ProtoError::CasCapabilityDenied {
                            reason: "capability_expired"
                        })
                    );
                    assert_eq!(
                        cap.authorize(&admitted, "tenant-b", &fd, 1_799_999_999),
                        Err(ProtoError::CasCapabilityDenied {
                            reason: "scope_mismatch"
                        })
                    );
                    assert_eq!(
                        cap.authorize(&admitted, "tenant-a", &wrong_fd, 1_799_999_999),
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
                children: vec![Sha256Digest::from_bytes([1; 32])],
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

        // Corrupt-peer quarantine.
        let mut q = CasPeerQuarantine::new();
        assert!(!q.is_saturated());
        assert_eq!(q.check_peer("peer-1"), Ok(()));
        assert_eq!(q.record_corruption("peer-1"), Ok(1));
        assert_eq!(q.violation_count("peer-1"), 1);
        assert_eq!(
            q.check_peer("peer-1"),
            Err(ProtoError::PeerQuarantined("peer-1".to_string()))
        );
        assert_eq!(q.record_corruption("peer-1"), Ok(2));
        assert_eq!(q.release_peer("peer-1"), Some(2));
        assert_eq!(q.release_peer("peer-1"), None);
        assert_eq!(q.check_peer("peer-1"), Ok(()));
        assert_eq!(q.violation_count("peer-1"), 0);
    }

    #[test]
    fn cas_bounds_and_validation_edge_cases() {
        let dummy_digest = Sha256Digest::from_bytes([0x42; 32]);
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
        // issuer allowlist, tenant, expiry) & authorize bounds.
        let valid_verifier = StubCapabilityVerifier {
            expected_token: b"signed-cap-token".to_vec(),
            claims: VerifiedCasCapabilityClaims {
                issuer_key_id: "iss".to_string(),
                tenant_id: "t".to_string(),
                object_digest: dummy_digest,
                expires_at_unix_secs: 100,
            },
        };
        assert_eq!(
            CasCapabilityScope::verify_token(&valid_verifier, b"", &["iss"]),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_capability_token_length"
            })
        );
        let oversized_token = vec![0xAAu8; MAX_CAS_CAPABILITY_TOKEN_BYTES + 1];
        assert_eq!(
            CasCapabilityScope::verify_token(&valid_verifier, &oversized_token, &["iss"]),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_capability_token_length"
            })
        );
        assert_eq!(
            CasCapabilityScope::verify_token(&valid_verifier, b"tampered", &["iss"]),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_signature"
            })
        );
        assert_eq!(
            CasCapabilityScope::verify_token(&valid_verifier, b"signed-cap-token", &[]),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_admitted_issuers"
            })
        );
        let too_many_issuers = vec!["iss"; MAX_ADMITTED_CAS_ISSUERS + 1];
        assert_eq!(
            CasCapabilityScope::verify_token(
                &valid_verifier,
                b"signed-cap-token",
                &too_many_issuers
            ),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_admitted_issuers"
            })
        );
        assert_eq!(
            CasCapabilityScope::verify_token(&valid_verifier, b"signed-cap-token", &[""]),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_admitted_issuers"
            })
        );
        assert_eq!(
            CasCapabilityScope::verify_token(
                &valid_verifier,
                b"signed-cap-token",
                &[oversized_str.as_str()]
            ),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_admitted_issuers"
            })
        );
        assert_eq!(
            verify_test_cap("unadmitted-iss", "t", dummy_digest, 100, &["iss"]),
            Err(ProtoError::CasCapabilityDenied {
                reason: "issuer_not_admitted"
            })
        );
        assert_eq!(
            verify_test_cap("", "t", dummy_digest, 100, &["iss"]),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_issuer_key_id"
            })
        );
        assert_eq!(
            verify_test_cap(&oversized_str, "t", dummy_digest, 100, &["iss"]),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_issuer_key_id"
            })
        );
        assert_eq!(
            verify_test_cap("iss", "", dummy_digest, 100, &["iss"]),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_tenant_scope"
            })
        );
        assert_eq!(
            verify_test_cap("iss", &oversized_str, dummy_digest, 100, &["iss"]),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_tenant_scope"
            })
        );
        assert_eq!(
            verify_test_cap("iss", "t", dummy_digest, 0, &["iss"]),
            Err(ProtoError::CasCapabilityDenied {
                reason: "capability_expired"
            })
        );
        if let Ok(valid_cap) = verify_test_cap("iss", "t", dummy_digest, 100, &["iss"]) {
            assert_eq!(
                valid_cap.authorize(&[], "t", &dummy_digest, 50),
                Err(ProtoError::CasCapabilityDenied {
                    reason: "invalid_admitted_issuers"
                })
            );
            assert_eq!(
                valid_cap.authorize(&["iss"], "", &dummy_digest, 50),
                Err(ProtoError::CasCapabilityDenied {
                    reason: "invalid_tenant_scope"
                })
            );
            assert_eq!(
                valid_cap.authorize(&["iss"], &oversized_str, &dummy_digest, 50),
                Err(ProtoError::CasCapabilityDenied {
                    reason: "invalid_tenant_scope"
                })
            );
        }

        // CasPeerQuarantine empty, oversized, tracked-peer cap, fail-closed saturation denial,
        // capacity reclamation via release_peer, non-destructive clear_saturation, and clear_all.
        let mut q = CasPeerQuarantine::default();
        assert_eq!(q.tracked_peer_count(), 0);
        assert_eq!(q.quarantined_peer_count(), 0);
        assert_eq!(
            q.record_corruption(""),
            Err(ProtoError::MissingRequiredField { field: "peer_id" })
        );
        assert_eq!(
            q.record_corruption(&oversized_str),
            Err(ProtoError::LimitExceeded { limit: "peer_id" })
        );
        for i in 0..MAX_TRACKED_CAS_PEERS {
            let pid = alloc::format!("peer-{i}");
            assert_eq!(q.record_corruption(&pid), Ok(1));
        }
        assert_eq!(q.tracked_peer_count(), MAX_TRACKED_CAS_PEERS);
        assert_eq!(q.quarantined_peer_count(), MAX_TRACKED_CAS_PEERS);
        assert!(!q.is_saturated());
        assert_eq!(q.check_peer("unseen-peer"), Ok(()));

        // Releasing one peer reclaims capacity before saturation.
        assert_eq!(q.release_peer("peer-0"), Some(1));
        assert_eq!(q.tracked_peer_count(), MAX_TRACKED_CAS_PEERS - 1);
        assert_eq!(q.record_corruption("peer-reclaimed"), Ok(1));
        assert!(!q.is_saturated());

        // Overflow latches saturation denial fail-closed.
        assert_eq!(
            q.record_corruption("peer-overflow"),
            Err(ProtoError::LimitExceeded {
                limit: "max_tracked_cas_peers"
            })
        );
        assert!(q.is_saturated());
        // clear_saturation refuses while still at capacity.
        assert_eq!(
            q.clear_saturation(),
            Err(ProtoError::LimitExceeded {
                limit: "quarantine_ledger_at_capacity"
            })
        );
        assert!(q.is_saturated());
        // Quarantined peer still reports PeerQuarantined; unseen peer fails closed with saturation.
        assert_eq!(
            q.check_peer("peer-1"),
            Err(ProtoError::PeerQuarantined("peer-1".to_string()))
        );
        assert_eq!(
            q.check_peer("unseen-peer"),
            Err(ProtoError::LimitExceeded {
                limit: "quarantine_ledger_saturated"
            })
        );
        // Existing peer can still increment even at capacity.
        assert_eq!(q.record_corruption("peer-1"), Ok(2));
        // release_peer does NOT automatically clear saturation latch.
        assert_eq!(q.release_peer("peer-1"), Some(2));
        assert!(q.is_saturated());
        assert_eq!(
            q.check_peer("peer-1"),
            Err(ProtoError::LimitExceeded {
                limit: "quarantine_ledger_saturated"
            })
        );
        // Once capacity is reclaimed below MAX_TRACKED_CAS_PEERS, clear_saturation restores
        // service for clean peers while preserving all retained quarantines (e.g. peer-2).
        assert_eq!(q.clear_saturation(), Ok(()));
        assert!(!q.is_saturated());
        assert_eq!(q.check_peer("unseen-peer"), Ok(()));
        assert_eq!(q.check_peer("peer-1"), Ok(()));
        assert_eq!(
            q.check_peer("peer-2"),
            Err(ProtoError::PeerQuarantined("peer-2".to_string()))
        );
        assert_eq!(q.violation_count("peer-2"), 1);
        // Operator clear_all recovers cleanly.
        q.clear_all();
        assert!(!q.is_saturated());
        assert_eq!(q.tracked_peer_count(), 0);
        assert_eq!(q.quarantined_peer_count(), 0);
        assert_eq!(q.check_peer("unseen-peer"), Ok(()));
        assert_eq!(q.violation_count("peer-2"), 0);
    }

    #[test]
    fn cas_manifest_and_merkle_node_canonical_json_decode_roundtrip_and_strict_rejections() {
        let d0 = Sha256Digest::from_bytes([0x1a; 32]);
        let d1 = Sha256Digest::from_bytes([0x2b; 32]);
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
        let dummy_digest = match digest_cas_chunk(b"x") {
            Ok(d) => d,
            Err(_) => return,
        };

        // Real full-boundary CasManifest at exact MAX_CAS_MANIFEST_CHUNKS (8_192) validates,
        // serializes within MCJ1_MAX_STRING_BYTES (1 MiB), computes file_digest, and fits in a
        // CanonicalCarrier!
        let max_chunks: Vec<CasChunkEntry> = (0..MAX_CAS_MANIFEST_CHUNKS)
            .map(|i| CasChunkEntry {
                index: i as u32,
                length: CAS_CHUNK_BYTES,
                digest: dummy_digest,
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
            let json_str = core::str::from_utf8(&bytes).unwrap_or("");
            assert!(
                CanonicalCarrier::build_verified(
                    "CasManifest",
                    json_str,
                    DigestAlgorithm::Sha256,
                    "req-max-manifest",
                    &[],
                )
                .is_ok()
            );
        }
        assert!(exact_max_manifest.file_digest().is_ok());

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
            assert!(
                CanonicalCarrier::build_verified(
                    "CasMerkleNode",
                    json_str,
                    DigestAlgorithm::Sha256,
                    "req-max-node",
                    &[],
                )
                .is_ok()
            );
        }

        // Exact MAX_FIELD_STRING_BYTES on CasCapabilityScope issuer, tenant_id, and requested_tenant succeeds.
        let max_str = "t".repeat(MAX_FIELD_STRING_BYTES);
        let max_token = vec![0xBBu8; MAX_CAS_CAPABILITY_TOKEN_BYTES];
        let max_verifier = StubCapabilityVerifier {
            expected_token: max_token.clone(),
            claims: VerifiedCasCapabilityClaims {
                issuer_key_id: max_str.clone(),
                tenant_id: max_str.clone(),
                object_digest: dummy_digest,
                expires_at_unix_secs: 100,
            },
        };
        let max_issuers = [max_str.as_str()];
        let cap = CasCapabilityScope::verify_token(&max_verifier, &max_token, &max_issuers);
        assert!(cap.is_ok());
        if let Ok(c) = cap {
            assert_eq!(
                c.authorize(&max_issuers, &max_str, &dummy_digest, 99),
                Ok(())
            );
        }

        // Exact MAX_ADMITTED_CAS_ISSUERS succeeds.
        let exact_issuers = vec!["iss"; MAX_ADMITTED_CAS_ISSUERS];
        let cap_exact_issuers = verify_test_cap("iss", "t", dummy_digest, 100, &exact_issuers);
        assert!(cap_exact_issuers.is_ok());
        if let Ok(c) = cap_exact_issuers {
            assert_eq!(c.authorize(&exact_issuers, "t", &dummy_digest, 99), Ok(()));
        }

        // Exact MAX_FIELD_STRING_BYTES on CasPeerQuarantine peer_id succeeds.
        let mut q = CasPeerQuarantine::new();
        assert_eq!(q.record_corruption(&max_str), Ok(1));
    }

    #[test]
    fn verified_merkle_tree_composition_traversal_and_rejections() -> Result<(), ProtoError> {
        let c0 = digest_cas_chunk(b"slice-0")?;
        let c1 = digest_cas_chunk(b"slice-1")?;
        let c2 = digest_cas_chunk(b"slice-2")?;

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

        let md0 = m0.file_digest()?;
        let md1 = m1.file_digest()?;
        let md2 = m2.file_digest()?;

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
        let v_l3 = l3_root.clone().verify_into(&l3_root_digest)?;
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

        let wrong_digest = Sha256Digest::from_bytes([0x99; 32]);
        assert_eq!(
            l2_root.clone().verify_into(&wrong_digest),
            Err(ProtoError::CasIntegrityFailure {
                reason: "merkle_node_digest_mismatch"
            })
        );

        let v_root = l2_root.clone().verify_into(&l2_root_digest)?;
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

        // Full composed tree traversal derives exact total byte length (7 + 7 + 7 = 21).
        // Total visits = 1 (root) + 2 (L1 nodes) + 3 (manifests) = 6.
        let mut nodes = BTreeMap::new();
        nodes.insert(l1_a_digest, l1_a);
        nodes.insert(l1_b_digest, l1_b);
        let mut manifests = BTreeMap::new();
        manifests.insert(md0, m0);
        manifests.insert(md1, m1);
        manifests.insert(md2, m2);

        let load_node_calls = core::cell::Cell::new(0usize);
        let mut load_node = |d: &Sha256Digest| {
            load_node_calls.set(load_node_calls.get() + 1);
            nodes
                .get(d)
                .cloned()
                .ok_or(ProtoError::CasIntegrityFailure {
                    reason: "missing_merkle_node",
                })
        };
        let mut load_manifest = |d: &Sha256Digest| {
            manifests
                .get(d)
                .cloned()
                .ok_or(ProtoError::CasIntegrityFailure {
                    reason: "missing_manifest",
                })
        };

        assert_eq!(
            v_root.verify_composed_tree_total_bytes(6, &mut load_node, &mut load_manifest),
            Ok(21)
        );
        assert_eq!(load_node_calls.get(), 2);

        // Visit budget exact boundaries: 0 and 1 stop before loading any interior node;
        // budget 5 loads both L1 nodes (visit 2 and visit 5) and stops before the 3rd leaf (visit 6).
        load_node_calls.set(0);
        assert_eq!(
            v_root.verify_composed_tree_total_bytes(0, &mut load_node, &mut load_manifest),
            Err(ProtoError::LimitExceeded {
                limit: "max_merkle_traversal_visits"
            })
        );
        assert_eq!(load_node_calls.get(), 0);

        load_node_calls.set(0);
        assert_eq!(
            v_root.verify_composed_tree_total_bytes(1, &mut load_node, &mut load_manifest),
            Err(ProtoError::LimitExceeded {
                limit: "max_merkle_traversal_visits"
            })
        );
        assert_eq!(load_node_calls.get(), 0);

        load_node_calls.set(0);
        assert_eq!(
            v_root.verify_composed_tree_total_bytes(5, &mut load_node, &mut load_manifest),
            Err(ProtoError::LimitExceeded {
                limit: "max_merkle_traversal_visits"
            })
        );
        assert_eq!(load_node_calls.get(), 2);

        // Verify level-1 direct composed traversal with 2 x 8 GiB manifests = 16 GiB cleanly.
        let big_chunks: Vec<CasChunkEntry> = (0..MAX_CAS_MANIFEST_CHUNKS)
            .map(|i| CasChunkEntry {
                index: i as u32,
                digest: c0,
                length: CAS_CHUNK_BYTES,
            })
            .collect();
        let big_manifest = CasManifest {
            total_bytes: (MAX_CAS_MANIFEST_CHUNKS as u64) * u64::from(CAS_CHUNK_BYTES),
            chunk_size: CAS_CHUNK_BYTES,
            chunks: big_chunks,
        };
        let big_md = big_manifest.file_digest()?;
        let big_l1 = CasMerkleNode {
            level: 1,
            children: vec![big_md, big_md],
        };
        let big_l1_digest = big_l1.node_digest()?;
        let v_big_l1 = big_l1.verify_into(&big_l1_digest)?;
        let mut no_nodes = |_: &Sha256Digest| {
            Err(ProtoError::CasIntegrityFailure {
                reason: "unexpected_node_load",
            })
        };
        let mut load_big_manifest = |d: &Sha256Digest| {
            if *d == big_md {
                Ok(big_manifest.clone())
            } else {
                Err(ProtoError::CasIntegrityFailure {
                    reason: "missing_manifest",
                })
            }
        };
        assert_eq!(
            v_big_l1.verify_composed_tree_total_bytes(3, &mut no_nodes, &mut load_big_manifest),
            Ok(2 * (MAX_CAS_MANIFEST_CHUNKS as u64) * u64::from(CAS_CHUNK_BYTES))
        );

        // CasCapabilityScope::authorize_peer enforces validated transport-authenticated identity.
        let admitted = ["issuer-1"];
        let cap = verify_test_cap("issuer-1", "tenant-a", l2_root_digest, 500, &admitted)?;
        let valid_peer = AuthenticatedPeerIdentity {
            tenant_id: "tenant-a".to_string(),
            agent_id: "agent-1".to_string(),
        };
        assert_eq!(
            cap.authorize_peer(&admitted, &valid_peer, &l2_root_digest, 499),
            Ok(())
        );
        let wrong_tenant_peer = AuthenticatedPeerIdentity {
            tenant_id: "tenant-b".to_string(),
            agent_id: "agent-1".to_string(),
        };
        assert_eq!(
            cap.authorize_peer(&admitted, &wrong_tenant_peer, &l2_root_digest, 499),
            Err(ProtoError::CasCapabilityDenied {
                reason: "scope_mismatch"
            })
        );
        let invalid_peer = AuthenticatedPeerIdentity {
            tenant_id: "tenant-a".to_string(),
            agent_id: String::new(),
        };
        assert_eq!(
            cap.authorize_peer(&admitted, &invalid_peer, &l2_root_digest, 499),
            Err(ProtoError::MissingRequiredField { field: "agent_id" })
        );
        Ok(())
    }
}

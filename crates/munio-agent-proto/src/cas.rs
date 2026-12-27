//! Content-addressed storage (CAS) domain-separated SHA-256 digests, fixed 1 MiB chunk manifest
//! validation, Merkle nodes, tenant-scoped capability verification, and corrupt-peer quarantine.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use munio_contracts::digest::Sha256Digest;
use munio_contracts::mcj1::{JsonValue, MCJ1_MAX_SAFE_INT};
use munio_crypto::digest::try_sha256;

use crate::error::ProtoError;
use crate::limits::{CAS_CHUNK_BYTES, MAX_FIELD_STRING_BYTES};
use crate::wire::ct_eq_bytes;

/// Domain-separation prefix for CAS chunk digests:
/// `SHA-256("munio/cas/chunk/1" || u64_be(len) || chunk_bytes)`.
pub const CAS_CHUNK_DOMAIN: &[u8] = b"munio/cas/chunk/1";

/// Domain-separation prefix for CAS file-manifest digests:
/// `SHA-256("munio/cas/file/1" || mcj1(manifest))`.
pub const CAS_FILE_DOMAIN: &[u8] = b"munio/cas/file/1";

/// Domain-separation prefix for CAS Merkle interior-node digests:
/// `SHA-256("munio/cas/node/1" || mcj1(node))`.
pub const CAS_NODE_DOMAIN: &[u8] = b"munio/cas/node/1";

/// Maximum chunk entries permitted in a single [`CasManifest`] (`1 TiB` at 1 MiB chunks).
pub const MAX_CAS_MANIFEST_CHUNKS: usize = 1_048_576;

/// Maximum child digests permitted in a single [`CasMerkleNode`].
pub const MAX_MERKLE_NODE_CHILDREN: usize = 1024;

/// Maximum peer entries tracked simultaneously by [`CasPeerQuarantine`].
pub const MAX_TRACKED_CAS_PEERS: usize = 4096;

/// Compute SHA-256 over a pre-framed CAS input buffer, failing closed on length overflow.
fn hash_cas_input(input: &[u8], limit: &'static str) -> Result<Sha256Digest, ProtoError> {
    try_sha256(input).map_err(|_| ProtoError::LimitExceeded { limit })
}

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

/// Compute the domain-separated SHA-256 digest of a non-empty CAS chunk (`1..=1 MiB`):
/// `SHA-256("munio/cas/chunk/1" || u64_be(chunk_bytes.len()) || chunk_bytes)`.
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
    let mut input = Vec::with_capacity(CAS_CHUNK_DOMAIN.len() + 8 + chunk_bytes.len());
    input.extend_from_slice(CAS_CHUNK_DOMAIN);
    input.extend_from_slice(&(chunk_bytes.len() as u64).to_be_bytes());
    input.extend_from_slice(chunk_bytes);
    hash_cas_input(&input, "cas_chunk_digest_input")
}

/// Compute the domain-separated SHA-256 digest of canonical MCJ-1 CAS file manifest bytes:
/// `SHA-256("munio/cas/file/1" || canonical_manifest_bytes)`.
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
    let mut input = Vec::with_capacity(CAS_FILE_DOMAIN.len() + canonical_manifest_bytes.len());
    input.extend_from_slice(CAS_FILE_DOMAIN);
    input.extend_from_slice(canonical_manifest_bytes);
    hash_cas_input(&input, "cas_file_digest_input")
}

/// Compute the domain-separated SHA-256 digest of canonical MCJ-1 CAS Merkle node bytes:
/// `SHA-256("munio/cas/node/1" || canonical_node_bytes)`.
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
    let mut input = Vec::with_capacity(CAS_NODE_DOMAIN.len() + canonical_node_bytes.len());
    input.extend_from_slice(CAS_NODE_DOMAIN);
    input.extend_from_slice(canonical_node_bytes);
    hash_cas_input(&input, "cas_node_digest_input")
}

/// Single chunk descriptor inside a [`CasManifest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CasChunkEntry {
    /// Zero-based contiguous chunk index.
    pub index: u32,
    /// Domain-separated SHA-256 digest of the chunk (`munio/cas/chunk/1`).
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

    /// Compute the domain-separated file manifest digest (`munio/cas/file/1`).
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
}

/// Interior Merkle tree node hashing an ordered list of child digests under `munio/cas/node/1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasMerkleNode {
    /// Non-zero tree level above chunk leaves (`>= 1`).
    pub level: u16,
    /// Non-empty ordered child digests (`1..=MAX_MERKLE_NODE_CHILDREN`).
    pub children: Vec<Sha256Digest>,
}

impl CasMerkleNode {
    /// Validate Merkle node level and bounded fanout.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::CasLayoutViolation`] if `level == 0`, `children` is empty, or
    /// `children.len() > MAX_MERKLE_NODE_CHILDREN`.
    pub fn validate(&self) -> Result<(), ProtoError> {
        if self.level == 0 {
            return Err(ProtoError::CasLayoutViolation {
                reason: "merkle_node_level_zero",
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

    /// Compute the domain-separated Merkle node digest (`munio/cas/node/1`).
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
    /// Verify `self` against an already-authenticated [`CasManifest`], checking manifest digest,
    /// chunk index, exact declared byte length, and constant-time domain-separated chunk digest.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::CasIntegrityFailure`] or [`ProtoError::CasLayoutViolation`] on any
    /// mismatch.
    pub fn verify_against_manifest(
        &self,
        manifest: &CasManifest,
    ) -> Result<Sha256Digest, ProtoError> {
        manifest.verify_against_file_digest(&self.manifest_digest)?;
        let Some(entry) = manifest.chunks.get(self.chunk_index as usize) else {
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

/// Tenant-scoped, time-bounded CAS read capability preventing cross-tenant existence oracles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasCapabilityScope {
    /// Authorized tenant identifier.
    pub tenant_id: String,
    /// Authorized CAS object (file manifest or chunk) digest.
    pub object_digest: Sha256Digest,
    /// Exclusive expiry timestamp in Unix seconds (`now < expires_at_unix_secs`).
    pub expires_at_unix_secs: u64,
}

impl CasCapabilityScope {
    /// Authorize a read of `requested_object` by `requested_tenant` at `now_unix_secs`.
    ///
    /// Both tenant mismatch and object-digest mismatch return the same opaque
    /// `CasCapabilityDenied { reason: "scope_mismatch" }` so peers cannot probe cross-tenant
    /// object existence.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::CasCapabilityDenied`] if the capability is malformed, expired, or
    /// does not authorize `(requested_tenant, requested_object)`.
    pub fn authorize(
        &self,
        requested_tenant: &str,
        requested_object: &Sha256Digest,
        now_unix_secs: u64,
    ) -> Result<(), ProtoError> {
        if self.tenant_id.is_empty()
            || self.tenant_id.len() > MAX_FIELD_STRING_BYTES
            || requested_tenant.is_empty()
            || requested_tenant.len() > MAX_FIELD_STRING_BYTES
        {
            return Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_tenant_scope",
            });
        }
        if self.expires_at_unix_secs == 0 || now_unix_secs >= self.expires_at_unix_secs {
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
}

/// Fail-closed quarantine ledger for CAS peers that serve cryptographically corrupt chunks or
/// manifests.
///
/// Any verified cryptographic integrity mismatch immediately quarantines the offending peer and
/// records its violation count, capped at [`MAX_TRACKED_CAS_PEERS`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CasPeerQuarantine {
    quarantined: BTreeSet<String>,
    violation_counts: BTreeMap<String, u32>,
}

impl CasPeerQuarantine {
    /// Construct an empty quarantine ledger.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            quarantined: BTreeSet::new(),
            violation_counts: BTreeMap::new(),
        }
    }

    /// Record a cryptographic corruption event from `peer_id` and immediately quarantine the peer.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::MissingRequiredField`] for an empty peer ID or
    /// [`ProtoError::LimitExceeded`] if tracking a new peer would exceed
    /// [`MAX_TRACKED_CAS_PEERS`].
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

    /// Reject requests to a quarantined peer.
    ///
    /// # Errors
    ///
    /// Returns [`ProtoError::PeerQuarantined`] if `peer_id` is currently quarantined.
    pub fn check_peer(&self, peer_id: &str) -> Result<(), ProtoError> {
        if self.quarantined.contains(peer_id) {
            return Err(ProtoError::PeerQuarantined(peer_id.to_string()));
        }
        Ok(())
    }

    /// Release a previously quarantined peer after operator/health remediation.
    pub fn release_peer(&mut self, peer_id: &str) -> bool {
        self.quarantined.remove(peer_id)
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

    use super::*;

    #[test]
    fn cas_domain_separation_is_strict_and_matches_spec() {
        let chunk = b"hello cas chunk";
        let d_chunk = digest_cas_chunk(chunk);
        assert!(d_chunk.is_ok());

        // Compare directly against raw SHA-256("munio/cas/chunk/1" || u64_be(len) || chunk).
        let mut expected_preimage = Vec::new();
        expected_preimage.extend_from_slice(b"munio/cas/chunk/1");
        expected_preimage.extend_from_slice(&(chunk.len() as u64).to_be_bytes());
        expected_preimage.extend_from_slice(chunk);
        assert_eq!(d_chunk.ok(), try_sha256(&expected_preimage).ok());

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

        // Domain separation between file and node digests over identical bytes.
        let payload = br#"{"x":1}"#;
        let d_file = digest_cas_file_manifest(payload);
        let d_node = digest_cas_merkle_node(payload);
        assert!(d_file.is_ok());
        assert!(d_node.is_ok());
        assert_ne!(d_file, d_node);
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

                // Valid chunk verification.
                let payload = CasChunkPayload {
                    manifest_digest: fd,
                    chunk_index: 1,
                    data: chunk1_data.clone(),
                };
                assert_eq!(payload.verify_against_manifest(&manifest), Ok(d1));

                // Tampered chunk byte rejected.
                let mut tampered = payload.clone();
                tampered.data[0] ^= 0x01;
                assert_eq!(
                    tampered.verify_against_manifest(&manifest),
                    Err(ProtoError::CasIntegrityFailure {
                        reason: "chunk_digest_mismatch"
                    })
                );

                // Wrong chunk length rejected.
                let mut short = payload.clone();
                short.data.pop();
                assert_eq!(
                    short.verify_against_manifest(&manifest),
                    Err(ProtoError::CasIntegrityFailure {
                        reason: "chunk_length_mismatch"
                    })
                );

                // Out-of-range chunk index rejected.
                let mut oob = payload;
                oob.chunk_index = 2;
                assert_eq!(
                    oob.verify_against_manifest(&manifest),
                    Err(ProtoError::CasLayoutViolation {
                        reason: "chunk_index_out_of_range"
                    })
                );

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

                // Capability scope: valid, expired, cross-tenant, wrong-object (uniform error).
                let cap = CasCapabilityScope {
                    tenant_id: "tenant-a".to_string(),
                    object_digest: fd,
                    expires_at_unix_secs: 1_800_000_000,
                };
                assert_eq!(cap.authorize("tenant-a", &fd, 1_799_999_999), Ok(()));
                assert_eq!(
                    cap.authorize("tenant-a", &fd, 1_800_000_000),
                    Err(ProtoError::CasCapabilityDenied {
                        reason: "capability_expired"
                    })
                );
                assert_eq!(
                    cap.authorize("tenant-b", &fd, 1_799_999_999),
                    Err(ProtoError::CasCapabilityDenied {
                        reason: "scope_mismatch"
                    })
                );
                assert_eq!(
                    cap.authorize("tenant-a", &wrong_fd, 1_799_999_999),
                    Err(ProtoError::CasCapabilityDenied {
                        reason: "scope_mismatch"
                    })
                );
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
        assert_eq!(q.check_peer("peer-1"), Ok(()));
        assert_eq!(q.record_corruption("peer-1"), Ok(1));
        assert_eq!(q.violation_count("peer-1"), 1);
        assert_eq!(
            q.check_peer("peer-1"),
            Err(ProtoError::PeerQuarantined("peer-1".to_string()))
        );
        assert_eq!(q.record_corruption("peer-1"), Ok(2));
        assert!(q.release_peer("peer-1"));
        assert!(!q.release_peer("peer-1"));
        assert_eq!(q.check_peer("peer-1"), Ok(()));
        assert_eq!(q.violation_count("peer-1"), 2);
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

        // CasCapabilityScope invalid tenant scope & zero expiry.
        let bad_cap_empty = CasCapabilityScope {
            tenant_id: String::new(),
            object_digest: dummy_digest,
            expires_at_unix_secs: 100,
        };
        assert_eq!(
            bad_cap_empty.authorize("t", &dummy_digest, 50),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_tenant_scope"
            })
        );
        let bad_cap_over = CasCapabilityScope {
            tenant_id: oversized_str.clone(),
            object_digest: dummy_digest,
            expires_at_unix_secs: 100,
        };
        assert_eq!(
            bad_cap_over.authorize("t", &dummy_digest, 50),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_tenant_scope"
            })
        );
        let valid_cap = CasCapabilityScope {
            tenant_id: "t".to_string(),
            object_digest: dummy_digest,
            expires_at_unix_secs: 100,
        };
        assert_eq!(
            valid_cap.authorize("", &dummy_digest, 50),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_tenant_scope"
            })
        );
        assert_eq!(
            valid_cap.authorize(&oversized_str, &dummy_digest, 50),
            Err(ProtoError::CasCapabilityDenied {
                reason: "invalid_tenant_scope"
            })
        );
        let zero_exp_cap = CasCapabilityScope {
            tenant_id: "t".to_string(),
            object_digest: dummy_digest,
            expires_at_unix_secs: 0,
        };
        assert_eq!(
            zero_exp_cap.authorize("t", &dummy_digest, 0),
            Err(ProtoError::CasCapabilityDenied {
                reason: "capability_expired"
            })
        );

        // CasPeerQuarantine empty, oversized, and tracked-peer cap.
        let mut q = CasPeerQuarantine::default();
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
        assert_eq!(
            q.record_corruption("peer-overflow"),
            Err(ProtoError::LimitExceeded {
                limit: "max_tracked_cas_peers"
            })
        );
        // Existing peer can still increment even at capacity.
        assert_eq!(q.record_corruption("peer-0"), Ok(2));
    }

    #[test]
    fn cas_exact_upper_boundaries_succeed() {
        let dummy_digest = match digest_cas_chunk(b"x") {
            Ok(d) => d,
            Err(_) => return,
        };

        // Exact MAX_CAS_MANIFEST_CHUNKS is NOT rejected as too_many_chunks.
        let exact_max_chunks = CasManifest {
            chunk_size: CAS_CHUNK_BYTES,
            total_bytes: 0,
            chunks: alloc::vec![
                CasChunkEntry {
                    index: 1,
                    length: 1,
                    digest: dummy_digest,
                };
                MAX_CAS_MANIFEST_CHUNKS
            ],
        };
        assert_eq!(
            exact_max_chunks.validate(),
            Err(ProtoError::CasLayoutViolation {
                reason: "non_contiguous_chunk_index"
            })
        );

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

        // Exact MAX_MERKLE_NODE_CHILDREN succeeds.
        let full_node = CasMerkleNode {
            level: 1,
            children: alloc::vec![dummy_digest; MAX_MERKLE_NODE_CHILDREN],
        };
        assert_eq!(full_node.validate(), Ok(()));

        // Exact MAX_FIELD_STRING_BYTES on CasCapabilityScope tenant_id and requested_tenant succeeds.
        let max_str = "t".repeat(MAX_FIELD_STRING_BYTES);
        let cap = CasCapabilityScope {
            tenant_id: max_str.clone(),
            object_digest: dummy_digest,
            expires_at_unix_secs: 100,
        };
        assert_eq!(cap.authorize(&max_str, &dummy_digest, 99), Ok(()));

        // Exact MAX_FIELD_STRING_BYTES on CasPeerQuarantine peer_id succeeds.
        let mut q = CasPeerQuarantine::new();
        assert_eq!(q.record_corruption(&max_str), Ok(1));
    }
}

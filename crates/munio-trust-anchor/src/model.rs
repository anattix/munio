//! Domain records, freshness challenge nonces, signed anchor responses, and self-mode posture
//! descriptors for the independent freshness-anchor protocol.

use core::fmt;

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::TenantId;
use munio_contracts::ports::FloorCheckpoint;
use munio_crypto::digest::try_sha512_parts;
use munio_crypto::verify::CoSignatureEnvelope;
use munio_kernel::trust::{FloorVector, PendingAdvance};

use crate::codec::{decode_hex_fixed, encode_checkpoint_subject, encode_hex};
use crate::error::TrustAnchorError;

/// Domain-separation tag for computing canonical anchored checkpoint SHA-512 digests.
pub const DOMAIN_ANCHOR_CHECKPOINT_DIGEST_SHA512: &[u8] =
    b"munio:trust-anchor:checkpoint-digest:sha512:v1\0";

/// Normative limitation identifier surfaced whenever self-mode operates with a co-located anchor
/// fallback rather than a separated-principal freshness anchor.
pub const SELF_ANCHOR_LIMITATION_ID: &str = "LIM-SELF-ANCHOR";

/// Canonical `prev_checkpoint_digest` required on the genesis checkpoint (`sequence == 1`).
pub const GENESIS_PREV_DIGEST: Sha512Digest = Sha512Digest::from_bytes([0u8; 64]);

/// 32-byte fresh-head challenge nonce binding an anchor head read to one request.
///
/// The all-zero nonce is rejected so uninitialized buffers cannot accidentally satisfy freshness
/// checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AnchorNonce([u8; 32]);

impl AnchorNonce {
    /// Construct a fresh-head challenge nonce from raw 32-byte entropy.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] if all 32 bytes are zero.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, TrustAnchorError> {
        if bytes.iter().all(|&b| b == 0) {
            return Err(TrustAnchorError::InvalidInput(
                "anchor nonce must not be all-zero",
            ));
        }
        Ok(Self(bytes))
    }

    /// Borrow the raw 32-byte nonce value.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encode the nonce as a 64-character lowercase hexadecimal string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }

    /// Parse a strict 64-character lowercase hexadecimal nonce string.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] if `hex` is not 64 lowercase hex characters or
    /// decodes to the all-zero nonce.
    pub fn from_hex(hex: &str) -> Result<Self, TrustAnchorError> {
        let bytes = decode_hex_fixed::<32>(hex)?;
        Self::from_bytes(bytes)
    }
}

impl fmt::Display for AnchorNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// 32-byte opaque identity binding an anchor root directory to its paired out-of-domain
/// high-water mark store.
///
/// The all-zero identifier is rejected so uninitialized buffers cannot silently satisfy pairing
/// validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HighWaterStoreId([u8; 32]);

impl HighWaterStoreId {
    /// Construct a store identifier from raw 32-byte entropy.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] if all 32 bytes are zero.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, TrustAnchorError> {
        if bytes.iter().all(|&b| b == 0) {
            return Err(TrustAnchorError::InvalidInput(
                "high-water store id must not be all-zero",
            ));
        }
        Ok(Self(bytes))
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) const fn from_test_seed(seed: u64) -> Self {
        let b = seed.to_le_bytes();
        Self([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xA5,
        ])
    }

    /// Generate a fresh random 32-byte store identifier from the operating system CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::Io`] if OS entropy generation fails or yields an all-zero
    /// buffer.
    pub fn generate_random() -> Result<Self, TrustAnchorError> {
        let mut bytes = [0u8; 32];
        let fill_result = getrandom::fill(&mut bytes).map(|()| bytes);
        Self::from_entropy_result(fill_result)
    }

    fn from_entropy_result<E: fmt::Display>(
        fill_result: Result<[u8; 32], E>,
    ) -> Result<Self, TrustAnchorError> {
        let bytes = fill_result.map_err(|err| {
            TrustAnchorError::Io(format!(
                "os entropy generation for high-water store id: {err}"
            ))
        })?;
        Self::from_bytes(bytes).map_err(|_| {
            TrustAnchorError::Io(String::from(
                "os entropy returned all-zero high-water store id",
            ))
        })
    }

    /// Borrow the raw 32-byte store identifier.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encode the store identifier as a 64-character lowercase hexadecimal string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }

    /// Parse a strict 64-character lowercase hexadecimal store identifier string.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] if `hex` is not 64 lowercase hex characters or
    /// decodes to the all-zero identifier.
    pub fn from_hex(hex: &str) -> Result<Self, TrustAnchorError> {
        let bytes = decode_hex_fixed::<32>(hex)?;
        Self::from_bytes(bytes)
    }
}

impl fmt::Display for HighWaterStoreId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// Single-use, non-cloneable fresh-head challenge issued by
/// [`crate::client::AnchorChallengeIssuer`].
///
/// Because `IssuedAnchorChallenge` keeps its fields private, exposes no public constructor, and
/// implements neither [`Copy`] nor [`Clone`], callers cannot fabricate a challenge from a raw
/// [`AnchorNonce`] or reuse one challenge across multiple freshness verifications.
///
/// ```compile_fail
/// use munio_contracts::ids::TenantId;
/// use munio_trust_anchor::{AnchorNonce, IssuedAnchorChallenge};
///
/// let tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab").ok();
/// let nonce = AnchorNonce::from_bytes([0x11; 32]).ok();
/// if let (Some(tenant_id), Some(nonce)) = (tenant, nonce) {
///     // Private fields prevent constructing an unissued challenge outside AnchorChallengeIssuer.
///     let _forged = IssuedAnchorChallenge { tenant_id, nonce };
/// }
/// ```
///
/// ```compile_fail
/// use munio_contracts::ids::TenantId;
/// use munio_trust_anchor::AnchorChallengeIssuer;
///
/// let mut issuer = AnchorChallengeIssuer::with_os_rng();
/// if let Ok(tenant) = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab") {
///     if let Ok(challenge) = issuer.issue(tenant) {
///         // Single-use challenges cannot be cloned for reuse.
///         let _dup = challenge.clone();
///     }
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct IssuedAnchorChallenge {
    tenant_id: TenantId,
    nonce: AnchorNonce,
}

impl IssuedAnchorChallenge {
    #[must_use]
    pub(crate) const fn new_issued(tenant_id: TenantId, nonce: AnchorNonce) -> Self {
        Self { tenant_id, nonce }
    }

    /// Return the owning tenant identifier bound to this issued freshness challenge.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Return the unique 32-byte freshness nonce to transmit to the anchor transport.
    #[must_use]
    pub const fn nonce(&self) -> AnchorNonce {
        self.nonce
    }
}

/// Logical coordinate identifying one checkpoint slot in a tenant's monotonic anchor chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointCoordinate {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Stable trust-root identifier index.
    pub trust_root_id: u64,
    /// Stable role identifier index.
    pub role_id: u64,
    /// Strictly monotonic checkpoint sequence number (`>= 1`, `< u64::MAX`).
    pub sequence: u64,
}

/// Canonical trust-floor checkpoint payload anchored in the independent append-only log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchoredFloorRecord {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Stable trust-root identifier index.
    pub trust_root_id: u64,
    /// Stable role identifier index.
    pub role_id: u64,
    /// Strictly monotonic checkpoint sequence number (`>= 1`, `< u64::MAX`).
    pub sequence: u64,
    /// Four-component monotonic floor vector committed at `sequence`.
    pub floors: FloorVector,
    /// Monotonic signing key-set epoch active at `sequence`.
    pub key_set_epoch: u64,
    /// Canonical SHA-512 digest binding the local trust state at `sequence`.
    pub state_digest: Sha512Digest,
    /// Canonical SHA-512 checkpoint digest of `sequence - 1` (or [`GENESIS_PREV_DIGEST`] when
    /// `sequence == 1`).
    pub prev_checkpoint_digest: Sha512Digest,
}

impl AnchoredFloorRecord {
    /// Extract the logical [`CheckpointCoordinate`] for this record.
    #[must_use]
    pub fn coordinate(&self) -> CheckpointCoordinate {
        CheckpointCoordinate {
            tenant_id: self.tenant_id.clone(),
            trust_root_id: self.trust_root_id,
            role_id: self.role_id,
            sequence: self.sequence,
        }
    }

    /// Encode this checkpoint record into its canonical signing subject bytes.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] if structural bounds are violated.
    pub fn canonical_subject_bytes(&self) -> Result<Vec<u8>, TrustAnchorError> {
        encode_checkpoint_subject(self)
    }

    /// Compute the domain-separated SHA-512 checkpoint digest over the canonical record encoding.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] if encoding fails or hashing exceeds digest
    /// bounds.
    pub fn checkpoint_digest(&self) -> Result<Sha512Digest, TrustAnchorError> {
        let canonical = self.canonical_subject_bytes()?;
        try_sha512_parts(&[DOMAIN_ANCHOR_CHECKPOINT_DIGEST_SHA512, &canonical])
            .map_err(|_| TrustAnchorError::InvalidInput("checkpoint digest computation failed"))
    }

    /// Project this record into the compact [`FloorCheckpoint`] contract type.
    #[must_use]
    pub fn to_floor_checkpoint(&self) -> FloorCheckpoint {
        FloorCheckpoint {
            tenant_id: self.tenant_id.clone(),
            epoch: self.sequence,
            state_digest: self.state_digest,
        }
    }

    /// Project this record into a [`PendingAdvance`] intent bound to its computed checkpoint
    /// digest.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] if [`Self::checkpoint_digest`] fails.
    pub fn to_pending_advance(&self) -> Result<PendingAdvance, TrustAnchorError> {
        Ok(PendingAdvance {
            tenant_id: self.tenant_id.clone(),
            trust_root_id: self.trust_root_id,
            role_id: self.role_id,
            sequence: self.sequence,
            checkpoint_digest: self.checkpoint_digest()?,
        })
    }
}

/// Persisted and co-signed anchor log entry for one monotonic checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCheckpointEntry {
    /// Canonical checkpoint record committed at `record.sequence`.
    pub record: AnchoredFloorRecord,
    /// Domain-separated SHA-512 digest of `record`.
    pub checkpoint_digest: Sha512Digest,
    /// Composite co-signature envelope over `record.canonical_subject_bytes()`.
    pub envelope: CoSignatureEnvelope,
}

/// Signed anchor acknowledgement returned after durable append of a checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedAnchorAck {
    /// Logical coordinate acknowledged by the anchor.
    pub coordinate: CheckpointCoordinate,
    /// Domain-separated SHA-512 checkpoint digest acknowledged by the anchor.
    pub checkpoint_digest: Sha512Digest,
    /// Composite co-signature envelope binding `coordinate` and `checkpoint_digest`.
    pub envelope: CoSignatureEnvelope,
}

/// Nonce-bound fresh head payload returned by the independent anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorHeadPayload {
    /// Tenant has no committed checkpoints yet in the independent anchor.
    Empty {
        /// Owning tenant identifier.
        tenant_id: TenantId,
        /// Caller's fresh challenge nonce.
        nonce: AnchorNonce,
    },
    /// Tenant has at least one committed checkpoint in the independent anchor.
    Anchored {
        /// Owning tenant identifier.
        tenant_id: TenantId,
        /// Caller's fresh challenge nonce.
        nonce: AnchorNonce,
        /// Stable trust-root identifier index committed at `latest_sequence`.
        trust_root_id: u64,
        /// Stable role identifier index committed at `latest_sequence`.
        role_id: u64,
        /// Latest committed sequence number.
        latest_sequence: u64,
        /// Canonical SHA-512 checkpoint digest at `latest_sequence`.
        latest_checkpoint_digest: Sha512Digest,
        /// Latest committed four-component floor vector.
        latest_floors: FloorVector,
        /// Monotonic signing key-set epoch committed at `latest_sequence`.
        latest_key_set_epoch: u64,
        /// Latest committed trust-state digest.
        latest_state_digest: Sha512Digest,
    },
}

impl AnchorHeadPayload {
    /// Return the owning tenant identifier bound in this head payload.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        match self {
            Self::Empty { tenant_id, .. } | Self::Anchored { tenant_id, .. } => tenant_id,
        }
    }

    /// Return the freshness challenge nonce bound in this head payload.
    #[must_use]
    pub const fn nonce(&self) -> AnchorNonce {
        match self {
            Self::Empty { nonce, .. } | Self::Anchored { nonce, .. } => *nonce,
        }
    }

    /// Project an anchored head into the compact [`FloorCheckpoint`] contract type.
    #[must_use]
    pub fn to_floor_checkpoint(&self) -> Option<FloorCheckpoint> {
        match self {
            Self::Empty { .. } => None,
            Self::Anchored {
                tenant_id,
                latest_sequence,
                latest_state_digest,
                ..
            } => Some(FloorCheckpoint {
                tenant_id: tenant_id.clone(),
                epoch: *latest_sequence,
                state_digest: *latest_state_digest,
            }),
        }
    }
}

/// Signed nonce-bound fresh head response returned by the independent anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedFreshHead {
    /// Fresh head payload claimed by the response.
    pub payload: AnchorHeadPayload,
    /// Composite co-signature envelope over the canonical encoding of `payload`.
    pub envelope: CoSignatureEnvelope,
}

/// Authenticated chain-preserving rollover header payload attesting the retired prefix of a
/// compacted tenant anchor log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RolloverMarkerPayload {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Stable trust-root identifier index committed at `first_retained_sequence - 1`.
    pub retired_head_trust_root_id: u64,
    /// Stable role identifier index committed at `first_retained_sequence - 1`.
    pub retired_head_role_id: u64,
    /// Sequence number of the first checkpoint entry retained immediately after this rollover
    /// header (`>= 2`).
    pub first_retained_sequence: u64,
    /// Canonical SHA-512 checkpoint digest of the retired entry immediately preceding
    /// `first_retained_sequence` (must equal the first retained entry's `prev_checkpoint_digest`).
    pub retired_head_digest: Sha512Digest,
    /// Four-component monotonic floor vector committed at `first_retained_sequence - 1`.
    pub retired_head_floors: FloorVector,
    /// Monotonic signing key-set epoch committed at `first_retained_sequence - 1`.
    pub retired_head_key_set_epoch: u64,
}

/// Persisted and co-signed rollover marker line anchoring the start of a compacted tenant log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRolloverMarker {
    /// Rollover boundary payload binding the retired prefix to the first retained entry.
    pub payload: RolloverMarkerPayload,
    /// Composite co-signature envelope over the canonical encoding of `payload`.
    pub envelope: CoSignatureEnvelope,
}

/// Explicit self-mode freshness-anchor operational posture.
///
/// Self-mode may operate with an external separated-principal anchor or with an explicit
/// co-located fallback that must surface [`SELF_ANCHOR_LIMITATION_ID`] (`LIM-SELF-ANCHOR`) in
/// inspection and verification output rather than silently claiming independent rollback defense.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelfAnchorPosture {
    /// Anchor runs under a separate principal outside the local backup rollback domain.
    SeparatedPrincipal,
    /// Anchor is co-located with the local self-mode store; rollback defense is explicitly bounded.
    CoLocatedFallback {
        /// Normative limitation identifier (`LIM-SELF-ANCHOR`).
        limitation_id: &'static str,
    },
}

impl SelfAnchorPosture {
    /// Construct the canonical co-located fallback posture tagged with
    /// [`SELF_ANCHOR_LIMITATION_ID`].
    #[must_use]
    pub const fn co_located_fallback() -> Self {
        Self::CoLocatedFallback {
            limitation_id: SELF_ANCHOR_LIMITATION_ID,
        }
    }

    /// Return the normative limitation identifier when operating in co-located fallback mode.
    #[must_use]
    pub const fn limitation_id(self) -> Option<&'static str> {
        match self {
            Self::SeparatedPrincipal => None,
            Self::CoLocatedFallback { limitation_id } => Some(limitation_id),
        }
    }

    /// Return `true` iff the anchor is separated from the local backup rollback domain.
    #[must_use]
    pub const fn is_independent(self) -> bool {
        matches!(self, Self::SeparatedPrincipal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_tenant() -> Result<TenantId, TrustAnchorError> {
        TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")
            .map_err(|_| TrustAnchorError::InvalidInput("sample tenant"))
    }

    #[test]
    fn anchor_nonce_rejects_zero_and_roundtrips_hex() -> Result<(), TrustAnchorError> {
        assert_eq!(
            AnchorNonce::from_bytes([0u8; 32]),
            Err(TrustAnchorError::InvalidInput(
                "anchor nonce must not be all-zero"
            ))
        );
        let nonce = AnchorNonce::from_bytes([0x5a; 32])?;
        assert_eq!(nonce.as_bytes(), &[0x5a; 32]);
        let hex = nonce.to_hex();
        assert_eq!(hex.len(), 64);
        assert_eq!(format!("{nonce}"), hex);
        assert_eq!(AnchorNonce::from_hex(&hex)?, nonce);
        assert!(AnchorNonce::from_hex(&"0".repeat(64)).is_err());
        assert!(AnchorNonce::from_hex(&"A".repeat(64)).is_err());
        Ok(())
    }

    #[test]
    fn anchored_floor_record_projections_and_posture_helpers_work() -> Result<(), TrustAnchorError>
    {
        let tenant = sample_tenant()?;
        let state_digest = Sha512Digest::from_bytes([0x22; 64]);
        let record = AnchoredFloorRecord {
            tenant_id: tenant.clone(),
            trust_root_id: 7,
            role_id: 3,
            sequence: 1,
            floors: FloorVector {
                trust_floor: 1,
                revocation_epoch: 2,
                profile_epoch: 3,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest,
            prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        };
        let coord = record.coordinate();
        assert_eq!(coord.tenant_id, tenant);
        assert_eq!(coord.trust_root_id, 7);
        assert_eq!(coord.role_id, 3);
        assert_eq!(coord.sequence, 1);

        let digest = record.checkpoint_digest()?;
        let pending = record.to_pending_advance()?;
        assert_eq!(pending.checkpoint_digest, digest);
        assert_eq!(pending.sequence, 1);

        let cp = record.to_floor_checkpoint();
        assert_eq!(cp.tenant_id, tenant);
        assert_eq!(cp.epoch, 1);
        assert_eq!(cp.state_digest, state_digest);

        let nonce = AnchorNonce::from_bytes([0x11; 32])?;
        let empty = AnchorHeadPayload::Empty {
            tenant_id: tenant.clone(),
            nonce,
        };
        assert_eq!(empty.tenant_id(), &tenant);
        assert_eq!(empty.nonce(), nonce);
        assert_eq!(empty.to_floor_checkpoint(), None);

        let anchored = AnchorHeadPayload::Anchored {
            tenant_id: tenant.clone(),
            nonce,
            trust_root_id: 7,
            role_id: 3,
            latest_sequence: 1,
            latest_checkpoint_digest: digest,
            latest_floors: record.floors,
            latest_key_set_epoch: 1,
            latest_state_digest: state_digest,
        };
        assert_eq!(anchored.tenant_id(), &tenant);
        assert_eq!(anchored.nonce(), nonce);
        assert_eq!(anchored.to_floor_checkpoint(), Some(cp));

        assert_eq!(
            HighWaterStoreId::from_bytes([0u8; 32]),
            Err(TrustAnchorError::InvalidInput(
                "high-water store id must not be all-zero"
            ))
        );
        let store_id = HighWaterStoreId::generate_random()?;
        assert_eq!(HighWaterStoreId::from_hex(&store_id.to_hex())?, store_id);
        assert_eq!(format!("{store_id}"), store_id.to_hex());
        assert_eq!(store_id.as_bytes().len(), 32);
        assert!(HighWaterStoreId::from_hex(&"0".repeat(64)).is_err());
        assert!(HighWaterStoreId::from_hex(&"A".repeat(64)).is_err());
        assert!(matches!(
            HighWaterStoreId::from_entropy_result::<&str>(Err("rng offline")),
            Err(TrustAnchorError::Io(msg)) if msg.contains("rng offline")
        ));
        assert!(matches!(
            HighWaterStoreId::from_entropy_result::<&str>(Ok([0u8; 32])),
            Err(TrustAnchorError::Io(msg)) if msg.contains("all-zero")
        ));
        assert_eq!(
            HighWaterStoreId::from_entropy_result::<&str>(Ok([0x77; 32]))?,
            HighWaterStoreId::from_bytes([0x77; 32])?
        );

        let sep = SelfAnchorPosture::SeparatedPrincipal;
        assert!(sep.is_independent());
        assert_eq!(sep.limitation_id(), None);

        let coloc = SelfAnchorPosture::co_located_fallback();
        assert!(!coloc.is_independent());
        assert_eq!(coloc.limitation_id(), Some(SELF_ANCHOR_LIMITATION_ID));
        Ok(())
    }
}

//! Session-isolated, read-only, authenticated offline Self-Service Portal catalog cache.
//!
//! Each cache snapshot is strictly bound to `(tenant_id, user_id, device_id, session_id,
//! publisher, generation)` and verified by a domain-separated canonical MCJ-1 SHA-256 digest and a
//! composite post-quantum co-signature envelope from an authorized control-plane
//! [`SelfServiceSignerPurpose::CatalogCachePublisher`]. Cross-restart anti-rollback checkpoints
//! are signed separately by a control-plane [`SelfServiceSignerPurpose::CacheCheckpointAuthority`]
//! and hydrated against a rollback-protected [`TrustedCheckpointAnchor`]. Offline caches allow
//! read-only catalog inspection during transient connectivity loss, enforce monotonic
//! anti-rollback generations per session, and unconditionally refuse initiating new installations.

use alloc::borrow::ToOwned;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::{PrincipalId, TenantId};
use munio_contracts::mcj1::JsonValue;
use munio_crypto::digest::try_sha256;
use munio_crypto::verify::CoSignatureEnvelope;

use crate::crypto::{
    AuthorizedSelfServiceSigner, SelfServiceCryptoContext, SelfServiceSignerPurpose,
    verify_selfservice_envelope,
};
use crate::entitlement::PortalCatalogEntry;
use crate::error::SelfServiceError;
use crate::model::{
    ApprovalPolicy, MAX_CATALOG_ITEMS_PER_PROJECTION, SessionContext, is_valid_selfservice_id,
};

/// Maximum permitted offline catalog cache TTL in seconds (7 days).
pub const MAX_OFFLINE_CACHE_TTL_SECS: i64 = 7 * 86_400;

/// Maximum permitted age of a persisted anti-rollback floor checkpoint at hydration time in
/// seconds (7 days, matching [`MAX_OFFLINE_CACHE_TTL_SECS`]).
///
/// Checkpoints older than this ceiling fail closed with [`SelfServiceError::DeadlinePassed`], and
/// future-dated checkpoints (`captured_at_secs > now_secs`) fail closed with
/// [`SelfServiceError::InvalidField`]. Freshness validation supplements — and never replaces — the
/// trusted rollback-protected [`TrustedCheckpointAnchor`].
pub const MAX_CHECKPOINT_AGE_SECS: i64 = MAX_OFFLINE_CACHE_TTL_SECS;

/// Trusted rollback-protected currentness anchor injected through the persistence or control-plane
/// adapter boundary when hydrating a [`VerifiedCacheFloorCheckpoint`] into [`SessionCacheStore`].
///
/// Cryptographic signature verification alone proves that a checkpoint was signed by an authorized
/// [`SelfServiceSignerPurpose::CacheCheckpointAuthority`]; it cannot by itself prove that a
/// persisted checkpoint is the latest durably acknowledged checkpoint after a process restart.
/// Requiring a [`TrustedCheckpointAnchor`] ensures restart hydration fails closed if an older
/// authentic checkpoint is replayed.
///
/// # Security contract for callers
///
/// Callers MUST derive [`TrustedCheckpointAnchor::ExactCheckpoint`] or
/// [`TrustedCheckpointAnchor::MinimumGeneration`] from rollback-protected persistence (for example
/// a monotonic trust-anchor or Raft/SQL generation pin) or a fresh authenticated control-plane
/// authority, including initial tenant provisioning via [`TrustedCheckpointAnchor::ExactCheckpoint`]
/// pinned to the persisted genesis checkpoint. Callers MUST NEVER hardcode a static floor (such as
/// `MinimumGeneration { min_generation: 1, .. }`) across process restarts, because doing so would
/// allow replay of older authentic checkpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TrustedCheckpointAnchor {
    /// Exact checkpoint pin obtained from rollback-protected storage: requires
    /// `checkpoint.checkpoint_generation() == expected_generation` (`>= 1`) and
    /// `checkpoint.checkpoint_digest() == expected_digest`.
    ///
    /// Also used for initial tenant provisioning by pinning the durably persisted genesis
    /// checkpoint (for example `expected_generation == 1` and its exact digest).
    ExactCheckpoint {
        /// Owning tenant identifier.
        tenant_id: TenantId,
        /// Exact durably acknowledged checkpoint generation (`>= 1`).
        expected_generation: u64,
        /// Exact canonical SHA-256 digest of the durably acknowledged checkpoint.
        expected_digest: Sha256Digest,
    },
    /// Minimum generation lower bound obtained from rollback-protected persistence or a fresh
    /// authenticated control-plane authority: requires
    /// `checkpoint.checkpoint_generation() >= min_generation` (`>= 1`).
    MinimumGeneration {
        /// Owning tenant identifier.
        tenant_id: TenantId,
        /// Minimum accepted checkpoint generation (`>= 1`).
        min_generation: u64,
    },
}

impl TrustedCheckpointAnchor {
    /// Return the owning tenant identifier bound to this trusted checkpoint anchor.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        match self {
            Self::ExactCheckpoint { tenant_id, .. } | Self::MinimumGeneration { tenant_id, .. } => {
                tenant_id
            }
        }
    }
}

/// Maximum number of concurrent session caches stored in [`SessionCacheStore`].
pub const MAX_CACHED_SESSIONS: usize = 1_024;

/// Maximum number of per-session generation high-water marks retained before inactive session
/// watermarks are compacted into per-device anti-rollback floors.
pub const MAX_GENERATION_WATERMARKS: usize = 4_096;

/// Maximum number of `(tenant_id, user_id, device_id)` anti-rollback generation floors retained
/// in [`SessionCacheStore`].
pub const MAX_DEVICE_GENERATION_FLOORS: usize = 4_096;

/// Maximum number of distinct hydrated tenants tracked over the lifetime of a
/// [`SessionCacheStore`].
///
/// Prevents unbounded memory growth in per-tenant checkpoint-generation tracking when empty-floor
/// checkpoints are hydrated across many tenants. Because forgetting a tenant's last hydrated
/// checkpoint generation when its individual device floors expire would weaken checkpoint replay
/// protection (allowing replay of an older authentic checkpoint), hydrated tenant entries are not
/// automatically evicted; this constant therefore bounds distinct hydrated tenants over the
/// store's lifetime (already-hydrated tenants may continue hydrating higher checkpoint
/// generations at capacity). Deployments hosting more distinct tenants than this ceiling over a
/// single process lifetime must shard stores across tenants or rotate process instances with
/// fresh trusted checkpoint anchors.
pub const MAX_HYDRATED_TENANTS: usize = 1_024;

/// Domain separation tag for canonical offline catalog cache entry digests.
const OFFLINE_CACHE_ENTRY_DIGEST_DOMAIN: &str = "munio.selfservice.offline-catalog-entry.v1";

/// Domain separation tag for canonical authenticated offline catalog cache snapshot payloads.
const OFFLINE_CACHE_DIGEST_DOMAIN: &str = "munio.selfservice.offline-catalog-cache.v1";

/// Domain separation tag for canonical authenticated anti-rollback cache floor checkpoints.
const CACHE_FLOOR_CHECKPOINT_DOMAIN: &str = "munio.selfservice.cache-floor-checkpoint.v1";

/// Persisted anti-rollback generation floor for a single `(tenant_id, user_id, device_id)` tuple.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CacheFloorRecord {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Bound user principal.
    pub user_id: PrincipalId,
    /// Bound managed device identifier.
    pub device_id: String,
    /// Highest previously observed snapshot generation (`>= 1`); incoming snapshots with
    /// `generation <= min_generation` are rejected with [`SelfServiceError::CacheRollbackDetected`].
    pub min_generation: u64,
    /// Exclusive UTC timestamp in seconds at or after which every valid snapshot covered by
    /// `min_generation` (up to [`MAX_OFFLINE_CACHE_TTL_SECS`]) is guaranteed expired, allowing
    /// safe floor reclamation without weakening replay protection.
    pub replay_horizon_secs: i64,
}

impl CacheFloorRecord {
    /// Validate structural invariants of this persisted anti-rollback floor record.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] if `device_id` is invalid or
    /// `min_generation == 0`.
    pub fn validate(&self) -> Result<(), SelfServiceError> {
        if !is_valid_selfservice_id(&self.device_id) {
            return Err(SelfServiceError::InvalidField {
                field: "cache_floor.device_id",
            });
        }
        if self.min_generation == 0 {
            return Err(SelfServiceError::InvalidField {
                field: "cache_floor.min_generation",
            });
        }
        Ok(())
    }
}

/// Signed wire/persistence carrier for an authenticated tenant anti-rollback floor checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCacheFloorCheckpointEnvelope {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Authorized control-plane cache checkpoint authority principal
    /// ([`SelfServiceSignerPurpose::CacheCheckpointAuthority`]).
    pub publisher: PrincipalId,
    /// Strictly monotonic checkpoint generation (`>= 1`) preventing checkpoint rollback across
    /// restarts.
    pub checkpoint_generation: u64,
    /// UTC capture timestamp in seconds.
    pub captured_at_secs: i64,
    /// Per-device anti-rollback floor records belonging exclusively to `tenant_id`.
    pub floors: Vec<CacheFloorRecord>,
    /// Canonical MCJ-1 SHA-256 digest of the checkpoint payload.
    pub checkpoint_digest: Sha256Digest,
    /// Composite post-quantum co-signature envelope over
    /// [`encode_cache_floor_checkpoint_payload`].
    pub signature_envelope: CoSignatureEnvelope,
}

/// Encode the canonical MCJ-1 payload signed by a control-plane
/// [`SelfServiceSignerPurpose::CacheCheckpointAuthority`] for a restart-safe anti-rollback floor
/// checkpoint.
///
/// Floor records must already be validated, tenant-scoped, and canonically sorted by
/// `(user_id, device_id)`.
///
/// # Errors
///
/// Returns [`SelfServiceError::Mcj1`] if canonical JSON serialization fails.
pub fn encode_cache_floor_checkpoint_payload(
    tenant_id: &TenantId,
    publisher: &PrincipalId,
    checkpoint_generation: u64,
    captured_at_secs: i64,
    floors: &[CacheFloorRecord],
) -> Result<Vec<u8>, SelfServiceError> {
    let mut floor_values = Vec::with_capacity(floors.len());
    for floor in floors {
        let mut obj = BTreeMap::new();
        let _ = obj.insert(
            "tenant_id".to_owned(),
            JsonValue::String(floor.tenant_id.as_str().to_owned()),
        );
        let _ = obj.insert(
            "user_id".to_owned(),
            JsonValue::String(floor.user_id.as_str().to_owned()),
        );
        let _ = obj.insert(
            "device_id".to_owned(),
            JsonValue::String(floor.device_id.clone()),
        );
        let _ = obj.insert(
            "min_generation".to_owned(),
            JsonValue::String(floor.min_generation.to_string()),
        );
        let _ = obj.insert(
            "replay_horizon_secs".to_owned(),
            JsonValue::String(floor.replay_horizon_secs.to_string()),
        );
        floor_values.push(JsonValue::Object(obj));
    }

    let mut root = BTreeMap::new();
    let _ = root.insert(
        "domain".to_owned(),
        JsonValue::String(CACHE_FLOOR_CHECKPOINT_DOMAIN.to_owned()),
    );
    let _ = root.insert(
        "tenant_id".to_owned(),
        JsonValue::String(tenant_id.as_str().to_owned()),
    );
    let _ = root.insert(
        "publisher".to_owned(),
        JsonValue::String(publisher.as_str().to_owned()),
    );
    let _ = root.insert(
        "checkpoint_generation".to_owned(),
        JsonValue::String(checkpoint_generation.to_string()),
    );
    let _ = root.insert(
        "captured_at_secs".to_owned(),
        JsonValue::String(captured_at_secs.to_string()),
    );
    let _ = root.insert("floors".to_owned(), JsonValue::Array(floor_values));
    Ok(JsonValue::Object(root).to_canonical_string()?.into_bytes())
}

/// Unsigned exportable anti-rollback floor checkpoint exported by
/// [`SessionCacheStore::export_floor_checkpoint`] prior to signing for durable storage across
/// restarts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheFloorCheckpoint {
    tenant_id: TenantId,
    publisher: PrincipalId,
    checkpoint_generation: u64,
    captured_at_secs: i64,
    floors: Vec<CacheFloorRecord>,
    checkpoint_digest: Sha256Digest,
}

impl CacheFloorCheckpoint {
    /// Return the owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Return the catalog cache publisher principal.
    #[must_use]
    pub const fn publisher(&self) -> &PrincipalId {
        &self.publisher
    }

    /// Return the monotonic checkpoint generation (`>= 1`).
    #[must_use]
    pub const fn checkpoint_generation(&self) -> u64 {
        self.checkpoint_generation
    }

    /// Return the UTC capture timestamp in seconds.
    #[must_use]
    pub const fn captured_at_secs(&self) -> i64 {
        self.captured_at_secs
    }

    /// Return the canonical per-device anti-rollback floor records.
    #[must_use]
    pub fn floors(&self) -> &[CacheFloorRecord] {
        &self.floors
    }

    /// Return the canonical MCJ-1 SHA-256 digest of this checkpoint.
    #[must_use]
    pub const fn checkpoint_digest(&self) -> Sha256Digest {
        self.checkpoint_digest
    }

    /// Serialize the canonical MCJ-1 payload bytes for signing this checkpoint.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::Mcj1`] if canonical JSON serialization fails.
    pub fn canonical_payload(&self) -> Result<Vec<u8>, SelfServiceError> {
        encode_cache_floor_checkpoint_payload(
            &self.tenant_id,
            &self.publisher,
            self.checkpoint_generation,
            self.captured_at_secs,
            &self.floors,
        )
    }
}

/// Cryptographically authenticated anti-rollback floor checkpoint used to hydrate a
/// [`SessionCacheStore`] across restarts before admitting offline catalog snapshots.
///
/// All fields are private so callers outside `munio-selfservice` cannot fabricate or wrap an
/// unsigned [`CacheFloorCheckpoint`] without passing
/// [`VerifiedCacheFloorCheckpoint::from_authenticated_checkpoint`]. Opacity is enforced by
/// diagnostic-checked compile-fail tests with positive setup controls in
/// `tests/privacy_compile_fail.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCacheFloorCheckpoint {
    inner: CacheFloorCheckpoint,
}

impl VerifiedCacheFloorCheckpoint {
    /// Authenticate a persisted [`SignedCacheFloorCheckpointEnvelope`] against
    /// `authorized_signers` (`CacheCheckpointAuthority`) and active cryptographic policy `crypto`,
    /// returning an opaque [`VerifiedCacheFloorCheckpoint`].
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError`] if `checkpoint_generation == 0`, floor count exceeds
    /// [`MAX_DEVICE_GENERATION_FLOORS`], any floor record is invalid, duplicated, or crosses a
    /// tenant boundary, signer/signature verification fails, or `checkpoint_digest` mismatches.
    pub fn from_authenticated_checkpoint(
        mut envelope: SignedCacheFloorCheckpointEnvelope,
        crypto: &SelfServiceCryptoContext<'_>,
        authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
    ) -> Result<Self, SelfServiceError> {
        if envelope.checkpoint_generation == 0 {
            return Err(SelfServiceError::InvalidField {
                field: "cache_floor_checkpoint.checkpoint_generation",
            });
        }
        validate_floor_records(&envelope.tenant_id, &envelope.floors)?;
        envelope.floors.sort();

        let payload = encode_cache_floor_checkpoint_payload(
            &envelope.tenant_id,
            &envelope.publisher,
            envelope.checkpoint_generation,
            envelope.captured_at_secs,
            &envelope.floors,
        )?;
        let _ = verify_selfservice_envelope(
            &envelope.tenant_id,
            &envelope.publisher,
            SelfServiceSignerPurpose::CacheCheckpointAuthority,
            None,
            &payload,
            &envelope.signature_envelope,
            crypto,
            authorized_signers,
        )?;

        let recomputed = try_sha256(&payload)?;
        if recomputed != envelope.checkpoint_digest {
            return Err(SelfServiceError::InvalidField {
                field: "cache_floor_checkpoint.checkpoint_digest",
            });
        }

        Ok(Self {
            inner: CacheFloorCheckpoint {
                tenant_id: envelope.tenant_id,
                publisher: envelope.publisher,
                checkpoint_generation: envelope.checkpoint_generation,
                captured_at_secs: envelope.captured_at_secs,
                floors: envelope.floors,
                checkpoint_digest: recomputed,
            },
        })
    }

    /// Borrow the underlying [`CacheFloorCheckpoint`].
    #[must_use]
    pub const fn as_checkpoint(&self) -> &CacheFloorCheckpoint {
        &self.inner
    }

    /// Return the owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        self.inner.tenant_id()
    }

    /// Return the authorized catalog cache publisher principal.
    #[must_use]
    pub const fn publisher(&self) -> &PrincipalId {
        self.inner.publisher()
    }

    /// Return the monotonic checkpoint generation (`>= 1`).
    #[must_use]
    pub const fn checkpoint_generation(&self) -> u64 {
        self.inner.checkpoint_generation()
    }

    /// Return the UTC capture timestamp in seconds.
    #[must_use]
    pub const fn captured_at_secs(&self) -> i64 {
        self.inner.captured_at_secs()
    }

    /// Return the authenticated anti-rollback floor records.
    #[must_use]
    pub fn floors(&self) -> &[CacheFloorRecord] {
        self.inner.floors()
    }

    /// Return the canonical MCJ-1 SHA-256 digest of this checkpoint.
    #[must_use]
    pub const fn checkpoint_digest(&self) -> Sha256Digest {
        self.inner.checkpoint_digest()
    }
}

/// Signed wire carrier for an authenticated offline catalog cache snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedOfflineCatalogCacheEnvelope {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Bound user principal.
    pub user_id: PrincipalId,
    /// Bound managed device identifier.
    pub device_id: String,
    /// Bound active session identifier.
    pub session_id: String,
    /// Authorized control-plane catalog cache publisher principal.
    pub publisher: PrincipalId,
    /// Monotonic snapshot generation (`>= 1`) for anti-rollback enforcement.
    pub generation: u64,
    /// UTC capture timestamp in seconds.
    pub captured_at_secs: i64,
    /// Exclusive UTC expiration timestamp in seconds.
    pub expires_at_secs: i64,
    /// Projected catalog entries included in the snapshot.
    pub entries: Vec<PortalCatalogEntry>,
    /// Canonical MCJ-1 SHA-256 digest of the snapshot payload.
    pub snapshot_digest: Sha256Digest,
    /// Composite post-quantum co-signature envelope over [`encode_offline_cache_payload`].
    pub signature_envelope: CoSignatureEnvelope,
}

/// Encode the canonical MCJ-1 payload signed by a [`SelfServiceSignerPurpose::CatalogCachePublisher`]
/// for an offline catalog cache snapshot.
///
/// Entries must already be validated and sorted by `item_id` (or pass the canonical order produced
/// by [`OfflineCatalogCache::from_projection`]).
///
/// # Errors
///
/// Returns [`SelfServiceError::Mcj1`] if canonical JSON encoding fails or
/// [`SelfServiceError::Digest`] if SHA-256 entry hashing fails.
#[expect(
    clippy::too_many_arguments,
    reason = "explicit canonical fields avoid constructing partial unverified cache snapshots"
)]
pub fn encode_offline_cache_payload(
    tenant_id: &TenantId,
    user_id: &PrincipalId,
    device_id: &str,
    session_id: &str,
    publisher: &PrincipalId,
    generation: u64,
    captured_at_secs: i64,
    expires_at_secs: i64,
    entries: &[PortalCatalogEntry],
) -> Result<Vec<u8>, SelfServiceError> {
    let mut entry_digests = Vec::with_capacity(entries.len());
    for entry in entries {
        entry_digests.push(JsonValue::String(compute_entry_digest(entry)?.to_hex()));
    }

    let mut root = BTreeMap::new();
    let _ = root.insert(
        "domain".to_owned(),
        JsonValue::String(OFFLINE_CACHE_DIGEST_DOMAIN.to_owned()),
    );
    let _ = root.insert(
        "tenant_id".to_owned(),
        JsonValue::String(tenant_id.as_str().to_owned()),
    );
    let _ = root.insert(
        "user_id".to_owned(),
        JsonValue::String(user_id.as_str().to_owned()),
    );
    let _ = root.insert(
        "device_id".to_owned(),
        JsonValue::String(device_id.to_owned()),
    );
    let _ = root.insert(
        "session_id".to_owned(),
        JsonValue::String(session_id.to_owned()),
    );
    let _ = root.insert(
        "publisher".to_owned(),
        JsonValue::String(publisher.as_str().to_owned()),
    );
    let _ = root.insert(
        "generation".to_owned(),
        JsonValue::String(generation.to_string()),
    );
    let _ = root.insert(
        "captured_at_secs".to_owned(),
        JsonValue::String(captured_at_secs.to_string()),
    );
    let _ = root.insert(
        "expires_at_secs".to_owned(),
        JsonValue::String(expires_at_secs.to_string()),
    );
    let _ = root.insert("entry_digests".to_owned(), JsonValue::Array(entry_digests));

    Ok(JsonValue::Object(root).to_canonical_string()?.into_bytes())
}

/// Unsigned read-only offline catalog cache projection bound to a single authenticated user
/// session, created on the server prior to signing by an authorized
/// [`SelfServiceSignerPurpose::CatalogCachePublisher`].
///
/// Unsigned projections cannot be inserted directly into [`SessionCacheStore`]; endpoints must
/// authenticate a [`SignedOfflineCatalogCacheEnvelope`] into an opaque
/// [`VerifiedOfflineCatalogCache`] via [`VerifiedOfflineCatalogCache::from_authenticated_snapshot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineCatalogCache {
    tenant_id: TenantId,
    user_id: PrincipalId,
    device_id: String,
    session_id: String,
    publisher: PrincipalId,
    generation: u64,
    captured_at_secs: i64,
    expires_at_secs: i64,
    entries: Vec<PortalCatalogEntry>,
    snapshot_digest: Sha256Digest,
}

impl OfflineCatalogCache {
    /// Construct a new session-bound read-only offline catalog cache snapshot from a live server
    /// projection before signing it for endpoint persistence.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError`] if `session` is invalid, `generation == 0`, `ttl_secs` is
    /// non-positive or exceeds [`MAX_OFFLINE_CACHE_TTL_SECS`], `captured_at_secs + ttl_secs`
    /// overflows, entry count exceeds [`MAX_CATALOG_ITEMS_PER_PROJECTION`], any entry belongs to
    /// another tenant, or canonical digest encoding fails.
    pub fn from_projection(
        session: &SessionContext,
        publisher: PrincipalId,
        generation: u64,
        mut entries: Vec<PortalCatalogEntry>,
        captured_at_secs: i64,
        ttl_secs: i64,
    ) -> Result<Self, SelfServiceError> {
        session.validate()?;
        if generation == 0 {
            return Err(SelfServiceError::InvalidField {
                field: "offline_cache.generation",
            });
        }
        if ttl_secs <= 0 || ttl_secs > MAX_OFFLINE_CACHE_TTL_SECS {
            return Err(SelfServiceError::InvalidField {
                field: "offline_cache.ttl_secs",
            });
        }
        let expires_at_secs =
            captured_at_secs
                .checked_add(ttl_secs)
                .ok_or(SelfServiceError::InvalidField {
                    field: "offline_cache.expires_at_secs",
                })?;
        validate_cache_entries(&session.tenant_id, &entries)?;
        entries.sort_by(|left, right| left.item_id.cmp(&right.item_id));

        let payload = encode_offline_cache_payload(
            &session.tenant_id,
            &session.user_id,
            &session.device_id,
            &session.session_id,
            &publisher,
            generation,
            captured_at_secs,
            expires_at_secs,
            &entries,
        )?;
        let snapshot_digest = try_sha256(&payload)?;

        Ok(Self {
            tenant_id: session.tenant_id.clone(),
            user_id: session.user_id.clone(),
            device_id: session.device_id.clone(),
            session_id: session.session_id.clone(),
            publisher,
            generation,
            captured_at_secs,
            expires_at_secs,
            entries,
            snapshot_digest,
        })
    }

    /// Return the owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Return the bound user principal.
    #[must_use]
    pub const fn user_id(&self) -> &PrincipalId {
        &self.user_id
    }

    /// Return the bound device identifier.
    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// Return the bound session identifier.
    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Return the authorized catalog cache publisher principal.
    #[must_use]
    pub const fn publisher(&self) -> &PrincipalId {
        &self.publisher
    }

    /// Return the monotonic anti-rollback snapshot generation (`>= 1`).
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Return the UTC capture timestamp in seconds.
    #[must_use]
    pub const fn captured_at_secs(&self) -> i64 {
        self.captured_at_secs
    }

    /// Return the exclusive UTC expiration timestamp in seconds.
    #[must_use]
    pub const fn expires_at_secs(&self) -> i64 {
        self.expires_at_secs
    }

    /// Return the canonical SHA-256 digest of this cache snapshot.
    #[must_use]
    pub const fn snapshot_digest(&self) -> Sha256Digest {
        self.snapshot_digest
    }

    /// Serialize the canonical MCJ-1 payload bytes for signing this snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError`] if canonical encoding or entry digest computation fails.
    pub fn canonical_payload(&self) -> Result<Vec<u8>, SelfServiceError> {
        encode_offline_cache_payload(
            &self.tenant_id,
            &self.user_id,
            &self.device_id,
            &self.session_id,
            &self.publisher,
            self.generation,
            self.captured_at_secs,
            self.expires_at_secs,
            &self.entries,
        )
    }

    /// Inspect cached catalog entries in read-only mode for `active_session` at `now_secs`.
    ///
    /// Strictly enforces tenant match, `(user_id, device_id, session_id)` match, and snapshot
    /// temporal validity.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::TenantMismatch`], [`SelfServiceError::SessionMismatch`],
    /// [`SelfServiceError::WindowClosed`] (if `now_secs < captured_at_secs`), or
    /// [`SelfServiceError::DeadlinePassed`] (if `now_secs >= expires_at_secs`).
    pub fn inspect(
        &self,
        active_session: &SessionContext,
        now_secs: i64,
    ) -> Result<&[PortalCatalogEntry], SelfServiceError> {
        active_session.validate()?;
        if active_session.tenant_id != self.tenant_id {
            return Err(SelfServiceError::TenantMismatch);
        }
        if active_session.user_id != self.user_id
            || active_session.device_id != self.device_id
            || active_session.session_id != self.session_id
        {
            return Err(SelfServiceError::SessionMismatch);
        }
        if now_secs < self.captured_at_secs {
            return Err(SelfServiceError::WindowClosed);
        }
        if now_secs >= self.expires_at_secs {
            return Err(SelfServiceError::DeadlinePassed);
        }
        Ok(&self.entries)
    }

    /// Attempt to start an installation directly from the offline cache.
    ///
    /// Offline caches are strictly read-only: after validating session ownership and freshness,
    /// this method unconditionally fails closed with [`SelfServiceError::OfflineCacheReadOnly`].
    ///
    /// # Errors
    ///
    /// Always returns an error: session/freshness errors if invalid, or
    /// [`SelfServiceError::OfflineCacheReadOnly`] for any valid session.
    pub fn attempt_offline_install(
        &self,
        active_session: &SessionContext,
        now_secs: i64,
    ) -> Result<(), SelfServiceError> {
        let _ = self.inspect(active_session, now_secs)?;
        Err(SelfServiceError::OfflineCacheReadOnly)
    }
}

/// Cryptographically authenticated, read-only offline catalog cache bound to a single user
/// session.
///
/// All fields are private so callers outside `munio-selfservice` cannot fabricate or wrap an
/// unsigned [`OfflineCatalogCache`] without passing
/// [`VerifiedOfflineCatalogCache::from_authenticated_snapshot`]. Opacity is enforced by
/// diagnostic-checked compile-fail tests with positive setup controls in
/// `tests/privacy_compile_fail.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOfflineCatalogCache {
    inner: OfflineCatalogCache,
}

impl VerifiedOfflineCatalogCache {
    /// Rehydrate and cryptographically authenticate a persisted [`SignedOfflineCatalogCacheEnvelope`]
    /// against `authorized_signers` (`CatalogCachePublisher`) and active cryptographic policy
    /// `crypto`, returning an opaque [`VerifiedOfflineCatalogCache`].
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError`] if any identifier, generation, TTL, entry invariant, tenant
    /// binding, signer roster membership, composite post-quantum co-signature, or canonical
    /// SHA-256 digest check fails.
    pub fn from_authenticated_snapshot(
        mut envelope: SignedOfflineCatalogCacheEnvelope,
        crypto: &SelfServiceCryptoContext<'_>,
        authorized_signers: &[AuthorizedSelfServiceSigner<'_>],
    ) -> Result<Self, SelfServiceError> {
        if !is_valid_selfservice_id(&envelope.device_id) {
            return Err(SelfServiceError::InvalidField {
                field: "offline_cache.device_id",
            });
        }
        if !is_valid_selfservice_id(&envelope.session_id) {
            return Err(SelfServiceError::InvalidField {
                field: "offline_cache.session_id",
            });
        }
        if envelope.generation == 0 {
            return Err(SelfServiceError::InvalidField {
                field: "offline_cache.generation",
            });
        }
        let ttl_secs = envelope
            .expires_at_secs
            .checked_sub(envelope.captured_at_secs)
            .ok_or(SelfServiceError::InvalidField {
                field: "offline_cache.ttl_secs",
            })?;
        if ttl_secs <= 0 || ttl_secs > MAX_OFFLINE_CACHE_TTL_SECS {
            return Err(SelfServiceError::InvalidField {
                field: "offline_cache.ttl_secs",
            });
        }
        validate_cache_entries(&envelope.tenant_id, &envelope.entries)?;
        envelope
            .entries
            .sort_by(|left, right| left.item_id.cmp(&right.item_id));

        let payload = encode_offline_cache_payload(
            &envelope.tenant_id,
            &envelope.user_id,
            &envelope.device_id,
            &envelope.session_id,
            &envelope.publisher,
            envelope.generation,
            envelope.captured_at_secs,
            envelope.expires_at_secs,
            &envelope.entries,
        )?;
        let _ = verify_selfservice_envelope(
            &envelope.tenant_id,
            &envelope.publisher,
            SelfServiceSignerPurpose::CatalogCachePublisher,
            None,
            &payload,
            &envelope.signature_envelope,
            crypto,
            authorized_signers,
        )?;

        let recomputed = try_sha256(&payload)?;
        if recomputed != envelope.snapshot_digest {
            return Err(SelfServiceError::InvalidField {
                field: "offline_cache.snapshot_digest",
            });
        }

        Ok(Self {
            inner: OfflineCatalogCache {
                tenant_id: envelope.tenant_id,
                user_id: envelope.user_id,
                device_id: envelope.device_id,
                session_id: envelope.session_id,
                publisher: envelope.publisher,
                generation: envelope.generation,
                captured_at_secs: envelope.captured_at_secs,
                expires_at_secs: envelope.expires_at_secs,
                entries: envelope.entries,
                snapshot_digest: recomputed,
            },
        })
    }

    /// Borrow the verified underlying [`OfflineCatalogCache`] projection.
    #[must_use]
    pub const fn as_cache(&self) -> &OfflineCatalogCache {
        &self.inner
    }

    /// Return the owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        self.inner.tenant_id()
    }

    /// Return the bound user principal.
    #[must_use]
    pub const fn user_id(&self) -> &PrincipalId {
        self.inner.user_id()
    }

    /// Return the bound device identifier.
    #[must_use]
    pub fn device_id(&self) -> &str {
        self.inner.device_id()
    }

    /// Return the bound session identifier.
    #[must_use]
    pub fn session_id(&self) -> &str {
        self.inner.session_id()
    }

    /// Return the authorized catalog cache publisher principal.
    #[must_use]
    pub const fn publisher(&self) -> &PrincipalId {
        self.inner.publisher()
    }

    /// Return the monotonic anti-rollback snapshot generation (`>= 1`).
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.inner.generation()
    }

    /// Return the UTC capture timestamp in seconds.
    #[must_use]
    pub const fn captured_at_secs(&self) -> i64 {
        self.inner.captured_at_secs()
    }

    /// Return the exclusive UTC expiration timestamp in seconds.
    #[must_use]
    pub const fn expires_at_secs(&self) -> i64 {
        self.inner.expires_at_secs()
    }

    /// Return the canonical SHA-256 digest of this authenticated cache snapshot.
    #[must_use]
    pub const fn snapshot_digest(&self) -> Sha256Digest {
        self.inner.snapshot_digest()
    }

    /// Inspect cached catalog entries in read-only mode for `active_session` at `now_secs`.
    ///
    /// # Errors
    ///
    /// Returns the same validation, isolation, and freshness errors as
    /// [`OfflineCatalogCache::inspect`].
    pub fn inspect(
        &self,
        active_session: &SessionContext,
        now_secs: i64,
    ) -> Result<&[PortalCatalogEntry], SelfServiceError> {
        self.inner.inspect(active_session, now_secs)
    }

    /// Attempt to start an installation directly from the offline cache; unconditionally fails
    /// closed with [`SelfServiceError::OfflineCacheReadOnly`] for valid sessions.
    ///
    /// # Errors
    ///
    /// Always returns an error (`OfflineCacheReadOnly` or session/freshness failure).
    pub fn attempt_offline_install(
        &self,
        active_session: &SessionContext,
        now_secs: i64,
    ) -> Result<(), SelfServiceError> {
        self.inner.attempt_offline_install(active_session, now_secs)
    }
}

/// Composite isolation key ensuring caches never cross tenants, users, devices, or sessions.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SessionCacheKey {
    tenant_id: TenantId,
    user_id: PrincipalId,
    device_id: String,
    session_id: String,
}

impl SessionCacheKey {
    fn from_session(session: &SessionContext) -> Self {
        Self {
            tenant_id: session.tenant_id.clone(),
            user_id: session.user_id.clone(),
            device_id: session.device_id.clone(),
            session_id: session.session_id.clone(),
        }
    }

    fn from_cache(cache: &OfflineCatalogCache) -> Self {
        Self {
            tenant_id: cache.tenant_id.clone(),
            user_id: cache.user_id.clone(),
            device_id: cache.device_id.clone(),
            session_id: cache.session_id.clone(),
        }
    }
}

/// Per-device anti-rollback watermark key retaining monotonic generation floors across session
/// purges and inactive watermark compaction.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct DeviceCacheKey {
    tenant_id: TenantId,
    user_id: PrincipalId,
    device_id: String,
}

impl DeviceCacheKey {
    fn from_session(session: &SessionContext) -> Self {
        Self {
            tenant_id: session.tenant_id.clone(),
            user_id: session.user_id.clone(),
            device_id: session.device_id.clone(),
        }
    }

    fn from_cache(cache: &OfflineCatalogCache) -> Self {
        Self {
            tenant_id: cache.tenant_id.clone(),
            user_id: cache.user_id.clone(),
            device_id: cache.device_id.clone(),
        }
    }

    fn from_session_key(key: &SessionCacheKey) -> Self {
        Self {
            tenant_id: key.tenant_id.clone(),
            user_id: key.user_id.clone(),
            device_id: key.device_id.clone(),
        }
    }
}

/// Tracked anti-rollback generation watermark coupled with its conservative replay-expiry horizon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GenerationWatermark {
    generation: u64,
    replay_horizon_secs: i64,
}

impl GenerationWatermark {
    fn from_cache(cache: &OfflineCatalogCache) -> Self {
        let max_ttl_horizon = cache
            .captured_at_secs()
            .saturating_add(MAX_OFFLINE_CACHE_TTL_SECS);
        Self {
            generation: cache.generation(),
            replay_horizon_secs: cache.expires_at_secs().max(max_ttl_horizon),
        }
    }

    fn merge(&mut self, other: Self) {
        self.generation = self.generation.max(other.generation);
        self.replay_horizon_secs = self.replay_horizon_secs.max(other.replay_horizon_secs);
    }
}

/// Bounded in-memory store holding cryptographically authenticated, isolated per-session offline
/// portal catalog caches with monotonic anti-rollback generation tracking and restart-safe
/// authenticated checkpoint export/hydration.
///
/// # Anti-rollback and persistence contract
///
/// - Only [`VerifiedOfflineCatalogCache`] snapshots authenticated by an authorized
///   [`SelfServiceSignerPurpose::CatalogCachePublisher`] may be admitted via
///   [`SessionCacheStore::put`].
/// - [`SelfServiceSignerPurpose::CatalogCachePublisher`] instances must issue strictly monotonic
///   snapshot generations per `(tenant_id, user_id, device_id)` with non-decreasing capture times
///   across session rotations and purges. Every successful [`SessionCacheStore::put`] enforces
///   strict monotonicity against both the session watermark and the running per-device maximum
///   (`device_generation_floors`, bounded by [`MAX_DEVICE_GENERATION_FLOORS`]), so out-of-order
///   snapshots across sibling sessions fail closed consistently with
///   [`SelfServiceError::CacheRollbackDetected`] regardless of compaction, purges, or checkpoint
///   persistence.
/// - In-memory per-session watermarks (`highest_generations`, bounded by
///   [`MAX_GENERATION_WATERMARKS`]) and per-device running-maximum floors
///   (`device_generation_floors`, bounded by [`MAX_DEVICE_GENERATION_FLOORS`]) hold live memory
///   state within a process lifetime.
/// - To survive process restarts without rollback, [`SessionCacheStore::new`] and
///   [`Default::default`] fail closed until each tenant hydrates an authenticated
///   [`VerifiedCacheFloorCheckpoint`] (signed by a control-plane
///   [`SelfServiceSignerPurpose::CacheCheckpointAuthority`]) verified against a rollback-protected
///   [`TrustedCheckpointAnchor`] via [`SessionCacheStore::from_hydrated_checkpoint`] or
///   [`SessionCacheStore::hydrate_floor_checkpoint`].
/// - Non-restart-safe ephemeral test construction (`SessionCacheStore::new_ephemeral_unhydrated`)
///   is gated behind the dev-only `test-support` feature (enforced by workspace policy so
///   production builds cannot enable it).
/// - Each watermark and per-device floor tracks a conservative replay-expiry horizon
///   (`captured_at_secs + MAX_OFFLINE_CACHE_TTL_SECS`); entries whose horizon has elapsed at
///   `now_secs` (and whose device has no active cache) cannot cover any unexpired snapshot and are
///   safely reclaimed by [`SessionCacheStore::purge_expired`] and during capacity reclamation so
///   long-term device churn never permanently exhausts floor capacity.
/// - Per-tenant hydrated checkpoint generations (`hydrated_checkpoint_generations`, bounded by
///   [`MAX_HYDRATED_TENANTS`]) are retained for the lifetime of the store so expiring cache floors
///   never erase checkpoint replay protection; see [`MAX_HYDRATED_TENANTS`] for sizing guidance.
#[derive(Debug, Clone)]
pub struct SessionCacheStore {
    caches: BTreeMap<SessionCacheKey, VerifiedOfflineCatalogCache>,
    highest_generations: BTreeMap<SessionCacheKey, GenerationWatermark>,
    device_generation_floors: BTreeMap<DeviceCacheKey, GenerationWatermark>,
    hydrated_checkpoint_generations: BTreeMap<TenantId, u64>,
    require_floor_hydration: bool,
}

impl Default for SessionCacheStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionCacheStore {
    /// Create an empty restart-safe session cache store that fails closed with
    /// [`SelfServiceError::CacheRollbackDetected`] on [`SessionCacheStore::put`] for any tenant
    /// until an authenticated [`VerifiedCacheFloorCheckpoint`] verified against a
    /// [`TrustedCheckpointAnchor`] has been hydrated via
    /// [`SessionCacheStore::hydrate_floor_checkpoint`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            caches: BTreeMap::new(),
            highest_generations: BTreeMap::new(),
            device_generation_floors: BTreeMap::new(),
            hydrated_checkpoint_generations: BTreeMap::new(),
            require_floor_hydration: true,
        }
    }

    /// Create an explicitly ephemeral in-memory session cache store that does not require
    /// cross-restart floor checkpoint hydration prior to [`SessionCacheStore::put`].
    ///
    /// Gated behind the dev-only `test-support` feature (and unit tests) so restartable
    /// production services cannot accidentally bypass cross-restart floor hydration. Production
    /// services MUST use [`SessionCacheStore::new`] or
    /// [`SessionCacheStore::from_hydrated_checkpoint`] backed by a rollback-protected
    /// [`TrustedCheckpointAnchor`].
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub const fn new_ephemeral_unhydrated() -> Self {
        Self {
            caches: BTreeMap::new(),
            highest_generations: BTreeMap::new(),
            device_generation_floors: BTreeMap::new(),
            hydrated_checkpoint_generations: BTreeMap::new(),
            require_floor_hydration: false,
        }
    }

    /// Create a restart-safe session cache store (enforcing floor hydration) pre-hydrated with
    /// `checkpoint` verified against `anchor` at `now_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError`] if hydrating `checkpoint` against `anchor` fails.
    pub fn from_hydrated_checkpoint(
        checkpoint: &VerifiedCacheFloorCheckpoint,
        anchor: &TrustedCheckpointAnchor,
        now_secs: i64,
    ) -> Result<Self, SelfServiceError> {
        let mut store = Self::new();
        store.hydrate_floor_checkpoint(checkpoint, anchor, now_secs)?;
        Ok(store)
    }

    /// Return whether `tenant_id` has hydrated at least one authenticated floor checkpoint.
    #[must_use]
    pub fn is_tenant_hydrated(&self, tenant_id: &TenantId) -> bool {
        self.hydrated_checkpoint_generations.contains_key(tenant_id)
    }

    /// Return the number of distinct tenants currently tracked as hydrated (bounded by
    /// [`MAX_HYDRATED_TENANTS`]).
    #[must_use]
    pub fn hydrated_tenant_len(&self) -> usize {
        self.hydrated_checkpoint_generations.len()
    }

    /// Return the number of currently stored session caches.
    #[must_use]
    pub fn len(&self) -> usize {
        self.caches.len()
    }

    /// Return `true` when no session caches are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.caches.is_empty()
    }

    /// Return the number of tracked per-session generation watermarks.
    #[must_use]
    pub fn watermark_len(&self) -> usize {
        self.highest_generations.len()
    }

    /// Return the number of tracked non-zero per-device anti-rollback generation floors.
    #[must_use]
    pub fn device_floor_len(&self) -> usize {
        self.device_generation_floors.len()
    }

    /// Return the active per-device anti-rollback generation floor for `session`, if any.
    #[must_use]
    pub fn highest_generation(&self, session: &SessionContext) -> Option<u64> {
        let device_key = DeviceCacheKey::from_session(session);
        let floor = self.effective_floor(&device_key);
        (floor > 0).then_some(floor)
    }

    /// Export a canonical, tenant-scoped [`CacheFloorCheckpoint`] capturing all unexpired
    /// per-device anti-rollback generation floors for durable signed persistence across restarts.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] if `checkpoint_generation == 0` or canonical
    /// encoding/digest errors.
    pub fn export_floor_checkpoint(
        &self,
        tenant_id: &TenantId,
        publisher: PrincipalId,
        checkpoint_generation: u64,
        now_secs: i64,
    ) -> Result<CacheFloorCheckpoint, SelfServiceError> {
        if checkpoint_generation == 0 {
            return Err(SelfServiceError::InvalidField {
                field: "cache_floor_checkpoint.checkpoint_generation",
            });
        }

        let mut floors: Vec<CacheFloorRecord> = self
            .device_generation_floors
            .iter()
            .filter(|(device_key, wm)| {
                &device_key.tenant_id == tenant_id && wm.replay_horizon_secs > now_secs
            })
            .map(|(device_key, wm)| CacheFloorRecord {
                tenant_id: device_key.tenant_id.clone(),
                user_id: device_key.user_id.clone(),
                device_id: device_key.device_id.clone(),
                min_generation: wm.generation,
                replay_horizon_secs: wm.replay_horizon_secs,
            })
            .collect();
        floors.sort();

        let payload = encode_cache_floor_checkpoint_payload(
            tenant_id,
            &publisher,
            checkpoint_generation,
            now_secs,
            &floors,
        )?;
        let checkpoint_digest = try_sha256(&payload)?;
        Ok(CacheFloorCheckpoint {
            tenant_id: tenant_id.clone(),
            publisher,
            checkpoint_generation,
            captured_at_secs: now_secs,
            floors,
            checkpoint_digest,
        })
    }

    /// Hydrate monotonic per-device anti-rollback generation floors from an authenticated
    /// [`VerifiedCacheFloorCheckpoint`] verified against a rollback-protected
    /// [`TrustedCheckpointAnchor`] at `now_secs`.
    ///
    /// Enforces:
    /// 1. Exact tenant binding between `checkpoint` and `anchor`.
    /// 2. Currentness against `anchor` ([`TrustedCheckpointAnchor::ExactCheckpoint`] generation +
    ///    digest pin or [`TrustedCheckpointAnchor::MinimumGeneration`] lower bound obtained from
    ///    rollback-protected persistence or a fresh authenticated authority, never a static
    ///    hardcoded floor across restarts) so replaying an older authentic checkpoint after
    ///    restart fails closed with [`SelfServiceError::CacheRollbackDetected`].
    /// 3. Strictly monotonic in-process `checkpoint_generation` per tenant.
    /// 4. Checkpoint timestamp freshness (`captured_at_secs <= now_secs` and
    ///    `now_secs - captured_at_secs <= MAX_CHECKPOINT_AGE_SECS`).
    /// 5. Bounded store-lifetime distinct hydrated tenants ([`MAX_HYDRATED_TENANTS`]) checked
    ///    atomically before any floor reclamation or state mutation; entries are intentionally
    ///    retained across device-floor expiry so checkpoint replay protection is never weakened,
    ///    and already-hydrated tenants may continue hydrating higher generations at capacity.
    ///
    /// Floors are merged monotonically (never lowered) and already-expired floors
    /// (`replay_horizon_secs <= now_secs`) are skipped without consuming floor capacity.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::TenantMismatch`] if `checkpoint` and `anchor` refer to
    /// different tenants, [`SelfServiceError::InvalidField`] if the anchor contains a zero
    /// generation or `checkpoint.captured_at_secs() > now_secs`,
    /// [`SelfServiceError::DeadlinePassed`] if the checkpoint exceeds [`MAX_CHECKPOINT_AGE_SECS`],
    /// [`SelfServiceError::CacheRollbackDetected`] if `checkpoint` fails the anchor currentness
    /// check or does not strictly exceed the last hydrated checkpoint generation for the tenant,
    /// or [`SelfServiceError::CapacityExceeded`] if admitting an unseen tenant would exceed
    /// [`MAX_HYDRATED_TENANTS`] or admitting new unexpired device floors would exceed
    /// [`MAX_DEVICE_GENERATION_FLOORS`].
    pub fn hydrate_floor_checkpoint(
        &mut self,
        checkpoint: &VerifiedCacheFloorCheckpoint,
        anchor: &TrustedCheckpointAnchor,
        now_secs: i64,
    ) -> Result<(), SelfServiceError> {
        let tenant_id = checkpoint.tenant_id();
        if tenant_id != anchor.tenant_id() {
            return Err(SelfServiceError::TenantMismatch);
        }
        let prev_gen = self
            .hydrated_checkpoint_generations
            .get(tenant_id)
            .copied()
            .unwrap_or(0);
        match anchor {
            TrustedCheckpointAnchor::ExactCheckpoint {
                expected_generation,
                expected_digest,
                ..
            } => {
                if *expected_generation == 0 {
                    return Err(SelfServiceError::InvalidField {
                        field: "trusted_checkpoint_anchor.expected_generation",
                    });
                }
                if checkpoint.checkpoint_generation() != *expected_generation
                    || checkpoint.checkpoint_digest() != *expected_digest
                {
                    return Err(SelfServiceError::CacheRollbackDetected);
                }
            }
            TrustedCheckpointAnchor::MinimumGeneration { min_generation, .. } => {
                if *min_generation == 0 {
                    return Err(SelfServiceError::InvalidField {
                        field: "trusted_checkpoint_anchor.min_generation",
                    });
                }
                if checkpoint.checkpoint_generation() < *min_generation {
                    return Err(SelfServiceError::CacheRollbackDetected);
                }
            }
        }
        if checkpoint.checkpoint_generation() <= prev_gen {
            return Err(SelfServiceError::CacheRollbackDetected);
        }
        if checkpoint.captured_at_secs() > now_secs {
            return Err(SelfServiceError::InvalidField {
                field: "cache_floor_checkpoint.captured_at_secs",
            });
        }
        let checkpoint_age = now_secs
            .checked_sub(checkpoint.captured_at_secs())
            .ok_or(SelfServiceError::DeadlinePassed)?;
        if checkpoint_age > MAX_CHECKPOINT_AGE_SECS {
            return Err(SelfServiceError::DeadlinePassed);
        }
        if !self.hydrated_checkpoint_generations.contains_key(tenant_id)
            && self.hydrated_checkpoint_generations.len() >= MAX_HYDRATED_TENANTS
        {
            return Err(SelfServiceError::CapacityExceeded {
                resource: "session_cache_store.hydrated_tenants",
                limit: MAX_HYDRATED_TENANTS,
            });
        }

        let expired_floors = self.expired_reclaimable_device_floors(now_secs);
        let expired_set: BTreeSet<&DeviceCacheKey> = expired_floors.iter().collect();

        let mut live_devices: BTreeSet<DeviceCacheKey> = self
            .device_generation_floors
            .keys()
            .filter(|k| !expired_set.contains(*k))
            .cloned()
            .collect();
        for record in checkpoint.floors() {
            if record.replay_horizon_secs <= now_secs {
                continue;
            }
            let _ = live_devices.insert(DeviceCacheKey {
                tenant_id: record.tenant_id.clone(),
                user_id: record.user_id.clone(),
                device_id: record.device_id.clone(),
            });
        }
        if live_devices.len() > MAX_DEVICE_GENERATION_FLOORS {
            return Err(SelfServiceError::CapacityExceeded {
                resource: "session_cache_store.device_floors",
                limit: MAX_DEVICE_GENERATION_FLOORS,
            });
        }

        for expired_key in expired_floors {
            let _ = self.device_generation_floors.remove(&expired_key);
        }
        self.highest_generations
            .retain(|key, wm| self.caches.contains_key(key) || wm.replay_horizon_secs > now_secs);
        for record in checkpoint.floors() {
            if record.replay_horizon_secs <= now_secs {
                continue;
            }
            let device_key = DeviceCacheKey {
                tenant_id: record.tenant_id.clone(),
                user_id: record.user_id.clone(),
                device_id: record.device_id.clone(),
            };
            let incoming = GenerationWatermark {
                generation: record.min_generation,
                replay_horizon_secs: record.replay_horizon_secs,
            };
            self.device_generation_floors
                .entry(device_key)
                .and_modify(|existing| existing.merge(incoming))
                .or_insert(incoming);
        }
        let _ = self
            .hydrated_checkpoint_generations
            .insert(tenant_id.clone(), checkpoint.checkpoint_generation());
        Ok(())
    }

    /// Store or replace a cryptographically authenticated session-bound offline catalog cache at
    /// `now_secs`.
    ///
    /// Enforces (before mutating any store state):
    /// 1. Floor hydration for the snapshot's tenant when enabled.
    /// 2. Zero future capture skew (`cache.captured_at_secs() <= now_secs`), rejecting
    ///    future-dated snapshots with [`SelfServiceError::InvalidField`]
    ///    (`"offline_cache.captured_at_secs"`) matching checkpoint hydration and cache inspection.
    /// 3. Freshness (`now_secs < cache.expires_at_secs()`), rejecting expired snapshots with
    ///    [`SelfServiceError::DeadlinePassed`].
    /// 4. Strict generation monotonicity (`cache.generation() > effective_floor`) against both the
    ///    per-session watermark and the authoritative per-`(tenant_id, user_id, device_id)`
    ///    running-maximum floor (`device_generation_floors`), updated on every successful
    ///    admission so cross-session ordering is identical before and after compaction, purges, or
    ///    checkpoint persistence.
    /// 5. Atomic capacity bounds ([`MAX_CACHED_SESSIONS`], [`MAX_GENERATION_WATERMARKS`], and
    ///    [`MAX_DEVICE_GENERATION_FLOORS`]), reclaiming elapsed replay horizons
    ///    (`replay_horizon_secs <= now_secs`) and compacting inactive session watermarks only
    ///    after confirming the resulting live device count fits within
    ///    [`MAX_DEVICE_GENERATION_FLOORS`].
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] (`"offline_cache.captured_at_secs"`) if
    /// `cache.captured_at_secs() > now_secs`, [`SelfServiceError::DeadlinePassed`] if `cache` is
    /// already expired at `now_secs`, [`SelfServiceError::CacheRollbackDetected`] if floor
    /// hydration is required and missing for the tenant or `cache.generation()` does not strictly
    /// exceed the effective per-session/per-device anti-rollback floor, or
    /// [`SelfServiceError::CapacityExceeded`] if admitting the cache would exceed
    /// [`MAX_CACHED_SESSIONS`] or [`MAX_DEVICE_GENERATION_FLOORS`].
    pub fn put(
        &mut self,
        cache: VerifiedOfflineCatalogCache,
        now_secs: i64,
    ) -> Result<(), SelfServiceError> {
        if self.require_floor_hydration
            && !self
                .hydrated_checkpoint_generations
                .contains_key(cache.tenant_id())
        {
            return Err(SelfServiceError::CacheRollbackDetected);
        }
        if cache.captured_at_secs() > now_secs {
            return Err(SelfServiceError::InvalidField {
                field: "offline_cache.captured_at_secs",
            });
        }
        if now_secs >= cache.expires_at_secs() {
            return Err(SelfServiceError::DeadlinePassed);
        }

        let key = SessionCacheKey::from_cache(cache.as_cache());
        let device_key = DeviceCacheKey::from_cache(cache.as_cache());
        let generation = cache.generation();
        let incoming_wm = GenerationWatermark::from_cache(cache.as_cache());

        let effective_floor = self.effective_floor(&device_key);
        if generation <= effective_floor {
            return Err(SelfServiceError::CacheRollbackDetected);
        }
        if !self.caches.contains_key(&key) && self.caches.len() >= MAX_CACHED_SESSIONS {
            return Err(SelfServiceError::CapacityExceeded {
                resource: "session_cache_store",
                limit: MAX_CACHED_SESSIONS,
            });
        }

        let needs_watermark_compaction = !self.highest_generations.contains_key(&key)
            && self.highest_generations.len() >= MAX_GENERATION_WATERMARKS;
        let needs_device_floor_slot = !self.device_generation_floors.contains_key(&device_key)
            && self.device_generation_floors.len() >= MAX_DEVICE_GENERATION_FLOORS;

        if needs_watermark_compaction || needs_device_floor_slot {
            let expired_floors = self.expired_reclaimable_device_floors(now_secs);
            let expired_floor_set: BTreeSet<&DeviceCacheKey> = expired_floors.iter().collect();

            let mut live_devices: BTreeSet<DeviceCacheKey> = self
                .device_generation_floors
                .keys()
                .filter(|k| !expired_floor_set.contains(*k))
                .cloned()
                .collect();
            let _ = live_devices.insert(device_key.clone());
            if live_devices.len() > MAX_DEVICE_GENERATION_FLOORS {
                return Err(SelfServiceError::CapacityExceeded {
                    resource: "session_cache_store.device_floors",
                    limit: MAX_DEVICE_GENERATION_FLOORS,
                });
            }

            for expired_key in expired_floors {
                let _ = self.device_generation_floors.remove(&expired_key);
            }
            if needs_watermark_compaction {
                self.highest_generations
                    .retain(|existing_key, _| self.caches.contains_key(existing_key));
            } else {
                self.highest_generations.retain(|existing_key, wm| {
                    self.caches.contains_key(existing_key) || wm.replay_horizon_secs > now_secs
                });
            }
        }

        let _ = self.caches.insert(key.clone(), cache);
        self.highest_generations
            .entry(key)
            .and_modify(|existing| existing.merge(incoming_wm))
            .or_insert(incoming_wm);
        self.device_generation_floors
            .entry(device_key)
            .and_modify(|floor| floor.merge(incoming_wm))
            .or_insert(incoming_wm);
        Ok(())
    }

    /// Inspect the cached portal catalog for `active_session` at `now_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::NotFound`] if no cache exists for `active_session`, or any
    /// validation/freshness error from [`OfflineCatalogCache::inspect`].
    pub fn inspect(
        &self,
        active_session: &SessionContext,
        now_secs: i64,
    ) -> Result<&[PortalCatalogEntry], SelfServiceError> {
        active_session.validate()?;
        let key = SessionCacheKey::from_session(active_session);
        let cache = self.caches.get(&key).ok_or(SelfServiceError::NotFound)?;
        cache.inspect(active_session, now_secs)
    }

    /// Purge the cached catalog for a single session (for example on user logoff or forced cache
    /// refresh) while retaining its anti-rollback generation watermark so older unexpired
    /// snapshots for that session cannot be replayed.
    ///
    /// Returns `true` if a cache entry was removed.
    pub fn purge_session(&mut self, session: &SessionContext) -> bool {
        let key = SessionCacheKey::from_session(session);
        self.caches.remove(&key).is_some()
    }

    /// Purge all cached catalogs belonging to `(tenant_id, user_id)` across all devices/sessions
    /// at `now_secs`, folding unexpired per-session watermarks into non-zero per-device
    /// anti-rollback floors while reclaiming already-expired watermarks and floors.
    ///
    /// Returns the number of removed session caches.
    pub fn purge_user_sessions(
        &mut self,
        tenant_id: &TenantId,
        user_id: &PrincipalId,
        now_secs: i64,
    ) -> usize {
        let before = self.caches.len();
        self.caches
            .retain(|key, _| &key.tenant_id != tenant_id || &key.user_id != user_id);

        for expired_key in self.expired_reclaimable_device_floors(now_secs) {
            let _ = self.device_generation_floors.remove(&expired_key);
        }

        self.highest_generations
            .retain(|key, _| &key.tenant_id != tenant_id || &key.user_id != user_id);
        before.saturating_sub(self.caches.len())
    }

    /// Purge all expired caches at `now_secs` and safely reclaim any inactive per-session
    /// watermarks and per-device floors whose replay-expiry horizon (`replay_horizon_secs <=
    /// now_secs`) has elapsed so no covered snapshot can still be valid or replayed.
    ///
    /// Active unexpired replay horizons are preserved so older unexpired snapshots cannot be
    /// replayed after cache expiration cleanup.
    ///
    /// Returns the number of removed session caches.
    pub fn purge_expired(&mut self, now_secs: i64) -> usize {
        let before = self.caches.len();
        self.caches
            .retain(|_, cache| now_secs < cache.expires_at_secs());
        self.highest_generations
            .retain(|key, wm| self.caches.contains_key(key) || wm.replay_horizon_secs > now_secs);
        for expired_key in self.expired_reclaimable_device_floors(now_secs) {
            let _ = self.device_generation_floors.remove(&expired_key);
        }
        before.saturating_sub(self.caches.len())
    }

    fn expired_reclaimable_device_floors(&self, now_secs: i64) -> Vec<DeviceCacheKey> {
        let active_devices: BTreeSet<DeviceCacheKey> = self
            .caches
            .keys()
            .map(DeviceCacheKey::from_session_key)
            .collect();
        self.device_generation_floors
            .iter()
            .filter(|(device_key, wm)| {
                wm.replay_horizon_secs <= now_secs && !active_devices.contains(*device_key)
            })
            .map(|(device_key, _)| device_key.clone())
            .collect()
    }

    fn effective_floor(&self, device_key: &DeviceCacheKey) -> u64 {
        self.device_generation_floors
            .get(device_key)
            .map_or(0, |wm| wm.generation)
    }
}

fn validate_floor_records(
    tenant_id: &TenantId,
    floors: &[CacheFloorRecord],
) -> Result<(), SelfServiceError> {
    if floors.len() > MAX_DEVICE_GENERATION_FLOORS {
        return Err(SelfServiceError::CapacityExceeded {
            resource: "cache_floor_checkpoint.floors",
            limit: MAX_DEVICE_GENERATION_FLOORS,
        });
    }
    let mut seen: BTreeSet<(&PrincipalId, &str)> = BTreeSet::new();
    for floor in floors {
        if &floor.tenant_id != tenant_id {
            return Err(SelfServiceError::TenantMismatch);
        }
        floor.validate()?;
        if !seen.insert((&floor.user_id, floor.device_id.as_str())) {
            return Err(SelfServiceError::InvalidField {
                field: "cache_floor_checkpoint.duplicate_device",
            });
        }
    }
    Ok(())
}

fn validate_cache_entries(
    tenant_id: &TenantId,
    entries: &[PortalCatalogEntry],
) -> Result<(), SelfServiceError> {
    if entries.len() > MAX_CATALOG_ITEMS_PER_PROJECTION {
        return Err(SelfServiceError::CapacityExceeded {
            resource: "offline_cache.entries",
            limit: MAX_CATALOG_ITEMS_PER_PROJECTION,
        });
    }
    let mut seen_item_ids: BTreeSet<&str> = BTreeSet::new();
    for entry in entries {
        if &entry.tenant_id != tenant_id {
            return Err(SelfServiceError::TenantMismatch);
        }
        entry.validate()?;
        if !seen_item_ids.insert(entry.item_id.as_str()) {
            return Err(SelfServiceError::InvalidField {
                field: "offline_cache.duplicate_item_id",
            });
        }
    }
    Ok(())
}

fn compute_entry_digest(entry: &PortalCatalogEntry) -> Result<Sha256Digest, SelfServiceError> {
    let mut obj = BTreeMap::new();
    let _ = obj.insert(
        "domain".to_owned(),
        JsonValue::String(OFFLINE_CACHE_ENTRY_DIGEST_DOMAIN.to_owned()),
    );
    let _ = obj.insert(
        "item_id".to_owned(),
        JsonValue::String(entry.item_id.clone()),
    );
    let _ = obj.insert(
        "item_revision".to_owned(),
        JsonValue::String(entry.item_revision.to_string()),
    );
    let _ = obj.insert("title".to_owned(), JsonValue::String(entry.title.clone()));
    let _ = obj.insert(
        "content_digest".to_owned(),
        JsonValue::String(entry.content_digest.to_hex()),
    );
    let _ = obj.insert(
        "assignment_id".to_owned(),
        JsonValue::String(entry.assignment_id.clone()),
    );
    let _ = obj.insert(
        "entitlement_revision".to_owned(),
        JsonValue::String(entry.entitlement_revision.to_string()),
    );
    let _ = obj.insert(
        "context".to_owned(),
        JsonValue::String(entry.context.as_str().to_owned()),
    );
    let _ = obj.insert(
        "runner_route".to_owned(),
        JsonValue::String(entry.runner_route.as_str().to_owned()),
    );
    let approval_str = match entry.approval_policy {
        ApprovalPolicy::AutoApproved => "auto".to_owned(),
        ApprovalPolicy::IndependentQuorum { required_approvers } => {
            format!("quorum:{required_approvers}")
        }
    };
    let _ = obj.insert(
        "approval_policy".to_owned(),
        JsonValue::String(approval_str),
    );
    let _ = obj.insert(
        "requires_restart".to_owned(),
        JsonValue::Bool(entry.requires_restart),
    );
    let _ = obj.insert(
        "recovery_class".to_owned(),
        JsonValue::String(entry.recovery_class.as_str().to_owned()),
    );
    let _ = obj.insert("window_open".to_owned(), JsonValue::Bool(entry.window_open));
    let _ = obj.insert(
        "window_denial_code".to_owned(),
        match entry.window_denial_code {
            Some(code) => JsonValue::String(code.as_str().to_owned()),
            None => JsonValue::Null,
        },
    );
    let _ = obj.insert(
        "schedule_not_before_secs".to_owned(),
        match entry.schedule.not_before_secs {
            Some(ts) => JsonValue::String(ts.to_string()),
            None => JsonValue::Null,
        },
    );
    let _ = obj.insert(
        "schedule_not_after_secs".to_owned(),
        match entry.schedule.not_after_secs {
            Some(ts) => JsonValue::String(ts.to_string()),
            None => JsonValue::Null,
        },
    );
    let _ = obj.insert(
        "schedule_deadline_secs".to_owned(),
        match entry.schedule.deadline_secs {
            Some(ts) => JsonValue::String(ts.to_string()),
            None => JsonValue::Null,
        },
    );
    let encoded = JsonValue::Object(obj).to_canonical_string()?;
    Ok(try_sha256(encoded.as_bytes())?)
}

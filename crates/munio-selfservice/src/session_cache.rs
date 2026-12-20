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
use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::{PrincipalId, TenantId};
use munio_contracts::mcj1::JsonValue;
use munio_crypto::digest::try_sha256;
use munio_crypto::registry::PolicyDecision;
use munio_crypto::verify::CoSignatureEnvelope;

use crate::crypto::{
    AuthorizedSelfServiceSigner, SelfServiceCryptoContext, SelfServiceSignerPurpose, TrustedNow,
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

/// Maximum number of concurrent session caches permitted for any single tenant inside a shared
/// [`SessionCacheStore`].
pub const MAX_CACHED_SESSIONS_PER_TENANT: usize = 256;

/// Maximum number of `(tenant_id, user_id, device_id)` anti-rollback generation floors retained
/// in [`SessionCacheStore`].
pub const MAX_DEVICE_GENERATION_FLOORS: usize = 4_096;

/// Maximum number of `(tenant_id, user_id, device_id)` anti-rollback generation floors permitted
/// for any single tenant inside a shared [`SessionCacheStore`].
pub const MAX_DEVICE_GENERATION_FLOORS_PER_TENANT: usize = 1_024;

/// Configurable store-wide and per-tenant isolation bounds for [`SessionCacheStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionCacheLimits {
    /// Maximum total concurrent session caches across all tenants (`1..=MAX_CACHED_SESSIONS`).
    pub max_cached_sessions: usize,
    /// Maximum concurrent session caches permitted for any single tenant
    /// (`1..=max_cached_sessions`).
    pub max_cached_sessions_per_tenant: usize,
    /// Maximum total per-device anti-rollback generation floors across all tenants
    /// (`1..=MAX_DEVICE_GENERATION_FLOORS`).
    pub max_device_generation_floors: usize,
    /// Maximum per-device anti-rollback generation floors permitted for any single tenant
    /// (`1..=MAX_DEVICE_GENERATION_FLOORS_PER_TENANT.min(max_device_generation_floors)`).
    pub max_device_generation_floors_per_tenant: usize,
    /// Maximum distinct hydrated tenants tracked over the lifetime of the store
    /// (`1..=MAX_HYDRATED_TENANTS`).
    pub max_hydrated_tenants: usize,
}

impl Default for SessionCacheLimits {
    fn default() -> Self {
        Self {
            max_cached_sessions: MAX_CACHED_SESSIONS,
            max_cached_sessions_per_tenant: MAX_CACHED_SESSIONS_PER_TENANT,
            max_device_generation_floors: MAX_DEVICE_GENERATION_FLOORS,
            max_device_generation_floors_per_tenant: MAX_DEVICE_GENERATION_FLOORS_PER_TENANT,
            max_hydrated_tenants: MAX_HYDRATED_TENANTS,
        }
    }
}

impl SessionCacheLimits {
    /// Validate that all configured limits are positive and within hard compile-time ceilings.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] if any bound is zero or exceeds its ceiling.
    pub fn validate(self) -> Result<(), SelfServiceError> {
        if self.max_cached_sessions == 0 || self.max_cached_sessions > MAX_CACHED_SESSIONS {
            return Err(SelfServiceError::InvalidField {
                field: "session_cache_limits.max_cached_sessions",
            });
        }
        if self.max_cached_sessions_per_tenant == 0
            || self.max_cached_sessions_per_tenant > self.max_cached_sessions
        {
            return Err(SelfServiceError::InvalidField {
                field: "session_cache_limits.max_cached_sessions_per_tenant",
            });
        }
        if self.max_device_generation_floors == 0
            || self.max_device_generation_floors > MAX_DEVICE_GENERATION_FLOORS
        {
            return Err(SelfServiceError::InvalidField {
                field: "session_cache_limits.max_device_generation_floors",
            });
        }
        if self.max_device_generation_floors_per_tenant == 0
            || self.max_device_generation_floors_per_tenant
                > MAX_DEVICE_GENERATION_FLOORS_PER_TENANT
            || self.max_device_generation_floors_per_tenant > self.max_device_generation_floors
        {
            return Err(SelfServiceError::InvalidField {
                field: "session_cache_limits.max_device_generation_floors_per_tenant",
            });
        }
        if self.max_hydrated_tenants == 0 || self.max_hydrated_tenants > MAX_HYDRATED_TENANTS {
            return Err(SelfServiceError::InvalidField {
                field: "session_cache_limits.max_hydrated_tenants",
            });
        }
        Ok(())
    }
}

/// Maximum number of distinct hydrated tenants tracked over the lifetime of a
/// [`SessionCacheStore`].
///
/// Prevents unbounded memory growth in per-tenant checkpoint-generation tracking when empty-floor
/// checkpoints are hydrated across many tenants. Because forgetting a tenant's last hydrated
/// checkpoint generation when its individual device floors expire would weaken checkpoint replay
/// protection (allowing replay of an older authentic checkpoint), hydrated tenant entries are not
/// automatically evicted; this constant therefore bounds distinct hydrated tenants over the
/// store's lifetime (already-hydrated tenants may continue hydrating higher checkpoint
/// generations at capacity).
///
/// # Deployment sharding guidance
///
/// Deployments serving more than `MAX_HYDRATED_TENANTS` distinct tenants over a single process
/// lifetime MUST partition tenants across sharded [`SessionCacheStore`] instances (for example by
/// consistent tenant-ID shard ring) or rotate process instances with fresh rollback-protected
/// [`TrustedCheckpointAnchor`] pins rather than attempting to evict hydrated tenant watermarks in
/// place.
pub const MAX_HYDRATED_TENANTS: usize = 1_024;

/// Exact durably acknowledged tenant checkpoint coordinate used as the compare-and-swap
/// precondition for [`CheckpointAnchorStore::compare_and_swap_checkpoint`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointAnchorCoordinate {
    /// Exact durably acknowledged checkpoint generation (`>= 1`).
    pub checkpoint_generation: u64,
    /// Exact canonical SHA-256 digest of the durably acknowledged checkpoint.
    pub checkpoint_digest: Sha256Digest,
}

/// Durable compare-and-swap persistence boundary for tenant anti-rollback floor checkpoints and
/// their rollback-protected [`TrustedCheckpointAnchor::ExactCheckpoint`] pins.
///
/// Implementations MUST atomically persist `checkpoint` and advance the tenant's durable
/// checkpoint anchor **if and only if** the tenant's currently persisted checkpoint coordinate
/// matches `expected_prior`:
/// - `Some(prior)`: the persisted checkpoint for `checkpoint.tenant_id()` has exact generation
///   `prior.checkpoint_generation` and exact digest `prior.checkpoint_digest`, and
///   `checkpoint.checkpoint_generation() == prior.checkpoint_generation + 1`.
/// - `None`: no checkpoint has ever been persisted for `checkpoint.tenant_id()`, and
///   `checkpoint.checkpoint_generation() == 1`.
///
/// If a concurrent writer or sibling replica has already persisted a different successor at the
/// same generation (for example a winning admission carrying a higher per-device floor), the
/// store MUST leave the winning checkpoint and anchor untouched and fail closed with
/// [`SelfServiceError::CacheRollbackDetected`].
pub trait CheckpointAnchorStore {
    /// Atomically compare-and-swap the tenant's durable anti-rollback floor checkpoint and return
    /// the newly persisted [`TrustedCheckpointAnchor::ExactCheckpoint`].
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::CacheRollbackDetected`] if `expected_prior` does not match the
    /// currently persisted coordinate or a sibling writer already committed a conflicting
    /// successor, or another [`SelfServiceError`] if durable persistence fails.
    fn compare_and_swap_checkpoint(
        &mut self,
        expected_prior: Option<CheckpointAnchorCoordinate>,
        checkpoint: &VerifiedCacheFloorCheckpoint,
    ) -> Result<TrustedCheckpointAnchor, SelfServiceError>;
}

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

    /// Return the control-plane [`SelfServiceSignerPurpose::CacheCheckpointAuthority`] principal
    /// responsible for signing this floor checkpoint.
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
    policy_decision: PolicyDecision,
}

impl VerifiedCacheFloorCheckpoint {
    /// Authenticate a persisted [`SignedCacheFloorCheckpointEnvelope`] against
    /// `authorized_signers` (`CacheCheckpointAuthority`) and active cryptographic policy `crypto`,
    /// returning an opaque [`VerifiedCacheFloorCheckpoint`].
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError`] if `checkpoint_generation == 0`, floor count exceeds
    /// [`MAX_DEVICE_GENERATION_FLOORS_PER_TENANT`], any floor record is invalid, duplicated, or
    /// crosses a tenant boundary, signer/signature verification fails, or `checkpoint_digest`
    /// mismatches.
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
        let policy_decision = verify_selfservice_envelope(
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
            policy_decision,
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

    /// Return the authorized control-plane
    /// [`SelfServiceSignerPurpose::CacheCheckpointAuthority`] principal that signed this floor
    /// checkpoint.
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

    /// Return the validated cryptographic [`PolicyDecision`] produced when this checkpoint
    /// envelope was authenticated.
    #[must_use]
    pub const fn policy_decision(&self) -> PolicyDecision {
        self.policy_decision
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
    policy_decision: PolicyDecision,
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
        let policy_decision = verify_selfservice_envelope(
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
            policy_decision,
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

    /// Return the validated cryptographic [`PolicyDecision`] produced when this offline catalog
    /// snapshot was authenticated.
    #[must_use]
    pub const fn policy_decision(&self) -> PolicyDecision {
        self.policy_decision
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

static NEXT_STORE_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);

fn next_store_instance_id() -> u64 {
    NEXT_STORE_INSTANCE_ID.fetch_add(1, Ordering::Relaxed)
}

/// Opaque, single-use staged offline catalog cache admission produced by
/// [`SessionCacheStore::prepare_put`] and consumed by [`SessionCacheStore::commit_put`].
///
/// Enforces durable anti-rollback floor persistence before any in-memory cache or floor mutation:
/// callers must obtain an authenticated [`VerifiedCacheFloorCheckpoint`] matching
/// [`PendingCacheAdmission::checkpoint`] from a control-plane
/// [`SelfServiceSignerPurpose::CacheCheckpointAuthority`] and durably persist it together with its
/// rollback-protected [`TrustedCheckpointAnchor::ExactCheckpoint`] before committing the
/// admission.
///
/// All fields are private and `Clone` is intentionally omitted so callers outside
/// `munio-selfservice` cannot forge, duplicate, or replay a staged admission across store
/// instances or interleaved checkpoint generations. Opacity is enforced by diagnostic-checked
/// compile-fail tests with positive setup controls in `tests/privacy_compile_fail.rs`.
#[derive(Debug, PartialEq, Eq)]
pub struct PendingCacheAdmission {
    store_instance_id: u64,
    expected_prior_checkpoint_generation: u64,
    expected_prior_checkpoint_digest: Option<Sha256Digest>,
    cache: VerifiedOfflineCatalogCache,
    checkpoint: CacheFloorCheckpoint,
}

impl PendingCacheAdmission {
    /// Return the authenticated offline catalog snapshot staged for admission.
    #[must_use]
    pub const fn cache(&self) -> &VerifiedOfflineCatalogCache {
        &self.cache
    }

    /// Return the unsigned [`CacheFloorCheckpoint`] capturing the post-admission tenant
    /// anti-rollback floors that must be signed by a
    /// [`SelfServiceSignerPurpose::CacheCheckpointAuthority`] and durably persisted via atomic
    /// compare-and-swap before calling [`SessionCacheStore::commit_put`] (or atomically via
    /// [`SessionCacheStore::persist_and_commit_put`]).
    #[must_use]
    pub const fn checkpoint(&self) -> &CacheFloorCheckpoint {
        &self.checkpoint
    }

    /// Return the tenant checkpoint generation observed when this admission was prepared.
    #[must_use]
    pub const fn expected_prior_checkpoint_generation(&self) -> u64 {
        self.expected_prior_checkpoint_generation
    }

    /// Return the exact prior tenant checkpoint coordinate observed when this admission was
    /// prepared, for use as the compare-and-swap precondition when persisting the successor
    /// checkpoint.
    #[must_use]
    pub fn expected_prior_checkpoint_coordinate(&self) -> Option<CheckpointAnchorCoordinate> {
        self.expected_prior_checkpoint_digest
            .map(|checkpoint_digest| CheckpointAnchorCoordinate {
                checkpoint_generation: self.expected_prior_checkpoint_generation,
                checkpoint_digest,
            })
    }

    /// Return the UTC timestamp in seconds at which this admission was prepared.
    #[must_use]
    pub const fn prepared_at_secs(&self) -> i64 {
        self.checkpoint.captured_at_secs()
    }
}

/// Error returned when committing, persisting, or abandoning a [`PendingCacheAdmission`] fails
/// without consuming the tenant's in-flight reservation, returning the unconsumed token so the
/// caller can explicitly abandon or inspect it.
#[derive(Debug, PartialEq, Eq)]
pub struct PendingCacheAdmissionError {
    /// Underlying validation, compare-and-swap, or persistence error.
    pub error: SelfServiceError,
    /// Unconsumed [`PendingCacheAdmission`] token returned to the caller (boxed to keep `Result`
    /// error frames compact).
    pub pending: Box<PendingCacheAdmission>,
}

impl PendingCacheAdmissionError {
    fn new(error: SelfServiceError, pending: PendingCacheAdmission) -> Self {
        Self {
            error,
            pending: Box::new(pending),
        }
    }

    /// Consume this error and return the underlying [`SelfServiceError`] alongside the unboxed
    /// [`PendingCacheAdmission`] token.
    #[must_use]
    pub fn into_parts(self) -> (SelfServiceError, PendingCacheAdmission) {
        (self.error, *self.pending)
    }
}

impl fmt::Display for PendingCacheAdmissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.error, f)
    }
}

impl core::error::Error for PendingCacheAdmissionError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.error)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingAdmissionReservation {
    expected_prior_checkpoint_generation: u64,
    expected_prior_checkpoint_digest: Option<Sha256Digest>,
    staged_checkpoint_digest: Sha256Digest,
}

/// Bounded in-memory store holding cryptographically authenticated, isolated per-session offline
/// portal catalog caches with monotonic anti-rollback generation tracking and restart-safe
/// authenticated checkpoint export, hydration, and two-phase durable floor-commit admission.
///
/// # Anti-rollback and persistence contract
///
/// - Only [`VerifiedOfflineCatalogCache`] snapshots authenticated by an authorized
///   [`SelfServiceSignerPurpose::CatalogCachePublisher`] may be admitted, using the two-phase
///   durable floor-commit protocol ([`SessionCacheStore::prepare_put`] followed by
///   [`SessionCacheStore::commit_put`]).
/// - [`SelfServiceSignerPurpose::CatalogCachePublisher`] instances must issue strictly monotonic
///   snapshot generations per `(tenant_id, user_id, device_id)` with non-decreasing capture times
///   across session rotations and purges. Every admission enforces strict monotonicity against the
///   running per-device maximum (`device_generation_floors`, bounded by
///   [`MAX_DEVICE_GENERATION_FLOORS`]), so out-of-order snapshots across sibling sessions fail
///   closed consistently with [`SelfServiceError::CacheRollbackDetected`] regardless of purges or
///   restarts.
/// - [`SessionCacheStore::prepare_put`] validates all admission preconditions, reserves an
///   exclusive per-tenant in-flight admission slot (rejecting sibling [`SessionCacheStore::prepare_put`]
///   or [`SessionCacheStore::hydrate_floor_checkpoint`] calls for the same tenant until the
///   reservation is committed, abandoned, or recovered), and returns an opaque
///   [`PendingCacheAdmission`] carrying the next monotonic [`CacheFloorCheckpoint`] and its exact
///   prior [`CheckpointAnchorCoordinate`]. Callers must have a control-plane
///   [`SelfServiceSignerPurpose::CacheCheckpointAuthority`] sign that exact checkpoint, durably
///   persist it via an atomic compare-and-swap ([`CheckpointAnchorStore::compare_and_swap_checkpoint`]
///   or [`SessionCacheStore::persist_and_commit_put`]) conditioned on the exact prior generation
///   and digest so a losing sibling can never overwrite a winning checkpoint with a lower device
///   floor, and then commit the admission. If persistence fails or is aborted before advancing the
///   durable anchor, callers release the reservation via [`SessionCacheStore::abandon_pending_put`]
///   (proving the prior durable anchor is unchanged) or reconcile via
///   [`SessionCacheStore::recover_pending_put`] against the authoritative durable checkpoint and
///   anchor.
/// - To survive process restarts without rollback, [`SessionCacheStore::new`] and
///   [`Default::default`] fail closed until each tenant hydrates an authenticated
///   [`VerifiedCacheFloorCheckpoint`] (signed by a control-plane
///   [`SelfServiceSignerPurpose::CacheCheckpointAuthority`]) verified against a rollback-protected
///   [`TrustedCheckpointAnchor`] via [`SessionCacheStore::from_hydrated_checkpoint`] or
///   [`SessionCacheStore::hydrate_floor_checkpoint`].
/// - Non-restart-safe ephemeral test helpers (`SessionCacheStore::new_ephemeral_unhydrated` and
///   `SessionCacheStore::put_ephemeral`) are gated behind the dev-only `test-support` feature
///   (enforced by workspace policy so production builds cannot enable them), and `put_ephemeral`
///   still fails closed on any restart-safe store created with [`SessionCacheStore::new`] or
///   [`SessionCacheStore::from_hydrated_checkpoint`].
/// - Each per-device floor tracks a conservative replay-expiry horizon
///   (`captured_at_secs + MAX_OFFLINE_CACHE_TTL_SECS`); entries whose horizon has elapsed at
///   `now_secs` (and whose device has no active cache) cannot cover any unexpired snapshot and are
///   safely reclaimed by [`SessionCacheStore::purge_expired`] and during capacity reclamation so
///   long-term device churn never permanently exhausts floor capacity.
/// - Per-tenant hydrated checkpoint generations (`hydrated_checkpoint_generations`, bounded by
///   [`MAX_HYDRATED_TENANTS`]) are retained for the lifetime of the store so expiring cache floors
///   never erase checkpoint replay protection; see [`MAX_HYDRATED_TENANTS`] for sizing guidance.
#[derive(Debug)]
pub struct SessionCacheStore {
    store_instance_id: u64,
    limits: SessionCacheLimits,
    caches: BTreeMap<SessionCacheKey, VerifiedOfflineCatalogCache>,
    device_generation_floors: BTreeMap<DeviceCacheKey, GenerationWatermark>,
    hydrated_checkpoint_generations: BTreeMap<TenantId, u64>,
    hydrated_checkpoint_digests: BTreeMap<TenantId, Sha256Digest>,
    pending_admissions: BTreeMap<TenantId, PendingAdmissionReservation>,
    last_trusted_now_secs: Option<i64>,
    require_floor_hydration: bool,
}

impl Default for SessionCacheStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionCacheStore {
    /// Create an empty restart-safe session cache store with default [`SessionCacheLimits`] that
    /// fails closed with [`SelfServiceError::CacheRollbackDetected`] on
    /// [`SessionCacheStore::prepare_put`] and [`SessionCacheStore::commit_put`] for any tenant
    /// until an authenticated [`VerifiedCacheFloorCheckpoint`] verified against a
    /// [`TrustedCheckpointAnchor`] has been hydrated via
    /// [`SessionCacheStore::hydrate_floor_checkpoint`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            store_instance_id: next_store_instance_id(),
            limits: SessionCacheLimits::default(),
            caches: BTreeMap::new(),
            device_generation_floors: BTreeMap::new(),
            hydrated_checkpoint_generations: BTreeMap::new(),
            hydrated_checkpoint_digests: BTreeMap::new(),
            pending_admissions: BTreeMap::new(),
            last_trusted_now_secs: None,
            require_floor_hydration: true,
        }
    }

    /// Create an empty restart-safe session cache store configured with explicit store-wide and
    /// per-tenant isolation [`SessionCacheLimits`].
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] if `limits` fails validation.
    pub fn with_limits(limits: SessionCacheLimits) -> Result<Self, SelfServiceError> {
        limits.validate()?;
        Ok(Self {
            store_instance_id: next_store_instance_id(),
            limits,
            caches: BTreeMap::new(),
            device_generation_floors: BTreeMap::new(),
            hydrated_checkpoint_generations: BTreeMap::new(),
            hydrated_checkpoint_digests: BTreeMap::new(),
            pending_admissions: BTreeMap::new(),
            last_trusted_now_secs: None,
            require_floor_hydration: true,
        })
    }

    /// Create an explicitly ephemeral in-memory session cache store that does not require
    /// cross-restart floor checkpoint hydration prior to `SessionCacheStore::put_ephemeral`.
    ///
    /// Gated behind the dev-only `test-support` feature (and unit tests) so restartable
    /// production services cannot accidentally bypass cross-restart floor hydration or durable
    /// two-phase checkpoint commits. Production services MUST use [`SessionCacheStore::new`] or
    /// [`SessionCacheStore::from_hydrated_checkpoint`] paired with
    /// [`SessionCacheStore::prepare_put`] and [`SessionCacheStore::persist_and_commit_put`] (or
    /// [`SessionCacheStore::commit_put`] after compare-and-swap persistence) backed by a
    /// rollback-protected [`TrustedCheckpointAnchor`].
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub fn new_ephemeral_unhydrated() -> Self {
        Self {
            store_instance_id: next_store_instance_id(),
            limits: SessionCacheLimits::default(),
            caches: BTreeMap::new(),
            device_generation_floors: BTreeMap::new(),
            hydrated_checkpoint_generations: BTreeMap::new(),
            hydrated_checkpoint_digests: BTreeMap::new(),
            pending_admissions: BTreeMap::new(),
            last_trusted_now_secs: None,
            require_floor_hydration: false,
        }
    }

    /// Create an explicitly ephemeral in-memory session cache store configured with custom
    /// [`SessionCacheLimits`].
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] if `limits` fails validation.
    #[cfg(any(test, feature = "test-support"))]
    pub fn new_ephemeral_unhydrated_with_limits(
        limits: SessionCacheLimits,
    ) -> Result<Self, SelfServiceError> {
        limits.validate()?;
        Ok(Self {
            store_instance_id: next_store_instance_id(),
            limits,
            caches: BTreeMap::new(),
            device_generation_floors: BTreeMap::new(),
            hydrated_checkpoint_generations: BTreeMap::new(),
            hydrated_checkpoint_digests: BTreeMap::new(),
            pending_admissions: BTreeMap::new(),
            last_trusted_now_secs: None,
            require_floor_hydration: false,
        })
    }

    /// Create a restart-safe session cache store (enforcing floor hydration) pre-hydrated with
    /// `checkpoint` verified against `anchor` at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError`] if hydrating `checkpoint` against `anchor` fails.
    pub fn from_hydrated_checkpoint(
        checkpoint: &VerifiedCacheFloorCheckpoint,
        anchor: &TrustedCheckpointAnchor,
        now: TrustedNow,
    ) -> Result<Self, SelfServiceError> {
        let mut store = Self::new();
        store.hydrate_floor_checkpoint(checkpoint, anchor, now)?;
        Ok(store)
    }

    /// Return the highest trusted wall-clock timestamp observed by this store, if any.
    #[must_use]
    pub const fn last_trusted_now_secs(&self) -> Option<i64> {
        self.last_trusted_now_secs
    }

    fn check_trusted_now_not_rolled_back(&self, now: TrustedNow) -> Result<i64, SelfServiceError> {
        let now_secs = now.secs();
        if self
            .last_trusted_now_secs
            .is_some_and(|prev| now_secs < prev)
        {
            return Err(SelfServiceError::InvalidField {
                field: "session_cache_store.clock_rollback",
            });
        }
        Ok(now_secs)
    }

    fn advance_trusted_now(&mut self, now_secs: i64) {
        self.last_trusted_now_secs = Some(
            self.last_trusted_now_secs
                .map_or(now_secs, |prev| prev.max(now_secs)),
        );
    }

    /// Return whether `tenant_id` has hydrated at least one authenticated floor checkpoint.
    #[must_use]
    pub fn is_tenant_hydrated(&self, tenant_id: &TenantId) -> bool {
        self.hydrated_checkpoint_generations.contains_key(tenant_id)
    }

    /// Return whether `tenant_id` currently holds an uncommitted in-flight
    /// [`PendingCacheAdmission`] reservation.
    #[must_use]
    pub fn has_pending_put(&self, tenant_id: &TenantId) -> bool {
        self.pending_admissions.contains_key(tenant_id)
    }

    /// Return the exact currently hydrated or committed checkpoint coordinate for `tenant_id`, if
    /// any.
    #[must_use]
    pub fn current_checkpoint_anchor(
        &self,
        tenant_id: &TenantId,
    ) -> Option<CheckpointAnchorCoordinate> {
        let checkpoint_generation = self
            .hydrated_checkpoint_generations
            .get(tenant_id)
            .copied()?;
        let checkpoint_digest = self.hydrated_checkpoint_digests.get(tenant_id).copied()?;
        Some(CheckpointAnchorCoordinate {
            checkpoint_generation,
            checkpoint_digest,
        })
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

    /// Return the configured store-wide and per-tenant isolation limits.
    #[must_use]
    pub const fn limits(&self) -> SessionCacheLimits {
        self.limits
    }

    /// Return the number of currently stored session caches belonging to `tenant_id`.
    #[must_use]
    pub fn tenant_cached_session_len(&self, tenant_id: &TenantId) -> usize {
        self.caches
            .keys()
            .filter(|key| &key.tenant_id == tenant_id)
            .count()
    }

    /// Return the number of tracked per-device anti-rollback generation floors belonging to
    /// `tenant_id`.
    #[must_use]
    pub fn tenant_device_floor_len(&self, tenant_id: &TenantId) -> usize {
        self.device_generation_floors
            .keys()
            .filter(|key| &key.tenant_id == tenant_id)
            .count()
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
    /// Rejects wall-clock regression (`now.secs() < last_trusted_now_secs`) before filtering floors.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] if `now` regresses behind the store's trusted
    /// clock high-water mark or `checkpoint_generation == 0`, or canonical encoding/digest errors.
    pub fn export_floor_checkpoint(
        &self,
        tenant_id: &TenantId,
        publisher: PrincipalId,
        checkpoint_generation: u64,
        now: TrustedNow,
    ) -> Result<CacheFloorCheckpoint, SelfServiceError> {
        let now_secs = self.check_trusted_now_not_rolled_back(now)?;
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
        now: TrustedNow,
    ) -> Result<(), SelfServiceError> {
        let now_secs = self.check_trusted_now_not_rolled_back(now)?;
        let tenant_id = checkpoint.tenant_id();
        if tenant_id != anchor.tenant_id() {
            return Err(SelfServiceError::TenantMismatch);
        }
        if self.pending_admissions.contains_key(tenant_id) {
            return Err(SelfServiceError::CacheRollbackDetected);
        }
        self.apply_verified_floor_checkpoint(checkpoint, anchor, now_secs)?;
        self.advance_trusted_now(now_secs);
        Ok(())
    }

    fn apply_verified_floor_checkpoint(
        &mut self,
        checkpoint: &VerifiedCacheFloorCheckpoint,
        anchor: &TrustedCheckpointAnchor,
        now_secs: i64,
    ) -> Result<(), SelfServiceError> {
        let tenant_id = checkpoint.tenant_id();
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
            && self.hydrated_checkpoint_generations.len() >= self.limits.max_hydrated_tenants
        {
            return Err(SelfServiceError::CapacityExceeded {
                resource: "session_cache_store.hydrated_tenants",
                limit: self.limits.max_hydrated_tenants,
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
        let live_tenant_count = live_devices
            .iter()
            .filter(|k| &k.tenant_id == tenant_id)
            .count();
        if live_tenant_count > self.limits.max_device_generation_floors_per_tenant {
            return Err(SelfServiceError::CapacityExceeded {
                resource: "session_cache_store.tenant_device_floors",
                limit: self.limits.max_device_generation_floors_per_tenant,
            });
        }
        if live_devices.len() > self.limits.max_device_generation_floors {
            return Err(SelfServiceError::CapacityExceeded {
                resource: "session_cache_store.device_floors",
                limit: self.limits.max_device_generation_floors,
            });
        }

        for expired_key in expired_floors {
            let _ = self.device_generation_floors.remove(&expired_key);
        }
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
        let _ = self
            .hydrated_checkpoint_digests
            .insert(tenant_id.clone(), checkpoint.checkpoint_digest());
        Ok(())
    }

    /// Stage a cryptographically authenticated session-bound offline catalog cache for two-phase
    /// durable floor-commit admission at `now_secs` and reserve an exclusive per-tenant in-flight
    /// admission slot without mutating cached snapshots or anti-rollback floors.
    ///
    /// Validates every admission invariant up front:
    /// 1. Floor hydration for the snapshot's tenant when enabled, plus [`MAX_HYDRATED_TENANTS`].
    /// 2. Single in-flight admission per tenant (rejecting sibling calls while an earlier
    ///    [`PendingCacheAdmission`] for the same tenant remains uncommitted).
    /// 3. Zero future capture skew (`cache.captured_at_secs() <= now_secs`).
    /// 4. Freshness (`now_secs < cache.expires_at_secs()`).
    /// 5. Strict generation monotonicity (`cache.generation() > effective_floor`) against the
    ///    authoritative per-`(tenant_id, user_id, device_id)` running-maximum floor.
    /// 6. Atomic capacity bounds ([`MAX_CACHED_SESSIONS`] and [`MAX_DEVICE_GENERATION_FLOORS`]),
    ///    accounting for elapsed replay horizons reclaimable at `now_secs`.
    ///
    /// Returns an opaque [`PendingCacheAdmission`] carrying the exact next monotonic
    /// [`CacheFloorCheckpoint`] (`prior_checkpoint_generation + 1`) and the prior
    /// [`CheckpointAnchorCoordinate`]. Callers must obtain an authenticated
    /// [`VerifiedCacheFloorCheckpoint`] from a
    /// [`SelfServiceSignerPurpose::CacheCheckpointAuthority`] and atomically compare-and-swap it
    /// into durable persistence via [`SessionCacheStore::persist_and_commit_put`] (or via an
    /// external compare-and-swap store followed by [`SessionCacheStore::commit_put`]). If
    /// persistence fails or is aborted, release the reservation with
    /// [`SessionCacheStore::abandon_pending_put`] (when the prior durable anchor is unchanged) or
    /// reconcile against the authoritative durable checkpoint via
    /// [`SessionCacheStore::recover_pending_put`].
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] if `cache.captured_at_secs() > now_secs` or the
    /// tenant's checkpoint generation would overflow `u64`, [`SelfServiceError::DeadlinePassed`]
    /// if `cache` is already expired at `now_secs`, [`SelfServiceError::CacheRollbackDetected`] if
    /// floor hydration is required and missing for the tenant, another admission for the tenant is
    /// already in flight, or `cache.generation()` does not strictly exceed the effective
    /// per-device anti-rollback floor, [`SelfServiceError::CapacityExceeded`] if admitting the
    /// cache would exceed [`MAX_HYDRATED_TENANTS`], [`MAX_CACHED_SESSIONS`], or
    /// [`MAX_DEVICE_GENERATION_FLOORS`], or canonical encoding/digest errors.
    pub fn prepare_put(
        &mut self,
        cache: VerifiedOfflineCatalogCache,
        checkpoint_publisher: PrincipalId,
        now: TrustedNow,
    ) -> Result<PendingCacheAdmission, SelfServiceError> {
        let now_secs = self.check_trusted_now_not_rolled_back(now)?;
        let tenant_id = cache.tenant_id();
        if self.require_floor_hydration
            && !self.hydrated_checkpoint_generations.contains_key(tenant_id)
        {
            return Err(SelfServiceError::CacheRollbackDetected);
        }
        if self.pending_admissions.contains_key(tenant_id) {
            return Err(SelfServiceError::CacheRollbackDetected);
        }
        if !self.hydrated_checkpoint_generations.contains_key(tenant_id)
            && self.hydrated_checkpoint_generations.len() >= self.limits.max_hydrated_tenants
        {
            return Err(SelfServiceError::CapacityExceeded {
                resource: "session_cache_store.hydrated_tenants",
                limit: self.limits.max_hydrated_tenants,
            });
        }
        let _ = self.validate_admission_preconditions(&cache, now_secs)?;

        let prev_gen = self
            .hydrated_checkpoint_generations
            .get(tenant_id)
            .copied()
            .unwrap_or(0);
        let prev_digest = self.hydrated_checkpoint_digests.get(tenant_id).copied();
        let next_gen = prev_gen
            .checked_add(1)
            .ok_or(SelfServiceError::InvalidField {
                field: "cache_floor_checkpoint.checkpoint_generation",
            })?;

        let incoming_device = DeviceCacheKey::from_cache(cache.as_cache());
        let incoming_wm = GenerationWatermark::from_cache(cache.as_cache());
        let mut projected_tenant_floors: BTreeMap<DeviceCacheKey, GenerationWatermark> = self
            .device_generation_floors
            .iter()
            .filter(|(device_key, wm)| {
                &device_key.tenant_id == tenant_id && wm.replay_horizon_secs > now_secs
            })
            .map(|(device_key, wm)| (device_key.clone(), *wm))
            .collect();
        projected_tenant_floors
            .entry(incoming_device)
            .and_modify(|existing| existing.merge(incoming_wm))
            .or_insert(incoming_wm);

        let mut floors: Vec<CacheFloorRecord> = projected_tenant_floors
            .into_iter()
            .map(|(device_key, wm)| CacheFloorRecord {
                tenant_id: device_key.tenant_id,
                user_id: device_key.user_id,
                device_id: device_key.device_id,
                min_generation: wm.generation,
                replay_horizon_secs: wm.replay_horizon_secs,
            })
            .collect();
        floors.sort();

        let payload = encode_cache_floor_checkpoint_payload(
            tenant_id,
            &checkpoint_publisher,
            next_gen,
            now_secs,
            &floors,
        )?;
        let checkpoint_digest = try_sha256(&payload)?;
        let checkpoint = CacheFloorCheckpoint {
            tenant_id: tenant_id.clone(),
            publisher: checkpoint_publisher,
            checkpoint_generation: next_gen,
            captured_at_secs: now_secs,
            floors,
            checkpoint_digest,
        };

        let _ = self.pending_admissions.insert(
            tenant_id.clone(),
            PendingAdmissionReservation {
                expected_prior_checkpoint_generation: prev_gen,
                expected_prior_checkpoint_digest: prev_digest,
                staged_checkpoint_digest: checkpoint_digest,
            },
        );
        self.advance_trusted_now(now_secs);

        Ok(PendingCacheAdmission {
            store_instance_id: self.store_instance_id,
            expected_prior_checkpoint_generation: prev_gen,
            expected_prior_checkpoint_digest: prev_digest,
            cache,
            checkpoint,
        })
    }

    /// Atomically compare-and-swap a signed successor checkpoint into `anchor_store` and commit
    /// `pending` into this store on success.
    ///
    /// Validates all store-side commit preconditions (including monotonic trusted clock guard)
    /// before invoking [`CheckpointAnchorStore::compare_and_swap_checkpoint`] so invalid or stale
    /// admissions never mutate durable state. On any error, the tenant's in-flight reservation
    /// remains locked and the unconsumed [`PendingCacheAdmission`] token is returned inside
    /// [`PendingCacheAdmissionError`] so callers can explicitly abandon (after proving the prior
    /// durable anchor is unchanged) or reconcile via [`SessionCacheStore::recover_pending_put`].
    ///
    /// # Errors
    ///
    /// Returns [`PendingCacheAdmissionError`] carrying the underlying [`SelfServiceError`] and
    /// unconsumed `pending` token if clock rollback or store-side preconditions fail,
    /// `anchor_store` rejects the compare-and-swap, or the returned anchor does not prove exact
    /// durable persistence of `pending.checkpoint`.
    pub fn persist_and_commit_put<S: CheckpointAnchorStore + ?Sized>(
        &mut self,
        pending: PendingCacheAdmission,
        checkpoint: &VerifiedCacheFloorCheckpoint,
        anchor_store: &mut S,
        now: TrustedNow,
    ) -> Result<TrustedCheckpointAnchor, PendingCacheAdmissionError> {
        let now_secs = match self.check_trusted_now_not_rolled_back(now) {
            Ok(ts) => ts,
            Err(error) => return Err(PendingCacheAdmissionError::new(error, pending)),
        };
        if let Err(error) =
            self.validate_staged_admission_before_persist(&pending, checkpoint, now_secs)
        {
            return Err(PendingCacheAdmissionError::new(error, pending));
        }
        let anchor = match anchor_store
            .compare_and_swap_checkpoint(pending.expected_prior_checkpoint_coordinate(), checkpoint)
        {
            Ok(anchor) => anchor,
            Err(error) => return Err(PendingCacheAdmissionError::new(error, pending)),
        };
        self.commit_put(pending, checkpoint, &anchor, now)?;
        Ok(anchor)
    }

    /// Atomically commit a staged [`PendingCacheAdmission`] after its corresponding
    /// [`VerifiedCacheFloorCheckpoint`] has been signed by a control-plane
    /// [`SelfServiceSignerPurpose::CacheCheckpointAuthority`] and durably persisted via atomic
    /// compare-and-swap alongside a matching [`TrustedCheckpointAnchor::ExactCheckpoint`].
    ///
    /// Enforces (before mutating any store state):
    /// 1. Non-regressing trusted wall-clock sample (`now.secs() >= last_trusted_now_secs`).
    /// 2. `pending` was prepared on this exact [`SessionCacheStore`] instance and matches the
    ///    tenant's active in-flight reservation.
    /// 3. Exact tenant binding across `pending`, `checkpoint`, and `anchor`.
    /// 4. `checkpoint` exactly matches `pending.checkpoint` (generation, publisher, timestamp,
    ///    canonical floor set, and MCJ-1 digest).
    /// 5. `anchor` is [`TrustedCheckpointAnchor::ExactCheckpoint`] matching the exact generation
    ///    and digest of `pending.checkpoint` ([`TrustedCheckpointAnchor::MinimumGeneration`] is
    ///    rejected fail-closed so only exact durable persistence proofs can commit an admission).
    /// 6. Checkpoint and snapshot freshness at `now` (`checkpoint.captured_at_secs() <= now.secs()`,
    ///    checkpoint age `<= MAX_CHECKPOINT_AGE_SECS`, `cache.captured_at_secs() <= now.secs()`,
    ///    and `now.secs() < cache.expires_at_secs()`).
    /// 7. Re-verified strict per-device generation monotonicity and atomic capacity bounds
    ///    ([`MAX_HYDRATED_TENANTS`], [`MAX_CACHED_SESSIONS`], [`MAX_DEVICE_GENERATION_FLOORS`]).
    ///
    /// On error, the tenant's in-flight reservation stays locked and the unconsumed `pending`
    /// token is returned in [`PendingCacheAdmissionError`] so callers can abandon (if the prior
    /// durable anchor is proven unchanged) or reconcile via
    /// [`SessionCacheStore::recover_pending_put`].
    ///
    /// # Errors
    ///
    /// Returns [`PendingCacheAdmissionError`] with the underlying [`SelfServiceError`] and
    /// unconsumed `pending` token if validation, clock monotonicity, freshness, anchor matching,
    /// or capacity bounds fail.
    pub fn commit_put(
        &mut self,
        pending: PendingCacheAdmission,
        checkpoint: &VerifiedCacheFloorCheckpoint,
        anchor: &TrustedCheckpointAnchor,
        now: TrustedNow,
    ) -> Result<(), PendingCacheAdmissionError> {
        let now_secs = match self.check_trusted_now_not_rolled_back(now) {
            Ok(ts) => ts,
            Err(error) => return Err(PendingCacheAdmissionError::new(error, pending)),
        };
        let expired_floors =
            match self.validate_staged_admission_before_persist(&pending, checkpoint, now_secs) {
                Ok(expired) => expired,
                Err(error) => return Err(PendingCacheAdmissionError::new(error, pending)),
            };
        if anchor.tenant_id() != pending.cache.tenant_id() {
            return Err(PendingCacheAdmissionError::new(
                SelfServiceError::TenantMismatch,
                pending,
            ));
        }
        match anchor {
            TrustedCheckpointAnchor::ExactCheckpoint {
                expected_generation,
                expected_digest,
                ..
            } => {
                if *expected_generation != pending.checkpoint.checkpoint_generation()
                    || *expected_digest != pending.checkpoint.checkpoint_digest()
                {
                    return Err(PendingCacheAdmissionError::new(
                        SelfServiceError::CacheRollbackDetected,
                        pending,
                    ));
                }
            }
            TrustedCheckpointAnchor::MinimumGeneration { .. } => {
                return Err(PendingCacheAdmissionError::new(
                    SelfServiceError::CacheRollbackDetected,
                    pending,
                ));
            }
        }
        for expired_key in expired_floors {
            let _ = self.device_generation_floors.remove(&expired_key);
        }

        let tenant_id = pending.cache.tenant_id().clone();
        let key = SessionCacheKey::from_cache(pending.cache.as_cache());
        let device_key = DeviceCacheKey::from_cache(pending.cache.as_cache());
        let incoming_wm = GenerationWatermark::from_cache(pending.cache.as_cache());
        let _ = self.pending_admissions.remove(&tenant_id);
        let _ = self.caches.insert(key, pending.cache);
        self.device_generation_floors
            .entry(device_key)
            .and_modify(|floor| floor.merge(incoming_wm))
            .or_insert(incoming_wm);
        let _ = self
            .hydrated_checkpoint_generations
            .insert(tenant_id.clone(), checkpoint.checkpoint_generation());
        let _ = self
            .hydrated_checkpoint_digests
            .insert(tenant_id, checkpoint.checkpoint_digest());
        self.advance_trusted_now(now_secs);
        Ok(())
    }

    /// Explicitly abandon an uncommitted [`PendingCacheAdmission`] and release its per-tenant
    /// reservation after proving that durable persistence still stands at the exact prior
    /// checkpoint observed during [`SessionCacheStore::prepare_put`].
    ///
    /// For hydrated tenants, `durable_anchor` MUST be
    /// `Some(TrustedCheckpointAnchor::ExactCheckpoint)` matching the exact prior generation and
    /// digest (`MinimumGeneration` or `None` fails closed with
    /// [`SelfServiceError::CacheRollbackDetected`]). For an unhydrated ephemeral store with no
    /// prior checkpoint, `durable_anchor` MUST be `None`. If durable persistence already advanced
    /// (for example because a sibling replica won the compare-and-swap), use
    /// [`SessionCacheStore::recover_pending_put`] instead.
    ///
    /// On error, the unconsumed `pending` token is returned inside
    /// [`PendingCacheAdmissionError`].
    ///
    /// # Errors
    ///
    /// Returns [`PendingCacheAdmissionError`] with [`SelfServiceError::TenantMismatch`] if
    /// `durable_anchor` refers to a different tenant, or
    /// [`SelfServiceError::CacheRollbackDetected`] if `pending` does not belong to this store or
    /// active reservation, or if `durable_anchor` does not prove the prior durable state is
    /// unchanged.
    pub fn abandon_pending_put(
        &mut self,
        pending: PendingCacheAdmission,
        durable_anchor: Option<&TrustedCheckpointAnchor>,
    ) -> Result<(), PendingCacheAdmissionError> {
        if pending.store_instance_id != self.store_instance_id {
            return Err(PendingCacheAdmissionError::new(
                SelfServiceError::CacheRollbackDetected,
                pending,
            ));
        }
        let tenant_id = pending.cache.tenant_id();
        if let Some(anchor) = durable_anchor
            && anchor.tenant_id() != tenant_id
        {
            return Err(PendingCacheAdmissionError::new(
                SelfServiceError::TenantMismatch,
                pending,
            ));
        }
        let Some(reservation) = self.pending_admissions.get(tenant_id) else {
            return Err(PendingCacheAdmissionError::new(
                SelfServiceError::CacheRollbackDetected,
                pending,
            ));
        };
        if reservation.staged_checkpoint_digest != pending.checkpoint.checkpoint_digest() {
            return Err(PendingCacheAdmissionError::new(
                SelfServiceError::CacheRollbackDetected,
                pending,
            ));
        }
        match (pending.expected_prior_checkpoint_digest, durable_anchor) {
            (
                Some(expected_prior_digest),
                Some(TrustedCheckpointAnchor::ExactCheckpoint {
                    expected_generation,
                    expected_digest,
                    ..
                }),
            ) if *expected_generation == pending.expected_prior_checkpoint_generation
                && *expected_digest == expected_prior_digest => {}
            (None, None) => {}
            _ => {
                return Err(PendingCacheAdmissionError::new(
                    SelfServiceError::CacheRollbackDetected,
                    pending,
                ));
            }
        }
        let _ = self.pending_admissions.remove(tenant_id);
        Ok(())
    }

    /// Reconcile a tenant whose in-flight [`PendingCacheAdmission`] reservation is locked (for
    /// example after a compare-and-swap conflict or a failed/uncertain persistence attempt)
    /// against the authoritative durable checkpoint and its exact rollback-protected anchor at
    /// `now`.
    ///
    /// Accepts two durable outcomes:
    /// 1. **Unchanged prior durable checkpoint:** `durable_checkpoint` and `durable_anchor`
    ///    (`ExactCheckpoint`) match the exact prior generation and digest recorded when the
    ///    admission was prepared; releases the reservation without mutating floors or requiring
    ///    [`MAX_CHECKPOINT_AGE_SECS`] freshness (even if the long-lived prior checkpoint is older
    ///    than seven days).
    /// 2. **Advanced durable checkpoint:** `durable_checkpoint` and `durable_anchor`
    ///    (`ExactCheckpoint`) prove a strictly newer, fresh (`<= MAX_CHECKPOINT_AGE_SECS`)
    ///    durable checkpoint (such as a winning sibling admission); monotonically merges its
    ///    floors, advances the tenant's hydrated generation and digest, and releases the
    ///    reservation.
    ///
    /// Any other anchor variant ([`TrustedCheckpointAnchor::MinimumGeneration`]), clock
    /// regression, future checkpoint, stale advanced checkpoint, or generation/digest regression
    /// fails closed and leaves the reservation locked.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::TenantMismatch`] if `durable_checkpoint` or `durable_anchor`
    /// belongs to another tenant, [`SelfServiceError::InvalidField`] if `now` regresses behind
    /// the store clock, the anchor generation is zero, or
    /// `durable_checkpoint.captured_at_secs() > now.secs()`,
    /// [`SelfServiceError::DeadlinePassed`] if an advanced durable checkpoint exceeds
    /// [`MAX_CHECKPOINT_AGE_SECS`], [`SelfServiceError::CacheRollbackDetected`] if no reservation
    /// is active for `tenant_id`, `durable_anchor` is not an exact match for `durable_checkpoint`,
    /// or `durable_checkpoint` regresses behind the expected prior state, or
    /// [`SelfServiceError::CapacityExceeded`] if hydrating an advanced checkpoint would exceed
    /// store capacity bounds.
    pub fn recover_pending_put(
        &mut self,
        tenant_id: &TenantId,
        durable_checkpoint: &VerifiedCacheFloorCheckpoint,
        durable_anchor: &TrustedCheckpointAnchor,
        now: TrustedNow,
    ) -> Result<(), SelfServiceError> {
        let now_secs = self.check_trusted_now_not_rolled_back(now)?;
        if durable_checkpoint.tenant_id() != tenant_id || durable_anchor.tenant_id() != tenant_id {
            return Err(SelfServiceError::TenantMismatch);
        }
        let Some(reservation) = self.pending_admissions.get(tenant_id).cloned() else {
            return Err(SelfServiceError::CacheRollbackDetected);
        };
        let TrustedCheckpointAnchor::ExactCheckpoint {
            expected_generation,
            expected_digest,
            ..
        } = durable_anchor
        else {
            return Err(SelfServiceError::CacheRollbackDetected);
        };
        if *expected_generation == 0 {
            return Err(SelfServiceError::InvalidField {
                field: "trusted_checkpoint_anchor.expected_generation",
            });
        }
        if durable_checkpoint.checkpoint_generation() != *expected_generation
            || durable_checkpoint.checkpoint_digest() != *expected_digest
        {
            return Err(SelfServiceError::CacheRollbackDetected);
        }
        if durable_checkpoint.captured_at_secs() > now_secs {
            return Err(SelfServiceError::InvalidField {
                field: "cache_floor_checkpoint.captured_at_secs",
            });
        }

        if reservation.expected_prior_checkpoint_digest
            == Some(durable_checkpoint.checkpoint_digest())
            && durable_checkpoint.checkpoint_generation()
                == reservation.expected_prior_checkpoint_generation
        {
            let _ = self.pending_admissions.remove(tenant_id);
            self.advance_trusted_now(now_secs);
            return Ok(());
        }

        self.apply_verified_floor_checkpoint(durable_checkpoint, durable_anchor, now_secs)?;
        let _ = self.pending_admissions.remove(tenant_id);
        self.advance_trusted_now(now_secs);
        Ok(())
    }

    fn validate_staged_admission_before_persist(
        &self,
        pending: &PendingCacheAdmission,
        checkpoint: &VerifiedCacheFloorCheckpoint,
        now_secs: i64,
    ) -> Result<Vec<DeviceCacheKey>, SelfServiceError> {
        if pending.store_instance_id != self.store_instance_id {
            return Err(SelfServiceError::CacheRollbackDetected);
        }
        let tenant_id = pending.cache.tenant_id();
        if checkpoint.tenant_id() != tenant_id {
            return Err(SelfServiceError::TenantMismatch);
        }
        let Some(reservation) = self.pending_admissions.get(tenant_id) else {
            return Err(SelfServiceError::CacheRollbackDetected);
        };
        if reservation.staged_checkpoint_digest != pending.checkpoint.checkpoint_digest() {
            return Err(SelfServiceError::CacheRollbackDetected);
        }
        if !self.hydrated_checkpoint_generations.contains_key(tenant_id)
            && self.hydrated_checkpoint_generations.len() >= self.limits.max_hydrated_tenants
        {
            return Err(SelfServiceError::CapacityExceeded {
                resource: "session_cache_store.hydrated_tenants",
                limit: self.limits.max_hydrated_tenants,
            });
        }
        if checkpoint.as_checkpoint() != &pending.checkpoint {
            return Err(SelfServiceError::CacheRollbackDetected);
        }
        // `prepare_put` stamped `pending.checkpoint.captured_at_secs` with its own trusted clock
        // sample and advanced `self.last_trusted_now_secs`, so `check_trusted_now_not_rolled_back`
        // guarantees `checkpoint.captured_at_secs() <= now_secs`. Likewise, because `prepare_put`
        // required `cache.captured_at_secs() <= checkpoint.captured_at_secs()` and
        // `cache.ttl_secs() <= MAX_OFFLINE_CACHE_TTL_SECS == MAX_CHECKPOINT_AGE_SECS`, the
        // `now_secs < cache.expires_at_secs()` check inside `validate_admission_preconditions`
        // strictly enforces `now_secs - checkpoint.captured_at_secs() < MAX_CHECKPOINT_AGE_SECS`
        // and rejects any stale checkpoint/snapshot with `SelfServiceError::DeadlinePassed`.
        self.validate_admission_preconditions(&pending.cache, now_secs)
    }

    /// Ephemeral test-only admission helper bypassing two-phase durable checkpoint persistence.
    ///
    /// Gated behind the dev-only `test-support` feature (and unit tests) and unconditionally
    /// rejected with [`SelfServiceError::CacheRollbackDetected`] on any restart-safe store created
    /// with [`SessionCacheStore::new`] or [`SessionCacheStore::from_hydrated_checkpoint`].
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::CacheRollbackDetected`] if `self` requires durable floor
    /// hydration or `cache.generation()` does not strictly exceed the effective per-device floor,
    /// [`SelfServiceError::InvalidField`] if `cache.captured_at_secs() > now_secs`,
    /// [`SelfServiceError::DeadlinePassed`] if `cache` is already expired at `now_secs`, or
    /// [`SelfServiceError::CapacityExceeded`] if admitting the cache would exceed
    /// [`MAX_CACHED_SESSIONS`] or [`MAX_DEVICE_GENERATION_FLOORS`].
    #[cfg(any(test, feature = "test-support"))]
    pub fn put_ephemeral(
        &mut self,
        cache: VerifiedOfflineCatalogCache,
        now: TrustedNow,
    ) -> Result<(), SelfServiceError> {
        let now_secs = self.check_trusted_now_not_rolled_back(now)?;
        if self.require_floor_hydration {
            return Err(SelfServiceError::CacheRollbackDetected);
        }
        let expired_floors = self.validate_admission_preconditions(&cache, now_secs)?;
        for expired_key in expired_floors {
            let _ = self.device_generation_floors.remove(&expired_key);
        }

        let key = SessionCacheKey::from_cache(cache.as_cache());
        let device_key = DeviceCacheKey::from_cache(cache.as_cache());
        let incoming_wm = GenerationWatermark::from_cache(cache.as_cache());
        let _ = self.caches.insert(key, cache);
        self.device_generation_floors
            .entry(device_key)
            .and_modify(|floor| floor.merge(incoming_wm))
            .or_insert(incoming_wm);
        self.advance_trusted_now(now_secs);
        Ok(())
    }

    fn validate_admission_preconditions(
        &self,
        cache: &VerifiedOfflineCatalogCache,
        now_secs: i64,
    ) -> Result<Vec<DeviceCacheKey>, SelfServiceError> {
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
        let effective_floor = self.effective_floor(&device_key);
        if cache.generation() <= effective_floor {
            return Err(SelfServiceError::CacheRollbackDetected);
        }
        if !self.caches.contains_key(&key) {
            if self.tenant_cached_session_len(&key.tenant_id)
                >= self.limits.max_cached_sessions_per_tenant
            {
                return Err(SelfServiceError::CapacityExceeded {
                    resource: "session_cache_store.tenant_sessions",
                    limit: self.limits.max_cached_sessions_per_tenant,
                });
            }
            if self.caches.len() >= self.limits.max_cached_sessions {
                return Err(SelfServiceError::CapacityExceeded {
                    resource: "session_cache_store",
                    limit: self.limits.max_cached_sessions,
                });
            }
        }

        let existing_device = self.device_generation_floors.contains_key(&device_key);
        let needs_tenant_floor_check = !existing_device
            && self.tenant_device_floor_len(&device_key.tenant_id)
                >= self.limits.max_device_generation_floors_per_tenant;
        let needs_global_floor_check = !existing_device
            && self.device_generation_floors.len() >= self.limits.max_device_generation_floors;
        if needs_tenant_floor_check || needs_global_floor_check {
            let expired_floors = self.expired_reclaimable_device_floors(now_secs);
            let expired_floor_set: BTreeSet<&DeviceCacheKey> = expired_floors.iter().collect();

            let mut live_devices: BTreeSet<DeviceCacheKey> = self
                .device_generation_floors
                .keys()
                .filter(|k| !expired_floor_set.contains(*k))
                .cloned()
                .collect();
            let tenant_id = device_key.tenant_id.clone();
            let _ = live_devices.insert(device_key);
            let live_tenant_count = live_devices
                .iter()
                .filter(|k| k.tenant_id == tenant_id)
                .count();
            if live_tenant_count > self.limits.max_device_generation_floors_per_tenant {
                return Err(SelfServiceError::CapacityExceeded {
                    resource: "session_cache_store.tenant_device_floors",
                    limit: self.limits.max_device_generation_floors_per_tenant,
                });
            }
            if live_devices.len() > self.limits.max_device_generation_floors {
                return Err(SelfServiceError::CapacityExceeded {
                    resource: "session_cache_store.device_floors",
                    limit: self.limits.max_device_generation_floors,
                });
            }
            Ok(expired_floors)
        } else {
            Ok(Vec::new())
        }
    }

    /// Inspect the cached portal catalog for `active_session` at `now`.
    ///
    /// Rejects wall-clock regression (`now.secs() < last_trusted_now_secs`) before inspecting
    /// cached entries.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] if `now` regresses behind the store's trusted
    /// clock high-water mark, [`SelfServiceError::NotFound`] if no cache exists for
    /// `active_session`, or any validation/freshness error from [`OfflineCatalogCache::inspect`].
    pub fn inspect(
        &self,
        active_session: &SessionContext,
        now: TrustedNow,
    ) -> Result<&[PortalCatalogEntry], SelfServiceError> {
        let now_secs = self.check_trusted_now_not_rolled_back(now)?;
        active_session.validate()?;
        let key = SessionCacheKey::from_session(active_session);
        let cache = self.caches.get(&key).ok_or(SelfServiceError::NotFound)?;
        cache.inspect(active_session, now_secs)
    }

    /// Purge the cached catalog for a single session (for example on user logoff or forced cache
    /// refresh) while retaining its per-device anti-rollback generation floor so older unexpired
    /// snapshots for that device cannot be replayed.
    ///
    /// Returns `true` if a cache entry was removed.
    pub fn purge_session(&mut self, session: &SessionContext) -> bool {
        let key = SessionCacheKey::from_session(session);
        self.caches.remove(&key).is_some()
    }

    /// Purge all cached catalogs belonging to `(tenant_id, user_id)` across all devices/sessions
    /// at `now`, retaining unexpired per-device anti-rollback floors while reclaiming
    /// already-expired floors whose replay horizon has elapsed.
    ///
    /// Enforces a monotonic trusted clock high-water mark before any mutation so a forward-skewed
    /// purge followed by an earlier timestamp cannot replay older snapshots after floor
    /// reclamation.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] (`session_cache_store.clock_rollback`) if
    /// `now` regresses behind the store's highest observed trusted timestamp.
    pub fn purge_user_sessions(
        &mut self,
        tenant_id: &TenantId,
        user_id: &PrincipalId,
        now: TrustedNow,
    ) -> Result<usize, SelfServiceError> {
        let now_secs = self.check_trusted_now_not_rolled_back(now)?;
        let before = self.caches.len();
        self.caches
            .retain(|key, _| &key.tenant_id != tenant_id || &key.user_id != user_id);

        for expired_key in self.expired_reclaimable_device_floors(now_secs) {
            let _ = self.device_generation_floors.remove(&expired_key);
        }
        self.advance_trusted_now(now_secs);

        Ok(before.saturating_sub(self.caches.len()))
    }

    /// Purge all expired caches at `now` and safely reclaim any inactive per-device floors
    /// whose replay-expiry horizon (`replay_horizon_secs <= now.secs()`) has elapsed so no
    /// covered snapshot can still be valid or replayed.
    ///
    /// Active unexpired replay horizons are preserved so older unexpired snapshots cannot be
    /// replayed after cache expiration cleanup. Enforces a monotonic trusted clock high-water
    /// mark before any mutation so subsequent calls at an earlier timestamp fail closed.
    ///
    /// # Errors
    ///
    /// Returns [`SelfServiceError::InvalidField`] (`session_cache_store.clock_rollback`) if
    /// `now` regresses behind the store's highest observed trusted timestamp.
    pub fn purge_expired(&mut self, now: TrustedNow) -> Result<usize, SelfServiceError> {
        let now_secs = self.check_trusted_now_not_rolled_back(now)?;
        let before = self.caches.len();
        self.caches
            .retain(|_, cache| now_secs < cache.expires_at_secs());
        for expired_key in self.expired_reclaimable_device_floors(now_secs) {
            let _ = self.device_generation_floors.remove(&expired_key);
        }
        self.advance_trusted_now(now_secs);
        Ok(before.saturating_sub(self.caches.len()))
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
    if floors.len() > MAX_DEVICE_GENERATION_FLOORS_PER_TENANT {
        return Err(SelfServiceError::CapacityExceeded {
            resource: "cache_floor_checkpoint.floors",
            limit: MAX_DEVICE_GENERATION_FLOORS_PER_TENANT,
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

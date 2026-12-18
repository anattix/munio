//! Independent freshness-anchor authority, cryptographic response verifier, replay-chain
//! validator, and two-phase anchor-first coordinator for Munio.
//!
//! `munio-trust-anchor` is strictly isolated from local and planned PostgreSQL management stores
//! (`munio-store-local`, `munio-store-pg` (planned)) so trust-floor monotonicity survives backup
//! rollback.

#![forbid(unsafe_code)]

pub mod authority;
pub mod client;
pub mod codec;
pub mod error;
pub mod fs_guard;
pub mod model;

pub use authority::{
    AnchorAuthorityConfig, AnchorDirLock, AnchorTailAuthenticator, DEFAULT_LOCK_TIMEOUT,
    DEFAULT_MAX_CACHED_TENANTS, DEFAULT_MAX_ENTRIES_PER_TENANT, DEFAULT_MAX_LOG_BYTES,
    DEFAULT_MAX_REPLAY_PAGE_ENTRIES, FileAnchorAuthority, FileTenantHighWaterStore,
    MAX_CACHED_TENANTS_CEILING, MAX_HIGH_WATER_TENANTS, TenantHighWater, TenantHighWaterStore,
    TenantLogSummary, default_max_log_bytes_for_suite, initialize_anchor_dir,
    initialize_anchor_dir_locked, initialize_anchor_dir_locked_with_timeout, inspect_tenant_log,
    inspect_tenant_log_with_limit, inspect_tenant_log_with_timeout, lock_anchor_dir_shared,
    lock_anchor_dir_shared_with_timeout, pin_anchor_high_water_store_id,
    verify_tenant_log_authenticated, verify_tenant_log_authenticated_with_high_water,
};
pub use client::{
    AnchorChallengeIssuer, AnchorCryptoPolicy, AnchorFirstCoordinator, AnchorTransport,
    AnchorTransportError, AnchorVerifier, CheckpointTrustBinding, CheckpointTrustPolicy,
    CoordinatorError, CsprngNonceProvider, DEFAULT_MAX_CLIENT_REPLAY_ENTRIES,
    DEFAULT_MAX_TRACKED_NONCES, KeySetEpochPolicy, LocalFloorIntentStore,
    MAX_TRACKED_NONCES_CEILING, NonceProvider, OsRngNonceProvider, RestoreAdmissionInput,
    RestoreReplayEvidence, VerifiedFreshnessAnchorClient,
};
pub use error::TrustAnchorError;
pub use fs_guard::HIGH_WATER_KIND_FILE;
pub use model::{
    AnchorHeadPayload, AnchorNonce, AnchoredFloorRecord, CheckpointCoordinate,
    DOMAIN_ANCHOR_CHECKPOINT_DIGEST_SHA512, GENESIS_PREV_DIGEST, HighWaterStoreId,
    IssuedAnchorChallenge, RolloverMarkerPayload, SELF_ANCHOR_LIMITATION_ID, SelfAnchorPosture,
    SignedAnchorAck, SignedCheckpointEntry, SignedFreshHead, SignedRolloverMarker,
};

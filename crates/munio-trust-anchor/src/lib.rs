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

/// Non-default restricted or test-only Cargo features compiled into `munio-trust-anchor`.
///
/// Production release binaries MUST report an empty slice (`&[]`).
pub const COMPILED_RESTRICTED_FEATURES: &[&str] = &[
    #[cfg(feature = "bootstrap-empty-governance")]
    "bootstrap-empty-governance",
    #[cfg(feature = "bootstrap-first-use-discovery")]
    "bootstrap-first-use-discovery",
    #[cfg(feature = "test-support")]
    "test-support",
];

#[cfg(any(test, feature = "test-support"))]
pub use authority::InMemoryHighWaterResetAuditSink;
pub use authority::{
    AnchorAuthorityConfig, AnchorDirLock, AnchorTailAuthenticator, DEFAULT_LOCK_TIMEOUT,
    DEFAULT_MAX_CACHED_TENANTS, DEFAULT_MAX_CONCURRENT_COLD_LOADS, DEFAULT_MAX_ENTRIES_PER_TENANT,
    DEFAULT_MAX_LOG_BYTES, DEFAULT_MAX_REPLAY_PAGE_ENTRIES, DEFAULT_MAX_TAIL_CACHE_BYTES,
    FileAnchorAuthority, FileTenantHighWaterStore, HIGH_WATER_RESET_AUDIT_FILE,
    HighWaterResetAuditHead, HighWaterResetAuditRecord, HighWaterResetAuditSink,
    MAX_AUTHORIZATION_REF_BYTES, MAX_CACHED_TENANTS_CEILING, MAX_CONCURRENT_COLD_LOADS_CEILING,
    MAX_HIGH_WATER_TENANTS, MAX_LOG_BYTES_CEILING, MAX_TAIL_CACHE_BYTES_CEILING,
    PendingHighWaterEvidence, PendingHighWaterReconciliationAction,
    PendingHighWaterReconciliationOutcome, TenantHighWater, TenantHighWaterStore, TenantLogSummary,
    UncheckedTenantLogSummary, default_max_log_bytes_for_suite, initialize_anchor_dir,
    initialize_anchor_dir_locked, initialize_anchor_dir_locked_with_timeout, inspect_tenant_log,
    inspect_tenant_log_under_lock, inspect_tenant_log_with_limit, inspect_tenant_log_with_timeout,
    lock_anchor_dir_exclusive, lock_anchor_dir_exclusive_with_timeout, lock_anchor_dir_shared,
    lock_anchor_dir_shared_with_timeout, pin_anchor_high_water_pairing,
    reconcile_pending_high_water_registration, reconcile_pending_high_water_under_lock,
    verify_tenant_log_authenticated_under_lock, verify_tenant_log_authenticated_with_high_water,
    verify_tenant_log_snapshot_without_rollback_check,
    verify_tenant_log_snapshot_without_rollback_check_under_lock,
};
#[cfg(any(test, feature = "test-support"))]
pub use client::InMemorySigningEpochFloorStore;
pub use client::{
    AnchorChallengeIssuer, AnchorCryptoPolicy, AnchorFirstCoordinator, AnchorPinScope,
    AnchorTransport, AnchorTransportError, AnchorVerifier, CheckpointTrustBinding,
    CheckpointTrustPolicy, CoordinatorError, CsprngNonceProvider,
    DEFAULT_MAX_CLIENT_REPLAY_ENTRIES, DEFAULT_MAX_TRACKED_NONCES, EpochTrustedKeys,
    HistoricalReplayVerifier, KeySetEpochPolicy, LocalFloorIntentStore, MAX_REPLAY_ENTRIES_CEILING,
    MAX_TRACKED_NONCES_CEILING, NonceProvider, OsRngNonceProvider, PendingIntentRecoveryOutcome,
    RestoreAdmissionInput, RestoreReplayEvidence, SigningEpochFloorScope, SigningEpochFloorStore,
    VerifiedFreshnessAnchorClient,
};
pub use error::TrustAnchorError;
pub use fs_guard::{HIGH_WATER_KIND_FILE, TrustedDirReadHandle};
pub use model::{
    AnchorHeadPayload, AnchorId, AnchorNonce, AnchoredFloorRecord, CheckpointCoordinate,
    DOMAIN_ANCHOR_CHECKPOINT_DIGEST_SHA512, GENESIS_PREV_DIGEST, HighWaterStoreId,
    IssuedAnchorChallenge, RolloverMarkerPayload, SignedAnchorAck, SignedCheckpointEntry,
    SignedFreshHead, SignedRolloverMarker,
};
pub use munio_contracts::digest::DOMAIN_HIGHWATER_RESET_AUDIT_SHA512;

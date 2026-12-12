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
    DEFAULT_MAX_ENTRIES_PER_TENANT, DEFAULT_MAX_LOG_BYTES, FileAnchorAuthority,
    InMemoryHighWaterStore, TenantHighWater, TenantHighWaterStore, TenantLogSummary,
    default_max_log_bytes_for_suite, initialize_anchor_dir, initialize_anchor_dir_locked,
    initialize_anchor_dir_locked_with_timeout, inspect_tenant_log, inspect_tenant_log_with_limit,
    inspect_tenant_log_with_timeout, lock_anchor_dir_shared, lock_anchor_dir_shared_with_timeout,
    verify_tenant_log_authenticated, verify_tenant_log_authenticated_with_high_water,
};
pub use client::{
    AnchorCryptoPolicy, AnchorFirstCoordinator, AnchorTransport, AnchorTransportError,
    AnchorVerifier, CoordinatorError, DEFAULT_MAX_TRACKED_NONCES, LocalFloorIntentStore,
    NonceProvider, OsRngNonceProvider, RestoreAdmissionInput, RestoreReplayEvidence,
    VerifiedFreshnessAnchorClient,
};
pub use error::TrustAnchorError;
pub use model::{
    AnchorHeadPayload, AnchorNonce, AnchoredFloorRecord, CheckpointCoordinate,
    DOMAIN_ANCHOR_CHECKPOINT_DIGEST_SHA512, GENESIS_PREV_DIGEST, RolloverMarkerPayload,
    SELF_ANCHOR_LIMITATION_ID, SelfAnchorPosture, SignedAnchorAck, SignedCheckpointEntry,
    SignedFreshHead, SignedRolloverMarker,
};

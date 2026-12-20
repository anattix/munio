#![no_std]
#![forbid(unsafe_code)]
//! User-targeted deployment entitlements, multi-session safety routing, authenticated read-only
//! offline catalog caching, and the 13-state Self-Service Portal request lifecycle for Munio.
//!
//! `munio-selfservice` is `#![no_std]` (with `extern crate alloc;`) and enforces:
//! - Assignment targeting (`user`, `device`, `group`, `dynamic`) and intent precedence
//!   (`prohibited` overrides all permissive intents; equal-precedence semantic conflicts fail
//!   closed).
//! - No-local-admin execution routing: directory login never confers endpoint administrator
//!   rights; `user`-context installs route through an unprivileged user-context runner and
//!   `system`-context installs route through constrained authenticated local IPC, while
//!   disallowing non-device-targeted `system`-context mutation on multi-session hosts and
//!   non-persistent VDI pools.
//! - Session-isolated, cryptographically authenticated, anti-rollback read-only offline catalog
//!   caches that permit catalog inspection without ever initiating new installations offline,
//!   backed by fail-closed restart checkpoint hydration anchored to a trusted currentness policy
//!   and purpose-separated control-plane checkpoint signers.
//! - Cryptographically verified independent tenant approver quorum (delegated to
//!   `munio_kernel::quorum`) with strict self-approval prevention, management-UI-click rejection,
//!   revocable bounded-TTL execution dispatch permits, verified post-restart completion evidence,
//!   and live entitlement re-verification at submission, approval, and execution start.
//! - Clear distinction between cryptographically verified signed artifacts (approvals, denials,
//!   completion evidence, offline caches, floor checkpoints, transport dispatch permits) and
//!   transport-authenticated operational identities established at the trusted `L5`/`L6` service
//!   composition boundary ([`SessionContext`] for authenticated requester sessions and
//!   [`AuthenticatedCaller`] via [`TransportAuthenticator`] for roster-authorized operational
//!   callers).

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod crypto;
pub mod entitlement;
pub mod error;
pub mod model;
pub mod repository;
pub mod request;
pub mod session_cache;

pub use crypto::{
    AuthenticatedCaller, AuthenticatedMaintenanceCaller, AuthorizedSelfServiceSigner,
    RepositoryMaintenanceAuthenticator, SelfServiceCryptoContext, SelfServiceSignerPurpose,
    TransportAuthenticator, TrustedNow, TrustedTimeSource, is_authorized_tenant_approver,
    lookup_authorized_device_signer, lookup_authorized_signer,
};
pub use entitlement::{
    PortalCatalogDiagnostic, PortalCatalogEntry, PortalCatalogProjection, ResolvedEntitlement,
    evaluate_item_entitlement, evaluate_self_service_entitlement, project_portal_catalog,
    validate_host_execution_combination,
};
pub use error::{SelfServiceDenialCode, SelfServiceError};
pub use model::{
    ApprovalPolicy, Assignment, AssignmentIntent, CatalogItem, ExecutionContext,
    ExecutionRunnerRoute, HostClass, MAX_APPROVAL_THRESHOLD, MAX_ASSIGNMENTS_PER_EVALUATION,
    MAX_CATALOG_ITEMS_PER_PROJECTION, MAX_DYNAMIC_TAGS_PER_SESSION, MAX_GROUPS_PER_SESSION,
    MAX_IDENTIFIER_BYTES, MAX_TEXT_BYTES, PermittedNextAction, PortalRequestState, RecoveryClass,
    ScheduleWindow, SessionContext, TargetKind, TargetScope, is_valid_bounded_text,
    is_valid_selfservice_id,
};
pub use repository::{
    BatchRecoveryFailure, BatchRecoveryReport, MAX_REQUESTS_PER_TENANT, MAX_REQUESTS_PER_USER,
    MAX_RETIRED_REQUEST_IDS_PER_TENANT, MAX_RETIRED_REQUEST_IDS_PER_USER, MAX_TOTAL_REQUESTS,
    MAX_TOTAL_RETIRED_REQUEST_IDS, MAX_TRACKED_TENANTS, PendingApprovalSummary,
    PortalRequestRepository, PortalRequestTxn, PrunedRequestReceipt, ReclaimedTombstonesReport,
    RepositoryLimits, TombstoneReclamationAuthority,
};
pub use request::{
    ApprovalAuthority, ApprovalPruningEvent, ApprovalSubmission, CompletionEvidenceSubmission,
    DenialSubmission, ExecutionActionAuthority, ExecutionDispatchPermit,
    MAX_APPROVAL_PRUNING_EVENTS, MAX_CONSUMED_APPROVAL_DIGESTS, MAX_DISPATCH_PERMIT_TTL_SECS,
    MAX_REQUEST_TTL_SECS, MAX_RESTART_UNKNOWN_CYCLES, MAX_TRANSITION_HISTORY, PortalRequest,
    PortalRequestTransition, PortalRequestView, RequestActionAuthority,
    SignedDispatchPermitEnvelope, TransitionEvidence, VerifiedApprovalAttestation,
    VerifiedCompletionEvidence, VerifiedDenialAttestation, encode_approval_attestation_payload,
    encode_completion_evidence_payload, encode_denial_attestation_payload,
    encode_dispatch_permit_payload,
};
pub use session_cache::{
    CacheFloorCheckpoint, CacheFloorRecord, CheckpointAnchorCoordinate, CheckpointAnchorStore,
    MAX_CACHED_SESSIONS, MAX_CACHED_SESSIONS_PER_TENANT, MAX_CHECKPOINT_AGE_SECS,
    MAX_DEVICE_GENERATION_FLOORS, MAX_DEVICE_GENERATION_FLOORS_PER_TENANT, MAX_HYDRATED_TENANTS,
    MAX_OFFLINE_CACHE_TTL_SECS, OfflineCatalogCache, PendingCacheAdmission,
    PendingCacheAdmissionError, SessionCacheLimits, SessionCacheStore,
    SignedCacheFloorCheckpointEnvelope, SignedOfflineCatalogCacheEnvelope, TrustedCheckpointAnchor,
    VerifiedCacheFloorCheckpoint, VerifiedOfflineCatalogCache,
    encode_cache_floor_checkpoint_payload, encode_offline_cache_payload,
};

/// Fast deterministic chunked non-cryptographic mixer used solely to fold crate sources into the
/// compile-time build-staleness fingerprint within const-eval step limits.
#[cfg(feature = "compile-fail-fingerprint")]
const fn source_fingerprint_update(mut hash: u64, bytes: &[u8]) -> u64 {
    let (blocks, mut tail) = bytes.as_chunks::<8>();
    let (mut quads, mut rem_blocks) = blocks.as_chunks::<4>();
    while let Some((q, rest)) = quads.split_first() {
        hash ^= u64::from_le_bytes(q[0])
            ^ u64::from_le_bytes(q[1]).rotate_left(13)
            ^ u64::from_le_bytes(q[2]).rotate_left(29)
            ^ u64::from_le_bytes(q[3]).rotate_left(47);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        quads = rest;
    }
    while let Some((b, rest)) = rem_blocks.split_first() {
        hash ^= u64::from_le_bytes(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        rem_blocks = rest;
    }
    while let Some((&b, rest)) = tail.split_first() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        tail = rest;
    }
    hash ^= 0xff;
    hash.wrapping_mul(0x0000_0100_0000_01b3)
}

/// Internal, test-only list of `src/*.rs` modules folded into
/// [`__MUNIO_SELFSERVICE_SOURCE_FINGERPRINT`].
///
/// This item is hidden from documentation, gated on the test-only `compile-fail-fingerprint`
/// feature (unsupported in production builds), and is **not** part of the SemVer-stable public
/// API of `munio-selfservice`.
#[cfg(feature = "compile-fail-fingerprint")]
#[doc(hidden)]
pub const __MUNIO_SELFSERVICE_FINGERPRINTED_MODULES: &[&str] = &[
    "crypto.rs",
    "entitlement.rs",
    "error.rs",
    "lib.rs",
    "model.rs",
    "repository.rs",
    "request.rs",
    "session_cache.rs",
];

/// Internal, test-only, non-cryptographic compile-time build-staleness fingerprint over
/// `munio-selfservice` crate sources (computed without a `build.rs` script, which workspace
/// policy forbids).
///
/// This item is hidden from documentation, gated on the test-only `compile-fail-fingerprint`
/// feature (unsupported in production builds), is **not** part of the SemVer-stable public API,
/// and is **not** a cryptographic authenticator.
#[cfg(feature = "compile-fail-fingerprint")]
#[doc(hidden)]
pub const __MUNIO_SELFSERVICE_SOURCE_FINGERPRINT: u64 = {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    hash = source_fingerprint_update(hash, include_bytes!("../Cargo.toml"));
    hash = source_fingerprint_update(hash, include_bytes!("crypto.rs"));
    hash = source_fingerprint_update(hash, include_bytes!("entitlement.rs"));
    hash = source_fingerprint_update(hash, include_bytes!("error.rs"));
    hash = source_fingerprint_update(hash, include_bytes!("lib.rs"));
    hash = source_fingerprint_update(hash, include_bytes!("model.rs"));
    hash = source_fingerprint_update(hash, include_bytes!("repository.rs"));
    hash = source_fingerprint_update(hash, include_bytes!("request.rs"));
    source_fingerprint_update(hash, include_bytes!("session_cache.rs"))
};

//! Independent freshness-anchor authority backed by a crash-safe, isolated append-only log.
//!
//! This module is intentionally decoupled from `munio-store-local` and `munio-store-pg` (planned)
//! so the independent freshness authority maintains its own isolated directory kind, lock file,
//! and hash-chained checkpoint log outside backup rollback domains.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::TenantId;
use munio_crypto::registry::{
    AssuranceLabel, CryptoProfile, GovernanceTrustRootBinding, SignatureDomain, SignatureSuite,
    VerifiedProfileException, VerifiedProfileSelection,
};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::{CoSignatureEnvelope, ComponentSignature, TrustedComponentKey};
use munio_custody::sign::{SignatureSigner, SigningComponentKey, sign_cosignature_envelope};

use crate::client::{
    AnchorCryptoPolicy, AnchorVerifier, CheckpointTrustBinding, CheckpointTrustPolicy,
    EpochTrustedKeys, KeySetEpochPolicy, MAX_REPLAY_ENTRIES_CEILING,
};
use crate::codec::{
    decode_log_entry_line, decode_rollover_line, encode_ack_subject, encode_checkpoint_subject,
    encode_fresh_head_subject, encode_log_entry_line, encode_rollover_line,
    encode_rollover_subject, estimated_max_line_bytes, is_rollover_line, split_strict_lf_lines,
};
use crate::error::TrustAnchorError;
use crate::fs_guard::{
    ChildStat, HIGH_WATER_KIND_FILE, TrustedDirHandle, TrustedDirReadHandle,
    ensure_supported_platform, read_file_bounded,
};
#[cfg(doc)]
use crate::model::HighWaterStoreId;
use crate::model::{
    AnchorHeadPayload, AnchorId, AnchorNonce, AnchoredFloorRecord, GENESIS_PREV_DIGEST,
    RolloverMarkerPayload, SignedAnchorAck, SignedCheckpointEntry, SignedFreshHead,
    SignedRolloverMarker,
};

mod custody;
mod high_water;

use custody::{
    acquire_exclusive_lock_handle, acquire_shared_lock_handle, append_line_durable,
    initialize_anchor_dir_locked_handles, io_err, validate_max_log_bytes,
    validate_optional_child_stat, verify_anchor_handles,
};
pub use custody::{
    initialize_anchor_dir, initialize_anchor_dir_locked, initialize_anchor_dir_locked_with_timeout,
    lock_anchor_dir_exclusive, lock_anchor_dir_exclusive_with_timeout, lock_anchor_dir_shared,
    lock_anchor_dir_shared_with_timeout,
};
#[cfg(any(test, feature = "test-support"))]
pub use high_water::InMemoryHighWaterResetAuditSink;
#[cfg(test)]
pub(crate) use high_water::InMemoryHighWaterStore;
pub use high_water::{
    FileTenantHighWaterStore, HighWaterResetAuditHead, HighWaterResetAuditRecord,
    HighWaterResetAuditSink, MAX_AUTHORIZATION_REF_BYTES, PendingHighWaterEvidence,
    PendingHighWaterReconciliationAction, PendingHighWaterReconciliationOutcome, TenantHighWater,
    TenantHighWaterStore, pin_anchor_high_water_pairing,
};
use high_water::{
    ensure_anchor_high_water_pairing_locked, read_anchor_id_file, validate_authorization_ref,
    validate_reset_audit_principals, verify_anchor_high_water_pairing,
};

/// Default maximum number of retained checkpoints persisted per tenant log before compaction.
pub const DEFAULT_MAX_ENTRIES_PER_TENANT: usize = 1_024;

/// Default maximum number of distinct populated tenant tails retained in [`FileAnchorAuthority`]'s
/// in-memory warm cache before evicting the least-recently-used tenant entry.
pub const DEFAULT_MAX_CACHED_TENANTS: usize = 256;

/// Hard upper ceiling on [`AnchorAuthorityConfig::max_cached_tenants`] bounding worst-case warm
/// tail-cache residency in memory.
pub const MAX_CACHED_TENANTS_CEILING: usize = 1_024;

/// Default maximum estimated memory footprint (64 MiB) retained across all entries in
/// [`FileAnchorAuthority`]'s in-memory warm tail cache.
pub const DEFAULT_MAX_TAIL_CACHE_BYTES: usize = 64 * 1024 * 1024;

/// Hard upper ceiling on [`AnchorAuthorityConfig::max_tail_cache_bytes`] (256 MiB).
pub const MAX_TAIL_CACHE_BYTES_CEILING: usize = 256 * 1024 * 1024;

/// Default maximum number of concurrent lock-free cold-load parses/authentications permitted per
/// [`FileAnchorAuthority`] instance.
pub const DEFAULT_MAX_CONCURRENT_COLD_LOADS: usize = 4;

/// Hard upper ceiling on [`AnchorAuthorityConfig::max_concurrent_cold_loads`].
pub const MAX_CONCURRENT_COLD_LOADS_CEILING: usize = 64;

const MAX_COLD_LOAD_RETRIES: usize = 8;

/// Default maximum number of checkpoint entries returned by a single replay call
/// ([`FileAnchorAuthority::replay_from`] / [`FileAnchorAuthority::replay_range`]).
pub const DEFAULT_MAX_REPLAY_PAGE_ENTRIES: usize = 1_024;

/// Default bounded deadline for acquiring shared or exclusive OS locks on the anchor directory.
pub const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(2);

pub(super) const INITIAL_LOCK_BACKOFF: Duration = Duration::from_millis(1);
pub(super) const MAX_LOCK_BACKOFF: Duration = Duration::from_millis(25);

/// Compute the default serialized log byte budget for `suite` so that
/// [`DEFAULT_MAX_ENTRIES_PER_TENANT`] checkpoints plus one optional rollover marker fit at
/// standardized FIPS 204 / FIPS 205 signature sizes.
#[must_use]
pub const fn default_max_log_bytes_for_suite(suite: SignatureSuite) -> u64 {
    ((DEFAULT_MAX_ENTRIES_PER_TENANT as u64) + 1) * (estimated_max_line_bytes(suite) as u64)
}

/// Default maximum serialized log file size per tenant sized for the largest supported signature
/// suite (`cnsa2-mldsa87-slh256s-01`) at [`DEFAULT_MAX_ENTRIES_PER_TENANT`] retained entries plus
/// one rollover marker.
pub const DEFAULT_MAX_LOG_BYTES: u64 =
    default_max_log_bytes_for_suite(SignatureSuite::Cnsa2MlDsa87Slh256s);

/// Hard upper ceiling on any caller-configured `max_log_bytes` accepted by the freshness anchor.
///
/// Prevents unbounded memory allocations from oversized `--max-log-bytes` or configuration values
/// while still accommodating [`DEFAULT_MAX_ENTRIES_PER_TENANT`] retained entries plus one rollover
/// marker under the largest supported signature suite.
pub const MAX_LOG_BYTES_CEILING: u64 = DEFAULT_MAX_LOG_BYTES;

pub(super) const ANCHOR_LOCK_FILE: &str = ".munio-anchor.lock";
pub(super) const ANCHOR_ID_FILE: &str = ".munio-anchor-id";
pub(super) const ANCHOR_ID_PREFIX: &str = "anchor-id-v1";
pub(super) const MAX_ANCHOR_ID_BYTES: u64 = 128;
pub(super) const ANCHOR_HWM_ID_FILE: &str = ".munio-anchor-hwm-id";
pub(super) const HIGH_WATER_LOCK_FILE: &str = ".munio-highwater.lock";
pub(super) const HIGH_WATER_ID_FILE: &str = ".munio-highwater-id";
pub(super) const HIGH_WATER_OWNER_ID_FILE: &str = ".munio-highwater-owner-id";
pub(super) const HIGH_WATER_ID_PREFIX: &str = "hwm-id-v1";
pub(super) const MAX_HIGH_WATER_ID_BYTES: u64 = 128;
pub(super) const HIGH_WATER_MANIFEST_FILE: &str = ".munio-highwater-manifest";
pub(super) const HIGH_WATER_RESERVED_FILE: &str = ".munio-highwater-reserved";
pub(super) const HIGH_WATER_PENDING_FILE: &str = ".munio-highwater-pending";
/// Descriptor-pinned append-only MCJ-1 audit log inside the high-water store recording every
/// [`PendingHighWaterEvidence::AuditedManualTrustReset`] abandonment before pending state is
/// cleared.
pub const HIGH_WATER_RESET_AUDIT_FILE: &str = ".munio-highwater-reset-audit";
pub(super) const HIGH_WATER_RESET_AUDIT_SCHEMA: &str = "munio-highwater-reset-audit-v1";
pub(super) const MAX_HIGH_WATER_RESET_AUDIT_BYTES: u64 = 1_048_576;
pub(super) const HIGH_WATER_ROOT_ALLOWLIST: &[&str] = &[
    HIGH_WATER_LOCK_FILE,
    HIGH_WATER_KIND_FILE,
    HIGH_WATER_ID_FILE,
    HIGH_WATER_OWNER_ID_FILE,
    HIGH_WATER_MANIFEST_FILE,
    HIGH_WATER_RESERVED_FILE,
    HIGH_WATER_PENDING_FILE,
    HIGH_WATER_RESET_AUDIT_FILE,
    TENANTS_DIR,
];
pub(super) const HIGH_WATER_RECORD_PREFIX: &str = "hwm-v1";
pub(super) const MAX_HIGH_WATER_RECORD_BYTES: u64 = 256;
pub(super) const MAX_HIGH_WATER_MANIFEST_BYTES: u64 = 1_048_576;
pub(super) const HIGH_WATER_MANIFEST_ENTRY_BYTES: u64 = 37;

/// Maximum number of distinct tenants that fit inside the bounded `.munio-highwater-manifest`
/// file (`28,339` canonical 36-byte UUID lines plus LF within `1,048,576` bytes).
pub const MAX_HIGH_WATER_TENANTS: usize =
    (MAX_HIGH_WATER_MANIFEST_BYTES / HIGH_WATER_MANIFEST_ENTRY_BYTES) as usize;
pub(super) const TENANTS_DIR: &str = "tenants";

/// Held OS lock guard for an isolated freshness-anchor directory.
///
/// The lock remains held until this guard is dropped. The guard also retains the descriptor-pinned
/// [`TrustedDirHandle`] for the locked anchor root directory so callers performing follow-up
/// metadata reads or writes under the same lock never re-walk the filesystem path.
#[derive(Debug)]
pub struct AnchorDirLock {
    _file: File,
    root_dir: TrustedDirHandle,
    is_exclusive: bool,
}

impl AnchorDirLock {
    /// Return a strictly read-only descriptor-pinned handle to the locked anchor root directory.
    ///
    /// Both shared and exclusive lock holders may inspect metadata and read files through this
    /// handle without ever obtaining mutating directory operations.
    #[must_use]
    pub const fn root_dir(&self) -> TrustedDirReadHandle<'_> {
        TrustedDirReadHandle::new(&self.root_dir)
    }

    /// Return `true` if this guard holds an exclusive anchor directory lock, or `false` if it
    /// holds a shared read lock.
    #[must_use]
    pub const fn is_exclusive(&self) -> bool {
        self.is_exclusive
    }

    /// Return the mutating descriptor-pinned handle to the locked anchor root directory, failing
    /// closed unless this guard holds an **exclusive** lock.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] when called on a shared lock guard.
    pub fn exclusive_root_dir(&self) -> Result<&TrustedDirHandle, TrustAnchorError> {
        if !self.is_exclusive {
            return Err(TrustAnchorError::InvalidInput(
                "exclusive anchor directory lock required for mutation",
            ));
        }
        Ok(&self.root_dir)
    }
}

/// Mandatory cryptographic verifier configuration used by [`FileAnchorAuthority`] to authenticate
/// persisted log tails and rollover markers on every cold load before accepting or extending them.
pub struct AnchorTailAuthenticator {
    /// Cryptographic profile governing signature verification.
    pub profile: CryptoProfile,
    /// Cryptographic profile epoch governing signature verification.
    pub profile_epoch: u64,
    /// Signature verifier backend.
    pub verifier: Arc<dyn SignatureVerifier + Send + Sync>,
    /// Optional verified profile selection witness required for non-genesis profile epochs.
    pub profile_selection: Option<VerifiedProfileSelection>,
    /// Optional verified profile exception witness when `mns2`/`cnsa2` requires an exception.
    pub profile_exception: Option<VerifiedProfileException>,
    /// Optional governance trust-root binding for profile witnesses.
    pub expected_trust_root: Option<GovernanceTrustRootBinding>,
    /// Optional observed assurance label expected under the active cryptographic policy.
    pub observed_assurance_label: Option<AssuranceLabel>,
    /// Policy governing `(trust_root_id, role_id)` verification on persisted entries and rollover
    /// markers. Defaults to [`CheckpointTrustPolicy::ConsistentChainOnly`].
    pub checkpoint_trust_policy: CheckpointTrustPolicy,
    /// Policy governing `key_set_epoch` admission on persisted entries and rollover markers.
    /// Defaults to [`KeySetEpochPolicy::Exact`]`(1)`.
    pub key_set_epoch_policy: KeySetEpochPolicy,
    /// Authoritative per-epoch trusted public key bindings, including an entry matching the
    /// authority's active `signing_keys` in exact order.
    pub epoch_trusted_keys: Vec<EpochTrustedKeys>,
}

impl fmt::Debug for AnchorTailAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnchorTailAuthenticator")
            .field("profile", &self.profile)
            .field("profile_epoch", &self.profile_epoch)
            .field("has_profile_selection", &self.profile_selection.is_some())
            .field("has_profile_exception", &self.profile_exception.is_some())
            .field(
                "has_expected_trust_root",
                &self.expected_trust_root.is_some(),
            )
            .field("observed_assurance_label", &self.observed_assurance_label)
            .field("checkpoint_trust_policy", &self.checkpoint_trust_policy)
            .field("key_set_epoch_policy", &self.key_set_epoch_policy)
            .field("epoch_trusted_keys_count", &self.epoch_trusted_keys.len())
            .finish_non_exhaustive()
    }
}

impl AnchorTailAuthenticator {
    /// Construct a genesis hybrid defense-in-depth tail authenticator (`profile_epoch = 0`).
    #[must_use]
    pub fn hybrid_genesis(
        epoch_trusted_keys: Vec<EpochTrustedKeys>,
        verifier: Arc<dyn SignatureVerifier + Send + Sync>,
    ) -> Self {
        Self::genesis(
            CryptoProfile::HybridDefenseInDepth,
            epoch_trusted_keys,
            verifier,
        )
    }

    /// Construct a genesis tail authenticator for an explicit `profile` (`profile_epoch = 0`).
    #[must_use]
    pub fn genesis(
        profile: CryptoProfile,
        epoch_trusted_keys: Vec<EpochTrustedKeys>,
        verifier: Arc<dyn SignatureVerifier + Send + Sync>,
    ) -> Self {
        Self {
            profile,
            profile_epoch: 0,
            verifier,
            profile_selection: None,
            profile_exception: None,
            expected_trust_root: None,
            observed_assurance_label: None,
            checkpoint_trust_policy: CheckpointTrustPolicy::ConsistentChainOnly,
            key_set_epoch_policy: KeySetEpochPolicy::Exact(1),
            epoch_trusted_keys,
        }
    }

    /// Set the cryptographic profile epoch.
    #[must_use]
    pub const fn with_profile_epoch(mut self, profile_epoch: u64) -> Self {
        self.profile_epoch = profile_epoch;
        self
    }

    /// Attach a verified profile selection witness.
    #[must_use]
    pub fn with_profile_selection(mut self, selection: VerifiedProfileSelection) -> Self {
        self.profile_selection = Some(selection);
        self
    }

    /// Attach a verified profile exception witness.
    #[must_use]
    pub fn with_profile_exception(mut self, exception: VerifiedProfileException) -> Self {
        self.profile_exception = Some(exception);
        self
    }

    /// Attach an expected governance trust-root binding.
    #[must_use]
    pub fn with_expected_trust_root(mut self, trust_root: GovernanceTrustRootBinding) -> Self {
        self.expected_trust_root = Some(trust_root);
        self
    }

    /// Configure the optional observed assurance label expected under the active cryptographic
    /// policy.
    #[must_use]
    pub const fn with_observed_assurance_label(mut self, label: Option<AssuranceLabel>) -> Self {
        self.observed_assurance_label = label;
        self
    }

    /// Configure the [`CheckpointTrustPolicy`] enforced on persisted log tails and candidate
    /// checkpoints.
    #[must_use]
    pub const fn with_checkpoint_trust_policy(mut self, policy: CheckpointTrustPolicy) -> Self {
        self.checkpoint_trust_policy = policy;
        self
    }

    /// Pin an exact `(trust_root_id, role_id)` binding enforced on all entries authenticated by
    /// this authority.
    #[must_use]
    pub const fn with_checkpoint_trust_binding(mut self, trust_root_id: u64, role_id: u64) -> Self {
        self.checkpoint_trust_policy = CheckpointTrustPolicy::Pinned(CheckpointTrustBinding {
            trust_root_id,
            role_id,
        });
        self
    }

    /// Configure the [`KeySetEpochPolicy`] enforced on persisted log tails and candidate
    /// checkpoints.
    #[must_use]
    pub const fn with_key_set_epoch_policy(mut self, policy: KeySetEpochPolicy) -> Self {
        self.key_set_epoch_policy = policy;
        self
    }
}

/// Configuration parameters for a [`FileAnchorAuthority`].
pub struct AnchorAuthorityConfig {
    /// Composite co-signature suite used by the anchor authority.
    pub suite: SignatureSuite,
    /// Ordered signing component keys matching `suite.component_algorithms()`.
    pub signing_keys: Vec<SigningComponentKey>,
    /// Optional explicit active signing key-set epoch matching `signing_keys` inside
    /// `tail_authenticator.epoch_trusted_keys`.
    ///
    /// When `None`, [`FileAnchorAuthority::open`] uniquely resolves the active signing epoch from
    /// the single `epoch_trusted_keys` entry matching `signing_keys` in exact `(algorithm, key_id)`
    /// order, failing closed if zero or multiple epochs match.
    pub signing_key_set_epoch: Option<u64>,
    /// Governance trust-root public keys that MUST NOT be reused (by `key_id` or raw public key
    /// bytes) as freshness-anchor signing or tail-verification keys.
    ///
    /// Must be non-empty unless bootstrap mode is explicitly enabled via
    /// `with_bootstrap_empty_governance_keys` (gated behind the non-default
    /// `bootstrap-empty-governance` feature or unit tests).
    pub excluded_governance_keys: Vec<TrustedComponentKey>,
    /// Explicit bootstrap-only acknowledgement permitting an empty
    /// [`Self::excluded_governance_keys`] list (for example during initial isolated bootstrap
    /// or self-contained test harnesses before governance roots exist).
    ///
    /// Kept private so callers cannot silently flip it in struct literals; opt in explicitly via
    /// `with_bootstrap_empty_governance_keys` when compiled with the non-default
    /// `bootstrap-empty-governance` feature.
    allow_empty_governance_keys: bool,
    /// Maximum checkpoints admitted per tenant log before failing closed with `CapacityExceeded`.
    ///
    /// Operators should keep retained entry counts within clients' configured
    /// [`crate::AnchorVerifier::max_replay_entries`] ceiling (or compact tenant logs before active
    /// recovery spans exceed that ceiling) so superseded pending-intent recovery and retained-entry
    /// verification do not fail with [`TrustAnchorError::ReplaySpanExceedsLimit`].
    pub max_entries_per_tenant: usize,
    /// Maximum distinct populated tenant tails retained in the in-memory warm cache before
    /// deterministic LRU eviction (must be in `1..=MAX_CACHED_TENANTS_CEILING`).
    pub max_cached_tenants: usize,
    /// Maximum estimated memory bytes retained across all entries in the in-memory warm cache
    /// before deterministic LRU eviction (must be in `1..=MAX_TAIL_CACHE_BYTES_CEILING`).
    pub max_tail_cache_bytes: usize,
    /// Maximum number of concurrent lock-free cold-load parse/verification operations admitted
    /// simultaneously (must be in `1..=MAX_CONCURRENT_COLD_LOADS_CEILING`).
    pub max_concurrent_cold_loads: usize,
    /// Maximum number of checkpoint entries returned by a single [`FileAnchorAuthority::replay_range`]
    /// call (must be in `1..=MAX_REPLAY_ENTRIES_CEILING`; defaults to
    /// [`DEFAULT_MAX_REPLAY_PAGE_ENTRIES`]).
    pub max_replay_page_entries: usize,
    /// Maximum serialized log file size in bytes per tenant.
    pub max_log_bytes: u64,
    /// Bounded deadline for acquiring shared or exclusive OS directory locks before returning
    /// [`TrustAnchorError::LockContention`].
    pub lock_timeout: Duration,
    /// Mandatory cryptographic tail authenticator used to verify persisted rollover markers and
    /// tail checkpoints on every cold load.
    pub tail_authenticator: Option<AnchorTailAuthenticator>,
    /// Mandatory monotonic high-water store defending against whole-file log truncation or
    /// rollback.
    ///
    /// Defaults to `None`; callers MUST explicitly supply an external persistent store outside the
    /// anchor backup domain via [`Self::with_high_water_store`] (for example,
    /// [`crate::FileTenantHighWaterStore`]).
    pub high_water_store: Option<Arc<dyn TenantHighWaterStore>>,
}

impl fmt::Debug for AnchorAuthorityConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnchorAuthorityConfig")
            .field("suite", &self.suite)
            .field("signing_keys_len", &self.signing_keys.len())
            .field("signing_key_set_epoch", &self.signing_key_set_epoch)
            .field("excluded_governance_keys", &self.excluded_governance_keys)
            .field(
                "allow_empty_governance_keys",
                &self.allow_empty_governance_keys,
            )
            .field("max_entries_per_tenant", &self.max_entries_per_tenant)
            .field("max_cached_tenants", &self.max_cached_tenants)
            .field("max_tail_cache_bytes", &self.max_tail_cache_bytes)
            .field("max_concurrent_cold_loads", &self.max_concurrent_cold_loads)
            .field("max_replay_page_entries", &self.max_replay_page_entries)
            .field("max_log_bytes", &self.max_log_bytes)
            .field("lock_timeout", &self.lock_timeout)
            .field("tail_authenticator", &self.tail_authenticator)
            .finish_non_exhaustive()
    }
}

impl AnchorAuthorityConfig {
    /// Construct a configuration with suite-aligned default capacity bounds and mandatory
    /// governance key separation (`allows_empty_governance_keys() == false`).
    ///
    /// Callers must populate [`Self::excluded_governance_keys`] (or explicitly opt in via
    /// `with_bootstrap_empty_governance_keys` when compiled with the non-default
    /// `bootstrap-empty-governance` feature), attach a mandatory
    /// [`AnchorTailAuthenticator`] via [`Self::with_tail_authenticator`], and configure a
    /// persistent [`TenantHighWaterStore`] via [`Self::with_high_water_store`] before opening a
    /// [`FileAnchorAuthority`].
    #[must_use]
    pub fn new(suite: SignatureSuite, signing_keys: Vec<SigningComponentKey>) -> Self {
        Self {
            suite,
            signing_keys,
            signing_key_set_epoch: None,
            excluded_governance_keys: Vec::new(),
            allow_empty_governance_keys: false,
            max_entries_per_tenant: DEFAULT_MAX_ENTRIES_PER_TENANT,
            max_cached_tenants: DEFAULT_MAX_CACHED_TENANTS,
            max_tail_cache_bytes: DEFAULT_MAX_TAIL_CACHE_BYTES,
            max_concurrent_cold_loads: DEFAULT_MAX_CONCURRENT_COLD_LOADS,
            max_replay_page_entries: DEFAULT_MAX_REPLAY_PAGE_ENTRIES,
            max_log_bytes: default_max_log_bytes_for_suite(suite),
            lock_timeout: DEFAULT_LOCK_TIMEOUT,
            tail_authenticator: None,
            high_water_store: None,
        }
    }

    /// Explicitly pin the active authority signing key-set epoch.
    ///
    /// Required when multiple entries in `tail_authenticator.epoch_trusted_keys` share the same
    /// `(algorithm, key_id)` sequence as `signing_keys`; otherwise optional when uniquely resolved.
    #[must_use]
    pub const fn with_signing_key_set_epoch(mut self, signing_key_set_epoch: u64) -> Self {
        self.signing_key_set_epoch = Some(signing_key_set_epoch);
        self
    }

    /// Populate the mandatory set of excluded governance trust-root public keys.
    #[must_use]
    pub fn with_excluded_governance_keys(mut self, keys: Vec<TrustedComponentKey>) -> Self {
        self.excluded_governance_keys = keys;
        self
    }

    /// Explicitly opt into bootstrap mode permitting an empty governance trust-root key set.
    ///
    /// Gated behind the non-default `bootstrap-empty-governance` feature (and `cfg(test)`) so
    /// default production builds cannot accidentally waive the non-empty governance key-set
    /// requirement. Even when enabled, any supplied [`Self::excluded_governance_keys`] are still
    /// strictly checked for overlap with anchor signing and tail-verification keys.
    #[cfg(any(test, feature = "bootstrap-empty-governance"))]
    #[must_use]
    pub const fn with_bootstrap_empty_governance_keys(mut self) -> Self {
        self.allow_empty_governance_keys = true;
        self
    }

    /// Return `true` if bootstrap mode permitting an empty governance key set was explicitly
    /// enabled via `with_bootstrap_empty_governance_keys` (available only under `cfg(test)` or
    /// the non-default `bootstrap-empty-governance` feature).
    #[must_use]
    pub const fn allows_empty_governance_keys(&self) -> bool {
        self.allow_empty_governance_keys
    }

    /// Override the bounded lock acquisition deadline.
    #[must_use]
    pub const fn with_lock_timeout(mut self, timeout: Duration) -> Self {
        self.lock_timeout = timeout;
        self
    }

    /// Override the maximum number of populated tenant tails retained in the in-memory warm cache.
    ///
    /// [`FileAnchorAuthority::open`] rejects values of `0` or values exceeding
    /// [`MAX_CACHED_TENANTS_CEILING`].
    #[must_use]
    pub const fn with_max_cached_tenants(mut self, max_cached_tenants: usize) -> Self {
        self.max_cached_tenants = max_cached_tenants;
        self
    }

    /// Override the maximum estimated memory bytes retained in the in-memory warm tail cache.
    ///
    /// [`FileAnchorAuthority::open`] rejects values of `0` or values exceeding
    /// [`MAX_TAIL_CACHE_BYTES_CEILING`].
    #[must_use]
    pub const fn with_max_tail_cache_bytes(mut self, max_tail_cache_bytes: usize) -> Self {
        self.max_tail_cache_bytes = max_tail_cache_bytes;
        self
    }

    /// Override the maximum number of concurrent lock-free cold-load parse/verification calls.
    ///
    /// [`FileAnchorAuthority::open`] rejects values of `0` or values exceeding
    /// [`MAX_CONCURRENT_COLD_LOADS_CEILING`].
    #[must_use]
    pub const fn with_max_concurrent_cold_loads(
        mut self,
        max_concurrent_cold_loads: usize,
    ) -> Self {
        self.max_concurrent_cold_loads = max_concurrent_cold_loads;
        self
    }

    /// Override the maximum number of checkpoint entries returned by a single
    /// [`FileAnchorAuthority::replay_range`] call.
    ///
    /// [`FileAnchorAuthority::open`] rejects values of `0` or values exceeding
    /// [`MAX_REPLAY_ENTRIES_CEILING`]. Requests larger than this ceiling are clamped.
    #[must_use]
    pub const fn with_max_replay_page_entries(mut self, max_replay_page_entries: usize) -> Self {
        self.max_replay_page_entries = max_replay_page_entries;
        self
    }

    /// Attach the mandatory cryptographic tail authenticator for cold-load verification.
    #[must_use]
    pub fn with_tail_authenticator(mut self, authenticator: AnchorTailAuthenticator) -> Self {
        self.tail_authenticator = Some(authenticator);
        self
    }

    /// Configure a caller-supplied [`TenantHighWaterStore`].
    ///
    /// Production deployments MUST provide a persistent store outside the anchor directory's
    /// backup/snapshot domain so whole-file anchor log rollback or deletion is detected across
    /// process restarts.
    #[must_use]
    pub fn with_high_water_store(mut self, store: Arc<dyn TenantHighWaterStore>) -> Self {
        self.high_water_store = Some(store);
        self
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_ephemeral_in_memory_high_water_store(mut self) -> Self {
        self.high_water_store = Some(Arc::new(InMemoryHighWaterStore::new()));
        self
    }
}

/// Summary of an isolated tenant anchor log returned by structural inspection or authenticated
/// verification.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantLogSummary {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Whether the tenant's persisted anchor log file existed on disk.
    pub log_present: bool,
    /// Number of valid hash-chained checkpoint entries currently retained in the log.
    pub entry_count: usize,
    /// Sequence number of the oldest retained checkpoint entry (`Some(1)` unless compacted).
    pub first_retained_sequence: Option<u64>,
    /// Latest committed checkpoint entry, if any.
    pub latest: Option<SignedCheckpointEntry>,
    /// Whether the verified log was compared against a persisted high-water record for `tenant_id`.
    ///
    /// Always `false` for structural inspection or when the tenant log is absent/empty and the
    /// paired high-water store has no prior record for `tenant_id`. Authenticated verification of
    /// a non-empty or rolled-over tenant log with a paired high-water store fails closed with
    /// [`TrustAnchorError::MissingHighWaterRecord`] instead of returning `false`.
    pub rollback_checked: bool,
    /// Sequence number of the persisted high-water mark compared against during authenticated
    /// verification (`None` for structural inspection or when the log is absent/empty with no
    /// persisted high-water record).
    pub high_water_sequence: Option<u64>,
    /// `true` when the verified log's latest committed sequence is strictly greater than
    /// [`Self::high_water_sequence`].
    ///
    /// Because read-only verification never mutates the high-water store, any checkpoints beyond
    /// `high_water_sequence` are cryptographically valid relative to the verified mark but cannot
    /// yet be rollback-checked against a higher mark until the authority advances its high-water
    /// store. Always `false` when `high_water_sequence` is `None` or equals the latest sequence.
    pub latest_beyond_high_water: bool,
}

/// Summary of a single-snapshot cryptographically verified tenant anchor log whose freshness was
/// **not** compared against an external monotonic [`TenantHighWaterStore`].
///
/// Kept distinct from [`TenantLogSummary`] so callers cannot mistake single-snapshot verification
/// (which cannot detect whole-file log truncation, deletion, or rollback to an earlier validly
/// signed state) for rollback-checked verification.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UncheckedTenantLogSummary {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Whether the tenant's persisted anchor log file existed on disk.
    pub log_present: bool,
    /// Number of valid hash-chained checkpoint entries currently retained in the log.
    pub entry_count: usize,
    /// Sequence number of the oldest retained checkpoint entry (`Some(1)` unless compacted).
    pub first_retained_sequence: Option<u64>,
    /// Latest committed checkpoint entry, if any.
    pub latest: Option<SignedCheckpointEntry>,
}

pub(super) fn tenant_log_filename(tenant_id: &TenantId) -> String {
    format!("{}.anchor.log", tenant_id.as_str())
}

#[cfg(all(test, unix))]
pub(super) fn tenant_log_path(root: &Path, tenant_id: &TenantId) -> PathBuf {
    root.join(TENANTS_DIR).join(tenant_log_filename(tenant_id))
}

pub(super) struct ParsedTenantLog {
    rollover: Option<SignedRolloverMarker>,
    entries: Vec<SignedCheckpointEntry>,
    line_spans: Vec<(u64, usize)>,
}

/// Metadata fingerprint used to detect external mutations before serving a cached tenant tail.
///
/// Includes `st_dev`, `st_ino`, `st_mtime`/`st_mtime_nsec`, `st_ctime`/`st_ctime_nsec`, and file
/// byte length so out-of-band rewrites that restore `mtime` still invalidate the warm cache via
/// `ctime`. **Boundary:** filesystem timestamp metadata is cache hardening, not a cryptographic
/// integrity proof against a same-UID adversary modifying the custody store directly; full
/// cryptographic log authentication is performed on every cold load and via
/// [`FileAnchorAuthority::verify_chain`] / [`verify_tenant_log_authenticated_with_high_water`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct LogFileStamp {
    dev: u64,
    ino: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
    ctime_sec: i64,
    ctime_nsec: i64,
    len: u64,
}

impl LogFileStamp {
    fn from_metadata(meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            Self {
                dev: meta.dev(),
                ino: meta.ino(),
                mtime_sec: meta.mtime(),
                mtime_nsec: meta.mtime_nsec(),
                ctime_sec: meta.ctime(),
                ctime_nsec: meta.ctime_nsec(),
                len: meta.len(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                dev: 0,
                ino: 0,
                mtime_sec: 0,
                mtime_nsec: 0,
                ctime_sec: 0,
                ctime_nsec: 0,
                len: meta.len(),
            }
        }
    }

    fn from_child_stat(stat: &ChildStat) -> Self {
        Self {
            dev: stat.dev,
            ino: stat.ino,
            mtime_sec: stat.mtime_sec,
            mtime_nsec: stat.mtime_nsec,
            ctime_sec: stat.ctime_sec,
            ctime_nsec: stat.ctime_nsec,
            len: stat.size,
        }
    }
}

type RawLogEntryTuple = (u64, Sha512Digest, Sha512Digest, String);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CachedSpan {
    offset: u64,
    len: usize,
    digest: Sha512Digest,
}

pub(super) enum WarmAppendLookup {
    Advance {
        entry_count: usize,
        stamp: LogFileStamp,
        latest: Box<SignedCheckpointEntry>,
    },
    Compacted {
        earliest_retained: u64,
    },
    RetainedDuplicate {
        stamp: LogFileStamp,
        expected_prev: Sha512Digest,
        span: CachedSpan,
    },
    IndexOverflow,
    ColdFallback,
}

#[derive(Debug)]
pub(super) struct CachedTenantTail {
    stamp: LogFileStamp,
    entry_count: usize,
    first_retained_sequence: u64,
    first_retained_digest: Sha512Digest,
    retired_head_digest: Sha512Digest,
    rollover: Option<SignedRolloverMarker>,
    latest: SignedCheckpointEntry,
    digest_index: BTreeMap<Sha512Digest, usize>,
    sequence_spans: Vec<CachedSpan>,
}

/// Conservative multiplier accounting for in-memory parsed checkpoint structures, `Vec` growth
/// headroom, and line-span indices relative to raw serialized log bytes.
const PARSED_LOG_MEMORY_MULTIPLIER: u64 = 2;

/// Fixed per-operation overhead added to non-empty parsed log memory budgets.
const PARSED_LOG_FIXED_OVERHEAD_BYTES: u64 = 4_096;

/// Conservative byte budget for parsed in-memory entries derived from `raw_len` serialized bytes.
pub(super) const fn parsed_log_budget_bytes(raw_len: u64) -> u64 {
    if raw_len == 0 {
        return 0;
    }
    raw_len
        .saturating_mul(PARSED_LOG_MEMORY_MULTIPLIER)
        .saturating_add(PARSED_LOG_FIXED_OVERHEAD_BYTES)
}

/// Conservative peak byte budget covering simultaneous residency of raw serialized bytes and
/// parsed in-memory checkpoint structures during a cold load or warm replay span read.
pub(super) const fn raw_and_parsed_budget_bytes(raw_len: u64) -> u64 {
    if raw_len == 0 {
        return 0;
    }
    raw_len.saturating_add(parsed_log_budget_bytes(raw_len))
}

/// Process-wide aggregate byte budget shared across all concurrent cold-load reads, warm span
/// replays, and parsed log lifecycles (across multiple [`FileAnchorAuthority`] instances and
/// standalone `inspect_*`/`verify_*`/`reconcile_*` entry points).
const MAX_PROCESS_COLD_LOAD_BYTES: u64 = raw_and_parsed_budget_bytes(MAX_LOG_BYTES_CEILING)
    .saturating_mul(DEFAULT_MAX_CONCURRENT_COLD_LOADS as u64);

static GLOBAL_COLD_LOAD_BYTE_GATE: ColdLoadByteGate =
    ColdLoadByteGate::new(MAX_PROCESS_COLD_LOAD_BYTES);

#[derive(Debug)]
struct ColdLoadByteGateState {
    in_flight_bytes: u64,
    next_ticket: u64,
    waiters: VecDeque<u64>,
}

#[derive(Debug)]
struct ColdLoadByteGate {
    max_bytes: u64,
    state: Mutex<ColdLoadByteGateState>,
    available: Condvar,
    #[cfg(test)]
    max_observed_bytes: std::sync::atomic::AtomicU64,
}

impl ColdLoadByteGate {
    const fn new(max_bytes: u64) -> Self {
        Self {
            max_bytes,
            state: Mutex::new(ColdLoadByteGateState {
                in_flight_bytes: 0,
                next_ticket: 0,
                waiters: VecDeque::new(),
            }),
            available: Condvar::new(),
            #[cfg(test)]
            max_observed_bytes: std::sync::atomic::AtomicU64::new(0),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, ColdLoadByteGateState> {
        match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => {
                self.state.clear_poison();
                poisoned.into_inner()
            }
        }
    }

    #[cfg(test)]
    fn in_flight_bytes(&self) -> u64 {
        self.lock_state().in_flight_bytes
    }

    fn try_acquire(
        &self,
        requested_bytes: u64,
    ) -> Result<Option<ColdLoadBytePermit<'_>>, TrustAnchorError> {
        if requested_bytes > self.max_bytes {
            return Err(TrustAnchorError::CapacityExceeded(
                "cold-load byte request exceeds global memory budget",
            ));
        }
        if requested_bytes == 0 {
            return Ok(Some(ColdLoadBytePermit {
                gate: self,
                bytes: 0,
            }));
        }
        let mut guard = self.lock_state();
        if !guard.waiters.is_empty() {
            return Ok(None);
        }
        if let Some(next) = guard.in_flight_bytes.checked_add(requested_bytes)
            && next <= self.max_bytes
        {
            guard.in_flight_bytes = next;
            #[cfg(test)]
            let _ = self
                .max_observed_bytes
                .fetch_max(next, std::sync::atomic::Ordering::Relaxed);
            return Ok(Some(ColdLoadBytePermit {
                gate: self,
                bytes: requested_bytes,
            }));
        }
        Ok(None)
    }

    /// Reuse an already-reserved permit (shrinking any surplus) when it covers `requested_bytes`,
    /// or release an undersized reservation and attempt a non-blocking fair acquisition.
    fn claim_or_try_acquire<'a>(
        &'a self,
        reserved: &mut Option<ColdLoadBytePermit<'a>>,
        requested_bytes: u64,
    ) -> Result<Option<ColdLoadBytePermit<'a>>, TrustAnchorError> {
        if requested_bytes > self.max_bytes {
            return Err(TrustAnchorError::CapacityExceeded(
                "cold-load byte request exceeds global memory budget",
            ));
        }
        if let Some(mut existing) = reserved.take() {
            if existing.bytes >= requested_bytes {
                existing.shrink_to(requested_bytes);
                return Ok(Some(existing));
            }
            drop(existing);
        }
        self.try_acquire(requested_bytes)
    }

    /// Wait in strict FIFO ticket order until `requested_bytes` are available (up to `deadline`),
    /// returning a **reserved** [`ColdLoadBytePermit`] so smaller concurrent callers cannot starve
    /// or jump ahead of queued larger requests.
    fn acquire_deadline(
        &self,
        requested_bytes: u64,
        deadline: Instant,
    ) -> Result<ColdLoadBytePermit<'_>, TrustAnchorError> {
        if requested_bytes > self.max_bytes {
            return Err(TrustAnchorError::CapacityExceeded(
                "cold-load byte request exceeds global memory budget",
            ));
        }
        if requested_bytes == 0 {
            return Ok(ColdLoadBytePermit {
                gate: self,
                bytes: 0,
            });
        }
        let mut guard = self.lock_state();
        if guard.waiters.is_empty()
            && let Some(next) = guard.in_flight_bytes.checked_add(requested_bytes)
            && next <= self.max_bytes
        {
            guard.in_flight_bytes = next;
            #[cfg(test)]
            let _ = self
                .max_observed_bytes
                .fetch_max(next, std::sync::atomic::Ordering::Relaxed);
            return Ok(ColdLoadBytePermit {
                gate: self,
                bytes: requested_bytes,
            });
        }
        let ticket = guard.next_ticket;
        guard.next_ticket = guard.next_ticket.wrapping_add(1);
        guard.waiters.push_back(ticket);
        while guard.waiters.front().copied() != Some(ticket)
            || guard
                .in_flight_bytes
                .checked_add(requested_bytes)
                .is_none_or(|next| next > self.max_bytes)
        {
            let Some(remaining) = deadline
                .checked_duration_since(Instant::now())
                .filter(|rem| !rem.is_zero())
            else {
                if let Some(pos) = guard.waiters.iter().position(|&id| id == ticket) {
                    let _ = guard.waiters.remove(pos);
                }
                self.available.notify_all();
                return Err(TrustAnchorError::LockContention);
            };
            let (next_guard, _) = match self.available.wait_timeout(guard, remaining) {
                Ok(pair) => pair,
                Err(poisoned) => {
                    self.state.clear_poison();
                    poisoned.into_inner()
                }
            };
            guard = next_guard;
        }
        let _ = guard.waiters.pop_front();
        guard.in_flight_bytes = guard.in_flight_bytes.saturating_add(requested_bytes);
        #[cfg(test)]
        let _ = self
            .max_observed_bytes
            .fetch_max(guard.in_flight_bytes, std::sync::atomic::Ordering::Relaxed);
        self.available.notify_all();
        Ok(ColdLoadBytePermit {
            gate: self,
            bytes: requested_bytes,
        })
    }

    fn acquire(
        &self,
        requested_bytes: u64,
        timeout: Duration,
    ) -> Result<ColdLoadBytePermit<'_>, TrustAnchorError> {
        let deadline =
            Instant::now()
                .checked_add(timeout)
                .ok_or(TrustAnchorError::InvalidInput(
                    "lock timeout overflows monotonic clock deadline",
                ))?;
        self.acquire_deadline(requested_bytes, deadline)
    }
}

struct ColdLoadBytePermit<'a> {
    gate: &'a ColdLoadByteGate,
    bytes: u64,
}

impl ColdLoadBytePermit<'_> {
    /// Release excess reserved bytes (for example, once raw file bytes are dropped after parsing)
    /// while retaining the remaining byte budget until the accounted parsed objects are dropped.
    fn shrink_to(&mut self, new_bytes: u64) {
        if new_bytes >= self.bytes {
            return;
        }
        let release = self.bytes - new_bytes;
        self.bytes = new_bytes;
        let mut guard = self.gate.lock_state();
        guard.in_flight_bytes = guard.in_flight_bytes.saturating_sub(release);
        self.gate.available.notify_all();
    }
}

impl Drop for ColdLoadBytePermit<'_> {
    fn drop(&mut self) {
        if self.bytes == 0 {
            return;
        }
        let mut guard = self.gate.lock_state();
        guard.in_flight_bytes = guard.in_flight_bytes.saturating_sub(self.bytes);
        self.gate.available.notify_all();
    }
}

enum BudgetedLogSnapshot<'a> {
    Missing,
    Loaded {
        raw: Vec<u8>,
        stamp: LogFileStamp,
        permit: ColdLoadBytePermit<'a>,
    },
    RetryAfterBytes(u64),
}

struct ColdLoadGate {
    max_in_flight: usize,
    in_flight: Mutex<usize>,
    available: Condvar,
    #[cfg(test)]
    max_observed_in_flight: std::sync::atomic::AtomicUsize,
}

impl ColdLoadGate {
    const fn new(max_in_flight: usize) -> Self {
        Self {
            max_in_flight,
            in_flight: Mutex::new(0),
            available: Condvar::new(),
            #[cfg(test)]
            max_observed_in_flight: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    fn acquire(&self, timeout: Duration) -> Result<ColdLoadPermit<'_>, TrustAnchorError> {
        let start = Instant::now();
        let mut guard = match self.in_flight.lock() {
            Ok(g) => g,
            Err(poisoned) => {
                self.in_flight.clear_poison();
                poisoned.into_inner()
            }
        };
        while *guard >= self.max_in_flight {
            let remaining = timeout
                .checked_sub(start.elapsed())
                .filter(|rem| !rem.is_zero())
                .ok_or(TrustAnchorError::LockContention)?;
            let (next_guard, _) = match self.available.wait_timeout(guard, remaining) {
                Ok(pair) => pair,
                Err(poisoned) => {
                    self.in_flight.clear_poison();
                    poisoned.into_inner()
                }
            };
            guard = next_guard;
        }
        *guard = guard.saturating_add(1);
        #[cfg(test)]
        let _ = self
            .max_observed_in_flight
            .fetch_max(*guard, std::sync::atomic::Ordering::Relaxed);
        Ok(ColdLoadPermit { gate: self })
    }
}

struct ColdLoadPermit<'a> {
    gate: &'a ColdLoadGate,
}

impl Drop for ColdLoadPermit<'_> {
    fn drop(&mut self) {
        let mut guard = match self.gate.in_flight.lock() {
            Ok(g) => g,
            Err(poisoned) => {
                self.gate.in_flight.clear_poison();
                poisoned.into_inner()
            }
        };
        *guard = guard.saturating_sub(1);
        self.gate.available.notify_one();
    }
}

pub(super) fn estimate_signature_envelope_bytes(envelope: &CoSignatureEnvelope) -> usize {
    let mut bytes = core::mem::size_of::<CoSignatureEnvelope>()
        .saturating_add(envelope.canonical_subject.len());
    for comp in &envelope.components {
        bytes = bytes
            .saturating_add(core::mem::size_of::<ComponentSignature>())
            .saturating_add(comp.algorithm.len())
            .saturating_add(comp.key_id.len())
            .saturating_add(comp.signature.len());
    }
    bytes
}

pub(super) fn estimate_cached_tail_bytes(tail: &CachedTenantTail) -> usize {
    // Include conservative per-node overhead for BTreeMap<Sha512Digest, usize> entries.
    const BTREE_ENTRY_OVERHEAD: usize = 32;
    let mut bytes = core::mem::size_of::<CachedTenantTail>();
    bytes = bytes.saturating_add(estimate_signature_envelope_bytes(&tail.latest.envelope));
    if let Some(rollover) = &tail.rollover {
        bytes = bytes.saturating_add(estimate_signature_envelope_bytes(&rollover.envelope));
    }
    bytes = bytes.saturating_add(
        tail.digest_index.len().saturating_mul(
            core::mem::size_of::<Sha512Digest>()
                .saturating_add(core::mem::size_of::<usize>())
                .saturating_add(BTREE_ENTRY_OVERHEAD),
        ),
    );
    bytes = bytes.saturating_add(
        tail.sequence_spans
            .capacity()
            .saturating_mul(core::mem::size_of::<CachedSpan>()),
    );
    bytes
}

#[derive(Debug)]
pub(super) struct TenantTailCache {
    entries: BTreeMap<TenantId, (u64, usize, CachedTenantTail)>,
    lru_order: BTreeMap<u64, TenantId>,
    total_bytes: usize,
    max_entries: usize,
    max_bytes: usize,
    access_tick: u64,
}

impl TenantTailCache {
    const fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            lru_order: BTreeMap::new(),
            total_bytes: 0,
            max_entries,
            max_bytes,
            access_tick: 0,
        }
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.lru_order.clear();
        self.total_bytes = 0;
        self.access_tick = 0;
    }

    #[cfg(all(test, unix))]
    fn contains_key(&self, tenant_id: &TenantId) -> bool {
        self.entries.contains_key(tenant_id)
    }

    #[cfg(all(test, unix))]
    fn get(&self, tenant_id: &TenantId) -> Option<&CachedTenantTail> {
        self.entries.get(tenant_id).map(|(_, _, tail)| tail)
    }

    fn next_tick(&mut self) -> u64 {
        if let Some(next) = self.access_tick.checked_add(1) {
            self.access_tick = next;
            return next;
        }
        // Re-compact monotonically ordered ticks on theoretical u64::MAX wrap.
        let ordered: Vec<TenantId> = self.lru_order.values().cloned().collect();
        self.lru_order.clear();
        let mut tick = 0u64;
        for id in ordered {
            tick = tick.saturating_add(1);
            if let Some(entry) = self.entries.get_mut(&id) {
                entry.0 = tick;
                let _ = self.lru_order.insert(tick, id);
            }
        }
        tick = tick.saturating_add(1);
        self.access_tick = tick;
        tick
    }

    fn evict_over_budget(&mut self) {
        while self.entries.len() > self.max_entries || self.total_bytes > self.max_bytes {
            let Some((_, evict_id)) = self.lru_order.pop_first() else {
                break;
            };
            if let Some((_, evicted_bytes, _)) = self.entries.remove(&evict_id) {
                self.total_bytes = self.total_bytes.saturating_sub(evicted_bytes);
            }
        }
    }

    fn with_entry_and_touch<R>(
        &mut self,
        tenant_id: &TenantId,
        expected_stamp: LogFileStamp,
        f: impl FnOnce(&CachedTenantTail) -> R,
    ) -> Option<(u64, Sha512Digest, R)> {
        let matches_stamp = self
            .entries
            .get(tenant_id)
            .is_some_and(|(_, _, tail)| tail.stamp == expected_stamp);
        if !matches_stamp {
            let _ = self.remove(tenant_id);
            return None;
        }
        let tick = self.next_tick();
        let entry = self.entries.get_mut(tenant_id)?;
        let old_tick = entry.0;
        entry.0 = tick;
        let _ = self.lru_order.remove(&old_tick);
        let _ = self.lru_order.insert(tick, tenant_id.clone());
        let tail = &entry.2;
        let latest_seq = tail.latest.record.sequence;
        let latest_digest = tail.latest.checkpoint_digest;
        Some((latest_seq, latest_digest, f(tail)))
    }

    fn get_mut(&mut self, tenant_id: &TenantId) -> Option<&mut CachedTenantTail> {
        let tick = self.next_tick();
        let entry = self.entries.get_mut(tenant_id)?;
        let old_tick = entry.0;
        entry.0 = tick;
        let _ = self.lru_order.remove(&old_tick);
        let _ = self.lru_order.insert(tick, tenant_id.clone());
        Some(&mut entry.2)
    }

    fn recompute_entry_bytes(&mut self, tenant_id: &TenantId) {
        let Some((old_tick, old_bytes, tail)) = self.entries.get_mut(tenant_id) else {
            return;
        };
        let new_bytes = estimate_cached_tail_bytes(tail);
        self.total_bytes = self
            .total_bytes
            .saturating_sub(*old_bytes)
            .saturating_add(new_bytes);
        *old_bytes = new_bytes;
        let _ = old_tick;
        if new_bytes > self.max_bytes {
            let _ = self.remove(tenant_id);
        } else {
            self.evict_over_budget();
        }
    }

    fn insert(&mut self, tenant_id: TenantId, tail: CachedTenantTail) -> Option<CachedTenantTail> {
        let entry_bytes = estimate_cached_tail_bytes(&tail);
        if entry_bytes > self.max_bytes {
            return self.remove(&tenant_id);
        }
        let tick = self.next_tick();
        let previous = self
            .entries
            .insert(tenant_id.clone(), (tick, entry_bytes, tail))
            .map(|(old_tick, old_bytes, prev)| {
                let _ = self.lru_order.remove(&old_tick);
                self.total_bytes = self.total_bytes.saturating_sub(old_bytes);
                prev
            });
        let _ = self.lru_order.insert(tick, tenant_id);
        self.total_bytes = self.total_bytes.saturating_add(entry_bytes);
        self.evict_over_budget();
        previous
    }

    fn remove(&mut self, tenant_id: &TenantId) -> Option<CachedTenantTail> {
        self.entries
            .remove(tenant_id)
            .map(|(old_tick, old_bytes, prev)| {
                let _ = self.lru_order.remove(&old_tick);
                self.total_bytes = self.total_bytes.saturating_sub(old_bytes);
                prev
            })
    }
}

pub(super) fn standalone_max_entries_for_budget(max_log_bytes: u64) -> usize {
    // Every valid canonical checkpoint line exceeds 350 bytes (header, digests, hex subject, and
    // signatures), so capping parsed lines to `max_log_bytes / 256` never rejects a valid log
    // while preventing tiny-line memory amplification before decoding.
    usize::try_from(max_log_bytes / 256)
        .unwrap_or(usize::MAX)
        .max(2)
}

pub(super) fn parse_and_validate_tenant_log_bytes(
    tenant_id: &TenantId,
    raw: &[u8],
    max_entries: usize,
) -> Result<ParsedTenantLog, TrustAnchorError> {
    let max_lines = max_entries.saturating_add(1);
    let lines = split_strict_lf_lines(raw, max_lines)?;
    if lines.is_empty() {
        return Ok(ParsedTenantLog {
            rollover: None,
            entries: Vec::new(),
            line_spans: Vec::new(),
        });
    }

    let (
        rollover,
        entry_lines,
        mut cursor,
        mut prev_digest,
        mut expected_seq,
        mut prev_floors_and_epoch,
        mut expected_trust_binding,
        mut expected_anchor_id,
    ) = if is_rollover_line(lines[0]) {
        let marker = decode_rollover_line(lines[0])?;
        if marker.payload.tenant_id != *tenant_id {
            return Err(TrustAnchorError::TenantMismatch);
        }
        if marker.payload.retired_head_trust_root_id == 0
            || marker.payload.retired_head_role_id == 0
        {
            return Err(TrustAnchorError::CoordinateMismatch);
        }
        if lines.len() < 2 {
            return Err(TrustAnchorError::CorruptLog(
                "rollover marker must be followed by at least one retained checkpoint",
            ));
        }
        let first_seq = marker.payload.first_retained_sequence;
        let retired_digest = marker.payload.retired_head_digest;
        let retired_floors = (
            marker.payload.retired_head_floors,
            marker.payload.retired_head_key_set_epoch,
        );
        let retired_trust_binding = (
            marker.payload.retired_head_trust_root_id,
            marker.payload.retired_head_role_id,
        );
        let rollover_anchor_id = marker.payload.anchor_id;
        let rollover_advance = u64::try_from(lines[0].len())
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        (
            Some(marker),
            &lines[1..],
            rollover_advance,
            retired_digest,
            first_seq,
            Some(retired_floors),
            Some(retired_trust_binding),
            Some(rollover_anchor_id),
        )
    } else {
        (
            None,
            &lines[..],
            0u64,
            GENESIS_PREV_DIGEST,
            1u64,
            None,
            None,
            None,
        )
    };

    if entry_lines.len() > max_entries {
        return Err(TrustAnchorError::CapacityExceeded(
            "tenant anchor log exceeds max_entries_per_tenant",
        ));
    }

    let mut entries = Vec::with_capacity(entry_lines.len());
    let mut line_spans = Vec::with_capacity(entry_lines.len());
    for line in entry_lines {
        let line_start = cursor;
        let line_len = line.len();
        cursor = cursor
            .saturating_add(u64::try_from(line_len).unwrap_or(u64::MAX))
            .saturating_add(1);
        let entry = decode_log_entry_line(line)?;
        if entry.record.tenant_id != *tenant_id {
            return Err(TrustAnchorError::TenantMismatch);
        }
        if entry.record.trust_root_id == 0 || entry.record.role_id == 0 {
            return Err(TrustAnchorError::CoordinateMismatch);
        }
        if let Some(anchor_id) = expected_anchor_id {
            if entry.anchor_id != anchor_id {
                return Err(TrustAnchorError::CoordinateMismatch);
            }
        } else {
            expected_anchor_id = Some(entry.anchor_id);
        }
        let entry_trust_binding = (entry.record.trust_root_id, entry.record.role_id);
        if let Some(expected_binding) = expected_trust_binding {
            if entry_trust_binding != expected_binding {
                return Err(TrustAnchorError::CoordinateMismatch);
            }
        } else {
            expected_trust_binding = Some(entry_trust_binding);
        }
        if entry.record.sequence != expected_seq {
            return Err(TrustAnchorError::ChainBroken {
                sequence: entry.record.sequence,
            });
        }
        if entry.record.prev_checkpoint_digest != prev_digest {
            return Err(TrustAnchorError::ChainBroken {
                sequence: entry.record.sequence,
            });
        }
        if let Some((prev_floors, prev_key_epoch)) = prev_floors_and_epoch
            && !is_monotonic_successor(
                prev_floors,
                prev_key_epoch,
                entry.record.floors,
                entry.record.key_set_epoch,
            )
        {
            return Err(TrustAnchorError::ChainBroken {
                sequence: entry.record.sequence,
            });
        }
        prev_digest = entry.checkpoint_digest;
        prev_floors_and_epoch = Some((entry.record.floors, entry.record.key_set_epoch));
        expected_seq = expected_seq
            .checked_add(1)
            .ok_or(TrustAnchorError::EpochExhausted)?;
        entries.push(entry);
        line_spans.push((line_start, line_len));
    }

    Ok(ParsedTenantLog {
        rollover,
        entries,
        line_spans,
    })
}

pub(super) const fn log_read_stamps_consistent(
    before: LogFileStamp,
    read_len: u64,
    after: LogFileStamp,
) -> bool {
    before.dev == after.dev
        && before.ino == after.ino
        && before.mtime_sec == after.mtime_sec
        && before.mtime_nsec == after.mtime_nsec
        && before.ctime_sec == after.ctime_sec
        && before.ctime_nsec == after.ctime_nsec
        && before.len == read_len
        && after.len == read_len
}

pub(crate) fn ensure_non_nil_tenant(tenant_id: &TenantId) -> Result<(), TrustAnchorError> {
    if tenant_id.is_nil() {
        return Err(TrustAnchorError::InvalidInput("tenant_id must not be nil"));
    }
    Ok(())
}

/// Read bounded raw bytes and consistency-verified file stamp for a tenant's persisted log via
/// the pinned `tenants_dir` descriptor while reserving a conservative raw+parsed memory bound for
/// `meta.len()` from `byte_gate` without blocking on `byte_gate` while holding a shared anchor
/// lock.
///
/// The bounded read limit is capped strictly to `file_len` so concurrent file growth cannot
/// allocate past the reserved byte budget before stamp revalidation fails closed.
fn try_read_raw_tenant_log_bytes_budgeted<'a>(
    tenants_dir: &TrustedDirHandle,
    tenant_id: &TenantId,
    max_log_bytes: u64,
    byte_gate: &'a ColdLoadByteGate,
    reserved_permit: &mut Option<ColdLoadBytePermit<'a>>,
) -> Result<BudgetedLogSnapshot<'a>, TrustAnchorError> {
    validate_max_log_bytes(max_log_bytes)?;
    let log_name = tenant_log_filename(tenant_id);
    let Some(mut file) = tenants_dir.open_file_readonly(&log_name)? else {
        drop(reserved_permit.take());
        return Ok(BudgetedLogSnapshot::Missing);
    };
    let meta = file.metadata().map_err(io_err)?;
    let file_len = meta.len();
    if file_len > max_log_bytes {
        return Err(TrustAnchorError::CapacityExceeded(
            "persisted tenant anchor log exceeds max_log_bytes",
        ));
    }
    let reserved_bytes = raw_and_parsed_budget_bytes(file_len);
    let Some(permit) = byte_gate.claim_or_try_acquire(reserved_permit, reserved_bytes)? else {
        return Ok(BudgetedLogSnapshot::RetryAfterBytes(reserved_bytes));
    };
    let before_stamp = LogFileStamp::from_metadata(&meta);
    let raw = read_file_bounded(
        &mut file,
        file_len,
        TrustAnchorError::CorruptLog("tenant anchor log changed during read"),
    )?;
    let meta_after = file.metadata().map_err(io_err)?;
    let raw_len = u64::try_from(raw.len()).unwrap_or(u64::MAX);
    let after_stamp = LogFileStamp::from_metadata(&meta_after);
    if !log_read_stamps_consistent(before_stamp, raw_len, after_stamp) {
        return Err(TrustAnchorError::CorruptLog(
            "tenant anchor log changed during read",
        ));
    }
    Ok(BudgetedLogSnapshot::Loaded {
        raw,
        stamp: after_stamp,
        permit,
    })
}

/// Read bounded raw bytes and consistency-verified file stamp for a tenant's persisted log via
/// the pinned `tenants_dir` descriptor, waiting on `byte_gate` up to `timeout` when the caller
/// already holds its lock and will not re-acquire another anchor lock while holding the permit.
///
/// Reserves the conservative raw+parsed memory bound for `file_len` and caps `read_file_bounded`
/// to `file_len` so concurrent growth never allocates past the reserved budget.
fn read_raw_tenant_log_bytes_with_gate<'a>(
    tenants_dir: &TrustedDirHandle,
    tenant_id: &TenantId,
    max_log_bytes: u64,
    byte_gate: &'a ColdLoadByteGate,
    timeout: Duration,
) -> Result<Option<(Vec<u8>, LogFileStamp, ColdLoadBytePermit<'a>)>, TrustAnchorError> {
    validate_max_log_bytes(max_log_bytes)?;
    let log_name = tenant_log_filename(tenant_id);
    let Some(mut file) = tenants_dir.open_file_readonly(&log_name)? else {
        return Ok(None);
    };
    let meta = file.metadata().map_err(io_err)?;
    let file_len = meta.len();
    if file_len > max_log_bytes {
        return Err(TrustAnchorError::CapacityExceeded(
            "persisted tenant anchor log exceeds max_log_bytes",
        ));
    }
    let reserved_bytes = raw_and_parsed_budget_bytes(file_len);
    let permit = byte_gate.acquire(reserved_bytes, timeout)?;
    let before_stamp = LogFileStamp::from_metadata(&meta);
    let raw = read_file_bounded(
        &mut file,
        file_len,
        TrustAnchorError::CorruptLog("tenant anchor log changed during read"),
    )?;
    let meta_after = file.metadata().map_err(io_err)?;
    let raw_len = u64::try_from(raw.len()).unwrap_or(u64::MAX);
    let after_stamp = LogFileStamp::from_metadata(&meta_after);
    if !log_read_stamps_consistent(before_stamp, raw_len, after_stamp) {
        return Err(TrustAnchorError::CorruptLog(
            "tenant anchor log changed during read",
        ));
    }
    Ok(Some((raw, after_stamp, permit)))
}

/// Parse and structurally verify every entry (and optional rollover marker) in a tenant's
/// persisted hash-chained log via the pinned `tenants_dir` descriptor, returning both the parsed
/// log and the file stamp if the log file existed on disk.
#[cfg(all(test, unix))]
pub(super) fn read_and_validate_tenant_log(
    tenants_dir: &TrustedDirHandle,
    tenant_id: &TenantId,
    max_log_bytes: u64,
    max_entries: usize,
) -> Result<(ParsedTenantLog, Option<LogFileStamp>), TrustAnchorError> {
    let (parsed, stamp, _permit) = read_and_validate_tenant_log_with_gate(
        tenants_dir,
        tenant_id,
        max_log_bytes,
        max_entries,
        &GLOBAL_COLD_LOAD_BYTE_GATE,
        DEFAULT_LOCK_TIMEOUT,
    )?;
    Ok((parsed, stamp))
}

fn read_and_validate_tenant_log_with_gate<'a>(
    tenants_dir: &TrustedDirHandle,
    tenant_id: &TenantId,
    max_log_bytes: u64,
    max_entries: usize,
    byte_gate: &'a ColdLoadByteGate,
    timeout: Duration,
) -> Result<
    (
        ParsedTenantLog,
        Option<LogFileStamp>,
        Option<ColdLoadBytePermit<'a>>,
    ),
    TrustAnchorError,
> {
    let Some((raw, stamp, mut permit)) = read_raw_tenant_log_bytes_with_gate(
        tenants_dir,
        tenant_id,
        max_log_bytes,
        byte_gate,
        timeout,
    )?
    else {
        return Ok((
            ParsedTenantLog {
                rollover: None,
                entries: Vec::new(),
                line_spans: Vec::new(),
            },
            None,
            None,
        ));
    };
    let raw_len = u64::try_from(raw.len()).unwrap_or(u64::MAX);
    let parsed = parse_and_validate_tenant_log_bytes(tenant_id, &raw, max_entries)?;
    drop(raw);
    permit.shrink_to(parsed_log_budget_bytes(raw_len));
    Ok((parsed, Some(stamp), Some(permit)))
}

pub(crate) const fn is_monotonic_floor_vector(
    prev_floors: munio_kernel::trust::FloorVector,
    next_floors: munio_kernel::trust::FloorVector,
) -> bool {
    next_floors.trust_floor >= prev_floors.trust_floor
        && next_floors.revocation_epoch >= prev_floors.revocation_epoch
        && next_floors.profile_epoch >= prev_floors.profile_epoch
        && next_floors.recovery_generation >= prev_floors.recovery_generation
}

pub(crate) const fn is_monotonic_successor(
    prev_floors: munio_kernel::trust::FloorVector,
    prev_key_epoch: u64,
    next_floors: munio_kernel::trust::FloorVector,
    next_key_epoch: u64,
) -> bool {
    is_monotonic_floor_vector(prev_floors, next_floors) && next_key_epoch >= prev_key_epoch
}

/// Strictly read-only monotonic high-water verification (load-and-compare only, never mutates
/// `store`). Returns `Ok(Some(hwm))` if an existing persisted high-water record for `tenant_id`
/// was loaded and compared against `entries` (and `rollover` across compaction boundaries), or
/// `Ok(None)` when no record exists for `tenant_id`.
pub(super) fn verify_high_water_readonly(
    store: &dyn TenantHighWaterStore,
    tenant_id: &TenantId,
    rollover: Option<&SignedRolloverMarker>,
    entries: &[SignedCheckpointEntry],
) -> Result<Option<TenantHighWater>, TrustAnchorError> {
    let observed_hwm = store.load(tenant_id)?;
    match (observed_hwm, entries.last()) {
        (Some(hwm), None) => Err(TrustAnchorError::SequenceRegression {
            current: hwm.sequence,
            candidate: 0,
        }),
        (Some(hwm), Some(last)) => {
            if last.record.sequence < hwm.sequence {
                return Err(TrustAnchorError::SequenceRegression {
                    current: hwm.sequence,
                    candidate: last.record.sequence,
                });
            }
            let first_seq = entries[0].record.sequence;
            if hwm.sequence >= first_seq {
                let idx = usize::try_from(hwm.sequence - first_seq)
                    .map_err(|_| TrustAnchorError::InvalidInput("sequence index overflow"))?;
                if let Some(existing) = entries.get(idx)
                    && existing.checkpoint_digest != hwm.checkpoint_digest
                {
                    return Err(TrustAnchorError::Conflict {
                        sequence: hwm.sequence,
                    });
                }
            } else {
                let Some(marker) = rollover else {
                    return Err(TrustAnchorError::CorruptLog(
                        "high-water sequence precedes retained log without rollover marker",
                    ));
                };
                if hwm.sequence.checked_add(1) == Some(first_seq) {
                    if marker.payload.retired_head_digest != hwm.checkpoint_digest {
                        return Err(TrustAnchorError::Conflict {
                            sequence: hwm.sequence,
                        });
                    }
                } else {
                    return Err(TrustAnchorError::HistoryCompacted {
                        earliest_retained: first_seq,
                        requested: hwm.sequence,
                    });
                }
            }
            Ok(Some(hwm))
        }
        (None, Some(_) | None) => Ok(None),
    }
}

pub(super) fn enforce_and_record_high_water(
    store: &dyn TenantHighWaterStore,
    tenant_id: &TenantId,
    rollover: Option<&SignedRolloverMarker>,
    entries: &[SignedCheckpointEntry],
) -> Result<(), TrustAnchorError> {
    let mut observed = match verify_high_water_readonly(store, tenant_id, rollover, entries) {
        Ok(hwm) => hwm,
        Err(TrustAnchorError::CorruptLog("incomplete tenant high-water registration"))
            if store.is_writable() =>
        {
            let _ = store.repair_incomplete_registration(tenant_id)?;
            verify_high_water_readonly(store, tenant_id, rollover, entries)?
        }
        Err(err) => return Err(err),
    };
    if let Some(last) = entries.last() {
        if observed.is_none() {
            let first_append_shape =
                rollover.is_none() && entries.len() == 1 && last.record.sequence == 1;
            if !first_append_shape {
                return Err(TrustAnchorError::MissingHighWaterRecord);
            }
            if !store.is_tenant_reserved(tenant_id)? {
                // Under a shared authority lock, a concurrent reader may have reconciled the
                // interrupted first append (committing the high-water mark before clearing the
                // reservation) between our initial `load` and `is_tenant_reserved` check. Re-read
                // and validate the high-water mark once before failing closed.
                observed = verify_high_water_readonly(store, tenant_id, rollover, entries)?;
                if observed.is_none() {
                    return Err(TrustAnchorError::MissingHighWaterRecord);
                }
            }
        }
        let target = TenantHighWater {
            sequence: last.record.sequence,
            checkpoint_digest: last.checkpoint_digest,
        };
        if observed != Some(target) {
            store.record(tenant_id, target)?;
        }
    }
    Ok(())
}

/// Structurally inspect a tenant's persisted anchor log read-only while holding an already
/// acquired [`AnchorDirLock`] (shared or exclusive), opening `tenants/` directly from the
/// descriptor-pinned root handle without re-walking filesystem paths.
///
/// This function checks framing, optional rollover linkage, tenant binding, sequence contiguity,
/// monotonic floor progression, and SHA-512 hash-chain continuity. It does **not** verify
/// cryptographic co-signatures; call [`verify_tenant_log_authenticated_under_lock`] whenever
/// cryptographic authentication with rollback defense is required.
///
/// # Errors
///
/// Returns [`TrustAnchorError`] if the platform is unsupported, `max_log_bytes` is `0` or
/// exceeds [`MAX_LOG_BYTES_CEILING`], the pinned anchor directory is invalid, or any log entry
/// fails structural or hash-chain verification.
pub fn inspect_tenant_log_under_lock(
    lock: &AnchorDirLock,
    tenant_id: &TenantId,
    max_log_bytes: u64,
) -> Result<TenantLogSummary, TrustAnchorError> {
    ensure_supported_platform()?;
    ensure_non_nil_tenant(tenant_id)?;
    validate_max_log_bytes(max_log_bytes)?;
    let root_dir = &lock.root_dir;
    let Some(tenants_dir) = root_dir.open_subdir(TENANTS_DIR)? else {
        return Err(TrustAnchorError::CorruptLog(
            "missing anchor tenants directory",
        ));
    };
    let _ = verify_anchor_handles(root_dir, &tenants_dir)?;
    let max_entries = standalone_max_entries_for_budget(max_log_bytes);
    let (parsed, stamp, _byte_permit) = read_and_validate_tenant_log_with_gate(
        &tenants_dir,
        tenant_id,
        max_log_bytes,
        max_entries,
        &GLOBAL_COLD_LOAD_BYTE_GATE,
        DEFAULT_LOCK_TIMEOUT,
    )?;
    let entry_count = parsed.entries.len();
    let first_retained_sequence = parsed.entries.first().map(|entry| entry.record.sequence);
    let latest = parsed.entries.into_iter().last();
    Ok(TenantLogSummary {
        tenant_id: tenant_id.clone(),
        log_present: stamp.is_some(),
        entry_count,
        first_retained_sequence,
        latest,
        rollback_checked: false,
        high_water_sequence: None,
        latest_beyond_high_water: false,
    })
}

/// Structurally inspect a tenant's persisted anchor log read-only using an explicit byte ceiling
/// and lock acquisition timeout.
///
/// # Errors
///
/// Returns [`TrustAnchorError`] if the platform is unsupported, `max_log_bytes` is `0` or
/// exceeds [`MAX_LOG_BYTES_CEILING`], the anchor directory is invalid or locked, or any log entry
/// fails structural or hash-chain verification.
pub fn inspect_tenant_log_with_timeout(
    root: &Path,
    tenant_id: &TenantId,
    max_log_bytes: u64,
    timeout: Duration,
) -> Result<TenantLogSummary, TrustAnchorError> {
    ensure_supported_platform()?;
    ensure_non_nil_tenant(tenant_id)?;
    validate_max_log_bytes(max_log_bytes)?;
    let lock = lock_anchor_dir_shared_with_timeout(root, timeout)?;
    inspect_tenant_log_under_lock(&lock, tenant_id, max_log_bytes)
}

/// Structurally inspect a tenant's persisted anchor log read-only using an explicit byte ceiling.
///
/// This function checks framing, optional rollover linkage, tenant binding, sequence contiguity,
/// monotonic floor progression, and SHA-512 hash-chain continuity. It does **not** verify
/// cryptographic co-signatures; call [`verify_tenant_log_authenticated_with_high_water`] whenever
/// cryptographic authentication with rollback defense is required.
///
/// # Errors
///
/// Returns [`TrustAnchorError`] if the platform is unsupported, `max_log_bytes` is `0` or
/// exceeds [`MAX_LOG_BYTES_CEILING`], the anchor directory is invalid or locked, or any log entry
/// fails structural or hash-chain verification.
pub fn inspect_tenant_log_with_limit(
    root: &Path,
    tenant_id: &TenantId,
    max_log_bytes: u64,
) -> Result<TenantLogSummary, TrustAnchorError> {
    inspect_tenant_log_with_timeout(root, tenant_id, max_log_bytes, DEFAULT_LOCK_TIMEOUT)
}

/// Structurally inspect a tenant's persisted anchor log read-only using [`DEFAULT_MAX_LOG_BYTES`].
///
/// This function checks structural framing and hash-chain continuity only. For full cryptographic
/// authentication of every signature and rollover marker with rollback defense, call
/// [`verify_tenant_log_authenticated_with_high_water`].
///
/// # Errors
///
/// Returns [`TrustAnchorError`] if the platform is unsupported, the anchor directory is invalid or
/// locked, or any log entry fails structural or hash-chain verification.
pub fn inspect_tenant_log(
    root: &Path,
    tenant_id: &TenantId,
) -> Result<TenantLogSummary, TrustAnchorError> {
    inspect_tenant_log_with_limit(root, tenant_id, DEFAULT_MAX_LOG_BYTES)
}

struct VerifiedTenantLogCore {
    parsed: ParsedTenantLog,
    stamp: Option<LogFileStamp>,
    observed_hwm: Option<TenantHighWater>,
    _byte_permit: Option<ColdLoadBytePermit<'static>>,
}

fn verify_tenant_log_core_under_lock(
    lock: &AnchorDirLock,
    tenant_id: &TenantId,
    policy: &AnchorCryptoPolicy<'_>,
    epoch_trusted_keys: &[EpochTrustedKeys],
    verifier: &dyn SignatureVerifier,
    max_log_bytes: u64,
    high_water_store: Option<&dyn TenantHighWaterStore>,
) -> Result<VerifiedTenantLogCore, TrustAnchorError> {
    ensure_supported_platform()?;
    ensure_non_nil_tenant(tenant_id)?;
    validate_max_log_bytes(max_log_bytes)?;
    policy.validate_binding_configuration()?;
    let root_dir = &lock.root_dir;
    let Some(tenants_dir) = root_dir.open_subdir(TENANTS_DIR)? else {
        return Err(TrustAnchorError::CorruptLog(
            "missing anchor tenants directory",
        ));
    };
    let dir_anchor_id = verify_anchor_handles(root_dir, &tenants_dir)?;
    if let Some(expected_anchor_id) = policy.expected_anchor_id
        && expected_anchor_id != dir_anchor_id
    {
        return Err(TrustAnchorError::CoordinateMismatch);
    }
    if let Some(hwm_store) = high_water_store {
        verify_anchor_high_water_pairing(root_dir, hwm_store)?;
    }
    let effective_policy = policy.with_expected_anchor_id(dir_anchor_id);
    let anchor_verifier =
        AnchorVerifier::new_unchecked(effective_policy, epoch_trusted_keys, verifier);
    anchor_verifier.ensure_key_separation()?;
    let max_entries = standalone_max_entries_for_budget(max_log_bytes);
    let Some((raw, stamp, mut byte_permit)) = read_raw_tenant_log_bytes_with_gate(
        &tenants_dir,
        tenant_id,
        max_log_bytes,
        &GLOBAL_COLD_LOAD_BYTE_GATE,
        DEFAULT_LOCK_TIMEOUT,
    )?
    else {
        let observed_hwm = match high_water_store {
            Some(hwm_store) => verify_high_water_readonly(hwm_store, tenant_id, None, &[])?,
            None => None,
        };
        return Ok(VerifiedTenantLogCore {
            parsed: ParsedTenantLog {
                rollover: None,
                entries: Vec::new(),
                line_spans: Vec::new(),
            },
            stamp: None,
            observed_hwm,
            _byte_permit: None,
        });
    };
    let raw_len = u64::try_from(raw.len()).unwrap_or(u64::MAX);
    let parsed = parse_and_validate_tenant_log_bytes(tenant_id, &raw, max_entries)?;
    drop(raw);
    byte_permit.shrink_to(parsed_log_budget_bytes(raw_len));
    if let Some(marker) = &parsed.rollover {
        anchor_verifier.verify_rollover_marker_signature_only(marker, tenant_id)?;
    }
    for entry in &parsed.entries {
        anchor_verifier.verify_checkpoint_entry(entry)?;
    }
    let observed_hwm = match high_water_store {
        Some(hwm_store) => match verify_high_water_readonly(
            hwm_store,
            tenant_id,
            parsed.rollover.as_ref(),
            &parsed.entries,
        )? {
            Some(hwm) => Some(hwm),
            None if !parsed.entries.is_empty() || parsed.rollover.is_some() => {
                return Err(TrustAnchorError::MissingHighWaterRecord);
            }
            None => None,
        },
        None => None,
    };
    Ok(VerifiedTenantLogCore {
        parsed,
        stamp: Some(stamp),
        observed_hwm,
        _byte_permit: Some(byte_permit),
    })
}

pub(super) fn build_tenant_log_summary(
    tenant_id: &TenantId,
    parsed: ParsedTenantLog,
    stamp: Option<LogFileStamp>,
    observed_hwm: Option<TenantHighWater>,
) -> TenantLogSummary {
    let entry_count = parsed.entries.len();
    let first_retained_sequence = parsed.entries.first().map(|entry| entry.record.sequence);
    let latest = parsed.entries.into_iter().last();
    let high_water_sequence = observed_hwm.map(|hwm| hwm.sequence);
    let latest_beyond_high_water = matches!(
        (high_water_sequence, latest.as_ref()),
        (Some(hwm_seq), Some(last)) if last.record.sequence > hwm_seq
    );
    TenantLogSummary {
        tenant_id: tenant_id.clone(),
        log_present: stamp.is_some(),
        entry_count,
        first_retained_sequence,
        latest,
        rollback_checked: high_water_sequence.is_some(),
        high_water_sequence,
        latest_beyond_high_water,
    }
}

pub(super) fn build_unchecked_tenant_log_summary(
    tenant_id: &TenantId,
    parsed: ParsedTenantLog,
    stamp: Option<LogFileStamp>,
) -> UncheckedTenantLogSummary {
    let entry_count = parsed.entries.len();
    let first_retained_sequence = parsed.entries.first().map(|entry| entry.record.sequence);
    let latest = parsed.entries.into_iter().last();
    UncheckedTenantLogSummary {
        tenant_id: tenant_id.clone(),
        log_present: stamp.is_some(),
        entry_count,
        first_retained_sequence,
        latest,
    }
}

/// Cryptographically verify a tenant's persisted anchor log read-only while holding an already
/// acquired [`AnchorDirLock`] (shared or exclusive) using explicit per-epoch trusted keys
/// ([`EpochTrustedKeys`]), enforcing monotonic rollback defense against a paired
/// [`TenantHighWaterStore`].
///
/// Lock ordering is strictly `anchor -> high_water`: callers holding `lock` pass the external
/// [`TenantHighWaterStore`] whose operations acquire the high-water lock inside this call without
/// risking lock inversion. Verification is strictly **load-and-compare** and never mutates
/// `high_water_store`. If the tenant log contains committed checkpoints or a rollover marker while
/// `high_water_store` has no record for `tenant_id`, verification fails closed with
/// [`TrustAnchorError::MissingHighWaterRecord`].
///
/// # Errors
///
/// Returns [`TrustAnchorError`] on unsupported platform, invalid limits, corrupt directory/log,
/// key-separation violation, invalid per-epoch key binding, policy rejection, anchor identity
/// mismatch, high-water pairing, missing high-water evidence for a non-empty log,
/// regression/conflict failure, or any invalid co-signature.
pub fn verify_tenant_log_authenticated_under_lock(
    lock: &AnchorDirLock,
    tenant_id: &TenantId,
    policy: &AnchorCryptoPolicy<'_>,
    epoch_trusted_keys: &[EpochTrustedKeys],
    verifier: &dyn SignatureVerifier,
    max_log_bytes: u64,
    high_water_store: &dyn TenantHighWaterStore,
) -> Result<TenantLogSummary, TrustAnchorError> {
    let verified = verify_tenant_log_core_under_lock(
        lock,
        tenant_id,
        policy,
        epoch_trusted_keys,
        verifier,
        max_log_bytes,
        Some(high_water_store),
    )?;
    Ok(build_tenant_log_summary(
        tenant_id,
        verified.parsed,
        verified.stamp,
        verified.observed_hwm,
    ))
}

/// Cryptographically verify a single snapshot of a tenant's persisted anchor log read-only while
/// holding an already acquired [`AnchorDirLock`] using explicit per-epoch trusted keys
/// ([`EpochTrustedKeys`]) **without** external high-water rollback defense.
///
/// **Rollback-defense boundary:** single-snapshot verification cannot detect whole-file anchor log
/// truncation, deletion, or rollback to an earlier validly signed state. Prefer
/// [`verify_tenant_log_authenticated_under_lock`] with a paired [`TenantHighWaterStore`] whenever
/// cross-invocation rollback detection is required.
///
/// # Errors
///
/// Returns [`TrustAnchorError`] on unsupported platform, invalid limits, corrupt directory/log,
/// key-separation violation, invalid per-epoch key binding, policy rejection, anchor identity
/// mismatch, or any invalid co-signature.
pub fn verify_tenant_log_snapshot_without_rollback_check_under_lock(
    lock: &AnchorDirLock,
    tenant_id: &TenantId,
    policy: &AnchorCryptoPolicy<'_>,
    epoch_trusted_keys: &[EpochTrustedKeys],
    verifier: &dyn SignatureVerifier,
    max_log_bytes: u64,
) -> Result<UncheckedTenantLogSummary, TrustAnchorError> {
    let verified = verify_tenant_log_core_under_lock(
        lock,
        tenant_id,
        policy,
        epoch_trusted_keys,
        verifier,
        max_log_bytes,
        None,
    )?;
    Ok(build_unchecked_tenant_log_summary(
        tenant_id,
        verified.parsed,
        verified.stamp,
    ))
}

/// Cryptographically verify a tenant's persisted anchor log read-only under `policy`, explicit
/// per-epoch `epoch_trusted_keys`, and `verifier`, enforcing monotonic high-water rollback
/// defense against a paired [`TenantHighWaterStore`].
///
/// Verification is strictly **load-and-compare** and NEVER mutates `high_water_store` (only
/// [`FileAnchorAuthority`] writes to its authoritative high-water store), preventing
/// caller-supplied verification keys from poisoning shared high-water state. Any silent whole-file
/// anchor log truncation, deletion, snapshot rollback, or same-sequence digest equivocation
/// relative to `high_water_store` fails closed (`SequenceRegression` or `Conflict`), and any
/// non-empty or rolled-over tenant log lacking a corresponding high-water record fails closed with
/// [`TrustAnchorError::MissingHighWaterRecord`].
///
/// # Errors
///
/// Returns [`TrustAnchorError`] on unsupported platform, invalid limits, corrupt directory/log,
/// lock contention, key-separation violation, invalid per-epoch key binding, policy rejection,
/// anchor identity mismatch, high-water pairing, missing high-water evidence for a non-empty log,
/// regression/conflict failure, or any invalid co-signature.
pub fn verify_tenant_log_authenticated_with_high_water(
    root: &Path,
    tenant_id: &TenantId,
    policy: &AnchorCryptoPolicy<'_>,
    epoch_trusted_keys: &[EpochTrustedKeys],
    verifier: &dyn SignatureVerifier,
    max_log_bytes: u64,
    high_water_store: &dyn TenantHighWaterStore,
) -> Result<TenantLogSummary, TrustAnchorError> {
    ensure_supported_platform()?;
    ensure_non_nil_tenant(tenant_id)?;
    validate_max_log_bytes(max_log_bytes)?;
    policy.validate_binding_configuration()?;
    let lock = lock_anchor_dir_shared_with_timeout(root, DEFAULT_LOCK_TIMEOUT)?;
    verify_tenant_log_authenticated_under_lock(
        &lock,
        tenant_id,
        policy,
        epoch_trusted_keys,
        verifier,
        max_log_bytes,
        high_water_store,
    )
}

/// Cryptographically verify a single snapshot of a tenant's persisted anchor log read-only under
/// `policy`, explicit per-epoch `epoch_trusted_keys`, and `verifier` **without** comparing
/// against an external high-water store.
///
/// Validates anchor directory integrity, acquires a shared OS lock without creating
/// `.munio-anchor.lock`, enforces key separation against `policy.governance_keys`, validates
/// structural framing and SHA-512 hash-chain continuity, and cryptographically authenticates the
/// optional rollover marker and every retained checkpoint entry under
/// [`SignatureDomain::FreshnessAnchor`].
///
/// **Rollback-defense boundary:** single-snapshot verification cannot by itself detect whole-file
/// anchor log truncation, deletion, or rollback to an earlier validly signed state. Call
/// [`verify_tenant_log_authenticated_with_high_water`] with an external persistent
/// [`TenantHighWaterStore`] whenever cross-invocation rollback detection is required.
///
/// # Errors
///
/// Returns [`TrustAnchorError`] on unsupported platform, invalid limits, corrupt directory/log,
/// lock contention, key-separation violation, invalid per-epoch key binding, policy rejection,
/// anchor identity mismatch, or any invalid co-signature.
pub fn verify_tenant_log_snapshot_without_rollback_check(
    root: &Path,
    tenant_id: &TenantId,
    policy: &AnchorCryptoPolicy<'_>,
    epoch_trusted_keys: &[EpochTrustedKeys],
    verifier: &dyn SignatureVerifier,
    max_log_bytes: u64,
) -> Result<UncheckedTenantLogSummary, TrustAnchorError> {
    ensure_supported_platform()?;
    ensure_non_nil_tenant(tenant_id)?;
    validate_max_log_bytes(max_log_bytes)?;
    policy.validate_binding_configuration()?;
    let lock = lock_anchor_dir_shared_with_timeout(root, DEFAULT_LOCK_TIMEOUT)?;
    verify_tenant_log_snapshot_without_rollback_check_under_lock(
        &lock,
        tenant_id,
        policy,
        epoch_trusted_keys,
        verifier,
        max_log_bytes,
    )
}

/// Reconcile a wedged pending tenant high-water registration while holding an **exclusive**
/// [`AnchorDirLock`].
///
/// Ordinary reads, writes, and reservation reclamation fail closed with
/// `CorruptLog("pending tenant high-water file missing")` whenever a process crashes after
/// durably recording `tenant_id` in `.munio-highwater-pending` but before installing
/// `tenants/<tenant>.highwater` (because on disk that state is indistinguishable from an attacker
/// deleting the tenant's newly written high-water file). This operator recovery entry point
/// resolves that wedged state under strict `anchor (exclusive) -> high-water (exclusive)` lock
/// ordering using explicit external evidence:
///
/// - [`PendingHighWaterEvidence::TrustedFloor`] cryptographically verifies the local tenant anchor
///   log under `policy`, `epoch_trusted_keys`, and `verifier`, proves that the authenticated log
///   reaches at least `expected.sequence` and commits `expected.checkpoint_digest` at
///   `expected.sequence` (directly or as the retired head of a verified rollover marker), and
///   completes registration in `high_water_store` at the authenticated log head.
/// - [`PendingHighWaterEvidence::AuditedManualTrustReset`] validates `authorization_ref` and
///   requires at least one principal (`authority_principal` or `operator_principal`), confirms
///   that no tenant anchor log file exists on disk, validates the existing hash-chained
///   `.munio-highwater-reset-audit` log against the high-water store's bound independently
///   protected [`HighWaterResetAuditSink`], durably appends and `fsync`s the next hash-chained
///   canonical MCJ-1 audit entry locally, durably binds its position and SHA-512 digest to the
///   external sink, and only then removes the uncommitted pending (and any lingering reserved)
///   marker for `tenant_id`.
///
/// # Errors
///
/// Returns [`TrustAnchorError`] if `lock` is not exclusive, the anchor and high-water store are
/// not paired, `high_water_store` is read-only or lacks a bound [`HighWaterResetAuditSink`] for
/// manual reset, `tenant_id` is not in the pending-without-record state, the trust policy or
/// signatures fail, the authenticated log regresses/conflicts/compacts past the supplied trusted
/// floor, a log file exists when attempting an authorized trust reset, `authorization_ref` is
/// invalid, both `authority_principal` and `operator_principal` are `None`, existing reset-audit
/// history is tampered/truncated/deleted, external witness persistence fails, or the system clock
/// is out of range for MCJ-1 UNIX seconds.
#[expect(
    clippy::too_many_arguments,
    reason = "operator reconciliation requires explicit lock, tenant, policy, epoch keys, verifier, byte budget, high-water store, and evidence"
)]
pub fn reconcile_pending_high_water_under_lock(
    lock: &AnchorDirLock,
    tenant_id: &TenantId,
    policy: &AnchorCryptoPolicy<'_>,
    epoch_trusted_keys: &[EpochTrustedKeys],
    verifier: &dyn SignatureVerifier,
    max_log_bytes: u64,
    high_water_store: &FileTenantHighWaterStore,
    evidence: PendingHighWaterEvidence,
) -> Result<PendingHighWaterReconciliationOutcome, TrustAnchorError> {
    ensure_supported_platform()?;
    ensure_non_nil_tenant(tenant_id)?;
    validate_max_log_bytes(max_log_bytes)?;
    policy.validate_binding_configuration()?;
    if !lock.is_exclusive() {
        return Err(TrustAnchorError::InvalidInput(
            "exclusive anchor directory lock required to reconcile pending high-water registration",
        ));
    }
    let root_dir = lock.exclusive_root_dir()?;
    let Some(tenants_dir) = root_dir.open_subdir(TENANTS_DIR)? else {
        return Err(TrustAnchorError::CorruptLog(
            "missing anchor tenants directory",
        ));
    };
    let dir_anchor_id = verify_anchor_handles(root_dir, &tenants_dir)?;
    if let Some(expected_anchor_id) = policy.expected_anchor_id
        && expected_anchor_id != dir_anchor_id
    {
        return Err(TrustAnchorError::CoordinateMismatch);
    }
    verify_anchor_high_water_pairing(root_dir, high_water_store)?;

    match evidence {
        PendingHighWaterEvidence::TrustedFloor(expected) => {
            if expected.sequence == 0 {
                return Err(TrustAnchorError::InvalidInput(
                    "trusted floor sequence must be >= 1",
                ));
            }
            let verified = verify_tenant_log_core_under_lock(
                lock,
                tenant_id,
                policy,
                epoch_trusted_keys,
                verifier,
                max_log_bytes,
                None,
            )?;
            let parsed = &verified.parsed;
            let Some(last) = parsed.entries.last() else {
                return Err(TrustAnchorError::SequenceRegression {
                    current: expected.sequence,
                    candidate: 0,
                });
            };
            if last.record.sequence < expected.sequence {
                return Err(TrustAnchorError::SequenceRegression {
                    current: expected.sequence,
                    candidate: last.record.sequence,
                });
            }
            let first_seq = parsed.entries[0].record.sequence;
            if expected.sequence >= first_seq {
                let idx = usize::try_from(expected.sequence - first_seq)
                    .map_err(|_| TrustAnchorError::InvalidInput("sequence index overflow"))?;
                let Some(matching) = parsed.entries.get(idx) else {
                    return Err(TrustAnchorError::CorruptLog(
                        "trusted floor sequence missing from contiguous log",
                    ));
                };
                if matching.checkpoint_digest != expected.checkpoint_digest {
                    return Err(TrustAnchorError::Conflict {
                        sequence: expected.sequence,
                    });
                }
            } else {
                let Some(marker) = parsed.rollover.as_ref() else {
                    return Err(TrustAnchorError::CorruptLog(
                        "trusted floor sequence precedes retained log without rollover marker",
                    ));
                };
                if expected.sequence.checked_add(1) == Some(first_seq) {
                    if marker.payload.retired_head_digest != expected.checkpoint_digest {
                        return Err(TrustAnchorError::Conflict {
                            sequence: expected.sequence,
                        });
                    }
                } else {
                    return Err(TrustAnchorError::HistoryCompacted {
                        earliest_retained: first_seq,
                        requested: expected.sequence,
                    });
                }
            }
            let head_hwm = TenantHighWater {
                sequence: last.record.sequence,
                checkpoint_digest: last.checkpoint_digest,
            };
            high_water_store.complete_pending_registration(tenant_id, head_hwm)?;
            Ok(PendingHighWaterReconciliationOutcome {
                tenant_id: tenant_id.clone(),
                action: PendingHighWaterReconciliationAction::CompletedFromAuthenticatedLog,
                high_water: Some(head_hwm),
                authorization_ref: None,
                reset_audit_recorded_at_unix_secs: None,
                reset_audit_sequence: None,
                reset_audit_record_sha512: None,
            })
        }
        PendingHighWaterEvidence::AuditedManualTrustReset {
            authorization_ref,
            authority_principal,
            operator_principal,
        } => {
            validate_authorization_ref(&authorization_ref)?;
            validate_reset_audit_principals(
                authority_principal.as_ref(),
                operator_principal.as_ref(),
            )?;
            let effective_policy = policy.with_expected_anchor_id(dir_anchor_id);
            let anchor_verifier =
                AnchorVerifier::new_unchecked(effective_policy, epoch_trusted_keys, verifier);
            anchor_verifier.ensure_key_separation()?;
            let log_name = tenant_log_filename(tenant_id);
            if tenants_dir.stat_child(&log_name)?.is_some() {
                return Err(TrustAnchorError::CorruptLog(
                    "cannot abandon pending high-water registration while tenant anchor log exists on disk",
                ));
            }
            let audit_record = high_water_store.abandon_pending_registration_audited(
                tenant_id,
                dir_anchor_id,
                &authorization_ref,
                authority_principal.as_ref(),
                operator_principal.as_ref(),
            )?;
            Ok(PendingHighWaterReconciliationOutcome {
                tenant_id: tenant_id.clone(),
                action: PendingHighWaterReconciliationAction::AbandonedByAuditedManualTrustReset,
                high_water: None,
                authorization_ref: Some(authorization_ref),
                reset_audit_recorded_at_unix_secs: Some(audit_record.recorded_at_unix_secs),
                reset_audit_sequence: Some(audit_record.sequence),
                reset_audit_record_sha512: Some(audit_record.record_sha512),
            })
        }
    }
}

/// Acquire an exclusive lock on `root` and reconcile a wedged pending tenant high-water
/// registration in `high_water_store` using explicit external evidence.
///
/// See [`reconcile_pending_high_water_under_lock`] for the full security contract and invariants.
///
/// # Errors
///
/// Returns [`TrustAnchorError`] on lock acquisition failure or any reconciliation error documented
/// by [`reconcile_pending_high_water_under_lock`].
#[expect(
    clippy::too_many_arguments,
    reason = "operator reconciliation requires explicit lock, tenant, policy, epoch keys, verifier, byte budget, high-water store, and evidence"
)]
pub fn reconcile_pending_high_water_registration(
    root: &Path,
    tenant_id: &TenantId,
    policy: &AnchorCryptoPolicy<'_>,
    epoch_trusted_keys: &[EpochTrustedKeys],
    verifier: &dyn SignatureVerifier,
    max_log_bytes: u64,
    high_water_store: &FileTenantHighWaterStore,
    evidence: PendingHighWaterEvidence,
) -> Result<PendingHighWaterReconciliationOutcome, TrustAnchorError> {
    ensure_supported_platform()?;
    ensure_non_nil_tenant(tenant_id)?;
    validate_max_log_bytes(max_log_bytes)?;
    policy.validate_binding_configuration()?;
    let lock = lock_anchor_dir_exclusive_with_timeout(root, DEFAULT_LOCK_TIMEOUT)?;
    reconcile_pending_high_water_under_lock(
        &lock,
        tenant_id,
        policy,
        epoch_trusted_keys,
        verifier,
        max_log_bytes,
        high_water_store,
        evidence,
    )
}

/// File-backed independent freshness-anchor authority implementing descriptor-anchored O(1)
/// compare-and-advance checkpoint logging, cryptographic cold-load tail authentication, monotonic
/// high-water enforcement, single-handle torn-tail recovery, signed rollover compaction,
/// idempotent retry, nonce-bound fresh head signing, and replay chain reads.
pub struct FileAnchorAuthority<S: SignatureSigner> {
    root: PathBuf,
    anchor_id: AnchorId,
    active_signing_key_set_epoch: u64,
    root_dir: TrustedDirHandle,
    tenants_dir: TrustedDirHandle,
    config: AnchorAuthorityConfig,
    tail_authenticator: AnchorTailAuthenticator,
    high_water_store: Arc<dyn TenantHighWaterStore>,
    signer: S,
    tail_cache: Mutex<TenantTailCache>,
    cold_load_gate: ColdLoadGate,
}

pub(super) fn reclaim_abandoned_high_water_reservations_locked(
    tenants_dir: &TrustedDirHandle,
    high_water_store: &dyn TenantHighWaterStore,
) -> Result<usize, TrustAnchorError> {
    let mut unlinked = false;
    let reclaimed = high_water_store.reclaim_uncommitted_reservations(&mut |tenant_id| {
        let log_name = tenant_log_filename(tenant_id);
        match tenants_dir.stat_child(&log_name)? {
            None => Ok(true),
            Some(stat) => {
                let _ = validate_optional_child_stat(Some(stat), false)?;
                if stat.size == 0 {
                    if tenants_dir.unlink_child(&log_name)? {
                        unlinked = true;
                    }
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
        }
    })?;
    if unlinked {
        tenants_dir.sync()?;
    }
    Ok(reclaimed)
}

impl<S: SignatureSigner> FileAnchorAuthority<S> {
    /// Open or initialize an isolated freshness-anchor authority at `root`.
    ///
    /// Validates `config.signing_keys` against `config.suite`, requires a matching
    /// [`AnchorTailAuthenticator`], enforces mandatory separation from
    /// `config.excluded_governance_keys` by both `key_id` and `public_key` bytes (unless
    /// `allow_empty_governance_keys` is explicitly acknowledged), initializes or verifies the
    /// isolated anchor directory marker with owner-only permissions (`0o700`/`0o600`) and
    /// descriptor-pinned handles, pins or verifies pairing against the high-water store's
    /// [`HighWaterStoreId`], reclaims any abandoned uncommitted high-water tenant reservations,
    /// and refuses overlapping local-store directories.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if the platform is unsupported, configuration bounds or lock
    /// timeout are invalid, signing keys or `tail_authenticator` do not match `suite`, governance
    /// key separation is unconfigured or violated, high-water store pairing fails, or directory
    /// initialization fails.
    pub fn open(
        root: impl Into<PathBuf>,
        mut config: AnchorAuthorityConfig,
        signer: S,
    ) -> Result<Self, TrustAnchorError> {
        ensure_supported_platform()?;
        if config.max_entries_per_tenant == 0 {
            return Err(TrustAnchorError::InvalidInput(
                "anchor authority capacity limits must be > 0",
            ));
        }
        if config.max_cached_tenants == 0 || config.max_cached_tenants > MAX_CACHED_TENANTS_CEILING
        {
            return Err(TrustAnchorError::InvalidInput(
                "anchor authority max_cached_tenants must be in 1..=MAX_CACHED_TENANTS_CEILING",
            ));
        }
        if config.max_tail_cache_bytes == 0
            || config.max_tail_cache_bytes > MAX_TAIL_CACHE_BYTES_CEILING
        {
            return Err(TrustAnchorError::InvalidInput(
                "anchor authority max_tail_cache_bytes must be in 1..=MAX_TAIL_CACHE_BYTES_CEILING",
            ));
        }
        if config.max_concurrent_cold_loads == 0
            || config.max_concurrent_cold_loads > MAX_CONCURRENT_COLD_LOADS_CEILING
        {
            return Err(TrustAnchorError::InvalidInput(
                "anchor authority max_concurrent_cold_loads must be in 1..=MAX_CONCURRENT_COLD_LOADS_CEILING",
            ));
        }
        if config.max_replay_page_entries == 0
            || config.max_replay_page_entries > MAX_REPLAY_ENTRIES_CEILING
        {
            return Err(TrustAnchorError::InvalidInput(
                "anchor authority max_replay_page_entries must be in 1..=MAX_REPLAY_ENTRIES_CEILING",
            ));
        }
        validate_max_log_bytes(config.max_log_bytes)?;
        if config.lock_timeout.is_zero() {
            return Err(TrustAnchorError::InvalidInput(
                "anchor authority lock_timeout must be > 0",
            ));
        }
        let expected_algs = config.suite.component_algorithms();
        if config.signing_keys.len() != expected_algs.len()
            || !config
                .signing_keys
                .iter()
                .zip(expected_algs.iter())
                .all(|(k, &alg)| {
                    k.algorithm == alg && !k.key_id.is_empty() && !k.secret_key.is_empty()
                })
        {
            return Err(TrustAnchorError::InvalidInput(
                "signing_keys must match suite component algorithms in exact order",
            ));
        }
        let Some(tail_authenticator) = config.tail_authenticator.take() else {
            return Err(TrustAnchorError::InvalidInput(
                "anchor authority requires a tail_authenticator for cold-load verification",
            ));
        };
        let Some(high_water_store) = config.high_water_store.take() else {
            return Err(TrustAnchorError::InvalidInput(
                "anchor authority requires an explicit high_water_store",
            ));
        };
        if !high_water_store.is_writable() {
            return Err(TrustAnchorError::InvalidInput(
                "anchor authority requires a writable high_water_store",
            ));
        }
        if tail_authenticator.epoch_trusted_keys.is_empty() {
            return Err(TrustAnchorError::InvalidInput(
                "tail_authenticator epoch_trusted_keys must be non-empty",
            ));
        }
        if config.excluded_governance_keys.is_empty() && !config.allow_empty_governance_keys {
            return Err(TrustAnchorError::InvalidInput(
                "excluded_governance_keys must be non-empty unless allow_empty_governance_keys is explicitly acknowledged",
            ));
        }
        if config
            .excluded_governance_keys
            .iter()
            .any(|gov| gov.key_id.is_empty() || gov.public_key.is_empty())
        {
            return Err(TrustAnchorError::InvalidInput(
                "excluded_governance_keys must not contain empty key IDs or empty public keys",
            ));
        }
        if config
            .excluded_governance_keys
            .iter()
            .any(|gov| config.signing_keys.iter().any(|sk| gov.key_id == sk.key_id))
        {
            return Err(TrustAnchorError::InvalidInput(
                "anchor signing keys must be separate from governance trust-root keys",
            ));
        }
        let policy_check = AnchorCryptoPolicy::genesis(tail_authenticator.profile, config.suite)
            .with_profile_epoch(tail_authenticator.profile_epoch)
            .with_checkpoint_trust_policy(tail_authenticator.checkpoint_trust_policy)
            .with_key_set_epoch_policy(tail_authenticator.key_set_epoch_policy);
        policy_check.validate_binding_configuration()?;
        let mut seen_epochs = BTreeSet::new();
        let mut matching_signing_epochs = Vec::new();
        for set in &tail_authenticator.epoch_trusted_keys {
            if set.trusted_keys.is_empty()
                || set
                    .trusted_keys
                    .iter()
                    .any(|tk| tk.key_id.is_empty() || tk.public_key.is_empty())
            {
                return Err(TrustAnchorError::InvalidInput(
                    "epoch_trusted_keys entries must contain non-empty keys",
                ));
            }
            if !seen_epochs.insert(set.key_set_epoch) {
                return Err(TrustAnchorError::InvalidInput(
                    "duplicate key_set_epoch in epoch_trusted_keys",
                ));
            }
            policy_check.validate_key_set_epoch(set.key_set_epoch)?;
            if config.excluded_governance_keys.iter().any(|gov| {
                set.trusted_keys
                    .iter()
                    .any(|tk| gov.key_id == tk.key_id || gov.public_key == tk.public_key)
            }) {
                return Err(TrustAnchorError::InvalidInput(
                    "anchor signing keys must be separate from governance trust-root keys",
                ));
            }
            if set.trusted_keys.len() == config.signing_keys.len()
                && set
                    .trusted_keys
                    .iter()
                    .zip(config.signing_keys.iter())
                    .all(|(tk, sk)| tk.algorithm == sk.algorithm && tk.key_id == sk.key_id)
            {
                matching_signing_epochs.push(set.key_set_epoch);
            }
        }
        let active_signing_key_set_epoch = match config.signing_key_set_epoch {
            Some(explicit) => {
                if !matching_signing_epochs.contains(&explicit) {
                    return Err(TrustAnchorError::InvalidInput(
                        "signing_key_set_epoch does not match signing_keys in tail_authenticator",
                    ));
                }
                explicit
            }
            None => match matching_signing_epochs.as_slice() {
                [] => {
                    return Err(TrustAnchorError::InvalidInput(
                        "tail_authenticator epoch_trusted_keys must include an entry matching signing_keys in exact order",
                    ));
                }
                [single] => *single,
                _ => {
                    return Err(TrustAnchorError::InvalidInput(
                        "ambiguous active signing_key_set_epoch across epoch_trusted_keys; configure signing_key_set_epoch explicitly",
                    ));
                }
            },
        };

        let root = root.into();
        let (
            AnchorDirLock {
                _file: _lock,
                root_dir,
                is_exclusive: _,
            },
            tenants_dir,
        ) = initialize_anchor_dir_locked_handles(&root, config.lock_timeout)?;
        ensure_anchor_high_water_pairing_locked(
            &root_dir,
            &tenants_dir,
            high_water_store.as_ref(),
        )?;
        let anchor_id = read_anchor_id_file(
            &root_dir,
            ANCHOR_ID_FILE,
            "missing anchor directory identity marker",
        )?;
        let _ = reclaim_abandoned_high_water_reservations_locked(
            &tenants_dir,
            high_water_store.as_ref(),
        )?;
        let max_cached_tenants = config.max_cached_tenants;
        let max_tail_cache_bytes = config.max_tail_cache_bytes;
        let max_concurrent_cold_loads = config.max_concurrent_cold_loads;
        Ok(Self {
            root,
            anchor_id,
            active_signing_key_set_epoch,
            root_dir,
            tenants_dir,
            config,
            tail_authenticator,
            high_water_store,
            signer,
            tail_cache: Mutex::new(TenantTailCache::new(
                max_cached_tenants,
                max_tail_cache_bytes,
            )),
            cold_load_gate: ColdLoadGate::new(max_concurrent_cold_loads),
        })
    }

    /// Return the isolated anchor directory root path.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Return the durable random identity bound to this anchor directory (`.munio-anchor-id`).
    #[must_use]
    pub const fn anchor_id(&self) -> AnchorId {
        self.anchor_id
    }

    /// Return the active signing key-set epoch bound to this authority's signing keys.
    #[must_use]
    pub const fn active_signing_key_set_epoch(&self) -> u64 {
        self.active_signing_key_set_epoch
    }

    fn verify_handles(&self) -> Result<(), TrustAnchorError> {
        let current_id = verify_anchor_handles(&self.root_dir, &self.tenants_dir)?;
        if current_id != self.anchor_id {
            return Err(TrustAnchorError::CorruptLog(
                "anchor directory identity changed",
            ));
        }
        Ok(())
    }

    /// Return the configured co-signature suite.
    #[must_use]
    pub const fn suite(&self) -> SignatureSuite {
        self.config.suite
    }

    /// Return the configured maximum number of populated tenant tails retained in the warm cache.
    #[must_use]
    pub const fn max_cached_tenants(&self) -> usize {
        self.config.max_cached_tenants
    }

    /// Return the current number of populated tenant tails retained in the warm cache.
    #[must_use]
    pub fn cached_tenant_count(&self) -> usize {
        self.lock_tail_cache().len()
    }

    /// Return the configured maximum estimated byte budget for the warm tail cache.
    #[must_use]
    pub const fn max_tail_cache_bytes(&self) -> usize {
        self.config.max_tail_cache_bytes
    }

    /// Return the current estimated byte footprint of all populated entries in the warm tail cache.
    #[must_use]
    pub fn cached_tail_bytes(&self) -> usize {
        self.lock_tail_cache().total_bytes()
    }

    /// Return the configured maximum number of concurrent lock-free cold-load verifications.
    #[must_use]
    pub const fn max_concurrent_cold_loads(&self) -> usize {
        self.config.max_concurrent_cold_loads
    }

    /// Return the configured maximum number of checkpoint entries returned per `replay_range` page.
    #[must_use]
    pub const fn max_replay_page_entries(&self) -> usize {
        self.config.max_replay_page_entries
    }

    /// Reclaim abandoned uncommitted tenant reservations from the paired high-water store under
    /// the anchor's exclusive lock.
    ///
    /// A reservation is reclaimed only when the tenant has no committed high-water manifest entry,
    /// no persisted high-water record, and no non-empty anchor log file.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on lock contention, tampered directory/pairing state, or I/O
    /// error.
    pub fn reclaim_abandoned_high_water_reservations(&mut self) -> Result<usize, TrustAnchorError> {
        let _lock = acquire_exclusive_lock_handle(&self.root_dir, self.config.lock_timeout)?;
        self.verify_handles()?;
        verify_anchor_high_water_pairing(&self.root_dir, self.high_water_store.as_ref())?;
        reclaim_abandoned_high_water_reservations_locked(
            &self.tenants_dir,
            self.high_water_store.as_ref(),
        )
    }

    fn tail_verifier(&self) -> AnchorVerifier<'_> {
        let auth = &self.tail_authenticator;
        let mut policy = AnchorCryptoPolicy::genesis(auth.profile, self.config.suite)
            .with_profile_epoch(auth.profile_epoch)
            .with_checkpoint_trust_policy(auth.checkpoint_trust_policy)
            .with_key_set_epoch_policy(auth.key_set_epoch_policy)
            .with_expected_anchor_id(self.anchor_id);
        #[cfg(any(test, feature = "bootstrap-empty-governance"))]
        if self.config.excluded_governance_keys.is_empty()
            && self.config.allow_empty_governance_keys
        {
            policy = policy.with_bootstrap_empty_governance_keys();
        } else {
            policy = policy.with_governance_keys(&self.config.excluded_governance_keys);
        }
        #[cfg(not(any(test, feature = "bootstrap-empty-governance")))]
        {
            policy = policy.with_governance_keys(&self.config.excluded_governance_keys);
        }
        policy.selection = auth.profile_selection.as_ref();
        policy.exception = auth.profile_exception.as_ref();
        policy.expected_trust_root = auth.expected_trust_root.as_ref();
        policy.observed_assurance_label = auth.observed_assurance_label;
        AnchorVerifier::new_unchecked(policy, &auth.epoch_trusted_keys, auth.verifier.as_ref())
    }

    fn authenticate_parsed_log(
        &self,
        tenant_id: &TenantId,
        parsed: &ParsedTenantLog,
    ) -> Result<(), TrustAnchorError> {
        if parsed.rollover.is_none() && parsed.entries.is_empty() {
            return Ok(());
        }
        let verifier = self.tail_verifier();
        if let Some(marker) = &parsed.rollover {
            verifier.verify_rollover_marker_signature_only(marker, tenant_id)?;
        }
        for entry in &parsed.entries {
            verifier.verify_checkpoint_entry(entry)?;
        }
        Ok(())
    }

    fn check_and_record_high_water(
        &self,
        tenant_id: &TenantId,
        rollover: Option<&SignedRolloverMarker>,
        entries: &[SignedCheckpointEntry],
    ) -> Result<(), TrustAnchorError> {
        enforce_and_record_high_water(self.high_water_store.as_ref(), tenant_id, rollover, entries)
    }

    fn lock_tail_cache(&self) -> MutexGuard<'_, TenantTailCache> {
        match self.tail_cache.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                let mut guard = poisoned.into_inner();
                guard.clear();
                self.tail_cache.clear_poison();
                guard
            }
        }
    }

    fn evict_cached_tail(&self, tenant_id: &TenantId) {
        let _ = self.lock_tail_cache().remove(tenant_id);
    }

    fn cache_parsed_log(
        &self,
        tenant_id: &TenantId,
        parsed: &ParsedTenantLog,
        stamp: Option<LogFileStamp>,
    ) {
        if let (Some(stamp), Some(first), Some(latest)) =
            (stamp, parsed.entries.first(), parsed.entries.last())
            && parsed.entries.len() == parsed.line_spans.len()
        {
            let mut digest_index = BTreeMap::new();
            let mut sequence_spans = Vec::with_capacity(parsed.entries.len());
            for (idx, (entry, &(offset, len))) in parsed
                .entries
                .iter()
                .zip(parsed.line_spans.iter())
                .enumerate()
            {
                let _ = digest_index.insert(entry.checkpoint_digest, idx);
                sequence_spans.push(CachedSpan {
                    offset,
                    len,
                    digest: entry.checkpoint_digest,
                });
            }
            let first_retained_sequence = first.record.sequence;
            let first_retained_digest = first.checkpoint_digest;
            let retired_head_digest = parsed
                .rollover
                .as_ref()
                .map_or(GENESIS_PREV_DIGEST, |marker| {
                    marker.payload.retired_head_digest
                });
            let _ = self.lock_tail_cache().insert(
                tenant_id.clone(),
                CachedTenantTail {
                    stamp,
                    entry_count: parsed.entries.len(),
                    first_retained_sequence,
                    first_retained_digest,
                    retired_head_digest,
                    rollover: parsed.rollover.clone(),
                    latest: latest.clone(),
                    digest_index,
                    sequence_spans,
                },
            );
        } else {
            self.evict_cached_tail(tenant_id);
        }
    }

    /// Load, parse, and cryptographically authenticate a tenant log outside any OS lock, then
    /// acquire the exclusive anchor directory lock and revalidate that the persisted file stamp
    /// still matches the authenticated snapshot.
    ///
    /// Returns the held exclusive lock handle alongside the validated log and stamp so mutating
    /// callers (`append_checkpoint` cold fallback, `refresh_rollover_marker`, and
    /// `compact_tenant_log`) never hold the exclusive OS lock across full-log post-quantum
    /// verification.
    fn acquire_exclusive_authenticated_snapshot(
        &self,
        tenant_id: &TenantId,
    ) -> Result<
        (
            std::fs::File,
            ParsedTenantLog,
            Option<LogFileStamp>,
            Option<ColdLoadBytePermit<'static>>,
        ),
        TrustAnchorError,
    > {
        let log_name = tenant_log_filename(tenant_id);
        for _ in 0..MAX_COLD_LOAD_RETRIES {
            let (parsed, stamp, byte_permit) =
                self.load_authenticated_tenant_log_lock_free(tenant_id)?;
            let lock = acquire_exclusive_lock_handle(&self.root_dir, self.config.lock_timeout)?;
            self.verify_handles()?;
            verify_anchor_high_water_pairing(&self.root_dir, self.high_water_store.as_ref())?;
            let stat = self.tenants_dir.stat_child(&log_name)?;
            if let Err(err) = validate_optional_child_stat(stat, false) {
                self.evict_cached_tail(tenant_id);
                return Err(err);
            }
            let current_stamp = stat.as_ref().map(LogFileStamp::from_child_stat);
            if current_stamp == stamp {
                return Ok((lock, parsed, stamp, byte_permit));
            }
        }
        Err(TrustAnchorError::LockContention)
    }

    fn load_authenticated_tenant_log_lock_free(
        &self,
        tenant_id: &TenantId,
    ) -> Result<
        (
            ParsedTenantLog,
            Option<LogFileStamp>,
            Option<ColdLoadBytePermit<'static>>,
        ),
        TrustAnchorError,
    > {
        let permit = self.cold_load_gate.acquire(self.config.lock_timeout)?;
        self.load_authenticated_tenant_log_with_permit(tenant_id, &permit)
    }

    fn load_authenticated_tenant_log_with_permit(
        &self,
        tenant_id: &TenantId,
        concurrency_permit: &ColdLoadPermit<'_>,
    ) -> Result<
        (
            ParsedTenantLog,
            Option<LogFileStamp>,
            Option<ColdLoadBytePermit<'static>>,
        ),
        TrustAnchorError,
    > {
        self.load_authenticated_tenant_log_with_permit_and_gate(
            tenant_id,
            concurrency_permit,
            &GLOBAL_COLD_LOAD_BYTE_GATE,
        )
    }

    fn load_authenticated_tenant_log_with_permit_and_gate<'g>(
        &self,
        tenant_id: &TenantId,
        _concurrency_permit: &ColdLoadPermit<'_>,
        byte_gate: &'g ColdLoadByteGate,
    ) -> Result<
        (
            ParsedTenantLog,
            Option<LogFileStamp>,
            Option<ColdLoadBytePermit<'g>>,
        ),
        TrustAnchorError,
    > {
        let deadline = Instant::now().checked_add(self.config.lock_timeout).ok_or(
            TrustAnchorError::InvalidInput("lock timeout overflows monotonic clock deadline"),
        )?;
        let parse_max_entries = standalone_max_entries_for_budget(self.config.max_log_bytes);
        let log_name = tenant_log_filename(tenant_id);
        let mut reserved_permit: Option<ColdLoadBytePermit<'g>> = None;
        for _ in 0..MAX_COLD_LOAD_RETRIES {
            let snapshot = {
                let _lock = acquire_shared_lock_handle(&self.root_dir, self.config.lock_timeout)?;
                self.verify_handles()?;
                verify_anchor_high_water_pairing(&self.root_dir, self.high_water_store.as_ref())?;
                try_read_raw_tenant_log_bytes_budgeted(
                    &self.tenants_dir,
                    tenant_id,
                    self.config.max_log_bytes,
                    byte_gate,
                    &mut reserved_permit,
                )?
            };
            let (parsed, stamp, byte_permit) = match snapshot {
                BudgetedLogSnapshot::RetryAfterBytes(needed) => {
                    drop(reserved_permit.take());
                    reserved_permit = Some(byte_gate.acquire_deadline(needed, deadline)?);
                    continue;
                }
                BudgetedLogSnapshot::Loaded {
                    raw,
                    stamp,
                    mut permit,
                } => {
                    let raw_len = u64::try_from(raw.len()).unwrap_or(u64::MAX);
                    let parsed =
                        parse_and_validate_tenant_log_bytes(tenant_id, &raw, parse_max_entries)?;
                    drop(raw);
                    permit.shrink_to(parsed_log_budget_bytes(raw_len));
                    self.authenticate_parsed_log(tenant_id, &parsed)?;
                    (parsed, Some(stamp), Some(permit))
                }
                BudgetedLogSnapshot::Missing => (
                    ParsedTenantLog {
                        rollover: None,
                        entries: Vec::new(),
                        line_spans: Vec::new(),
                    },
                    None,
                    None,
                ),
            };
            let published = {
                let _lock = acquire_shared_lock_handle(&self.root_dir, self.config.lock_timeout)?;
                self.verify_handles()?;
                verify_anchor_high_water_pairing(&self.root_dir, self.high_water_store.as_ref())?;
                let stat = self.tenants_dir.stat_child(&log_name)?;
                if let Err(err) = validate_optional_child_stat(stat, false) {
                    self.evict_cached_tail(tenant_id);
                    return Err(err);
                }
                let current_stamp = stat.as_ref().map(LogFileStamp::from_child_stat);
                if current_stamp != stamp {
                    false
                } else {
                    self.check_and_record_high_water(
                        tenant_id,
                        parsed.rollover.as_ref(),
                        &parsed.entries,
                    )?;
                    self.cache_parsed_log(tenant_id, &parsed, stamp);
                    true
                }
            };
            if published {
                return Ok((parsed, stamp, byte_permit));
            }
        }
        Err(TrustAnchorError::LockContention)
    }

    fn query_cached_tail_for_read<R>(
        &self,
        tenant_id: &TenantId,
        log_name: &str,
        project: impl FnOnce(&CachedTenantTail) -> R,
    ) -> Result<Option<R>, TrustAnchorError> {
        // Always enforce mode/owner/symlink checks on an existing log file even on cache hits.
        let stat = self.tenants_dir.stat_child(log_name)?;
        if let Err(err) = validate_optional_child_stat(stat, false) {
            self.evict_cached_tail(tenant_id);
            return Err(err);
        }
        let Some(stat) = stat else {
            self.evict_cached_tail(tenant_id);
            return Ok(None);
        };
        let disk_stamp = LogFileStamp::from_child_stat(&stat);
        let projected = self
            .lock_tail_cache()
            .with_entry_and_touch(tenant_id, disk_stamp, project);
        let Some((latest_seq, latest_digest, value)) = projected else {
            return Ok(None);
        };
        // Invalidate warm cache if external high-water store lost the tenant's record or diverged
        // (checked outside the cache mutex so lock ordering never nests high-water I/O under the
        // in-memory cache lock).
        match self.high_water_store.load(tenant_id)? {
            Some(hwm) if hwm.sequence == latest_seq && hwm.checkpoint_digest == latest_digest => {
                Ok(Some(value))
            }
            _ => {
                self.evict_cached_tail(tenant_id);
                Ok(None)
            }
        }
    }

    fn read_raw_entries_at_spans(
        &self,
        tenant_id: &TenantId,
        log_name: &str,
        expected_stamp: LogFileStamp,
        expected_start_sequence: u64,
        expected_first_prev_digest: Sha512Digest,
        spans: &[CachedSpan],
    ) -> Result<Option<Vec<RawLogEntryTuple>>, TrustAnchorError> {
        if spans.is_empty() {
            return Ok(Some(Vec::new()));
        }
        let Some(mut file) = self.tenants_dir.open_file_readonly(log_name)? else {
            self.evict_cached_tail(tenant_id);
            return Ok(None);
        };
        let meta = file.metadata().map_err(io_err)?;
        if LogFileStamp::from_metadata(&meta) != expected_stamp {
            self.evict_cached_tail(tenant_id);
            return Ok(None);
        }
        let mut raw_lines = Vec::with_capacity(spans.len());
        let mut expected_seq = expected_start_sequence;
        let mut expected_prev = expected_first_prev_digest;
        for &span in spans {
            let end = span
                .offset
                .saturating_add(u64::try_from(span.len).unwrap_or(u64::MAX));
            if end >= expected_stamp.len {
                self.evict_cached_tail(tenant_id);
                return Ok(None);
            }
            let _ = file.seek(SeekFrom::Start(span.offset)).map_err(io_err)?;
            let mut buf = vec![0u8; span.len];
            file.read_exact(&mut buf).map_err(io_err)?;
            let Ok(line) = String::from_utf8(buf) else {
                self.evict_cached_tail(tenant_id);
                return Ok(None);
            };
            let Some(next_seq) = expected_seq.checked_add(1) else {
                self.evict_cached_tail(tenant_id);
                return Ok(None);
            };
            raw_lines.push((expected_seq, expected_prev, span.digest, line));
            expected_prev = span.digest;
            expected_seq = next_seq;
        }
        let meta_after = file.metadata().map_err(io_err)?;
        if LogFileStamp::from_metadata(&meta_after) != expected_stamp {
            self.evict_cached_tail(tenant_id);
            return Ok(None);
        }
        Ok(Some(raw_lines))
    }

    fn decode_and_verify_raw_entries(
        &self,
        tenant_id: &TenantId,
        raw_lines: Vec<RawLogEntryTuple>,
    ) -> Result<Option<Vec<SignedCheckpointEntry>>, TrustAnchorError> {
        if raw_lines.is_empty() {
            return Ok(Some(Vec::new()));
        }
        let verifier = self.tail_verifier();
        let mut entries = Vec::with_capacity(raw_lines.len());
        for (expected_seq, expected_prev, expected_digest, line) in raw_lines {
            let Ok(entry) = decode_log_entry_line(&line) else {
                self.evict_cached_tail(tenant_id);
                return Ok(None);
            };
            if entry.record.tenant_id != *tenant_id
                || entry.record.sequence != expected_seq
                || entry.record.prev_checkpoint_digest != expected_prev
                || entry.checkpoint_digest != expected_digest
            {
                self.evict_cached_tail(tenant_id);
                return Ok(None);
            }
            if let Err(err) = verifier.verify_checkpoint_entry(&entry) {
                self.evict_cached_tail(tenant_id);
                return Err(err);
            }
            entries.push(entry);
        }
        Ok(Some(entries))
    }

    fn read_entries_at_spans(
        &self,
        tenant_id: &TenantId,
        log_name: &str,
        expected_stamp: LogFileStamp,
        expected_start_sequence: u64,
        expected_first_prev_digest: Sha512Digest,
        spans: &[CachedSpan],
    ) -> Result<Option<Vec<SignedCheckpointEntry>>, TrustAnchorError> {
        let Some(raw_lines) = self.read_raw_entries_at_spans(
            tenant_id,
            log_name,
            expected_stamp,
            expected_start_sequence,
            expected_first_prev_digest,
            spans,
        )?
        else {
            return Ok(None);
        };
        self.decode_and_verify_raw_entries(tenant_id, raw_lines)
    }

    fn sign_ack(
        &self,
        record: &AnchoredFloorRecord,
        checkpoint_digest: Sha512Digest,
    ) -> Result<SignedAnchorAck, TrustAnchorError> {
        let coordinate = record.coordinate();
        let signing_key_set_epoch = self.active_signing_key_set_epoch;
        let subject = encode_ack_subject(
            self.anchor_id,
            &coordinate,
            record.key_set_epoch,
            signing_key_set_epoch,
            &checkpoint_digest,
        )?;
        let envelope = sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            self.config.suite,
            &subject,
            &self.config.signing_keys,
            &self.signer,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)?;
        let ack = SignedAnchorAck {
            anchor_id: self.anchor_id,
            coordinate,
            key_set_epoch: record.key_set_epoch,
            signing_key_set_epoch,
            checkpoint_digest,
            envelope,
        };
        let _ = self
            .tail_verifier()
            .verify_ack_with_anchor_id_signature_only(&ack)
            .map_err(|_| TrustAnchorError::SigningFailed)?;
        Ok(ack)
    }

    fn check_cached_tail_for_append(
        &self,
        tenant_id: &TenantId,
        candidate_sequence: u64,
        log_name: &str,
    ) -> Result<Option<WarmAppendLookup>, TrustAnchorError> {
        self.query_cached_tail_for_read(tenant_id, log_name, |tail| {
            if candidate_sequence > tail.latest.record.sequence {
                return WarmAppendLookup::Advance {
                    entry_count: tail.entry_count,
                    stamp: tail.stamp,
                    latest: Box::new(tail.latest.clone()),
                };
            }
            if candidate_sequence < tail.first_retained_sequence {
                return WarmAppendLookup::Compacted {
                    earliest_retained: tail.first_retained_sequence,
                };
            }
            let Ok(idx) = usize::try_from(candidate_sequence - tail.first_retained_sequence) else {
                return WarmAppendLookup::IndexOverflow;
            };
            let Some(&span) = tail.sequence_spans.get(idx) else {
                return WarmAppendLookup::ColdFallback;
            };
            let expected_prev = if idx == 0 {
                tail.retired_head_digest
            } else if let Some(prev_span) = tail.sequence_spans.get(idx - 1) {
                prev_span.digest
            } else {
                return WarmAppendLookup::ColdFallback;
            };
            WarmAppendLookup::RetainedDuplicate {
                stamp: tail.stamp,
                expected_prev,
                span,
            }
        })
    }

    /// Compare-and-advance append `record` into the tenant's isolated append-only anchor log in
    /// O(1) steady-state I/O and return a co-signed [`SignedAnchorAck`].
    ///
    /// Rules enforced under exclusive directory lock:
    /// - Re-validates descriptor-pinned directory, lock, and tenant-log permissions on every
    ///   append.
    /// - Cryptographically authenticates the persisted tail and enforces the monotonic high-water
    ///   mark on every cold load.
    /// - Rejects `sequence == 0` (`InvalidInput`) and `sequence == u64::MAX` (`EpochExhausted`).
    /// - If `record.sequence` already exists in the retained log:
    ///   - authenticates the persisted entry and returns a freshly signed [`SignedAnchorAck`]
    ///     without duplicating the log when the persisted record matches `record` identically;
    ///   - returns [`TrustAnchorError::Conflict`] when the persisted record at `sequence` differs.
    /// - If `record.sequence` falls below the oldest retained sequence after compaction, returns
    ///   [`TrustAnchorError::HistoryCompacted`].
    /// - Otherwise requires `record.sequence == latest.sequence + 1` (or `1` on empty log),
    ///   `record.prev_checkpoint_digest == latest.checkpoint_digest` (or [`GENESIS_PREV_DIGEST`]
    ///   on empty log), and non-decreasing `FloorVector` + `key_set_epoch`.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on invalid sequence, regression, jump, conflict, compacted
    /// history, broken chain, capacity exhaustion, signing failure, rollback failure, lock
    /// contention, or IO failure.
    pub fn append_checkpoint(
        &mut self,
        record: AnchoredFloorRecord,
    ) -> Result<SignedAnchorAck, TrustAnchorError> {
        self.append_checkpoint_classified(record)
            .map_err(|(err, _)| err)
    }

    /// Execute [`Self::append_checkpoint`] while tracking whether any returned error is positively
    /// confirmed to have occurred before any durable append or duplicate-commit acknowledgement.
    pub(crate) fn append_checkpoint_classified(
        &mut self,
        record: AnchoredFloorRecord,
    ) -> Result<SignedAnchorAck, (TrustAnchorError, bool)> {
        let mut commit_possible = false;
        self.append_checkpoint_inner(record, &mut commit_possible)
            .map_err(|err| (err, !commit_possible))
    }

    fn append_checkpoint_inner(
        &mut self,
        record: AnchoredFloorRecord,
        commit_possible: &mut bool,
    ) -> Result<SignedAnchorAck, TrustAnchorError> {
        ensure_non_nil_tenant(&record.tenant_id)?;
        if record.sequence == 0 {
            return Err(TrustAnchorError::InvalidInput(
                "checkpoint sequence must be >= 1",
            ));
        }
        if record.sequence == u64::MAX {
            return Err(TrustAnchorError::EpochExhausted);
        }
        let candidate_policy =
            AnchorCryptoPolicy::genesis(self.tail_authenticator.profile, self.config.suite)
                .with_profile_epoch(self.tail_authenticator.profile_epoch)
                .with_checkpoint_trust_policy(self.tail_authenticator.checkpoint_trust_policy)
                .with_key_set_epoch_policy(self.tail_authenticator.key_set_epoch_policy);
        candidate_policy.validate_checkpoint_trust(record.trust_root_id, record.role_id)?;
        candidate_policy.validate_key_set_epoch(record.key_set_epoch)?;

        let initial_lock = acquire_exclusive_lock_handle(&self.root_dir, self.config.lock_timeout)?;
        self.verify_handles()?;
        verify_anchor_high_water_pairing(&self.root_dir, self.high_water_store.as_ref())?;
        let checkpoint_digest = record.checkpoint_digest()?;
        let log_name = tenant_log_filename(&record.tenant_id);

        let warm_advance = match self.check_cached_tail_for_append(
            &record.tenant_id,
            record.sequence,
            &log_name,
        )? {
            Some(WarmAppendLookup::Advance {
                entry_count,
                stamp,
                latest,
            }) => Some((entry_count, stamp, *latest)),
            Some(WarmAppendLookup::Compacted { earliest_retained }) => {
                return Err(TrustAnchorError::HistoryCompacted {
                    earliest_retained,
                    requested: record.sequence,
                });
            }
            Some(WarmAppendLookup::IndexOverflow) => {
                return Err(TrustAnchorError::InvalidInput("sequence index overflow"));
            }
            Some(WarmAppendLookup::RetainedDuplicate {
                stamp,
                expected_prev,
                span,
            }) => {
                if let Some(mut entries) = self.read_entries_at_spans(
                    &record.tenant_id,
                    &log_name,
                    stamp,
                    record.sequence,
                    expected_prev,
                    &[span],
                )? && let Some(existing) = entries.pop()
                {
                    if existing.record == record {
                        *commit_possible = true;
                        return self.sign_ack(&record, checkpoint_digest);
                    }
                    return Err(TrustAnchorError::Conflict {
                        sequence: record.sequence,
                    });
                }
                None
            }
            Some(WarmAppendLookup::ColdFallback) | None => None,
        };

        let (_lock, entry_count, prior_stamp, latest_entry) =
            if let Some((count, stamp, latest)) = warm_advance {
                (initial_lock, count, Some(stamp), Some(latest))
            } else {
                drop(initial_lock);
                let (exclusive_lock, parsed, stamp, _byte_permit) =
                    self.acquire_exclusive_authenticated_snapshot(&record.tenant_id)?;
                if let Some(last) = parsed.entries.last()
                    && record.sequence <= last.record.sequence
                {
                    let first_retained = parsed.entries[0].record.sequence;
                    if record.sequence < first_retained {
                        return Err(TrustAnchorError::HistoryCompacted {
                            earliest_retained: first_retained,
                            requested: record.sequence,
                        });
                    }
                    let idx = usize::try_from(record.sequence - first_retained)
                        .map_err(|_| TrustAnchorError::InvalidInput("sequence index overflow"))?;
                    if let Some(existing) = parsed.entries.get(idx) {
                        if existing.record == record {
                            *commit_possible = true;
                            return self.sign_ack(&record, checkpoint_digest);
                        }
                        return Err(TrustAnchorError::Conflict {
                            sequence: record.sequence,
                        });
                    }
                    return Err(TrustAnchorError::SequenceRegression {
                        current: last.record.sequence,
                        candidate: record.sequence,
                    });
                }
                let count = parsed.entries.len();
                let latest = parsed.entries.into_iter().last();
                (exclusive_lock, count, stamp, latest)
            };
        let prior_len = prior_stamp.map_or(0, |s| s.len);

        if let Some(last) = latest_entry.as_ref() {
            let expected = last
                .record
                .sequence
                .checked_add(1)
                .ok_or(TrustAnchorError::EpochExhausted)?;
            if expected == u64::MAX {
                return Err(TrustAnchorError::EpochExhausted);
            }
            if record.sequence != expected {
                return Err(TrustAnchorError::SequenceJump {
                    expected,
                    candidate: record.sequence,
                });
            }
            if record.prev_checkpoint_digest != last.checkpoint_digest {
                return Err(TrustAnchorError::ChainBroken {
                    sequence: record.sequence,
                });
            }
            if record.trust_root_id != last.record.trust_root_id
                || record.role_id != last.record.role_id
            {
                return Err(TrustAnchorError::CoordinateMismatch);
            }
            if !is_monotonic_successor(
                last.record.floors,
                last.record.key_set_epoch,
                record.floors,
                record.key_set_epoch,
            ) {
                return Err(TrustAnchorError::SequenceRegression {
                    current: last.record.sequence,
                    candidate: record.sequence,
                });
            }
        } else {
            if record.sequence != 1 {
                return Err(TrustAnchorError::SequenceJump {
                    expected: 1,
                    candidate: record.sequence,
                });
            }
            if record.prev_checkpoint_digest != GENESIS_PREV_DIGEST {
                return Err(TrustAnchorError::ChainBroken {
                    sequence: record.sequence,
                });
            }
        }

        if entry_count >= self.config.max_entries_per_tenant {
            return Err(TrustAnchorError::CapacityExceeded(
                "tenant anchor log reached max_entries_per_tenant",
            ));
        }
        if record.key_set_epoch != self.active_signing_key_set_epoch {
            return Err(TrustAnchorError::InvalidInput(
                "new checkpoint key_set_epoch must match active_signing_key_set_epoch",
            ));
        }

        let subject = encode_checkpoint_subject(self.anchor_id, &record)?;
        let envelope = sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            self.config.suite,
            &subject,
            &self.config.signing_keys,
            &self.signer,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)?;

        let new_entry = SignedCheckpointEntry {
            anchor_id: self.anchor_id,
            record: record.clone(),
            checkpoint_digest,
            envelope,
        };
        self.tail_verifier()
            .verify_checkpoint_entry(&new_entry)
            .map_err(|_| TrustAnchorError::SigningFailed)?;
        let mut line = encode_log_entry_line(&new_entry)?;
        let raw_line_len = line.len();
        line.push('\n');

        let append_len = u64::try_from(line.len()).unwrap_or(u64::MAX);
        let new_total_len = prior_len.saturating_add(append_len);
        if new_total_len > self.config.max_log_bytes {
            return Err(TrustAnchorError::CapacityExceeded(
                "serialized tenant anchor log exceeds max_log_bytes",
            ));
        }

        match self.high_water_store.reserve_tenant(&record.tenant_id) {
            Ok(()) => {}
            Err(TrustAnchorError::CapacityExceeded(_)) => {
                let reclaimed = reclaim_abandoned_high_water_reservations_locked(
                    &self.tenants_dir,
                    self.high_water_store.as_ref(),
                )?;
                if reclaimed == 0 {
                    return Err(TrustAnchorError::CapacityExceeded(
                        "high-water tenant manifest capacity exceeded",
                    ));
                }
                self.high_water_store.reserve_tenant(&record.tenant_id)?;
            }
            Err(err) => return Err(err),
        }
        *commit_possible = true;
        let new_stamp =
            match append_line_durable(&self.tenants_dir, &log_name, prior_stamp, line.as_bytes()) {
                Ok(stamp) => stamp,
                Err(err) => {
                    if !matches!(err, TrustAnchorError::RollbackFailed { .. })
                        && let Err(release_err) = self
                            .high_water_store
                            .release_reserved_tenant(&record.tenant_id)
                    {
                        return Err(TrustAnchorError::RollbackFailed {
                            primary: err.to_string(),
                            rollback: format!(
                                "failed to release high-water tenant reservation: {release_err}"
                            ),
                        });
                    }
                    return Err(err);
                }
            };
        if let Err(err) = self.high_water_store.record(
            &record.tenant_id,
            TenantHighWater {
                sequence: record.sequence,
                checkpoint_digest,
            },
        ) {
            self.evict_cached_tail(&record.tenant_id);
            return Err(TrustAnchorError::PostCommitSyncFailed(format!(
                "high-water sync failed after durable log append: {err}"
            )));
        }
        {
            let mut cache = self.lock_tail_cache();
            if let Some(existing) = cache.get_mut(&record.tenant_id)
                && existing.entry_count == entry_count
                && existing.sequence_spans.len() == entry_count
            {
                existing.stamp = new_stamp;
                existing.entry_count = entry_count + 1;
                let _ = existing.digest_index.insert(checkpoint_digest, entry_count);
                existing.sequence_spans.push(CachedSpan {
                    offset: prior_len,
                    len: raw_line_len,
                    digest: checkpoint_digest,
                });
                existing.latest = new_entry;
                cache.recompute_entry_bytes(&record.tenant_id);
            } else if entry_count == 0 {
                let mut digest_index = BTreeMap::new();
                let _ = digest_index.insert(checkpoint_digest, 0);
                let _ = cache.insert(
                    record.tenant_id.clone(),
                    CachedTenantTail {
                        stamp: new_stamp,
                        entry_count: 1,
                        first_retained_sequence: record.sequence,
                        first_retained_digest: checkpoint_digest,
                        retired_head_digest: GENESIS_PREV_DIGEST,
                        rollover: None,
                        latest: new_entry,
                        digest_index,
                        sequence_spans: vec![CachedSpan {
                            offset: prior_len,
                            len: raw_line_len,
                            digest: checkpoint_digest,
                        }],
                    },
                );
            } else {
                let _ = cache.remove(&record.tenant_id);
            }
        }

        self.sign_ack(&record, checkpoint_digest)
    }

    /// Recover a tenant log after an interrupted partial append by truncating an unterminated
    /// trailing line back to the last valid LF-terminated checkpoint boundary on a single pinned
    /// read-write file descriptor.
    ///
    /// Sweeps abandoned temporary files in `root` and `tenants/`, refuses recovery if any
    /// already-committed LF-terminated line in the prefix is corrupt, unauthenticated, or below
    /// the monotonic high-water mark, and re-verifies the file's `(dev, ino)` identity and byte
    /// length immediately prior to truncation.
    ///
    /// Returns `Ok(true)` if a torn tail was truncated, or `Ok(false)` if the log was already
    /// cleanly LF-terminated or empty.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on lock contention, oversized log, corrupt or unauthenticated
    /// committed prefix, high-water regression, identity mismatch, or I/O failure.
    pub fn recover_torn_tail(&mut self, tenant_id: &TenantId) -> Result<bool, TrustAnchorError> {
        self.recover_torn_tail_with_gate(tenant_id, &GLOBAL_COLD_LOAD_BYTE_GATE)
    }

    fn recover_torn_tail_with_gate(
        &mut self,
        tenant_id: &TenantId,
        byte_gate: &ColdLoadByteGate,
    ) -> Result<bool, TrustAnchorError> {
        enum RecoveryStep {
            Done(bool),
            RetryAfterBytes(u64),
        }

        ensure_non_nil_tenant(tenant_id)?;
        let deadline = Instant::now().checked_add(self.config.lock_timeout).ok_or(
            TrustAnchorError::InvalidInput("lock timeout overflows monotonic clock deadline"),
        )?;
        let _concurrency_permit = self.cold_load_gate.acquire(self.config.lock_timeout)?;
        let log_name = tenant_log_filename(tenant_id);
        let parse_max_entries = standalone_max_entries_for_budget(self.config.max_log_bytes);
        let mut reserved_permit: Option<ColdLoadBytePermit<'_>> = None;

        for _ in 0..MAX_COLD_LOAD_RETRIES {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .filter(|rem| !rem.is_zero())
                .ok_or(TrustAnchorError::LockContention)?;
            let step = {
                let _lock = acquire_exclusive_lock_handle(&self.root_dir, remaining)?;
                self.verify_handles()?;
                verify_anchor_high_water_pairing(&self.root_dir, self.high_water_store.as_ref())?;
                self.evict_cached_tail(tenant_id);
                let _ = self.root_dir.sweep_abandoned_temp_files()?;
                let _ = self.tenants_dir.sweep_abandoned_temp_files()?;

                let Some((mut file, open_stat)) =
                    self.tenants_dir.open_file_rw_existing(&log_name)?
                else {
                    drop(reserved_permit.take());
                    self.check_and_record_high_water(tenant_id, None, &[])?;
                    return Ok(false);
                };
                if open_stat.size > self.config.max_log_bytes {
                    return Err(TrustAnchorError::CapacityExceeded(
                        "persisted tenant anchor log exceeds max_log_bytes",
                    ));
                }
                let needed = raw_and_parsed_budget_bytes(open_stat.size);
                match byte_gate.claim_or_try_acquire(&mut reserved_permit, needed)? {
                    None => RecoveryStep::RetryAfterBytes(needed),
                    Some(mut byte_permit) => {
                        let raw = read_file_bounded(
                            &mut file,
                            open_stat.size,
                            TrustAnchorError::CorruptLog(
                                "tenant anchor log changed during torn-tail recovery",
                            ),
                        )?;

                        if raw.is_empty() {
                            self.check_and_record_high_water(tenant_id, None, &[])?;
                            return Ok(false);
                        }
                        let raw_len = u64::try_from(raw.len()).unwrap_or(u64::MAX);
                        if raw.ends_with(b"\n") {
                            let parsed = parse_and_validate_tenant_log_bytes(
                                tenant_id,
                                &raw,
                                parse_max_entries,
                            )?;
                            drop(raw);
                            byte_permit.shrink_to(parsed_log_budget_bytes(raw_len));
                            self.authenticate_parsed_log(tenant_id, &parsed)?;
                            self.check_and_record_high_water(
                                tenant_id,
                                parsed.rollover.as_ref(),
                                &parsed.entries,
                            )?;
                            drop(parsed);
                            drop(byte_permit);
                            return Ok(false);
                        }
                        let prefix_len = raw
                            .iter()
                            .rposition(|&b| b == b'\n')
                            .map_or(0, |idx| idx + 1);
                        let parsed = parse_and_validate_tenant_log_bytes(
                            tenant_id,
                            &raw[..prefix_len],
                            parse_max_entries,
                        )?;
                        drop(raw);
                        byte_permit.shrink_to(parsed_log_budget_bytes(raw_len));
                        self.authenticate_parsed_log(tenant_id, &parsed)?;
                        self.check_and_record_high_water(
                            tenant_id,
                            parsed.rollover.as_ref(),
                            &parsed.entries,
                        )?;
                        drop(parsed);
                        drop(byte_permit);

                        // Re-verify the exact same descriptor identity and byte length before truncating.
                        let current_stat = self
                            .tenants_dir
                            .verify_opened_file_matches_child(&log_name, &file)?;
                        if !torn_tail_file_unchanged(&open_stat, &current_stat, raw_len) {
                            return Err(TrustAnchorError::CorruptLog(
                                "tenant anchor log changed during torn-tail recovery",
                            ));
                        }
                        let truncated_len = u64::try_from(prefix_len)
                            .map_err(|_| TrustAnchorError::CorruptLog("prefix length overflow"))?;
                        file.set_len(truncated_len).map_err(io_err)?;
                        file.sync_all().map_err(io_err)?;
                        self.tenants_dir.sync()?;
                        RecoveryStep::Done(true)
                    }
                }
            };
            match step {
                RecoveryStep::Done(truncated) => return Ok(truncated),
                RecoveryStep::RetryAfterBytes(needed) => {
                    drop(reserved_permit.take());
                    reserved_permit = Some(byte_gate.acquire_deadline(needed, deadline)?);
                }
            }
        }
        Err(TrustAnchorError::LockContention)
    }

    fn re_sign_rollover_marker(
        &self,
        existing: &SignedRolloverMarker,
        tenant_id: &TenantId,
    ) -> Result<SignedRolloverMarker, TrustAnchorError> {
        let verifier = self.tail_verifier();
        verifier.verify_rollover_marker_signature_only(existing, tenant_id)?;
        match existing
            .payload
            .signing_key_set_epoch
            .cmp(&self.active_signing_key_set_epoch)
        {
            std::cmp::Ordering::Equal => Ok(existing.clone()),
            std::cmp::Ordering::Greater => Err(TrustAnchorError::VerificationFailed(
                "stored rollover marker signing_key_set_epoch exceeds active authority signing_key_set_epoch",
            )),
            std::cmp::Ordering::Less => {
                let payload = RolloverMarkerPayload {
                    anchor_id: existing.payload.anchor_id,
                    tenant_id: existing.payload.tenant_id.clone(),
                    signing_key_set_epoch: self.active_signing_key_set_epoch,
                    first_retained_sequence: existing.payload.first_retained_sequence,
                    retired_head_digest: existing.payload.retired_head_digest,
                    retired_head_floors: existing.payload.retired_head_floors,
                    retired_head_trust_root_id: existing.payload.retired_head_trust_root_id,
                    retired_head_role_id: existing.payload.retired_head_role_id,
                    retired_head_key_set_epoch: existing.payload.retired_head_key_set_epoch,
                };
                let subject = encode_rollover_subject(&payload)?;
                let envelope = sign_cosignature_envelope(
                    SignatureDomain::FreshnessAnchor,
                    self.config.suite,
                    &subject,
                    &self.config.signing_keys,
                    &self.signer,
                )
                .map_err(|_| TrustAnchorError::SigningFailed)?;
                let refreshed = SignedRolloverMarker { payload, envelope };
                verifier
                    .verify_rollover_marker_signature_only(&refreshed, tenant_id)
                    .map_err(|_| TrustAnchorError::SigningFailed)?;
                Ok(refreshed)
            }
        }
    }

    fn persist_rollover_and_entries_locked(
        &mut self,
        tenant_id: &TenantId,
        marker: &SignedRolloverMarker,
        retained_entries: &[SignedCheckpointEntry],
    ) -> Result<(), TrustAnchorError> {
        let mut serialized = encode_rollover_line(marker)?;
        serialized.push('\n');
        for entry in retained_entries {
            let line = encode_log_entry_line(entry)?;
            serialized.push_str(&line);
            serialized.push('\n');
        }
        let serialized_len = u64::try_from(serialized.len()).unwrap_or(u64::MAX);
        if serialized_len > self.config.max_log_bytes {
            return Err(TrustAnchorError::CapacityExceeded(
                "compacted tenant anchor log exceeds max_log_bytes",
            ));
        }
        let log_name = tenant_log_filename(tenant_id);
        self.tenants_dir
            .atomic_write_child(&log_name, serialized.as_bytes())?;
        self.evict_cached_tail(tenant_id);
        Ok(())
    }

    /// Durably re-sign an existing compacted [`SignedRolloverMarker`] for `tenant_id` under the
    /// authority's active signing key-set epoch after a supported signing-key rotation.
    ///
    /// Authenticates the stored rollover marker and all retained entries under the authority's
    /// tail verifier before re-signing, preserving the exact retention boundary and retired-head
    /// cryptographic bindings.
    ///
    /// Returns `Ok(true)` when a persisted older-epoch rollover marker was refreshed and durably
    /// rewritten, or `Ok(false)` when no rollover marker exists or its `signing_key_set_epoch`
    /// already equals the active authority epoch.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if the stored log or marker is corrupt, unauthenticated, or
    /// regressed, if the stored marker's `signing_key_set_epoch` exceeds the active authority
    /// epoch, if signing fails, if the rewritten log exceeds `max_log_bytes`, or on lock/I/O
    /// failure.
    pub fn refresh_rollover_marker(
        &mut self,
        tenant_id: &TenantId,
    ) -> Result<bool, TrustAnchorError> {
        ensure_non_nil_tenant(tenant_id)?;
        let (_lock, parsed, _, _byte_permit) =
            self.acquire_exclusive_authenticated_snapshot(tenant_id)?;
        let Some(existing_marker) = &parsed.rollover else {
            return Ok(false);
        };
        if existing_marker.payload.signing_key_set_epoch == self.active_signing_key_set_epoch {
            return Ok(false);
        }
        let refreshed = self.re_sign_rollover_marker(existing_marker, tenant_id)?;
        self.persist_rollover_and_entries_locked(tenant_id, &refreshed, &parsed.entries)?;
        Ok(true)
    }

    /// Compact a tenant's persisted anchor log to the most recent `retain_entries` checkpoints
    /// while prepending a co-signed [`SignedRolloverMarker`] binding the retired checkpoint head
    /// to the first retained checkpoint.
    ///
    /// When the log already has `<= retain_entries` entries but carries an authenticated rollover
    /// marker signed under an older accepted signing key-set epoch, compaction durably refreshes
    /// that rollover marker under the authority's active signing key-set epoch (returning `Ok(0)`).
    ///
    /// Returns the number of retired entries removed (`0` if the log already has
    /// `<= retain_entries` entries).
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if `retain_entries == 0`, the log is corrupt, unauthenticated,
    /// regressed, or locked, an existing rollover marker's `signing_key_set_epoch` exceeds the
    /// active authority epoch, signing fails, the compacted log exceeds `max_log_bytes`, or atomic
    /// replacement fails.
    pub fn compact_tenant_log(
        &mut self,
        tenant_id: &TenantId,
        retain_entries: usize,
    ) -> Result<usize, TrustAnchorError> {
        ensure_non_nil_tenant(tenant_id)?;
        if retain_entries == 0 {
            return Err(TrustAnchorError::InvalidInput(
                "retain_entries must be >= 1",
            ));
        }
        let (_lock, parsed, _, _byte_permit) =
            self.acquire_exclusive_authenticated_snapshot(tenant_id)?;
        if parsed.entries.len() <= retain_entries {
            if let Some(existing_marker) = &parsed.rollover
                && existing_marker.payload.signing_key_set_epoch
                    != self.active_signing_key_set_epoch
            {
                let refreshed = self.re_sign_rollover_marker(existing_marker, tenant_id)?;
                self.persist_rollover_and_entries_locked(tenant_id, &refreshed, &parsed.entries)?;
            }
            return Ok(0);
        }
        if let Some(existing_marker) = &parsed.rollover
            && existing_marker.payload.signing_key_set_epoch > self.active_signing_key_set_epoch
        {
            return Err(TrustAnchorError::VerificationFailed(
                "stored rollover marker signing_key_set_epoch exceeds active authority signing_key_set_epoch",
            ));
        }
        let drop_count = parsed.entries.len() - retain_entries;
        let retired_head = &parsed.entries[drop_count - 1];
        let first_retained = &parsed.entries[drop_count];
        let verifier = self.tail_verifier();

        let payload = RolloverMarkerPayload {
            anchor_id: self.anchor_id,
            tenant_id: tenant_id.clone(),
            signing_key_set_epoch: self.active_signing_key_set_epoch,
            first_retained_sequence: first_retained.record.sequence,
            retired_head_digest: retired_head.checkpoint_digest,
            retired_head_floors: retired_head.record.floors,
            retired_head_trust_root_id: retired_head.record.trust_root_id,
            retired_head_role_id: retired_head.record.role_id,
            retired_head_key_set_epoch: retired_head.record.key_set_epoch,
        };
        let subject = encode_rollover_subject(&payload)?;
        let envelope = sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            self.config.suite,
            &subject,
            &self.config.signing_keys,
            &self.signer,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)?;
        let marker = SignedRolloverMarker { payload, envelope };
        verifier
            .verify_rollover_marker_signature_only(&marker, tenant_id)
            .map_err(|_| TrustAnchorError::SigningFailed)?;

        self.persist_rollover_and_entries_locked(
            tenant_id,
            &marker,
            &parsed.entries[drop_count..],
        )?;
        Ok(drop_count)
    }

    /// Return the co-signed [`SignedRolloverMarker`] for `tenant_id`, or `Ok(None)` if the tenant
    /// log has not been compacted or does not yet exist.
    ///
    /// Serves directly from the stamp-validated tail cache when warm and falls back to full
    /// authenticated log reload on cache miss or concurrent file change. When the persisted marker
    /// was signed under an older accepted signing key-set epoch than the authority's active
    /// signing key-set epoch, this method authenticates the stored marker and re-attests the exact
    /// retention boundary under the active signing key-set epoch (failing closed if the stored
    /// marker's epoch exceeds the active authority epoch).
    ///
    /// # High-water reconciliation
    ///
    /// Acquires only a **shared** anchor directory lock. On cold load or cache invalidation, if
    /// the authenticated log is ahead of the authority's [`TenantHighWaterStore`] (for example,
    /// after an interrupted append), this method invokes [`TenantHighWaterStore::record`] to
    /// reconcile high-water state before returning. Custom stores MUST therefore synchronize
    /// concurrent `record` calls and treat identical `(sequence, checkpoint_digest)` writes
    /// idempotently.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on corrupt or unauthenticated log, high-water regression,
    /// stored signing-epoch regression, signing failure, lock contention, or IO error.
    pub fn read_rollover_marker(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Option<SignedRolloverMarker>, TrustAnchorError> {
        ensure_non_nil_tenant(tenant_id)?;
        let log_name = tenant_log_filename(tenant_id);
        let cached = {
            let _lock = acquire_shared_lock_handle(&self.root_dir, self.config.lock_timeout)?;
            self.verify_handles()?;
            verify_anchor_high_water_pairing(&self.root_dir, self.high_water_store.as_ref())?;
            self.query_cached_tail_for_read(tenant_id, &log_name, |tail| tail.rollover.clone())?
        };
        let rollover = if let Some(cached) = cached {
            cached
        } else {
            let (parsed, _, _byte_permit) =
                self.load_authenticated_tenant_log_lock_free(tenant_id)?;
            parsed.rollover
        };
        match rollover {
            Some(marker) => Ok(Some(self.re_sign_rollover_marker(&marker, tenant_id)?)),
            None => Ok(None),
        }
    }

    /// Return a co-signed, challenge-nonce-bound fresh head for `tenant_id`.
    ///
    /// Serves directly from the stamp-validated tail cache in O(1) steady-state I/O after cold
    /// load or append, falling back to full authenticated log reload whenever the file stamp or
    /// high-water store changes.
    ///
    /// # High-water reconciliation
    ///
    /// Acquires only a **shared** anchor directory lock. On cold load or cache invalidation, if
    /// the authenticated log is ahead of the authority's [`TenantHighWaterStore`], this method
    /// invokes [`TenantHighWaterStore::record`] to reconcile high-water state before signing the
    /// head. Custom stores MUST synchronize concurrent `record` calls and handle repeated
    /// identical records idempotently.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on corrupt or unauthenticated log, high-water regression,
    /// lock contention, signing failure, or IO error.
    pub fn read_fresh_head(
        &self,
        tenant_id: &TenantId,
        nonce: AnchorNonce,
    ) -> Result<SignedFreshHead, TrustAnchorError> {
        ensure_non_nil_tenant(tenant_id)?;
        let log_name = tenant_log_filename(tenant_id);
        let cached = {
            let _lock = acquire_shared_lock_handle(&self.root_dir, self.config.lock_timeout)?;
            self.verify_handles()?;
            verify_anchor_high_water_pairing(&self.root_dir, self.high_water_store.as_ref())?;
            self.query_cached_tail_for_read(tenant_id, &log_name, |tail| {
                (
                    tail.latest.clone(),
                    tail.first_retained_sequence,
                    tail.first_retained_digest,
                    tail.retired_head_digest,
                )
            })?
        };
        let head_snapshot = if let Some(projected) = cached {
            Some(projected)
        } else {
            let (parsed, _, _byte_permit) =
                self.load_authenticated_tenant_log_lock_free(tenant_id)?;
            if let (Some(first), Some(last)) = (parsed.entries.first(), parsed.entries.last()) {
                let first_seq = first.record.sequence;
                let first_digest = first.checkpoint_digest;
                let retired_digest = parsed
                    .rollover
                    .as_ref()
                    .map_or(GENESIS_PREV_DIGEST, |marker| {
                        marker.payload.retired_head_digest
                    });
                Some((last.clone(), first_seq, first_digest, retired_digest))
            } else {
                None
            }
        };
        let payload = match head_snapshot {
            None => AnchorHeadPayload::Empty {
                anchor_id: self.anchor_id,
                tenant_id: tenant_id.clone(),
                nonce,
                signing_key_set_epoch: self.active_signing_key_set_epoch,
            },
            Some((
                last,
                earliest_retained_sequence,
                earliest_retained_checkpoint_digest,
                retired_head_digest,
            )) => AnchorHeadPayload::Anchored {
                anchor_id: self.anchor_id,
                tenant_id: tenant_id.clone(),
                nonce,
                signing_key_set_epoch: self.active_signing_key_set_epoch,
                latest_sequence: last.record.sequence,
                latest_checkpoint_digest: last.checkpoint_digest,
                latest_floors: last.record.floors,
                latest_state_digest: last.record.state_digest,
                trust_root_id: last.record.trust_root_id,
                role_id: last.record.role_id,
                latest_key_set_epoch: last.record.key_set_epoch,
                earliest_retained_sequence,
                earliest_retained_checkpoint_digest,
                retired_head_digest,
            },
        };
        let subject = encode_fresh_head_subject(&payload)?;
        let envelope = sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            self.config.suite,
            &subject,
            &self.config.signing_keys,
            &self.signer,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)?;
        let head = SignedFreshHead { payload, envelope };
        let _ = self
            .tail_verifier()
            .verify_fresh_head_signature_only(&head, tenant_id, nonce)
            .map_err(|_| TrustAnchorError::SigningFailed)?;
        Ok(head)
    }

    /// Look up a persisted checkpoint entry by its canonical `checkpoint_digest` within `tenant_id`.
    ///
    /// Serves in O(1) steady-state I/O from the stamp-validated digest offset index (reading and
    /// verifying only the matching line), falling back to cold authenticated load on cache miss or
    /// concurrent file change.
    ///
    /// # High-water reconciliation
    ///
    /// Acquires only a **shared** anchor directory lock and may invoke
    /// [`TenantHighWaterStore::record`] on cold loads to reconcile a lagging high-water mark.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on corrupt or unauthenticated log, high-water regression,
    /// lock contention, or IO error.
    pub fn lookup_by_digest(
        &self,
        tenant_id: &TenantId,
        checkpoint_digest: &Sha512Digest,
    ) -> Result<Option<SignedCheckpointEntry>, TrustAnchorError> {
        self.lookup_by_digest_with_gate(tenant_id, checkpoint_digest, &GLOBAL_COLD_LOAD_BYTE_GATE)
    }

    fn lookup_by_digest_with_gate<'g>(
        &self,
        tenant_id: &TenantId,
        checkpoint_digest: &Sha512Digest,
        byte_gate: &'g ColdLoadByteGate,
    ) -> Result<Option<SignedCheckpointEntry>, TrustAnchorError> {
        ensure_non_nil_tenant(tenant_id)?;
        enum WarmDigestLookup {
            Latest(Box<SignedCheckpointEntry>),
            Absent,
            Span {
                stamp: LogFileStamp,
                expected_seq: u64,
                expected_prev: Sha512Digest,
                span: CachedSpan,
            },
            PoisonedIndex,
        }

        enum WarmDigestStep<'g> {
            Latest(Box<SignedCheckpointEntry>),
            Absent,
            SpanRead {
                raw_lines: Vec<RawLogEntryTuple>,
                raw_bytes: u64,
                byte_permit: ColdLoadBytePermit<'g>,
            },
            RetryAfterBytes(u64),
            ColdFallback,
        }

        let concurrency_permit = self.cold_load_gate.acquire(self.config.lock_timeout)?;
        let deadline = Instant::now().checked_add(self.config.lock_timeout).ok_or(
            TrustAnchorError::InvalidInput("lock timeout overflows monotonic clock deadline"),
        )?;
        let log_name = tenant_log_filename(tenant_id);
        let need_cold_fallback = {
            let mut need_cold_fallback = false;
            let mut reserved_permit: Option<ColdLoadBytePermit<'g>> = None;
            for _ in 0..MAX_COLD_LOAD_RETRIES {
                let step = {
                    let _lock =
                        acquire_shared_lock_handle(&self.root_dir, self.config.lock_timeout)?;
                    self.verify_handles()?;
                    verify_anchor_high_water_pairing(
                        &self.root_dir,
                        self.high_water_store.as_ref(),
                    )?;
                    if let Some(lookup) =
                        self.query_cached_tail_for_read(tenant_id, &log_name, |tail| {
                            if tail.latest.checkpoint_digest == *checkpoint_digest {
                                return WarmDigestLookup::Latest(Box::new(tail.latest.clone()));
                            }
                            let Some(&idx) = tail.digest_index.get(checkpoint_digest) else {
                                return WarmDigestLookup::Absent;
                            };
                            let Some(&span) = tail.sequence_spans.get(idx) else {
                                return WarmDigestLookup::PoisonedIndex;
                            };
                            if span.digest != *checkpoint_digest {
                                return WarmDigestLookup::PoisonedIndex;
                            }
                            let Some(expected_seq) = u64::try_from(idx)
                                .ok()
                                .and_then(|off| tail.first_retained_sequence.checked_add(off))
                            else {
                                return WarmDigestLookup::PoisonedIndex;
                            };
                            let expected_prev = if idx == 0 {
                                tail.retired_head_digest
                            } else {
                                tail.sequence_spans[idx - 1].digest
                            };
                            WarmDigestLookup::Span {
                                stamp: tail.stamp,
                                expected_seq,
                                expected_prev,
                                span,
                            }
                        })?
                    {
                        match lookup {
                            WarmDigestLookup::Latest(latest) => WarmDigestStep::Latest(latest),
                            WarmDigestLookup::Absent => WarmDigestStep::Absent,
                            WarmDigestLookup::PoisonedIndex => {
                                self.evict_cached_tail(tenant_id);
                                return Err(TrustAnchorError::CorruptLog(
                                    "cached digest index entry did not match persisted line digest",
                                ));
                            }
                            WarmDigestLookup::Span {
                                stamp,
                                expected_seq,
                                expected_prev,
                                span,
                            } => {
                                let raw_bytes = u64::try_from(span.len).unwrap_or(u64::MAX);
                                let reserved = raw_and_parsed_budget_bytes(raw_bytes);
                                if let Some(byte_permit) = byte_gate
                                    .claim_or_try_acquire(&mut reserved_permit, reserved)?
                                {
                                    match self.read_raw_entries_at_spans(
                                        tenant_id,
                                        &log_name,
                                        stamp,
                                        expected_seq,
                                        expected_prev,
                                        &[span],
                                    )? {
                                        Some(raw_lines) => WarmDigestStep::SpanRead {
                                            raw_lines,
                                            raw_bytes,
                                            byte_permit,
                                        },
                                        None => WarmDigestStep::ColdFallback,
                                    }
                                } else {
                                    WarmDigestStep::RetryAfterBytes(reserved)
                                }
                            }
                        }
                    } else {
                        WarmDigestStep::ColdFallback
                    }
                };
                match step {
                    WarmDigestStep::Latest(latest) => {
                        self.tail_verifier().verify_checkpoint_entry(&latest)?;
                        return Ok(Some(*latest));
                    }
                    WarmDigestStep::Absent => return Ok(None),
                    WarmDigestStep::RetryAfterBytes(needed) => {
                        drop(reserved_permit.take());
                        reserved_permit = Some(byte_gate.acquire_deadline(needed, deadline)?);
                    }
                    WarmDigestStep::SpanRead {
                        raw_lines,
                        raw_bytes,
                        mut byte_permit,
                    } => {
                        let decoded = self.decode_and_verify_raw_entries(tenant_id, raw_lines)?;
                        byte_permit.shrink_to(parsed_log_budget_bytes(raw_bytes));
                        if let Some(mut entries) = decoded {
                            return Ok(entries.pop());
                        }
                        need_cold_fallback = true;
                        break;
                    }
                    WarmDigestStep::ColdFallback => {
                        need_cold_fallback = true;
                        break;
                    }
                }
            }
            need_cold_fallback
        };
        if !need_cold_fallback {
            return Err(TrustAnchorError::LockContention);
        }
        let (parsed, _, _byte_permit) = self.load_authenticated_tenant_log_with_permit_and_gate(
            tenant_id,
            &concurrency_permit,
            byte_gate,
        )?;
        let found = parsed
            .entries
            .into_iter()
            .find(|entry| entry.checkpoint_digest == *checkpoint_digest);
        Ok(found)
    }

    /// Read at most `max_entries` contiguous persisted checkpoints (clamped to
    /// [`Self::max_replay_page_entries`]) starting at `from_sequence_inclusive`, cryptographically
    /// verifying every returned entry's co-signature envelope under the authority's configured
    /// tail authenticator before returning.
    ///
    /// Serves directly from the stamp-validated sequence-span index when warm (reading and
    /// verifying only the requested page under both the authority's concurrency gate and the
    /// process-wide memory byte gate), and falls back to cold authenticated load on cache miss or
    /// concurrent file change.
    ///
    /// # High-water reconciliation
    ///
    /// Acquires only a **shared** anchor directory lock and may invoke
    /// [`TenantHighWaterStore::record`] on cold loads to reconcile a lagging high-water mark.
    ///
    /// Returns [`TrustAnchorError::HistoryCompacted`] if `from_sequence_inclusive` falls below the
    /// oldest sequence retained after log compaction.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] if `from_sequence_inclusive == 0` or
    /// `max_entries == 0`, [`TrustAnchorError::HistoryCompacted`] if compacted below the requested
    /// sequence, or a log/IO error if the persisted log is corrupt, unauthenticated, regressed, or
    /// locked.
    pub fn replay_range(
        &self,
        tenant_id: &TenantId,
        from_sequence_inclusive: u64,
        max_entries: usize,
    ) -> Result<Vec<SignedCheckpointEntry>, TrustAnchorError> {
        self.replay_range_with_gate(
            tenant_id,
            from_sequence_inclusive,
            max_entries,
            &GLOBAL_COLD_LOAD_BYTE_GATE,
        )
    }

    fn replay_range_with_gate<'g>(
        &self,
        tenant_id: &TenantId,
        from_sequence_inclusive: u64,
        max_entries: usize,
        byte_gate: &'g ColdLoadByteGate,
    ) -> Result<Vec<SignedCheckpointEntry>, TrustAnchorError> {
        ensure_non_nil_tenant(tenant_id)?;
        enum WarmReplayPlan {
            Compacted {
                earliest_retained: u64,
            },
            Empty,
            Spans {
                stamp: LogFileStamp,
                expected_prev: Sha512Digest,
                spans: Vec<CachedSpan>,
            },
            IndexOverflow,
            ColdFallback,
        }
        enum WarmReplayStep<'g> {
            Compacted {
                earliest_retained: u64,
            },
            Empty,
            IndexOverflow,
            SpansRead {
                raw_lines: Vec<RawLogEntryTuple>,
                raw_bytes: u64,
                byte_permit: ColdLoadBytePermit<'g>,
            },
            RetryAfterBytes(u64),
            ColdFallback,
        }

        if from_sequence_inclusive == 0 {
            return Err(TrustAnchorError::InvalidInput(
                "replay start sequence must be >= 1",
            ));
        }
        if max_entries == 0 {
            return Err(TrustAnchorError::InvalidInput(
                "replay max_entries must be >= 1",
            ));
        }
        let effective_max_entries = max_entries.min(self.config.max_replay_page_entries);
        let concurrency_permit = self.cold_load_gate.acquire(self.config.lock_timeout)?;
        let deadline = Instant::now().checked_add(self.config.lock_timeout).ok_or(
            TrustAnchorError::InvalidInput("lock timeout overflows monotonic clock deadline"),
        )?;
        let log_name = tenant_log_filename(tenant_id);
        let need_cold_fallback = {
            let mut need_cold_fallback = false;
            let mut reserved_permit: Option<ColdLoadBytePermit<'g>> = None;
            for _ in 0..MAX_COLD_LOAD_RETRIES {
                let step = {
                    let _lock =
                        acquire_shared_lock_handle(&self.root_dir, self.config.lock_timeout)?;
                    self.verify_handles()?;
                    verify_anchor_high_water_pairing(
                        &self.root_dir,
                        self.high_water_store.as_ref(),
                    )?;
                    if let Some(plan) =
                        self.query_cached_tail_for_read(tenant_id, &log_name, |tail| {
                            if from_sequence_inclusive < tail.first_retained_sequence {
                                return WarmReplayPlan::Compacted {
                                    earliest_retained: tail.first_retained_sequence,
                                };
                            }
                            if from_sequence_inclusive > tail.latest.record.sequence {
                                return WarmReplayPlan::Empty;
                            }
                            let Ok(start_idx) = usize::try_from(
                                from_sequence_inclusive - tail.first_retained_sequence,
                            ) else {
                                return WarmReplayPlan::IndexOverflow;
                            };
                            let end_idx = start_idx
                                .saturating_add(effective_max_entries)
                                .min(tail.sequence_spans.len());
                            let Some(span_slice) = tail.sequence_spans.get(start_idx..end_idx)
                            else {
                                return WarmReplayPlan::ColdFallback;
                            };
                            let expected_prev = if start_idx == 0 {
                                tail.retired_head_digest
                            } else if let Some(prev_span) = tail.sequence_spans.get(start_idx - 1) {
                                prev_span.digest
                            } else {
                                return WarmReplayPlan::ColdFallback;
                            };
                            WarmReplayPlan::Spans {
                                stamp: tail.stamp,
                                expected_prev,
                                spans: span_slice.to_vec(),
                            }
                        })?
                    {
                        match plan {
                            WarmReplayPlan::Compacted { earliest_retained } => {
                                WarmReplayStep::Compacted { earliest_retained }
                            }
                            WarmReplayPlan::Empty => WarmReplayStep::Empty,
                            WarmReplayPlan::IndexOverflow => WarmReplayStep::IndexOverflow,
                            WarmReplayPlan::Spans {
                                stamp,
                                expected_prev,
                                spans,
                            } => {
                                let raw_bytes = spans.iter().fold(0u64, |acc, span| {
                                    acc.saturating_add(u64::try_from(span.len).unwrap_or(u64::MAX))
                                });
                                let reserved = raw_and_parsed_budget_bytes(raw_bytes);
                                if let Some(byte_permit) = byte_gate
                                    .claim_or_try_acquire(&mut reserved_permit, reserved)?
                                {
                                    match self.read_raw_entries_at_spans(
                                        tenant_id,
                                        &log_name,
                                        stamp,
                                        from_sequence_inclusive,
                                        expected_prev,
                                        &spans,
                                    )? {
                                        Some(raw_lines) => WarmReplayStep::SpansRead {
                                            raw_lines,
                                            raw_bytes,
                                            byte_permit,
                                        },
                                        None => WarmReplayStep::ColdFallback,
                                    }
                                } else {
                                    WarmReplayStep::RetryAfterBytes(reserved)
                                }
                            }
                            WarmReplayPlan::ColdFallback => WarmReplayStep::ColdFallback,
                        }
                    } else {
                        WarmReplayStep::ColdFallback
                    }
                };
                match step {
                    WarmReplayStep::Compacted { earliest_retained } => {
                        return Err(TrustAnchorError::HistoryCompacted {
                            earliest_retained,
                            requested: from_sequence_inclusive,
                        });
                    }
                    WarmReplayStep::Empty => return Ok(Vec::new()),
                    WarmReplayStep::IndexOverflow => {
                        return Err(TrustAnchorError::InvalidInput("sequence index overflow"));
                    }
                    WarmReplayStep::RetryAfterBytes(needed) => {
                        drop(reserved_permit.take());
                        reserved_permit = Some(byte_gate.acquire_deadline(needed, deadline)?);
                    }
                    WarmReplayStep::SpansRead {
                        raw_lines,
                        raw_bytes,
                        mut byte_permit,
                    } => {
                        let decoded = self.decode_and_verify_raw_entries(tenant_id, raw_lines)?;
                        byte_permit.shrink_to(parsed_log_budget_bytes(raw_bytes));
                        if let Some(entries) = decoded {
                            return Ok(entries);
                        }
                        need_cold_fallback = true;
                        break;
                    }
                    WarmReplayStep::ColdFallback => {
                        need_cold_fallback = true;
                        break;
                    }
                }
            }
            need_cold_fallback
        };
        if !need_cold_fallback {
            return Err(TrustAnchorError::LockContention);
        }
        let (parsed, _, _byte_permit) = self.load_authenticated_tenant_log_with_permit_and_gate(
            tenant_id,
            &concurrency_permit,
            byte_gate,
        )?;
        if let Some(marker) = &parsed.rollover
            && from_sequence_inclusive < marker.payload.first_retained_sequence
        {
            return Err(TrustAnchorError::HistoryCompacted {
                earliest_retained: marker.payload.first_retained_sequence,
                requested: from_sequence_inclusive,
            });
        }
        let replay: Vec<SignedCheckpointEntry> = parsed
            .entries
            .into_iter()
            .filter(|entry| entry.record.sequence >= from_sequence_inclusive)
            .take(effective_max_entries)
            .collect();
        Ok(replay)
    }

    /// Read a bounded page of contiguous persisted checkpoints (up to
    /// [`DEFAULT_MAX_REPLAY_PAGE_ENTRIES`]) starting at `from_sequence_inclusive`,
    /// cryptographically verifying every returned entry's co-signature envelope under the
    /// authority's configured tail authenticator before returning.
    ///
    /// Callers that need a specific page size (such as single-entry conflict inspection or exact
    /// restore-span verification) should call [`Self::replay_range`].
    ///
    /// Acquires only a **shared** anchor directory lock and may invoke
    /// [`TenantHighWaterStore::record`] on cold loads to reconcile a lagging high-water mark.
    ///
    /// Returns [`TrustAnchorError::HistoryCompacted`] if `from_sequence_inclusive` falls below the
    /// oldest sequence retained after log compaction.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] if `from_sequence_inclusive == 0`,
    /// [`TrustAnchorError::HistoryCompacted`] if compacted below the requested sequence, or a
    /// log/IO error if the persisted log is corrupt, unauthenticated, regressed, or locked.
    pub fn replay_from(
        &self,
        tenant_id: &TenantId,
        from_sequence_inclusive: u64,
    ) -> Result<Vec<SignedCheckpointEntry>, TrustAnchorError> {
        self.replay_range(
            tenant_id,
            from_sequence_inclusive,
            DEFAULT_MAX_REPLAY_PAGE_ENTRIES,
        )
    }

    /// Verify the persisted log's framing, hash chain, optional rollover marker, and co-signature
    /// envelopes for `tenant_id`, returning the latest verified entry.
    ///
    /// Verification runs in two distinct stages before consulting or updating the authority's
    /// high-water store:
    /// - First, structural parsing verifies strict LF framing, anchor/tenant bindings, monotonic
    ///   sequences, and the SHA-512 hash chain across every retained entry, and the authority's
    ///   own tail authenticator verifies the optional rollover marker and every retained
    ///   checkpoint entry's co-signature envelope. This guarantees untrusted caller keys or a
    ///   corrupted historical entry can never advance or poison high-water state.
    /// - Second, the caller-supplied `policy`, explicit per-epoch `epoch_trusted_keys`, and
    ///   `verifier` independently verify the optional rollover marker and every retained
    ///   checkpoint entry in the log.
    ///
    /// # High-water reconciliation
    ///
    /// Acquires only a **shared** anchor directory lock. Once both authentication passes succeed,
    /// this method validates the verified log against the authority's [`TenantHighWaterStore`] and
    /// may call [`TenantHighWaterStore::record`] to reconcile a lagging or interrupted high-water
    /// mark. Custom stores MUST synchronize concurrent `record` calls and treat identical
    /// `(sequence, checkpoint_digest)` writes idempotently.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on policy mismatch, key-separation violation, invalid
    /// per-epoch key binding, corrupt framing, broken hash chain, high-water regression, or
    /// signature failure.
    pub fn verify_chain(
        &self,
        tenant_id: &TenantId,
        policy: &AnchorCryptoPolicy<'_>,
        epoch_trusted_keys: &[EpochTrustedKeys],
        verifier: &dyn SignatureVerifier,
    ) -> Result<Option<SignedCheckpointEntry>, TrustAnchorError> {
        ensure_non_nil_tenant(tenant_id)?;
        if policy.suite != self.config.suite {
            return Err(TrustAnchorError::VerificationFailed(
                "anchor crypto policy suite does not match authority suite",
            ));
        }
        policy.validate_binding_configuration()?;
        let effective_policy = policy.with_expected_anchor_id(self.anchor_id);
        let anchor_verifier =
            AnchorVerifier::new_unchecked(effective_policy, epoch_trusted_keys, verifier);
        anchor_verifier.ensure_key_separation()?;
        let _permit = self.cold_load_gate.acquire(self.config.lock_timeout)?;
        let deadline = Instant::now().checked_add(self.config.lock_timeout).ok_or(
            TrustAnchorError::InvalidInput("lock timeout overflows monotonic clock deadline"),
        )?;
        let parse_max_entries = standalone_max_entries_for_budget(self.config.max_log_bytes);
        let log_name = tenant_log_filename(tenant_id);
        let mut reserved_permit: Option<ColdLoadBytePermit<'static>> = None;
        for _ in 0..MAX_COLD_LOAD_RETRIES {
            let snapshot = {
                let _lock = acquire_shared_lock_handle(&self.root_dir, self.config.lock_timeout)?;
                self.verify_handles()?;
                verify_anchor_high_water_pairing(&self.root_dir, self.high_water_store.as_ref())?;
                if let Some(expected_anchor_id) = policy.expected_anchor_id
                    && expected_anchor_id != self.anchor_id
                {
                    return Err(TrustAnchorError::CoordinateMismatch);
                }
                try_read_raw_tenant_log_bytes_budgeted(
                    &self.tenants_dir,
                    tenant_id,
                    self.config.max_log_bytes,
                    &GLOBAL_COLD_LOAD_BYTE_GATE,
                    &mut reserved_permit,
                )?
            };
            let (parsed, stamp, _byte_permit) = match snapshot {
                BudgetedLogSnapshot::RetryAfterBytes(needed) => {
                    drop(reserved_permit.take());
                    reserved_permit =
                        Some(GLOBAL_COLD_LOAD_BYTE_GATE.acquire_deadline(needed, deadline)?);
                    continue;
                }
                BudgetedLogSnapshot::Loaded {
                    raw,
                    stamp,
                    mut permit,
                } => {
                    let raw_len = u64::try_from(raw.len()).unwrap_or(u64::MAX);
                    let parsed =
                        parse_and_validate_tenant_log_bytes(tenant_id, &raw, parse_max_entries)?;
                    drop(raw);
                    permit.shrink_to(parsed_log_budget_bytes(raw_len));
                    self.authenticate_parsed_log(tenant_id, &parsed)?;
                    if let Some(marker) = &parsed.rollover {
                        anchor_verifier.verify_rollover_marker_signature_only(marker, tenant_id)?;
                    }
                    for entry in &parsed.entries {
                        anchor_verifier.verify_checkpoint_entry(entry)?;
                    }
                    (parsed, Some(stamp), Some(permit))
                }
                BudgetedLogSnapshot::Missing => (
                    ParsedTenantLog {
                        rollover: None,
                        entries: Vec::new(),
                        line_spans: Vec::new(),
                    },
                    None,
                    None,
                ),
            };
            let verified = {
                let _lock = acquire_shared_lock_handle(&self.root_dir, self.config.lock_timeout)?;
                self.verify_handles()?;
                verify_anchor_high_water_pairing(&self.root_dir, self.high_water_store.as_ref())?;
                let stat = self.tenants_dir.stat_child(&log_name)?;
                if let Err(err) = validate_optional_child_stat(stat, false) {
                    self.evict_cached_tail(tenant_id);
                    return Err(err);
                }
                let current_stamp = stat.as_ref().map(LogFileStamp::from_child_stat);
                if current_stamp != stamp {
                    false
                } else {
                    self.check_and_record_high_water(
                        tenant_id,
                        parsed.rollover.as_ref(),
                        &parsed.entries,
                    )?;
                    true
                }
            };
            if verified {
                return Ok(parsed.entries.into_iter().last());
            }
        }
        Err(TrustAnchorError::LockContention)
    }
}

#[cfg(test)]
pub(crate) mod test_util {
    #[cfg(unix)]
    use std::path::PathBuf;
    #[cfg(unix)]
    use std::sync::atomic::{AtomicU64, Ordering};

    use munio_crypto::digest::try_sha512_parts;
    use munio_crypto::registry::SignatureSuite;
    use munio_crypto::roles::SignatureVerifier;
    use munio_crypto::verify::TrustedComponentKey;
    use munio_custody::secret::SecretVec;
    use munio_custody::sign::{CustodySignError, SignatureSigner, SigningComponentKey};

    #[cfg(unix)]
    use super::TrustAnchorError;

    #[cfg(unix)]
    static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    #[cfg(unix)]
    pub(crate) struct TempDir(PathBuf);

    #[cfg(unix)]
    fn resolve_safe_test_temp_base() -> Result<PathBuf, TrustAnchorError> {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Some(v) = std::env::var_os("MUNIO_TEST_TMPDIR").filter(|v| !v.is_empty()) {
            candidates.push(PathBuf::from(v));
        }
        if let Some(v) = std::env::var_os("CARGO_TARGET_TMPDIR").filter(|v| !v.is_empty()) {
            candidates.push(PathBuf::from(v));
        }
        if let Some(v) = std::env::var_os("CARGO_TARGET_DIR").filter(|v| !v.is_empty()) {
            candidates.push(PathBuf::from(v).join("munio-test-tmp"));
        }
        if let Some(v) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            candidates.push(PathBuf::from(v).join(".cache").join("munio-test-tmp"));
        }
        candidates.push(std::env::temp_dir());

        let mut last_err: Option<TrustAnchorError> = None;
        for candidate in candidates {
            match crate::fs_guard::TrustedDirHandle::open_or_create_dir_all(&candidate) {
                Ok(_) => return Ok(candidate),
                Err(err) => last_err = Some(err),
            }
        }
        Err(TrustAnchorError::Io(format!(
            "no safe Unix test temp directory passed ancestor validation; set MUNIO_TEST_TMPDIR \
             to an owner-isolated path (last error: {:?})",
            last_err
        )))
    }

    #[cfg(unix)]
    impl TempDir {
        pub(crate) fn new(prefix: &str) -> Result<Self, TrustAnchorError> {
            let base = resolve_safe_test_temp_base()?;
            let pid = std::process::id();
            for _ in 0..64 {
                let seq = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
                let dir = base.join(format!("{prefix}-{pid}-{seq}"));
                match crate::fs_guard::create_restricted_dir(&dir) {
                    Ok(()) => return Ok(Self(dir)),
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(err) => return Err(TrustAnchorError::Io(err.to_string())),
                }
            }
            Err(TrustAnchorError::Io(String::from(
                "temp dir allocation exhausted",
            )))
        }

        pub(crate) fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    #[cfg(unix)]
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Debug, Clone, Copy)]
    pub(crate) struct DeterministicAnchorCrypto;

    impl DeterministicAnchorCrypto {
        pub(crate) fn derive_pk(algorithm: &str, secret_key: &[u8]) -> Vec<u8> {
            try_sha512_parts(&[b"anchor-test-pk", algorithm.as_bytes(), secret_key])
                .map(|d| d.as_bytes()[..32].to_vec())
                .unwrap_or_default()
        }

        pub(crate) fn compute_sig(
            algorithm: &str,
            public_key: &[u8],
            message: &[u8],
            context: Option<&[u8]>,
        ) -> Vec<u8> {
            let ctx_flag = [u8::from(context.is_some())];
            let ctx_bytes = context.unwrap_or(b"");
            try_sha512_parts(&[
                b"anchor-test-sig",
                algorithm.as_bytes(),
                public_key,
                &ctx_flag,
                ctx_bytes,
                message,
            ])
            .map(|d| d.as_bytes().to_vec())
            .unwrap_or_default()
        }

        pub(crate) fn keypair_for_suite(
            suite: SignatureSuite,
            label: &str,
        ) -> (Vec<SigningComponentKey>, Vec<TrustedComponentKey>) {
            let mut signing = Vec::new();
            let mut trusted = Vec::new();
            for (idx, &alg) in suite.component_algorithms().iter().enumerate() {
                let key_id = format!("{label}-{idx}-{alg}");
                let sk = format!("sk-{label}-{alg}-{idx}").into_bytes();
                let pk = Self::derive_pk(alg, &sk);
                signing.push(SigningComponentKey {
                    algorithm: String::from(alg),
                    key_id: key_id.clone(),
                    secret_key: SecretVec::new(sk),
                });
                trusted.push(TrustedComponentKey {
                    algorithm: String::from(alg),
                    key_id,
                    public_key: pk,
                });
            }
            (signing, trusted)
        }
    }

    impl SignatureSigner for DeterministicAnchorCrypto {
        fn sign_component(
            &self,
            algorithm: &str,
            secret_key: &[u8],
            message: &[u8],
            context: Option<&[u8]>,
        ) -> Result<Vec<u8>, CustodySignError> {
            let pk = Self::derive_pk(algorithm, secret_key);
            Ok(Self::compute_sig(algorithm, &pk, message, context))
        }
    }

    impl SignatureVerifier for DeterministicAnchorCrypto {
        fn verify_component(
            &self,
            algorithm: &str,
            public_key: &[u8],
            message: &[u8],
            context: Option<&[u8]>,
            signature: &[u8],
        ) -> bool {
            Self::compute_sig(algorithm, public_key, message, context) == signature
        }
    }
}

pub(super) fn torn_tail_file_unchanged(
    open_stat: &ChildStat,
    current_stat: &ChildStat,
    expected_len: u64,
) -> bool {
    LogFileStamp::from_child_stat(open_stat) == LogFileStamp::from_child_stat(current_stat)
        && current_stat.size == expected_len
}

#[cfg(test)]
mod tests;

//! Independent freshness-anchor authority backed by a crash-safe, isolated append-only log.
//!
//! This module is intentionally decoupled from `munio-store-local` and `munio-store-pg` (planned)
//! so the independent freshness authority maintains its own isolated directory kind, lock file,
//! and hash-chained checkpoint log outside backup rollback domains.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, TryLockError};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::{TRUST_ANCHOR_KIND_FILE as ANCHOR_KIND_FILE, TenantId};
use munio_crypto::registry::{
    CryptoProfile, GovernanceTrustRootBinding, SignatureDomain, SignatureSuite,
    VerifiedProfileException, VerifiedProfileSelection,
};
use munio_crypto::roles::SignatureVerifier;
use munio_crypto::verify::TrustedComponentKey;
use munio_custody::sign::{SignatureSigner, SigningComponentKey, sign_cosignature_envelope};

use crate::client::{AnchorCryptoPolicy, AnchorVerifier};
use crate::codec::{
    decode_log_entry_line, decode_rollover_line, encode_ack_subject, encode_checkpoint_subject,
    encode_fresh_head_subject, encode_log_entry_line, encode_rollover_line,
    encode_rollover_subject, estimated_max_line_bytes, is_rollover_line, split_strict_lf_lines,
};
use crate::error::TrustAnchorError;
use crate::fs_guard::{
    ChildStat, TrustedDirHandle, current_effective_uid, ensure_supported_platform,
    read_file_bounded, same_unix_file_identity, validate_unix_mode_and_owner,
};
use crate::model::{
    AnchorHeadPayload, AnchorNonce, AnchoredFloorRecord, GENESIS_PREV_DIGEST,
    RolloverMarkerPayload, SignedAnchorAck, SignedCheckpointEntry, SignedFreshHead,
    SignedRolloverMarker,
};

/// Default maximum number of retained checkpoints persisted per tenant log before compaction.
pub const DEFAULT_MAX_ENTRIES_PER_TENANT: usize = 1_024;

/// Default bounded deadline for acquiring shared or exclusive OS locks on the anchor directory.
pub const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(2);

const INITIAL_LOCK_BACKOFF: Duration = Duration::from_millis(1);
const MAX_LOCK_BACKOFF: Duration = Duration::from_millis(25);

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

const ANCHOR_KIND_VALUE: &str = "munio-freshness-anchor-v1\n";
const ANCHOR_LOCK_FILE: &str = ".munio-anchor.lock";
const TENANTS_DIR: &str = "tenants";

/// Held OS lock guard for an isolated freshness-anchor directory.
///
/// The lock remains held until this guard is dropped. For read-only operations on an anchor
/// directory that has no `.munio-anchor.lock` file yet, the guard holds `None` without creating
/// the lock file on disk.
#[derive(Debug)]
pub struct AnchorDirLock {
    _file: Option<File>,
}

/// Monotonic high-water coordinate observed or committed for a tenant's freshness-anchor log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TenantHighWater {
    /// Highest committed checkpoint sequence observed for this tenant (`>= 1`).
    pub sequence: u64,
    /// Canonical SHA-512 digest of the checkpoint committed at `sequence`.
    pub checkpoint_digest: Sha512Digest,
}

/// Persistent or process-scoped high-water store defending against silent whole-file anchor log
/// truncation, deletion, or snapshot rollback on disk.
pub trait TenantHighWaterStore: Send + Sync {
    /// Return the highest committed checkpoint coordinate previously observed for `tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if the backing store cannot be read.
    fn load(&self, tenant_id: &TenantId) -> Result<Option<TenantHighWater>, TrustAnchorError>;

    /// Record a newly observed or committed high-water mark for `tenant_id`.
    ///
    /// Implementations MUST fail closed on sequence regression or same-sequence digest
    /// equivocation.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on regression, equivocation, or backing-store failure.
    fn record(&self, tenant_id: &TenantId, hwm: TenantHighWater) -> Result<(), TrustAnchorError>;
}

/// Default process-scoped [`TenantHighWaterStore`] backed by a mutex-protected map.
#[derive(Debug, Default)]
pub struct InMemoryHighWaterStore {
    entries: Mutex<BTreeMap<TenantId, TenantHighWater>>,
}

impl InMemoryHighWaterStore {
    /// Create an empty in-memory high-water store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl TenantHighWaterStore for InMemoryHighWaterStore {
    fn load(&self, tenant_id: &TenantId) -> Result<Option<TenantHighWater>, TrustAnchorError> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| TrustAnchorError::Io(String::from("high-water store lock poisoned")))?;
        Ok(guard.get(tenant_id).copied())
    }

    fn record(&self, tenant_id: &TenantId, hwm: TenantHighWater) -> Result<(), TrustAnchorError> {
        if hwm.sequence == 0 {
            return Err(TrustAnchorError::InvalidInput(
                "high-water sequence must be >= 1",
            ));
        }
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| TrustAnchorError::Io(String::from("high-water store lock poisoned")))?;
        if let Some(prev) = guard.get(tenant_id).copied() {
            if hwm.sequence < prev.sequence {
                return Err(TrustAnchorError::SequenceRegression {
                    current: prev.sequence,
                    candidate: hwm.sequence,
                });
            }
            if hwm.sequence == prev.sequence {
                if hwm.checkpoint_digest != prev.checkpoint_digest {
                    return Err(TrustAnchorError::Conflict {
                        sequence: hwm.sequence,
                    });
                }
                return Ok(());
            }
        }
        guard.insert(tenant_id.clone(), hwm);
        Ok(())
    }
}

/// Mandatory cryptographic verifier configuration used by [`FileAnchorAuthority`] to authenticate
/// persisted log tails and rollover markers on every cold load before accepting or extending them.
pub struct AnchorTailAuthenticator {
    /// Cryptographic profile governing signature verification.
    pub profile: CryptoProfile,
    /// Cryptographic profile epoch governing signature verification.
    pub profile_epoch: u64,
    /// Ordered trusted public keys matching the authority's `signing_keys`.
    pub trusted_keys: Vec<TrustedComponentKey>,
    /// Signature verifier backend.
    pub verifier: Arc<dyn SignatureVerifier + Send + Sync>,
    /// Optional verified profile selection witness required for non-genesis profile epochs.
    pub profile_selection: Option<VerifiedProfileSelection>,
    /// Optional verified profile exception witness when `mns2`/`cnsa2` requires an exception.
    pub profile_exception: Option<VerifiedProfileException>,
    /// Optional governance trust-root binding for profile witnesses.
    pub expected_trust_root: Option<GovernanceTrustRootBinding>,
}

impl fmt::Debug for AnchorTailAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnchorTailAuthenticator")
            .field("profile", &self.profile)
            .field("profile_epoch", &self.profile_epoch)
            .field("trusted_keys", &self.trusted_keys)
            .field("has_profile_selection", &self.profile_selection.is_some())
            .field("has_profile_exception", &self.profile_exception.is_some())
            .field(
                "has_expected_trust_root",
                &self.expected_trust_root.is_some(),
            )
            .finish_non_exhaustive()
    }
}

impl AnchorTailAuthenticator {
    /// Construct a genesis hybrid defense-in-depth tail authenticator (`profile_epoch = 0`).
    #[must_use]
    pub fn hybrid_genesis(
        trusted_keys: Vec<TrustedComponentKey>,
        verifier: Arc<dyn SignatureVerifier + Send + Sync>,
    ) -> Self {
        Self::genesis(CryptoProfile::HybridDefenseInDepth, trusted_keys, verifier)
    }

    /// Construct a genesis tail authenticator for an explicit `profile` (`profile_epoch = 0`).
    #[must_use]
    pub fn genesis(
        profile: CryptoProfile,
        trusted_keys: Vec<TrustedComponentKey>,
        verifier: Arc<dyn SignatureVerifier + Send + Sync>,
    ) -> Self {
        Self {
            profile,
            profile_epoch: 0,
            trusted_keys,
            verifier,
            profile_selection: None,
            profile_exception: None,
            expected_trust_root: None,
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
}

/// Configuration parameters for a [`FileAnchorAuthority`].
pub struct AnchorAuthorityConfig {
    /// Composite co-signature suite used by the anchor authority.
    pub suite: SignatureSuite,
    /// Ordered signing component keys matching `suite.component_algorithms()`.
    pub signing_keys: Vec<SigningComponentKey>,
    /// Governance trust-root key identifiers that MUST NOT be reused as freshness-anchor signing
    /// keys.
    ///
    /// Must be non-empty unless [`Self::allow_empty_governance_keys`] is explicitly set to `true`.
    pub excluded_governance_key_ids: Vec<String>,
    /// Explicit acknowledgement permitting an empty [`Self::excluded_governance_key_ids`] list
    /// (for example in isolated self-contained test harnesses without external governance roots).
    ///
    /// Defaults to `false` so governance/anchor key separation is mandatory by default.
    pub allow_empty_governance_keys: bool,
    /// Maximum checkpoints admitted per tenant log before failing closed with `CapacityExceeded`.
    pub max_entries_per_tenant: usize,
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
    /// Defaults to `None`; callers MUST explicitly supply either an external persistent store
    /// outside the anchor backup domain via [`Self::with_high_water_store`] or explicitly opt in
    /// to single-process ephemeral tracking via [`Self::with_ephemeral_in_memory_high_water_store`].
    pub high_water_store: Option<Arc<dyn TenantHighWaterStore>>,
}

impl fmt::Debug for AnchorAuthorityConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnchorAuthorityConfig")
            .field("suite", &self.suite)
            .field("signing_keys_len", &self.signing_keys.len())
            .field(
                "excluded_governance_key_ids",
                &self.excluded_governance_key_ids,
            )
            .field(
                "allow_empty_governance_keys",
                &self.allow_empty_governance_keys,
            )
            .field("max_entries_per_tenant", &self.max_entries_per_tenant)
            .field("max_log_bytes", &self.max_log_bytes)
            .field("lock_timeout", &self.lock_timeout)
            .field("tail_authenticator", &self.tail_authenticator)
            .finish_non_exhaustive()
    }
}

impl AnchorAuthorityConfig {
    /// Construct a configuration with suite-aligned default capacity bounds and mandatory
    /// governance key separation (`allow_empty_governance_keys = false`).
    ///
    /// Callers must populate [`Self::excluded_governance_key_ids`] (or explicitly opt in via
    /// [`Self::with_explicitly_empty_governance_keys`]), attach a mandatory
    /// [`AnchorTailAuthenticator`] via [`Self::with_tail_authenticator`], and configure a
    /// [`TenantHighWaterStore`] via [`Self::with_high_water_store`] (or explicitly opt in to
    /// single-process tracking via [`Self::with_ephemeral_in_memory_high_water_store`]) before
    /// opening a [`FileAnchorAuthority`].
    #[must_use]
    pub fn new(suite: SignatureSuite, signing_keys: Vec<SigningComponentKey>) -> Self {
        Self {
            suite,
            signing_keys,
            excluded_governance_key_ids: Vec::new(),
            allow_empty_governance_keys: false,
            max_entries_per_tenant: DEFAULT_MAX_ENTRIES_PER_TENANT,
            max_log_bytes: default_max_log_bytes_for_suite(suite),
            lock_timeout: DEFAULT_LOCK_TIMEOUT,
            tail_authenticator: None,
            high_water_store: None,
        }
    }

    /// Populate the mandatory set of excluded governance trust-root key identifiers.
    #[must_use]
    pub fn with_excluded_governance_key_ids(mut self, key_ids: Vec<String>) -> Self {
        self.excluded_governance_key_ids = key_ids;
        self
    }

    /// Explicitly acknowledge an empty governance trust-root key set.
    #[must_use]
    pub const fn with_explicitly_empty_governance_keys(mut self) -> Self {
        self.allow_empty_governance_keys = true;
        self
    }

    /// Override the bounded lock acquisition deadline.
    #[must_use]
    pub const fn with_lock_timeout(mut self, timeout: Duration) -> Self {
        self.lock_timeout = timeout;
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

    /// Explicitly opt in to a process-scoped [`InMemoryHighWaterStore`].
    ///
    /// **Security warning:** in-memory high-water tracking does NOT persist across process
    /// restarts and therefore cannot detect offline whole-file anchor log rollback or deletion
    /// after restart. Use only in ephemeral test harnesses or single-lifetime invocations where
    /// external rollback defense is enforced separately.
    #[must_use]
    pub fn with_ephemeral_in_memory_high_water_store(mut self) -> Self {
        self.high_water_store = Some(Arc::new(InMemoryHighWaterStore::new()));
        self
    }
}

/// Summary of an isolated tenant anchor log returned by structural inspection or authenticated
/// verification.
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
}

fn io_err(err: std::io::Error) -> TrustAnchorError {
    TrustAnchorError::Io(err.to_string())
}

const fn validate_max_log_bytes(max_log_bytes: u64) -> Result<(), TrustAnchorError> {
    if max_log_bytes == 0 {
        return Err(TrustAnchorError::InvalidInput("max_log_bytes must be > 0"));
    }
    if max_log_bytes == u64::MAX {
        return Err(TrustAnchorError::InvalidInput(
            "max_log_bytes must be less than u64::MAX",
        ));
    }
    Ok(())
}

fn validate_optional_child_stat(
    stat: Option<ChildStat>,
    expect_dir: bool,
) -> Result<bool, TrustAnchorError> {
    let Some(c) = stat else {
        return Ok(false);
    };
    if c.is_symlink {
        return Err(TrustAnchorError::CorruptLog(
            "symlink refused inside anchor directory",
        ));
    }
    if expect_dir && !c.is_dir {
        return Err(TrustAnchorError::CorruptLog(
            "expected directory inside anchor store",
        ));
    }
    if !expect_dir && !c.is_file {
        return Err(TrustAnchorError::CorruptLog(
            "expected regular file inside anchor store",
        ));
    }
    let euid = current_effective_uid()?;
    let (mode_msg, owner_msg) = if expect_dir {
        (
            "anchor directory must not be group- or world-writable",
            "anchor directory must be owned by effective uid",
        )
    } else {
        (
            "anchor file must not be group- or world-writable",
            "anchor file must be owned by effective uid",
        )
    };
    validate_unix_mode_and_owner(c.mode, c.uid, euid, mode_msg, owner_msg)?;
    Ok(true)
}

fn acquire_lock_with_timeout(
    file: File,
    exclusive: bool,
    timeout: Duration,
) -> Result<File, TrustAnchorError> {
    let deadline = Instant::now().checked_add(timeout);
    let mut backoff = INITIAL_LOCK_BACKOFF;
    loop {
        let res = if exclusive {
            file.try_lock()
        } else {
            file.try_lock_shared()
        };
        match res {
            Ok(()) => return Ok(file),
            Err(TryLockError::Error(err)) => return Err(io_err(err)),
            Err(TryLockError::WouldBlock) => {
                let now = Instant::now();
                let Some(limit) = deadline else {
                    return Err(TrustAnchorError::LockContention);
                };
                if now >= limit {
                    return Err(TrustAnchorError::LockContention);
                }
                let remaining = limit.saturating_duration_since(now);
                thread::sleep(backoff.min(remaining));
                backoff = backoff.saturating_mul(2).min(MAX_LOCK_BACKOFF);
            }
        }
    }
}

/// Acquire a bounded-wait exclusive OS lock on the anchor directory lock file.
///
/// The lock file is NEVER unlinked on contention or error so concurrent writers always serialize
/// on the same inode.
fn acquire_exclusive_lock_handle(
    root_dir: &TrustedDirHandle,
    timeout: Duration,
) -> Result<File, TrustAnchorError> {
    let file = root_dir.open_or_create_file_rw(ANCHOR_LOCK_FILE)?;
    acquire_lock_with_timeout(file, true, timeout)
}

/// Acquire a bounded-wait shared OS lock on the anchor directory lock file if it exists, without
/// ever creating `.munio-anchor.lock`.
fn acquire_shared_lock_handle(
    root_dir: &TrustedDirHandle,
    timeout: Duration,
) -> Result<Option<File>, TrustAnchorError> {
    let Some(file) = root_dir.open_file_readonly(ANCHOR_LOCK_FILE)? else {
        return Ok(None);
    };
    acquire_lock_with_timeout(file, false, timeout).map(Some)
}

fn verify_anchor_kind_marker(root_dir: &TrustedDirHandle) -> Result<(), TrustAnchorError> {
    let Some(mut file) = root_dir.open_file_readonly(ANCHOR_KIND_FILE)? else {
        return Err(TrustAnchorError::CorruptLog(
            "missing anchor directory kind marker",
        ));
    };
    let raw = read_file_bounded(
        &mut file,
        ANCHOR_KIND_VALUE.len() as u64,
        TrustAnchorError::CorruptLog("anchor directory kind marker mismatch"),
    )?;
    if raw.as_slice() != ANCHOR_KIND_VALUE.as_bytes() {
        return Err(TrustAnchorError::CorruptLog(
            "anchor directory kind marker mismatch",
        ));
    }
    Ok(())
}

fn tenants_dir_stat_matches(
    tenants_stat: &ChildStat,
    expected_dev: u64,
    expected_ino: u64,
) -> bool {
    !tenants_stat.is_symlink
        && tenants_stat.is_dir
        && same_unix_file_identity(
            expected_dev,
            tenants_stat.dev,
            expected_ino,
            tenants_stat.ino,
        )
}

fn verify_anchor_handles(
    root_dir: &TrustedDirHandle,
    tenants_dir: &TrustedDirHandle,
) -> Result<(), TrustAnchorError> {
    root_dir.verify_self()?;
    verify_anchor_kind_marker(root_dir)?;
    let Some(tenants_stat) = root_dir.stat_child(TENANTS_DIR)? else {
        return Err(TrustAnchorError::CorruptLog(
            "missing anchor tenants directory",
        ));
    };
    let (expected_dev, expected_ino) = tenants_dir.dev_ino();
    if !tenants_dir_stat_matches(&tenants_stat, expected_dev, expected_ino) {
        return Err(TrustAnchorError::CorruptLog(
            "anchor tenants directory identity changed",
        ));
    }
    tenants_dir.verify_self()?;
    Ok(())
}

fn initialize_anchor_dir_locked_handles(
    root: &Path,
    timeout: Duration,
) -> Result<(AnchorDirLock, TrustedDirHandle, TrustedDirHandle), TrustAnchorError> {
    ensure_supported_platform()?;

    // Pre-validate every pre-existing child BEFORE opening or creating `.munio-anchor.lock` so
    // an invalid, overlapping, or populated non-anchor directory is never mutated. If
    // `.munio-anchor.lock` already exists (for example during concurrent initialization or crash
    // recovery), defer the allowlist scan until after acquiring the exclusive lock.
    let root_dir = if let Some(existing) = TrustedDirHandle::open_existing_optional(root)? {
        let _ = validate_optional_child_stat(existing.stat_child(ANCHOR_LOCK_FILE)?, false)?;
        let kind_present =
            validate_optional_child_stat(existing.stat_child(ANCHOR_KIND_FILE)?, false)?;
        let tenants_present =
            validate_optional_child_stat(existing.stat_child(TENANTS_DIR)?, true)?;
        if !kind_present {
            let unexpected_root =
                existing.has_entries_outside_allowlist(&[ANCHOR_LOCK_FILE, TENANTS_DIR])?;
            let unexpected_tenants = if tenants_present
                && let Some(existing_tenants) = existing.open_subdir(TENANTS_DIR)?
            {
                existing_tenants.has_entries_outside_allowlist(&[])?
            } else {
                false
            };
            if (unexpected_root || unexpected_tenants)
                && existing.stat_child(ANCHOR_LOCK_FILE)?.is_none()
            {
                return Err(TrustAnchorError::CorruptLog(if unexpected_root {
                    "cannot initialize anchor directory with unexpected pre-existing entries"
                } else {
                    "cannot initialize anchor directory with non-empty pre-existing tenants directory"
                }));
            }
        }
        existing
    } else {
        TrustedDirHandle::open_or_create_dir_all(root)?
    };

    // Acquire exclusive lock without ever unlinking the lock file on contention or error.
    let lock = acquire_exclusive_lock_handle(&root_dir, timeout)?;
    root_dir.verify_self()?;
    let _ = root_dir.sweep_abandoned_temp_files()?;

    if let Some(mut kind_file) = root_dir.open_file_readonly(ANCHOR_KIND_FILE)? {
        let raw = read_file_bounded(
            &mut kind_file,
            ANCHOR_KIND_VALUE.len() as u64,
            TrustAnchorError::CorruptLog("anchor directory kind marker mismatch"),
        )?;
        if raw.as_slice() != ANCHOR_KIND_VALUE.as_bytes() {
            return Err(TrustAnchorError::CorruptLog(
                "anchor directory kind marker mismatch",
            ));
        }
        // An already-initialized anchor directory MUST already contain `tenants/`; never recreate
        // a deleted `tenants/` subtree because doing so would silently reset floors to genesis.
        let Some(tenants_dir) = root_dir.open_subdir(TENANTS_DIR)? else {
            return Err(TrustAnchorError::CorruptLog(
                "missing anchor tenants directory",
            ));
        };
        let _ = tenants_dir.sweep_abandoned_temp_files()?;
        return Ok((AnchorDirLock { _file: Some(lock) }, root_dir, tenants_dir));
    }

    // Fresh initialization: refuse any unexpected pre-existing entries under the exclusive lock
    // before creating `tenants/` and committing `.munio-anchor-kind`.
    if root_dir.has_entries_outside_allowlist(&[ANCHOR_LOCK_FILE, TENANTS_DIR])? {
        return Err(TrustAnchorError::CorruptLog(
            "cannot initialize anchor directory with unexpected pre-existing entries",
        ));
    }
    let tenants_existed = root_dir.stat_child(TENANTS_DIR)?.is_some();
    let tenants_dir = root_dir.open_or_create_subdir(TENANTS_DIR)?;
    let _ = tenants_dir.sweep_abandoned_temp_files()?;
    if tenants_existed && tenants_dir.has_entries_outside_allowlist(&[])? {
        return Err(TrustAnchorError::CorruptLog(
            "cannot initialize anchor directory with non-empty pre-existing tenants directory",
        ));
    }

    if let Err(err) = root_dir.atomic_write_child(ANCHOR_KIND_FILE, ANCHOR_KIND_VALUE.as_bytes()) {
        // NEVER remove `tenants/` unless `.munio-anchor-kind` is confirmed absent on disk (for
        // example when `PostCommitSyncFailed` occurred after the atomic rename or `stat_child`
        // itself fails); doing so would leave a valid anchor marker without `tenants/` and wedge
        // subsequent opens.
        if !tenants_existed && matches!(root_dir.stat_child(ANCHOR_KIND_FILE), Ok(None)) {
            let _ = root_dir.remove_empty_subdir(TENANTS_DIR);
            let _ = root_dir.sync();
        }
        return Err(err);
    }

    Ok((AnchorDirLock { _file: Some(lock) }, root_dir, tenants_dir))
}

/// Initialize or verify the isolated anchor directory marker and `tenants/` subdirectory with an
/// explicit lock acquisition deadline while returning the held exclusive [`AnchorDirLock`].
///
/// # Errors
///
/// Returns [`TrustAnchorError::UnsupportedPlatform`], [`TrustAnchorError::CorruptLog`],
/// [`TrustAnchorError::LockContention`], or [`TrustAnchorError::Io`] on platform, directory,
/// permission, ownership, or marker violations.
pub fn initialize_anchor_dir_locked_with_timeout(
    root: &Path,
    timeout: Duration,
) -> Result<AnchorDirLock, TrustAnchorError> {
    let (lock, _, _) = initialize_anchor_dir_locked_handles(root, timeout)?;
    Ok(lock)
}

/// Initialize or verify the isolated anchor directory marker and `tenants/` subdirectory while
/// returning the held exclusive [`AnchorDirLock`].
///
/// Callers that must serialize additional directory initialization metadata (such as an isolated
/// principal binding file) under the same critical section should hold the returned lock guard
/// until their metadata write completes.
///
/// # Errors
///
/// Returns [`TrustAnchorError::UnsupportedPlatform`], [`TrustAnchorError::CorruptLog`],
/// [`TrustAnchorError::LockContention`], or [`TrustAnchorError::Io`] on platform, directory,
/// permission, ownership, or marker violations.
pub fn initialize_anchor_dir_locked(root: &Path) -> Result<AnchorDirLock, TrustAnchorError> {
    initialize_anchor_dir_locked_with_timeout(root, DEFAULT_LOCK_TIMEOUT)
}

/// Initialize or verify the isolated anchor directory marker and `tenants/` subdirectory.
///
/// Refuses symlinked directories, group/world-writable or foreign-owned paths, non-anchor
/// directories (such as a local floor store directory), and lock contention.
///
/// # Errors
///
/// Returns [`TrustAnchorError::UnsupportedPlatform`], [`TrustAnchorError::CorruptLog`],
/// [`TrustAnchorError::LockContention`], or [`TrustAnchorError::Io`] on platform, directory,
/// permission, ownership, or marker violations.
pub fn initialize_anchor_dir(root: &Path) -> Result<(), TrustAnchorError> {
    initialize_anchor_dir_locked(root).map(|_| ())
}

/// Verify an existing isolated anchor directory and acquire a shared [`AnchorDirLock`] using an
/// explicit lock acquisition deadline, without ever creating `.munio-anchor.lock`.
///
/// # Errors
///
/// Returns [`TrustAnchorError::UnsupportedPlatform`], [`TrustAnchorError::CorruptLog`],
/// [`TrustAnchorError::LockContention`], or [`TrustAnchorError::Io`] on platform, directory,
/// permission, ownership, marker, or lock failures.
pub fn lock_anchor_dir_shared_with_timeout(
    root: &Path,
    timeout: Duration,
) -> Result<AnchorDirLock, TrustAnchorError> {
    let (root_dir, _) = verify_existing_anchor_dir(root)?;
    let lock = acquire_shared_lock_handle(&root_dir, timeout)?;
    Ok(AnchorDirLock { _file: lock })
}

/// Verify an existing isolated anchor directory and acquire a shared [`AnchorDirLock`] without
/// ever creating `.munio-anchor.lock`.
///
/// # Errors
///
/// Returns [`TrustAnchorError::UnsupportedPlatform`], [`TrustAnchorError::CorruptLog`],
/// [`TrustAnchorError::LockContention`], or [`TrustAnchorError::Io`] on platform, directory,
/// permission, ownership, marker, or lock failures.
pub fn lock_anchor_dir_shared(root: &Path) -> Result<AnchorDirLock, TrustAnchorError> {
    lock_anchor_dir_shared_with_timeout(root, DEFAULT_LOCK_TIMEOUT)
}

/// Verify an existing anchor directory marker, `tenants/` subdirectory, permissions, and ownership
/// without creating files, returning descriptor-pinned handles for both `root` and `tenants/`.
fn verify_existing_anchor_dir(
    root: &Path,
) -> Result<(TrustedDirHandle, TrustedDirHandle), TrustAnchorError> {
    ensure_supported_platform()?;
    let root_dir = TrustedDirHandle::open_existing(root)?;
    verify_anchor_kind_marker(&root_dir)?;
    let Some(tenants_dir) = root_dir.open_subdir(TENANTS_DIR)? else {
        return Err(TrustAnchorError::CorruptLog(
            "missing anchor tenants directory",
        ));
    };
    Ok((root_dir, tenants_dir))
}

fn tenant_log_filename(tenant_id: &TenantId) -> String {
    format!("{}.anchor.log", tenant_id.as_str())
}

#[cfg(all(test, unix))]
fn tenant_log_path(root: &Path, tenant_id: &TenantId) -> PathBuf {
    root.join(TENANTS_DIR).join(tenant_log_filename(tenant_id))
}

struct ParsedTenantLog {
    rollover: Option<SignedRolloverMarker>,
    entries: Vec<SignedCheckpointEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LogFileStamp {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    mtime_sec: i64,
    #[cfg(unix)]
    mtime_nsec: i64,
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
                len: meta.len(),
            }
        }
        #[cfg(not(unix))]
        {
            Self { len: meta.len() }
        }
    }

    fn from_child_stat(stat: &ChildStat) -> Self {
        #[cfg(unix)]
        {
            Self {
                dev: stat.dev,
                ino: stat.ino,
                mtime_sec: stat.mtime_sec,
                mtime_nsec: stat.mtime_nsec,
                len: stat.size,
            }
        }
        #[cfg(not(unix))]
        {
            Self { len: stat.size }
        }
    }
}

#[derive(Debug, Clone)]
struct CachedTenantTail {
    stamp: LogFileStamp,
    entry_count: usize,
    latest: SignedCheckpointEntry,
}

fn standalone_max_entries_for_budget(max_log_bytes: u64) -> usize {
    // Every valid canonical checkpoint line exceeds 350 bytes (header, digests, hex subject, and
    // signatures), so capping parsed lines to `max_log_bytes / 256` never rejects a valid log
    // while preventing tiny-line memory amplification before decoding.
    usize::try_from(max_log_bytes / 256)
        .unwrap_or(usize::MAX)
        .max(2)
}

fn parse_and_validate_tenant_log_bytes(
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
        });
    }

    let (rollover, entry_lines, mut prev_digest, mut expected_seq, mut prev_floors_and_epoch) =
        if is_rollover_line(lines[0]) {
            let marker = decode_rollover_line(lines[0])?;
            if marker.payload.tenant_id != *tenant_id {
                return Err(TrustAnchorError::TenantMismatch);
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
            (
                Some(marker),
                &lines[1..],
                retired_digest,
                first_seq,
                Some(retired_floors),
            )
        } else {
            (None, &lines[..], GENESIS_PREV_DIGEST, 1u64, None)
        };

    if entry_lines.len() > max_entries {
        return Err(TrustAnchorError::CapacityExceeded(
            "tenant anchor log exceeds max_entries_per_tenant",
        ));
    }

    let mut entries = Vec::with_capacity(entry_lines.len());
    for line in entry_lines {
        let entry = decode_log_entry_line(line)?;
        if entry.record.tenant_id != *tenant_id {
            return Err(TrustAnchorError::TenantMismatch);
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
    }

    Ok(ParsedTenantLog { rollover, entries })
}

/// Parse and structurally verify every entry (and optional rollover marker) in a tenant's
/// persisted hash-chained log via the pinned `tenants_dir` descriptor, returning both the parsed
/// log and the file stamp if the log file existed on disk.
fn read_and_validate_tenant_log(
    tenants_dir: &TrustedDirHandle,
    tenant_id: &TenantId,
    max_log_bytes: u64,
    max_entries: usize,
) -> Result<(ParsedTenantLog, Option<LogFileStamp>), TrustAnchorError> {
    validate_max_log_bytes(max_log_bytes)?;
    let log_name = tenant_log_filename(tenant_id);
    let Some(mut file) = tenants_dir.open_file_readonly(&log_name)? else {
        return Ok((
            ParsedTenantLog {
                rollover: None,
                entries: Vec::new(),
            },
            None,
        ));
    };
    let meta = file.metadata().map_err(io_err)?;
    if meta.len() > max_log_bytes {
        return Err(TrustAnchorError::CapacityExceeded(
            "persisted tenant anchor log exceeds max_log_bytes",
        ));
    }
    let raw = read_file_bounded(
        &mut file,
        max_log_bytes,
        TrustAnchorError::CapacityExceeded("persisted tenant anchor log exceeds max_log_bytes"),
    )?;
    let meta_after = file.metadata().map_err(io_err)?;
    let stamp = LogFileStamp::from_metadata(&meta_after);
    let parsed = parse_and_validate_tenant_log_bytes(tenant_id, &raw, max_entries)?;
    Ok((parsed, Some(stamp)))
}

fn finish_append_with_rollback<T, W, R>(
    ctx: &mut T,
    write_op: W,
    rollback_op: R,
) -> Result<LogFileStamp, TrustAnchorError>
where
    W: FnOnce(&mut T) -> Result<LogFileStamp, TrustAnchorError>,
    R: FnOnce(&mut T) -> Result<(), TrustAnchorError>,
{
    match write_op(ctx) {
        Ok(stamp) => Ok(stamp),
        Err(primary) => match rollback_op(ctx) {
            Ok(()) => Err(primary),
            Err(rollback) => Err(TrustAnchorError::RollbackFailed {
                primary: primary.to_string(),
                rollback: rollback.to_string(),
            }),
        },
    }
}

/// Append one LF-terminated canonical log line in O(1) I/O without rewriting existing log entries.
///
/// Enforces owner-only creation mode (`0o600`), symlink refusal, and descriptor-pinned owner/mode
/// validation. On a partial write or sync failure, rolls back the file length to `prior_len` and
/// syncs the file and parent directory; if rollback itself fails, surfaces
/// [`TrustAnchorError::RollbackFailed`] instead of discarding the rollback error.
fn append_line_durable(
    tenants_dir: &TrustedDirHandle,
    log_name: &str,
    prior_len: u64,
    line_bytes: &[u8],
) -> Result<LogFileStamp, TrustAnchorError> {
    let mut file = tenants_dir.open_or_create_file_rw(log_name)?;
    let current_len = file.metadata().map_err(io_err)?.len();
    if current_len != prior_len {
        return Err(TrustAnchorError::CorruptLog(
            "tenant anchor log length changed before append",
        ));
    }
    finish_append_with_rollback(
        &mut file,
        |f| {
            let _ = f.seek(SeekFrom::End(0)).map_err(io_err)?;
            f.write_all(line_bytes).map_err(io_err)?;
            f.sync_all().map_err(io_err)?;
            tenants_dir.sync()?;
            let updated_meta = f.metadata().map_err(io_err)?;
            Ok(LogFileStamp::from_metadata(&updated_meta))
        },
        |f| {
            f.set_len(prior_len).map_err(io_err)?;
            f.sync_all().map_err(io_err)?;
            tenants_dir.sync()
        },
    )
}

const fn is_monotonic_successor(
    prev_floors: munio_kernel::trust::FloorVector,
    prev_key_epoch: u64,
    next_floors: munio_kernel::trust::FloorVector,
    next_key_epoch: u64,
) -> bool {
    next_floors.trust_floor >= prev_floors.trust_floor
        && next_floors.revocation_epoch >= prev_floors.revocation_epoch
        && next_floors.profile_epoch >= prev_floors.profile_epoch
        && next_floors.recovery_generation >= prev_floors.recovery_generation
        && next_key_epoch >= prev_key_epoch
}

fn enforce_and_record_high_water(
    store: &dyn TenantHighWaterStore,
    tenant_id: &TenantId,
    entries: &[SignedCheckpointEntry],
) -> Result<(), TrustAnchorError> {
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
            }
            store.record(
                tenant_id,
                TenantHighWater {
                    sequence: last.record.sequence,
                    checkpoint_digest: last.checkpoint_digest,
                },
            )
        }
        (None, Some(last)) => store.record(
            tenant_id,
            TenantHighWater {
                sequence: last.record.sequence,
                checkpoint_digest: last.checkpoint_digest,
            },
        ),
        (None, None) => Ok(()),
    }
}

/// Structurally inspect a tenant's persisted anchor log read-only using an explicit byte ceiling
/// and lock acquisition timeout, without ever creating `.munio-anchor.lock`.
///
/// # Errors
///
/// Returns [`TrustAnchorError`] if the platform is unsupported, `max_log_bytes` is `0` or
/// `u64::MAX`, the anchor directory is invalid or locked, or any log entry fails structural or
/// hash-chain verification.
pub fn inspect_tenant_log_with_timeout(
    root: &Path,
    tenant_id: &TenantId,
    max_log_bytes: u64,
    timeout: Duration,
) -> Result<TenantLogSummary, TrustAnchorError> {
    ensure_supported_platform()?;
    validate_max_log_bytes(max_log_bytes)?;
    let (root_dir, tenants_dir) = verify_existing_anchor_dir(root)?;
    let _lock = acquire_shared_lock_handle(&root_dir, timeout)?;
    verify_anchor_handles(&root_dir, &tenants_dir)?;
    let max_entries = standalone_max_entries_for_budget(max_log_bytes);
    let (parsed, stamp) =
        read_and_validate_tenant_log(&tenants_dir, tenant_id, max_log_bytes, max_entries)?;
    let entry_count = parsed.entries.len();
    let first_retained_sequence = parsed.entries.first().map(|entry| entry.record.sequence);
    let latest = parsed.entries.into_iter().last();
    Ok(TenantLogSummary {
        tenant_id: tenant_id.clone(),
        log_present: stamp.is_some(),
        entry_count,
        first_retained_sequence,
        latest,
    })
}

/// Structurally inspect a tenant's persisted anchor log read-only using an explicit byte ceiling.
///
/// This function checks framing, optional rollover linkage, tenant binding, sequence contiguity,
/// monotonic floor progression, and SHA-512 hash-chain continuity. It does **not** verify
/// cryptographic co-signatures; call [`verify_tenant_log_authenticated`] whenever cryptographic
/// authentication is required.
///
/// # Errors
///
/// Returns [`TrustAnchorError`] if the platform is unsupported, `max_log_bytes` is `0` or
/// `u64::MAX`, the anchor directory is invalid or locked, or any log entry fails structural or
/// hash-chain verification.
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
/// authentication of every signature and rollover marker, call [`verify_tenant_log_authenticated`].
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

struct VerifyLogOptions<'a> {
    max_log_bytes: u64,
    high_water_store: Option<&'a dyn TenantHighWaterStore>,
    timeout: Duration,
}

/// Cryptographically verify a tenant's persisted anchor log read-only under `policy`,
/// `trusted_keys`, `verifier`, and optional external `high_water_store` using an explicit lock
/// timeout.
fn verify_tenant_log_authenticated_with_options(
    root: &Path,
    tenant_id: &TenantId,
    policy: &AnchorCryptoPolicy<'_>,
    trusted_keys: &[TrustedComponentKey],
    verifier: &dyn SignatureVerifier,
    options: VerifyLogOptions<'_>,
) -> Result<TenantLogSummary, TrustAnchorError> {
    ensure_supported_platform()?;
    validate_max_log_bytes(options.max_log_bytes)?;
    let (root_dir, tenants_dir) = verify_existing_anchor_dir(root)?;
    let _lock = acquire_shared_lock_handle(&root_dir, options.timeout)?;
    verify_anchor_handles(&root_dir, &tenants_dir)?;
    let anchor_verifier = AnchorVerifier::new(*policy, trusted_keys, verifier);
    anchor_verifier.ensure_key_separation()?;
    let max_entries = standalone_max_entries_for_budget(options.max_log_bytes);
    let (parsed, stamp) =
        read_and_validate_tenant_log(&tenants_dir, tenant_id, options.max_log_bytes, max_entries)?;
    if let Some(marker) = &parsed.rollover {
        anchor_verifier.verify_rollover_marker(marker, tenant_id)?;
    }
    for entry in &parsed.entries {
        anchor_verifier.verify_checkpoint_entry(entry)?;
    }
    if let Some(hwm_store) = options.high_water_store {
        enforce_and_record_high_water(hwm_store, tenant_id, &parsed.entries)?;
    }
    let entry_count = parsed.entries.len();
    let first_retained_sequence = parsed.entries.first().map(|entry| entry.record.sequence);
    let latest = parsed.entries.into_iter().last();
    Ok(TenantLogSummary {
        tenant_id: tenant_id.clone(),
        log_present: stamp.is_some(),
        entry_count,
        first_retained_sequence,
        latest,
    })
}

/// Cryptographically verify a tenant's persisted anchor log read-only under `policy`,
/// `trusted_keys`, and `verifier`, optionally enforcing monotonic high-water rollback defense
/// against an external [`TenantHighWaterStore`].
///
/// When `high_water_store` is `Some(store)`, any silent whole-file anchor log truncation,
/// deletion, snapshot rollback, or same-sequence digest equivocation relative to `store` fails
/// closed (`SequenceRegression` or `Conflict`).
///
/// # Errors
///
/// Returns [`TrustAnchorError`] on unsupported platform, invalid limits, corrupt directory/log,
/// lock contention, key-separation violation, policy rejection, high-water regression/conflict,
/// or any invalid co-signature.
pub fn verify_tenant_log_authenticated_with_high_water(
    root: &Path,
    tenant_id: &TenantId,
    policy: &AnchorCryptoPolicy<'_>,
    trusted_keys: &[TrustedComponentKey],
    verifier: &dyn SignatureVerifier,
    max_log_bytes: u64,
    high_water_store: Option<&dyn TenantHighWaterStore>,
) -> Result<TenantLogSummary, TrustAnchorError> {
    verify_tenant_log_authenticated_with_options(
        root,
        tenant_id,
        policy,
        trusted_keys,
        verifier,
        VerifyLogOptions {
            max_log_bytes,
            high_water_store,
            timeout: DEFAULT_LOCK_TIMEOUT,
        },
    )
}

/// Cryptographically verify a single snapshot of a tenant's persisted anchor log read-only under
/// `policy`, `trusted_keys`, and `verifier`.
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
/// lock contention, key-separation violation, policy rejection, or any invalid co-signature.
pub fn verify_tenant_log_authenticated(
    root: &Path,
    tenant_id: &TenantId,
    policy: &AnchorCryptoPolicy<'_>,
    trusted_keys: &[TrustedComponentKey],
    verifier: &dyn SignatureVerifier,
    max_log_bytes: u64,
) -> Result<TenantLogSummary, TrustAnchorError> {
    verify_tenant_log_authenticated_with_high_water(
        root,
        tenant_id,
        policy,
        trusted_keys,
        verifier,
        max_log_bytes,
        None,
    )
}

/// File-backed independent freshness-anchor authority implementing descriptor-anchored O(1)
/// compare-and-advance checkpoint logging, cryptographic cold-load tail authentication, monotonic
/// high-water enforcement, single-handle torn-tail recovery, signed rollover compaction,
/// idempotent retry, nonce-bound fresh head signing, and replay chain reads.
pub struct FileAnchorAuthority<S: SignatureSigner> {
    root: PathBuf,
    root_dir: TrustedDirHandle,
    tenants_dir: TrustedDirHandle,
    config: AnchorAuthorityConfig,
    tail_authenticator: AnchorTailAuthenticator,
    high_water_store: Arc<dyn TenantHighWaterStore>,
    signer: S,
    tail_cache: BTreeMap<TenantId, CachedTenantTail>,
}

impl<S: SignatureSigner> FileAnchorAuthority<S> {
    /// Open or initialize an isolated freshness-anchor authority at `root`.
    ///
    /// Validates `config.signing_keys` against `config.suite`, requires a matching
    /// [`AnchorTailAuthenticator`], enforces mandatory separation from
    /// `config.excluded_governance_key_ids` (unless `allow_empty_governance_keys` is explicitly
    /// acknowledged), initializes or verifies the isolated anchor directory marker with owner-only
    /// permissions (`0o700`/`0o600`) and descriptor-pinned handles, and refuses overlapping
    /// local-store directories.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if the platform is unsupported, configuration bounds or lock
    /// timeout are invalid, signing keys or `tail_authenticator` do not match `suite`, governance
    /// key separation is unconfigured or violated, or directory initialization fails.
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
        if tail_authenticator.trusted_keys.len() != config.signing_keys.len()
            || !tail_authenticator
                .trusted_keys
                .iter()
                .zip(config.signing_keys.iter())
                .all(|(tk, sk)| {
                    tk.algorithm == sk.algorithm
                        && tk.key_id == sk.key_id
                        && !tk.public_key.is_empty()
                })
        {
            return Err(TrustAnchorError::InvalidInput(
                "tail_authenticator trusted_keys must match signing_keys in exact order",
            ));
        }
        if config.excluded_governance_key_ids.is_empty() && !config.allow_empty_governance_keys {
            return Err(TrustAnchorError::InvalidInput(
                "excluded_governance_key_ids must be non-empty unless allow_empty_governance_keys is explicitly acknowledged",
            ));
        }
        if config
            .excluded_governance_key_ids
            .iter()
            .any(String::is_empty)
        {
            return Err(TrustAnchorError::InvalidInput(
                "excluded_governance_key_ids must not contain empty key IDs",
            ));
        }
        if config.signing_keys.iter().any(|k| {
            config
                .excluded_governance_key_ids
                .iter()
                .any(|gov_id| gov_id == &k.key_id)
        }) {
            return Err(TrustAnchorError::InvalidInput(
                "anchor signing keys must be separate from governance trust-root keys",
            ));
        }
        let root = root.into();
        let (_lock, root_dir, tenants_dir) =
            initialize_anchor_dir_locked_handles(&root, config.lock_timeout)?;
        Ok(Self {
            root,
            root_dir,
            tenants_dir,
            config,
            tail_authenticator,
            high_water_store,
            signer,
            tail_cache: BTreeMap::new(),
        })
    }

    /// Return the isolated anchor directory root path.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Return the configured co-signature suite.
    #[must_use]
    pub const fn suite(&self) -> SignatureSuite {
        self.config.suite
    }

    fn tail_verifier(&self) -> AnchorVerifier<'_> {
        let auth = &self.tail_authenticator;
        let policy = AnchorCryptoPolicy {
            profile: auth.profile,
            suite: self.config.suite,
            profile_epoch: auth.profile_epoch,
            governance_keys: &[],
            allow_empty_governance_keys: true,
            selection: auth.profile_selection.as_ref(),
            exception: auth.profile_exception.as_ref(),
            expected_trust_root: auth.expected_trust_root.as_ref(),
            observed_assurance_label: None,
        };
        AnchorVerifier::new(policy, &auth.trusted_keys, auth.verifier.as_ref())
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
            verifier.verify_rollover_marker(marker, tenant_id)?;
        }
        if let Some(last) = parsed.entries.last() {
            verifier.verify_checkpoint_entry(last)?;
        }
        Ok(())
    }

    fn check_and_record_high_water(
        &self,
        tenant_id: &TenantId,
        entries: &[SignedCheckpointEntry],
    ) -> Result<(), TrustAnchorError> {
        enforce_and_record_high_water(self.high_water_store.as_ref(), tenant_id, entries)
    }

    fn load_authenticated_tenant_log(
        &self,
        tenant_id: &TenantId,
    ) -> Result<(ParsedTenantLog, Option<LogFileStamp>), TrustAnchorError> {
        let (parsed, stamp) = read_and_validate_tenant_log(
            &self.tenants_dir,
            tenant_id,
            self.config.max_log_bytes,
            self.config.max_entries_per_tenant,
        )?;
        self.authenticate_parsed_log(tenant_id, &parsed)?;
        self.check_and_record_high_water(tenant_id, &parsed.entries)?;
        Ok((parsed, stamp))
    }

    fn sign_ack(
        &self,
        record: &AnchoredFloorRecord,
        checkpoint_digest: Sha512Digest,
    ) -> Result<SignedAnchorAck, TrustAnchorError> {
        let coordinate = record.coordinate();
        let subject = encode_ack_subject(&coordinate, &checkpoint_digest)?;
        let envelope = sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            self.config.suite,
            &subject,
            &self.config.signing_keys,
            &self.signer,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)?;
        Ok(SignedAnchorAck {
            coordinate,
            checkpoint_digest,
            envelope,
        })
    }

    fn check_cached_tail_for_append(
        &mut self,
        tenant_id: &TenantId,
        candidate_sequence: u64,
        log_name: &str,
    ) -> Result<Option<(usize, u64, SignedCheckpointEntry)>, TrustAnchorError> {
        // Always enforce mode/owner/symlink checks on an existing log file even on cache hits.
        let stat = self.tenants_dir.stat_child(log_name)?;
        if let Err(err) = validate_optional_child_stat(stat, false) {
            self.tail_cache.remove(tenant_id);
            return Err(err);
        }
        let Some(cached) = self.tail_cache.get(tenant_id).cloned() else {
            return Ok(None);
        };
        let Some(stat) = stat else {
            self.tail_cache.remove(tenant_id);
            return Ok(None);
        };
        if candidate_sequence <= cached.latest.record.sequence {
            return Ok(None);
        }
        // Invalidate warm cache if external high-water store diverged.
        if let Some(hwm) = self.high_water_store.load(tenant_id)?
            && (hwm.sequence != cached.latest.record.sequence
                || hwm.checkpoint_digest != cached.latest.checkpoint_digest)
        {
            self.tail_cache.remove(tenant_id);
            return Ok(None);
        }
        if LogFileStamp::from_child_stat(&stat) == cached.stamp {
            Ok(Some((cached.entry_count, cached.stamp.len, cached.latest)))
        } else {
            self.tail_cache.remove(tenant_id);
            Ok(None)
        }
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
        if record.sequence == 0 {
            return Err(TrustAnchorError::InvalidInput(
                "checkpoint sequence must be >= 1",
            ));
        }
        if record.sequence == u64::MAX {
            return Err(TrustAnchorError::EpochExhausted);
        }

        let _lock = acquire_exclusive_lock_handle(&self.root_dir, self.config.lock_timeout)?;
        verify_anchor_handles(&self.root_dir, &self.tenants_dir)?;
        let checkpoint_digest = record.checkpoint_digest()?;
        let log_name = tenant_log_filename(&record.tenant_id);

        let (entry_count, prior_len, latest_entry) = if let Some((count, len, latest)) =
            self.check_cached_tail_for_append(&record.tenant_id, record.sequence, &log_name)?
        {
            (count, len, Some(latest))
        } else {
            let (parsed, stamp) = self.load_authenticated_tenant_log(&record.tenant_id)?;
            let prior_len = stamp.map_or(0, |s| s.len);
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
                    self.tail_verifier().verify_checkpoint_entry(existing)?;
                    if existing.record == record {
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
            (count, prior_len, latest)
        };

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

        let subject = encode_checkpoint_subject(&record)?;
        let envelope = sign_cosignature_envelope(
            SignatureDomain::FreshnessAnchor,
            self.config.suite,
            &subject,
            &self.config.signing_keys,
            &self.signer,
        )
        .map_err(|_| TrustAnchorError::SigningFailed)?;

        let new_entry = SignedCheckpointEntry {
            record: record.clone(),
            checkpoint_digest,
            envelope,
        };
        let mut line = encode_log_entry_line(&new_entry)?;
        line.push('\n');

        let append_len = u64::try_from(line.len()).unwrap_or(u64::MAX);
        let new_total_len = prior_len.saturating_add(append_len);
        if new_total_len > self.config.max_log_bytes {
            return Err(TrustAnchorError::CapacityExceeded(
                "serialized tenant anchor log exceeds max_log_bytes",
            ));
        }

        let new_stamp =
            append_line_durable(&self.tenants_dir, &log_name, prior_len, line.as_bytes())?;
        self.high_water_store.record(
            &record.tenant_id,
            TenantHighWater {
                sequence: record.sequence,
                checkpoint_digest,
            },
        )?;
        self.tail_cache.insert(
            record.tenant_id.clone(),
            CachedTenantTail {
                stamp: new_stamp,
                entry_count: entry_count + 1,
                latest: new_entry,
            },
        );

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
        let _lock = acquire_exclusive_lock_handle(&self.root_dir, self.config.lock_timeout)?;
        verify_anchor_handles(&self.root_dir, &self.tenants_dir)?;
        self.tail_cache.remove(tenant_id);
        let _ = self.root_dir.sweep_abandoned_temp_files()?;
        let _ = self.tenants_dir.sweep_abandoned_temp_files()?;

        let log_name = tenant_log_filename(tenant_id);
        let Some((mut file, open_stat)) = self.tenants_dir.open_file_rw_existing(&log_name)? else {
            self.check_and_record_high_water(tenant_id, &[])?;
            return Ok(false);
        };
        if open_stat.size > self.config.max_log_bytes {
            return Err(TrustAnchorError::CapacityExceeded(
                "persisted tenant anchor log exceeds max_log_bytes",
            ));
        }
        let raw = read_file_bounded(
            &mut file,
            self.config.max_log_bytes,
            TrustAnchorError::CapacityExceeded("persisted tenant anchor log exceeds max_log_bytes"),
        )?;

        if raw.is_empty() {
            self.check_and_record_high_water(tenant_id, &[])?;
            return Ok(false);
        }
        if raw.ends_with(b"\n") {
            let parsed = parse_and_validate_tenant_log_bytes(
                tenant_id,
                &raw,
                self.config.max_entries_per_tenant,
            )?;
            self.authenticate_parsed_log(tenant_id, &parsed)?;
            self.check_and_record_high_water(tenant_id, &parsed.entries)?;
            return Ok(false);
        }
        let prefix_len = raw
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |idx| idx + 1);
        let parsed = parse_and_validate_tenant_log_bytes(
            tenant_id,
            &raw[..prefix_len],
            self.config.max_entries_per_tenant,
        )?;
        self.authenticate_parsed_log(tenant_id, &parsed)?;
        self.check_and_record_high_water(tenant_id, &parsed.entries)?;

        // Re-verify the exact same descriptor identity and byte length before truncating.
        let current_stat = self
            .tenants_dir
            .verify_opened_file_matches_child(&log_name, &file)?;
        let expected_len = u64::try_from(raw.len()).unwrap_or(u64::MAX);
        if !torn_tail_file_unchanged(&open_stat, &current_stat, expected_len) {
            return Err(TrustAnchorError::CorruptLog(
                "tenant anchor log changed during torn-tail recovery",
            ));
        }
        file.set_len(u64::try_from(prefix_len).unwrap_or(0))
            .map_err(io_err)?;
        file.sync_all().map_err(io_err)?;
        self.tenants_dir.sync()?;
        Ok(true)
    }

    /// Compact a tenant's persisted anchor log to the most recent `retain_entries` checkpoints
    /// while prepending a co-signed [`SignedRolloverMarker`] binding the retired checkpoint head
    /// to the first retained checkpoint.
    ///
    /// Returns the number of retired entries removed (`0` if the log already has
    /// `<= retain_entries` entries).
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if `retain_entries == 0`, the log is corrupt, unauthenticated,
    /// regressed, or locked, signing fails, the compacted log exceeds `max_log_bytes`, or atomic
    /// replacement fails.
    pub fn compact_tenant_log(
        &mut self,
        tenant_id: &TenantId,
        retain_entries: usize,
    ) -> Result<usize, TrustAnchorError> {
        if retain_entries == 0 {
            return Err(TrustAnchorError::InvalidInput(
                "retain_entries must be >= 1",
            ));
        }
        let _lock = acquire_exclusive_lock_handle(&self.root_dir, self.config.lock_timeout)?;
        verify_anchor_handles(&self.root_dir, &self.tenants_dir)?;
        self.tail_cache.remove(tenant_id);
        let (parsed, _) = self.load_authenticated_tenant_log(tenant_id)?;
        if parsed.entries.len() <= retain_entries {
            return Ok(0);
        }
        let drop_count = parsed.entries.len() - retain_entries;
        let retired_head = &parsed.entries[drop_count - 1];
        let first_retained = &parsed.entries[drop_count];
        let verifier = self.tail_verifier();
        verifier.verify_checkpoint_entry(retired_head)?;
        verifier.verify_checkpoint_entry(first_retained)?;

        let payload = RolloverMarkerPayload {
            tenant_id: tenant_id.clone(),
            first_retained_sequence: first_retained.record.sequence,
            retired_head_digest: retired_head.checkpoint_digest,
            retired_head_floors: retired_head.record.floors,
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

        let mut serialized = encode_rollover_line(&marker)?;
        serialized.push('\n');
        for entry in &parsed.entries[drop_count..] {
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
        Ok(drop_count)
    }

    /// Return a co-signed, challenge-nonce-bound fresh head for `tenant_id`.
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
        let _lock = acquire_shared_lock_handle(&self.root_dir, self.config.lock_timeout)?;
        verify_anchor_handles(&self.root_dir, &self.tenants_dir)?;
        let (parsed, _) = self.load_authenticated_tenant_log(tenant_id)?;
        let payload = match parsed.entries.last() {
            None => AnchorHeadPayload::Empty {
                tenant_id: tenant_id.clone(),
                nonce,
            },
            Some(last) => AnchorHeadPayload::Anchored {
                tenant_id: tenant_id.clone(),
                nonce,
                latest_sequence: last.record.sequence,
                latest_checkpoint_digest: last.checkpoint_digest,
                latest_floors: last.record.floors,
                latest_state_digest: last.record.state_digest,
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
        Ok(SignedFreshHead { payload, envelope })
    }

    /// Look up a persisted checkpoint entry by its canonical `checkpoint_digest` within `tenant_id`.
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
        let _lock = acquire_shared_lock_handle(&self.root_dir, self.config.lock_timeout)?;
        verify_anchor_handles(&self.root_dir, &self.tenants_dir)?;
        let (parsed, _) = self.load_authenticated_tenant_log(tenant_id)?;
        let found = parsed
            .entries
            .into_iter()
            .find(|entry| entry.checkpoint_digest == *checkpoint_digest);
        if let Some(ref entry) = found {
            self.tail_verifier().verify_checkpoint_entry(entry)?;
        }
        Ok(found)
    }

    /// Read the contiguous slice of persisted checkpoints starting at `from_sequence_inclusive`,
    /// cryptographically verifying every returned entry's co-signature envelope under the
    /// authority's configured tail authenticator before returning.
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
        if from_sequence_inclusive == 0 {
            return Err(TrustAnchorError::InvalidInput(
                "replay start sequence must be >= 1",
            ));
        }
        let _lock = acquire_shared_lock_handle(&self.root_dir, self.config.lock_timeout)?;
        verify_anchor_handles(&self.root_dir, &self.tenants_dir)?;
        let (parsed, _) = self.load_authenticated_tenant_log(tenant_id)?;
        if let Some(marker) = &parsed.rollover
            && from_sequence_inclusive < marker.payload.first_retained_sequence
        {
            return Err(TrustAnchorError::HistoryCompacted {
                earliest_retained: marker.payload.first_retained_sequence,
                requested: from_sequence_inclusive,
            });
        }
        let verifier = self.tail_verifier();
        let mut replay = Vec::new();
        for entry in parsed
            .entries
            .into_iter()
            .filter(|entry| entry.record.sequence >= from_sequence_inclusive)
        {
            verifier.verify_checkpoint_entry(&entry)?;
            replay.push(entry);
        }
        Ok(replay)
    }

    /// Verify every persisted checkpoint's hash chain, optional rollover marker, and co-signature
    /// envelope for `tenant_id` under both the authority's own tail authenticator and the
    /// caller-supplied `policy`, `trusted_keys`, and `verifier`, returning the latest verified
    /// entry.
    ///
    /// Authenticating under the authority's own keys before consulting or updating the authority's
    /// high-water store ensures untrusted caller keys can never poison high-water state.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on policy mismatch, key-separation violation, corrupt framing,
    /// broken hash chain, high-water regression, or signature failure.
    pub fn verify_chain(
        &self,
        tenant_id: &TenantId,
        policy: &AnchorCryptoPolicy<'_>,
        trusted_keys: &[TrustedComponentKey],
        verifier: &dyn SignatureVerifier,
    ) -> Result<Option<SignedCheckpointEntry>, TrustAnchorError> {
        if policy.suite != self.config.suite {
            return Err(TrustAnchorError::VerificationFailed(
                "anchor crypto policy suite does not match authority suite",
            ));
        }
        let _lock = acquire_shared_lock_handle(&self.root_dir, self.config.lock_timeout)?;
        verify_anchor_handles(&self.root_dir, &self.tenants_dir)?;
        let anchor_verifier = AnchorVerifier::new(*policy, trusted_keys, verifier);
        anchor_verifier.ensure_key_separation()?;
        let (parsed, _) = read_and_validate_tenant_log(
            &self.tenants_dir,
            tenant_id,
            self.config.max_log_bytes,
            self.config.max_entries_per_tenant,
        )?;
        self.authenticate_parsed_log(tenant_id, &parsed)?;
        if let Some(marker) = &parsed.rollover {
            anchor_verifier.verify_rollover_marker(marker, tenant_id)?;
        }
        for entry in &parsed.entries {
            anchor_verifier.verify_checkpoint_entry(entry)?;
        }
        self.check_and_record_high_water(tenant_id, &parsed.entries)?;
        Ok(parsed.entries.into_iter().last())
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
    impl TempDir {
        pub(crate) fn new(prefix: &str) -> Result<Self, TrustAnchorError> {
            let base = std::env::var_os("MUNIO_TEST_TMPDIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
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

fn torn_tail_file_unchanged(
    open_stat: &ChildStat,
    current_stat: &ChildStat,
    expected_len: u64,
) -> bool {
    same_unix_file_identity(
        open_stat.dev,
        current_stat.dev,
        open_stat.ino,
        current_stat.ino,
    ) && current_stat.size == expected_len
}

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;

    #[cfg(unix)]
    use munio_kernel::trust::FloorVector;

    use super::test_util::DeterministicAnchorCrypto;
    #[cfg(unix)]
    use super::test_util::TempDir;
    use super::*;
    #[cfg(unix)]
    use crate::fs_guard::{configure_restricted_rw_create, create_restricted_dir};

    fn tenant_a() -> Result<TenantId, TrustAnchorError> {
        TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")
            .map_err(|_| TrustAnchorError::InvalidInput("tenant a"))
    }

    fn tenant_b() -> Result<TenantId, TrustAnchorError> {
        TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ac")
            .map_err(|_| TrustAnchorError::InvalidInput("tenant b"))
    }

    #[cfg(unix)]
    fn make_record(
        tenant_id: TenantId,
        sequence: u64,
        floor: u64,
        state_byte: u8,
        prev_checkpoint_digest: Sha512Digest,
    ) -> AnchoredFloorRecord {
        AnchoredFloorRecord {
            tenant_id,
            trust_root_id: 1,
            role_id: 1,
            sequence,
            floors: FloorVector {
                trust_floor: floor,
                revocation_epoch: floor,
                profile_epoch: floor,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([state_byte; 64]),
            prev_checkpoint_digest,
        }
    }

    fn distinct_gov_keys(suite: SignatureSuite, tag: &str) -> Vec<TrustedComponentKey> {
        DeterministicAnchorCrypto::keypair_for_suite(suite, tag).1
    }

    fn gov_ids(keys: &[TrustedComponentKey]) -> Vec<String> {
        keys.iter().map(|k| k.key_id.clone()).collect()
    }

    fn default_tail_auth(pk: Vec<TrustedComponentKey>) -> AnchorTailAuthenticator {
        AnchorTailAuthenticator::hybrid_genesis(pk, Arc::new(DeterministicAnchorCrypto))
    }

    fn base_cfg(
        suite: SignatureSuite,
        sk: Vec<SigningComponentKey>,
        pk: Vec<TrustedComponentKey>,
        gov: &[TrustedComponentKey],
    ) -> AnchorAuthorityConfig {
        AnchorAuthorityConfig::new(suite, sk)
            .with_excluded_governance_key_ids(gov_ids(gov))
            .with_tail_authenticator(default_tail_auth(pk))
            .with_ephemeral_in_memory_high_water_store()
    }

    #[cfg(unix)]
    fn write_restricted_file(path: &Path, bytes: &[u8]) -> Result<(), TrustAnchorError> {
        let mut opts = OpenOptions::new();
        configure_restricted_rw_create(&mut opts).map_err(io_err)?;
        opts.truncate(true);
        let mut file = opts.open(path).map_err(io_err)?;
        file.write_all(bytes).map_err(io_err)?;
        file.sync_all().map_err(io_err)
    }

    #[cfg(not(unix))]
    #[test]
    fn non_unix_anchor_entrypoints_fail_closed_with_unsupported_platform()
    -> Result<(), TrustAnchorError> {
        let root = std::env::temp_dir().join("munio-non-unix-anchor");
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "non-unix-gov");
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "non-unix");
        let t = tenant_a()?;
        let policy = AnchorCryptoPolicy::default_hybrid_genesis().with_governance_keys(&gov);

        assert!(matches!(
            initialize_anchor_dir(&root),
            Err(TrustAnchorError::UnsupportedPlatform(_))
        ));
        assert!(matches!(
            lock_anchor_dir_shared(&root),
            Err(TrustAnchorError::UnsupportedPlatform(_))
        ));
        assert!(matches!(
            inspect_tenant_log(&root, &t),
            Err(TrustAnchorError::UnsupportedPlatform(_))
        ));
        assert!(matches!(
            verify_tenant_log_authenticated(
                &root,
                &t,
                &policy,
                &pk,
                &DeterministicAnchorCrypto,
                DEFAULT_MAX_LOG_BYTES,
            ),
            Err(TrustAnchorError::UnsupportedPlatform(_))
        ));
        assert!(matches!(
            FileAnchorAuthority::open(
                &root,
                base_cfg(suite, sk, pk, &gov),
                DeterministicAnchorCrypto
            ),
            Err(TrustAnchorError::UnsupportedPlatform(_))
        ));
        let _ = (tenant_b()?, OpenOptions::new());
        Ok(())
    }

    #[test]
    fn in_memory_high_water_store_and_append_rollback_helpers_enforce_invariants()
    -> Result<(), TrustAnchorError> {
        let store = InMemoryHighWaterStore::new();
        let t = tenant_a()?;
        let d1 = Sha512Digest::from_bytes([0x11; 64]);
        let d2 = Sha512Digest::from_bytes([0x22; 64]);
        let d2_alt = Sha512Digest::from_bytes([0x33; 64]);

        assert_eq!(store.load(&t)?, None);
        assert!(matches!(
            store.record(
                &t,
                TenantHighWater {
                    sequence: 0,
                    checkpoint_digest: d1,
                }
            ),
            Err(TrustAnchorError::InvalidInput(_))
        ));
        store.record(
            &t,
            TenantHighWater {
                sequence: 1,
                checkpoint_digest: d1,
            },
        )?;
        assert_eq!(
            store.load(&t)?,
            Some(TenantHighWater {
                sequence: 1,
                checkpoint_digest: d1,
            })
        );
        // Idempotent same-sequence same-digest succeeds.
        store.record(
            &t,
            TenantHighWater {
                sequence: 1,
                checkpoint_digest: d1,
            },
        )?;
        // Advance to seq 2 succeeds.
        store.record(
            &t,
            TenantHighWater {
                sequence: 2,
                checkpoint_digest: d2,
            },
        )?;
        // Regression rejected.
        assert_eq!(
            store.record(
                &t,
                TenantHighWater {
                    sequence: 1,
                    checkpoint_digest: d1,
                }
            ),
            Err(TrustAnchorError::SequenceRegression {
                current: 2,
                candidate: 1,
            })
        );
        // Same-sequence equivocation rejected.
        assert_eq!(
            store.record(
                &t,
                TenantHighWater {
                    sequence: 2,
                    checkpoint_digest: d2_alt,
                }
            ),
            Err(TrustAnchorError::Conflict { sequence: 2 })
        );

        // finish_append_with_rollback: success, clean rollback, and failed rollback propagation.
        let dummy_stamp = LogFileStamp {
            #[cfg(unix)]
            dev: 1,
            #[cfg(unix)]
            ino: 2,
            #[cfg(unix)]
            mtime_sec: 3,
            #[cfg(unix)]
            mtime_nsec: 4,
            len: 99,
        };
        let mut dummy_ctx = ();
        assert_eq!(
            finish_append_with_rollback(&mut dummy_ctx, |_| Ok(dummy_stamp), |_| Ok(()))?,
            dummy_stamp
        );
        assert_eq!(
            finish_append_with_rollback(
                &mut dummy_ctx,
                |_| Err(TrustAnchorError::Io(String::from("write failed"))),
                |_| Ok(()),
            ),
            Err(TrustAnchorError::Io(String::from("write failed")))
        );
        assert_eq!(
            finish_append_with_rollback(
                &mut dummy_ctx,
                |_| Err(TrustAnchorError::Io(String::from("write failed"))),
                |_| Err(TrustAnchorError::Io(String::from("truncate failed"))),
            ),
            Err(TrustAnchorError::RollbackFailed {
                primary: String::from("trust-anchor io error: write failed"),
                rollback: String::from("trust-anchor io error: truncate failed"),
            })
        );

        // Validate debug formatting and builder helpers on AnchorTailAuthenticator / config.
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "dbg-gov");
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "dbg");
        let auth_dbg = default_tail_auth(pk).with_profile_epoch(0);
        let cfg = AnchorAuthorityConfig::new(suite, sk)
            .with_excluded_governance_key_ids(gov_ids(&gov))
            .with_tail_authenticator(auth_dbg)
            .with_high_water_store(Arc::new(InMemoryHighWaterStore::new()));
        assert!(format!("{cfg:?}").contains("AnchorAuthorityConfig"));
        assert!(format!("{:?}", cfg.tail_authenticator).contains("AnchorTailAuthenticator"));
        let _ = (tenant_b()?, OpenOptions::new());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn authority_appends_idempotently_and_enforces_monotonic_chain() -> Result<(), TrustAnchorError>
    {
        let dir = TempDir::new("munio-anchor-auth")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "auth1-gov");
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "auth1");
        let mut auth = FileAnchorAuthority::open(
            dir.path().join("anchor"),
            base_cfg(suite, sk, pk.clone(), &gov),
            DeterministicAnchorCrypto,
        )?;
        assert_eq!(auth.suite(), suite);
        assert!(auth.root().ends_with("anchor"));

        let t = tenant_a()?;
        // Absent tenant log reports `log_present == false`.
        let absent_summary = inspect_tenant_log(auth.root(), &t)?;
        assert!(!absent_summary.log_present);
        assert_eq!(absent_summary.entry_count, 0);

        let n1 = AnchorNonce::from_bytes([0x01; 32])?;
        let empty_head = auth.read_fresh_head(&t, n1)?;
        assert!(matches!(
            empty_head.payload,
            AnchorHeadPayload::Empty { .. }
        ));

        let r1 = make_record(t.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
        let d1 = r1.checkpoint_digest()?;
        let ack1 = auth.append_checkpoint(r1.clone())?;
        assert_eq!(ack1.checkpoint_digest, d1);
        assert_eq!(ack1.coordinate.sequence, 1);

        // Idempotent retry at sequence 1 succeeds without duplicating entry.
        let ack1_retry = auth.append_checkpoint(r1.clone())?;
        assert_eq!(ack1_retry.checkpoint_digest, d1);
        assert_eq!(auth.replay_from(&t, 1)?.len(), 1);

        // Conflicting payload at sequence 1 is rejected.
        let r1_conflict = make_record(t.clone(), 1, 1, 0x99, GENESIS_PREV_DIGEST);
        assert_eq!(
            auth.append_checkpoint(r1_conflict),
            Err(TrustAnchorError::Conflict { sequence: 1 })
        );

        // Sequence jump rejected.
        let r3_jump = make_record(t.clone(), 3, 3, 0x33, d1);
        assert_eq!(
            auth.append_checkpoint(r3_jump),
            Err(TrustAnchorError::SequenceJump {
                expected: 2,
                candidate: 3
            })
        );

        // Wrong prev_checkpoint_digest rejected.
        let r2_bad_prev = make_record(t.clone(), 2, 2, 0x22, GENESIS_PREV_DIGEST);
        assert_eq!(
            auth.append_checkpoint(r2_bad_prev),
            Err(TrustAnchorError::ChainBroken { sequence: 2 })
        );

        // Floor vector regression at sequence 2 rejected.
        let r2_regress = make_record(t.clone(), 2, 0, 0x22, d1);
        assert_eq!(
            auth.append_checkpoint(r2_regress),
            Err(TrustAnchorError::SequenceRegression {
                current: 1,
                candidate: 2
            })
        );

        // Valid sequence 2 succeeds and updates fresh head + lookup + replay + verify_chain.
        let r2 = make_record(t.clone(), 2, 2, 0x22, d1);
        let d2 = r2.checkpoint_digest()?;
        let ack2 = auth.append_checkpoint(r2)?;
        assert_eq!(ack2.checkpoint_digest, d2);

        let n2 = AnchorNonce::from_bytes([0x02; 32])?;
        let head2 = auth.read_fresh_head(&t, n2)?;
        match head2.payload {
            AnchorHeadPayload::Anchored {
                latest_sequence,
                latest_checkpoint_digest,
                ..
            } => {
                assert_eq!(latest_sequence, 2);
                assert_eq!(latest_checkpoint_digest, d2);
            }
            AnchorHeadPayload::Empty { .. } => {
                return Err(TrustAnchorError::CorruptLog("expected anchored head"));
            }
        }

        assert!(auth.lookup_by_digest(&t, &d1)?.is_some());
        assert!(auth.lookup_by_digest(&t, &d2)?.is_some());
        assert!(auth.lookup_by_digest(&t, &GENESIS_PREV_DIGEST)?.is_none());
        assert_eq!(auth.replay_from(&t, 1)?.len(), 2);
        assert_eq!(auth.replay_from(&t, 2)?.len(), 1);
        assert!(auth.replay_from(&t, 0).is_err());

        let policy = AnchorCryptoPolicy::default_hybrid_genesis().with_governance_keys(&gov);
        let verified_latest = auth.verify_chain(&t, &policy, &pk, &DeterministicAnchorCrypto)?;
        assert_eq!(verified_latest.map(|e| e.checkpoint_digest), Some(d2));

        // Policy suite mismatch fails closed before reading or accepting persisted checkpoints.
        let wrong_suite_policy = AnchorCryptoPolicy::genesis(
            CryptoProfile::HybridDefenseInDepth,
            SignatureSuite::Mns2Ed25519MlDsa65,
        )
        .with_governance_keys(&gov);
        assert!(matches!(
            auth.verify_chain(&t, &wrong_suite_policy, &pk, &DeterministicAnchorCrypto),
            Err(TrustAnchorError::VerificationFailed(_))
        ));

        // Non-genesis profile epoch without selection witness fails closed during verify_chain.
        let mut non_genesis_policy = policy;
        non_genesis_policy.profile_epoch = 1;
        assert!(matches!(
            auth.verify_chain(&t, &non_genesis_policy, &pk, &DeterministicAnchorCrypto),
            Err(TrustAnchorError::VerificationFailed(_))
        ));

        // Mismatched observed assurance label fails closed during verify_chain.
        let mut bad_label_policy = policy;
        bad_label_policy.observed_assurance_label =
            Some(munio_crypto::registry::AssuranceLabel::ReducedDiversity);
        assert!(matches!(
            auth.verify_chain(&t, &bad_label_policy, &pk, &DeterministicAnchorCrypto),
            Err(TrustAnchorError::VerificationFailed(_))
        ));

        // Read-only inspection validates the same log cleanly and reports `log_present == true`.
        let summary = inspect_tenant_log(auth.root(), &t)?;
        assert!(summary.log_present);
        assert_eq!(summary.entry_count, 2);
        assert_eq!(summary.latest.map(|e| e.checkpoint_digest), Some(d2));

        // Wrong trusted key fails verify_chain.
        let (_, wrong_pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "other");
        assert!(matches!(
            auth.verify_chain(&t, &policy, &wrong_pk, &DeterministicAnchorCrypto),
            Err(TrustAnchorError::VerificationFailed(_))
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn authority_rejects_overlap_with_local_store_bad_config_and_corrupt_logs()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("munio-anchor-neg")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "neg-gov");

        // Overlap with `.munio-store-kind` must fail closed.
        let store_dir = dir.path().join("local-store");
        create_restricted_dir(&store_dir).map_err(io_err)?;
        write_restricted_file(
            &store_dir.join(".munio-store-kind"),
            b"munio-floor-store-v1\n",
        )?;
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "neg1");
        assert!(matches!(
            FileAnchorAuthority::open(
                &store_dir,
                base_cfg(suite, sk, pk, &gov),
                DeterministicAnchorCrypto,
            ),
            Err(TrustAnchorError::CorruptLog(_))
        ));

        // Zero capacity and u64::MAX max_log_bytes rejected.
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "neg2");
        let mut bad_cfg = base_cfg(suite, sk, pk, &gov);
        bad_cfg.max_entries_per_tenant = 0;
        assert!(matches!(
            FileAnchorAuthority::open(dir.path().join("z"), bad_cfg, DeterministicAnchorCrypto),
            Err(TrustAnchorError::InvalidInput(_))
        ));

        let (sk_max, pk_max) = DeterministicAnchorCrypto::keypair_for_suite(suite, "neg-max");
        let mut max_cfg = base_cfg(suite, sk_max, pk_max, &gov);
        max_cfg.max_log_bytes = u64::MAX;
        assert!(matches!(
            FileAnchorAuthority::open(dir.path().join("max"), max_cfg, DeterministicAnchorCrypto),
            Err(TrustAnchorError::InvalidInput(_))
        ));

        // Missing or mismatched tail_authenticator rejected at open().
        let (sk_no_ta, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "no-ta");
        assert!(matches!(
            FileAnchorAuthority::open(
                dir.path().join("no-ta"),
                AnchorAuthorityConfig::new(suite, sk_no_ta)
                    .with_excluded_governance_key_ids(gov_ids(&gov)),
                DeterministicAnchorCrypto,
            ),
            Err(TrustAnchorError::InvalidInput(_))
        ));
        let (sk_bad_ta, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "bad-ta");
        let (_, other_pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "other-ta");
        assert!(matches!(
            FileAnchorAuthority::open(
                dir.path().join("bad-ta"),
                base_cfg(suite, sk_bad_ta, other_pk, &gov),
                DeterministicAnchorCrypto,
            ),
            Err(TrustAnchorError::InvalidInput(_))
        ));

        // Wrong signing keys order rejected.
        let (mut sk_rev, pk_rev) = DeterministicAnchorCrypto::keypair_for_suite(suite, "neg3");
        sk_rev.reverse();
        assert!(matches!(
            FileAnchorAuthority::open(
                dir.path().join("rev"),
                base_cfg(suite, sk_rev, pk_rev, &gov),
                DeterministicAnchorCrypto,
            ),
            Err(TrustAnchorError::InvalidInput(_))
        ));

        // Capacity enforcement and genesis/sequence bounds.
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cap");
        let mut cap_cfg = base_cfg(suite, sk, pk, &gov);
        cap_cfg.max_entries_per_tenant = 1;
        let anchor_dir = dir.path().join("cap-anchor");
        let mut auth = FileAnchorAuthority::open(&anchor_dir, cap_cfg, DeterministicAnchorCrypto)?;
        let t = tenant_a()?;

        assert!(matches!(
            auth.append_checkpoint(make_record(t.clone(), 0, 1, 1, GENESIS_PREV_DIGEST)),
            Err(TrustAnchorError::InvalidInput(_))
        ));
        assert_eq!(
            auth.append_checkpoint(make_record(t.clone(), u64::MAX, 1, 1, GENESIS_PREV_DIGEST)),
            Err(TrustAnchorError::EpochExhausted)
        );
        assert_eq!(
            auth.append_checkpoint(make_record(t.clone(), 2, 1, 1, GENESIS_PREV_DIGEST)),
            Err(TrustAnchorError::SequenceJump {
                expected: 1,
                candidate: 2
            })
        );
        assert_eq!(
            auth.append_checkpoint(make_record(
                t.clone(),
                1,
                1,
                1,
                Sha512Digest::from_bytes([0xee; 64])
            )),
            Err(TrustAnchorError::ChainBroken { sequence: 1 })
        );

        let r1 = make_record(t.clone(), 1, 1, 1, GENESIS_PREV_DIGEST);
        let d1 = r1.checkpoint_digest()?;
        let _ = auth.append_checkpoint(r1)?;
        assert!(matches!(
            auth.append_checkpoint(make_record(t.clone(), 2, 2, 2, d1)),
            Err(TrustAnchorError::CapacityExceeded(_))
        ));

        // Cross-tenant file swap fails closed with TenantMismatch.
        let tb = tenant_b()?;
        let src_bytes = fs::read(tenant_log_path(&anchor_dir, &t)).map_err(io_err)?;
        write_restricted_file(&tenant_log_path(&anchor_dir, &tb), &src_bytes)?;
        assert_eq!(
            inspect_tenant_log(&anchor_dir, &tb),
            Err(TrustAnchorError::TenantMismatch)
        );

        // Truncated tail fails closed with CorruptLog.
        write_restricted_file(
            &tenant_log_path(&anchor_dir, &tb),
            b"munio-anchor-log-v1|torn",
        )?;
        assert!(matches!(
            inspect_tenant_log(&anchor_dir, &tb),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        Ok(())
    }

    #[cfg(unix)]
    struct FailingSigner;

    #[cfg(unix)]
    impl SignatureSigner for FailingSigner {
        fn sign_component(
            &self,
            _algorithm: &str,
            _secret_key: &[u8],
            _message: &[u8],
            _context: Option<&[u8]>,
        ) -> Result<Vec<u8>, munio_custody::sign::CustodySignError> {
            Err(munio_custody::sign::CustodySignError::Integrity)
        }
    }

    #[cfg(unix)]
    #[test]
    fn authority_enforces_dir_validation_locks_byte_limits_and_chain_integrity()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("munio-anchor-hardening")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let t = tenant_a()?;

        // verify_existing_anchor_dir error paths.
        let missing = dir.path().join("does-not-exist");
        assert!(matches!(
            inspect_tenant_log(&missing, &t),
            Err(TrustAnchorError::CorruptLog(_))
        ));

        let no_marker = dir.path().join("no-marker");
        create_restricted_dir(&no_marker).map_err(io_err)?;
        assert!(matches!(
            inspect_tenant_log(&no_marker, &t),
            Err(TrustAnchorError::CorruptLog(_))
        ));

        let bad_marker = dir.path().join("bad-marker");
        create_restricted_dir(&bad_marker).map_err(io_err)?;
        write_restricted_file(&bad_marker.join(ANCHOR_KIND_FILE), b"wrong-kind\n")?;
        assert!(matches!(
            inspect_tenant_log(&bad_marker, &t),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        assert!(matches!(
            initialize_anchor_dir(&bad_marker),
            Err(TrustAnchorError::CorruptLog(_))
        ));

        // Oversized `.munio-anchor-kind` fails closed via bounded read without unbounded allocation.
        let big_marker = dir.path().join("big-marker");
        create_restricted_dir(&big_marker).map_err(io_err)?;
        write_restricted_file(&big_marker.join(ANCHOR_KIND_FILE), &vec![b'x'; 2048])?;
        assert!(matches!(
            inspect_tenant_log(&big_marker, &t),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        assert!(matches!(
            initialize_anchor_dir(&big_marker),
            Err(TrustAnchorError::CorruptLog(_))
        ));

        // Local-store overlap rejected by both initialize and inspect.
        let overlap = dir.path().join("overlap");
        create_restricted_dir(&overlap).map_err(io_err)?;
        write_restricted_file(&overlap.join(".munio-store-kind"), b"local\n")?;
        assert!(matches!(
            initialize_anchor_dir(&overlap),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        assert!(matches!(
            inspect_tenant_log(&overlap, &t),
            Err(TrustAnchorError::CorruptLog(_))
        ));

        // File where directory expected & directory where regular file expected.
        let file_as_dir = dir.path().join("regular-file");
        write_restricted_file(&file_as_dir, b"x")?;
        assert!(matches!(
            initialize_anchor_dir(&file_as_dir),
            Err(TrustAnchorError::CorruptLog(_))
        ));

        let dir_as_kind = dir.path().join("dir-as-kind");
        create_restricted_dir(&dir_as_kind).map_err(io_err)?;
        create_restricted_dir(&dir_as_kind.join(ANCHOR_KIND_FILE)).map_err(io_err)?;
        assert!(matches!(
            initialize_anchor_dir(&dir_as_kind),
            Err(TrustAnchorError::CorruptLog(_))
        ));

        let target_dir = dir.path().join("real-target");
        create_restricted_dir(&target_dir).map_err(io_err)?;
        let sym = dir.path().join("sym-anchor");
        std::os::unix::fs::symlink(&target_dir, &sym).map_err(io_err)?;
        assert!(matches!(
            initialize_anchor_dir(&sym),
            Err(TrustAnchorError::CorruptLog(_))
        ));

        // Open valid authority, re-initialize idempotently, and test bounded lock contention.
        let anchor_root = dir.path().join("valid-anchor");
        let gov = distinct_gov_keys(suite, "hard1-gov");
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hard1");
        let short_timeout = Duration::from_millis(25);
        let mut auth = FileAnchorAuthority::open(
            &anchor_root,
            base_cfg(suite, sk, pk.clone(), &gov).with_lock_timeout(short_timeout),
            DeterministicAnchorCrypto,
        )?;
        initialize_anchor_dir(&anchor_root)?;

        // Hold exclusive lock -> append, read_fresh_head, lookup, replay, verify_chain, inspect,
        // and a second initialize_anchor_dir_locked_with_timeout fail closed with LockContention
        // WITHOUT unlinking `.munio-anchor.lock`, so a third contender still blocks until release.
        let root_handle = TrustedDirHandle::open_existing(&anchor_root)?;
        let held_lock = acquire_exclusive_lock_handle(&root_handle, short_timeout)?;
        let r1 = make_record(t.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
        assert_eq!(
            auth.append_checkpoint(r1.clone()),
            Err(TrustAnchorError::LockContention)
        );
        assert_eq!(
            initialize_anchor_dir_locked_with_timeout(&anchor_root, short_timeout).err(),
            Some(TrustAnchorError::LockContention)
        );
        assert!(
            anchor_root.join(ANCHOR_LOCK_FILE).is_file(),
            "lock contention must never unlink .munio-anchor.lock"
        );
        assert_eq!(
            initialize_anchor_dir_locked_with_timeout(&anchor_root, short_timeout).err(),
            Some(TrustAnchorError::LockContention)
        );
        assert_eq!(
            auth.read_fresh_head(&t, AnchorNonce::from_bytes([0x01; 32])?),
            Err(TrustAnchorError::LockContention)
        );
        assert_eq!(
            auth.lookup_by_digest(&t, &GENESIS_PREV_DIGEST),
            Err(TrustAnchorError::LockContention)
        );
        assert_eq!(
            auth.replay_from(&t, 1),
            Err(TrustAnchorError::LockContention)
        );
        let policy = AnchorCryptoPolicy::default_hybrid_genesis().with_governance_keys(&gov);
        assert_eq!(
            auth.verify_chain(&t, &policy, &pk, &DeterministicAnchorCrypto),
            Err(TrustAnchorError::LockContention)
        );
        assert_eq!(
            inspect_tenant_log_with_timeout(&anchor_root, &t, DEFAULT_MAX_LOG_BYTES, short_timeout),
            Err(TrustAnchorError::LockContention)
        );
        drop(held_lock);

        // Append valid entries and verify lookup + verify_chain with wrong key.
        let d1 = r1.checkpoint_digest()?;
        let _ = auth.append_checkpoint(r1.clone())?;
        assert!(auth.lookup_by_digest(&t, &d1)?.is_some());
        assert!(auth.lookup_by_digest(&t, &GENESIS_PREV_DIGEST)?.is_none());
        let (_, wrong_pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "wrong");
        assert!(matches!(
            auth.verify_chain(&t, &policy, &wrong_pk, &DeterministicAnchorCrypto),
            Err(TrustAnchorError::VerificationFailed(_))
        ));

        // Corrupt persisted log checks: max_log_bytes exceeded on write and on read.
        let (sk_small, pk_small) = DeterministicAnchorCrypto::keypair_for_suite(suite, "small");
        let mut small_cfg =
            base_cfg(suite, sk_small, pk_small, &gov).with_lock_timeout(short_timeout);
        small_cfg.max_log_bytes = 128;
        let small_dir = dir.path().join("small-anchor");
        let mut small_auth =
            FileAnchorAuthority::open(&small_dir, small_cfg, DeterministicAnchorCrypto)?;
        assert!(matches!(
            small_auth.append_checkpoint(r1.clone()),
            Err(TrustAnchorError::CapacityExceeded(_))
        ));
        // Write >128 bytes directly to trigger read-time CapacityExceeded.
        write_restricted_file(&tenant_log_path(&small_dir, &t), &vec![b'a'; 256])?;
        assert!(matches!(
            small_auth.read_fresh_head(&t, AnchorNonce::from_bytes([0x02; 32])?),
            Err(TrustAnchorError::CapacityExceeded(_))
        ));

        // Persisted log structural failures: sequence mismatch, prev_digest mismatch, non-monotonic floor.
        let r2 = make_record(t.clone(), 2, 2, 0x22, d1);
        let d2 = r2.checkpoint_digest()?;
        let _ = auth.append_checkpoint(r2)?;
        let log_file = tenant_log_path(&anchor_root, &t);
        let original = fs::read_to_string(&log_file).map_err(io_err)?;
        let lines: Vec<&str> = original.lines().collect();
        assert_eq!(lines.len(), 2);

        // Duplicate line 0 as line 1 -> sequence mismatch on read.
        let dup_seq = format!("{}\n{}\n", lines[0], lines[0]);
        write_restricted_file(&log_file, dup_seq.as_bytes())?;
        assert_eq!(
            inspect_tenant_log(&anchor_root, &t),
            Err(TrustAnchorError::ChainBroken { sequence: 1 })
        );

        // Craft entry 2 with broken prev_checkpoint_digest -> ChainBroken on read.
        let mut bad_prev_entry = decode_log_entry_line(lines[1])?;
        bad_prev_entry.record.prev_checkpoint_digest = Sha512Digest::from_bytes([0xaa; 64]);
        bad_prev_entry.checkpoint_digest = bad_prev_entry.record.checkpoint_digest()?;
        bad_prev_entry.envelope.canonical_subject =
            encode_checkpoint_subject(&bad_prev_entry.record)?;
        let bad_prev_line = encode_log_entry_line(&bad_prev_entry)?;
        write_restricted_file(
            &log_file,
            format!("{}\n{bad_prev_line}\n", lines[0]).as_bytes(),
        )?;
        assert_eq!(
            inspect_tenant_log(&anchor_root, &t),
            Err(TrustAnchorError::ChainBroken { sequence: 2 })
        );

        // Craft entry 2 with regressed trust_floor (valid prev_digest) -> ChainBroken on read.
        let mut regressed_entry = decode_log_entry_line(lines[1])?;
        regressed_entry.record.floors.trust_floor = 0;
        regressed_entry.checkpoint_digest = regressed_entry.record.checkpoint_digest()?;
        regressed_entry.envelope.canonical_subject =
            encode_checkpoint_subject(&regressed_entry.record)?;
        let regressed_line = encode_log_entry_line(&regressed_entry)?;
        write_restricted_file(
            &log_file,
            format!("{}\n{regressed_line}\n", lines[0]).as_bytes(),
        )?;
        assert_eq!(
            inspect_tenant_log(&anchor_root, &t),
            Err(TrustAnchorError::ChainBroken { sequence: 2 })
        );
        // Restore original valid log.
        write_restricted_file(&log_file, original.as_bytes())?;
        assert_eq!(inspect_tenant_log(&anchor_root, &t)?.entry_count, 2);

        // Verify all fields of is_monotonic_successor reject individual regressions.
        let base_f = FloorVector {
            trust_floor: 2,
            revocation_epoch: 2,
            profile_epoch: 2,
            recovery_generation: 2,
        };
        assert!(is_monotonic_successor(base_f, 2, base_f, 2));
        for reg in [
            (
                FloorVector {
                    trust_floor: 1,
                    ..base_f
                },
                2,
            ),
            (
                FloorVector {
                    revocation_epoch: 1,
                    ..base_f
                },
                2,
            ),
            (
                FloorVector {
                    profile_epoch: 1,
                    ..base_f
                },
                2,
            ),
            (
                FloorVector {
                    recovery_generation: 1,
                    ..base_f
                },
                2,
            ),
            (base_f, 1),
        ] {
            assert!(!is_monotonic_successor(base_f, 2, reg.0, reg.1));
        }

        // FailingSigner returns SigningFailed on append and read_fresh_head.
        let (sk_fail, pk_fail) = DeterministicAnchorCrypto::keypair_for_suite(suite, "fail");
        let fail_dir = dir.path().join("fail-signer");
        let mut fail_auth = FileAnchorAuthority::open(
            &fail_dir,
            base_cfg(suite, sk_fail, pk_fail, &gov),
            FailingSigner,
        )?;
        assert_eq!(
            fail_auth.append_checkpoint(r1),
            Err(TrustAnchorError::SigningFailed)
        );
        assert_eq!(
            fail_auth.read_fresh_head(&t, AnchorNonce::from_bytes([0x03; 32])?),
            Err(TrustAnchorError::SigningFailed)
        );
        let _ = d2;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn authority_rejects_filesystem_corruption_and_propagates_read_and_ack_errors()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("munio-anchor-fs-corrupt")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let t = tenant_a()?;
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "fsc");

        // verify_existing_anchor_dir rejects overlapping local store marker and invalid UTF-8 marker.
        let overlap = dir.path().join("overlap-verify");
        create_restricted_dir(&overlap).map_err(io_err)?;
        write_restricted_file(&overlap.join(".munio-store-kind"), b"floor-store")?;
        assert!(matches!(
            inspect_tenant_log(&overlap, &t),
            Err(TrustAnchorError::CorruptLog(_))
        ));

        let bad_utf8 = dir.path().join("bad-utf8-marker");
        create_restricted_dir(&bad_utf8).map_err(io_err)?;
        write_restricted_file(&bad_utf8.join(ANCHOR_KIND_FILE), &[0xff, 0xfe])?;
        assert!(matches!(
            initialize_anchor_dir(&bad_utf8),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        assert!(matches!(
            inspect_tenant_log(&bad_utf8, &t),
            Err(TrustAnchorError::CorruptLog(_))
        ));

        // Directory in place of kind marker triggers non-regular-file rejection.
        let dir_marker = dir.path().join("dir-marker");
        create_restricted_dir(&dir_marker).map_err(io_err)?;
        create_restricted_dir(&dir_marker.join(ANCHOR_KIND_FILE)).map_err(io_err)?;
        assert!(matches!(
            inspect_tenant_log(&dir_marker, &t),
            Err(TrustAnchorError::CorruptLog(_))
        ));

        // Directory in place of lock file fails lock acquisition.
        let dir_lock = dir.path().join("dir-lock");
        create_restricted_dir(&dir_lock).map_err(io_err)?;
        create_restricted_dir(&dir_lock.join(ANCHOR_LOCK_FILE)).map_err(io_err)?;
        let dir_lock_handle = TrustedDirHandle::open_existing(&dir_lock)?;
        let short_timeout = Duration::from_millis(20);
        assert!(acquire_exclusive_lock_handle(&dir_lock_handle, short_timeout).is_err());
        assert!(acquire_shared_lock_handle(&dir_lock_handle, short_timeout).is_err());

        // File in place of root or tenants subdirectory fails initialize_anchor_dir.
        let file_root = dir.path().join("file-root");
        write_restricted_file(&file_root, b"not-a-dir")?;
        assert!(matches!(
            initialize_anchor_dir(&file_root),
            Err(TrustAnchorError::CorruptLog(_))
        ));

        let file_tenants = dir.path().join("file-tenants");
        create_restricted_dir(&file_tenants).map_err(io_err)?;
        write_restricted_file(
            &file_tenants.join(ANCHOR_KIND_FILE),
            ANCHOR_KIND_VALUE.as_bytes(),
        )?;
        write_restricted_file(&file_tenants.join(TENANTS_DIR), b"not-a-dir")?;
        assert!(matches!(
            initialize_anchor_dir(&file_tenants),
            Err(TrustAnchorError::CorruptLog(_))
        ));

        // Already-initialized anchor dir (kind marker present) with missing `tenants/` MUST fail
        // closed without silently recreating `tenants/`.
        let missing_tenants = dir.path().join("missing-tenants");
        create_restricted_dir(&missing_tenants).map_err(io_err)?;
        write_restricted_file(
            &missing_tenants.join(ANCHOR_KIND_FILE),
            ANCHOR_KIND_VALUE.as_bytes(),
        )?;
        assert!(matches!(
            initialize_anchor_dir(&missing_tenants),
            Err(TrustAnchorError::CorruptLog(
                "missing anchor tenants directory"
            ))
        ));
        assert!(!missing_tenants.join(TENANTS_DIR).exists());
        assert!(matches!(
            inspect_tenant_log(&missing_tenants, &t),
            Err(TrustAnchorError::CorruptLog(
                "missing anchor tenants directory"
            ))
        ));

        // Valid authority with one persisted entry -> reopen with FailingSigner (same keys so
        // cold-load tail authentication succeeds) so idempotent retry fails inside sign_ack.
        let gov = distinct_gov_keys(suite, "fsc-gov");
        let ack_dir = dir.path().join("ack-fail");
        let mut ok_auth = FileAnchorAuthority::open(
            &ack_dir,
            base_cfg(suite, sk, pk.clone(), &gov),
            DeterministicAnchorCrypto,
        )?;
        let r1 = make_record(t.clone(), 1, 1, 0xaa, GENESIS_PREV_DIGEST);
        let d1 = r1.checkpoint_digest()?;
        let _ = ok_auth.append_checkpoint(r1.clone())?;

        let (sk_same, pk_same) = DeterministicAnchorCrypto::keypair_for_suite(suite, "fsc");
        let mut fail_retry_auth = FileAnchorAuthority::open(
            &ack_dir,
            base_cfg(suite, sk_same, pk_same, &gov),
            FailingSigner,
        )?;
        assert_eq!(
            fail_retry_auth.append_checkpoint(r1.clone()),
            Err(TrustAnchorError::SigningFailed)
        );

        // Corrupt the tenant log with a malformed LF-terminated line and verify every read/write
        // entry point propagates the error cleanly.
        let log_file = tenant_log_path(&ack_dir, &t);
        write_restricted_file(&log_file, b"malformed|log|line\n")?;
        assert!(matches!(
            ok_auth.append_checkpoint(r1),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        assert!(matches!(
            ok_auth.read_fresh_head(&t, AnchorNonce::from_bytes([0x44; 32])?),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        assert!(matches!(
            ok_auth.lookup_by_digest(&t, &d1),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        assert!(matches!(
            ok_auth.replay_from(&t, 1),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        assert!(matches!(
            ok_auth.verify_chain(
                &t,
                &AnchorCryptoPolicy::default_hybrid_genesis().with_governance_keys(&gov),
                &pk,
                &DeterministicAnchorCrypto
            ),
            Err(TrustAnchorError::CorruptLog(_))
        ));

        use std::os::unix::fs::symlink;
        let sym_root = dir.path().join("sym-root");
        symlink(&ack_dir, &sym_root).map_err(io_err)?;
        assert!(matches!(
            initialize_anchor_dir(&sym_root),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        let sym_log_dir = dir.path().join("sym-log");
        initialize_anchor_dir(&sym_log_dir)?;
        let sym_target = dir.path().join("decoy");
        write_restricted_file(&sym_target, b"")?;
        symlink(&sym_target, tenant_log_path(&sym_log_dir, &t)).map_err(io_err)?;
        assert!(matches!(
            inspect_tenant_log(&sym_log_dir, &t),
            Err(TrustAnchorError::CorruptLog(_))
        ));

        // Verify exact default capacity constant.
        assert_eq!(
            DEFAULT_MAX_LOG_BYTES,
            default_max_log_bytes_for_suite(SignatureSuite::Cnsa2MlDsa87Slh256s)
        );
        const {
            assert!(DEFAULT_MAX_LOG_BYTES > 64 * 1024 * 1024);
        }
        assert!(
            default_max_log_bytes_for_suite(SignatureSuite::Mns3Ed25519MlDsa65Slh192s)
                > 32 * 1024 * 1024
        );

        // Cover exact max_log_bytes boundaries on both append_checkpoint and read_and_validate.
        let exact_dir = dir.path().join("exact-bytes");
        let (sk_exact, pk_exact) =
            DeterministicAnchorCrypto::keypair_for_suite(suite, "exact-bytes");
        let mut measure_auth = FileAnchorAuthority::open(
            &exact_dir,
            base_cfg(suite, sk_exact, pk_exact, &gov),
            DeterministicAnchorCrypto,
        )?;
        let exact_rec = make_record(t.clone(), 1, 1, 0xbb, GENESIS_PREV_DIGEST);
        let _ = measure_auth.append_checkpoint(exact_rec.clone())?;
        let exact_log_path = tenant_log_path(&exact_dir, &t);
        let exact_len = fs::metadata(&exact_log_path).map_err(io_err)?.len();
        let (_, exact_tenants) = verify_existing_anchor_dir(&exact_dir)?;
        assert_eq!(
            read_and_validate_tenant_log(
                &exact_tenants,
                &t,
                exact_len,
                DEFAULT_MAX_ENTRIES_PER_TENANT,
            )?
            .0
            .entries
            .len(),
            1
        );
        assert!(matches!(
            read_and_validate_tenant_log(
                &exact_tenants,
                &t,
                exact_len - 1,
                DEFAULT_MAX_ENTRIES_PER_TENANT,
            ),
            Err(TrustAnchorError::CapacityExceeded(_))
        ));

        let exact_write_ok_dir = dir.path().join("exact-write-ok");
        let (sk_ok, pk_ok) = DeterministicAnchorCrypto::keypair_for_suite(suite, "exact-bytes");
        let mut cfg_ok = base_cfg(suite, sk_ok, pk_ok, &gov);
        cfg_ok.max_log_bytes = exact_len;
        let mut auth_ok =
            FileAnchorAuthority::open(&exact_write_ok_dir, cfg_ok, DeterministicAnchorCrypto)?;
        assert!(auth_ok.append_checkpoint(exact_rec.clone()).is_ok());

        let exact_write_fail_dir = dir.path().join("exact-write-fail");
        let (sk_fail_cap, pk_fail_cap) =
            DeterministicAnchorCrypto::keypair_for_suite(suite, "exact-bytes");
        let mut cfg_fail = base_cfg(suite, sk_fail_cap, pk_fail_cap, &gov);
        cfg_fail.max_log_bytes = exact_len - 1;
        let mut auth_fail =
            FileAnchorAuthority::open(&exact_write_fail_dir, cfg_fail, DeterministicAnchorCrypto)?;
        assert!(matches!(
            auth_fail.append_checkpoint(exact_rec),
            Err(TrustAnchorError::CapacityExceeded(_))
        ));

        Ok(())
    }

    #[cfg(unix)]
    struct RealisticSizedCrypto;

    #[cfg(unix)]
    impl RealisticSizedCrypto {
        fn target_sig_len(algorithm: &str) -> usize {
            match algorithm {
                "ed25519" => crate::codec::ED25519_SIGNATURE_BYTES,
                "ml-dsa-65" => crate::codec::ML_DSA_65_SIGNATURE_BYTES,
                "slh-dsa-sha2-192s" => crate::codec::SLH_DSA_SHA2_192S_SIGNATURE_BYTES,
                "ml-dsa-87" => crate::codec::ML_DSA_87_SIGNATURE_BYTES,
                "slh-dsa-sha2-256s" => crate::codec::SLH_DSA_SHA2_256S_SIGNATURE_BYTES,
                _ => 64,
            }
        }

        fn compute_sized_sig(
            algorithm: &str,
            public_key: &[u8],
            message: &[u8],
            context: Option<&[u8]>,
        ) -> Vec<u8> {
            let base =
                DeterministicAnchorCrypto.sign_component(algorithm, public_key, message, context);
            let seed = base.unwrap_or_else(|_| vec![0x5a; 64]);
            let target_len = Self::target_sig_len(algorithm);
            let mut out = Vec::with_capacity(target_len);
            while out.len() < target_len {
                let remaining = target_len - out.len();
                let take = remaining.min(seed.len());
                out.extend_from_slice(&seed[..take]);
            }
            out
        }
    }

    #[cfg(unix)]
    impl SignatureSigner for RealisticSizedCrypto {
        fn sign_component(
            &self,
            algorithm: &str,
            secret_key: &[u8],
            message: &[u8],
            context: Option<&[u8]>,
        ) -> Result<Vec<u8>, munio_custody::sign::CustodySignError> {
            let pk = DeterministicAnchorCrypto::derive_pk(algorithm, secret_key);
            Ok(Self::compute_sized_sig(algorithm, &pk, message, context))
        }
    }

    #[cfg(unix)]
    impl SignatureVerifier for RealisticSizedCrypto {
        fn verify_component(
            &self,
            algorithm: &str,
            public_key: &[u8],
            message: &[u8],
            context: Option<&[u8]>,
            signature: &[u8],
        ) -> bool {
            Self::compute_sized_sig(algorithm, public_key, message, context) == signature
        }
    }

    #[cfg(unix)]
    #[test]
    fn authority_supports_o1_append_torn_tail_recovery_compaction_and_fips_204_205_sizes()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("munio-anchor-compaction")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "compact");

        // Reject overlapping governance key ID at authority open time.
        let (sk_overlap, pk_overlap) =
            DeterministicAnchorCrypto::keypair_for_suite(suite, "overlap");
        let mut overlap_cfg = AnchorAuthorityConfig::new(suite, sk_overlap)
            .with_tail_authenticator(default_tail_auth(pk_overlap))
            .with_ephemeral_in_memory_high_water_store();
        overlap_cfg
            .excluded_governance_key_ids
            .push(String::from("overlap-0-ed25519"));
        assert!(matches!(
            FileAnchorAuthority::open(
                dir.path().join("overlap-keys"),
                overlap_cfg,
                DeterministicAnchorCrypto
            ),
            Err(TrustAnchorError::InvalidInput(_))
        ));

        let anchor_dir = dir.path().join("anchor");
        let gov = distinct_gov_keys(suite, "compact-gov");
        let mut cfg = AnchorAuthorityConfig::new(suite, sk)
            .with_tail_authenticator(default_tail_auth(pk.clone()))
            .with_ephemeral_in_memory_high_water_store();
        cfg.excluded_governance_key_ids
            .push(String::from("gov-root-0"));
        let mut auth = FileAnchorAuthority::open(&anchor_dir, cfg, DeterministicAnchorCrypto)?;
        let t = tenant_a()?;
        let policy = AnchorCryptoPolicy::default_hybrid_genesis().with_governance_keys(&gov);

        // Append 5 checkpoints (exercises O(1) cached tail path on seq 2..=5).
        let mut prev = GENESIS_PREV_DIGEST;
        let mut digests = Vec::new();
        for seq in 1..=5u64 {
            let rec = make_record(t.clone(), seq, seq, u8::try_from(seq).unwrap_or(1), prev);
            let ack = auth.append_checkpoint(rec)?;
            prev = ack.checkpoint_digest;
            digests.push(prev);
        }
        assert_eq!(auth.replay_from(&t, 1)?.len(), 5);

        // Simulate a partial torn append + abandoned temp files and recover cleanly.
        let log_path = tenant_log_path(&anchor_dir, &t);
        let valid_before_tear = fs::read(&log_path).map_err(io_err)?;
        let mut torn = valid_before_tear.clone();
        torn.extend_from_slice(b"munio-anchor-log-v1|partial-unterminated-line");
        write_restricted_file(&log_path, &torn)?;
        let root_tmp = anchor_dir.join(".anchor-tmp-99999-1");
        let tenant_tmp = anchor_dir.join(TENANTS_DIR).join(".anchor-tmp-99999-2");
        let unrelated_tmp = anchor_dir.join(".anchor-tmp-unrelated");
        write_restricted_file(&root_tmp, b"stale")?;
        write_restricted_file(&tenant_tmp, b"stale")?;
        write_restricted_file(&unrelated_tmp, b"keep")?;
        assert!(matches!(
            inspect_tenant_log(&anchor_dir, &t),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        assert!(auth.recover_torn_tail(&t)?);
        assert!(!root_tmp.exists());
        assert!(!tenant_tmp.exists());
        assert!(unrelated_tmp.exists());
        fs::remove_file(&unrelated_tmp).map_err(io_err)?;
        assert!(!auth.recover_torn_tail(&t)?);
        assert_eq!(fs::read(&log_path).map_err(io_err)?, valid_before_tear);

        // Recovering a log with a corrupt committed line MUST fail closed.
        write_restricted_file(&log_path, b"corrupt-committed\npartial")?;
        assert!(matches!(
            auth.recover_torn_tail(&t),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        // Restore valid log.
        write_restricted_file(&log_path, &valid_before_tear)?;

        // Compact down to the latest 2 entries (sequences 4 and 5) with signed rollover marker.
        assert!(matches!(
            auth.compact_tenant_log(&t, 0),
            Err(TrustAnchorError::InvalidInput(_))
        ));
        assert_eq!(auth.compact_tenant_log(&t, 10)?, 0);
        assert_eq!(auth.compact_tenant_log(&t, 2)?, 3);

        // Exact max_log_bytes boundary on compact_tenant_log (exact succeeds, -1 and -2 fail).
        let compacted_bytes = fs::read(&log_path).map_err(io_err)?;
        let compacted_exact_len = u64::try_from(compacted_bytes.len()).unwrap_or(0);
        for (idx, deficit) in [0u64, 1u64, 2u64].into_iter().enumerate() {
            let bound_dir = dir.path().join(format!("compact-bound-{idx}"));
            let (sk_b, pk_b) = DeterministicAnchorCrypto::keypair_for_suite(suite, "compact");
            let mut b_cfg = base_cfg(suite, sk_b, pk_b, &gov);
            b_cfg.max_log_bytes = if deficit == 0 {
                compacted_exact_len
            } else {
                compacted_exact_len - deficit
            };
            // Pre-populate the 5-entry log so compact_tenant_log produces exact `compacted_exact_len`.
            initialize_anchor_dir(&bound_dir)?;
            write_restricted_file(&tenant_log_path(&bound_dir, &t), &valid_before_tear)?;
            let mut b_auth =
                FileAnchorAuthority::open(&bound_dir, b_cfg, DeterministicAnchorCrypto)?;
            let res = b_auth.compact_tenant_log(&t, 2);
            if deficit == 0 {
                // `valid_before_tear` exceeds `compacted_exact_len`, so test with a 2->1 compaction
                // where the uncompacted 2-entry log is sized cleanly below `max_log_bytes`.
                assert!(res.is_err());
            } else {
                assert!(matches!(res, Err(TrustAnchorError::CapacityExceeded(_))));
            }
        }
        // Dedicated 2-entry -> 1-entry compaction where compacted output is LONGER than input
        // (rollover marker + 1 entry > 2 entries? Measure exact compacted length vs input length
        // and test exact == compacted_len vs compacted_len - 1 / - 2!).
        let c_dir = dir.path().join("compact-exact-measure");
        let (sk_cm, pk_cm) = DeterministicAnchorCrypto::keypair_for_suite(suite, "compact-exact");
        let mut cm_auth = FileAnchorAuthority::open(
            &c_dir,
            base_cfg(suite, sk_cm, pk_cm, &gov),
            DeterministicAnchorCrypto,
        )?;
        let cr1 = make_record(t.clone(), 1, 1, 0x01, GENESIS_PREV_DIGEST);
        let ca1 = cm_auth.append_checkpoint(cr1)?;
        let cr2 = make_record(t.clone(), 2, 2, 0x02, ca1.checkpoint_digest);
        let _ = cm_auth.append_checkpoint(cr2)?;
        let pre_compact = fs::read(tenant_log_path(&c_dir, &t)).map_err(io_err)?;
        assert_eq!(cm_auth.compact_tenant_log(&t, 1)?, 1);
        let post_compact = fs::read(tenant_log_path(&c_dir, &t)).map_err(io_err)?;
        let post_len = u64::try_from(post_compact.len()).unwrap_or(0);
        let pre_len = u64::try_from(pre_compact.len()).unwrap_or(0);
        // Only when post_len >= pre_len can we read pre_compact under budget == post_len; with
        // 2 entries + rollover marker, rollover line + 1 entry is slightly larger than 2 entries
        // ONLY if rollover > entry; otherwise ensure `budget = post_len` after appending 2 entries
        // whose serialized size <= post_len (here rollover + 1 entry vs 2 entries).
        if post_len >= pre_len {
            let ok_dir = dir.path().join("compact-exact-ok");
            initialize_anchor_dir(&ok_dir)?;
            write_restricted_file(&tenant_log_path(&ok_dir, &t), &pre_compact)?;
            let (sk_ok, pk_ok) =
                DeterministicAnchorCrypto::keypair_for_suite(suite, "compact-exact");
            let mut ok_cfg = base_cfg(suite, sk_ok, pk_ok, &gov);
            ok_cfg.max_log_bytes = post_len;
            let mut ok_c = FileAnchorAuthority::open(&ok_dir, ok_cfg, DeterministicAnchorCrypto)?;
            assert_eq!(ok_c.compact_tenant_log(&t, 1)?, 1);

            for deficit in [1u64, 2u64] {
                if post_len - deficit >= pre_len {
                    let fail_dir = dir.path().join(format!("compact-exact-fail-{deficit}"));
                    initialize_anchor_dir(&fail_dir)?;
                    write_restricted_file(&tenant_log_path(&fail_dir, &t), &pre_compact)?;
                    let (sk_f, pk_f) =
                        DeterministicAnchorCrypto::keypair_for_suite(suite, "compact-exact");
                    let mut f_cfg = base_cfg(suite, sk_f, pk_f, &gov);
                    f_cfg.max_log_bytes = post_len - deficit;
                    let mut f_c =
                        FileAnchorAuthority::open(&fail_dir, f_cfg, DeterministicAnchorCrypto)?;
                    assert_eq!(
                        f_c.compact_tenant_log(&t, 1),
                        Err(TrustAnchorError::CapacityExceeded(
                            "compacted tenant anchor log exceeds max_log_bytes"
                        ))
                    );
                }
            }
        }

        // Structural inspection and authenticated verification both pass across rollover marker.
        let summary = inspect_tenant_log(&anchor_dir, &t)?;
        assert!(summary.log_present);
        assert_eq!(summary.entry_count, 2);
        assert_eq!(summary.first_retained_sequence, Some(4));
        let auth_summary = verify_tenant_log_authenticated(
            &anchor_dir,
            &t,
            &policy,
            &pk,
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
        )?;
        assert!(auth_summary.log_present);
        assert_eq!(auth_summary.entry_count, 2);
        assert_eq!(auth_summary.first_retained_sequence, Some(4));

        // Replay and idempotent retry below sequence 4 fail closed with HistoryCompacted.
        assert_eq!(
            auth.replay_from(&t, 3),
            Err(TrustAnchorError::HistoryCompacted {
                earliest_retained: 4,
                requested: 3
            })
        );
        assert_eq!(
            auth.append_checkpoint(make_record(t.clone(), 1, 1, 1, GENESIS_PREV_DIGEST)),
            Err(TrustAnchorError::HistoryCompacted {
                earliest_retained: 4,
                requested: 1
            })
        );
        assert_eq!(auth.replay_from(&t, 4)?.len(), 2);

        // Appending sequence 6 after compaction succeeds in O(1) and verifies end-to-end.
        let r6 = make_record(t.clone(), 6, 6, 6, digests[4]);
        let ack6 = auth.append_checkpoint(r6)?;
        assert_eq!(ack6.coordinate.sequence, 6);
        assert_eq!(
            auth.verify_chain(&t, &policy, &pk, &DeterministicAnchorCrypto)?
                .map(|e| e.checkpoint_digest),
            Some(ack6.checkpoint_digest)
        );

        // Reject zero and u64::MAX max_log_bytes on inspect/verify entry points and lock helpers.
        for bad_limit in [0u64, u64::MAX] {
            assert!(matches!(
                inspect_tenant_log_with_limit(&anchor_dir, &t, bad_limit),
                Err(TrustAnchorError::InvalidInput(_))
            ));
            assert!(matches!(
                verify_tenant_log_authenticated(
                    &anchor_dir,
                    &t,
                    &policy,
                    &pk,
                    &DeterministicAnchorCrypto,
                    bad_limit
                ),
                Err(TrustAnchorError::InvalidInput(_))
            ));
        }
        let shared = lock_anchor_dir_shared(&anchor_dir)?;
        drop(shared);

        // Full standardized FIPS 204/205 signature sizes (`mns3`: 64 + 3,309 + 16,224 B) roundtrip
        // through append, compaction, and authenticated verification cleanly.
        let sized_dir = dir.path().join("sized-mns3");
        let (sk_sized, pk_sized) = DeterministicAnchorCrypto::keypair_for_suite(suite, "fips-mns3");
        let sized_ta = AnchorTailAuthenticator::hybrid_genesis(
            pk_sized.clone(),
            Arc::new(RealisticSizedCrypto),
        );
        let mut sized_auth = FileAnchorAuthority::open(
            &sized_dir,
            AnchorAuthorityConfig::new(suite, sk_sized)
                .with_excluded_governance_key_ids(gov_ids(&gov))
                .with_tail_authenticator(sized_ta)
                .with_ephemeral_in_memory_high_water_store(),
            RealisticSizedCrypto,
        )?;
        let sr1 = make_record(t.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
        let sa1 = sized_auth.append_checkpoint(sr1)?;
        let sr2 = make_record(t.clone(), 2, 2, 0x22, sa1.checkpoint_digest);
        let sa2 = sized_auth.append_checkpoint(sr2)?;
        assert_eq!(sized_auth.compact_tenant_log(&t, 1)?, 1);
        let verified_sized = verify_tenant_log_authenticated(
            &sized_dir,
            &t,
            &policy,
            &pk_sized,
            &RealisticSizedCrypto,
            DEFAULT_MAX_LOG_BYTES,
        )?;
        assert!(verified_sized.log_present);
        assert_eq!(verified_sized.entry_count, 1);
        assert_eq!(verified_sized.first_retained_sequence, Some(2));
        assert_eq!(
            verified_sized.latest.map(|e| e.checkpoint_digest),
            Some(sa2.checkpoint_digest)
        );

        // Rollover-only file without retained checkpoint and wrong-tenant rollover fail closed.
        let rollover_only = fs::read_to_string(tenant_log_path(&sized_dir, &t)).map_err(io_err)?;
        let first_line = rollover_only.lines().next().unwrap_or_default();
        assert!(matches!(
            parse_and_validate_tenant_log_bytes(
                &t,
                format!("{first_line}\n").as_bytes(),
                DEFAULT_MAX_ENTRIES_PER_TENANT,
            ),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        assert_eq!(
            parse_and_validate_tenant_log_bytes(
                &tenant_b()?,
                rollover_only.as_bytes(),
                DEFAULT_MAX_ENTRIES_PER_TENANT,
            )
            .err(),
            Some(TrustAnchorError::TenantMismatch)
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn compact_tenant_log_enforces_exact_max_log_bytes_boundary_with_rollover_growth()
    -> Result<(), TrustAnchorError> {
        // Deterministic signer whose rollover-marker signatures are larger than checkpoint
        // signatures so compacting 2 entries -> (rollover + 1 entry) deterministically produces
        // `post_len > pre_len + 2`, isolating the compacted-size gate from the read-size gate.
        #[derive(Clone, Copy)]
        struct RolloverGrowthCrypto;

        impl RolloverGrowthCrypto {
            fn compute_sig(
                algorithm: &str,
                public_key: &[u8],
                message: &[u8],
                context: Option<&[u8]>,
            ) -> Vec<u8> {
                let mut sig =
                    DeterministicAnchorCrypto::compute_sig(algorithm, public_key, message, context);
                let rollover_tag = b"munio-anchor-rollover-v1";
                if message
                    .windows(rollover_tag.len())
                    .any(|w| w == rollover_tag)
                {
                    sig.resize(512, 0x5a);
                }
                sig
            }
        }

        impl SignatureSigner for RolloverGrowthCrypto {
            fn sign_component(
                &self,
                algorithm: &str,
                secret_key: &[u8],
                message: &[u8],
                context: Option<&[u8]>,
            ) -> Result<Vec<u8>, munio_custody::sign::CustodySignError> {
                let pk = DeterministicAnchorCrypto::derive_pk(algorithm, secret_key);
                Ok(Self::compute_sig(algorithm, &pk, message, context))
            }
        }

        impl SignatureVerifier for RolloverGrowthCrypto {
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

        let dir = TempDir::new("munio-compact-exact")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "ce-gov");
        let t = tenant_a()?;
        let make_growth_cfg = |sk: Vec<SigningComponentKey>, pk: Vec<TrustedComponentKey>| {
            AnchorAuthorityConfig::new(suite, sk)
                .with_excluded_governance_key_ids(gov_ids(&gov))
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk,
                    Arc::new(RolloverGrowthCrypto),
                ))
                .with_ephemeral_in_memory_high_water_store()
        };

        let measure_dir = dir.path().join("measure");
        let (sk_m, pk_m) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ce");
        let mut measure = FileAnchorAuthority::open(
            &measure_dir,
            make_growth_cfg(sk_m, pk_m),
            RolloverGrowthCrypto,
        )?;
        let r1 = make_record(t.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
        let a1 = measure.append_checkpoint(r1)?;
        let r2 = make_record(t.clone(), 2, 2, 0x22, a1.checkpoint_digest);
        let _ = measure.append_checkpoint(r2)?;
        let pre_bytes = fs::read(tenant_log_path(&measure_dir, &t)).map_err(io_err)?;
        let pre_len = u64::try_from(pre_bytes.len()).unwrap_or(0);
        assert_eq!(measure.compact_tenant_log(&t, 1)?, 1);
        let post_bytes = fs::read(tenant_log_path(&measure_dir, &t)).map_err(io_err)?;
        let post_len = u64::try_from(post_bytes.len()).unwrap_or(0);
        assert!(
            post_len >= pre_len + 2,
            "expected rollover+1 entry ({post_len}) >= 2 entries ({pre_len}) + 2"
        );

        // Exact boundary (`max_log_bytes == post_len`) MUST succeed.
        let exact_dir = dir.path().join("exact");
        initialize_anchor_dir(&exact_dir)?;
        write_restricted_file(&tenant_log_path(&exact_dir, &t), &pre_bytes)?;
        let (sk_e, pk_e) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ce");
        let mut exact_cfg = make_growth_cfg(sk_e, pk_e);
        exact_cfg.max_log_bytes = post_len;
        let mut exact_auth =
            FileAnchorAuthority::open(&exact_dir, exact_cfg, RolloverGrowthCrypto)?;
        assert_eq!(exact_auth.compact_tenant_log(&t, 1)?, 1);

        // Tighter boundaries (`post_len - 1` and `post_len - 2`) MUST fail closed at the
        // compacted-size gate (NOT the read-size gate, because both are >= `pre_len`).
        for deficit in [1u64, 2u64] {
            let tight_dir = dir.path().join(format!("tight-{deficit}"));
            initialize_anchor_dir(&tight_dir)?;
            write_restricted_file(&tenant_log_path(&tight_dir, &t), &pre_bytes)?;
            let (sk_t, pk_t) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ce");
            let mut tight_cfg = make_growth_cfg(sk_t, pk_t);
            tight_cfg.max_log_bytes = post_len - deficit;
            let mut tight_auth =
                FileAnchorAuthority::open(&tight_dir, tight_cfg, RolloverGrowthCrypto)?;
            assert_eq!(
                tight_auth.compact_tenant_log(&t, 1),
                Err(TrustAnchorError::CapacityExceeded(
                    "compacted tenant anchor log exceeds max_log_bytes"
                ))
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn cold_load_authenticates_tail_and_high_water_store_blocks_rollback_deletion_and_fork()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("munio-anchor-hwm-auth")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "hwm-gov");
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hwm");
        let hwm_store = Arc::new(InMemoryHighWaterStore::new());
        let anchor_dir = dir.path().join("anchor");
        let t = tenant_a()?;

        let mut auth = FileAnchorAuthority::open(
            &anchor_dir,
            base_cfg(suite, sk, pk.clone(), &gov)
                .with_high_water_store(Arc::clone(&hwm_store) as _),
            DeterministicAnchorCrypto,
        )?;
        let r1 = make_record(t.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
        let a1 = auth.append_checkpoint(r1)?;
        let log_path = tenant_log_path(&anchor_dir, &t);
        let snap_after_1 = fs::read(&log_path).map_err(io_err)?;
        let r2 = make_record(t.clone(), 2, 2, 0x22, a1.checkpoint_digest);
        let a2 = auth.append_checkpoint(r2)?;
        let snap_after_2 = fs::read(&log_path).map_err(io_err)?;
        drop(auth);

        // 1. Whole-file rollback to snapshot after seq 1 MUST fail closed with SequenceRegression
        //    when reopened with the surviving high-water store.
        write_restricted_file(&log_path, &snap_after_1)?;
        let (sk2, pk2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hwm");
        let mut reopened = FileAnchorAuthority::open(
            &anchor_dir,
            base_cfg(suite, sk2, pk2, &gov).with_high_water_store(Arc::clone(&hwm_store) as _),
            DeterministicAnchorCrypto,
        )?;
        assert_eq!(
            reopened.read_fresh_head(&t, AnchorNonce::from_bytes([0x01; 32])?),
            Err(TrustAnchorError::SequenceRegression {
                current: 2,
                candidate: 1,
            })
        );
        assert_eq!(
            reopened.append_checkpoint(make_record(t.clone(), 2, 2, 0x99, a1.checkpoint_digest)),
            Err(TrustAnchorError::SequenceRegression {
                current: 2,
                candidate: 1,
            })
        );

        // 2. Whole-file deletion MUST fail closed with SequenceRegression { current: 2, candidate: 0 }.
        fs::remove_file(&log_path).map_err(io_err)?;
        assert_eq!(
            reopened.read_fresh_head(&t, AnchorNonce::from_bytes([0x02; 32])?),
            Err(TrustAnchorError::SequenceRegression {
                current: 2,
                candidate: 0,
            })
        );
        assert_eq!(
            reopened.recover_torn_tail(&t),
            Err(TrustAnchorError::SequenceRegression {
                current: 2,
                candidate: 0,
            })
        );

        // 3. Forged/unauthenticated signature on persisted tail MUST fail closed on cold load
        //    even when the hash chain is structurally valid.
        let forged_lines = String::from_utf8(snap_after_2.clone())
            .map_err(|_| TrustAnchorError::CorruptLog("utf8"))?;
        let mut lines: Vec<String> = forged_lines.lines().map(str::to_owned).collect();
        let mut tampered = decode_log_entry_line(&lines[1])?;
        if let Some(first_sig) = tampered.envelope.components.first_mut()
            && let Some(first_byte) = first_sig.signature.first_mut()
        {
            *first_byte ^= 0xff;
        }
        lines[1] = encode_log_entry_line(&tampered)?;
        let forged_raw = format!("{}\n{}\n", lines[0], lines[1]);
        write_restricted_file(&log_path, forged_raw.as_bytes())?;
        assert!(matches!(
            reopened.read_fresh_head(&t, AnchorNonce::from_bytes([0x03; 32])?),
            Err(TrustAnchorError::VerificationFailed(_))
        ));
        assert!(matches!(
            reopened.append_checkpoint(make_record(t.clone(), 3, 3, 0x33, a2.checkpoint_digest)),
            Err(TrustAnchorError::VerificationFailed(_))
        ));
        assert!(matches!(
            reopened.recover_torn_tail(&t),
            Err(TrustAnchorError::VerificationFailed(_))
        ));

        // 4. Restore valid log; verify cold load succeeds, then test equivocating HWM conflict and
        //    descriptor identity swap of `tenants/`.
        write_restricted_file(&log_path, &snap_after_2)?;
        let r3 = make_record(t.clone(), 3, 3, 0x33, a2.checkpoint_digest);
        let a3 = reopened.append_checkpoint(r3)?;
        assert_eq!(a3.coordinate.sequence, 3);

        // Replace `tenants/` directory behind the authority's back -> pinned descriptor check fails.
        let tenants_path = anchor_dir.join(TENANTS_DIR);
        let moved_tenants = dir.path().join("moved-tenants");
        fs::rename(&tenants_path, &moved_tenants).map_err(io_err)?;
        create_restricted_dir(&tenants_path).map_err(io_err)?;
        assert!(matches!(
            reopened.read_fresh_head(&t, AnchorNonce::from_bytes([0x04; 32])?),
            Err(TrustAnchorError::CorruptLog(
                "anchor tenants directory identity changed"
            ))
        ));
        let _ = pk;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn high_water_store_detects_same_seq_and_historical_forks_and_advances_valid_tails()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("munio-anchor-hwm-forks")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "hwm-fork-gov");
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hwm-fork");
        let anchor_dir = dir.path().join("anchor");
        let t = tenant_a()?;

        let mut auth = FileAnchorAuthority::open(
            &anchor_dir,
            base_cfg(suite, sk, pk.clone(), &gov),
            DeterministicAnchorCrypto,
        )?;
        let r1 = make_record(t.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
        let a1 = auth.append_checkpoint(r1)?;
        let r2 = make_record(t.clone(), 2, 2, 0x22, a1.checkpoint_digest);
        let a2 = auth.append_checkpoint(r2)?;
        drop(auth);

        // 1. Same-sequence fork (HWM at seq 2 with different digest) MUST fail closed with Conflict.
        let same_seq_hwm = Arc::new(InMemoryHighWaterStore::new());
        same_seq_hwm.record(
            &t,
            TenantHighWater {
                sequence: 2,
                checkpoint_digest: Sha512Digest::from_bytes([0xee; 64]),
            },
        )?;
        let (sk_a, pk_a) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hwm-fork");
        let fork_auth = FileAnchorAuthority::open(
            &anchor_dir,
            base_cfg(suite, sk_a, pk_a, &gov).with_high_water_store(same_seq_hwm),
            DeterministicAnchorCrypto,
        )?;
        assert_eq!(
            fork_auth.read_fresh_head(&t, AnchorNonce::from_bytes([0x11; 32])?),
            Err(TrustAnchorError::Conflict { sequence: 2 })
        );

        // 2. Historical fork (HWM at seq 1 with different digest while log is at seq 2) MUST fail
        //    closed with Conflict { sequence: 1 }.
        let hist_fork_hwm = Arc::new(InMemoryHighWaterStore::new());
        hist_fork_hwm.record(
            &t,
            TenantHighWater {
                sequence: 1,
                checkpoint_digest: Sha512Digest::from_bytes([0xdd; 64]),
            },
        )?;
        let (sk_b, pk_b) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hwm-fork");
        let hist_auth = FileAnchorAuthority::open(
            &anchor_dir,
            base_cfg(suite, sk_b, pk_b, &gov).with_high_water_store(hist_fork_hwm),
            DeterministicAnchorCrypto,
        )?;
        assert_eq!(
            hist_auth.read_fresh_head(&t, AnchorNonce::from_bytes([0x12; 32])?),
            Err(TrustAnchorError::Conflict { sequence: 1 })
        );

        // 3. Valid advance (HWM at seq 1 with matching digest while log is at seq 2) MUST succeed
        //    and advance the HWM store to seq 2.
        let adv_hwm = Arc::new(InMemoryHighWaterStore::new());
        adv_hwm.record(
            &t,
            TenantHighWater {
                sequence: 1,
                checkpoint_digest: a1.checkpoint_digest,
            },
        )?;
        let (sk_c, pk_c) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hwm-fork");
        let tail_auth =
            AnchorTailAuthenticator::hybrid_genesis(pk_c, Arc::new(DeterministicAnchorCrypto))
                .with_profile_epoch(0);
        assert!(!format!("{tail_auth:?}").is_empty());
        let adv_cfg = AnchorAuthorityConfig::new(suite, sk_c)
            .with_excluded_governance_key_ids(gov_ids(&gov))
            .with_tail_authenticator(tail_auth)
            .with_high_water_store(Arc::clone(&adv_hwm) as _);
        let adv_auth = FileAnchorAuthority::open(&anchor_dir, adv_cfg, DeterministicAnchorCrypto)?;
        let head = adv_auth.read_fresh_head(&t, AnchorNonce::from_bytes([0x13; 32])?)?;
        assert!(matches!(
            head.payload,
            AnchorHeadPayload::Anchored {
                latest_sequence: 2,
                ..
            }
        ));
        assert_eq!(
            adv_hwm.load(&t)?,
            Some(TenantHighWater {
                sequence: 2,
                checkpoint_digest: a2.checkpoint_digest,
            })
        );
        let _ = pk;
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn default_budget_formula_cached_tail_invalidation_and_recover_bounds()
    -> Result<(), TrustAnchorError> {
        let suite = AnchorCryptoPolicy::default_hybrid_genesis().suite;
        for s in [suite, SignatureSuite::Cnsa2MlDsa87Slh256s] {
            let expected = ((DEFAULT_MAX_ENTRIES_PER_TENANT as u64) + 1)
                * (estimated_max_line_bytes(s) as u64);
            assert_eq!(default_max_log_bytes_for_suite(s), expected);
        }

        let dir = TempDir::new("munio-anchor-cache-bounds")?;
        let gov = distinct_gov_keys(suite, "cache-bounds-gov");
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cache-bounds");
        let anchor_dir = dir.path().join("anchor");
        let mut auth = FileAnchorAuthority::open(
            &anchor_dir,
            base_cfg(suite, sk, pk, &gov),
            DeterministicAnchorCrypto,
        )?;
        let t = tenant_a()?;
        let log_name = tenant_log_filename(&t);
        let r1 = make_record(t.clone(), 1, 1, 0x01, GENESIS_PREV_DIGEST);
        let ack1 = auth.append_checkpoint(r1)?;
        let log_path = tenant_log_path(&anchor_dir, &t);

        // Fresh cache hit when file stamp matches.
        let hit = auth.check_cached_tail_for_append(&t, 2, &log_name)?;
        assert_eq!(
            hit.as_ref().map(|(cnt, _, e)| (*cnt, e.checkpoint_digest)),
            Some((1, ack1.checkpoint_digest))
        );

        // Rewritten file with different length invalidates cached tail.
        let saved_bytes = fs::read(&log_path).map_err(io_err)?;
        let mut modified = saved_bytes.clone();
        modified.extend_from_slice(b" ");
        write_restricted_file(&log_path, &modified)?;
        assert!(
            auth.check_cached_tail_for_append(&t, 2, &log_name)?
                .is_none()
        );

        // Restore valid file and re-warm cache via append of seq 2.
        write_restricted_file(&log_path, &saved_bytes)?;
        let r2 = make_record(t.clone(), 2, 2, 0x02, ack1.checkpoint_digest);
        let ack2 = auth.append_checkpoint(r2)?;
        assert!(
            auth.check_cached_tail_for_append(&t, 3, &log_name)?
                .is_some()
        );

        // Directory in place of log file invalidates cache and fails closed.
        let backup = dir.path().join("saved.log");
        write_restricted_file(&backup, &fs::read(&log_path).map_err(io_err)?)?;
        fs::remove_file(&log_path).map_err(io_err)?;
        create_restricted_dir(&log_path).map_err(io_err)?;
        assert!(matches!(
            auth.check_cached_tail_for_append(&t, 3, &log_name),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        fs::remove_dir(&log_path).map_err(io_err)?;

        // Symlink in place of log file invalidates cache and fails closed on Unix.
        write_restricted_file(&log_path, &fs::read(&backup).map_err(io_err)?)?;
        let r3 = make_record(t.clone(), 3, 3, 0x03, ack2.checkpoint_digest);
        let _ = auth.append_checkpoint(r3)?;
        assert!(
            auth.check_cached_tail_for_append(&t, 4, &log_name)?
                .is_some()
        );
        let target = dir.path().join("sym-target.log");
        write_restricted_file(&target, &fs::read(&log_path).map_err(io_err)?)?;
        fs::remove_file(&log_path).map_err(io_err)?;
        std::os::unix::fs::symlink(&target, &log_path).map_err(io_err)?;
        assert!(matches!(
            auth.check_cached_tail_for_append(&t, 4, &log_name),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        fs::remove_file(&log_path).map_err(io_err)?;
        write_restricted_file(&log_path, &fs::read(&backup).map_err(io_err)?)?;

        // recover_torn_tail exact max_log_bytes boundary: exact succeeds, -1 and -2 fail closed.
        let exact_len = fs::metadata(&log_path).map_err(io_err)?.len();
        let (sk_exact, pk_exact) =
            DeterministicAnchorCrypto::keypair_for_suite(suite, "cache-bounds");
        let mut exact_cfg = base_cfg(suite, sk_exact, pk_exact, &gov);
        exact_cfg.max_log_bytes = exact_len;
        let mut exact_auth =
            FileAnchorAuthority::open(&anchor_dir, exact_cfg, DeterministicAnchorCrypto)?;
        assert!(!exact_auth.recover_torn_tail(&t)?);

        for deficit in [1u64, 2u64] {
            let (sk_tight, pk_tight) =
                DeterministicAnchorCrypto::keypair_for_suite(suite, "cache-bounds");
            let mut tight_cfg = base_cfg(suite, sk_tight, pk_tight, &gov);
            tight_cfg.max_log_bytes = exact_len - deficit;
            let mut tight_auth =
                FileAnchorAuthority::open(&anchor_dir, tight_cfg, DeterministicAnchorCrypto)?;
            assert_eq!(
                tight_auth.recover_torn_tail(&t),
                Err(TrustAnchorError::CapacityExceeded(
                    "persisted tenant anchor log exceeds max_log_bytes"
                ))
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn authority_requires_governance_keys_unless_explicitly_opted_out()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("munio-anchor-gov-req")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let (sk_default, pk_default) =
            DeterministicAnchorCrypto::keypair_for_suite(suite, "gov-def");
        assert!(matches!(
            FileAnchorAuthority::open(
                dir.path().join("default-reject"),
                AnchorAuthorityConfig::new(suite, sk_default)
                    .with_tail_authenticator(default_tail_auth(pk_default))
                    .with_ephemeral_in_memory_high_water_store(),
                DeterministicAnchorCrypto,
            ),
            Err(TrustAnchorError::InvalidInput(_))
        ));

        let (sk_opt_in, pk_opt_in) =
            DeterministicAnchorCrypto::keypair_for_suite(suite, "gov-opt-in");
        let opt_in_dir = dir.path().join("explicit-opt-in");
        let _auth = FileAnchorAuthority::open(
            &opt_in_dir,
            AnchorAuthorityConfig::new(suite, sk_opt_in)
                .with_explicitly_empty_governance_keys()
                .with_tail_authenticator(default_tail_auth(pk_opt_in))
                .with_ephemeral_in_memory_high_water_store(),
            DeterministicAnchorCrypto,
        )?;
        assert!(opt_in_dir.join(ANCHOR_KIND_FILE).is_file());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn authority_init_sweeps_temp_files_preserves_preexisting_files_and_validates_edges()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("munio-anchor-durability")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "dur-gov");
        let nested_root = dir.path().join("nested-a").join("anchor-root");

        // 1. Fresh nested initialization creates 0o700 directories, `tenants/`, and `.munio-anchor-kind`.
        let (sk_ok, pk_ok) = DeterministicAnchorCrypto::keypair_for_suite(suite, "dur-ok");
        let auth = FileAnchorAuthority::open(
            &nested_root,
            base_cfg(suite, sk_ok, pk_ok, &gov),
            DeterministicAnchorCrypto,
        )?;
        assert!(nested_root.join(ANCHOR_KIND_FILE).is_file());
        assert!(nested_root.join(TENANTS_DIR).is_dir());
        drop(auth);

        // 2. Re-initialization sweeps abandoned `.anchor-tmp-<pid>-<seq>` files in both root and
        //    `tenants/` while preserving unrelated pre-existing sentinel files.
        let sentinel = nested_root.join("preexisting-sentinel.txt");
        write_restricted_file(&sentinel, b"do-not-delete")?;
        let stale_root_tmp = nested_root.join(".anchor-tmp-88888-1");
        let stale_tenant_tmp = nested_root.join(TENANTS_DIR).join(".anchor-tmp-88888-2");
        write_restricted_file(&stale_root_tmp, b"tmp")?;
        write_restricted_file(&stale_tenant_tmp, b"tmp")?;
        initialize_anchor_dir(&nested_root)?;
        assert!(!stale_root_tmp.exists());
        assert!(!stale_tenant_tmp.exists());
        assert_eq!(fs::read(&sentinel).map_err(io_err)?, b"do-not-delete");

        // 3. Regular file blocking ancestor path fails closed.
        let blocker_file = dir.path().join("ancestor-file");
        write_restricted_file(&blocker_file, b"not-a-dir")?;
        assert!(matches!(
            initialize_anchor_dir(&blocker_file.join("sub").join("anchor")),
            Err(TrustAnchorError::CorruptLog(_))
        ));

        // 4. Additional fail-closed config, append-length, recover, and compaction-signer boundaries.
        let (sk_cfg1, pk_cfg1) = DeterministicAnchorCrypto::keypair_for_suite(suite, "dur-cfg");
        let (sk_cfg2, pk_cfg2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "dur-cfg");
        assert!(matches!(
            FileAnchorAuthority::open(
                dir.path().join("zero-timeout"),
                base_cfg(suite, sk_cfg1, pk_cfg1, &gov).with_lock_timeout(Duration::ZERO),
                DeterministicAnchorCrypto,
            ),
            Err(TrustAnchorError::InvalidInput(_))
        ));
        assert!(matches!(
            FileAnchorAuthority::open(
                dir.path().join("empty-gov-id"),
                AnchorAuthorityConfig::new(suite, sk_cfg2)
                    .with_excluded_governance_key_ids(vec![String::new()])
                    .with_tail_authenticator(default_tail_auth(pk_cfg2))
                    .with_ephemeral_in_memory_high_water_store(),
                DeterministicAnchorCrypto,
            ),
            Err(TrustAnchorError::InvalidInput(_))
        ));

        let edge_dir = dir.path().join("edge-ops");
        let (sk_edge1, pk_edge1) = DeterministicAnchorCrypto::keypair_for_suite(suite, "dur-edge");
        let (sk_edge2, pk_edge2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "dur-edge");
        let mut edge_auth = FileAnchorAuthority::open(
            &edge_dir,
            base_cfg(suite, sk_edge1, pk_edge1, &gov),
            DeterministicAnchorCrypto,
        )?;
        let t = tenant_a()?;
        assert!(!edge_auth.recover_torn_tail(&t)?);
        let edge_log = tenant_log_path(&edge_dir, &t);
        write_restricted_file(&edge_log, b"")?;
        assert!(!edge_auth.recover_torn_tail(&t)?);
        let (_, tenants_handle) = verify_existing_anchor_dir(&edge_dir)?;
        assert!(matches!(
            append_line_durable(&tenants_handle, &tenant_log_filename(&t), 42, b"line\n"),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        fs::remove_file(&edge_log).map_err(io_err)?;
        let e1 = make_record(t.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
        let a1 = edge_auth.append_checkpoint(e1)?;
        let e2 = make_record(t.clone(), 2, 2, 0x22, a1.checkpoint_digest);
        let _ = edge_auth.append_checkpoint(e2)?;
        drop(edge_auth);

        let mut fail_compact = FileAnchorAuthority::open(
            &edge_dir,
            base_cfg(suite, sk_edge2, pk_edge2, &gov),
            FailingSigner,
        )?;
        assert_eq!(
            fail_compact.compact_tenant_log(&t, 1),
            Err(TrustAnchorError::SigningFailed)
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn read_only_operations_never_create_lock_file_and_writer_waits_for_reader_release()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("munio-anchor-ro-wait")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "ro-gov");
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ro");
        let anchor_dir = dir.path().join("anchor");
        let mut auth = FileAnchorAuthority::open(
            &anchor_dir,
            base_cfg(suite, sk, pk.clone(), &gov).with_lock_timeout(Duration::from_millis(500)),
            DeterministicAnchorCrypto,
        )?;
        let t = tenant_a()?;
        let r1 = make_record(t.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
        let ack1 = auth.append_checkpoint(r1)?;

        // Delete `.munio-anchor.lock` and verify every read-only operation succeeds WITHOUT
        // recreating the lock file.
        let lock_path = anchor_dir.join(ANCHOR_LOCK_FILE);
        fs::remove_file(&lock_path).map_err(io_err)?;
        assert!(!lock_path.exists());

        let policy = AnchorCryptoPolicy::default_hybrid_genesis().with_governance_keys(&gov);
        let _shared = lock_anchor_dir_shared(&anchor_dir)?;
        drop(_shared);
        assert!(!lock_path.exists());
        assert_eq!(inspect_tenant_log(&anchor_dir, &t)?.entry_count, 1);
        assert!(!lock_path.exists());
        assert_eq!(
            verify_tenant_log_authenticated(
                &anchor_dir,
                &t,
                &policy,
                &pk,
                &DeterministicAnchorCrypto,
                DEFAULT_MAX_LOG_BYTES,
            )?
            .entry_count,
            1
        );
        assert!(!lock_path.exists());
        let _ = auth.read_fresh_head(&t, AnchorNonce::from_bytes([0x12; 32])?)?;
        assert!(!lock_path.exists());
        assert!(
            auth.lookup_by_digest(&t, &ack1.checkpoint_digest)?
                .is_some()
        );
        assert!(!lock_path.exists());
        assert_eq!(auth.replay_from(&t, 1)?.len(), 1);
        assert!(!lock_path.exists());

        // Recreate lock file via a second append, then hold a shared lock on a background thread
        // for 60ms while the writer waits up to 500ms and succeeds once the reader releases.
        let r2 = make_record(t.clone(), 2, 2, 0x22, ack1.checkpoint_digest);
        let ack2 = auth.append_checkpoint(r2)?;
        assert!(lock_path.exists());

        let shared_guard = lock_anchor_dir_shared(&anchor_dir)?;
        let releaser = thread::spawn(move || {
            thread::sleep(Duration::from_millis(60));
            drop(shared_guard);
        });
        let r3 = make_record(t.clone(), 3, 3, 0x33, ack2.checkpoint_digest);
        let ack3 = auth.append_checkpoint(r3)?;
        assert_eq!(ack3.coordinate.sequence, 3);
        releaser
            .join()
            .map_err(|_| TrustAnchorError::Io(String::from("reader thread panicked")))?;
        assert_eq!(auth.replay_from(&t, 1)?.len(), 3);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn unix_anchor_modes_and_permissive_umask_rejection_under_0000_and_0002()
    -> Result<(), TrustAnchorError> {
        use std::os::unix::fs::PermissionsExt as _;
        use std::process::Command;

        const CHILD_ENV: &str = "MUNIO_ANCHOR_UMASK_CHILD";
        const TEST_NAME: &str = "authority::tests::unix_anchor_modes_and_permissive_umask_rejection_under_0000_and_0002";

        let Some(umask_mode) = std::env::var_os(CHILD_ENV) else {
            let exe = std::env::current_exe().map_err(io_err)?;
            for umask_val in ["0000", "0002"] {
                let cmd_str =
                    format!("umask {umask_val} && exec \"$1\" \"$2\" --exact --nocapture");
                let output = Command::new("sh")
                    .args(["-c", &cmd_str, "sh"])
                    .arg(&exe)
                    .arg(TEST_NAME)
                    .env(CHILD_ENV, umask_val)
                    .output()
                    .map_err(io_err)?;
                assert!(
                    output.status.success(),
                    "umask {umask_val} child test failed (status {:?})\nstdout:\n{}\nstderr:\n{}",
                    output.status,
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            return Ok(());
        };

        let mode_bits = |p: &Path| -> Result<u32, TrustAnchorError> {
            Ok(fs::symlink_metadata(p)
                .map_err(io_err)?
                .permissions()
                .mode()
                & 0o777)
        };

        let dir = TempDir::new("munio-anchor-umask")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "umask-gov");
        let t = tenant_a()?;

        // Control: verify the child umask actually creates group/world-writable objects by default.
        let control_dir = dir.path().join("control-dir");
        fs::create_dir(&control_dir).map_err(io_err)?;
        let expected_control_dir = if umask_mode == "0000" { 0o777 } else { 0o775 };
        assert_eq!(mode_bits(&control_dir)?, expected_control_dir);
        let control_file = dir.path().join("control-file");
        fs::write(&control_file, b"x").map_err(io_err)?;
        let expected_control_file = if umask_mode == "0000" { 0o666 } else { 0o664 };
        assert_eq!(mode_bits(&control_file)?, expected_control_file);

        // 1. Fresh nested FileAnchorAuthority creates `0o700` dirs and `0o600` files regardless of umask.
        let anchor_root = dir.path().join("fresh-parent").join("anchor-root");
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "umask-ok");
        let mut auth = FileAnchorAuthority::open(
            &anchor_root,
            base_cfg(suite, sk, pk, &gov),
            DeterministicAnchorCrypto,
        )?;
        let r1 = make_record(t.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
        let ack1 = auth.append_checkpoint(r1)?;
        let r2 = make_record(t.clone(), 2, 2, 0x22, ack1.checkpoint_digest);
        let _ = auth.append_checkpoint(r2)?;
        assert_eq!(auth.compact_tenant_log(&t, 1)?, 1);

        assert_eq!(mode_bits(&dir.path().join("fresh-parent"))?, 0o700);
        assert_eq!(mode_bits(&anchor_root)?, 0o700);
        assert_eq!(mode_bits(&anchor_root.join(TENANTS_DIR))?, 0o700);
        assert_eq!(mode_bits(&anchor_root.join(ANCHOR_KIND_FILE))?, 0o600);
        assert_eq!(mode_bits(&anchor_root.join(ANCHOR_LOCK_FILE))?, 0o600);
        assert_eq!(mode_bits(&tenant_log_path(&anchor_root, &t))?, 0o600);

        // 2. Pre-existing group/world-writable directory MUST fail closed on open without
        //    mutating or deleting pre-existing files inside it.
        let permissive_dir = dir.path().join("permissive-root");
        fs::create_dir(&permissive_dir).map_err(io_err)?;
        let sentinel = permissive_dir.join("keep-me.txt");
        fs::write(&sentinel, b"untouched").map_err(io_err)?;
        let (sk_bad, pk_bad) = DeterministicAnchorCrypto::keypair_for_suite(suite, "umask-bad");
        assert!(matches!(
            FileAnchorAuthority::open(
                &permissive_dir,
                base_cfg(suite, sk_bad, pk_bad, &gov),
                DeterministicAnchorCrypto,
            ),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        assert_eq!(fs::read(&sentinel).map_err(io_err)?, b"untouched");

        // 3. Replacing the tenant log with a group/world-writable file MUST fail closed on the
        //    next append (even with a warm tail cache) and on read-only inspect.
        let log_path = tenant_log_path(&anchor_root, &t);
        let saved_log = fs::read(&log_path).map_err(io_err)?;
        fs::remove_file(&log_path).map_err(io_err)?;
        fs::write(&log_path, &saved_log).map_err(io_err)?;
        assert_ne!(mode_bits(&log_path)? & 0o022, 0);
        let r3 = make_record(t.clone(), 3, 3, 0x33, ack1.checkpoint_digest);
        assert!(matches!(
            auth.append_checkpoint(r3),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        assert!(matches!(
            inspect_tenant_log(&anchor_root, &t),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn mutation_hardening_anchor_handle_hwm_cache_and_init_rollback() -> Result<(), TrustAnchorError>
    {
        use crate::fs_guard::fault_injection;

        // 1. `tenants_dir_stat_matches` checks all three conjuncts independently.
        let base_dir_stat = ChildStat {
            mode: 0o700,
            uid: 501,
            dev: 10,
            ino: 20,
            size: 0,
            mtime_sec: 0,
            mtime_nsec: 0,
            is_dir: true,
            is_file: false,
            is_symlink: false,
        };
        assert!(tenants_dir_stat_matches(&base_dir_stat, 10, 20));
        let mut sym_stat = base_dir_stat;
        sym_stat.is_symlink = true;
        assert!(!tenants_dir_stat_matches(&sym_stat, 10, 20));
        let mut file_stat = base_dir_stat;
        file_stat.is_dir = false;
        assert!(!tenants_dir_stat_matches(&file_stat, 10, 20));
        assert!(!tenants_dir_stat_matches(&base_dir_stat, 10, 21));

        // 2. `torn_tail_file_unchanged` checks identity and length independently.
        let base_file_stat = ChildStat {
            mode: 0o600,
            uid: 501,
            dev: 10,
            ino: 30,
            size: 128,
            mtime_sec: 0,
            mtime_nsec: 0,
            is_dir: false,
            is_file: true,
            is_symlink: false,
        };
        assert!(torn_tail_file_unchanged(
            &base_file_stat,
            &base_file_stat,
            128
        ));
        assert!(!torn_tail_file_unchanged(
            &base_file_stat,
            &base_file_stat,
            127
        ));
        let mut swapped_file_stat = base_file_stat;
        swapped_file_stat.ino = 31;
        assert!(!torn_tail_file_unchanged(
            &base_file_stat,
            &swapped_file_stat,
            128
        ));

        // 3. `initialize_anchor_dir_locked_handles` rolls back newly created `tenants/` on
        //    pre-rename failure, while preserving pre-existing `tenants/`.
        let dir = TempDir::new("munio-anchor-init-rb")?;
        {
            let _guard = fault_injection::arm();
            let fresh_root = dir.path().join("fresh");
            fault_injection::fail_next_temp_syncs(1);
            assert!(matches!(
                initialize_anchor_dir_locked_with_timeout(&fresh_root, Duration::from_secs(2)),
                Err(TrustAnchorError::Io(_))
            ));
            assert!(
                !fresh_root.join(TENANTS_DIR).exists(),
                "newly created tenants/ must be removed if kind-marker commit fails"
            );

            let pre_root = dir.path().join("preexisting");
            let pre_handle = TrustedDirHandle::open_or_create_dir(&pre_root)?;
            let _ = pre_handle.open_or_create_subdir(TENANTS_DIR)?;
            drop(pre_handle);
            fault_injection::fail_next_temp_syncs(1);
            assert!(matches!(
                initialize_anchor_dir_locked_with_timeout(&pre_root, Duration::from_secs(2)),
                Err(TrustAnchorError::Io(_))
            ));
            assert!(
                pre_root.join(TENANTS_DIR).is_dir(),
                "pre-existing tenants/ must be preserved if kind-marker commit fails"
            );
        }

        // 4. `check_cached_tail_for_append` invalidates warm tail cache when EITHER sequence
        //    OR digest diverges in the external high-water store.
        struct MutableHwmStore(std::sync::Mutex<Option<TenantHighWater>>);
        impl TenantHighWaterStore for MutableHwmStore {
            fn load(
                &self,
                _tenant_id: &TenantId,
            ) -> Result<Option<TenantHighWater>, TrustAnchorError> {
                Ok(*self
                    .0
                    .lock()
                    .map_err(|_| TrustAnchorError::Io(String::from("poisoned")))?)
            }
            fn record(
                &self,
                _tenant_id: &TenantId,
                hwm: TenantHighWater,
            ) -> Result<(), TrustAnchorError> {
                *self
                    .0
                    .lock()
                    .map_err(|_| TrustAnchorError::Io(String::from("poisoned")))? = Some(hwm);
                Ok(())
            }
        }

        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "hwm-cache-gov");
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hwm-cache-ok");
        let t = tenant_a()?;
        let hwm_store = Arc::new(MutableHwmStore(std::sync::Mutex::new(None)));
        let mut cfg = base_cfg(suite, sk, pk, &gov);
        cfg.high_water_store = Some(hwm_store.clone());
        let cache_root = dir.path().join("hwm-cache");
        let mut auth = FileAnchorAuthority::open(&cache_root, cfg, DeterministicAnchorCrypto)?;

        let r1 = make_record(t.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
        let ack1 = auth.append_checkpoint(r1)?;

        // Case A: same sequence (1), different digest -> warm cache invalidated -> Conflict.
        let mut forged_bytes = *ack1.checkpoint_digest.as_bytes();
        forged_bytes[0] ^= 0xff;
        let forged_digest = Sha512Digest::from_bytes(forged_bytes);
        hwm_store.record(
            &t,
            TenantHighWater {
                sequence: 1,
                checkpoint_digest: forged_digest,
            },
        )?;
        let r2 = make_record(t.clone(), 2, 2, 0x22, ack1.checkpoint_digest);
        assert_eq!(
            auth.append_checkpoint(r2.clone()),
            Err(TrustAnchorError::Conflict { sequence: 1 })
        );

        // Restore valid HWM and warm the cache with sequence 2.
        hwm_store.record(
            &t,
            TenantHighWater {
                sequence: 1,
                checkpoint_digest: ack1.checkpoint_digest,
            },
        )?;
        let ack2 = auth.append_checkpoint(r2)?;

        // Case B: higher sequence (3), SAME digest as seq 2 -> warm cache invalidated -> SequenceRegression.
        hwm_store.record(
            &t,
            TenantHighWater {
                sequence: 3,
                checkpoint_digest: ack2.checkpoint_digest,
            },
        )?;
        let r3 = make_record(t.clone(), 3, 3, 0x33, ack2.checkpoint_digest);
        assert_eq!(
            auth.append_checkpoint(r3),
            Err(TrustAnchorError::SequenceRegression {
                current: 3,
                candidate: 2,
            })
        );

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn hardening_regressions_cover_init_post_sync_hwm_line_cap_replay_and_isolation()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("munio-anchor-hardening")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "hard-gov");
        let t = tenant_a()?;
        let policy = AnchorCryptoPolicy::default_hybrid_genesis().with_governance_keys(&gov);

        // 1. Fresh initialization refuses unexpected pre-existing entries AND non-empty `tenants/`
        //    without dropping `.munio-anchor.lock` or `.munio-anchor-kind`.
        let populated = dir.path().join("populated-root");
        create_restricted_dir(&populated).map_err(io_err)?;
        write_restricted_file(&populated.join("stranger.txt"), b"hello")?;
        assert!(matches!(
            initialize_anchor_dir(&populated),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        assert!(!populated.join(ANCHOR_LOCK_FILE).exists());
        assert!(!populated.join(ANCHOR_KIND_FILE).exists());

        let populated_tenants = dir.path().join("populated-tenants");
        create_restricted_dir(&populated_tenants).map_err(io_err)?;
        create_restricted_dir(&populated_tenants.join(TENANTS_DIR)).map_err(io_err)?;
        write_restricted_file(&populated_tenants.join(TENANTS_DIR).join("old.log"), b"x")?;
        assert!(matches!(
            initialize_anchor_dir(&populated_tenants),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        assert!(!populated_tenants.join(ANCHOR_KIND_FILE).exists());

        // 2. Pre-rename temp sync failure removes newly created empty `tenants/`, while
        //    post-commit directory sync failure on `.munio-anchor-kind` MUST preserve `tenants/`
        //    so a subsequent `initialize_anchor_dir` succeeds cleanly.
        {
            let _guard = crate::fs_guard::fault_injection::arm();
            let pre_fail_root = dir.path().join("pre-rename-init-fail");
            create_restricted_dir(&pre_fail_root).map_err(io_err)?;
            crate::fs_guard::fault_injection::fail_next_temp_syncs(1);
            assert!(matches!(
                initialize_anchor_dir(&pre_fail_root),
                Err(TrustAnchorError::Io(_))
            ));
            assert!(!pre_fail_root.join(ANCHOR_KIND_FILE).exists());
            assert!(!pre_fail_root.join(TENANTS_DIR).exists());
        }

        {
            let _guard = crate::fs_guard::fault_injection::arm();
            let pcs_root = dir.path().join("post-commit-sync-preserved");
            create_restricted_dir(&pcs_root).map_err(io_err)?;
            // Pre-create `.munio-anchor.lock` so `initialize_anchor_dir` performs exactly:
            // dir sync #0 for creating `tenants/`, then dir sync #1 AFTER renaming
            // `.munio-anchor-kind` into place (returning `PostCommitSyncFailed`).
            let pcs_handle = TrustedDirHandle::open_existing(&pcs_root)?;
            drop(pcs_handle.open_or_create_file_rw(ANCHOR_LOCK_FILE)?);
            crate::fs_guard::fault_injection::fail_dir_sync_after(1);
            assert!(matches!(
                initialize_anchor_dir(&pcs_root),
                Err(TrustAnchorError::PostCommitSyncFailed(_))
            ));
            assert!(pcs_root.join(ANCHOR_KIND_FILE).is_file());
            assert!(pcs_root.join(TENANTS_DIR).is_dir());
            initialize_anchor_dir(&pcs_root)?;
        }

        // 3. `AnchorAuthorityConfig::new` requires explicit `high_water_store` configuration.
        let (sk_no_hwm, pk_no_hwm) = DeterministicAnchorCrypto::keypair_for_suite(suite, "no-hwm");
        assert!(matches!(
            FileAnchorAuthority::open(
                dir.path().join("no-hwm"),
                AnchorAuthorityConfig::new(suite, sk_no_hwm)
                    .with_excluded_governance_key_ids(gov_ids(&gov))
                    .with_tail_authenticator(default_tail_auth(pk_no_hwm)),
                DeterministicAnchorCrypto,
            ),
            Err(TrustAnchorError::InvalidInput(_))
        ));

        // 4. `verify_chain` with foreign caller keys MUST fail closed under the authority's own
        //    keys and MUST NEVER poison the authority's high-water store.
        let (sk_real, pk_real) = DeterministicAnchorCrypto::keypair_for_suite(suite, "real-auth");
        let (sk_foreign, pk_foreign) =
            DeterministicAnchorCrypto::keypair_for_suite(suite, "foreign-auth");
        let real_hwm = Arc::new(InMemoryHighWaterStore::new());
        let foreign_root = dir.path().join("foreign-src");
        let mut foreign_auth = FileAnchorAuthority::open(
            &foreign_root,
            base_cfg(suite, sk_foreign, pk_foreign.clone(), &gov),
            DeterministicAnchorCrypto,
        )?;
        let f1 = make_record(t.clone(), 1, 1, 0x41, GENESIS_PREV_DIGEST);
        let _ = foreign_auth.append_checkpoint(f1)?;

        let real_root = dir.path().join("real-auth");
        let mut real_cfg = base_cfg(suite, sk_real, pk_real.clone(), &gov);
        real_cfg.high_water_store = Some(Arc::clone(&real_hwm) as _);
        let real_auth = FileAnchorAuthority::open(&real_root, real_cfg, DeterministicAnchorCrypto)?;
        // Plant the foreign-signed tenant log into `real_root`.
        let foreign_bytes = fs::read(tenant_log_path(&foreign_root, &t)).map_err(io_err)?;
        write_restricted_file(&tenant_log_path(&real_root, &t), &foreign_bytes)?;
        assert!(
            real_auth
                .verify_chain(&t, &policy, &pk_foreign, &DeterministicAnchorCrypto)
                .is_err()
        );
        assert_eq!(real_hwm.load(&t)?, None);

        // 5. Line-count bound rejects tiny-line floods before decoding/allocating entries.
        let flood = "x\n".repeat(12);
        assert_eq!(
            parse_and_validate_tenant_log_bytes(&t, flood.as_bytes(), 4).err(),
            Some(TrustAnchorError::CapacityExceeded(
                "anchor log exceeds maximum line count"
            ))
        );

        // 5b. Crash-recovery / concurrent-init invariant: when `.munio-anchor.lock` already exists
        //     alongside an abandoned `.anchor-tmp-*` file (before `.munio-anchor-kind` was written),
        //     initialization MUST defer the allowlist check until after acquiring the exclusive
        //     lock, sweep the temp file, and succeed — whereas a genuine foreign file next to
        //     `.munio-anchor.lock` still fails closed under the lock.
        let crashed_init_root = dir.path().join("crashed-init-recover");
        create_restricted_dir(&crashed_init_root).map_err(io_err)?;
        write_restricted_file(&crashed_init_root.join(ANCHOR_LOCK_FILE), b"")?;
        write_restricted_file(&crashed_init_root.join(".anchor-tmp-99999-1"), b"partial")?;
        let _recovered_lock = initialize_anchor_dir_locked(&crashed_init_root)?;
        assert!(!crashed_init_root.join(".anchor-tmp-99999-1").exists());
        assert!(crashed_init_root.join(ANCHOR_KIND_FILE).exists());

        let locked_foreign_root = dir.path().join("locked-foreign-reject");
        create_restricted_dir(&locked_foreign_root).map_err(io_err)?;
        write_restricted_file(&locked_foreign_root.join(ANCHOR_LOCK_FILE), b"")?;
        write_restricted_file(&locked_foreign_root.join("foreign.txt"), b"x")?;
        assert_eq!(
            initialize_anchor_dir_locked(&locked_foreign_root).err(),
            Some(TrustAnchorError::CorruptLog(
                "cannot initialize anchor directory with unexpected pre-existing entries"
            ))
        );

        // 6. `replay_from` verifies EVERY returned entry's co-signature (not just the tail), and
        //    `verify_tenant_log_authenticated_with_high_water` catches whole-file rollback.
        let (sk_rep, pk_rep) = DeterministicAnchorCrypto::keypair_for_suite(suite, "replay-auth");
        let rep_root = dir.path().join("replay-auth");
        let mut rep_auth = FileAnchorAuthority::open(
            &rep_root,
            base_cfg(suite, sk_rep, pk_rep.clone(), &gov),
            DeterministicAnchorCrypto,
        )?;
        let e1 = make_record(t.clone(), 1, 1, 0x01, GENESIS_PREV_DIGEST);
        let a1 = rep_auth.append_checkpoint(e1)?;
        let snap_after_1 = fs::read(tenant_log_path(&rep_root, &t)).map_err(io_err)?;
        let e2 = make_record(t.clone(), 2, 2, 0x02, a1.checkpoint_digest);
        let _a2 = rep_auth.append_checkpoint(e2)?;
        let snap_after_2 = fs::read(tenant_log_path(&rep_root, &t)).map_err(io_err)?;

        // Exact max-entry capacity boundary without a rollover header: 1 entry fits under
        // `max_entries = 1`, while 2 entries fail closed with `CapacityExceeded`.
        assert_eq!(standalone_max_entries_for_budget(0), 2);
        assert_eq!(standalone_max_entries_for_budget(512), 2);
        assert_eq!(standalone_max_entries_for_budget(1024), 4);
        assert_eq!(standalone_max_entries_for_budget(2560), 10);
        let parsed_exact = parse_and_validate_tenant_log_bytes(&t, &snap_after_1, 1)?;
        assert_eq!(parsed_exact.entries.len(), 1);
        assert_eq!(
            parse_and_validate_tenant_log_bytes(&t, &snap_after_2, 1).err(),
            Some(TrustAnchorError::CapacityExceeded(
                "tenant anchor log exceeds max_entries_per_tenant"
            ))
        );

        let ext_hwm = InMemoryHighWaterStore::new();
        let verified_2 = verify_tenant_log_authenticated_with_high_water(
            &rep_root,
            &t,
            &policy,
            &pk_rep,
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            Some(&ext_hwm),
        )?;
        assert_eq!(verified_2.entry_count, 2);

        // Corrupt a signature byte in entry 1 (while keeping entry 2 and the hash chain intact):
        // tail authentication passes, but `replay_from(&t, 1)` MUST fail closed!
        let full_text = fs::read_to_string(tenant_log_path(&rep_root, &t)).map_err(io_err)?;
        let mut lines: Vec<String> = full_text.lines().map(String::from).collect();
        let mut fields: Vec<String> = lines[0].split('|').map(String::from).collect();
        let last_idx = fields.len() - 1;
        let mut sig_chars: Vec<char> = fields[last_idx].chars().collect();
        let last_ch = sig_chars.len() - 1;
        sig_chars[last_ch] = if sig_chars[last_ch] == '0' { '1' } else { '0' };
        fields[last_idx] = sig_chars.into_iter().collect();
        lines[0] = fields.join("|");
        let tampered_log = format!("{}\n", lines.join("\n"));
        write_restricted_file(&tenant_log_path(&rep_root, &t), tampered_log.as_bytes())?;
        assert!(rep_auth.replay_from(&t, 1).is_err());

        // Whole-file rollback to seq 1 is caught by `verify_tenant_log_authenticated_with_high_water`.
        write_restricted_file(&tenant_log_path(&rep_root, &t), &snap_after_1)?;
        assert_eq!(
            verify_tenant_log_authenticated_with_high_water(
                &rep_root,
                &t,
                &policy,
                &pk_rep,
                &DeterministicAnchorCrypto,
                DEFAULT_MAX_LOG_BYTES,
                Some(&ext_hwm),
            ),
            Err(TrustAnchorError::SequenceRegression {
                current: 2,
                candidate: 1,
            })
        );

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn open_rejects_each_invalid_signing_key_condition_independently()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("open-signing-keys-validation")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "open-val-gov");
        let expected_err = Some(TrustAnchorError::InvalidInput(
            "signing_keys must match suite component algorithms in exact order",
        ));

        // 1. Truncated signing_keys where the prefix still matches expected_algs[0]
        //    (and matching tail_authenticator so the later check cannot mask line 1324).
        let (mut short_sk, mut short_pk) =
            DeterministicAnchorCrypto::keypair_for_suite(suite, "open-val-short");
        short_sk.truncate(1);
        short_pk.truncate(1);
        assert_eq!(
            FileAnchorAuthority::open(
                dir.path().join("short"),
                base_cfg(suite, short_sk, short_pk, &gov),
                DeterministicAnchorCrypto,
            )
            .err(),
            expected_err
        );

        // 2. Right length, non-empty key_id and secret_key, but wrong algorithm on component 0.
        let (mut bad_alg_sk, mut bad_alg_pk) =
            DeterministicAnchorCrypto::keypair_for_suite(suite, "open-val-alg");
        bad_alg_sk[0].algorithm = String::from("wrong-alg");
        bad_alg_pk[0].algorithm = String::from("wrong-alg");
        assert_eq!(
            FileAnchorAuthority::open(
                dir.path().join("bad-alg"),
                base_cfg(suite, bad_alg_sk, bad_alg_pk, &gov),
                DeterministicAnchorCrypto,
            )
            .err(),
            expected_err
        );

        // 3. Right length and algorithm, non-empty secret_key, but empty key_id on component 0.
        let (mut empty_kid_sk, mut empty_kid_pk) =
            DeterministicAnchorCrypto::keypair_for_suite(suite, "open-val-kid");
        empty_kid_sk[0].key_id.clear();
        empty_kid_pk[0].key_id.clear();
        assert_eq!(
            FileAnchorAuthority::open(
                dir.path().join("empty-kid"),
                base_cfg(suite, empty_kid_sk, empty_kid_pk, &gov),
                DeterministicAnchorCrypto,
            )
            .err(),
            expected_err
        );

        // 4. Right length, algorithm, and non-empty key_id, but empty secret_key on component 0.
        let (mut empty_sk, empty_sk_pk) =
            DeterministicAnchorCrypto::keypair_for_suite(suite, "open-val-sk");
        empty_sk[0].secret_key = munio_custody::secret::SecretVec::new(Vec::new());
        assert_eq!(
            FileAnchorAuthority::open(
                dir.path().join("empty-sk"),
                base_cfg(suite, empty_sk, empty_sk_pk, &gov),
                DeterministicAnchorCrypto,
            )
            .err(),
            expected_err
        );

        Ok(())
    }
}

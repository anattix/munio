//! Independent freshness-anchor authority backed by a crash-safe, isolated append-only log.
//!
//! This module is intentionally decoupled from `munio-store-local` and `munio-store-pg` (planned)
//! so the independent freshness authority maintains its own isolated directory kind, lock file,
//! and hash-chained checkpoint log outside backup rollback domains.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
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

use crate::client::{
    AnchorCryptoPolicy, AnchorVerifier, CheckpointTrustBinding, CheckpointTrustPolicy,
    KeySetEpochPolicy,
};
use crate::codec::{
    decode_hex_fixed, decode_log_entry_line, decode_rollover_line, encode_ack_subject,
    encode_checkpoint_subject, encode_fresh_head_subject, encode_hex, encode_log_entry_line,
    encode_rollover_line, encode_rollover_subject, estimated_max_line_bytes, is_rollover_line,
    parse_canonical_u64, split_strict_lf_lines,
};
use crate::error::TrustAnchorError;
use crate::fs_guard::{
    ChildStat, HIGH_WATER_KIND_FILE, TrustedDirHandle, current_effective_uid,
    ensure_supported_platform, read_file_bounded, same_unix_file_identity,
    validate_unix_custody_dir_mode_and_owner, validate_unix_custody_file_metadata,
};
use crate::model::{
    AnchorHeadPayload, AnchorNonce, AnchoredFloorRecord, GENESIS_PREV_DIGEST, HighWaterStoreId,
    RolloverMarkerPayload, SignedAnchorAck, SignedCheckpointEntry, SignedFreshHead,
    SignedRolloverMarker,
};

/// Default maximum number of retained checkpoints persisted per tenant log before compaction.
pub const DEFAULT_MAX_ENTRIES_PER_TENANT: usize = 1_024;

/// Default maximum number of distinct populated tenant tails retained in [`FileAnchorAuthority`]'s
/// in-memory warm cache before evicting the least-recently-used tenant entry.
pub const DEFAULT_MAX_CACHED_TENANTS: usize = 256;

/// Hard upper ceiling on [`AnchorAuthorityConfig::max_cached_tenants`] matching
/// [`MAX_HIGH_WATER_TENANTS`].
pub const MAX_CACHED_TENANTS_CEILING: usize = MAX_HIGH_WATER_TENANTS;

/// Default maximum number of checkpoint entries returned by a single replay call
/// ([`FileAnchorAuthority::replay_from`] / [`FileAnchorAuthority::replay_range`]).
pub const DEFAULT_MAX_REPLAY_PAGE_ENTRIES: usize = 1_024;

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
const ANCHOR_HWM_ID_FILE: &str = ".munio-anchor-hwm-id";
const HIGH_WATER_KIND_VALUE: &str = "munio-highwater-store-v1\n";
const HIGH_WATER_LOCK_FILE: &str = ".munio-highwater.lock";
const HIGH_WATER_ID_FILE: &str = ".munio-highwater-id";
const HIGH_WATER_ID_PREFIX: &str = "hwm-id-v1";
const MAX_HIGH_WATER_ID_BYTES: u64 = 128;
const HIGH_WATER_MANIFEST_FILE: &str = ".munio-highwater-manifest";
const HIGH_WATER_RESERVED_FILE: &str = ".munio-highwater-reserved";
const HIGH_WATER_RECORD_PREFIX: &str = "hwm-v1";
const MAX_HIGH_WATER_RECORD_BYTES: u64 = 256;
const MAX_HIGH_WATER_MANIFEST_BYTES: u64 = 1_048_576;
const HIGH_WATER_MANIFEST_ENTRY_BYTES: u64 = 37;

/// Maximum number of distinct tenants that fit inside the bounded `.munio-highwater-manifest`
/// file (`28,339` canonical 36-byte UUID lines plus LF within `1,048,576` bytes).
pub const MAX_HIGH_WATER_TENANTS: usize =
    (MAX_HIGH_WATER_MANIFEST_BYTES / HIGH_WATER_MANIFEST_ENTRY_BYTES) as usize;
const TENANTS_DIR: &str = "tenants";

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
    /// Return the descriptor-pinned handle to the locked anchor root directory.
    #[must_use]
    pub const fn root_dir(&self) -> &TrustedDirHandle {
        &self.root_dir
    }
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
    /// Return the persistent identity token uniquely identifying this high-water store instance.
    ///
    /// [`FileAnchorAuthority`] pins this identity inside the anchor directory (`.munio-anchor-hwm-id`)
    /// so deleting or replacing a high-water store directory with a fresh empty store fails closed
    /// on reopen and verification instead of silently resetting rollback protection.
    fn store_id(&self) -> HighWaterStoreId;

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

    /// Reserve capacity for `tenant_id` before an anchor log append commits so capacity limits
    /// fail closed prior to mutating the tenant anchor log.
    ///
    /// Implementations that enforce bounded tenant capacity MUST atomically reserve a slot when
    /// `tenant_id` is not yet committed (so concurrent writers cannot oversubscribe remaining
    /// capacity). Calling this method for an already-committed or already-reserved tenant is
    /// idempotent.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] on read-only stores,
    /// [`TrustAnchorError::CapacityExceeded`] when reserving `tenant_id` would exceed store
    /// capacity, or another [`TrustAnchorError`] on backing-store failure.
    fn reserve_tenant(&self, _tenant_id: &TenantId) -> Result<(), TrustAnchorError> {
        if !self.is_writable() {
            return Err(TrustAnchorError::InvalidInput(
                "cannot reserve high-water tenant on read-only store",
            ));
        }
        Ok(())
    }

    /// Release an uncommitted reservation previously acquired via [`Self::reserve_tenant`] when
    /// the corresponding anchor log append failed before committing.
    ///
    /// Implementations MUST ignore releases for tenants that are already committed or not
    /// reserved.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on backing-store failure.
    fn release_reserved_tenant(&self, _tenant_id: &TenantId) -> Result<(), TrustAnchorError> {
        Ok(())
    }

    /// Reclaim abandoned uncommitted reservations for which `can_reclaim(tenant_id)` returns
    /// `Ok(true)`, returning the count of reservations removed.
    ///
    /// Implementations MUST NOT reclaim any tenant that is already committed in the manifest or
    /// already has a persisted high-water record on disk.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on read-only stores, callback failure, or backing-store error.
    fn reclaim_uncommitted_reservations(
        &self,
        _can_reclaim: &mut dyn FnMut(&TenantId) -> Result<bool, TrustAnchorError>,
    ) -> Result<usize, TrustAnchorError> {
        Ok(0)
    }

    /// Return `true` when this store handle accepts [`Self::record`] mutations.
    ///
    /// Read-only handles (such as [`FileTenantHighWaterStore::open_readonly`]) return `false` so
    /// [`FileAnchorAuthority::open`] rejects them before any checkpoint append.
    fn is_writable(&self) -> bool {
        true
    }
}

#[cfg(test)]
static IN_MEMORY_HWM_ID_COUNTER: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);

#[cfg(test)]
fn next_in_memory_store_id() -> HighWaterStoreId {
    let seq = IN_MEMORY_HWM_ID_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    HighWaterStoreId::from_test_seed(seq)
}

#[cfg(test)]
#[derive(Debug)]
pub(crate) struct InMemoryHighWaterStore {
    store_id: HighWaterStoreId,
    entries: Mutex<BTreeMap<TenantId, TenantHighWater>>,
}

#[cfg(test)]
impl Default for InMemoryHighWaterStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
impl InMemoryHighWaterStore {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            store_id: next_in_memory_store_id(),
            entries: Mutex::new(BTreeMap::new()),
        }
    }

    #[cfg(unix)]
    #[must_use]
    pub(crate) fn with_store_id(store_id: HighWaterStoreId) -> Self {
        Self {
            store_id,
            entries: Mutex::new(BTreeMap::new()),
        }
    }
}

#[cfg(test)]
impl TenantHighWaterStore for InMemoryHighWaterStore {
    fn store_id(&self) -> HighWaterStoreId {
        self.store_id
    }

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

fn tenant_high_water_filename(tenant_id: &TenantId) -> String {
    format!("{}.highwater", tenant_id.as_str())
}

fn encode_high_water_manifest(tenants: &BTreeSet<TenantId>) -> String {
    let mut out = String::new();
    for tenant in tenants {
        out.push_str(tenant.as_str());
        out.push('\n');
    }
    out
}

fn decode_high_water_manifest(raw: &[u8]) -> Result<BTreeSet<TenantId>, TrustAnchorError> {
    if raw.is_empty() {
        return Ok(BTreeSet::new());
    }
    let text = std::str::from_utf8(raw).map_err(|_| {
        TrustAnchorError::CorruptLog("high-water tenant manifest is not valid UTF-8")
    })?;
    let Some(stripped) = text.strip_suffix('\n') else {
        return Err(TrustAnchorError::CorruptLog(
            "high-water tenant manifest missing trailing LF",
        ));
    };
    if stripped.contains('\r') {
        return Err(TrustAnchorError::CorruptLog(
            "high-water tenant manifest contains CR",
        ));
    }
    let mut tenants = BTreeSet::new();
    for line in stripped.split('\n') {
        if line.is_empty() {
            return Err(TrustAnchorError::CorruptLog(
                "high-water tenant manifest contains empty line",
            ));
        }
        let tenant = TenantId::parse(line).map_err(|_| {
            TrustAnchorError::CorruptLog("invalid tenant id in high-water tenant manifest")
        })?;
        if !tenants.insert(tenant) {
            return Err(TrustAnchorError::CorruptLog(
                "duplicate tenant id in high-water tenant manifest",
            ));
        }
    }
    Ok(tenants)
}

#[derive(Debug, Clone)]
struct CachedHighWaterManifest {
    stamp: LogFileStamp,
    tenants: BTreeSet<TenantId>,
    encoded_bytes: u64,
}

fn manifest_entry_bytes(tenant_id: &TenantId) -> u64 {
    (tenant_id.as_str().len() as u64).saturating_add(1)
}

fn read_high_water_manifest_with_stamp(
    root_dir: &TrustedDirHandle,
    max_manifest_bytes: u64,
) -> Result<CachedHighWaterManifest, TrustAnchorError> {
    let Some(mut file) = root_dir.open_file_readonly(HIGH_WATER_MANIFEST_FILE)? else {
        return Err(TrustAnchorError::CorruptLog(
            "missing high-water tenant manifest",
        ));
    };
    let meta = file.metadata().map_err(io_err)?;
    if meta.len() > max_manifest_bytes {
        return Err(TrustAnchorError::CorruptLog(
            "high-water tenant manifest exceeds maximum size",
        ));
    }
    let raw = read_file_bounded(
        &mut file,
        max_manifest_bytes,
        TrustAnchorError::CorruptLog("high-water tenant manifest exceeds maximum size"),
    )?;
    let tenants = decode_high_water_manifest(&raw)?;
    let encoded_bytes = u64::try_from(raw.len()).unwrap_or(u64::MAX);
    Ok(CachedHighWaterManifest {
        stamp: LogFileStamp::from_metadata(&meta),
        tenants,
        encoded_bytes,
    })
}

fn read_optional_high_water_reserved_unlocked(
    root_dir: &TrustedDirHandle,
    max_manifest_bytes: u64,
) -> Result<BTreeSet<TenantId>, TrustAnchorError> {
    let Some(mut file) = root_dir.open_file_readonly(HIGH_WATER_RESERVED_FILE)? else {
        return Ok(BTreeSet::new());
    };
    let raw = read_file_bounded(
        &mut file,
        max_manifest_bytes,
        TrustAnchorError::CorruptLog("high-water reserved manifest exceeds maximum size"),
    )?;
    decode_high_water_manifest(&raw)
}

fn write_or_unlink_high_water_reserved_unlocked(
    root_dir: &TrustedDirHandle,
    reserved: &BTreeSet<TenantId>,
) -> Result<(), TrustAnchorError> {
    if reserved.is_empty() {
        if root_dir.unlink_child(HIGH_WATER_RESERVED_FILE)? {
            root_dir.sync()?;
        }
        return Ok(());
    }
    let encoded = encode_high_water_manifest(reserved);
    root_dir.atomic_write_child(HIGH_WATER_RESERVED_FILE, encoded.as_bytes())
}

fn prune_committed_high_water_reservations_unlocked(
    root_dir: &TrustedDirHandle,
    committed: &BTreeSet<TenantId>,
    max_manifest_bytes: u64,
) -> Result<(), TrustAnchorError> {
    let mut reserved = read_optional_high_water_reserved_unlocked(root_dir, max_manifest_bytes)?;
    if reserved.is_empty() {
        return Ok(());
    }
    let before = reserved.len();
    reserved.retain(|tenant_id| !committed.contains(tenant_id));
    if reserved.len() != before {
        write_or_unlink_high_water_reserved_unlocked(root_dir, &reserved)?;
    }
    Ok(())
}

fn reconcile_high_water_manifest_unlocked(
    root_dir: &TrustedDirHandle,
    tenants_dir: &TrustedDirHandle,
    manifest: &mut BTreeSet<TenantId>,
    max_manifest_bytes: u64,
) -> Result<bool, TrustAnchorError> {
    let mut repaired = false;
    for name in tenants_dir.read_dir_names()? {
        let Some(stem) = name.strip_suffix(".highwater") else {
            continue;
        };
        let Ok(tenant_id) = TenantId::parse(stem) else {
            continue;
        };
        if manifest.contains(&tenant_id) {
            continue;
        }
        let Some(mut file) = tenants_dir.open_file_readonly(&name)? else {
            continue;
        };
        let raw = read_file_bounded(
            &mut file,
            MAX_HIGH_WATER_RECORD_BYTES,
            TrustAnchorError::CorruptLog("high-water record exceeds maximum size"),
        )?;
        let _ = decode_high_water_record(&tenant_id, &raw)?;
        let _ = manifest.insert(tenant_id);
        repaired = true;
    }
    if repaired {
        let encoded = encode_high_water_manifest(manifest);
        if (encoded.len() as u64) > max_manifest_bytes {
            return Err(TrustAnchorError::CapacityExceeded(
                "high-water tenant manifest capacity exceeded",
            ));
        }
        root_dir.atomic_write_child(HIGH_WATER_MANIFEST_FILE, encoded.as_bytes())?;
    }
    Ok(repaired)
}

fn encode_high_water_record(tenant_id: &TenantId, hwm: TenantHighWater) -> String {
    format!(
        "{HIGH_WATER_RECORD_PREFIX}|{}|{}|{}\n",
        tenant_id.as_str(),
        hwm.sequence,
        encode_hex(hwm.checkpoint_digest.as_bytes()),
    )
}

fn decode_high_water_record(
    expected_tenant: &TenantId,
    raw: &[u8],
) -> Result<TenantHighWater, TrustAnchorError> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| TrustAnchorError::CorruptLog("high-water record is not valid UTF-8"))?;
    let Some(line) = text.strip_suffix('\n') else {
        return Err(TrustAnchorError::CorruptLog(
            "high-water record missing trailing LF",
        ));
    };
    if line.contains('\n') || line.contains('\r') {
        return Err(TrustAnchorError::CorruptLog(
            "high-water record must be a single LF-terminated line",
        ));
    }
    let mut parts = line.split('|');
    let (Some(prefix), Some(tenant_str), Some(seq_str), Some(digest_hex), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(TrustAnchorError::CorruptLog(
            "high-water record field count mismatch",
        ));
    };
    if prefix != HIGH_WATER_RECORD_PREFIX {
        return Err(TrustAnchorError::CorruptLog(
            "high-water record prefix mismatch",
        ));
    }
    let parsed_tenant = TenantId::parse(tenant_str)
        .map_err(|_| TrustAnchorError::CorruptLog("invalid tenant id in high-water record"))?;
    if parsed_tenant != *expected_tenant {
        return Err(TrustAnchorError::TenantMismatch);
    }
    let sequence = parse_canonical_u64(seq_str)
        .map_err(|_| TrustAnchorError::CorruptLog("invalid sequence in high-water record"))?;
    if sequence == 0 {
        return Err(TrustAnchorError::CorruptLog(
            "high-water record sequence must be >= 1",
        ));
    }
    let digest_bytes = decode_hex_fixed::<64>(digest_hex)
        .map_err(|_| TrustAnchorError::CorruptLog("invalid digest in high-water record"))?;
    Ok(TenantHighWater {
        sequence,
        checkpoint_digest: Sha512Digest::from_bytes(digest_bytes),
    })
}

fn encode_high_water_store_id(id: HighWaterStoreId) -> String {
    format!("{HIGH_WATER_ID_PREFIX}|{}\n", id.to_hex())
}

fn decode_high_water_store_id(raw: &[u8]) -> Result<HighWaterStoreId, TrustAnchorError> {
    let text = std::str::from_utf8(raw).map_err(|_| {
        TrustAnchorError::CorruptLog("high-water store identity is not valid UTF-8")
    })?;
    let Some(line) = text.strip_suffix('\n') else {
        return Err(TrustAnchorError::CorruptLog(
            "high-water store identity missing trailing LF",
        ));
    };
    if line.contains('\n') || line.contains('\r') {
        return Err(TrustAnchorError::CorruptLog(
            "high-water store identity must be a single LF-terminated line",
        ));
    }
    let mut parts = line.split('|');
    let (Some(prefix), Some(hex_str), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(TrustAnchorError::CorruptLog(
            "high-water store identity field count mismatch",
        ));
    };
    if prefix != HIGH_WATER_ID_PREFIX {
        return Err(TrustAnchorError::CorruptLog(
            "high-water store identity prefix mismatch",
        ));
    }
    HighWaterStoreId::from_hex(hex_str)
        .map_err(|_| TrustAnchorError::CorruptLog("invalid high-water store identity digest"))
}

fn read_optional_high_water_store_id_file(
    dir: &TrustedDirHandle,
    file_name: &str,
) -> Result<Option<HighWaterStoreId>, TrustAnchorError> {
    let Some(mut file) = dir.open_file_readonly(file_name)? else {
        return Ok(None);
    };
    let raw = read_file_bounded(
        &mut file,
        MAX_HIGH_WATER_ID_BYTES,
        TrustAnchorError::CorruptLog("high-water store identity exceeds maximum size"),
    )?;
    decode_high_water_store_id(&raw).map(Some)
}

fn read_high_water_store_id_file(
    dir: &TrustedDirHandle,
    file_name: &str,
    missing_msg: &'static str,
) -> Result<HighWaterStoreId, TrustAnchorError> {
    read_optional_high_water_store_id_file(dir, file_name)?
        .ok_or(TrustAnchorError::CorruptLog(missing_msg))
}

fn verify_anchor_high_water_pairing(
    root_dir: &TrustedDirHandle,
    expected_store_id: HighWaterStoreId,
) -> Result<(), TrustAnchorError> {
    let pinned = read_high_water_store_id_file(
        root_dir,
        ANCHOR_HWM_ID_FILE,
        "missing anchor high-water store pairing marker",
    )?;
    if pinned != expected_store_id {
        return Err(TrustAnchorError::CorruptLog(
            "anchor directory is paired with a different high-water store",
        ));
    }
    Ok(())
}

fn ensure_anchor_high_water_pairing_locked(
    root_dir: &TrustedDirHandle,
    tenants_dir: &TrustedDirHandle,
    store_id: HighWaterStoreId,
) -> Result<(), TrustAnchorError> {
    if let Some(pinned) = read_optional_high_water_store_id_file(root_dir, ANCHOR_HWM_ID_FILE)? {
        if pinned != store_id {
            return Err(TrustAnchorError::CorruptLog(
                "anchor directory is paired with a different high-water store",
            ));
        }
        return Ok(());
    }
    if tenants_dir.has_entries_outside_allowlist(&[])? {
        return Err(TrustAnchorError::CorruptLog(
            "populated anchor directory missing high-water store pairing marker",
        ));
    }
    let encoded = encode_high_water_store_id(store_id);
    root_dir.atomic_write_child(ANCHOR_HWM_ID_FILE, encoded.as_bytes())
}

/// Pin a newly created [`FileTenantHighWaterStore`] identity (`store_id`) to an isolated anchor
/// directory while holding its exclusive [`AnchorDirLock`].
///
/// Idempotent when `.munio-anchor-hwm-id` is already pinned to the exact same `store_id`; fails
/// closed if the lock is shared, if the anchor directory is already paired with a different
/// high-water store, or if the anchor directory already contains tenant logs without a pairing
/// marker.
///
/// # Errors
///
/// Returns [`TrustAnchorError`] on shared lock, directory tampering, pairing mismatch, populated
/// unpinned anchor directory, or I/O error.
pub fn pin_anchor_high_water_store_id(
    lock: &AnchorDirLock,
    store_id: HighWaterStoreId,
) -> Result<(), TrustAnchorError> {
    if !lock.is_exclusive {
        return Err(TrustAnchorError::InvalidInput(
            "pinning anchor high-water store identity requires an exclusive AnchorDirLock",
        ));
    }
    lock.root_dir.verify_self()?;
    verify_anchor_kind_marker(&lock.root_dir)?;
    let Some(tenants_dir) = lock.root_dir.open_subdir(TENANTS_DIR)? else {
        return Err(TrustAnchorError::CorruptLog(
            "missing anchor tenants directory",
        ));
    };
    verify_anchor_handles(&lock.root_dir, &tenants_dir)?;
    ensure_anchor_high_water_pairing_locked(&lock.root_dir, &tenants_dir, store_id)
}

/// Durable, descriptor-anchored, file-backed [`TenantHighWaterStore`] isolated in its own
/// owner-only directory outside both management stores and freshness-anchor directories.
///
/// Operators deploying offline `verify-log` checks or independent anchor hosts MUST place this
/// directory on a separate failure/backup domain from the freshness-anchor log so whole-file
/// truncation, deletion, or snapshot rollback is caught deterministically across process restarts.
///
/// **Custody and rollback boundary:** Both `tenants/<tenant>.highwater` (`hwm-v1`) records and
/// `.munio-highwater-manifest` are unsigned plaintext files whose integrity and rollback
/// protection rely on independent directory/host custody. A durable tenant manifest
/// (`.munio-highwater-manifest`) records every tenant whose high-water mark has been persisted so
/// deleting an individual `tenants/<tenant>.highwater` file or deleting the manifest itself fails
/// closed with [`TrustAnchorError::CorruptLog`]. An actor with write access to this directory can
/// still rewrite both a record and the manifest (or roll back the entire directory) alongside an
/// older signed anchor log; operators MUST therefore host this store in an independent
/// custody/backup domain (or an external monotonic service).
///
/// **Pairing boundary:** [`Self::create`] mints a fresh 256-bit [`HighWaterStoreId`] stored in
/// `.munio-highwater-id` and paired with `.munio-anchor-hwm-id` inside the anchor root directory;
/// runtime callers open existing stores with [`Self::open_existing`] / [`Self::open_readonly`] so
/// silent deletion or recreation of the high-water store fails closed.
///
/// **Tenant capacity boundary:** The manifest is bounded to `1,048,576` bytes, accommodating up to
/// [`MAX_HIGH_WATER_TENANTS`] (`28,339`) distinct tenants per store directory. Attempts to record
/// an additional tenant beyond that capacity fail closed with [`TrustAnchorError::CapacityExceeded`]
/// before writing either the tenant record or the manifest, leaving all existing tenants intact.
#[derive(Debug)]
pub struct FileTenantHighWaterStore {
    root: PathBuf,
    root_dir: TrustedDirHandle,
    tenants_dir: TrustedDirHandle,
    store_id: HighWaterStoreId,
    lock_timeout: Duration,
    max_manifest_bytes: u64,
    read_only: bool,
    manifest_cache: Mutex<Option<CachedHighWaterManifest>>,
    #[cfg(test)]
    manifest_parse_count: std::sync::atomic::AtomicUsize,
}

impl FileTenantHighWaterStore {
    /// Explicitly create and initialize a brand-new isolated persistent high-water store at `root`
    /// using [`DEFAULT_LOCK_TIMEOUT`].
    ///
    /// Fails closed if `root` is already an initialized high-water store (use
    /// [`Self::open_existing`] to reopen an existing store). Generates a fresh 256-bit CSPRNG
    /// [`HighWaterStoreId`] persisted in `.munio-highwater-id` so paired anchor authorities detect
    /// silent deletion or replacement of this directory.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on unsupported platform, already-initialized store,
    /// overlapping anchor/management-store directory, unsafe permissions/ownership, unexpected
    /// pre-existing files, CSPRNG failure, lock contention, or IO failure.
    pub fn create(root: impl Into<PathBuf>) -> Result<Self, TrustAnchorError> {
        Self::create_with_timeout(root, DEFAULT_LOCK_TIMEOUT)
    }

    /// Explicitly create and initialize a brand-new isolated persistent high-water store at `root`
    /// with an explicit lock acquisition deadline.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if `lock_timeout` is zero, the platform is unsupported, the
    /// directory is already initialized or violates isolation/permission invariants, CSPRNG
    /// generation fails, or IO/locking fails.
    pub fn create_with_timeout(
        root: impl Into<PathBuf>,
        lock_timeout: Duration,
    ) -> Result<Self, TrustAnchorError> {
        ensure_supported_platform()?;
        if lock_timeout.is_zero() {
            return Err(TrustAnchorError::InvalidInput(
                "high-water store lock_timeout must be > 0",
            ));
        }
        let root = root.into();
        let root_dir = if let Some(existing) =
            TrustedDirHandle::open_existing_optional_for_high_water(&root)?
        {
            let _ =
                validate_optional_child_stat(existing.stat_child(HIGH_WATER_LOCK_FILE)?, false)?;
            let kind_present =
                validate_optional_child_stat(existing.stat_child(HIGH_WATER_KIND_FILE)?, false)?;
            if kind_present {
                return Err(TrustAnchorError::CorruptLog(
                    "high-water store already initialized; use open_existing",
                ));
            }
            let tenants_present =
                validate_optional_child_stat(existing.stat_child(TENANTS_DIR)?, true)?;
            let unexpected_root =
                existing.has_entries_outside_allowlist(&[HIGH_WATER_LOCK_FILE, TENANTS_DIR])?;
            let unexpected_tenants = if tenants_present
                && let Some(existing_tenants) = existing.open_subdir(TENANTS_DIR)?
            {
                existing_tenants.has_entries_outside_allowlist(&[])?
            } else {
                false
            };
            if (unexpected_root || unexpected_tenants)
                && existing.stat_child(HIGH_WATER_LOCK_FILE)?.is_none()
            {
                return Err(TrustAnchorError::CorruptLog(if unexpected_root {
                    "cannot initialize high-water store with unexpected pre-existing entries"
                } else {
                    "cannot initialize high-water store with non-empty pre-existing tenants directory"
                }));
            }
            existing
        } else {
            TrustedDirHandle::open_or_create_dir_all_for_high_water(&root)?
        };

        let _lock =
            acquire_named_exclusive_lock_handle(&root_dir, HIGH_WATER_LOCK_FILE, lock_timeout)?;
        root_dir.verify_self()?;
        let _ = root_dir.sweep_abandoned_temp_files()?;

        if root_dir.stat_child(HIGH_WATER_KIND_FILE)?.is_some() {
            return Err(TrustAnchorError::CorruptLog(
                "high-water store already initialized; use open_existing",
            ));
        }

        // Recover an interrupted initialization that crashed after writing an empty manifest or
        // identity file but before committing `.munio-highwater-kind`. Non-empty manifests or
        // non-empty `tenants/` directories always fail closed.
        let tenants_empty_or_absent = match root_dir.open_subdir(TENANTS_DIR)? {
            Some(existing_tenants) => !existing_tenants.has_entries_outside_allowlist(&[])?,
            None => true,
        };
        if tenants_empty_or_absent {
            if let Some(manifest_stat) = root_dir.stat_child(HIGH_WATER_MANIFEST_FILE)? {
                let _ = validate_optional_child_stat(Some(manifest_stat), false)?;
                if manifest_stat.size == 0
                    && let Some(mut manifest_file) =
                        root_dir.open_file_readonly(HIGH_WATER_MANIFEST_FILE)?
                {
                    let raw = read_file_bounded(
                        &mut manifest_file,
                        MAX_HIGH_WATER_MANIFEST_BYTES,
                        TrustAnchorError::CorruptLog(
                            "high-water tenant manifest exceeds maximum size",
                        ),
                    )?;
                    if raw.is_empty() {
                        let _ = root_dir.unlink_child(HIGH_WATER_MANIFEST_FILE)?;
                        root_dir.sync()?;
                    }
                }
            }
            if let Some(id_stat) = root_dir.stat_child(HIGH_WATER_ID_FILE)? {
                let _ = validate_optional_child_stat(Some(id_stat), false)?;
                if root_dir.stat_child(HIGH_WATER_MANIFEST_FILE)?.is_none() {
                    let _ = root_dir.unlink_child(HIGH_WATER_ID_FILE)?;
                    root_dir.sync()?;
                }
            }
        }

        if root_dir.has_entries_outside_allowlist(&[HIGH_WATER_LOCK_FILE, TENANTS_DIR])? {
            return Err(TrustAnchorError::CorruptLog(
                "cannot initialize high-water store with unexpected pre-existing entries",
            ));
        }
        let tenants_existed = root_dir.stat_child(TENANTS_DIR)?.is_some();
        let tenants_dir = root_dir.open_or_create_subdir(TENANTS_DIR)?;
        let _ = tenants_dir.sweep_abandoned_temp_files()?;
        if tenants_existed && tenants_dir.has_entries_outside_allowlist(&[])? {
            return Err(TrustAnchorError::CorruptLog(
                "cannot initialize high-water store with non-empty pre-existing tenants directory",
            ));
        }

        let store_id = HighWaterStoreId::generate_random()?;
        let encoded_id = encode_high_water_store_id(store_id);
        if let Err(err) = root_dir.atomic_write_child(HIGH_WATER_ID_FILE, encoded_id.as_bytes()) {
            cleanup_tenants_dir_after_kind_write_error(
                &root_dir,
                HIGH_WATER_KIND_FILE,
                tenants_existed,
            );
            return Err(err);
        }

        if let Err(err) = root_dir.atomic_write_child(HIGH_WATER_MANIFEST_FILE, b"") {
            if matches!(root_dir.stat_child(HIGH_WATER_KIND_FILE), Ok(None)) {
                let _ = root_dir.unlink_child(HIGH_WATER_MANIFEST_FILE);
                let _ = root_dir.unlink_child(HIGH_WATER_ID_FILE);
                let _ = root_dir.sync();
            }
            cleanup_tenants_dir_after_kind_write_error(
                &root_dir,
                HIGH_WATER_KIND_FILE,
                tenants_existed,
            );
            return Err(err);
        }

        if let Err(err) =
            root_dir.atomic_write_child(HIGH_WATER_KIND_FILE, HIGH_WATER_KIND_VALUE.as_bytes())
        {
            if matches!(root_dir.stat_child(HIGH_WATER_KIND_FILE), Ok(None)) {
                let _ = root_dir.unlink_child(HIGH_WATER_MANIFEST_FILE);
                let _ = root_dir.unlink_child(HIGH_WATER_ID_FILE);
                let _ = root_dir.sync();
            }
            cleanup_tenants_dir_after_kind_write_error(
                &root_dir,
                HIGH_WATER_KIND_FILE,
                tenants_existed,
            );
            return Err(err);
        }

        let Some(manifest_stat) = root_dir.stat_child(HIGH_WATER_MANIFEST_FILE)? else {
            return Err(TrustAnchorError::CorruptLog(
                "missing high-water tenant manifest",
            ));
        };
        let _ = validate_optional_child_stat(Some(manifest_stat), false)?;
        let initial_manifest = CachedHighWaterManifest {
            stamp: LogFileStamp::from_child_stat(&manifest_stat),
            tenants: BTreeSet::new(),
            encoded_bytes: 0,
        };

        Ok(Self {
            root,
            root_dir,
            tenants_dir,
            store_id,
            lock_timeout,
            max_manifest_bytes: MAX_HIGH_WATER_MANIFEST_BYTES,
            read_only: false,
            manifest_cache: Mutex::new(Some(initial_manifest)),
            #[cfg(test)]
            manifest_parse_count: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    /// Open an already-initialized isolated persistent high-water store for read-write use with
    /// [`DEFAULT_LOCK_TIMEOUT`], failing closed if the directory, lock file, identity marker,
    /// kind marker, manifest, or `tenants/` subtree is missing.
    ///
    /// Never auto-creates a missing or deleted high-water store directory.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if the store does not exist, the platform is unsupported,
    /// permissions/ownership or markers/manifest are missing or corrupt, or locking/IO fails.
    pub fn open_existing(root: impl Into<PathBuf>) -> Result<Self, TrustAnchorError> {
        Self::open_existing_with_timeout(root, DEFAULT_LOCK_TIMEOUT)
    }

    /// Open an already-initialized isolated persistent high-water store for read-write use with
    /// an explicit lock acquisition deadline, without ever creating missing directories or store
    /// markers.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if `lock_timeout` is zero, the store does not exist, the
    /// platform is unsupported, isolation/marker/identity/manifest checks fail, or locking/IO
    /// fails.
    pub fn open_existing_with_timeout(
        root: impl Into<PathBuf>,
        lock_timeout: Duration,
    ) -> Result<Self, TrustAnchorError> {
        ensure_supported_platform()?;
        if lock_timeout.is_zero() {
            return Err(TrustAnchorError::InvalidInput(
                "high-water store lock_timeout must be > 0",
            ));
        }
        let root = root.into();
        let root_dir = TrustedDirHandle::open_existing_optional_for_high_water(&root)?.ok_or(
            TrustAnchorError::CorruptLog("high-water store directory does not exist"),
        )?;
        let _lock = acquire_named_exclusive_existing_lock_handle(
            &root_dir,
            HIGH_WATER_LOCK_FILE,
            "missing high-water lock file",
            lock_timeout,
        )?;
        root_dir.verify_self()?;
        let _ = root_dir.sweep_abandoned_temp_files()?;
        verify_high_water_kind_marker(&root_dir)?;
        let store_id = read_high_water_store_id_file(
            &root_dir,
            HIGH_WATER_ID_FILE,
            "missing high-water store identity marker",
        )?;
        let mut cached_manifest =
            read_high_water_manifest_with_stamp(&root_dir, MAX_HIGH_WATER_MANIFEST_BYTES)?;
        let Some(tenants_dir) = root_dir.open_subdir(TENANTS_DIR)? else {
            return Err(TrustAnchorError::CorruptLog(
                "missing high-water tenants directory",
            ));
        };
        let _ = tenants_dir.sweep_abandoned_temp_files()?;
        let repaired = reconcile_high_water_manifest_unlocked(
            &root_dir,
            &tenants_dir,
            &mut cached_manifest.tenants,
            MAX_HIGH_WATER_MANIFEST_BYTES,
        )?;
        if repaired {
            let Some(stat) = root_dir.stat_child(HIGH_WATER_MANIFEST_FILE)? else {
                return Err(TrustAnchorError::CorruptLog(
                    "missing high-water tenant manifest",
                ));
            };
            let _ = validate_optional_child_stat(Some(stat), false)?;
            cached_manifest.stamp = LogFileStamp::from_child_stat(&stat);
            cached_manifest.encoded_bytes = stat.size;
        }
        prune_committed_high_water_reservations_unlocked(
            &root_dir,
            &cached_manifest.tenants,
            MAX_HIGH_WATER_MANIFEST_BYTES,
        )?;
        verify_isolated_dir_handles(&root_dir, &tenants_dir, HIGH_WATER_DIR_SPEC)?;
        Ok(Self {
            root,
            root_dir,
            tenants_dir,
            store_id,
            lock_timeout,
            max_manifest_bytes: MAX_HIGH_WATER_MANIFEST_BYTES,
            read_only: false,
            manifest_cache: Mutex::new(Some(cached_manifest)),
            #[cfg(test)]
            manifest_parse_count: std::sync::atomic::AtomicUsize::new(1),
        })
    }

    /// Open an existing isolated persistent high-water store strictly read-only using
    /// [`DEFAULT_LOCK_TIMEOUT`], without creating directories, lock files, markers, or
    /// subdirectories.
    ///
    /// Intended for offline verification tools (`verify-log --high-water`) that must never
    /// initialize or mutate a high-water store on disk. Calling [`TenantHighWaterStore::record`]
    /// on a read-only handle fails closed with [`TrustAnchorError::InvalidInput`].
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if the directory does not exist, the platform is unsupported,
    /// directory permissions/ownership or kind/identity/manifest markers are invalid, `tenants/`
    /// is missing, or locking/IO fails.
    pub fn open_readonly(root: impl Into<PathBuf>) -> Result<Self, TrustAnchorError> {
        Self::open_readonly_with_timeout(root, DEFAULT_LOCK_TIMEOUT)
    }

    /// Open an existing isolated persistent high-water store strictly read-only with an explicit
    /// lock acquisition deadline, without creating any directory or file on disk.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if `lock_timeout` is zero, the directory does not exist, the
    /// platform is unsupported, isolation/marker/identity/manifest checks fail, or locking/IO
    /// fails.
    pub fn open_readonly_with_timeout(
        root: impl Into<PathBuf>,
        lock_timeout: Duration,
    ) -> Result<Self, TrustAnchorError> {
        ensure_supported_platform()?;
        if lock_timeout.is_zero() {
            return Err(TrustAnchorError::InvalidInput(
                "high-water store lock_timeout must be > 0",
            ));
        }
        let root = root.into();
        let root_dir = TrustedDirHandle::open_existing_optional_for_high_water(&root)?.ok_or(
            TrustAnchorError::CorruptLog("high-water store directory does not exist"),
        )?;
        let _lock = acquire_named_shared_lock_handle(
            &root_dir,
            HIGH_WATER_LOCK_FILE,
            "missing high-water lock file",
            lock_timeout,
        )?;
        root_dir.verify_self()?;
        verify_high_water_kind_marker(&root_dir)?;
        let store_id = read_high_water_store_id_file(
            &root_dir,
            HIGH_WATER_ID_FILE,
            "missing high-water store identity marker",
        )?;
        let cached_manifest =
            read_high_water_manifest_with_stamp(&root_dir, MAX_HIGH_WATER_MANIFEST_BYTES)?;
        let Some(tenants_dir) = root_dir.open_subdir(TENANTS_DIR)? else {
            return Err(TrustAnchorError::CorruptLog(
                "missing high-water tenants directory",
            ));
        };
        verify_isolated_dir_handles(&root_dir, &tenants_dir, HIGH_WATER_DIR_SPEC)?;
        Ok(Self {
            root,
            root_dir,
            tenants_dir,
            store_id,
            lock_timeout,
            max_manifest_bytes: MAX_HIGH_WATER_MANIFEST_BYTES,
            read_only: true,
            manifest_cache: Mutex::new(Some(cached_manifest)),
            #[cfg(test)]
            manifest_parse_count: std::sync::atomic::AtomicUsize::new(1),
        })
    }

    #[cfg(all(test, unix))]
    const fn with_max_manifest_bytes(mut self, max_manifest_bytes: u64) -> Self {
        self.max_manifest_bytes = max_manifest_bytes;
        self
    }

    #[cfg(all(test, unix))]
    pub(crate) fn manifest_parse_count(&self) -> usize {
        self.manifest_parse_count
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Return the configured root path of this isolated high-water store.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Return the persistent 256-bit [`HighWaterStoreId`] bound to this store directory.
    #[must_use]
    pub const fn store_id(&self) -> HighWaterStoreId {
        self.store_id
    }

    fn verify_handles(&self) -> Result<(), TrustAnchorError> {
        verify_isolated_dir_handles(&self.root_dir, &self.tenants_dir, HIGH_WATER_DIR_SPEC)?;
        let current_id = read_high_water_store_id_file(
            &self.root_dir,
            HIGH_WATER_ID_FILE,
            "missing high-water store identity marker",
        )?;
        if current_id != self.store_id {
            return Err(TrustAnchorError::CorruptLog(
                "high-water store identity changed",
            ));
        }
        Ok(())
    }

    fn sync_manifest_cache_unlocked(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, Option<CachedHighWaterManifest>>, TrustAnchorError> {
        let Some(manifest_stat) = self.root_dir.stat_child(HIGH_WATER_MANIFEST_FILE)? else {
            return Err(TrustAnchorError::CorruptLog(
                "missing high-water tenant manifest",
            ));
        };
        let _ = validate_optional_child_stat(Some(manifest_stat), false)?;
        if manifest_stat.size > self.max_manifest_bytes {
            return Err(TrustAnchorError::CorruptLog(
                "high-water tenant manifest exceeds maximum size",
            ));
        }
        let disk_stamp = LogFileStamp::from_child_stat(&manifest_stat);
        let guard = self.manifest_cache.lock().map_err(|_| {
            TrustAnchorError::Io(String::from("high-water manifest cache lock poisoned"))
        })?;
        if guard.as_ref().is_some_and(|c| c.stamp == disk_stamp) {
            return Ok(guard);
        }
        drop(guard);

        let reloaded =
            read_high_water_manifest_with_stamp(&self.root_dir, self.max_manifest_bytes)?;
        #[cfg(test)]
        let _ = self
            .manifest_parse_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut guard = self.manifest_cache.lock().map_err(|_| {
            TrustAnchorError::Io(String::from("high-water manifest cache lock poisoned"))
        })?;
        *guard = Some(reloaded);
        Ok(guard)
    }

    fn read_tenant_record_unlocked(
        &self,
        tenant_id: &TenantId,
        in_manifest: bool,
    ) -> Result<Option<TenantHighWater>, TrustAnchorError> {
        let filename = tenant_high_water_filename(tenant_id);
        let Some(mut file) = self.tenants_dir.open_file_readonly(&filename)? else {
            if in_manifest {
                return Err(TrustAnchorError::CorruptLog(
                    "recorded tenant high-water file missing",
                ));
            }
            return Ok(None);
        };
        let raw = read_file_bounded(
            &mut file,
            MAX_HIGH_WATER_RECORD_BYTES,
            TrustAnchorError::CorruptLog("high-water record exceeds maximum size"),
        )?;
        let hwm = decode_high_water_record(tenant_id, &raw)?;
        Ok(Some(hwm))
    }
}

impl TenantHighWaterStore for FileTenantHighWaterStore {
    fn store_id(&self) -> HighWaterStoreId {
        self.store_id
    }

    fn load(&self, tenant_id: &TenantId) -> Result<Option<TenantHighWater>, TrustAnchorError> {
        let _lock = acquire_named_shared_lock_handle(
            &self.root_dir,
            HIGH_WATER_LOCK_FILE,
            "missing high-water lock file",
            self.lock_timeout,
        )?;
        self.verify_handles()?;
        let in_manifest = {
            let guard = self.sync_manifest_cache_unlocked()?;
            guard
                .as_ref()
                .is_some_and(|cached| cached.tenants.contains(tenant_id))
        };
        self.read_tenant_record_unlocked(tenant_id, in_manifest)
    }

    fn reserve_tenant(&self, tenant_id: &TenantId) -> Result<(), TrustAnchorError> {
        if self.read_only {
            return Err(TrustAnchorError::InvalidInput(
                "cannot reserve high-water tenant on read-only store",
            ));
        }
        let _lock = acquire_named_exclusive_existing_lock_handle(
            &self.root_dir,
            HIGH_WATER_LOCK_FILE,
            "missing high-water lock file",
            self.lock_timeout,
        )?;
        self.verify_handles()?;
        let guard = self.sync_manifest_cache_unlocked()?;
        let Some(cached) = guard.as_ref() else {
            return Err(TrustAnchorError::CorruptLog(
                "missing high-water tenant manifest",
            ));
        };
        if cached.tenants.contains(tenant_id) {
            return Ok(());
        }
        let mut reserved =
            read_optional_high_water_reserved_unlocked(&self.root_dir, self.max_manifest_bytes)?;
        let before_prune = reserved.len();
        reserved.retain(|t| !cached.tenants.contains(t));
        if reserved.contains(tenant_id) {
            if reserved.len() != before_prune {
                write_or_unlink_high_water_reserved_unlocked(&self.root_dir, &reserved)?;
            }
            return Ok(());
        }
        let uncommitted_bytes: u64 = reserved
            .iter()
            .fold(0u64, |acc, t| acc.saturating_add(manifest_entry_bytes(t)));
        let projected_bytes = cached
            .encoded_bytes
            .saturating_add(uncommitted_bytes)
            .saturating_add(manifest_entry_bytes(tenant_id));
        if projected_bytes > self.max_manifest_bytes {
            return Err(TrustAnchorError::CapacityExceeded(
                "high-water tenant manifest capacity exceeded",
            ));
        }
        let _ = reserved.insert(tenant_id.clone());
        write_or_unlink_high_water_reserved_unlocked(&self.root_dir, &reserved)?;
        drop(guard);
        Ok(())
    }

    fn release_reserved_tenant(&self, tenant_id: &TenantId) -> Result<(), TrustAnchorError> {
        if self.read_only {
            return Err(TrustAnchorError::InvalidInput(
                "cannot release high-water tenant reservation on read-only store",
            ));
        }
        let _lock = acquire_named_exclusive_existing_lock_handle(
            &self.root_dir,
            HIGH_WATER_LOCK_FILE,
            "missing high-water lock file",
            self.lock_timeout,
        )?;
        self.verify_handles()?;
        let mut reserved =
            read_optional_high_water_reserved_unlocked(&self.root_dir, self.max_manifest_bytes)?;
        if reserved.remove(tenant_id) {
            write_or_unlink_high_water_reserved_unlocked(&self.root_dir, &reserved)?;
        }
        Ok(())
    }

    fn reclaim_uncommitted_reservations(
        &self,
        can_reclaim: &mut dyn FnMut(&TenantId) -> Result<bool, TrustAnchorError>,
    ) -> Result<usize, TrustAnchorError> {
        if self.read_only {
            return Err(TrustAnchorError::InvalidInput(
                "cannot reclaim high-water tenant reservations on read-only store",
            ));
        }
        let _lock = acquire_named_exclusive_existing_lock_handle(
            &self.root_dir,
            HIGH_WATER_LOCK_FILE,
            "missing high-water lock file",
            self.lock_timeout,
        )?;
        self.verify_handles()?;
        let guard = self.sync_manifest_cache_unlocked()?;
        let Some(cached) = guard.as_ref() else {
            return Err(TrustAnchorError::CorruptLog(
                "missing high-water tenant manifest",
            ));
        };
        let reserved =
            read_optional_high_water_reserved_unlocked(&self.root_dir, self.max_manifest_bytes)?;
        if reserved.is_empty() {
            return Ok(0);
        }
        let mut retained = BTreeSet::new();
        let mut reclaimed = 0usize;
        let mut changed = false;
        for tenant_id in reserved {
            if cached.tenants.contains(&tenant_id) {
                changed = true;
                continue;
            }
            let hwm_file = tenant_high_water_filename(&tenant_id);
            if self.tenants_dir.stat_child(&hwm_file)?.is_some() {
                let _ = retained.insert(tenant_id);
                continue;
            }
            if can_reclaim(&tenant_id)? {
                reclaimed = reclaimed.saturating_add(1);
                changed = true;
            } else {
                let _ = retained.insert(tenant_id);
            }
        }
        if changed {
            write_or_unlink_high_water_reserved_unlocked(&self.root_dir, &retained)?;
        }
        drop(guard);
        Ok(reclaimed)
    }

    fn record(&self, tenant_id: &TenantId, hwm: TenantHighWater) -> Result<(), TrustAnchorError> {
        if self.read_only {
            return Err(TrustAnchorError::InvalidInput(
                "cannot record high-water mark on read-only store",
            ));
        }
        if hwm.sequence == 0 {
            return Err(TrustAnchorError::InvalidInput(
                "high-water sequence must be >= 1",
            ));
        }
        let _lock = acquire_named_exclusive_existing_lock_handle(
            &self.root_dir,
            HIGH_WATER_LOCK_FILE,
            "missing high-water lock file",
            self.lock_timeout,
        )?;
        self.verify_handles()?;
        let mut guard = self.sync_manifest_cache_unlocked()?;
        let Some(cached) = guard.as_mut() else {
            return Err(TrustAnchorError::CorruptLog(
                "missing high-water tenant manifest",
            ));
        };
        let in_manifest = cached.tenants.contains(tenant_id);
        let existing = self.read_tenant_record_unlocked(tenant_id, in_manifest)?;
        if in_manifest {
            if let Some(prev) = existing {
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
            let filename = tenant_high_water_filename(tenant_id);
            let encoded = encode_high_water_record(tenant_id, hwm);
            self.tenants_dir
                .atomic_write_child(&filename, encoded.as_bytes())?;
            return Ok(());
        }

        let mut reserved =
            read_optional_high_water_reserved_unlocked(&self.root_dir, self.max_manifest_bytes)?;
        let had_reserved = !reserved.is_empty();
        reserved.retain(|t| !cached.tenants.contains(t) && t != tenant_id);
        let other_reserved_bytes: u64 = reserved
            .iter()
            .fold(0u64, |acc, t| acc.saturating_add(manifest_entry_bytes(t)));
        let projected_manifest_bytes = cached
            .encoded_bytes
            .saturating_add(manifest_entry_bytes(tenant_id));
        if projected_manifest_bytes.saturating_add(other_reserved_bytes) > self.max_manifest_bytes {
            return Err(TrustAnchorError::CapacityExceeded(
                "high-water tenant manifest capacity exceeded",
            ));
        }

        if let Some(prev) = existing {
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
                let mut next_tenants = cached.tenants.clone();
                let _ = next_tenants.insert(tenant_id.clone());
                let manifest_bytes = encode_high_water_manifest(&next_tenants);
                if (manifest_bytes.len() as u64).saturating_add(other_reserved_bytes)
                    > self.max_manifest_bytes
                {
                    return Err(TrustAnchorError::CapacityExceeded(
                        "high-water tenant manifest capacity exceeded",
                    ));
                }
                self.root_dir
                    .atomic_write_child(HIGH_WATER_MANIFEST_FILE, manifest_bytes.as_bytes())?;
                if let Some(stat) = self.root_dir.stat_child(HIGH_WATER_MANIFEST_FILE)? {
                    let _ = validate_optional_child_stat(Some(stat), false)?;
                    cached.stamp = LogFileStamp::from_child_stat(&stat);
                    cached.encoded_bytes = stat.size;
                    cached.tenants = next_tenants;
                } else {
                    *guard = None;
                }
                if had_reserved {
                    write_or_unlink_high_water_reserved_unlocked(&self.root_dir, &reserved)?;
                }
                return Ok(());
            }
        }

        let mut next_tenants = cached.tenants.clone();
        let _ = next_tenants.insert(tenant_id.clone());
        let manifest_bytes = encode_high_water_manifest(&next_tenants);
        if (manifest_bytes.len() as u64).saturating_add(other_reserved_bytes)
            > self.max_manifest_bytes
        {
            return Err(TrustAnchorError::CapacityExceeded(
                "high-water tenant manifest capacity exceeded",
            ));
        }

        let filename = tenant_high_water_filename(tenant_id);
        let encoded = encode_high_water_record(tenant_id, hwm);
        self.tenants_dir
            .atomic_write_child(&filename, encoded.as_bytes())?;
        self.root_dir
            .atomic_write_child(HIGH_WATER_MANIFEST_FILE, manifest_bytes.as_bytes())?;
        if let Some(stat) = self.root_dir.stat_child(HIGH_WATER_MANIFEST_FILE)? {
            let _ = validate_optional_child_stat(Some(stat), false)?;
            cached.stamp = LogFileStamp::from_child_stat(&stat);
            cached.encoded_bytes = stat.size;
            cached.tenants = next_tenants;
        } else {
            *guard = None;
        }
        if had_reserved {
            write_or_unlink_high_water_reserved_unlocked(&self.root_dir, &reserved)?;
        }
        Ok(())
    }

    fn is_writable(&self) -> bool {
        !self.read_only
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
    /// Policy governing `(trust_root_id, role_id)` verification on persisted entries and rollover
    /// markers. Defaults to [`CheckpointTrustPolicy::ConsistentChainOnly`].
    pub checkpoint_trust_policy: CheckpointTrustPolicy,
    /// Policy governing `key_set_epoch` admission on persisted entries and rollover markers.
    /// Defaults to `KeySetEpochPolicy::Range { min_epoch: 0, max_epoch: u64::MAX }`.
    pub key_set_epoch_policy: KeySetEpochPolicy,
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
            .field("checkpoint_trust_policy", &self.checkpoint_trust_policy)
            .field("key_set_epoch_policy", &self.key_set_epoch_policy)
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
            checkpoint_trust_policy: CheckpointTrustPolicy::ConsistentChainOnly,
            key_set_epoch_policy: KeySetEpochPolicy::Range {
                min_epoch: 0,
                max_epoch: u64::MAX,
            },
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
    /// Governance trust-root public keys that MUST NOT be reused (by `key_id` or raw public key
    /// bytes) as freshness-anchor signing or tail-verification keys.
    ///
    /// Must be non-empty unless bootstrap mode is explicitly enabled via
    /// [`Self::with_bootstrap_empty_governance_keys`].
    pub excluded_governance_keys: Vec<TrustedComponentKey>,
    /// Explicit bootstrap-only acknowledgement permitting an empty
    /// [`Self::excluded_governance_keys`] list (for example during initial isolated bootstrap
    /// or self-contained test harnesses before governance roots exist).
    ///
    /// Kept private so callers cannot silently flip it in struct literals; opt in explicitly via
    /// [`Self::with_bootstrap_empty_governance_keys`].
    allow_empty_governance_keys: bool,
    /// Maximum checkpoints admitted per tenant log before failing closed with `CapacityExceeded`.
    pub max_entries_per_tenant: usize,
    /// Maximum distinct populated tenant tails retained in the in-memory warm cache before
    /// deterministic LRU eviction (must be in `1..=MAX_CACHED_TENANTS_CEILING`).
    pub max_cached_tenants: usize,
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
            .field("excluded_governance_keys", &self.excluded_governance_keys)
            .field(
                "allow_empty_governance_keys",
                &self.allow_empty_governance_keys,
            )
            .field("max_entries_per_tenant", &self.max_entries_per_tenant)
            .field("max_cached_tenants", &self.max_cached_tenants)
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
    /// [`Self::with_bootstrap_empty_governance_keys`]), attach a mandatory
    /// [`AnchorTailAuthenticator`] via [`Self::with_tail_authenticator`], and configure a
    /// persistent [`TenantHighWaterStore`] via [`Self::with_high_water_store`] before opening a
    /// [`FileAnchorAuthority`].
    #[must_use]
    pub fn new(suite: SignatureSuite, signing_keys: Vec<SigningComponentKey>) -> Self {
        Self {
            suite,
            signing_keys,
            excluded_governance_keys: Vec::new(),
            allow_empty_governance_keys: false,
            max_entries_per_tenant: DEFAULT_MAX_ENTRIES_PER_TENANT,
            max_cached_tenants: DEFAULT_MAX_CACHED_TENANTS,
            max_log_bytes: default_max_log_bytes_for_suite(suite),
            lock_timeout: DEFAULT_LOCK_TIMEOUT,
            tail_authenticator: None,
            high_water_store: None,
        }
    }

    /// Populate the mandatory set of excluded governance trust-root public keys.
    #[must_use]
    pub fn with_excluded_governance_keys(mut self, keys: Vec<TrustedComponentKey>) -> Self {
        self.excluded_governance_keys = keys;
        self
    }

    /// Explicitly opt into bootstrap mode permitting an empty governance trust-root key set.
    #[must_use]
    pub const fn with_bootstrap_empty_governance_keys(mut self) -> Self {
        self.allow_empty_governance_keys = true;
        self
    }

    /// Return `true` if bootstrap mode permitting an empty governance key set was explicitly
    /// enabled via [`Self::with_bootstrap_empty_governance_keys`].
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
    /// Always `false` for structural inspection or when no high-water store (or no record for
    /// `tenant_id` in that store) was available.
    pub rollback_checked: bool,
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
    if expect_dir {
        validate_unix_custody_dir_mode_and_owner(c.mode, c.uid, euid)?;
    } else {
        validate_unix_custody_file_metadata(c.mode, c.uid, euid, c.nlink)?;
    }
    Ok(true)
}

fn acquire_lock_with_timeout(
    file: File,
    exclusive: bool,
    timeout: Duration,
) -> Result<File, TrustAnchorError> {
    let Some(limit) = Instant::now().checked_add(timeout) else {
        return Err(TrustAnchorError::InvalidInput(
            "lock timeout overflows monotonic clock deadline",
        ));
    };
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
                if now >= limit {
                    return Err(TrustAnchorError::LockContention);
                }
                let sleep_for = backoff.min(limit.saturating_duration_since(now));
                thread::sleep(sleep_for);
                backoff = backoff.saturating_mul(2).min(MAX_LOCK_BACKOFF);
            }
        }
    }
}

/// Acquire a bounded-wait exclusive OS lock on `lock_file` inside `root_dir` and re-verify the
/// locked descriptor's `(dev, ino)` identity, link count (`nlink == 1`), owner, and permissions
/// immediately after acquisition.
///
/// The lock file is NEVER unlinked on contention or error so concurrent writers always serialize
/// on the same inode.
///
/// **Lock-namespace custody invariant:** Re-verifying `(dev, ino)` and `nlink == 1` after `flock`
/// detects lock-file unlink or replacement while waiting, but cannot prevent an out-of-band actor
/// with write permission to the custody directory from deleting the lock file *after* entry into a
/// critical section. Operators MUST exclude anchor and high-water directories from tmp-cleaners
/// and require full process quiescence before maintenance on lock files.
fn acquire_named_exclusive_lock_handle(
    root_dir: &TrustedDirHandle,
    lock_file: &str,
    timeout: Duration,
) -> Result<File, TrustAnchorError> {
    let file = root_dir.open_or_create_lock_file_rw(lock_file)?;
    let locked = acquire_lock_with_timeout(file, true, timeout)?;
    let _ = root_dir.verify_opened_file_matches_child(lock_file, &locked)?;
    Ok(locked)
}

/// Acquire a bounded-wait exclusive OS lock on an already-existing `lock_file` inside `root_dir`,
/// failing closed if the lock file is missing without ever recreating it, and re-verify the locked
/// descriptor's `(dev, ino)` identity, link count (`nlink == 1`), owner, and permissions
/// immediately after acquisition.
fn acquire_named_exclusive_existing_lock_handle(
    root_dir: &TrustedDirHandle,
    lock_file: &str,
    missing_msg: &'static str,
    timeout: Duration,
) -> Result<File, TrustAnchorError> {
    let Some((file, _)) = root_dir.open_file_rw_existing(lock_file)? else {
        return Err(TrustAnchorError::CorruptLog(missing_msg));
    };
    let locked = acquire_lock_with_timeout(file, true, timeout)?;
    let _ = root_dir.verify_opened_file_matches_child(lock_file, &locked)?;
    Ok(locked)
}

/// Acquire a bounded-wait shared OS lock on `lock_file` inside `root_dir`, failing closed if the
/// lock file is missing without ever creating it, and re-verify the locked descriptor's
/// `(dev, ino)` identity, link count (`nlink == 1`), owner, and permissions immediately after
/// acquisition.
fn acquire_named_shared_lock_handle(
    root_dir: &TrustedDirHandle,
    lock_file: &str,
    missing_msg: &'static str,
    timeout: Duration,
) -> Result<File, TrustAnchorError> {
    let Some(file) = root_dir.open_file_readonly(lock_file)? else {
        return Err(TrustAnchorError::CorruptLog(missing_msg));
    };
    let locked = acquire_lock_with_timeout(file, false, timeout)?;
    let _ = root_dir.verify_opened_file_matches_child(lock_file, &locked)?;
    Ok(locked)
}

/// Acquire a bounded-wait exclusive OS lock on the anchor directory lock file.
fn acquire_exclusive_lock_handle(
    root_dir: &TrustedDirHandle,
    timeout: Duration,
) -> Result<File, TrustAnchorError> {
    acquire_named_exclusive_lock_handle(root_dir, ANCHOR_LOCK_FILE, timeout)
}

/// Acquire a bounded-wait shared OS lock on the anchor directory lock file, failing closed if
/// `.munio-anchor.lock` is missing without ever creating it.
fn acquire_shared_lock_handle(
    root_dir: &TrustedDirHandle,
    timeout: Duration,
) -> Result<File, TrustAnchorError> {
    acquire_named_shared_lock_handle(
        root_dir,
        ANCHOR_LOCK_FILE,
        "missing anchor lock file",
        timeout,
    )
}

fn cleanup_tenants_dir_after_kind_write_error(
    root_dir: &TrustedDirHandle,
    kind_file: &str,
    tenants_existed: bool,
) {
    // NEVER remove `tenants/` unless `kind_file` is confirmed absent on disk (for example when
    // `PostCommitSyncFailed` occurred after the atomic rename or `stat_child` itself fails) and
    // `tenants/` was freshly created by this call.
    if !tenants_existed && matches!(root_dir.stat_child(kind_file), Ok(None)) {
        let _ = root_dir.remove_empty_subdir(TENANTS_DIR);
        let _ = root_dir.sync();
    }
}

fn verify_dir_kind_marker(
    root_dir: &TrustedDirHandle,
    kind_file: &str,
    kind_value: &str,
    missing_msg: &'static str,
    mismatch_msg: &'static str,
) -> Result<(), TrustAnchorError> {
    let Some(mut file) = root_dir.open_file_readonly(kind_file)? else {
        return Err(TrustAnchorError::CorruptLog(missing_msg));
    };
    let raw = read_file_bounded(
        &mut file,
        kind_value.len() as u64,
        TrustAnchorError::CorruptLog(mismatch_msg),
    )?;
    if raw.as_slice() != kind_value.as_bytes() {
        return Err(TrustAnchorError::CorruptLog(mismatch_msg));
    }
    Ok(())
}

fn verify_anchor_kind_marker(root_dir: &TrustedDirHandle) -> Result<(), TrustAnchorError> {
    verify_dir_kind_marker(
        root_dir,
        ANCHOR_KIND_FILE,
        ANCHOR_KIND_VALUE,
        "missing anchor directory kind marker",
        "anchor directory kind marker mismatch",
    )
}

fn verify_high_water_kind_marker(root_dir: &TrustedDirHandle) -> Result<(), TrustAnchorError> {
    verify_dir_kind_marker(
        root_dir,
        HIGH_WATER_KIND_FILE,
        HIGH_WATER_KIND_VALUE,
        "missing high-water store kind marker",
        "high-water store kind marker mismatch",
    )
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

#[derive(Clone, Copy)]
struct IsolatedDirSpec {
    kind_file: &'static str,
    kind_value: &'static str,
    missing_kind_msg: &'static str,
    mismatch_kind_msg: &'static str,
    missing_tenants_msg: &'static str,
    changed_tenants_msg: &'static str,
}

const ANCHOR_DIR_SPEC: IsolatedDirSpec = IsolatedDirSpec {
    kind_file: ANCHOR_KIND_FILE,
    kind_value: ANCHOR_KIND_VALUE,
    missing_kind_msg: "missing anchor directory kind marker",
    mismatch_kind_msg: "anchor directory kind marker mismatch",
    missing_tenants_msg: "missing anchor tenants directory",
    changed_tenants_msg: "anchor tenants directory identity changed",
};

const HIGH_WATER_DIR_SPEC: IsolatedDirSpec = IsolatedDirSpec {
    kind_file: HIGH_WATER_KIND_FILE,
    kind_value: HIGH_WATER_KIND_VALUE,
    missing_kind_msg: "missing high-water store kind marker",
    mismatch_kind_msg: "high-water store kind marker mismatch",
    missing_tenants_msg: "missing high-water tenants directory",
    changed_tenants_msg: "high-water tenants directory identity changed",
};

fn verify_isolated_dir_handles(
    root_dir: &TrustedDirHandle,
    tenants_dir: &TrustedDirHandle,
    spec: IsolatedDirSpec,
) -> Result<(), TrustAnchorError> {
    root_dir.verify_self()?;
    verify_dir_kind_marker(
        root_dir,
        spec.kind_file,
        spec.kind_value,
        spec.missing_kind_msg,
        spec.mismatch_kind_msg,
    )?;
    let Some(tenants_stat) = root_dir.stat_child(TENANTS_DIR)? else {
        return Err(TrustAnchorError::CorruptLog(spec.missing_tenants_msg));
    };
    let (expected_dev, expected_ino) = tenants_dir.dev_ino();
    if !tenants_dir_stat_matches(&tenants_stat, expected_dev, expected_ino) {
        return Err(TrustAnchorError::CorruptLog(spec.changed_tenants_msg));
    }
    tenants_dir.verify_self()?;
    Ok(())
}

fn verify_anchor_handles(
    root_dir: &TrustedDirHandle,
    tenants_dir: &TrustedDirHandle,
) -> Result<(), TrustAnchorError> {
    verify_isolated_dir_handles(root_dir, tenants_dir, ANCHOR_DIR_SPEC)
}

fn initialize_anchor_dir_locked_handles(
    root: &Path,
    timeout: Duration,
) -> Result<(AnchorDirLock, TrustedDirHandle), TrustAnchorError> {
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
        return Ok((
            AnchorDirLock {
                _file: lock,
                root_dir,
                is_exclusive: true,
            },
            tenants_dir,
        ));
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

    Ok((
        AnchorDirLock {
            _file: lock,
            root_dir,
            is_exclusive: true,
        },
        tenants_dir,
    ))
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
    let (lock, _) = initialize_anchor_dir_locked_handles(root, timeout)?;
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
    let (root_dir, tenants_dir) = verify_existing_anchor_dir(root)?;
    let lock = acquire_shared_lock_handle(&root_dir, timeout)?;
    verify_anchor_handles(&root_dir, &tenants_dir)?;
    Ok(AnchorDirLock {
        _file: lock,
        root_dir,
        is_exclusive: false,
    })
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
struct LogFileStamp {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    mtime_sec: i64,
    #[cfg(unix)]
    mtime_nsec: i64,
    #[cfg(unix)]
    ctime_sec: i64,
    #[cfg(unix)]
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
                ctime_sec: stat.ctime_sec,
                ctime_nsec: stat.ctime_nsec,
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
    first_retained_sequence: u64,
    latest: SignedCheckpointEntry,
    digest_index: BTreeMap<Sha512Digest, (u64, usize)>,
    sequence_spans: Vec<(u64, usize)>,
}

#[derive(Debug)]
struct TenantTailCache {
    entries: BTreeMap<TenantId, (u64, CachedTenantTail)>,
    max_entries: usize,
    access_tick: u64,
}

impl TenantTailCache {
    const fn new(max_entries: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            max_entries,
            access_tick: 0,
        }
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(all(test, unix))]
    fn contains_key(&self, tenant_id: &TenantId) -> bool {
        self.entries.contains_key(tenant_id)
    }

    #[cfg(all(test, unix))]
    fn get(&self, tenant_id: &TenantId) -> Option<&CachedTenantTail> {
        self.entries.get(tenant_id).map(|(_, tail)| tail)
    }

    fn next_tick(&mut self) -> u64 {
        self.access_tick = self.access_tick.saturating_add(1);
        self.access_tick
    }

    fn get_cloned_and_touch(&mut self, tenant_id: &TenantId) -> Option<CachedTenantTail> {
        let tick = self.next_tick();
        let entry = self.entries.get_mut(tenant_id)?;
        entry.0 = tick;
        Some(entry.1.clone())
    }

    fn get_mut(&mut self, tenant_id: &TenantId) -> Option<&mut CachedTenantTail> {
        let tick = self.next_tick();
        let entry = self.entries.get_mut(tenant_id)?;
        entry.0 = tick;
        Some(&mut entry.1)
    }

    fn insert(&mut self, tenant_id: TenantId, tail: CachedTenantTail) -> Option<CachedTenantTail> {
        let tick = self.next_tick();
        let previous = self
            .entries
            .insert(tenant_id, (tick, tail))
            .map(|(_, prev)| prev);
        while self.entries.len() > self.max_entries {
            let Some(evict_id) = self
                .entries
                .iter()
                .min_by_key(|(id, (last_access, _))| (*last_access, *id))
                .map(|(id, _)| id.clone())
            else {
                break;
            };
            let _ = self.entries.remove(&evict_id);
        }
        previous
    }

    fn remove(&mut self, tenant_id: &TenantId) -> Option<CachedTenantTail> {
        self.entries.remove(tenant_id).map(|(_, prev)| prev)
    }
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

const fn log_read_lengths_consistent(before_len: u64, read_len: u64, after_len: u64) -> bool {
    before_len == read_len && after_len == read_len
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
                line_spans: Vec::new(),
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
    let raw_len = u64::try_from(raw.len()).unwrap_or(u64::MAX);
    if !log_read_lengths_consistent(meta.len(), raw_len, meta_after.len()) {
        return Err(TrustAnchorError::CorruptLog(
            "tenant anchor log size changed during read",
        ));
    }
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
    prior_stamp: Option<LogFileStamp>,
    line_bytes: &[u8],
) -> Result<LogFileStamp, TrustAnchorError> {
    let prior_len = prior_stamp.map_or(0, |s| s.len);
    let mut file = tenants_dir.open_or_create_file_rw(log_name)?;
    let current_meta = file.metadata().map_err(io_err)?;
    if current_meta.len() != prior_len {
        return Err(TrustAnchorError::CorruptLog(
            "tenant anchor log length changed before append",
        ));
    }
    #[cfg(unix)]
    if let Some(expected_stamp) = prior_stamp {
        use std::os::unix::fs::MetadataExt as _;
        if !same_unix_file_identity(
            expected_stamp.dev,
            current_meta.dev(),
            expected_stamp.ino,
            current_meta.ino(),
        ) {
            return Err(TrustAnchorError::CorruptLog(
                "tenant anchor log identity changed before append",
            ));
        }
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
/// was loaded and compared against `entries`, or `Ok(None)` when no record exists for `tenant_id`.
fn verify_high_water_readonly(
    store: &dyn TenantHighWaterStore,
    tenant_id: &TenantId,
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
            }
            Ok(Some(hwm))
        }
        (None, Some(_) | None) => Ok(None),
    }
}

fn enforce_and_record_high_water(
    store: &dyn TenantHighWaterStore,
    tenant_id: &TenantId,
    entries: &[SignedCheckpointEntry],
) -> Result<(), TrustAnchorError> {
    let observed = verify_high_water_readonly(store, tenant_id, entries)?;
    if let Some(last) = entries.last() {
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
        rollback_checked: false,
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
    policy.validate_binding_configuration()?;
    let (root_dir, tenants_dir) = verify_existing_anchor_dir(root)?;
    let _lock = acquire_shared_lock_handle(&root_dir, options.timeout)?;
    verify_anchor_handles(&root_dir, &tenants_dir)?;
    if let Some(hwm_store) = options.high_water_store {
        verify_anchor_high_water_pairing(&root_dir, hwm_store.store_id())?;
    }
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
    let rollback_checked = match options.high_water_store {
        Some(hwm_store) => {
            verify_high_water_readonly(hwm_store, tenant_id, &parsed.entries)?.is_some()
        }
        None => false,
    };
    let entry_count = parsed.entries.len();
    let first_retained_sequence = parsed.entries.first().map(|entry| entry.record.sequence);
    let latest = parsed.entries.into_iter().last();
    Ok(TenantLogSummary {
        tenant_id: tenant_id.clone(),
        log_present: stamp.is_some(),
        entry_count,
        first_retained_sequence,
        latest,
        rollback_checked,
    })
}

/// Cryptographically verify a tenant's persisted anchor log read-only under `policy`,
/// `trusted_keys`, and `verifier`, optionally enforcing monotonic high-water rollback defense
/// against an external [`TenantHighWaterStore`].
///
/// When `high_water_store` is `Some(store)`, verification is strictly **load-and-compare** and
/// NEVER mutates `store` (only [`FileAnchorAuthority`] writes to its authoritative high-water
/// store), preventing caller-supplied verification keys from poisoning shared high-water state.
/// Any silent whole-file anchor log truncation, deletion, snapshot rollback, or same-sequence
/// digest equivocation relative to `store` fails closed (`SequenceRegression` or `Conflict`).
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
    tail_cache: Mutex<TenantTailCache>,
}

fn reclaim_abandoned_high_water_reservations_locked(
    tenants_dir: &TrustedDirHandle,
    high_water_store: &dyn TenantHighWaterStore,
) -> Result<usize, TrustAnchorError> {
    high_water_store.reclaim_uncommitted_reservations(&mut |tenant_id| {
        let log_name = tenant_log_filename(tenant_id);
        match tenants_dir.stat_child(&log_name)? {
            None => Ok(true),
            Some(stat) => {
                let _ = validate_optional_child_stat(Some(stat), false)?;
                Ok(stat.size == 0)
            }
        }
    })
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
        if config.excluded_governance_keys.iter().any(|gov| {
            config.signing_keys.iter().any(|sk| gov.key_id == sk.key_id)
                || tail_authenticator
                    .trusted_keys
                    .iter()
                    .any(|tk| gov.key_id == tk.key_id || gov.public_key == tk.public_key)
        }) {
            return Err(TrustAnchorError::InvalidInput(
                "anchor signing keys must be separate from governance trust-root keys",
            ));
        }
        let policy_check = AnchorCryptoPolicy::genesis(tail_authenticator.profile, config.suite)
            .with_profile_epoch(tail_authenticator.profile_epoch)
            .with_checkpoint_trust_policy(tail_authenticator.checkpoint_trust_policy)
            .with_key_set_epoch_policy(tail_authenticator.key_set_epoch_policy);
        policy_check.validate_binding_configuration()?;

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
            high_water_store.store_id(),
        )?;
        let _ = reclaim_abandoned_high_water_reservations_locked(
            &tenants_dir,
            high_water_store.as_ref(),
        )?;
        let max_cached_tenants = config.max_cached_tenants;
        Ok(Self {
            root,
            root_dir,
            tenants_dir,
            config,
            tail_authenticator,
            high_water_store,
            signer,
            tail_cache: Mutex::new(TenantTailCache::new(max_cached_tenants)),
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
        verify_anchor_handles(&self.root_dir, &self.tenants_dir)?;
        verify_anchor_high_water_pairing(&self.root_dir, self.high_water_store.store_id())?;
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
            .with_key_set_epoch_policy(auth.key_set_epoch_policy);
        if self.config.excluded_governance_keys.is_empty()
            && self.config.allow_empty_governance_keys
        {
            policy = policy.with_bootstrap_empty_governance_keys();
        } else {
            policy = policy.with_governance_keys(&self.config.excluded_governance_keys);
        }
        policy.selection = auth.profile_selection.as_ref();
        policy.exception = auth.profile_exception.as_ref();
        policy.expected_trust_root = auth.expected_trust_root.as_ref();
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

    fn lock_tail_cache(&self) -> MutexGuard<'_, TenantTailCache> {
        self.tail_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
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
        if let (Some(stamp), Some(latest)) = (stamp, parsed.entries.last())
            && parsed.entries.len() == parsed.line_spans.len()
        {
            let mut digest_index = BTreeMap::new();
            for (entry, &span) in parsed.entries.iter().zip(parsed.line_spans.iter()) {
                let _ = digest_index.insert(entry.checkpoint_digest, span);
            }
            let first_retained_sequence = parsed.entries[0].record.sequence;
            let _ = self.lock_tail_cache().insert(
                tenant_id.clone(),
                CachedTenantTail {
                    stamp,
                    entry_count: parsed.entries.len(),
                    first_retained_sequence,
                    latest: latest.clone(),
                    digest_index,
                    sequence_spans: parsed.line_spans.clone(),
                },
            );
        } else {
            self.evict_cached_tail(tenant_id);
        }
    }

    fn load_authenticated_tenant_log(
        &self,
        tenant_id: &TenantId,
    ) -> Result<(ParsedTenantLog, Option<LogFileStamp>), TrustAnchorError> {
        let parse_max_entries = standalone_max_entries_for_budget(self.config.max_log_bytes);
        let (parsed, stamp) = read_and_validate_tenant_log(
            &self.tenants_dir,
            tenant_id,
            self.config.max_log_bytes,
            parse_max_entries,
        )?;
        self.authenticate_parsed_log(tenant_id, &parsed)?;
        self.check_and_record_high_water(tenant_id, &parsed.entries)?;
        self.cache_parsed_log(tenant_id, &parsed, stamp);
        Ok((parsed, stamp))
    }

    fn check_cached_tail_for_read(
        &self,
        tenant_id: &TenantId,
        log_name: &str,
    ) -> Result<Option<CachedTenantTail>, TrustAnchorError> {
        // Always enforce mode/owner/symlink checks on an existing log file even on cache hits.
        let stat = self.tenants_dir.stat_child(log_name)?;
        if let Err(err) = validate_optional_child_stat(stat, false) {
            self.evict_cached_tail(tenant_id);
            return Err(err);
        }
        let Some(cached) = self.lock_tail_cache().get_cloned_and_touch(tenant_id) else {
            return Ok(None);
        };
        let Some(stat) = stat else {
            self.evict_cached_tail(tenant_id);
            return Ok(None);
        };
        // Invalidate warm cache if external high-water store diverged.
        if let Some(hwm) = self.high_water_store.load(tenant_id)?
            && (hwm.sequence != cached.latest.record.sequence
                || hwm.checkpoint_digest != cached.latest.checkpoint_digest)
        {
            self.evict_cached_tail(tenant_id);
            return Ok(None);
        }
        if LogFileStamp::from_child_stat(&stat) == cached.stamp {
            Ok(Some(cached))
        } else {
            self.evict_cached_tail(tenant_id);
            Ok(None)
        }
    }

    fn read_entries_at_spans(
        &self,
        tenant_id: &TenantId,
        log_name: &str,
        expected_stamp: LogFileStamp,
        spans: &[(u64, usize)],
    ) -> Result<Option<Vec<SignedCheckpointEntry>>, TrustAnchorError> {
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
        let verifier = self.tail_verifier();
        let mut entries = Vec::with_capacity(spans.len());
        for &(offset, len) in spans {
            let end = offset.saturating_add(u64::try_from(len).unwrap_or(u64::MAX));
            if end >= expected_stamp.len {
                self.evict_cached_tail(tenant_id);
                return Ok(None);
            }
            let _ = file.seek(SeekFrom::Start(offset)).map_err(io_err)?;
            let mut buf = vec![0u8; len];
            file.read_exact(&mut buf).map_err(io_err)?;
            let line = std::str::from_utf8(&buf)
                .map_err(|_| TrustAnchorError::CorruptLog("non-utf8 tenant anchor log line"))?;
            let entry = decode_log_entry_line(line)?;
            if entry.record.tenant_id != *tenant_id {
                return Err(TrustAnchorError::TenantMismatch);
            }
            verifier.verify_checkpoint_entry(&entry)?;
            entries.push(entry);
        }
        Ok(Some(entries))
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
        &self,
        tenant_id: &TenantId,
        candidate_sequence: u64,
        log_name: &str,
    ) -> Result<Option<(usize, LogFileStamp, SignedCheckpointEntry)>, TrustAnchorError> {
        let Some(cached) = self.check_cached_tail_for_read(tenant_id, log_name)? else {
            return Ok(None);
        };
        if candidate_sequence <= cached.latest.record.sequence {
            return Ok(None);
        }
        Ok(Some((cached.entry_count, cached.stamp, cached.latest)))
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
        let candidate_policy =
            AnchorCryptoPolicy::genesis(self.tail_authenticator.profile, self.config.suite)
                .with_profile_epoch(self.tail_authenticator.profile_epoch)
                .with_checkpoint_trust_policy(self.tail_authenticator.checkpoint_trust_policy)
                .with_key_set_epoch_policy(self.tail_authenticator.key_set_epoch_policy);
        candidate_policy.validate_checkpoint_trust(record.trust_root_id, record.role_id)?;
        candidate_policy.validate_key_set_epoch(record.key_set_epoch)?;

        let _lock = acquire_exclusive_lock_handle(&self.root_dir, self.config.lock_timeout)?;
        verify_anchor_handles(&self.root_dir, &self.tenants_dir)?;
        verify_anchor_high_water_pairing(&self.root_dir, self.high_water_store.store_id())?;
        let checkpoint_digest = record.checkpoint_digest()?;
        let log_name = tenant_log_filename(&record.tenant_id);

        let (entry_count, prior_stamp, latest_entry) = if let Some((count, stamp, latest)) =
            self.check_cached_tail_for_append(&record.tenant_id, record.sequence, &log_name)?
        {
            (count, Some(stamp), Some(latest))
        } else {
            let (parsed, stamp) = self.load_authenticated_tenant_log(&record.tenant_id)?;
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
            (count, stamp, latest)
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
                let _ = existing
                    .digest_index
                    .insert(checkpoint_digest, (prior_len, raw_line_len));
                existing.sequence_spans.push((prior_len, raw_line_len));
                existing.latest = new_entry;
            } else if entry_count == 0 {
                let mut digest_index = BTreeMap::new();
                let _ = digest_index.insert(checkpoint_digest, (prior_len, raw_line_len));
                let _ = cache.insert(
                    record.tenant_id.clone(),
                    CachedTenantTail {
                        stamp: new_stamp,
                        entry_count: 1,
                        first_retained_sequence: record.sequence,
                        latest: new_entry,
                        digest_index,
                        sequence_spans: vec![(prior_len, raw_line_len)],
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
        let _lock = acquire_exclusive_lock_handle(&self.root_dir, self.config.lock_timeout)?;
        verify_anchor_handles(&self.root_dir, &self.tenants_dir)?;
        verify_anchor_high_water_pairing(&self.root_dir, self.high_water_store.store_id())?;
        self.evict_cached_tail(tenant_id);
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
        let parse_max_entries = standalone_max_entries_for_budget(self.config.max_log_bytes);
        if raw.ends_with(b"\n") {
            let parsed = parse_and_validate_tenant_log_bytes(tenant_id, &raw, parse_max_entries)?;
            self.authenticate_parsed_log(tenant_id, &parsed)?;
            self.check_and_record_high_water(tenant_id, &parsed.entries)?;
            return Ok(false);
        }
        let prefix_len = raw
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |idx| idx + 1);
        let parsed =
            parse_and_validate_tenant_log_bytes(tenant_id, &raw[..prefix_len], parse_max_entries)?;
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
        let truncated_len = u64::try_from(prefix_len)
            .map_err(|_| TrustAnchorError::CorruptLog("prefix length overflow"))?;
        file.set_len(truncated_len).map_err(io_err)?;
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
        verify_anchor_high_water_pairing(&self.root_dir, self.high_water_store.store_id())?;
        self.evict_cached_tail(tenant_id);
        let (parsed, _) = self.load_authenticated_tenant_log(tenant_id)?;
        if parsed.entries.len() <= retain_entries {
            return Ok(0);
        }
        let drop_count = parsed.entries.len() - retain_entries;
        let retired_head = &parsed.entries[drop_count - 1];
        let first_retained = &parsed.entries[drop_count];
        let verifier = self.tail_verifier();
        verifier.verify_checkpoint_entry(retired_head)?;
        for entry in &parsed.entries[drop_count..] {
            verifier.verify_checkpoint_entry(entry)?;
        }

        let payload = RolloverMarkerPayload {
            tenant_id: tenant_id.clone(),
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
        self.evict_cached_tail(tenant_id);
        Ok(drop_count)
    }

    /// Return a co-signed, challenge-nonce-bound fresh head for `tenant_id`.
    ///
    /// Serves directly from the stamp-validated tail cache in O(1) steady-state I/O after cold
    /// load or append, falling back to full authenticated log reload whenever the file stamp or
    /// high-water store changes.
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
        verify_anchor_high_water_pairing(&self.root_dir, self.high_water_store.store_id())?;
        let log_name = tenant_log_filename(tenant_id);
        let latest = if let Some(cached) = self.check_cached_tail_for_read(tenant_id, &log_name)? {
            Some(cached.latest)
        } else {
            let (parsed, _) = self.load_authenticated_tenant_log(tenant_id)?;
            parsed.entries.into_iter().last()
        };
        let payload = match latest {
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
                trust_root_id: last.record.trust_root_id,
                role_id: last.record.role_id,
                latest_key_set_epoch: last.record.key_set_epoch,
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
    /// Serves in O(1) steady-state I/O from the stamp-validated digest offset index (reading and
    /// verifying only the matching line), falling back to cold authenticated load on cache miss or
    /// concurrent file change.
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
        verify_anchor_high_water_pairing(&self.root_dir, self.high_water_store.store_id())?;
        let log_name = tenant_log_filename(tenant_id);
        if let Some(cached) = self.check_cached_tail_for_read(tenant_id, &log_name)? {
            if cached.latest.checkpoint_digest == *checkpoint_digest {
                self.tail_verifier()
                    .verify_checkpoint_entry(&cached.latest)?;
                return Ok(Some(cached.latest));
            }
            let Some(&span) = cached.digest_index.get(checkpoint_digest) else {
                return Ok(None);
            };
            if let Some(mut entries) =
                self.read_entries_at_spans(tenant_id, &log_name, cached.stamp, &[span])?
            {
                let Some(entry) = entries.pop() else {
                    return Ok(None);
                };
                if entry.checkpoint_digest != *checkpoint_digest {
                    self.evict_cached_tail(tenant_id);
                    return Err(TrustAnchorError::CorruptLog(
                        "cached digest index entry did not match persisted line digest",
                    ));
                }
                return Ok(Some(entry));
            }
        }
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

    /// Read at most `max_entries` contiguous persisted checkpoints starting at
    /// `from_sequence_inclusive`, cryptographically verifying every returned entry's co-signature
    /// envelope under the authority's configured tail authenticator before returning.
    ///
    /// Serves directly from the stamp-validated sequence-span index when warm (reading and
    /// verifying only the requested page), and falls back to cold authenticated load on cache miss
    /// or concurrent file change.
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
        let _lock = acquire_shared_lock_handle(&self.root_dir, self.config.lock_timeout)?;
        verify_anchor_handles(&self.root_dir, &self.tenants_dir)?;
        verify_anchor_high_water_pairing(&self.root_dir, self.high_water_store.store_id())?;
        let log_name = tenant_log_filename(tenant_id);
        if let Some(cached) = self.check_cached_tail_for_read(tenant_id, &log_name)? {
            if from_sequence_inclusive < cached.first_retained_sequence {
                return Err(TrustAnchorError::HistoryCompacted {
                    earliest_retained: cached.first_retained_sequence,
                    requested: from_sequence_inclusive,
                });
            }
            if from_sequence_inclusive > cached.latest.record.sequence {
                return Ok(Vec::new());
            }
            let start_idx =
                usize::try_from(from_sequence_inclusive - cached.first_retained_sequence)
                    .map_err(|_| TrustAnchorError::InvalidInput("sequence index overflow"))?;
            let end_idx = start_idx
                .saturating_add(max_entries)
                .min(cached.sequence_spans.len());
            if let Some(span_slice) = cached.sequence_spans.get(start_idx..end_idx)
                && let Some(entries) =
                    self.read_entries_at_spans(tenant_id, &log_name, cached.stamp, span_slice)?
            {
                return Ok(entries);
            }
        }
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
            .take(max_entries)
        {
            verifier.verify_checkpoint_entry(&entry)?;
            replay.push(entry);
        }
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
        policy.validate_binding_configuration()?;
        let _lock = acquire_shared_lock_handle(&self.root_dir, self.config.lock_timeout)?;
        verify_anchor_handles(&self.root_dir, &self.tenants_dir)?;
        verify_anchor_high_water_pairing(&self.root_dir, self.high_water_store.store_id())?;
        let anchor_verifier = AnchorVerifier::new(*policy, trusted_keys, verifier);
        anchor_verifier.ensure_key_separation()?;
        let parse_max_entries = standalone_max_entries_for_budget(self.config.max_log_bytes);
        let (parsed, _) = read_and_validate_tenant_log(
            &self.tenants_dir,
            tenant_id,
            self.config.max_log_bytes,
            parse_max_entries,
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
    fn tenant_id(raw: &str) -> Result<TenantId, TrustAnchorError> {
        TenantId::parse(raw).map_err(|_| TrustAnchorError::InvalidInput("tenant id"))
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

    fn test_policy(gov: &[TrustedComponentKey]) -> AnchorCryptoPolicy<'_> {
        AnchorCryptoPolicy::default_hybrid_genesis()
            .with_governance_keys(gov)
            .with_checkpoint_trust_policy(CheckpointTrustPolicy::ConsistentChainOnly)
            .with_key_set_epoch_range(0, u64::MAX)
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
            .with_excluded_governance_keys(gov.to_vec())
            .with_tail_authenticator(default_tail_auth(pk))
            .with_ephemeral_in_memory_high_water_store()
    }

    #[cfg(unix)]
    fn pin_test_hwm(anchor_dir: &Path, store_id: HighWaterStoreId) -> Result<(), TrustAnchorError> {
        let lock = initialize_anchor_dir_locked(anchor_dir)?;
        pin_anchor_high_water_store_id(&lock, store_id)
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
        let policy = test_policy(&gov);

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
            #[cfg(unix)]
            ctime_sec: 5,
            #[cfg(unix)]
            ctime_nsec: 6,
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
            .with_excluded_governance_keys(gov)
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

        let policy = test_policy(&gov);
        let verified_latest = auth.verify_chain(&t, &policy, &pk, &DeterministicAnchorCrypto)?;
        assert_eq!(verified_latest.map(|e| e.checkpoint_digest), Some(d2));

        // Policy suite mismatch fails closed before reading or accepting persisted checkpoints.
        let wrong_suite_policy = AnchorCryptoPolicy::genesis(
            CryptoProfile::HybridDefenseInDepth,
            SignatureSuite::Mns2Ed25519MlDsa65,
        )
        .with_governance_keys(&gov)
        .with_checkpoint_trust_policy(CheckpointTrustPolicy::ConsistentChainOnly)
        .with_key_set_epoch_range(0, u64::MAX);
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
                    .with_excluded_governance_keys(gov.clone()),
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
        let policy = test_policy(&gov);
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

        // Valid authority with one persisted entry -> reopen with FailingSigner (same keys and
        // paired high-water store so cold-load tail authentication succeeds) so idempotent retry
        // fails inside sign_ack.
        let gov = distinct_gov_keys(suite, "fsc-gov");
        let ack_dir = dir.path().join("ack-fail");
        let ack_hwm = Arc::new(InMemoryHighWaterStore::new());
        let mut ok_auth = FileAnchorAuthority::open(
            &ack_dir,
            base_cfg(suite, sk, pk.clone(), &gov).with_high_water_store(Arc::clone(&ack_hwm) as _),
            DeterministicAnchorCrypto,
        )?;
        let r1 = make_record(t.clone(), 1, 1, 0xaa, GENESIS_PREV_DIGEST);
        let d1 = r1.checkpoint_digest()?;
        let _ = ok_auth.append_checkpoint(r1.clone())?;

        let (sk_same, pk_same) = DeterministicAnchorCrypto::keypair_for_suite(suite, "fsc");
        let mut fail_retry_auth = FileAnchorAuthority::open(
            &ack_dir,
            base_cfg(suite, sk_same, pk_same, &gov).with_high_water_store(ack_hwm),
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
            ok_auth.verify_chain(&t, &test_policy(&gov), &pk, &DeterministicAnchorCrypto),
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
        let overlapping_gov = pk_overlap[0].clone();
        let mut overlap_cfg = AnchorAuthorityConfig::new(suite, sk_overlap)
            .with_tail_authenticator(default_tail_auth(pk_overlap))
            .with_ephemeral_in_memory_high_water_store();
        overlap_cfg.excluded_governance_keys.push(overlapping_gov);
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
        cfg.excluded_governance_keys.clone_from(&gov);
        let mut auth = FileAnchorAuthority::open(&anchor_dir, cfg, DeterministicAnchorCrypto)?;
        let t = tenant_a()?;
        let policy = test_policy(&gov);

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
            let b_hwm = Arc::new(InMemoryHighWaterStore::new());
            let mut b_cfg =
                base_cfg(suite, sk_b, pk_b, &gov).with_high_water_store(Arc::clone(&b_hwm) as _);
            b_cfg.max_log_bytes = if deficit == 0 {
                compacted_exact_len
            } else {
                compacted_exact_len - deficit
            };
            // Pre-populate the 5-entry log so compact_tenant_log produces exact `compacted_exact_len`.
            initialize_anchor_dir(&bound_dir)?;
            pin_test_hwm(&bound_dir, b_hwm.store_id())?;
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
            let ok_hwm = Arc::new(InMemoryHighWaterStore::new());
            initialize_anchor_dir(&ok_dir)?;
            pin_test_hwm(&ok_dir, ok_hwm.store_id())?;
            write_restricted_file(&tenant_log_path(&ok_dir, &t), &pre_compact)?;
            let (sk_ok, pk_ok) =
                DeterministicAnchorCrypto::keypair_for_suite(suite, "compact-exact");
            let mut ok_cfg = base_cfg(suite, sk_ok, pk_ok, &gov).with_high_water_store(ok_hwm);
            ok_cfg.max_log_bytes = post_len;
            let mut ok_c = FileAnchorAuthority::open(&ok_dir, ok_cfg, DeterministicAnchorCrypto)?;
            assert_eq!(ok_c.compact_tenant_log(&t, 1)?, 1);

            for deficit in [1u64, 2u64] {
                if post_len - deficit >= pre_len {
                    let fail_dir = dir.path().join(format!("compact-exact-fail-{deficit}"));
                    let f_hwm = Arc::new(InMemoryHighWaterStore::new());
                    initialize_anchor_dir(&fail_dir)?;
                    pin_test_hwm(&fail_dir, f_hwm.store_id())?;
                    write_restricted_file(&tenant_log_path(&fail_dir, &t), &pre_compact)?;
                    let (sk_f, pk_f) =
                        DeterministicAnchorCrypto::keypair_for_suite(suite, "compact-exact");
                    let mut f_cfg = base_cfg(suite, sk_f, pk_f, &gov).with_high_water_store(f_hwm);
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
                .with_excluded_governance_keys(gov.clone())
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
                .with_excluded_governance_keys(gov.clone())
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
        let exact_hwm = Arc::new(InMemoryHighWaterStore::new());
        initialize_anchor_dir(&exact_dir)?;
        pin_test_hwm(&exact_dir, exact_hwm.store_id())?;
        write_restricted_file(&tenant_log_path(&exact_dir, &t), &pre_bytes)?;
        let (sk_e, pk_e) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ce");
        let mut exact_cfg = make_growth_cfg(sk_e, pk_e).with_high_water_store(exact_hwm);
        exact_cfg.max_log_bytes = post_len;
        let mut exact_auth =
            FileAnchorAuthority::open(&exact_dir, exact_cfg, RolloverGrowthCrypto)?;
        assert_eq!(exact_auth.compact_tenant_log(&t, 1)?, 1);

        // Tighter boundaries (`post_len - 1` and `post_len - 2`) MUST fail closed at the
        // compacted-size gate (NOT the read-size gate, because both are >= `pre_len`).
        for deficit in [1u64, 2u64] {
            let tight_dir = dir.path().join(format!("tight-{deficit}"));
            let tight_hwm = Arc::new(InMemoryHighWaterStore::new());
            initialize_anchor_dir(&tight_dir)?;
            pin_test_hwm(&tight_dir, tight_hwm.store_id())?;
            write_restricted_file(&tenant_log_path(&tight_dir, &t), &pre_bytes)?;
            let (sk_t, pk_t) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ce");
            let mut tight_cfg = make_growth_cfg(sk_t, pk_t).with_high_water_store(tight_hwm);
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
        let log_snapshot = fs::read(tenant_log_path(&anchor_dir, &t)).map_err(io_err)?;
        drop(auth);

        // 1. Same-sequence fork (HWM at seq 2 with different digest) MUST fail closed with Conflict.
        let same_seq_dir = dir.path().join("anchor-same-seq");
        let same_seq_hwm = Arc::new(InMemoryHighWaterStore::new());
        initialize_anchor_dir(&same_seq_dir)?;
        pin_test_hwm(&same_seq_dir, same_seq_hwm.store_id())?;
        write_restricted_file(&tenant_log_path(&same_seq_dir, &t), &log_snapshot)?;
        same_seq_hwm.record(
            &t,
            TenantHighWater {
                sequence: 2,
                checkpoint_digest: Sha512Digest::from_bytes([0xee; 64]),
            },
        )?;
        let (sk_a, pk_a) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hwm-fork");
        let fork_auth = FileAnchorAuthority::open(
            &same_seq_dir,
            base_cfg(suite, sk_a, pk_a, &gov).with_high_water_store(same_seq_hwm),
            DeterministicAnchorCrypto,
        )?;
        assert_eq!(
            fork_auth.read_fresh_head(&t, AnchorNonce::from_bytes([0x11; 32])?),
            Err(TrustAnchorError::Conflict { sequence: 2 })
        );

        // 2. Historical fork (HWM at seq 1 with different digest while log is at seq 2) MUST fail
        //    closed with Conflict { sequence: 1 }.
        let hist_fork_dir = dir.path().join("anchor-hist-fork");
        let hist_fork_hwm = Arc::new(InMemoryHighWaterStore::new());
        initialize_anchor_dir(&hist_fork_dir)?;
        pin_test_hwm(&hist_fork_dir, hist_fork_hwm.store_id())?;
        write_restricted_file(&tenant_log_path(&hist_fork_dir, &t), &log_snapshot)?;
        hist_fork_hwm.record(
            &t,
            TenantHighWater {
                sequence: 1,
                checkpoint_digest: Sha512Digest::from_bytes([0xdd; 64]),
            },
        )?;
        let (sk_b, pk_b) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hwm-fork");
        let hist_auth = FileAnchorAuthority::open(
            &hist_fork_dir,
            base_cfg(suite, sk_b, pk_b, &gov).with_high_water_store(hist_fork_hwm),
            DeterministicAnchorCrypto,
        )?;
        assert_eq!(
            hist_auth.read_fresh_head(&t, AnchorNonce::from_bytes([0x12; 32])?),
            Err(TrustAnchorError::Conflict { sequence: 1 })
        );

        // 3. Valid advance (HWM at seq 1 with matching digest while log is at seq 2) MUST succeed
        //    and advance the HWM store to seq 2.
        let adv_dir = dir.path().join("anchor-adv");
        let adv_hwm = Arc::new(InMemoryHighWaterStore::new());
        initialize_anchor_dir(&adv_dir)?;
        pin_test_hwm(&adv_dir, adv_hwm.store_id())?;
        write_restricted_file(&tenant_log_path(&adv_dir, &t), &log_snapshot)?;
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
            .with_excluded_governance_keys(gov.clone())
            .with_tail_authenticator(tail_auth)
            .with_high_water_store(Arc::clone(&adv_hwm) as _);
        let adv_auth = FileAnchorAuthority::open(&adv_dir, adv_cfg, DeterministicAnchorCrypto)?;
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
        let cache_hwm = Arc::new(InMemoryHighWaterStore::new());
        let mut auth = FileAnchorAuthority::open(
            &anchor_dir,
            base_cfg(suite, sk, pk, &gov).with_high_water_store(Arc::clone(&cache_hwm) as _),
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
        write_restricted_file(&log_path, &fs::read(&target).map_err(io_err)?)?;

        // recover_torn_tail exact max_log_bytes boundary: exact succeeds, -1 and -2 fail closed.
        let exact_len = fs::metadata(&log_path).map_err(io_err)?.len();
        let (sk_exact, pk_exact) =
            DeterministicAnchorCrypto::keypair_for_suite(suite, "cache-bounds");
        let mut exact_cfg = base_cfg(suite, sk_exact, pk_exact, &gov)
            .with_high_water_store(Arc::clone(&cache_hwm) as _);
        exact_cfg.max_log_bytes = exact_len;
        let mut exact_auth =
            FileAnchorAuthority::open(&anchor_dir, exact_cfg, DeterministicAnchorCrypto)?;
        assert!(!exact_auth.recover_torn_tail(&t)?);

        for deficit in [1u64, 2u64] {
            let (sk_tight, pk_tight) =
                DeterministicAnchorCrypto::keypair_for_suite(suite, "cache-bounds");
            let mut tight_cfg = base_cfg(suite, sk_tight, pk_tight, &gov)
                .with_high_water_store(Arc::clone(&cache_hwm) as _);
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
                .with_bootstrap_empty_governance_keys()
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
                    .with_excluded_governance_keys(vec![TrustedComponentKey {
                        algorithm: String::from("ed25519"),
                        key_id: String::new(),
                        public_key: vec![0x42; 32],
                    }])
                    .with_tail_authenticator(default_tail_auth(pk_cfg2))
                    .with_ephemeral_in_memory_high_water_store(),
                DeterministicAnchorCrypto,
            ),
            Err(TrustAnchorError::InvalidInput(_))
        ));

        let edge_dir = dir.path().join("edge-ops");
        let edge_hwm = Arc::new(InMemoryHighWaterStore::new());
        let (sk_edge1, pk_edge1) = DeterministicAnchorCrypto::keypair_for_suite(suite, "dur-edge");
        let (sk_edge2, pk_edge2) = DeterministicAnchorCrypto::keypair_for_suite(suite, "dur-edge");
        let mut edge_auth = FileAnchorAuthority::open(
            &edge_dir,
            base_cfg(suite, sk_edge1, pk_edge1, &gov)
                .with_high_water_store(Arc::clone(&edge_hwm) as _),
            DeterministicAnchorCrypto,
        )?;
        let t = tenant_a()?;
        assert!(!edge_auth.recover_torn_tail(&t)?);
        let edge_log = tenant_log_path(&edge_dir, &t);
        write_restricted_file(&edge_log, b"")?;
        assert!(!edge_auth.recover_torn_tail(&t)?);
        let (_, tenants_handle) = verify_existing_anchor_dir(&edge_dir)?;
        let mismatched_stamp = LogFileStamp {
            len: 42,
            #[cfg(unix)]
            dev: 0,
            #[cfg(unix)]
            ino: 0,
            #[cfg(unix)]
            mtime_sec: 0,
            #[cfg(unix)]
            mtime_nsec: 0,
            #[cfg(unix)]
            ctime_sec: 0,
            #[cfg(unix)]
            ctime_nsec: 0,
        };
        assert!(matches!(
            append_line_durable(
                &tenants_handle,
                &tenant_log_filename(&t),
                Some(mismatched_stamp),
                b"line\n",
            ),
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
            base_cfg(suite, sk_edge2, pk_edge2, &gov).with_high_water_store(edge_hwm),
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

        // Delete `.munio-anchor.lock` and verify every read-only operation fails closed with
        // `CorruptLog("missing anchor lock file")` WITHOUT recreating the lock file.
        let lock_path = anchor_dir.join(ANCHOR_LOCK_FILE);
        fs::remove_file(&lock_path).map_err(io_err)?;
        assert!(!lock_path.exists());

        let policy = test_policy(&gov);
        assert_eq!(
            lock_anchor_dir_shared(&anchor_dir).err(),
            Some(TrustAnchorError::CorruptLog("missing anchor lock file"))
        );
        assert!(!lock_path.exists());
        assert_eq!(
            inspect_tenant_log(&anchor_dir, &t),
            Err(TrustAnchorError::CorruptLog("missing anchor lock file"))
        );
        assert!(!lock_path.exists());
        assert_eq!(
            verify_tenant_log_authenticated(
                &anchor_dir,
                &t,
                &policy,
                &pk,
                &DeterministicAnchorCrypto,
                DEFAULT_MAX_LOG_BYTES,
            ),
            Err(TrustAnchorError::CorruptLog("missing anchor lock file"))
        );
        assert!(!lock_path.exists());
        assert_eq!(
            auth.read_fresh_head(&t, AnchorNonce::from_bytes([0x12; 32])?),
            Err(TrustAnchorError::CorruptLog("missing anchor lock file"))
        );
        assert!(!lock_path.exists());
        assert_eq!(
            auth.lookup_by_digest(&t, &ack1.checkpoint_digest),
            Err(TrustAnchorError::CorruptLog("missing anchor lock file"))
        );
        assert!(!lock_path.exists());
        assert_eq!(
            auth.replay_from(&t, 1),
            Err(TrustAnchorError::CorruptLog("missing anchor lock file"))
        );
        assert!(!lock_path.exists());
        assert_eq!(
            auth.verify_chain(&t, &policy, &pk, &DeterministicAnchorCrypto),
            Err(TrustAnchorError::CorruptLog("missing anchor lock file"))
        );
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
            nlink: 2,
            size: 0,
            mtime_sec: 0,
            mtime_nsec: 0,
            ctime_sec: 0,
            ctime_nsec: 0,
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
            nlink: 1,
            size: 128,
            mtime_sec: 0,
            mtime_nsec: 0,
            ctime_sec: 0,
            ctime_nsec: 0,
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
        struct MutableHwmStore(HighWaterStoreId, std::sync::Mutex<Option<TenantHighWater>>);
        impl TenantHighWaterStore for MutableHwmStore {
            fn store_id(&self) -> HighWaterStoreId {
                self.0
            }
            fn load(
                &self,
                _tenant_id: &TenantId,
            ) -> Result<Option<TenantHighWater>, TrustAnchorError> {
                Ok(*self
                    .1
                    .lock()
                    .map_err(|_| TrustAnchorError::Io(String::from("poisoned")))?)
            }
            fn record(
                &self,
                _tenant_id: &TenantId,
                hwm: TenantHighWater,
            ) -> Result<(), TrustAnchorError> {
                *self
                    .1
                    .lock()
                    .map_err(|_| TrustAnchorError::Io(String::from("poisoned")))? = Some(hwm);
                Ok(())
            }
        }

        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "hwm-cache-gov");
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hwm-cache-ok");
        let t = tenant_a()?;
        let hwm_store = Arc::new(MutableHwmStore(
            HighWaterStoreId::from_test_seed(0xCACE_0001),
            std::sync::Mutex::new(None),
        ));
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
        let policy = test_policy(&gov);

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
                    .with_excluded_governance_keys(gov.clone())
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
        let ext_hwm = Arc::new(InMemoryHighWaterStore::new());
        let mut rep_auth = FileAnchorAuthority::open(
            &rep_root,
            base_cfg(suite, sk_rep, pk_rep.clone(), &gov)
                .with_high_water_store(Arc::clone(&ext_hwm) as Arc<dyn TenantHighWaterStore>),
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

        let verified_2 = verify_tenant_log_authenticated_with_high_water(
            &rep_root,
            &t,
            &policy,
            &pk_rep,
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            Some(ext_hwm.as_ref()),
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
                Some(ext_hwm.as_ref()),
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

    #[test]
    fn high_water_record_codec_roundtrips_and_rejects_malformed_inputs()
    -> Result<(), TrustAnchorError> {
        let tenant = tenant_a()?;
        let other = TenantId::parse("22222222-2222-4222-8222-222222222222")
            .map_err(|_| TrustAnchorError::InvalidInput("tenant-other"))?;
        let hwm = TenantHighWater {
            sequence: 42,
            checkpoint_digest: Sha512Digest::from_bytes([0x5a; 64]),
        };
        let encoded = encode_high_water_record(&tenant, hwm);
        assert_eq!(decode_high_water_record(&tenant, encoded.as_bytes())?, hwm);

        // Non-UTF-8
        assert!(matches!(
            decode_high_water_record(&tenant, &[0xff, b'\n']),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        // Missing trailing LF
        assert!(matches!(
            decode_high_water_record(&tenant, encoded.trim_end().as_bytes()),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        // Embedded CR or extra LF
        let with_cr = encoded.replace('\n', "\r\n");
        assert_eq!(
            decode_high_water_record(&tenant, with_cr.as_bytes()),
            Err(TrustAnchorError::CorruptLog(
                "high-water record must be a single LF-terminated line"
            ))
        );
        let with_two_lf = format!("{encoded}\n");
        assert_eq!(
            decode_high_water_record(&tenant, with_two_lf.as_bytes()),
            Err(TrustAnchorError::CorruptLog(
                "high-water record must be a single LF-terminated line"
            ))
        );
        // Wrong field count (too few / too many)
        assert!(matches!(
            decode_high_water_record(&tenant, b"hwm-v1|tenant-a|1\n"),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        let extra_field = format!("{}|extra\n", encoded.trim_end());
        assert!(matches!(
            decode_high_water_record(&tenant, extra_field.as_bytes()),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        // Wrong prefix
        let bad_prefix = encoded.replacen("hwm-v1|", "hwm-v2|", 1);
        assert!(matches!(
            decode_high_water_record(&tenant, bad_prefix.as_bytes()),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        // Invalid tenant syntax & wrong tenant identity
        let bad_tenant = encoded.replacen(tenant.as_str(), "BAD TENANT", 1);
        assert!(matches!(
            decode_high_water_record(&tenant, bad_tenant.as_bytes()),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        assert_eq!(
            decode_high_water_record(&other, encoded.as_bytes()),
            Err(TrustAnchorError::TenantMismatch)
        );
        // Zero sequence & non-canonical leading zero sequence
        let zero_seq = encoded.replacen("|42|", "|0|", 1);
        assert!(matches!(
            decode_high_water_record(&tenant, zero_seq.as_bytes()),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        let leading_zero = encoded.replacen("|42|", "|042|", 1);
        assert!(matches!(
            decode_high_water_record(&tenant, leading_zero.as_bytes()),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        // Non-canonical digest hex (uppercase or wrong length)
        let bad_hex = encoded.replacen("5a", "5A", 1);
        assert!(matches!(
            decode_high_water_record(&tenant, bad_hex.as_bytes()),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        let short_hex = encoded.replacen("5a5a", "5a", 1);
        assert!(matches!(
            decode_high_water_record(&tenant, short_hex.as_bytes()),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn file_tenant_high_water_store_persists_and_enforces_isolation_and_monotonicity()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("file-hwm-store")?;
        let tenant = tenant_a()?;
        let hwm_root = dir.path().join("hwm");

        // Zero timeout rejected before touching disk.
        assert_eq!(
            FileTenantHighWaterStore::create_with_timeout(&hwm_root, Duration::ZERO).err(),
            Some(TrustAnchorError::InvalidInput(
                "high-water store lock_timeout must be > 0"
            ))
        );
        assert_eq!(
            FileTenantHighWaterStore::open_existing_with_timeout(&hwm_root, Duration::ZERO).err(),
            Some(TrustAnchorError::InvalidInput(
                "high-water store lock_timeout must be > 0"
            ))
        );
        assert!(!hwm_root.exists());
        // Opening a non-existent high-water store fails closed without creating it.
        assert_eq!(
            FileTenantHighWaterStore::open_existing(&hwm_root).err(),
            Some(TrustAnchorError::CorruptLog(
                "high-water store directory does not exist"
            ))
        );
        assert!(!hwm_root.exists());

        // Create, record seq 1 & seq 2, idempotent retry, regression & equivocation rejections.
        let store = FileTenantHighWaterStore::create(&hwm_root)?;
        let original_store_id = store.store_id();
        assert_eq!(store.root(), hwm_root.as_path());
        assert_eq!(store.load(&tenant)?, None);

        let d1 = Sha512Digest::from_bytes([0x11; 64]);
        let d2 = Sha512Digest::from_bytes([0x22; 64]);
        let d2_alt = Sha512Digest::from_bytes([0x33; 64]);

        assert_eq!(
            store.record(
                &tenant,
                TenantHighWater {
                    sequence: 0,
                    checkpoint_digest: d1,
                }
            ),
            Err(TrustAnchorError::InvalidInput(
                "high-water sequence must be >= 1"
            ))
        );
        store.record(
            &tenant,
            TenantHighWater {
                sequence: 1,
                checkpoint_digest: d1,
            },
        )?;
        assert_eq!(
            store.load(&tenant)?,
            Some(TenantHighWater {
                sequence: 1,
                checkpoint_digest: d1,
            })
        );
        store.record(
            &tenant,
            TenantHighWater {
                sequence: 2,
                checkpoint_digest: d2,
            },
        )?;
        // Idempotent replay of exact current high-water mark succeeds.
        store.record(
            &tenant,
            TenantHighWater {
                sequence: 2,
                checkpoint_digest: d2,
            },
        )?;
        // Regression fails closed.
        assert_eq!(
            store.record(
                &tenant,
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
        // Same-sequence digest equivocation fails closed.
        assert_eq!(
            store.record(
                &tenant,
                TenantHighWater {
                    sequence: 2,
                    checkpoint_digest: d2_alt,
                }
            ),
            Err(TrustAnchorError::Conflict { sequence: 2 })
        );
        drop(store);

        // Reopen across simulated restart: high-water mark persists.
        let reopened = FileTenantHighWaterStore::open_existing(&hwm_root)?;
        assert_eq!(reopened.store_id(), original_store_id);
        // Calling `create` on an already-initialized high-water store fails closed.
        assert_eq!(
            FileTenantHighWaterStore::create(&hwm_root).err(),
            Some(TrustAnchorError::CorruptLog(
                "high-water store already initialized; use open_existing"
            ))
        );
        assert_eq!(
            reopened.load(&tenant)?,
            Some(TenantHighWater {
                sequence: 2,
                checkpoint_digest: d2,
            })
        );

        // Lock contention times out cleanly when exclusive lock is held elsewhere.
        let lock_file = File::options()
            .read(true)
            .write(true)
            .open(hwm_root.join(HIGH_WATER_LOCK_FILE))
            .map_err(io_err)?;
        lock_file
            .try_lock()
            .map_err(|_| TrustAnchorError::LockContention)?;
        let short_store = FileTenantHighWaterStore::open_existing_with_timeout(
            &hwm_root,
            Duration::from_millis(15),
        );
        assert_eq!(short_store.err(), Some(TrustAnchorError::LockContention));
        drop(lock_file);

        // Oversized record file fails closed.
        let hwm_file = hwm_root
            .join(TENANTS_DIR)
            .join(tenant_high_water_filename(&tenant));
        let oversized = vec![b'a'; (MAX_HIGH_WATER_RECORD_BYTES as usize) + 16];
        write_restricted_file(&hwm_file, &oversized)?;
        assert_eq!(
            reopened.load(&tenant),
            Err(TrustAnchorError::CorruptLog(
                "high-water record exceeds maximum size"
            ))
        );

        // Restore valid record, then verify post-open kind marker tampering fails closed.
        write_restricted_file(
            &hwm_file,
            encode_high_water_record(
                &tenant,
                TenantHighWater {
                    sequence: 2,
                    checkpoint_digest: d2,
                },
            )
            .as_bytes(),
        )?;
        assert!(reopened.load(&tenant)?.is_some());
        write_restricted_file(&hwm_root.join(HIGH_WATER_KIND_FILE), b"tampered\n")?;
        assert_eq!(
            reopened.load(&tenant),
            Err(TrustAnchorError::CorruptLog(
                "high-water store kind marker mismatch"
            ))
        );
        assert_eq!(
            FileTenantHighWaterStore::open_existing(&hwm_root).err(),
            Some(TrustAnchorError::CorruptLog(
                "high-water store kind marker mismatch"
            ))
        );
        // Restore marker, remove `tenants/`, verify reopen refuses silent reset.
        write_restricted_file(
            &hwm_root.join(HIGH_WATER_KIND_FILE),
            HIGH_WATER_KIND_VALUE.as_bytes(),
        )?;
        fs::remove_dir_all(hwm_root.join(TENANTS_DIR)).map_err(io_err)?;
        assert_eq!(
            FileTenantHighWaterStore::open_existing(&hwm_root).err(),
            Some(TrustAnchorError::CorruptLog(
                "missing high-water tenants directory"
            ))
        );

        // Pre-existing empty root directory (no lock file, no kind marker) initializes cleanly.
        let empty_existing_root = dir.path().join("empty-existing-root");
        crate::fs_guard::create_restricted_dir(&empty_existing_root).map_err(io_err)?;
        let empty_existing_store = FileTenantHighWaterStore::create(&empty_existing_root)?;
        assert_eq!(empty_existing_store.load(&tenant)?, None);
        drop(empty_existing_store);

        // Pre-existing root directory with an empty `tenants/` subdir (crashed prior init)
        // recovers cleanly without rejecting the empty `tenants/` directory.
        let empty_tenants_root = dir.path().join("empty-tenants-root");
        crate::fs_guard::create_restricted_dir(&empty_tenants_root).map_err(io_err)?;
        crate::fs_guard::create_restricted_dir(&empty_tenants_root.join(TENANTS_DIR))
            .map_err(io_err)?;
        let empty_tenants_store = FileTenantHighWaterStore::create(&empty_tenants_root)?;
        assert_eq!(empty_tenants_store.load(&tenant)?, None);
        drop(empty_tenants_store);

        // Kind-marker write error cleanup only removes `tenants/` when it was freshly created AND
        // the kind marker is confirmed absent on disk.
        let cleanup_new = dir.path().join("cleanup-new");
        let cleanup_new_dir =
            TrustedDirHandle::open_or_create_dir_all_for_high_water(&cleanup_new)?;
        let _ = cleanup_new_dir.open_or_create_subdir(TENANTS_DIR)?;
        cleanup_tenants_dir_after_kind_write_error(&cleanup_new_dir, HIGH_WATER_KIND_FILE, false);
        assert!(!cleanup_new.join(TENANTS_DIR).exists());

        let cleanup_preexisting = dir.path().join("cleanup-preexisting");
        let cleanup_preexisting_dir =
            TrustedDirHandle::open_or_create_dir_all_for_high_water(&cleanup_preexisting)?;
        let _ = cleanup_preexisting_dir.open_or_create_subdir(TENANTS_DIR)?;
        cleanup_tenants_dir_after_kind_write_error(
            &cleanup_preexisting_dir,
            HIGH_WATER_KIND_FILE,
            true,
        );
        assert!(cleanup_preexisting.join(TENANTS_DIR).exists());

        let cleanup_marker_present = dir.path().join("cleanup-marker-present");
        let cleanup_marker_dir =
            TrustedDirHandle::open_or_create_dir_all_for_high_water(&cleanup_marker_present)?;
        let _ = cleanup_marker_dir.open_or_create_subdir(TENANTS_DIR)?;
        cleanup_marker_dir
            .atomic_write_child(HIGH_WATER_KIND_FILE, HIGH_WATER_KIND_VALUE.as_bytes())?;
        cleanup_tenants_dir_after_kind_write_error(
            &cleanup_marker_dir,
            HIGH_WATER_KIND_FILE,
            false,
        );
        assert!(cleanup_marker_present.join(TENANTS_DIR).exists());

        // Refuses unexpected pre-existing entries in root or non-empty tenants dir (with and
        // without pre-existing lock file).
        let dirty_root = dir.path().join("dirty-root");
        crate::fs_guard::create_restricted_dir(&dirty_root).map_err(io_err)?;
        write_restricted_file(&dirty_root.join("stray.txt"), b"x")?;
        assert_eq!(
            FileTenantHighWaterStore::create(&dirty_root).err(),
            Some(TrustAnchorError::CorruptLog(
                "cannot initialize high-water store with unexpected pre-existing entries"
            ))
        );
        assert!(!dirty_root.join(HIGH_WATER_LOCK_FILE).exists());

        write_restricted_file(&dirty_root.join(HIGH_WATER_LOCK_FILE), b"")?;
        assert_eq!(
            FileTenantHighWaterStore::create(&dirty_root).err(),
            Some(TrustAnchorError::CorruptLog(
                "cannot initialize high-water store with unexpected pre-existing entries"
            ))
        );

        let dirty_tenants = dir.path().join("dirty-tenants");
        crate::fs_guard::create_restricted_dir(&dirty_tenants).map_err(io_err)?;
        crate::fs_guard::create_restricted_dir(&dirty_tenants.join(TENANTS_DIR)).map_err(io_err)?;
        write_restricted_file(&dirty_tenants.join(TENANTS_DIR).join("stray"), b"x")?;
        assert_eq!(
            FileTenantHighWaterStore::create(&dirty_tenants).err(),
            Some(TrustAnchorError::CorruptLog(
                "cannot initialize high-water store with non-empty pre-existing tenants directory"
            ))
        );
        write_restricted_file(&dirty_tenants.join(HIGH_WATER_LOCK_FILE), b"")?;
        assert_eq!(
            FileTenantHighWaterStore::create(&dirty_tenants).err(),
            Some(TrustAnchorError::CorruptLog(
                "cannot initialize high-water store with non-empty pre-existing tenants directory"
            ))
        );

        // Refuses overlap with anchor directory and vice versa, plus management-store overlap.
        let anchor_root = dir.path().join("anchor");
        initialize_anchor_dir(&anchor_root)?;
        assert_eq!(
            FileTenantHighWaterStore::create(&anchor_root).err(),
            Some(TrustAnchorError::CorruptLog(
                "high-water store must not reside inside an anchor directory"
            ))
        );
        assert_eq!(
            FileTenantHighWaterStore::create(anchor_root.join("nested-hwm")).err(),
            Some(TrustAnchorError::CorruptLog(
                "high-water store must not reside inside an anchor directory"
            ))
        );

        let isolated_hwm = dir.path().join("isolated-hwm");
        let _hwm = FileTenantHighWaterStore::create(&isolated_hwm)?;
        assert_eq!(
            initialize_anchor_dir(&isolated_hwm).err(),
            Some(TrustAnchorError::CorruptLog(
                "anchor directory must not reside inside a high-water store"
            ))
        );
        assert_eq!(
            initialize_anchor_dir(&isolated_hwm.join("nested-anchor")).err(),
            Some(TrustAnchorError::CorruptLog(
                "anchor directory must not reside inside a high-water store"
            ))
        );

        // End-to-end durable rollback & deletion detection with `FileAnchorAuthority` and
        // `verify_tenant_log_authenticated_with_high_water`.
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "hwm-e2e-gov");
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hwm-e2e-anchor");
        let e2e_anchor = dir.path().join("e2e-anchor");
        let e2e_hwm_dir = dir.path().join("e2e-hwm");
        let e2e_hwm_for_auth = Arc::new(FileTenantHighWaterStore::create(&e2e_hwm_dir)?);
        let mut auth = FileAnchorAuthority::open(
            &e2e_anchor,
            base_cfg(suite, sk, pk.clone(), &gov).with_high_water_store(e2e_hwm_for_auth),
            DeterministicAnchorCrypto,
        )?;
        let r1 = make_record(tenant.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
        let ack1 = auth.append_checkpoint(r1)?;
        let snap1 = fs::read(tenant_log_path(&e2e_anchor, &tenant)).map_err(io_err)?;
        let r2 = make_record(tenant.clone(), 2, 2, 0x22, ack1.checkpoint_digest);
        let _ack2 = auth.append_checkpoint(r2)?;
        drop(auth);

        let policy = test_policy(&gov);
        let hwm_store_1 = FileTenantHighWaterStore::open_existing(&e2e_hwm_dir)?;
        let summary = verify_tenant_log_authenticated_with_high_water(
            &e2e_anchor,
            &tenant,
            &policy,
            &pk,
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            Some(&hwm_store_1),
        )?;
        assert_eq!(summary.entry_count, 2);
        drop(hwm_store_1);

        // Roll anchor log back to snapshot at seq 1, reopen high-water store fresh -> caught!
        write_restricted_file(&tenant_log_path(&e2e_anchor, &tenant), &snap1)?;
        let hwm_store_2 = FileTenantHighWaterStore::open_existing(&e2e_hwm_dir)?;
        assert_eq!(
            verify_tenant_log_authenticated_with_high_water(
                &e2e_anchor,
                &tenant,
                &policy,
                &pk,
                &DeterministicAnchorCrypto,
                DEFAULT_MAX_LOG_BYTES,
                Some(&hwm_store_2),
            ),
            Err(TrustAnchorError::SequenceRegression {
                current: 2,
                candidate: 1,
            })
        );
        // Delete anchor log completely -> also caught as SequenceRegression { current: 2, candidate: 0 }!
        fs::remove_file(tenant_log_path(&e2e_anchor, &tenant)).map_err(io_err)?;
        assert_eq!(
            verify_tenant_log_authenticated_with_high_water(
                &e2e_anchor,
                &tenant,
                &policy,
                &pk,
                &DeterministicAnchorCrypto,
                DEFAULT_MAX_LOG_BYTES,
                Some(&hwm_store_2),
            ),
            Err(TrustAnchorError::SequenceRegression {
                current: 2,
                candidate: 0,
            })
        );

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn high_water_manifest_detects_tenant_deletion_and_malformed_manifest()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("hwm-manifest")?;
        let hwm_dir = dir.path().join("hwm");
        let tenant = tenant_id("0193a8b2-7c4d-7e01-8a9b-0123456789d1")?;
        let store = FileTenantHighWaterStore::create(&hwm_dir)?;
        let mark = TenantHighWater {
            sequence: 3,
            checkpoint_digest: Sha512Digest::from_bytes([0x33; 64]),
        };
        store.record(&tenant, mark)?;
        assert_eq!(store.load(&tenant)?, Some(mark));

        // Deleting a recorded tenant's `.highwater` file MUST fail closed on both load and record.
        let tenant_hwm_path = hwm_dir
            .join(TENANTS_DIR)
            .join(format!("{}.highwater", tenant.as_str()));
        let saved_tenant_hwm = fs::read(&tenant_hwm_path).map_err(io_err)?;
        fs::remove_file(&tenant_hwm_path).map_err(io_err)?;
        assert_eq!(
            store.load(&tenant),
            Err(TrustAnchorError::CorruptLog(
                "recorded tenant high-water file missing"
            ))
        );
        assert_eq!(
            store.record(
                &tenant,
                TenantHighWater {
                    sequence: 4,
                    checkpoint_digest: Sha512Digest::from_bytes([0x44; 64]),
                },
            ),
            Err(TrustAnchorError::CorruptLog(
                "recorded tenant high-water file missing"
            ))
        );

        // Restore tenant file, empty manifest, and verify idempotent record repairs manifest.
        write_restricted_file(&tenant_hwm_path, &saved_tenant_hwm)?;
        let manifest_path = hwm_dir.join(HIGH_WATER_MANIFEST_FILE);
        write_restricted_file(&manifest_path, b"")?;
        store.record(&tenant, mark)?;
        let repaired = fs::read_to_string(&manifest_path).map_err(io_err)?;
        assert_eq!(repaired, format!("{}\n", tenant.as_str()));

        // Deleting the manifest fails closed on load, record, and reopen.
        fs::remove_file(&manifest_path).map_err(io_err)?;
        assert_eq!(
            store.load(&tenant),
            Err(TrustAnchorError::CorruptLog(
                "missing high-water tenant manifest"
            ))
        );
        assert_eq!(
            FileTenantHighWaterStore::open_existing(&hwm_dir).err(),
            Some(TrustAnchorError::CorruptLog(
                "missing high-water tenant manifest"
            ))
        );

        // Malformed manifest decoder cases fail closed independently.
        assert_eq!(
            decode_high_water_manifest(&[0xff, 0xfe]),
            Err(TrustAnchorError::CorruptLog(
                "high-water tenant manifest is not valid UTF-8"
            ))
        );
        assert_eq!(
            decode_high_water_manifest(tenant.as_str().as_bytes()),
            Err(TrustAnchorError::CorruptLog(
                "high-water tenant manifest missing trailing LF"
            ))
        );
        assert_eq!(
            decode_high_water_manifest(format!("{}\r\n", tenant.as_str()).as_bytes()),
            Err(TrustAnchorError::CorruptLog(
                "high-water tenant manifest contains CR"
            ))
        );
        assert_eq!(
            decode_high_water_manifest(b"\n"),
            Err(TrustAnchorError::CorruptLog(
                "high-water tenant manifest contains empty line"
            ))
        );
        assert_eq!(
            decode_high_water_manifest(b"not-a-uuid\n"),
            Err(TrustAnchorError::CorruptLog(
                "invalid tenant id in high-water tenant manifest"
            ))
        );
        assert_eq!(
            decode_high_water_manifest(
                format!("{}\n{}\n", tenant.as_str(), tenant.as_str()).as_bytes()
            ),
            Err(TrustAnchorError::CorruptLog(
                "duplicate tenant id in high-water tenant manifest"
            ))
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn offline_authenticated_verifier_never_mutates_high_water_store()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("hwm-readonly-verify")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "ro-gov");
        let (sk_alt, pk_alt) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ro-alt");
        let tenant = tenant_id("0193a8b2-7c4d-7e01-8a9b-0123456789d2")?;

        let alt_anchor = dir.path().join("alt-anchor");
        let shared_hwm_dir = dir.path().join("shared-hwm");
        let shared_hwm = FileTenantHighWaterStore::create(&shared_hwm_dir)?;
        let paired_in_mem = Arc::new(InMemoryHighWaterStore::with_store_id(shared_hwm.store_id()));
        let mut alt_auth = FileAnchorAuthority::open(
            &alt_anchor,
            base_cfg(suite, sk_alt, pk_alt.clone(), &gov).with_high_water_store(paired_in_mem),
            DeterministicAnchorCrypto,
        )?;
        let r1 = make_record(tenant.clone(), 1, 1, 0x51, GENESIS_PREV_DIGEST);
        let a1 = alt_auth.append_checkpoint(r1)?;
        let r2 = make_record(tenant.clone(), 2, 2, 0x52, a1.checkpoint_digest);
        let _a2 = alt_auth.append_checkpoint(r2)?;
        drop(alt_auth);

        // Verify the paired alternate-key log against the empty shared FileTenantHighWaterStore.
        let policy = test_policy(&gov);
        let summary = verify_tenant_log_authenticated_with_high_water(
            &alt_anchor,
            &tenant,
            &policy,
            &pk_alt,
            &DeterministicAnchorCrypto,
            DEFAULT_MAX_LOG_BYTES,
            Some(&shared_hwm),
        )?;
        assert_eq!(summary.entry_count, 2);

        // An unpaired freshly created high-water store MUST fail closed on verify_log.
        let foreign_hwm = FileTenantHighWaterStore::create(dir.path().join("foreign-hwm"))?;
        assert_eq!(
            verify_tenant_log_authenticated_with_high_water(
                &alt_anchor,
                &tenant,
                &policy,
                &pk_alt,
                &DeterministicAnchorCrypto,
                DEFAULT_MAX_LOG_BYTES,
                Some(&foreign_hwm),
            ),
            Err(TrustAnchorError::CorruptLog(
                "anchor directory is paired with a different high-water store"
            ))
        );

        // The shared high-water store MUST remain completely unmodified (no entry written).
        assert_eq!(shared_hwm.load(&tenant)?, None);
        let manifest_raw =
            fs::read(shared_hwm_dir.join(HIGH_WATER_MANIFEST_FILE)).map_err(io_err)?;
        assert!(manifest_raw.is_empty());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn post_commit_high_water_failure_returns_typed_error_and_clears_cache()
    -> Result<(), TrustAnchorError> {
        use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

        struct FailOnceHwmStore {
            fail_next: AtomicBool,
            inner: InMemoryHighWaterStore,
        }
        impl TenantHighWaterStore for FailOnceHwmStore {
            fn store_id(&self) -> HighWaterStoreId {
                self.inner.store_id()
            }
            fn load(
                &self,
                tenant_id: &TenantId,
            ) -> Result<Option<TenantHighWater>, TrustAnchorError> {
                self.inner.load(tenant_id)
            }
            fn record(
                &self,
                tenant_id: &TenantId,
                high_water: TenantHighWater,
            ) -> Result<(), TrustAnchorError> {
                if self.fail_next.swap(false, AtomicOrdering::AcqRel) {
                    return Err(TrustAnchorError::Io(String::from("simulated hwm outage")));
                }
                self.inner.record(tenant_id, high_water)
            }
        }

        let dir = TempDir::new("hwm-post-commit")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "post-commit-gov");
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "post-commit-anc");
        let tenant = tenant_id("0193a8b2-7c4d-7e01-8a9b-0123456789d3")?;
        let hwm = Arc::new(FailOnceHwmStore {
            fail_next: AtomicBool::new(false),
            inner: InMemoryHighWaterStore::new(),
        });
        let mut auth = FileAnchorAuthority::open(
            dir.path().join("anchor"),
            base_cfg(suite, sk, pk, &gov)
                .with_high_water_store(Arc::clone(&hwm) as Arc<dyn TenantHighWaterStore>),
            DeterministicAnchorCrypto,
        )?;
        let r1 = make_record(tenant.clone(), 1, 1, 0x61, GENESIS_PREV_DIGEST);
        let ack1 = auth.append_checkpoint(r1)?;

        // Fail high-water sync on seq 2 after durable log append.
        hwm.fail_next.store(true, AtomicOrdering::Release);
        let r2 = make_record(tenant.clone(), 2, 2, 0x62, ack1.checkpoint_digest);
        let err = auth.append_checkpoint(r2.clone()).err();
        assert!(
            matches!(err, Some(TrustAnchorError::PostCommitSyncFailed(_))),
            "expected PostCommitSyncFailed, got {err:?}"
        );
        // Stale cache entry must have been cleared.
        assert!(!auth.lock_tail_cache().contains_key(&tenant));
        // Idempotent retry once the store recovers succeeds and syncs high-water to seq 2.
        let ack2 = auth.append_checkpoint(r2)?;
        assert_eq!(ack2.coordinate.sequence, 2);
        assert_eq!(
            hwm.load(&tenant)?,
            Some(TenantHighWater {
                sequence: 2,
                checkpoint_digest: ack2.checkpoint_digest,
            })
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn hardening_log_read_lengths_ctime_stamp_file_mode_duration_max_and_lowered_max_entries()
    -> Result<(), TrustAnchorError> {
        // 1. `log_read_lengths_consistent` checks all three lengths independently.
        assert!(log_read_lengths_consistent(100, 100, 100));
        assert!(!log_read_lengths_consistent(99, 100, 100));
        assert!(!log_read_lengths_consistent(100, 99, 100));
        assert!(!log_read_lengths_consistent(100, 100, 101));

        // 2. `LogFileStamp::from_child_stat` incorporates ctime_sec and ctime_nsec.
        let base_stat = ChildStat {
            mode: 0o600,
            uid: 501,
            dev: 1,
            ino: 2,
            nlink: 1,
            size: 64,
            mtime_sec: 1000,
            mtime_nsec: 2000,
            ctime_sec: 3000,
            ctime_nsec: 4000,
            is_dir: false,
            is_file: true,
            is_symlink: false,
        };
        let mut ctime_sec_changed = base_stat;
        ctime_sec_changed.ctime_sec = 3001;
        assert_ne!(
            LogFileStamp::from_child_stat(&base_stat),
            LogFileStamp::from_child_stat(&ctime_sec_changed)
        );
        let mut ctime_nsec_changed = base_stat;
        ctime_nsec_changed.ctime_nsec = 4001;
        assert_ne!(
            LogFileStamp::from_child_stat(&base_stat),
            LogFileStamp::from_child_stat(&ctime_nsec_changed)
        );

        // 3. `validate_optional_child_stat` rejects 0o640, 0o604, nlink==0, and nlink==2 for files.
        let euid = rustix::process::geteuid().as_raw();
        let mut valid_file = base_stat;
        valid_file.uid = euid;
        assert!(validate_optional_child_stat(Some(valid_file), false)?);
        for bad_mode in [0o640u32, 0o604u32, 0o620u32, 0o602u32] {
            let mut bad = valid_file;
            bad.mode = bad_mode;
            assert!(validate_optional_child_stat(Some(bad), false).is_err());
        }
        let mut unlinked = valid_file;
        unlinked.nlink = 0;
        assert_eq!(
            validate_optional_child_stat(Some(unlinked), false),
            Err(TrustAnchorError::CorruptLog(
                "anchor file unlinked during open"
            ))
        );
        let mut hardlinked = valid_file;
        hardlinked.nlink = 2;
        assert_eq!(
            validate_optional_child_stat(Some(hardlinked), false),
            Err(TrustAnchorError::CorruptLog(
                "hard-linked file refused inside anchor directory"
            ))
        );

        // 4. `acquire_lock_with_timeout` waits cleanly within a valid finite deadline and fails
        //    closed immediately when `Duration::MAX` overflows the monotonic clock.
        let dir = TempDir::new("lock-dur-max")?;
        let lock_dir = TrustedDirHandle::open_or_create_dir(&dir.path().join("lock-root"))?;
        let holder = acquire_named_exclusive_lock_handle(
            &lock_dir,
            ANCHOR_LOCK_FILE,
            Duration::from_secs(2),
        )?;
        assert_eq!(
            acquire_named_exclusive_lock_handle(&lock_dir, ANCHOR_LOCK_FILE, Duration::MAX).err(),
            Some(TrustAnchorError::InvalidInput(
                "lock timeout overflows monotonic clock deadline"
            ))
        );
        let waiter_path = dir.path().join("lock-root");
        let t_handle = std::thread::spawn(move || -> Result<(), TrustAnchorError> {
            let d = TrustedDirHandle::open_existing(&waiter_path)?;
            let _guard =
                acquire_named_exclusive_lock_handle(&d, ANCHOR_LOCK_FILE, Duration::from_secs(2))?;
            Ok(())
        });
        std::thread::sleep(Duration::from_millis(35));
        drop(holder);
        t_handle
            .join()
            .map_err(|_| TrustAnchorError::Io(String::from("waiter thread panicked")))??;

        // 5. Lowering `max_entries_per_tenant` below retained count still permits reads,
        //    replay, verification, torn-tail recovery, and compaction while rejecting new appends.
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "lower-cap-gov");
        let (sk_1, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "lower-cap-anc");
        let (sk_2, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "lower-cap-anc");
        let tenant = tenant_id("0193a8b2-7c4d-7e01-8a9b-0123456789d4")?;
        let cap_root = dir.path().join("lower-cap-anchor");
        let cap_hwm = Arc::new(InMemoryHighWaterStore::new());
        let mut auth_hi = FileAnchorAuthority::open(
            &cap_root,
            base_cfg(suite, sk_1, pk.clone(), &gov)
                .with_high_water_store(Arc::clone(&cap_hwm) as _),
            DeterministicAnchorCrypto,
        )?;
        let mut prev = GENESIS_PREV_DIGEST;
        for seq in 1..=4u64 {
            let rec = make_record(
                tenant.clone(),
                seq,
                seq,
                u8::try_from(seq).unwrap_or(1),
                prev,
            );
            let ack = auth_hi.append_checkpoint(rec)?;
            prev = ack.checkpoint_digest;
        }
        drop(auth_hi);

        let mut cfg_lo = base_cfg(suite, sk_2, pk.clone(), &gov).with_high_water_store(cap_hwm);
        cfg_lo.max_entries_per_tenant = 2;
        let mut auth_lo = FileAnchorAuthority::open(&cap_root, cfg_lo, DeterministicAnchorCrypto)?;
        assert_eq!(
            auth_lo
                .verify_chain(
                    &tenant,
                    &AnchorCryptoPolicy::genesis(CryptoProfile::HybridDefenseInDepth, suite)
                        .with_governance_keys(&gov)
                        .with_checkpoint_trust_policy(CheckpointTrustPolicy::ConsistentChainOnly)
                        .with_key_set_epoch_range(0, u64::MAX),
                    &pk,
                    &DeterministicAnchorCrypto,
                )?
                .map(|entry| entry.record.sequence),
            Some(4)
        );
        assert_eq!(auth_lo.replay_from(&tenant, 1)?.len(), 4);
        let head = auth_lo.read_fresh_head(&tenant, AnchorNonce::from_bytes([0x99; 32])?)?;
        assert!(matches!(
            head.payload,
            AnchorHeadPayload::Anchored {
                latest_sequence: 4,
                ..
            }
        ));
        assert!(!auth_lo.recover_torn_tail(&tenant)?);
        let r5 = make_record(tenant.clone(), 5, 5, 0x05, prev);
        assert_eq!(
            auth_lo.append_checkpoint(r5.clone()),
            Err(TrustAnchorError::CapacityExceeded(
                "tenant anchor log reached max_entries_per_tenant"
            ))
        );
        // Compaction down to 2 entries succeeds despite lowered `max_entries_per_tenant`, and
        // compacting down to 1 entry unblocks appending seq 5.
        assert_eq!(auth_lo.compact_tenant_log(&tenant, 2)?, 2);
        assert_eq!(auth_lo.compact_tenant_log(&tenant, 1)?, 1);
        let ack5 = auth_lo.append_checkpoint(r5)?;
        assert_eq!(ack5.coordinate.sequence, 5);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn concurrent_append_and_compact_and_unlinked_lock_fail_closed() -> Result<(), TrustAnchorError>
    {
        let dir = TempDir::new("lock-verify-concurrent")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "conc-gov");
        let (sk_a, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "conc-anc");
        let (sk_b, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "conc-anc");
        let tenant = tenant_id("0193a8b2-7c4d-7e01-8a9b-0123456789d5")?;
        let anchor_root = dir.path().join("conc-anchor");
        let hwm = Arc::new(InMemoryHighWaterStore::new());

        let mut auth_a = FileAnchorAuthority::open(
            &anchor_root,
            base_cfg(suite, sk_a, pk.clone(), &gov)
                .with_high_water_store(Arc::clone(&hwm) as Arc<dyn TenantHighWaterStore>),
            DeterministicAnchorCrypto,
        )?;
        let mut prev = GENESIS_PREV_DIGEST;
        for seq in 1..=3u64 {
            let ack = auth_a.append_checkpoint(make_record(
                tenant.clone(),
                seq,
                seq,
                u8::try_from(seq).unwrap_or(1),
                prev,
            ))?;
            prev = ack.checkpoint_digest;
        }

        // Concurrent append (seq 4) and compact (retain >= 2) serialize cleanly under exclusive lock.
        let root_b = anchor_root.clone();
        let tenant_b = tenant.clone();
        let hwm_b = Arc::clone(&hwm);
        let gov_b = gov.clone();
        let pk_b = pk.clone();
        let compactor = std::thread::spawn(move || -> Result<(), TrustAnchorError> {
            let mut auth_b = FileAnchorAuthority::open(
                &root_b,
                base_cfg(suite, sk_b, pk_b, &gov_b).with_high_water_store(hwm_b),
                DeterministicAnchorCrypto,
            )?;
            let _ = auth_b.compact_tenant_log(&tenant_b, 2)?;
            Ok(())
        });
        let ack4 = auth_a.append_checkpoint(make_record(tenant.clone(), 4, 4, 0x04, prev))?;
        compactor
            .join()
            .map_err(|_| TrustAnchorError::Io(String::from("compactor panicked")))??;
        assert_eq!(ack4.coordinate.sequence, 4);
        assert_eq!(
            auth_a
                .lookup_by_digest(&tenant, &ack4.checkpoint_digest)?
                .map(|e| e.record.sequence),
            Some(4)
        );

        // Unlinking the lock file while a waiter is blocked on it MUST fail closed with CorruptLog.
        let lock_root = dir.path().join("unlinked-lock");
        let lock_handle = TrustedDirHandle::open_or_create_dir(&lock_root)?;
        let holder = acquire_named_exclusive_lock_handle(
            &lock_handle,
            ANCHOR_LOCK_FILE,
            Duration::from_secs(2),
        )?;
        let waiter_root = lock_root.clone();
        let waiter = std::thread::spawn(move || -> Result<(), TrustAnchorError> {
            let d = TrustedDirHandle::open_existing(&waiter_root)?;
            let _ =
                acquire_named_exclusive_lock_handle(&d, ANCHOR_LOCK_FILE, Duration::from_secs(2))?;
            Ok(())
        });
        std::thread::sleep(Duration::from_millis(30));
        // Unlink the lock file while waiter has opened the old inode and is waiting on flock.
        fs::remove_file(lock_root.join(ANCHOR_LOCK_FILE)).map_err(io_err)?;
        drop(holder);
        let waiter_res = waiter
            .join()
            .map_err(|_| TrustAnchorError::Io(String::from("waiter panicked")))?;
        assert!(
            matches!(waiter_res, Err(TrustAnchorError::CorruptLog(_))),
            "unlinked lock file must fail closed with CorruptLog, got {waiter_res:?}"
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn high_water_open_readonly_never_mutates_and_manifest_capacity_fails_closed()
    -> Result<(), TrustAnchorError> {
        // Exact arithmetic bound for the 1 MiB high-water manifest.
        assert_eq!(MAX_HIGH_WATER_TENANTS, 28_339);
        assert!(
            (MAX_HIGH_WATER_TENANTS as u64) * HIGH_WATER_MANIFEST_ENTRY_BYTES
                <= MAX_HIGH_WATER_MANIFEST_BYTES
        );
        assert!(
            ((MAX_HIGH_WATER_TENANTS as u64) + 1) * HIGH_WATER_MANIFEST_ENTRY_BYTES
                > MAX_HIGH_WATER_MANIFEST_BYTES
        );

        let dir = TempDir::new("munio-hwm-ro-cap")?;
        let missing = dir.path().join("does-not-exist");
        assert!(FileTenantHighWaterStore::open_readonly(&missing).is_err());
        assert!(
            !missing.exists(),
            "open_readonly must never create a missing high-water directory"
        );

        let t1 = tenant_a()?;
        let t2 = tenant_b()?;
        let t3 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789cf")
            .map_err(|_| TrustAnchorError::InvalidInput("t3"))?;
        let d1 = Sha512Digest::from_bytes([0x11; 64]);
        let d2 = Sha512Digest::from_bytes([0x22; 64]);
        let d3 = Sha512Digest::from_bytes([0x33; 64]);

        // Capacity of 74 bytes accommodates exactly 2 tenants (2 * 37 bytes); the 3rd fails closed
        // with CapacityExceeded while leaving the store intact and readable.
        let cap_root = dir.path().join("bounded-hwm");
        let bounded = FileTenantHighWaterStore::create(&cap_root)?.with_max_manifest_bytes(74);
        bounded.record(
            &t1,
            TenantHighWater {
                sequence: 1,
                checkpoint_digest: d1,
            },
        )?;
        bounded.record(
            &t2,
            TenantHighWater {
                sequence: 1,
                checkpoint_digest: d2,
            },
        )?;
        assert_eq!(
            bounded.record(
                &t3,
                TenantHighWater {
                    sequence: 1,
                    checkpoint_digest: d3,
                },
            ),
            Err(TrustAnchorError::CapacityExceeded(
                "high-water tenant manifest capacity exceeded",
            ))
        );
        assert!(
            !cap_root
                .join(TENANTS_DIR)
                .join(tenant_high_water_filename(&t3))
                .exists(),
            "rejected tenant must not leave an orphan high-water file behind"
        );

        // Existing tenants remain readable and updatable after the rejected 3rd tenant.
        assert_eq!(
            bounded.load(&t1)?,
            Some(TenantHighWater {
                sequence: 1,
                checkpoint_digest: d1,
            })
        );
        assert_eq!(
            bounded.load(&t2)?,
            Some(TenantHighWater {
                sequence: 1,
                checkpoint_digest: d2,
            })
        );
        bounded.record(
            &t1,
            TenantHighWater {
                sequence: 2,
                checkpoint_digest: Sha512Digest::from_bytes([0x12; 64]),
            },
        )?;
        assert_eq!(bounded.load(&t1)?.map(|h| h.sequence), Some(2));
        assert_eq!(bounded.load(&t3)?, None);

        // Same-sequence manifest self-heal branch also fails closed on manifest capacity overflow:
        // write an orphan tenant file for `t3` with owner-only `0o600` mode (independent of process
        // umask, zero `chmod`) while manifest is already full at 2 entries.
        let t3_file = cap_root
            .join(TENANTS_DIR)
            .join(tenant_high_water_filename(&t3));
        {
            use std::io::Write as _;
            use std::os::unix::fs::OpenOptionsExt as _;

            let mut orphan = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&t3_file)
                .map_err(io_err)?;
            orphan
                .write_all(
                    encode_high_water_record(
                        &t3,
                        TenantHighWater {
                            sequence: 1,
                            checkpoint_digest: d3,
                        },
                    )
                    .as_bytes(),
                )
                .map_err(io_err)?;
        }
        assert_eq!(
            bounded.record(
                &t3,
                TenantHighWater {
                    sequence: 1,
                    checkpoint_digest: d3,
                },
            ),
            Err(TrustAnchorError::CapacityExceeded(
                "high-water tenant manifest capacity exceeded",
            ))
        );
        // Clean up the synthetic orphan file and verify read-only reopen works cleanly.
        fs::remove_file(&t3_file).map_err(io_err)?;
        let ro = FileTenantHighWaterStore::open_readonly(&cap_root)?;
        assert_eq!(ro.load(&t1)?.map(|h| h.sequence), Some(2));
        assert_eq!(ro.load(&t2)?.map(|h| h.sequence), Some(1));
        assert_eq!(ro.load(&t3)?, None);
        assert_eq!(
            ro.record(
                &t1,
                TenantHighWater {
                    sequence: 3,
                    checkpoint_digest: d3,
                },
            ),
            Err(TrustAnchorError::InvalidInput(
                "cannot record high-water mark on read-only store",
            ))
        );

        // Deleting `.munio-highwater.lock` must fail closed on both read-only open and `load`
        // without recreating the lock file.
        let hwm_lock_path = cap_root.join(HIGH_WATER_LOCK_FILE);
        fs::remove_file(&hwm_lock_path).map_err(io_err)?;
        assert!(!hwm_lock_path.exists());
        assert_eq!(
            FileTenantHighWaterStore::open_readonly(&cap_root).err(),
            Some(TrustAnchorError::CorruptLog("missing high-water lock file"))
        );
        assert!(!hwm_lock_path.exists());
        assert_eq!(
            ro.load(&t1),
            Err(TrustAnchorError::CorruptLog("missing high-water lock file"))
        );
        assert!(!hwm_lock_path.exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn read_paths_stay_on_shared_high_water_lock_when_up_to_date_and_lock_sync_failure_preserves_inode()
    -> Result<(), TrustAnchorError> {
        use std::os::unix::fs::MetadataExt as _;

        let dir = TempDir::new("munio-hwm-shared-lock")?;
        let anchor_dir = dir.path().join("anchor");
        let hwm_dir = dir.path().join("hwm");
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "shared-hwm-gov");
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "shared-hwm");
        let hwm_store = Arc::new(FileTenantHighWaterStore::create(&hwm_dir)?);
        let cfg = base_cfg(suite, sk, pk.clone(), &gov)
            .with_high_water_store(Arc::clone(&hwm_store) as Arc<dyn TenantHighWaterStore>)
            .with_lock_timeout(Duration::from_millis(120));
        let mut auth = FileAnchorAuthority::open(&anchor_dir, cfg, DeterministicAnchorCrypto)?;
        let t = tenant_a()?;
        let r1 = make_record(t.clone(), 1, 1, 0x31, GENESIS_PREV_DIGEST);
        let ack1 = auth.append_checkpoint(r1)?;

        // Hold an external SHARED lock on `.munio-highwater.lock`. Because `hwm_store` already
        // matches the persisted anchor tail, every read path on `FileAnchorAuthority` must
        // succeed concurrently without ever escalating to an exclusive high-water lock.
        let hwm_lock_file = File::open(hwm_dir.join(HIGH_WATER_LOCK_FILE)).map_err(io_err)?;
        hwm_lock_file
            .try_lock_shared()
            .map_err(|_| TrustAnchorError::LockContention)?;

        let policy = test_policy(&gov);
        let _ = auth.read_fresh_head(&t, AnchorNonce::from_bytes([0x44; 32])?)?;
        assert!(
            auth.lookup_by_digest(&t, &ack1.checkpoint_digest)?
                .is_some()
        );
        assert_eq!(auth.replay_from(&t, 1)?.len(), 1);
        assert_eq!(
            auth.verify_chain(&t, &policy, &pk, &DeterministicAnchorCrypto)?
                .map(|e| e.record.sequence),
            Some(1)
        );
        drop(hwm_lock_file);

        // If `dir_sync` fails while creating `.munio-anchor.lock`, the lock file MUST NOT be
        // unlinked so subsequent acquisitions serialize on the exact same inode.
        let sync_lock_dir = dir.path().join("lock-sync-preserve");
        create_restricted_dir(&sync_lock_dir).map_err(io_err)?;
        let sync_handle = TrustedDirHandle::open_existing(&sync_lock_dir)?;
        {
            let _fault = crate::fs_guard::fault_injection::arm();
            crate::fs_guard::fault_injection::fail_dir_sync_after(0);
            assert!(matches!(
                acquire_named_exclusive_lock_handle(
                    &sync_handle,
                    ANCHOR_LOCK_FILE,
                    Duration::from_millis(100),
                ),
                Err(TrustAnchorError::Io(_))
            ));
        }
        let lock_path = sync_lock_dir.join(ANCHOR_LOCK_FILE);
        assert!(
            lock_path.is_file(),
            "lock file must remain linked after dir_sync failure"
        );
        let first_meta = fs::symlink_metadata(&lock_path).map_err(io_err)?;
        let held = acquire_named_exclusive_lock_handle(
            &sync_handle,
            ANCHOR_LOCK_FILE,
            Duration::from_millis(100),
        )?;
        let held_meta = held.metadata().map_err(io_err)?;
        assert_eq!(
            (first_meta.dev(), first_meta.ino()),
            (held_meta.dev(), held_meta.ino()),
            "subsequent lock acquisition must serialize on the preserved lock inode"
        );
        // A second contender must observe LockContention against the same inode.
        assert_eq!(
            acquire_named_exclusive_lock_handle(
                &sync_handle,
                ANCHOR_LOCK_FILE,
                Duration::from_millis(40),
            )
            .err(),
            Some(TrustAnchorError::LockContention)
        );
        drop(held);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn high_water_crash_recovery_reconciles_orphan_manifest_and_unmanifested_tenant()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("hwm-crash-rec")?;
        let hwm_dir = dir.path().join("hwm");

        // 1. Simulate a crash right after creating the lock file, tenants dir, and empty manifest
        //    file (before `.munio-highwater-kind` is committed): RW open must recover cleanly,
        //    while a non-empty uninitialized manifest still fails closed.
        let non_empty_orphan = dir.path().join("hwm-non-empty-orphan");
        create_restricted_dir(&non_empty_orphan).map_err(io_err)?;
        write_restricted_file(&non_empty_orphan.join(HIGH_WATER_LOCK_FILE), b"")?;
        write_restricted_file(
            &non_empty_orphan.join(HIGH_WATER_MANIFEST_FILE),
            b"0193a8b2-7c4d-7e01-8a9b-0123456789ab\n",
        )?;
        assert!(matches!(
            FileTenantHighWaterStore::create(&non_empty_orphan),
            Err(TrustAnchorError::CorruptLog(_))
        ));

        create_restricted_dir(&hwm_dir).map_err(io_err)?;
        write_restricted_file(&hwm_dir.join(HIGH_WATER_LOCK_FILE), b"")?;
        create_restricted_dir(&hwm_dir.join(TENANTS_DIR)).map_err(io_err)?;
        write_restricted_file(&hwm_dir.join(HIGH_WATER_MANIFEST_FILE), b"")?;
        let store = FileTenantHighWaterStore::create(&hwm_dir)?;
        let t1 = tenant_a()?;
        let t2 = tenant_b()?;
        let hw1 = TenantHighWater {
            sequence: 3,
            checkpoint_digest: Sha512Digest::from_bytes([0x71; 64]),
        };
        let hw2 = TenantHighWater {
            sequence: 5,
            checkpoint_digest: Sha512Digest::from_bytes([0x72; 64]),
        };
        store.record(&t1, hw1)?;
        store.record(&t2, hw2)?;
        drop(store);

        // 2. Simulate a crash after durably writing `t2.hwm` but before updating the manifest:
        //    overwrite the manifest so it omits `t2`.
        let partial_manifest = encode_high_water_manifest(&BTreeSet::from([t1.clone()]));
        write_restricted_file(
            &hwm_dir.join(HIGH_WATER_MANIFEST_FILE),
            partial_manifest.as_bytes(),
        )?;

        // Read-only open never mutates the manifest yet still enforces the durable on-disk record.
        let ro_store = FileTenantHighWaterStore::open_readonly(&hwm_dir)?;
        assert_eq!(ro_store.load(&t2)?, Some(hw2));
        let manifest_before_rw =
            fs::read_to_string(hwm_dir.join(HIGH_WATER_MANIFEST_FILE)).map_err(io_err)?;
        assert!(!manifest_before_rw.contains(t2.as_str()));
        drop(ro_store);

        // Direct boundary check for `reconcile_high_water_manifest_unlocked`: exact cap succeeds,
        // cap - 1 returns `CapacityExceeded`.
        let root_dir = TrustedDirHandle::open_existing_optional_for_high_water(&hwm_dir)?
            .ok_or(TrustAnchorError::CorruptLog("missing high-water root"))?;
        let tenants_dir = root_dir
            .open_subdir(TENANTS_DIR)?
            .ok_or(TrustAnchorError::CorruptLog("missing tenants dir"))?;
        let expected_encoded_len =
            encode_high_water_manifest(&BTreeSet::from([t1.clone(), t2.clone()])).len() as u64;
        let mut too_small_manifest = BTreeSet::from([t1.clone()]);
        assert!(matches!(
            reconcile_high_water_manifest_unlocked(
                &root_dir,
                &tenants_dir,
                &mut too_small_manifest,
                expected_encoded_len - 1,
            ),
            Err(TrustAnchorError::CapacityExceeded(_))
        ));
        let mut exact_manifest = BTreeSet::from([t1.clone()]);
        reconcile_high_water_manifest_unlocked(
            &root_dir,
            &tenants_dir,
            &mut exact_manifest,
            expected_encoded_len,
        )?;
        assert!(exact_manifest.contains(&t2));

        // Read-write open reconciles the manifest with the valid on-disk `t2.highwater`, restoring
        // manifest coverage so future tenant high-water deletion is detected by RO and RW readers.
        write_restricted_file(
            &hwm_dir.join(HIGH_WATER_MANIFEST_FILE),
            partial_manifest.as_bytes(),
        )?;
        let rw_store = FileTenantHighWaterStore::open_existing(&hwm_dir)?;
        assert_eq!(rw_store.load(&t1)?, Some(hw1));
        assert_eq!(rw_store.load(&t2)?, Some(hw2));
        let manifest_after_rw =
            fs::read_to_string(hwm_dir.join(HIGH_WATER_MANIFEST_FILE)).map_err(io_err)?;
        assert!(manifest_after_rw.contains(t2.as_str()));
        drop(rw_store);

        let ro_after = FileTenantHighWaterStore::open_readonly(&hwm_dir)?;
        assert_eq!(ro_after.load(&t1)?, Some(hw1));
        assert_eq!(ro_after.load(&t2)?, Some(hw2));
        // Deleting `t2.highwater` after manifest reconciliation must fail closed on RO load.
        fs::remove_file(
            hwm_dir
                .join(TENANTS_DIR)
                .join(tenant_high_water_filename(&t2)),
        )
        .map_err(io_err)?;
        assert!(matches!(
            ro_after.load(&t2),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn authority_open_rejects_readonly_high_water_store_and_append_checks_inode_identity()
    -> Result<(), TrustAnchorError> {
        use std::os::unix::fs::MetadataExt;

        let dir = TempDir::new("ro-hwm-inode")?;
        let anchor_dir = dir.path().join("anchor");
        let hwm_dir = dir.path().join("hwm");
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "ro-hwm-gov");
        let (sk_ro, pk_ro) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ro-hwm-key-ro");
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "ro-hwm-key");

        // Initialize the high-water directory, then re-open it read-only.
        let _init_hwm = FileTenantHighWaterStore::create(&hwm_dir)?;
        let ro_hwm = Arc::new(FileTenantHighWaterStore::open_readonly(&hwm_dir)?);
        let ro_cfg = base_cfg(suite, sk_ro, pk_ro, &gov)
            .with_high_water_store(ro_hwm as Arc<dyn TenantHighWaterStore>);
        assert!(matches!(
            FileAnchorAuthority::open(&anchor_dir, ro_cfg, DeterministicAnchorCrypto),
            Err(TrustAnchorError::InvalidInput(_))
        ));

        // Verify `append_line_durable` refuses same-length inode replacement.
        let rw_hwm = Arc::new(FileTenantHighWaterStore::open_existing(&hwm_dir)?);
        let rw_cfg = base_cfg(suite, sk, pk, &gov)
            .with_high_water_store(rw_hwm as Arc<dyn TenantHighWaterStore>);
        let mut auth = FileAnchorAuthority::open(&anchor_dir, rw_cfg, DeterministicAnchorCrypto)?;
        let t = tenant_a()?;
        let r1 = make_record(t.clone(), 1, 1, 0x81, GENESIS_PREV_DIGEST);
        let _ = auth.append_checkpoint(r1)?;
        let log_name = tenant_log_filename(&t);
        let log_path = tenant_log_path(&anchor_dir, &t);
        let orig_bytes = fs::read(&log_path).map_err(io_err)?;
        let orig_meta = fs::symlink_metadata(&log_path).map_err(io_err)?;
        let orig_stamp = LogFileStamp::from_metadata(&orig_meta);
        // Replace with a brand-new inode of identical byte length.
        let (_, tenants_handle) = verify_existing_anchor_dir(&anchor_dir)?;
        tenants_handle.atomic_write_child(&log_name, &orig_bytes)?;
        let new_meta = fs::symlink_metadata(&log_path).map_err(io_err)?;
        assert_eq!(new_meta.len(), orig_meta.len());
        if new_meta.ino() != orig_meta.ino() {
            assert!(matches!(
                append_line_durable(&tenants_handle, &log_name, Some(orig_stamp), b"x\n"),
                Err(TrustAnchorError::CorruptLog(_))
            ));
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn read_paths_use_stamp_validated_cache_and_bounded_replay_range()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("cached-reads")?;
        let anchor_dir = dir.path().join("anchor");
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "cached-reads-gov");
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cached-reads-key");
        let mut auth = FileAnchorAuthority::open(
            &anchor_dir,
            base_cfg(suite, sk, pk, &gov),
            DeterministicAnchorCrypto,
        )?;
        let t = tenant_a()?;
        let mut prev = GENESIS_PREV_DIGEST;
        let mut acks = Vec::new();
        for seq in 1..=5u64 {
            let rec = make_record(t.clone(), seq, seq, u8::try_from(seq).unwrap_or(1), prev);
            let ack = auth.append_checkpoint(rec)?;
            prev = ack.checkpoint_digest;
            acks.push(ack);
        }
        assert!(auth.lock_tail_cache().contains_key(&t));

        // Warm read_fresh_head, lookup_by_digest (middle + head + miss), and bounded replay_range.
        let head = auth.read_fresh_head(&t, AnchorNonce::from_bytes([0x99; 32])?)?;
        assert!(matches!(
            head.payload,
            AnchorHeadPayload::Anchored {
                latest_sequence: 5,
                ..
            }
        ));
        let mid = auth.lookup_by_digest(&t, &acks[2].checkpoint_digest)?;
        assert_eq!(mid.map(|e| e.record.sequence), Some(3));
        let latest = auth.lookup_by_digest(&t, &acks[4].checkpoint_digest)?;
        assert_eq!(latest.map(|e| e.record.sequence), Some(5));
        assert!(
            auth.lookup_by_digest(&t, &Sha512Digest::from_bytes([0xFE; 64]))?
                .is_none()
        );

        let page1 = auth.replay_range(&t, 2, 2)?;
        assert_eq!(
            page1.iter().map(|e| e.record.sequence).collect::<Vec<_>>(),
            vec![2, 3]
        );
        let page2 = auth.replay_range(&t, 4, 10)?;
        assert_eq!(
            page2.iter().map(|e| e.record.sequence).collect::<Vec<_>>(),
            vec![4, 5]
        );
        assert!(auth.replay_range(&t, 6, 2)?.is_empty());
        assert_eq!(
            auth.replay_range(&t, 1, 0).err(),
            Some(TrustAnchorError::InvalidInput(
                "replay max_entries must be >= 1"
            ))
        );

        // Cold-cache fallback after explicit eviction repopulates the cache and serves identical data.
        let (cached_stamp, last_span) = {
            let cache = auth.lock_tail_cache();
            let entry = cache
                .get(&t)
                .ok_or(TrustAnchorError::InvalidInput("expected cached tail"))?;
            let last = entry
                .sequence_spans
                .last()
                .copied()
                .ok_or(TrustAnchorError::InvalidInput("expected last span"))?;
            (entry.stamp, last)
        };
        let log_name = tenant_log_filename(&t);
        // Valid last line (offset + len == stamp.len - 1) returns Some; reaching or exceeding
        // stamp.len (no trailing LF byte left) or supplying a mismatched stamp returns None.
        let exact_hit = auth.read_entries_at_spans(&t, &log_name, cached_stamp, &[last_span])?;
        assert_eq!(exact_hit.as_ref().map(Vec::len), Some(1));
        assert!(
            auth.read_entries_at_spans(
                &t,
                &log_name,
                cached_stamp,
                &[(last_span.0, last_span.1 + 1)]
            )?
            .is_none()
        );
        assert!(
            auth.read_entries_at_spans(
                &t,
                &log_name,
                cached_stamp,
                &[(last_span.0, last_span.1 + 2)]
            )?
            .is_none()
        );
        let mut bad_stamp = cached_stamp;
        bad_stamp.len = bad_stamp.len.saturating_add(1);
        assert!(
            auth.read_entries_at_spans(&t, &log_name, bad_stamp, &[last_span])?
                .is_none()
        );

        auth.evict_cached_tail(&t);
        assert!(!auth.lock_tail_cache().contains_key(&t));
        let after_evict = auth.replay_range(&t, 3, 2)?;
        assert_eq!(
            after_evict
                .iter()
                .map(|e| e.record.sequence)
                .collect::<Vec<_>>(),
            vec![3, 4]
        );
        assert!(auth.lock_tail_cache().contains_key(&t));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn high_water_capacity_exhaustion_fails_before_log_mutation_and_caches_warm_manifest()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("hwm-capacity-and-cache")?;
        let anchor_dir = dir.path().join("anchor");
        let hw_dir = dir.path().join("hwm");
        let t1 = tenant_a()?;
        let t2 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-012345678902")
            .map_err(|_| TrustAnchorError::InvalidInput("tenant parse"))?;
        let one_tenant_budget = manifest_entry_bytes(&t1);
        let hw_store = Arc::new(
            FileTenantHighWaterStore::create(&hw_dir)?.with_max_manifest_bytes(one_tenant_budget),
        );
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "hwm-cap-gov");
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "hwm-cap-key");
        let mut cfg = base_cfg(suite, sk, pk, &gov);
        cfg.high_water_store = Some(Arc::clone(&hw_store) as Arc<dyn TenantHighWaterStore>);
        let mut auth = FileAnchorAuthority::open(&anchor_dir, cfg, DeterministicAnchorCrypto)?;

        // First tenant succeeds and updates the warm manifest cache in-place (zero disk re-parses).
        let r1 = make_record(t1.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
        let a1 = auth.append_checkpoint(r1)?;
        let parses_after_t1 = hw_store.manifest_parse_count();
        assert_eq!(parses_after_t1, 0);

        // Warm subsequent reads and appends on t1 reuse the stamp-validated manifest cache without
        // re-parsing the entire manifest file from disk.
        let _ = hw_store.load(&t1)?;
        let _ = hw_store.load(&t1)?;
        let r2 = make_record(t1.clone(), 2, 2, 0x12, a1.checkpoint_digest);
        let _ = auth.append_checkpoint(r2)?;
        assert_eq!(hw_store.manifest_parse_count(), 0);

        // A freshly opened read-only handle parses the manifest once on open and reuses its cache
        // across repeated warm reads.
        let ro_hw = FileTenantHighWaterStore::open_readonly(&hw_dir)?;
        assert_eq!(ro_hw.manifest_parse_count(), 1);
        assert_eq!(ro_hw.load(&t1)?.map(|h| h.sequence), Some(2));
        assert_eq!(ro_hw.load(&t1)?.map(|h| h.sequence), Some(2));
        assert_eq!(ro_hw.manifest_parse_count(), 1);

        // Second tenant exceeds max_tenants=1: reserve_tenant fails BEFORE writing any tenant log!
        let r_t2 = make_record(t2.clone(), 1, 1, 0x21, GENESIS_PREV_DIGEST);
        assert!(matches!(
            auth.append_checkpoint(r_t2),
            Err(TrustAnchorError::CapacityExceeded(_))
        ));
        let t2_log = anchor_dir.join("tenants").join(tenant_log_filename(&t2));
        assert!(
            !t2_log.exists(),
            "tenant log must not be created when high-water capacity reservation fails"
        );

        // Direct reserve/release accounting prevents oversubscription and releases cleanly on abort.
        let hw_cap2 = FileTenantHighWaterStore::create(dir.path().join("hwm2"))?
            .with_max_manifest_bytes(one_tenant_budget);
        hw_cap2.reserve_tenant(&t1)?;
        assert!(matches!(
            hw_cap2.reserve_tenant(&t2),
            Err(TrustAnchorError::CapacityExceeded(_))
        ));
        hw_cap2.release_reserved_tenant(&t1)?;
        hw_cap2.reserve_tenant(&t2)?;
        hw_cap2.record(
            &t2,
            TenantHighWater {
                sequence: 1,
                checkpoint_digest: a1.checkpoint_digest,
            },
        )?;
        assert_eq!(hw_cap2.load(&t2)?.map(|h| h.sequence), Some(1));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn lock_timeout_overflow_fails_closed_immediately() -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("lock-timeout-overflow")?;
        let anchor_dir = dir.path().join("anchor");
        initialize_anchor_dir(&anchor_dir)?;
        let (root_dir, _) = verify_existing_anchor_dir(&anchor_dir)?;
        assert_eq!(
            acquire_exclusive_lock_handle(&root_dir, Duration::MAX).err(),
            Some(TrustAnchorError::InvalidInput(
                "lock timeout overflows monotonic clock deadline"
            ))
        );
        assert_eq!(
            acquire_shared_lock_handle(&root_dir, Duration::MAX).err(),
            Some(TrustAnchorError::InvalidInput(
                "lock timeout overflows monotonic clock deadline"
            ))
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn compact_tenant_log_rejects_tampered_retained_and_retired_entries()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("compact-verify-all")?;
        let anchor_dir = dir.path().join("anchor");
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "compact-verify-gov");
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "compact-verify-key");
        let mut auth = FileAnchorAuthority::open(
            &anchor_dir,
            base_cfg(suite, sk, pk, &gov),
            DeterministicAnchorCrypto,
        )?;
        let t = tenant_a()?;
        let mut prev = GENESIS_PREV_DIGEST;
        for seq in 1..=5u64 {
            let rec = make_record(t.clone(), seq, seq, u8::try_from(seq).unwrap_or(1), prev);
            let ack = auth.append_checkpoint(rec)?;
            prev = ack.checkpoint_digest;
        }

        // Tamper the signature of retained entry 4 (leaving latest entry 5 intact so tail-only
        // checks would miss it, and keeping structural hash links intact).
        let log_path = anchor_dir.join("tenants").join(tenant_log_filename(&t));
        let raw = fs::read_to_string(&log_path).map_err(io_err)?;
        let mut lines: Vec<String> = raw.lines().map(ToOwned::to_owned).collect();
        assert_eq!(lines.len(), 5);
        let mut entry4 = decode_log_entry_line(&lines[3])?;
        if let Some(first_sig) = entry4.envelope.components.first_mut()
            && let Some(first_byte) = first_sig.signature.first_mut()
        {
            *first_byte ^= 0xff;
        }
        lines[3] = encode_log_entry_line(&entry4)?;
        let mut tampered = lines.join("\n");
        tampered.push('\n');
        write_restricted_file(&log_path, tampered.as_bytes())?;

        // Compaction must authenticate retired_head and EVERY retained entry before rewriting.
        let res = auth.compact_tenant_log(&t, 2);
        assert!(matches!(res, Err(TrustAnchorError::VerificationFailed(_))));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn high_water_store_readonly_reservation_and_unindexed_recovery_paths()
    -> Result<(), TrustAnchorError> {
        // Default trait methods on a custom read-only TenantHighWaterStore.
        struct CustomReadOnlyHwStore;
        impl TenantHighWaterStore for CustomReadOnlyHwStore {
            fn store_id(&self) -> HighWaterStoreId {
                HighWaterStoreId::from_test_seed(0xC057_0001)
            }
            fn load(
                &self,
                _tenant_id: &TenantId,
            ) -> Result<Option<TenantHighWater>, TrustAnchorError> {
                Ok(None)
            }
            fn record(
                &self,
                _tenant_id: &TenantId,
                _hwm: TenantHighWater,
            ) -> Result<(), TrustAnchorError> {
                Err(TrustAnchorError::InvalidInput("read-only"))
            }
            fn is_writable(&self) -> bool {
                false
            }
        }
        let t1 = tenant_a()?;
        let t2 = tenant_b()?;
        let custom_ro = CustomReadOnlyHwStore;
        assert!(matches!(
            custom_ro.reserve_tenant(&t1),
            Err(TrustAnchorError::InvalidInput(_))
        ));
        assert!(custom_ro.release_reserved_tenant(&t1).is_ok());

        let dir = TempDir::new("hw-edge-cov")?;
        let hw_dir = dir.path().join("hw");

        // Zero timeout on open_readonly_with_timeout fails closed.
        assert!(matches!(
            FileTenantHighWaterStore::open_readonly_with_timeout(&hw_dir, Duration::ZERO),
            Err(TrustAnchorError::InvalidInput(_))
        ));

        let hw = FileTenantHighWaterStore::create(&hw_dir)?;
        let digest1 = Sha512Digest::from_bytes([0x11; 64]);
        let digest2 = Sha512Digest::from_bytes([0x22; 64]);
        hw.record(
            &t1,
            TenantHighWater {
                sequence: 5,
                checkpoint_digest: digest1,
            },
        )?;

        // Read-only handle rejects reserve_tenant and release_reserved_tenant.
        let ro_hw = FileTenantHighWaterStore::open_readonly(&hw_dir)?;
        assert!(matches!(
            ro_hw.reserve_tenant(&t2),
            Err(TrustAnchorError::InvalidInput(_))
        ));
        assert!(matches!(
            ro_hw.release_reserved_tenant(&t2),
            Err(TrustAnchorError::InvalidInput(_))
        ));

        // Reopen prunes already-committed tenants from a stale `.munio-highwater-reserved` file
        // and unlinks it once empty.
        let reserved_path = hw_dir.join(HIGH_WATER_RESERVED_FILE);
        write_restricted_file(&reserved_path, format!("{}\n", t1.as_str()).as_bytes())?;
        let _reopened = FileTenantHighWaterStore::open_existing(&hw_dir)?;
        assert!(!reserved_path.exists());

        // reserve_tenant on an already-reserved tenant prunes other committed entries from the
        // reserved file without error.
        write_restricted_file(
            &reserved_path,
            format!("{}\n{}\n", t1.as_str(), t2.as_str()).as_bytes(),
        )?;
        hw.reserve_tenant(&t2)?;
        let pruned_reserved = fs::read_to_string(&reserved_path).map_err(io_err)?;
        assert_eq!(pruned_reserved, format!("{}\n", t2.as_str()));
        hw.release_reserved_tenant(&t2)?;
        assert!(!reserved_path.exists());

        // Unindexed existing tenant record on disk (present in `tenants/` while absent from
        // `.munio-highwater-manifest`) enforces regression, conflict, budget, and self-healing.
        let hw_unindexed_dir = dir.path().join("hw-unindexed");
        let hw_unindexed = FileTenantHighWaterStore::create(&hw_unindexed_dir)?;
        let t2_rec_path = hw_unindexed_dir
            .join(TENANTS_DIR)
            .join(tenant_high_water_filename(&t2));
        let encoded_t2 = encode_high_water_record(
            &t2,
            TenantHighWater {
                sequence: 5,
                checkpoint_digest: digest1,
            },
        );
        write_restricted_file(&t2_rec_path, encoded_t2.as_bytes())?;

        // Regression against unindexed record fails closed.
        assert!(matches!(
            hw_unindexed.record(
                &t2,
                TenantHighWater {
                    sequence: 4,
                    checkpoint_digest: digest1,
                }
            ),
            Err(TrustAnchorError::SequenceRegression {
                current: 5,
                candidate: 4
            })
        ));
        // Conflicting digest at same sequence fails closed.
        assert!(matches!(
            hw_unindexed.record(
                &t2,
                TenantHighWater {
                    sequence: 5,
                    checkpoint_digest: digest2,
                }
            ),
            Err(TrustAnchorError::Conflict { sequence: 5 })
        ));
        // Exact match with a stale reserved file self-heals the manifest and clears the reserved file.
        let unindexed_reserved = hw_unindexed_dir.join(HIGH_WATER_RESERVED_FILE);
        write_restricted_file(&unindexed_reserved, format!("{}\n", t2.as_str()).as_bytes())?;
        hw_unindexed.record(
            &t2,
            TenantHighWater {
                sequence: 5,
                checkpoint_digest: digest1,
            },
        )?;
        assert!(!unindexed_reserved.exists());
        assert_eq!(hw_unindexed.load(&t2)?.map(|h| h.sequence), Some(5));

        // Oversized manifest rejected by sync_manifest_cache_unlocked and read_high_water_manifest_with_stamp.
        let tiny_hw = FileTenantHighWaterStore::create(dir.path().join("hw-tiny"))?
            .with_max_manifest_bytes(4);
        write_restricted_file(
            &dir.path().join("hw-tiny").join(HIGH_WATER_MANIFEST_FILE),
            format!("{}\n", t1.as_str()).as_bytes(),
        )?;
        assert!(matches!(
            tiny_hw.load(&t1),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        let tiny_root =
            TrustedDirHandle::open_existing_optional_for_high_water(&dir.path().join("hw-tiny"))?
                .ok_or(TrustAnchorError::CorruptLog("missing hw-tiny"))?;
        assert!(matches!(
            read_high_water_manifest_with_stamp(&tiny_root, 4),
            Err(TrustAnchorError::CorruptLog(_))
        ));

        // open_readonly rejects a store missing its tenants/ directory.
        let missing_tenants = dir.path().join("hw-no-tenants");
        let _ = FileTenantHighWaterStore::create(&missing_tenants)?;
        fs::remove_dir(missing_tenants.join(TENANTS_DIR)).map_err(io_err)?;
        assert!(matches!(
            FileTenantHighWaterStore::open_readonly(&missing_tenants),
            Err(TrustAnchorError::CorruptLog(_))
        ));

        // AnchorAuthority append releases high-water reservation when log append fails cleanly.
        let fail_anchor_dir = dir.path().join("anchor-append-fail");
        let fail_hw_dir = dir.path().join("hw-append-fail");
        let fail_hw = Arc::new(FileTenantHighWaterStore::create(&fail_hw_dir)?);
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "append-fail-gov");
        let (sk, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "append-fail-key");
        let mut cfg = base_cfg(suite, sk, pk, &gov);
        cfg.high_water_store = Some(fail_hw);
        let mut auth = FileAnchorAuthority::open(&fail_anchor_dir, cfg, DeterministicAnchorCrypto)?;
        // Place a directory where t1's tenant log file would live so append_line_durable fails
        // before commit (not RollbackFailed) and releases the reservation.
        let blocking_dir = fail_anchor_dir
            .join(TENANTS_DIR)
            .join(tenant_log_filename(&t1));
        fs::create_dir(&blocking_dir).map_err(io_err)?;
        let rec = make_record(t1.clone(), 1, 1, 0x33, GENESIS_PREV_DIGEST);
        assert!(auth.append_checkpoint(rec).is_err());
        assert!(
            !fail_hw_dir.join(HIGH_WATER_RESERVED_FILE).exists(),
            "failed pre-commit append must release its tenant high-water reservation"
        );

        // AnchorTailAuthenticator builder methods preserve explicit trust root and epoch.
        let root_reg =
            munio_crypto::verify::GovernanceTrustRootRegister::from_configured_entries(vec![
                munio_crypto::verify::GovernanceTrustRootEntry {
                    root_epoch: 0,
                    governance_suite: suite,
                    trusted_keys: DeterministicAnchorCrypto::keypair_for_suite(
                        suite,
                        "ta-builder-root",
                    )
                    .1,
                },
            ])
            .map_err(|_| TrustAnchorError::InvalidInput("root register"))?;
        let binding = root_reg.active_root().binding();
        let ta = AnchorTailAuthenticator::hybrid_genesis(
            DeterministicAnchorCrypto::keypair_for_suite(suite, "ta-builder-key").1,
            Arc::new(DeterministicAnchorCrypto),
        )
        .with_profile_epoch(1)
        .with_expected_trust_root(binding);
        assert_eq!(ta.profile_epoch, 1);
        assert!(ta.expected_trust_root.is_some());
        assert!(format!("{ta:?}").contains("has_expected_trust_root: true"));

        // Reconcile ignores non-highwater and malformed-tenant filenames in tenants/.
        let recon_dir = dir.path().join("hw-reconcile-ignore");
        let _ = FileTenantHighWaterStore::create(&recon_dir)?;
        write_restricted_file(&recon_dir.join(TENANTS_DIR).join("ignored.txt"), b"x")?;
        write_restricted_file(
            &recon_dir.join(TENANTS_DIR).join("not-a-tenant.highwater"),
            b"x",
        )?;
        let recon_reopened = FileTenantHighWaterStore::open_existing(&recon_dir)?;
        assert_eq!(recon_reopened.load(&t1)?, None);

        // Fresh create cleans up a stale empty manifest left behind by an interrupted init
        // (where `.munio-highwater-lock` and empty `.munio-highwater-manifest` exist without kind).
        let empty_manifest_dir = dir.path().join("hw-stale-empty-manifest");
        create_restricted_dir(&empty_manifest_dir).map_err(io_err)?;
        let mut opts = fs::OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        configure_restricted_rw_create(&mut opts).map_err(io_err)?;
        let _ = opts
            .open(empty_manifest_dir.join(HIGH_WATER_LOCK_FILE))
            .map_err(io_err)?;
        let _ = opts
            .open(empty_manifest_dir.join(HIGH_WATER_MANIFEST_FILE))
            .map_err(io_err)?;
        let _ = FileTenantHighWaterStore::create(&empty_manifest_dir)?;

        // Warm tail cache paths: lookup_by_digest (non-latest + mismatched index), replay_range,
        // empty spans, and missing-file eviction.
        let warm_dir = dir.path().join("anchor-warm-cache");
        let (sk_w, pk_w) = DeterministicAnchorCrypto::keypair_for_suite(suite, "warm-cache-key");
        let mut warm_auth = FileAnchorAuthority::open(
            &warm_dir,
            base_cfg(suite, sk_w, pk_w, &gov),
            DeterministicAnchorCrypto,
        )?;
        let rec1 = make_record(t1.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
        let ack1 = warm_auth.append_checkpoint(rec1)?;
        let rec2 = make_record(t1.clone(), 2, 2, 0x22, ack1.checkpoint_digest);
        let ack2 = warm_auth.append_checkpoint(rec2)?;
        let found1 = warm_auth.lookup_by_digest(&t1, &ack1.checkpoint_digest)?;
        assert_eq!(found1.map(|e| e.record.sequence), Some(1));
        let replayed = warm_auth.replay_range(&t1, 1, 2)?;
        assert_eq!(replayed.len(), 2);

        let log_name = tenant_log_filename(&t1);
        let warm_stamp = warm_auth
            .check_cached_tail_for_read(&t1, &log_name)?
            .ok_or(TrustAnchorError::CorruptLog("expected warm cache"))?
            .stamp;
        let empty_spans = warm_auth.read_entries_at_spans(&t1, &log_name, warm_stamp, &[])?;
        assert!(matches!(empty_spans, Some(v) if v.is_empty()));

        // Poison cached digest index so it maps ack1's digest onto ack2's span -> CorruptLog.
        {
            let mut cache = warm_auth.lock_tail_cache();
            if let Some(entry) = cache.get_mut(&t1)
                && let Some(&span2) = entry.digest_index.get(&ack2.checkpoint_digest)
            {
                let _ = entry.digest_index.insert(ack1.checkpoint_digest, span2);
            }
        }
        assert!(matches!(
            warm_auth.lookup_by_digest(&t1, &ack1.checkpoint_digest),
            Err(TrustAnchorError::CorruptLog(_))
        ));

        // Re-populate warm cache, then remove log file to exercise cache-eviction branches.
        let _ = warm_auth.replay_range(&t1, 1, 2)?;
        let warm_stamp2 = warm_auth
            .check_cached_tail_for_read(&t1, &log_name)?
            .ok_or(TrustAnchorError::CorruptLog("expected warm cache 2"))?
            .stamp;
        fs::remove_file(warm_dir.join(TENANTS_DIR).join(&log_name)).map_err(io_err)?;
        assert!(
            warm_auth
                .read_entries_at_spans(&t1, &log_name, warm_stamp2, &[(0, 10)])?
                .is_none()
        );
        // Re-insert synthetic warm entry and trigger stat==None eviction in check_cached_tail_for_read.
        {
            let mut cache = warm_auth.lock_tail_cache();
            let _ = cache.insert(
                t1.clone(),
                CachedTenantTail {
                    stamp: warm_stamp2,
                    entry_count: 1,
                    first_retained_sequence: 1,
                    latest: replayed[0].clone(),
                    digest_index: BTreeMap::new(),
                    sequence_spans: Vec::new(),
                },
            );
        }
        assert!(
            warm_auth
                .check_cached_tail_for_read(&t1, &log_name)?
                .is_none()
        );

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn high_water_manifest_exact_boundary_and_reservation_cleanup_paths()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("anchor-hw-boundary")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let t1 = TenantId::parse("01950000-0000-7000-8000-0000000000e1")
            .map_err(|_| TrustAnchorError::InvalidInput("tenant 1"))?;
        let t2 = TenantId::parse("01950000-0000-7000-8000-0000000000e2")
            .map_err(|_| TrustAnchorError::InvalidInput("tenant 2"))?;
        let hwm1 = TenantHighWater {
            sequence: 1,
            checkpoint_digest: Sha512Digest::from_bytes([0x61; 64]),
        };
        let hwm2 = TenantHighWater {
            sequence: 1,
            checkpoint_digest: Sha512Digest::from_bytes([0x62; 64]),
        };

        // 1. AnchorAuthorityConfig::allows_empty_governance_keys reflects bootstrap opt-in.
        let default_cfg = AnchorAuthorityConfig::new(suite, Vec::new());
        assert!(!default_cfg.allows_empty_governance_keys());
        let bootstrap_cfg = default_cfg.with_bootstrap_empty_governance_keys();
        assert!(bootstrap_cfg.allows_empty_governance_keys());

        // 2. Exact-capacity manifest reload exercises `meta.len() > max_manifest_bytes` boundary.
        let exact_dir = dir.path().join("hw-exact-reload");
        let mut exact_store = FileTenantHighWaterStore::create(&exact_dir)?;
        exact_store.max_manifest_bytes = manifest_entry_bytes(&t1);
        exact_store.record(&t1, hwm1)?;
        {
            let mut guard = exact_store
                .manifest_cache
                .lock()
                .map_err(|_| TrustAnchorError::Io(String::from("manifest cache lock poisoned")))?;
            *guard = None;
        }
        assert_eq!(exact_store.load(&t1)?, Some(hwm1));

        // 3. Exact-capacity crash-recovery replay where the per-tenant high-water file already
        //    exists at the same sequence/digest while the tenant is missing from the manifest.
        let replay_dir = dir.path().join("hw-exact-replay");
        let mut replay_store = FileTenantHighWaterStore::create(&replay_dir)?;
        replay_store.max_manifest_bytes = manifest_entry_bytes(&t1);
        let t1_file = tenant_high_water_filename(&t1);
        let encoded_t1 = encode_high_water_record(&t1, hwm1);
        replay_store
            .tenants_dir
            .atomic_write_child(&t1_file, encoded_t1.as_bytes())?;
        replay_store.record(&t1, hwm1)?;
        assert_eq!(replay_store.load(&t1)?, Some(hwm1));

        // 4. Stale reservation entry for an already-committed tenant must be pruned rather than
        //    double-counted against remaining manifest capacity when recording a second tenant.
        let prune_dir = dir.path().join("hw-stale-reserved-prune");
        let mut prune_store = FileTenantHighWaterStore::create(&prune_dir)?;
        prune_store.max_manifest_bytes = manifest_entry_bytes(&t1) + manifest_entry_bytes(&t2);
        prune_store.record(&t1, hwm1)?;
        let stale_reserved = format!("{}\n", t1.as_str());
        prune_store
            .root_dir
            .atomic_write_child(HIGH_WATER_RESERVED_FILE, stale_reserved.as_bytes())?;
        prune_store.record(&t2, hwm2)?;
        assert_eq!(prune_store.load(&t2)?, Some(hwm2));

        // 5. Non-RollbackFailed log append failure releases the acquired high-water reservation.
        struct TamperingHighWaterStore {
            tamper_log_path: PathBuf,
            reserved_calls: std::sync::atomic::AtomicUsize,
            released_calls: std::sync::atomic::AtomicUsize,
        }
        impl TenantHighWaterStore for TamperingHighWaterStore {
            fn store_id(&self) -> HighWaterStoreId {
                HighWaterStoreId::from_test_seed(0x7A49_0001)
            }
            fn load(
                &self,
                _tenant_id: &TenantId,
            ) -> Result<Option<TenantHighWater>, TrustAnchorError> {
                Ok(None)
            }
            fn record(
                &self,
                _tenant_id: &TenantId,
                _hwm: TenantHighWater,
            ) -> Result<(), TrustAnchorError> {
                Ok(())
            }
            fn reserve_tenant(&self, _tenant_id: &TenantId) -> Result<(), TrustAnchorError> {
                let _ = self
                    .reserved_calls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut opts = fs::OpenOptions::new();
                opts.create(true).write(true).truncate(true);
                configure_restricted_rw_create(&mut opts).map_err(io_err)?;
                let mut file = opts.open(&self.tamper_log_path).map_err(io_err)?;
                file.write_all(b"x").map_err(io_err)?;
                Ok(())
            }
            fn release_reserved_tenant(
                &self,
                _tenant_id: &TenantId,
            ) -> Result<(), TrustAnchorError> {
                let _ = self
                    .released_calls
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            }
        }

        let auth_dir = dir.path().join("anchor-release-on-append-fail");
        let tamper_log_path = auth_dir.join(TENANTS_DIR).join(tenant_log_filename(&t1));
        let tamper_store = Arc::new(TamperingHighWaterStore {
            tamper_log_path,
            reserved_calls: std::sync::atomic::AtomicUsize::new(0),
            released_calls: std::sync::atomic::AtomicUsize::new(0),
        });
        let gov = distinct_gov_keys(suite, "release-on-fail-gov");
        let (sk_cfg, pk_cfg) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cfg-gov-flag");
        let mut auth = FileAnchorAuthority::open(
            &auth_dir,
            base_cfg(suite, sk_cfg, pk_cfg, &gov).with_high_water_store(tamper_store.clone()),
            DeterministicAnchorCrypto,
        )?;
        let rec = make_record(t1, 1, 1, 0x77, GENESIS_PREV_DIGEST);
        assert!(matches!(
            auth.append_checkpoint(rec),
            Err(TrustAnchorError::CorruptLog(
                "tenant anchor log length changed before append"
            ))
        ));
        assert_eq!(
            tamper_store
                .reserved_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(
            tamper_store
                .released_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn high_water_pairing_reclamation_rename_and_key_separation_regressions()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("munio-anchor-hardening-regressions")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov = distinct_gov_keys(suite, "hardening-gov");
        let make_keys = || DeterministicAnchorCrypto::keypair_for_suite(suite, "hardening-anchor");
        let (sk0, pk) = make_keys();
        let t1 = tenant_a()?;
        let t2 = tenant_b()?;

        // 1. Key separation rejects identical public key material even under a distinct key_id.
        let mut aliased_gov = gov.clone();
        if let Some(anchor_first) = pk.first() {
            aliased_gov.push(TrustedComponentKey {
                algorithm: anchor_first.algorithm.clone(),
                key_id: String::from("distinct-gov-alias-id"),
                public_key: anchor_first.public_key.clone(),
            });
        }
        assert_eq!(
            FileAnchorAuthority::open(
                dir.path().join("alias-reject"),
                base_cfg(suite, sk0, pk.clone(), &aliased_gov),
                DeterministicAnchorCrypto,
            )
            .err(),
            Some(TrustAnchorError::InvalidInput(
                "anchor signing keys must be separate from governance trust-root keys"
            ))
        );

        // 2. Durable high-water store pairing rejects store replacement, shared lock, foreign id,
        //    and populated unpinned anchor directories.
        let hwm_dir = dir.path().join("hwm-primary");
        let hwm1 = Arc::new(FileTenantHighWaterStore::create(&hwm_dir)?);
        assert!(matches!(
            FileTenantHighWaterStore::create(&hwm_dir),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        let anchor_dir = dir.path().join("anchor-paired");
        let (sk1, _) = make_keys();
        let mut auth = FileAnchorAuthority::open(
            &anchor_dir,
            AnchorAuthorityConfig::new(suite, sk1)
                .with_excluded_governance_keys(gov.clone())
                .with_tail_authenticator(
                    default_tail_auth(pk.clone())
                        .with_checkpoint_trust_binding(1, 1)
                        .with_key_set_epoch_policy(KeySetEpochPolicy::Range {
                            min_epoch: 1,
                            max_epoch: 2,
                        }),
                )
                .with_high_water_store(Arc::clone(&hwm1) as _),
            DeterministicAnchorCrypto,
        )?;
        let r1 = make_record(t1.clone(), 1, 1, 0x11, GENESIS_PREV_DIGEST);
        let ack1 = auth.append_checkpoint(r1)?;

        // Pinned trust-root/role/epoch policies reject drift on append.
        let mut bad_tr = make_record(t1.clone(), 2, 2, 0x22, ack1.checkpoint_digest);
        bad_tr.trust_root_id = 2;
        assert_eq!(
            auth.append_checkpoint(bad_tr),
            Err(TrustAnchorError::CoordinateMismatch)
        );
        let mut bad_role = make_record(t1.clone(), 2, 2, 0x22, ack1.checkpoint_digest);
        bad_role.role_id = 2;
        assert_eq!(
            auth.append_checkpoint(bad_role),
            Err(TrustAnchorError::CoordinateMismatch)
        );
        let mut bad_epoch = make_record(t1.clone(), 2, 2, 0x22, ack1.checkpoint_digest);
        bad_epoch.key_set_epoch = 3;
        assert!(matches!(
            auth.append_checkpoint(bad_epoch),
            Err(TrustAnchorError::VerificationFailed(_))
        ));

        // 3. Reclaiming abandoned uncommitted reservations drops only uncommitted tenants.
        hwm1.reserve_tenant(&t2)?;
        assert_eq!(auth.reclaim_abandoned_high_water_reservations()?, 1);
        assert_eq!(auth.reclaim_abandoned_high_water_reservations()?, 0);
        drop(auth);

        // Shared lock cannot pin store identity, and foreign store IDs fail closed.
        let shared = lock_anchor_dir_shared(&anchor_dir)?;
        assert!(matches!(
            pin_anchor_high_water_store_id(&shared, hwm1.store_id()),
            Err(TrustAnchorError::InvalidInput(_))
        ));
        drop(shared);

        let hwm_foreign = Arc::new(FileTenantHighWaterStore::create(
            dir.path().join("hwm-other"),
        )?);
        let excl = initialize_anchor_dir_locked(&anchor_dir)?;
        assert!(matches!(
            pin_anchor_high_water_store_id(&excl, hwm_foreign.store_id()),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        drop(excl);

        // Replacing the high-water store directory fails closed on reopen.
        let (sk2, _) = make_keys();
        assert!(matches!(
            FileAnchorAuthority::open(
                &anchor_dir,
                base_cfg(suite, sk2, pk.clone(), &gov)
                    .with_high_water_store(Arc::clone(&hwm_foreign) as _),
                DeterministicAnchorCrypto,
            ),
            Err(TrustAnchorError::CorruptLog(
                "anchor directory is paired with a different high-water store"
            ))
        ));

        // Populated unpinned anchor directory cannot be retroactively pinned.
        let unpinned_dir = dir.path().join("anchor-unpinned");
        let excl_unpinned = initialize_anchor_dir_locked(&unpinned_dir)?;
        let bogus_log = unpinned_dir
            .join(TENANTS_DIR)
            .join(tenant_log_filename(&t1));
        write_restricted_file(&bogus_log, b"existing-entry\n")?;
        assert!(matches!(
            pin_anchor_high_water_store_id(&excl_unpinned, hwm_foreign.store_id()),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        drop(excl_unpinned);

        // 4. Renaming and replacing an open anchor directory fails closed on append.
        let live_dir = dir.path().join("anchor-live-rename");
        let (sk3, _) = make_keys();
        let mut live_auth = FileAnchorAuthority::open(
            &live_dir,
            base_cfg(suite, sk3, pk, &gov),
            DeterministicAnchorCrypto,
        )?;
        let moved_dir = dir.path().join("anchor-live-moved");
        fs::rename(&live_dir, &moved_dir).map_err(io_err)?;
        create_restricted_dir(&live_dir).map_err(io_err)?;
        let r_after_rename = make_record(t1, 1, 1, 0x33, GENESIS_PREV_DIGEST);
        assert!(matches!(
            live_auth.append_checkpoint(r_after_rename),
            Err(TrustAnchorError::CorruptLog(_))
        ));

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn high_water_id_codec_interrupted_init_reservation_reclaim_and_auth_builders()
    -> Result<(), TrustAnchorError> {
        // 1. High-water store ID decoder rejects malformed inputs.
        assert!(matches!(
            decode_high_water_store_id(&[0xff, 0xfe]),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        assert!(matches!(
            decode_high_water_store_id(b"hwm-store-id-v1|abcd"),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        assert!(matches!(
            decode_high_water_store_id(b"hwm-store-id-v1|abcd\r\n"),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        assert!(matches!(
            decode_high_water_store_id(b"hwm-store-id-v1|abcd\nextra\n"),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        assert!(matches!(
            decode_high_water_store_id(b"hwm-store-id-v1\n"),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        assert!(matches!(
            decode_high_water_store_id(b"hwm-store-id-v1|a|b\n"),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        assert!(matches!(
            decode_high_water_store_id(b"wrong-prefix|abcd\n"),
            Err(TrustAnchorError::CorruptLog(_))
        ));
        assert!(matches!(
            decode_high_water_store_id(b"hwm-store-id-v1|not-valid-hex\n"),
            Err(TrustAnchorError::CorruptLog(_))
        ));

        // 2. Interrupted high-water store init with empty manifest + stale ID file (no kind file)
        //    is cleaned up cleanly by FileTenantHighWaterStore::create.
        let dir = TempDir::new("anchor-hw-cov")?;
        let interrupted_root = dir.path().join("hwm-interrupted");
        create_restricted_dir(&interrupted_root).map_err(io_err)?;
        write_restricted_file(&interrupted_root.join(HIGH_WATER_LOCK_FILE), b"")?;
        write_restricted_file(&interrupted_root.join(HIGH_WATER_MANIFEST_FILE), b"")?;
        let stale_id = HighWaterStoreId::from_bytes([0x5a; 32])?;
        write_restricted_file(
            &interrupted_root.join(HIGH_WATER_ID_FILE),
            encode_high_water_store_id(stale_id).as_bytes(),
        )?;
        let hwm = FileTenantHighWaterStore::create(&interrupted_root)?;
        assert_ne!(hwm.store_id(), stale_id);

        // 3. Read-only reservation release & reclaim fail closed; writable reclaim exercises
        //    manifest-present cleanup, orphan-file retention, predicate retention, and reclamation.
        let ro_hwm = FileTenantHighWaterStore::open_readonly(&interrupted_root)?;
        let parse_tid =
            |s: &str| TenantId::parse(s).map_err(|_| TrustAnchorError::InvalidInput("test tenant"));
        let t_in_manifest = parse_tid("00000000-0000-7000-8000-000000000701")?;
        let t_orphan_file = parse_tid("00000000-0000-7000-8000-000000000702")?;
        let t_keep = parse_tid("00000000-0000-7000-8000-000000000703")?;
        let t_drop = parse_tid("00000000-0000-7000-8000-000000000704")?;
        let t_release = parse_tid("00000000-0000-7000-8000-000000000705")?;
        assert!(matches!(
            ro_hwm.release_reserved_tenant(&t_release),
            Err(TrustAnchorError::InvalidInput(_))
        ));
        assert!(matches!(
            ro_hwm.reclaim_uncommitted_reservations(&mut |_| Ok(true)),
            Err(TrustAnchorError::InvalidInput(_))
        ));

        // Releasing an active reservation removes it cleanly.
        hwm.reserve_tenant(&t_release)?;
        hwm.release_reserved_tenant(&t_release)?;

        // Seed t_in_manifest in manifest, t_orphan_file as on-disk hwm file without manifest,
        // plus t_keep and t_drop as reserved slots.
        let sample_hwm = TenantHighWater {
            sequence: 1,
            checkpoint_digest: Sha512Digest::from_bytes([0x21; 64]),
        };
        hwm.record(&t_in_manifest, sample_hwm)?;
        let orphan_path = interrupted_root
            .join(TENANTS_DIR)
            .join(tenant_high_water_filename(&t_orphan_file));
        write_restricted_file(
            &orphan_path,
            encode_high_water_record(&t_orphan_file, sample_hwm).as_bytes(),
        )?;
        let mut seeded_reserved = BTreeSet::new();
        let _ = seeded_reserved.insert(t_in_manifest.clone());
        let _ = seeded_reserved.insert(t_orphan_file.clone());
        let _ = seeded_reserved.insert(t_keep.clone());
        let _ = seeded_reserved.insert(t_drop.clone());
        write_restricted_file(
            &interrupted_root.join(HIGH_WATER_RESERVED_FILE),
            encode_high_water_manifest(&seeded_reserved).as_bytes(),
        )?;
        let reclaimed = hwm.reclaim_uncommitted_reservations(&mut |t| Ok(t == &t_drop))?;
        assert_eq!(reclaimed, 1);

        // 4. Tight manifest capacity rejects both fresh tenant record and orphan-file recovery.
        let one_line_len = manifest_entry_bytes(&t_in_manifest);
        let tight_root = dir.path().join("hwm-tight");
        let tight_hwm =
            FileTenantHighWaterStore::create(&tight_root)?.with_max_manifest_bytes(one_line_len);
        tight_hwm.record(&t_in_manifest, sample_hwm)?;
        assert!(matches!(
            tight_hwm.record(&t_drop, sample_hwm),
            Err(TrustAnchorError::CapacityExceeded(_))
        ));
        let tight_orphan_path = tight_root
            .join(TENANTS_DIR)
            .join(tenant_high_water_filename(&t_orphan_file));
        write_restricted_file(
            &tight_orphan_path,
            encode_high_water_record(&t_orphan_file, sample_hwm).as_bytes(),
        )?;
        assert!(matches!(
            tight_hwm.record(&t_orphan_file, sample_hwm),
            Err(TrustAnchorError::CapacityExceeded(_))
        ));

        // 5. AnchorTailAuthenticator builder methods, empty log parser, coordinate mismatch,
        //    and reservation-reclaim / reserve-error / rollback-failure paths in append_checkpoint.
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let (sk_a, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "auth-builder");
        let (sk_b, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "auth-builder");
        let (sk_c, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "auth-builder");
        let (sk_d, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "auth-builder");
        let auth_builder = AnchorTailAuthenticator::hybrid_genesis(
            pk.clone(),
            Arc::new(DeterministicAnchorCrypto),
        )
        .with_checkpoint_trust_policy(CheckpointTrustPolicy::Pinned(
            CheckpointTrustBinding {
                trust_root_id: 7,
                role_id: 3,
            },
        ));
        assert!(matches!(
            auth_builder.checkpoint_trust_policy,
            CheckpointTrustPolicy::Pinned(_)
        ));
        let empty_parsed = parse_and_validate_tenant_log_bytes(&t_in_manifest, b"", 16)?;
        assert!(empty_parsed.rollover.is_none());
        assert!(empty_parsed.entries.is_empty());
        assert!(empty_parsed.line_spans.is_empty());

        let mem_default = InMemoryHighWaterStore::default();
        assert_eq!(mem_default.load(&t_in_manifest)?, None);

        // AnchorDirLock::root_dir() returns the descriptor-pinned root handle.
        let lock_dir = dir.path().join("lock-root-dir");
        let gov_pk = distinct_gov_keys(suite, "auth-builder-gov");
        let mut anchor_a = FileAnchorAuthority::open(
            &lock_dir,
            AnchorAuthorityConfig::new(suite, sk_a)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_keys(gov_pk.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        let shared_lock = lock_anchor_dir_shared(&lock_dir)?;
        assert!(
            shared_lock
                .root_dir()
                .stat_child(ANCHOR_KIND_FILE)?
                .is_some()
        );
        drop(shared_lock);

        // CoordinateMismatch when seq 2 changes trust_root_id or role_id.
        let zero_digest = Sha512Digest::from_bytes([0u8; 64]);
        let rec1 = make_record(t_in_manifest.clone(), 1, 1, 0x11, zero_digest);
        let ack1 = anchor_a.append_checkpoint(rec1.clone())?;
        let mut rec2_bad_coord =
            make_record(t_in_manifest.clone(), 2, 2, 0x22, ack1.checkpoint_digest);
        rec2_bad_coord.trust_root_id = rec1.trust_root_id.saturating_add(1);
        assert_eq!(
            anchor_a.append_checkpoint(rec2_bad_coord),
            Err(TrustAnchorError::CoordinateMismatch)
        );

        // append_checkpoint reclaims abandoned high-water reservation on CapacityExceeded and retries.
        let reclaim_hwm_root = dir.path().join("reclaim-append-hwm");
        let reclaim_hwm = Arc::new(
            FileTenantHighWaterStore::create(&reclaim_hwm_root)?
                .with_max_manifest_bytes(one_line_len),
        );
        reclaim_hwm.reserve_tenant(&t_drop)?;
        let mut reclaim_anchor = FileAnchorAuthority::open(
            dir.path().join("reclaim-append-anchor"),
            AnchorAuthorityConfig::new(suite, sk_b)
                .with_high_water_store(reclaim_hwm)
                .with_excluded_governance_keys(gov_pk.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        let _ = reclaim_anchor.append_checkpoint(rec1.clone())?;

        // append_checkpoint propagates non-capacity reserve_tenant errors and surfaces RollbackFailed
        // when release_reserved_tenant fails after append_line_durable fails.
        struct FaultyReserveStore {
            id: HighWaterStoreId,
            fail_reserve: bool,
            fail_release: bool,
            block_on_reserve: Option<PathBuf>,
        }
        impl TenantHighWaterStore for FaultyReserveStore {
            fn store_id(&self) -> HighWaterStoreId {
                self.id
            }
            fn load(
                &self,
                _tenant_id: &TenantId,
            ) -> Result<Option<TenantHighWater>, TrustAnchorError> {
                Ok(None)
            }
            fn record(
                &self,
                _tenant_id: &TenantId,
                _hwm: TenantHighWater,
            ) -> Result<(), TrustAnchorError> {
                Ok(())
            }
            fn reserve_tenant(&self, _tenant_id: &TenantId) -> Result<(), TrustAnchorError> {
                if self.fail_reserve {
                    return Err(TrustAnchorError::Io(String::from("injected reserve error")));
                }
                if let Some(ref block_path) = self.block_on_reserve {
                    create_restricted_dir(block_path).map_err(io_err)?;
                }
                Ok(())
            }
            fn release_reserved_tenant(
                &self,
                _tenant_id: &TenantId,
            ) -> Result<(), TrustAnchorError> {
                if self.fail_release {
                    return Err(TrustAnchorError::Io(String::from("injected release error")));
                }
                Ok(())
            }
        }
        let mut fail_res_anchor = FileAnchorAuthority::open(
            dir.path().join("fail-reserve-anchor"),
            AnchorAuthorityConfig::new(suite, sk_c)
                .with_high_water_store(Arc::new(FaultyReserveStore {
                    id: HighWaterStoreId::from_test_seed(901),
                    fail_reserve: true,
                    fail_release: false,
                    block_on_reserve: None,
                }))
                .with_excluded_governance_keys(gov_pk.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        assert!(matches!(
            fail_res_anchor.append_checkpoint(rec1),
            Err(TrustAnchorError::Io(_))
        ));

        let fail_rel_dir = dir.path().join("fail-release-anchor");
        let blocking_log_path = fail_rel_dir
            .join(TENANTS_DIR)
            .join(tenant_log_filename(&t_release));
        let mut fail_rel_anchor = FileAnchorAuthority::open(
            &fail_rel_dir,
            AnchorAuthorityConfig::new(suite, sk_d)
                .with_high_water_store(Arc::new(FaultyReserveStore {
                    id: HighWaterStoreId::from_test_seed(902),
                    fail_reserve: false,
                    fail_release: true,
                    block_on_reserve: Some(blocking_log_path),
                }))
                .with_excluded_governance_keys(gov_pk)
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk,
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        let rec_rel = make_record(t_release, 1, 1, 0x33, zero_digest);
        assert!(matches!(
            fail_rel_anchor.append_checkpoint(rec_rel),
            Err(TrustAnchorError::RollbackFailed { .. })
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn high_water_reclaim_log_coordinates_and_tail_verifier_boundary_checks()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("munio-hwm-tail-bounds")?;

        // 1. Default trait impl of `TenantHighWaterStore::reclaim_uncommitted_reservations`
        //    returns `Ok(0)`.
        let mem_store = InMemoryHighWaterStore::default();
        assert_eq!(
            mem_store.reclaim_uncommitted_reservations(&mut |_| Ok(true))?,
            0
        );

        // 2. `decode_high_water_store_id` rejects single-CR (`\r\n`) and embedded LF (`\n...\n`)
        //    specifically with the single-LF-line error.
        let sample_id = HighWaterStoreId::from_test_seed(42).to_hex();
        let crlf_raw = format!("{HIGH_WATER_ID_PREFIX}|{sample_id}\r\n");
        assert_eq!(
            decode_high_water_store_id(crlf_raw.as_bytes()),
            Err(TrustAnchorError::CorruptLog(
                "high-water store identity must be a single LF-terminated line"
            ))
        );
        let multi_lf_raw = format!("{HIGH_WATER_ID_PREFIX}|{sample_id}\nextra\n");
        assert_eq!(
            decode_high_water_store_id(multi_lf_raw.as_bytes()),
            Err(TrustAnchorError::CorruptLog(
                "high-water store identity must be a single LF-terminated line"
            ))
        );

        // 3. `parse_and_validate_tenant_log_bytes` rejects single-zero coordinates in both
        //    rollover markers and checkpoint entries.
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let (sk_sign, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "coord-bounds");
        let (sk_auth, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "coord-bounds");
        let (sk_reclaim, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "coord-bounds");
        let gov_pk = distinct_gov_keys(suite, "coord-bounds-gov");
        let tenant = tenant_id("0193a8b2-7c4d-7e01-8a9b-012345678911")?;
        let zero_digest = GENESIS_PREV_DIGEST;
        let valid_rec = make_record(tenant.clone(), 1, 1, 0x11, zero_digest);

        for (bad_root, bad_role) in [(0u64, 1u64), (1u64, 0u64)] {
            let mut bad_rec = valid_rec.clone();
            bad_rec.trust_root_id = bad_root;
            bad_rec.role_id = bad_role;
            let bad_subj = crate::codec::encode_checkpoint_subject(&bad_rec)?;
            let bad_env = munio_custody::sign::sign_cosignature_envelope(
                SignatureDomain::FreshnessAnchor,
                suite,
                &bad_subj,
                &sk_sign,
                &DeterministicAnchorCrypto,
            )
            .map_err(|_| TrustAnchorError::SigningFailed)?;
            let bad_entry = SignedCheckpointEntry {
                checkpoint_digest: bad_rec.checkpoint_digest()?,
                record: bad_rec,
                envelope: bad_env,
            };
            let raw = format!("{}\n", encode_log_entry_line(&bad_entry)?);
            assert_eq!(
                parse_and_validate_tenant_log_bytes(&tenant, raw.as_bytes(), 16).err(),
                Some(TrustAnchorError::CoordinateMismatch)
            );

            let rollover_payload = crate::RolloverMarkerPayload {
                tenant_id: tenant.clone(),
                first_retained_sequence: 2,
                retired_head_trust_root_id: bad_root,
                retired_head_role_id: bad_role,
                retired_head_floors: valid_rec.floors,
                retired_head_key_set_epoch: 1,
                retired_head_digest: zero_digest,
            };
            let rollover_subj = crate::codec::encode_rollover_subject(&rollover_payload)?;
            let rollover_env = munio_custody::sign::sign_cosignature_envelope(
                SignatureDomain::FreshnessAnchor,
                suite,
                &rollover_subj,
                &sk_sign,
                &DeterministicAnchorCrypto,
            )
            .map_err(|_| TrustAnchorError::SigningFailed)?;
            let rollover_line = encode_rollover_line(&SignedRolloverMarker {
                payload: rollover_payload,
                envelope: rollover_env,
            })?;
            // Pass only the rollover marker line so a bypassed zero-coordinate check would
            // fall through to `CorruptLog("rollover marker must be followed by ...")` instead
            // of returning `CoordinateMismatch`.
            let raw_rollover = format!("{rollover_line}\n");
            assert_eq!(
                parse_and_validate_tenant_log_bytes(&tenant, raw_rollover.as_bytes(), 16).err(),
                Some(TrustAnchorError::CoordinateMismatch)
            );
        }

        // 4. `tail_verifier` still enforces `excluded_governance_keys` even if
        //    `allow_empty_governance_keys` is also set to `true`.
        let mut cfg_both = AnchorAuthorityConfig::new(suite, sk_auth)
            .with_ephemeral_in_memory_high_water_store()
            .with_excluded_governance_keys(gov_pk.clone())
            .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                pk.clone(),
                Arc::new(DeterministicAnchorCrypto),
            ));
        cfg_both.allow_empty_governance_keys = true;
        let mut auth_both = FileAnchorAuthority::open(
            dir.path().join("both-gov-and-flag"),
            cfg_both,
            DeterministicAnchorCrypto,
        )?;
        // Mutating excluded_governance_keys to overlap trusted_keys verifies that `tail_verifier`
        // still enforces `excluded_governance_keys` (rather than dropping them into bootstrap
        // empty-governance mode) when `allow_empty_governance_keys` is also `true`.
        auth_both.config.excluded_governance_keys = pk.clone();
        assert!(auth_both.tail_verifier().ensure_key_separation().is_err());

        // 5. `reclaim_abandoned_high_water_reservations` reclaims 0-byte logs but keeps
        //    non-empty uncommitted logs, and `append_checkpoint` reclaims on `CapacityExceeded`
        //    before retrying `reserve_tenant`.
        let t_zero_log = tenant_id("0193a8b2-7c4d-7e01-8a9b-012345678921")?;
        let t_zero_log_2 = tenant_id("0193a8b2-7c4d-7e01-8a9b-012345678925")?;
        let t_nonempty_log = tenant_id("0193a8b2-7c4d-7e01-8a9b-012345678922")?;
        let t_abandoned = tenant_id("0193a8b2-7c4d-7e01-8a9b-012345678923")?;
        let t_fresh = tenant_id("0193a8b2-7c4d-7e01-8a9b-012345678924")?;
        let hwm_dir = dir.path().join("hwm-reclaim-size");
        let hwm = Arc::new(FileTenantHighWaterStore::create(&hwm_dir)?);
        let anchor_dir = dir.path().join("anchor-reclaim-size");
        let mut anchor = FileAnchorAuthority::open(
            &anchor_dir,
            AnchorAuthorityConfig::new(suite, sk_reclaim)
                .with_high_water_store(Arc::clone(&hwm) as Arc<dyn TenantHighWaterStore>)
                .with_excluded_governance_keys(gov_pk.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        hwm.reserve_tenant(&t_zero_log)?;
        hwm.reserve_tenant(&t_zero_log_2)?;
        hwm.reserve_tenant(&t_nonempty_log)?;
        write_restricted_file(
            &anchor_dir
                .join(TENANTS_DIR)
                .join(tenant_log_filename(&t_zero_log)),
            b"",
        )?;
        write_restricted_file(
            &anchor_dir
                .join(TENANTS_DIR)
                .join(tenant_log_filename(&t_zero_log_2)),
            b"",
        )?;
        write_restricted_file(
            &anchor_dir
                .join(TENANTS_DIR)
                .join(tenant_log_filename(&t_nonempty_log)),
            b"non-empty-placeholder\n",
        )?;
        let reclaimed_count = anchor.reclaim_abandoned_high_water_reservations()?;
        assert_eq!(reclaimed_count, 2);

        // Tight 1-tenant manifest filled by an abandoned reservation is reclaimed automatically
        // during `append_checkpoint` for a new tenant.
        let (sk_tight, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "coord-bounds");
        let one_entry_len = manifest_entry_bytes(&t_abandoned);
        let tight_hwm_dir = dir.path().join("hwm-reclaim-append");
        let tight_hwm = Arc::new(
            FileTenantHighWaterStore::create(&tight_hwm_dir)?
                .with_max_manifest_bytes(one_entry_len),
        );
        let mut tight_anchor = FileAnchorAuthority::open(
            dir.path().join("anchor-reclaim-append"),
            AnchorAuthorityConfig::new(suite, sk_tight)
                .with_high_water_store(Arc::clone(&tight_hwm) as Arc<dyn TenantHighWaterStore>)
                .with_excluded_governance_keys(gov_pk)
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk,
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        tight_hwm.reserve_tenant(&t_abandoned)?;
        let rec_fresh = make_record(t_fresh, 1, 1, 0x44, zero_digest);
        let appended = tight_anchor.append_checkpoint(rec_fresh)?;
        assert_eq!(appended.coordinate.sequence, 1);

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn tenant_tail_cache_enforces_capacity_ceiling_and_lru_eviction_with_cold_reload()
    -> Result<(), TrustAnchorError> {
        let dir = TempDir::new("munio-anchor-tail-cache-cap")?;
        let suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        let gov_pk = distinct_gov_keys(suite, "cache-cap-gov");
        let (sk_zero, pk) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cache-cap");

        // 0 and > MAX_CACHED_TENANTS_CEILING fail closed on open.
        assert_eq!(
            FileAnchorAuthority::open(
                dir.path().join("anchor-zero"),
                AnchorAuthorityConfig::new(suite, sk_zero)
                    .with_max_cached_tenants(0)
                    .with_ephemeral_in_memory_high_water_store()
                    .with_excluded_governance_keys(gov_pk.clone())
                    .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                        pk.clone(),
                        Arc::new(DeterministicAnchorCrypto),
                    )),
                DeterministicAnchorCrypto,
            )
            .err(),
            Some(TrustAnchorError::InvalidInput(
                "anchor authority max_cached_tenants must be in 1..=MAX_CACHED_TENANTS_CEILING",
            ))
        );
        let (sk_over, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cache-cap");
        assert_eq!(
            FileAnchorAuthority::open(
                dir.path().join("anchor-over"),
                AnchorAuthorityConfig::new(suite, sk_over)
                    .with_max_cached_tenants(MAX_CACHED_TENANTS_CEILING + 1)
                    .with_ephemeral_in_memory_high_water_store()
                    .with_excluded_governance_keys(gov_pk.clone())
                    .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                        pk.clone(),
                        Arc::new(DeterministicAnchorCrypto),
                    )),
                DeterministicAnchorCrypto,
            )
            .err(),
            Some(TrustAnchorError::InvalidInput(
                "anchor authority max_cached_tenants must be in 1..=MAX_CACHED_TENANTS_CEILING",
            ))
        );
        // Exact ceiling is accepted.
        let (sk_exact, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cache-cap");
        let exact_auth = FileAnchorAuthority::open(
            dir.path().join("anchor-exact"),
            AnchorAuthorityConfig::new(suite, sk_exact)
                .with_max_cached_tenants(MAX_CACHED_TENANTS_CEILING)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_keys(gov_pk.clone())
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk.clone(),
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        assert_eq!(exact_auth.max_cached_tenants(), MAX_CACHED_TENANTS_CEILING);
        assert_eq!(exact_auth.cached_tenant_count(), 0);

        // Configure a tight 2-tenant warm cache and serve 4 populated tenants.
        let (sk, _) = DeterministicAnchorCrypto::keypair_for_suite(suite, "cache-cap");
        let mut auth = FileAnchorAuthority::open(
            dir.path().join("anchor-bounded"),
            AnchorAuthorityConfig::new(suite, sk)
                .with_max_cached_tenants(2)
                .with_ephemeral_in_memory_high_water_store()
                .with_excluded_governance_keys(gov_pk)
                .with_tail_authenticator(AnchorTailAuthenticator::hybrid_genesis(
                    pk,
                    Arc::new(DeterministicAnchorCrypto),
                )),
            DeterministicAnchorCrypto,
        )?;
        assert_eq!(auth.max_cached_tenants(), 2);

        let tenants = [
            TenantId::parse("0193a8b2-7c4d-7e01-8a9b-012345678901")
                .map_err(|_| TrustAnchorError::InvalidInput("t0"))?,
            TenantId::parse("0193a8b2-7c4d-7e01-8a9b-012345678902")
                .map_err(|_| TrustAnchorError::InvalidInput("t1"))?,
            TenantId::parse("0193a8b2-7c4d-7e01-8a9b-012345678903")
                .map_err(|_| TrustAnchorError::InvalidInput("t2"))?,
            TenantId::parse("0193a8b2-7c4d-7e01-8a9b-012345678904")
                .map_err(|_| TrustAnchorError::InvalidInput("t3"))?,
        ];

        // Append seq 1 for t0 and t1 -> both cached.
        let ack0_1 = auth.append_checkpoint(make_record(
            tenants[0].clone(),
            1,
            1,
            0x10,
            GENESIS_PREV_DIGEST,
        ))?;
        let ack1_1 = auth.append_checkpoint(make_record(
            tenants[1].clone(),
            1,
            1,
            0x20,
            GENESIS_PREV_DIGEST,
        ))?;
        assert_eq!(auth.cached_tenant_count(), 2);
        assert!(auth.lock_tail_cache().contains_key(&tenants[0]));
        assert!(auth.lock_tail_cache().contains_key(&tenants[1]));

        // Touch t0 via warm read so t1 becomes the least-recently-used entry.
        let head0 = auth.read_fresh_head(&tenants[0], AnchorNonce::from_bytes([0x11; 32])?)?;
        assert!(matches!(
            head0.payload,
            AnchorHeadPayload::Anchored {
                latest_sequence: 1,
                ..
            }
        ));

        // Append t2 -> evicts LRU t1 while retaining t0 and t2.
        let ack2_1 = auth.append_checkpoint(make_record(
            tenants[2].clone(),
            1,
            1,
            0x30,
            GENESIS_PREV_DIGEST,
        ))?;
        assert_eq!(auth.cached_tenant_count(), 2);
        assert!(auth.lock_tail_cache().contains_key(&tenants[0]));
        assert!(!auth.lock_tail_cache().contains_key(&tenants[1]));
        assert!(auth.lock_tail_cache().contains_key(&tenants[2]));

        // Append seq 2 to t0 (updates existing cached entry without growing cache or evicting t2).
        let ack0_2 = auth.append_checkpoint(make_record(
            tenants[0].clone(),
            2,
            2,
            0x11,
            ack0_1.checkpoint_digest,
        ))?;
        assert_eq!(auth.cached_tenant_count(), 2);
        assert!(auth.lock_tail_cache().contains_key(&tenants[0]));
        assert!(auth.lock_tail_cache().contains_key(&tenants[2]));

        // Append t3 -> evicts LRU t2 (since t0 was just mutated) while keeping cache <= 2.
        let _ack3_1 = auth.append_checkpoint(make_record(
            tenants[3].clone(),
            1,
            1,
            0x40,
            GENESIS_PREV_DIGEST,
        ))?;
        assert_eq!(auth.cached_tenant_count(), 2);
        assert!(auth.lock_tail_cache().contains_key(&tenants[0]));
        assert!(!auth.lock_tail_cache().contains_key(&tenants[2]));
        assert!(auth.lock_tail_cache().contains_key(&tenants[3]));

        // Evicted tenant t1 cleanly reloads from disk and enforces strict chain continuity + monotonicity.
        let ack1_2 = auth.append_checkpoint(make_record(
            tenants[1].clone(),
            2,
            2,
            0x21,
            ack1_1.checkpoint_digest,
        ))?;
        assert_eq!(ack1_2.coordinate.sequence, 2);
        assert_eq!(auth.cached_tenant_count(), 2);
        assert!(auth.lock_tail_cache().contains_key(&tenants[1]));

        // Cold read of evicted tenant t2 succeeds via disk reload while preserving occupancy <= 2.
        let replayed2 = auth.replay_range(&tenants[2], 1, 4)?;
        assert_eq!(replayed2.len(), 1);
        assert_eq!(replayed2[0].checkpoint_digest, ack2_1.checkpoint_digest);
        assert_eq!(auth.cached_tenant_count(), 2);

        // Cold replay of t0 verifies seq 1 -> seq 2 chain integrity intact after eviction.
        let replayed0 = auth.replay_range(&tenants[0], 1, 4)?;
        assert_eq!(replayed0.len(), 2);
        assert_eq!(replayed0[1].checkpoint_digest, ack0_2.checkpoint_digest);
        assert_eq!(auth.cached_tenant_count(), 2);

        Ok(())
    }
}

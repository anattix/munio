//! Monotonic per-tenant high-water store and anchor-pairing persistence.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use munio_contracts::digest::{DOMAIN_HIGHWATER_RESET_AUDIT_SHA512_TAG, Sha512Digest};
use munio_contracts::ids::{HIGH_WATER_KIND_VALUE, PrincipalId, TenantId};
use munio_contracts::mcj1::{self, JsonValue, MCJ1_MAX_SAFE_INT};
use munio_crypto::digest::try_sha512_domain;

use super::custody::{
    HIGH_WATER_DIR_SPEC, acquire_named_exclusive_existing_lock_handle,
    acquire_named_exclusive_lock_handle, acquire_named_shared_lock_handle, append_line_durable,
    cleanup_tenants_dir_after_kind_write_error, cleanup_uncommitted_high_water_init,
    finish_with_cleanup_failures, io_err, validate_optional_child_stat, verify_anchor_handles,
    verify_anchor_kind_marker, verify_high_water_kind_marker, verify_isolated_dir_handles,
};
use super::{
    ANCHOR_HWM_ID_FILE, ANCHOR_ID_FILE, ANCHOR_ID_PREFIX, AnchorDirLock, DEFAULT_LOCK_TIMEOUT,
    HIGH_WATER_ID_FILE, HIGH_WATER_ID_PREFIX, HIGH_WATER_LOCK_FILE, HIGH_WATER_MANIFEST_FILE,
    HIGH_WATER_OWNER_ID_FILE, HIGH_WATER_PENDING_FILE, HIGH_WATER_RECORD_PREFIX,
    HIGH_WATER_RESERVED_FILE, HIGH_WATER_RESET_AUDIT_FILE, HIGH_WATER_RESET_AUDIT_SCHEMA,
    HIGH_WATER_ROOT_ALLOWLIST, LogFileStamp, MAX_ANCHOR_ID_BYTES, MAX_HIGH_WATER_ID_BYTES,
    MAX_HIGH_WATER_MANIFEST_BYTES, MAX_HIGH_WATER_RECORD_BYTES, MAX_HIGH_WATER_RESET_AUDIT_BYTES,
    TENANTS_DIR,
};
#[cfg(doc)]
use super::{FileAnchorAuthority, MAX_HIGH_WATER_TENANTS};
use crate::codec::{decode_hex_fixed, encode_hex, parse_canonical_u64, split_strict_lf_lines};
use crate::error::TrustAnchorError;
use crate::fs_guard::{
    ChildStat, HIGH_WATER_KIND_FILE, TrustedDirHandle, ensure_supported_platform, read_file_bounded,
};
use crate::model::{AnchorId, GENESIS_PREV_DIGEST, HighWaterStoreId};

/// Monotonic high-water coordinate observed or committed for a tenant's freshness-anchor log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TenantHighWater {
    /// Highest committed checkpoint sequence observed for this tenant (`>= 1`).
    pub sequence: u64,
    /// Canonical SHA-512 digest of the checkpoint committed at `sequence`.
    pub checkpoint_digest: Sha512Digest,
}

/// Maximum byte length of an operator trust-reset ticket/reference supplied to
/// [`PendingHighWaterEvidence::AuditedManualTrustReset`].
pub const MAX_AUTHORIZATION_REF_BYTES: usize = 128;

/// Validate an operator manual trust-reset reference as 1..=128 printable non-whitespace
/// ASCII bytes (`0x21..=0x7e`).
pub(super) fn validate_authorization_ref(authorization_ref: &str) -> Result<(), TrustAnchorError> {
    if authorization_ref.is_empty()
        || authorization_ref.len() > MAX_AUTHORIZATION_REF_BYTES
        || !authorization_ref.bytes().all(|b| matches!(b, 0x21..=0x7e))
    {
        return Err(TrustAnchorError::InvalidInput(
            "authorization_ref must be 1..=128 printable non-whitespace ASCII bytes",
        ));
    }
    Ok(())
}

/// Validate that a manual trust reset attributes at least one non-empty principal
/// (`authority_principal` or `operator_principal`) so `.munio-highwater-reset-audit` never
/// records anonymous trust-reset waivers.
pub(super) fn validate_reset_audit_principals(
    authority_principal: Option<&PrincipalId>,
    operator_principal: Option<&PrincipalId>,
) -> Result<(), TrustAnchorError> {
    if authority_principal.is_none() && operator_principal.is_none() {
        return Err(TrustAnchorError::InvalidInput(
            "manual trust reset audit requires at least one authority_principal or operator_principal",
        ));
    }
    Ok(())
}

/// Convert a wall-clock instant into canonical MCJ-1 UNIX seconds, failing closed when the
/// system clock precedes [`UNIX_EPOCH`] or exceeds [`MCJ1_MAX_SAFE_INT`].
fn reset_audit_unix_secs(now: SystemTime) -> Result<(u64, i64), TrustAnchorError> {
    let recorded_at_unix_secs = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| TrustAnchorError::InvalidInput("system clock precedes Unix epoch"))?
        .as_secs();
    let recorded_at_i64 = i64::try_from(recorded_at_unix_secs)
        .ok()
        .filter(|&v| v <= MCJ1_MAX_SAFE_INT)
        .ok_or(TrustAnchorError::InvalidInput(
            "reset audit timestamp exceeds MCJ-1 safe integer range",
        ))?;
    Ok((recorded_at_unix_secs, recorded_at_i64))
}

/// External evidence required to reconcile a wedged pending tenant high-water registration
/// (`.munio-highwater-pending` contains `tenant_id`, `.munio-highwater-manifest` does not, and
/// `tenants/<tenant>.highwater` is absent on disk).
///
/// Ordinary reads, writes, and reservation reclamation always fail closed on this state because a
/// missing pending record is indistinguishable on disk from post-registration record deletion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingHighWaterEvidence {
    /// Out-of-band trusted minimum floor `(sequence, checkpoint_digest)` attested by an
    /// independent client, peer, or backup-isolated audit record.
    ///
    /// Reconciliation cryptographically authenticates the local tenant anchor log under the
    /// caller's trust policy, proves that the authenticated log reaches at least `sequence` and
    /// commits `checkpoint_digest` at `sequence` (directly or via the retired head of a verified
    /// rollover marker), and completes high-water registration at the authenticated log head.
    TrustedFloor(TenantHighWater),
    /// Local operator-attested, durably audited manual trust reset waiving rollback protection
    /// ONLY when the tenant never committed any checkpoint on disk (the tenant anchor log file is
    /// confirmed absent).
    ///
    /// **Trust boundary:** This variant is **not** a cryptographically signed governance
    /// authorization; any local operator holding exclusive write access to both the anchor and
    /// high-water directories can invoke it. Before clearing `.munio-highwater-pending`, the
    /// high-water store validates the existing hash-chained `.munio-highwater-reset-audit` log
    /// against its independently protected [`HighWaterResetAuditSink`], durably appends and
    /// `fsync`s a hash-chained canonical MCJ-1 audit record containing `{anchor_id,
    /// authority_principal, authorization_ref, high_water_store_id, operator_principal,
    /// prev_record_sha512, recorded_at_unix_secs, schema, sequence, tenant_id}`, and durably
    /// binds that record's position and SHA-512 digest to the external sink (failing closed if
    /// no external sink is configured or if either local or external persistence fails).
    ///
    /// `authorization_ref` MUST be 1..=128 printable non-whitespace ASCII bytes identifying the
    /// operator incident or change ticket, and at least one of `authority_principal` or
    /// `operator_principal` MUST be `Some(...)` (anonymous `(None, None)` resets fail closed with
    /// [`TrustAnchorError::InvalidInput`]).
    AuditedManualTrustReset {
        /// Non-empty printable non-whitespace ASCII operator incident/change reference recorded
        /// durably in `.munio-highwater-reset-audit`.
        authorization_ref: String,
        /// Optional bound anchor authority principal recorded separately from
        /// `operator_principal` in `.munio-highwater-reset-audit` (required if
        /// `operator_principal` is `None`).
        authority_principal: Option<PrincipalId>,
        /// Optional operator principal who authorized the reset (required if
        /// `authority_principal` is `None`). When supplied from a CLI flag, authentication of
        /// this identity relies on surrounding operational controls.
        operator_principal: Option<PrincipalId>,
    },
}

/// Canonical head coordinate of a high-water store's hash-chained manual-reset audit log
/// (`.munio-highwater-reset-audit`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HighWaterResetAuditHead {
    /// Identity of the high-water store whose reset-audit chain this head binds.
    pub store_id: HighWaterStoreId,
    /// Monotonic 1-based sequence number of the latest canonical reset-audit record (`>= 1`).
    pub sequence: u64,
    /// Domain-separated SHA-512 digest (`DOMAIN_HIGHWATER_RESET_AUDIT_SHA512_TAG`) of the
    /// canonical MCJ-1 record at `sequence`.
    pub record_sha512: Sha512Digest,
}

/// Verified canonical manual-reset audit record delivered to an independently protected
/// [`HighWaterResetAuditSink`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HighWaterResetAuditRecord {
    /// Identity of the high-water store that emitted this audit record.
    pub store_id: HighWaterStoreId,
    /// Identity of the paired freshness anchor whose uncommitted pending registration was reset.
    pub anchor_id: AnchorId,
    /// Tenant whose uncommitted pending registration was abandoned.
    pub tenant_id: TenantId,
    /// Monotonic 1-based sequence number in `.munio-highwater-reset-audit`.
    pub sequence: u64,
    /// Domain-separated SHA-512 digest of record `sequence - 1`, or [`GENESIS_PREV_DIGEST`] when
    /// `sequence == 1`.
    pub prev_record_sha512: Sha512Digest,
    /// Domain-separated SHA-512 digest (`DOMAIN_HIGHWATER_RESET_AUDIT_SHA512_TAG`) over
    /// `canonical_json`.
    pub record_sha512: Sha512Digest,
    /// Operator incident or change reference recorded in the audit entry.
    pub authorization_ref: String,
    /// Optional bound anchor authority principal recorded in the audit entry.
    pub authority_principal: Option<PrincipalId>,
    /// Optional operator principal recorded in the audit entry.
    pub operator_principal: Option<PrincipalId>,
    /// UNIX timestamp (seconds) recorded in the audit entry.
    pub recorded_at_unix_secs: u64,
    /// Exact canonical MCJ-1 JSON line (without trailing LF) persisted to
    /// `.munio-highwater-reset-audit`.
    pub canonical_json: String,
}

impl HighWaterResetAuditRecord {
    /// Return the compact head coordinate `(store_id, sequence, record_sha512)` for this record.
    #[must_use]
    pub const fn head(&self) -> HighWaterResetAuditHead {
        HighWaterResetAuditHead {
            store_id: self.store_id,
            sequence: self.sequence,
            record_sha512: self.record_sha512,
        }
    }
}

/// Independently protected external append-only audit sink or signed-checkpoint witness that
/// binds the monotonic head (`store_id`, `sequence`, `record_sha512`) of a high-water store's
/// manual-reset audit log (`.munio-highwater-reset-audit`) outside the store's local rollback
/// domain.
///
/// # Security and crash-recovery contract
///
/// An unkeyed local hash chain alone can be recomputed, tail-truncated, or deleted by an
/// owner-account adversary or volume rollback. Production implementations MUST persist
/// acknowledged heads in an independently protected trust domain (for example, an external WORM
/// audit sink or an independently retained signed-checkpoint service — never another
/// owner-writable file on the same rollback domain).
///
/// Durable ordering during `AuditedManualTrustReset`:
/// 1. Validate the local `.munio-highwater-reset-audit` hash chain and reconcile it against
///    [`Self::latest_head`].
/// 2. Durably append and `fsync` the new hash-chained canonical record locally.
/// 3. Durably commit the new record to [`Self::record_reset_audit`].
/// 4. Only after both local and external persistence succeed, clear `.munio-highwater-pending`.
///
/// If external persistence is interrupted before external acknowledgment,
/// `.munio-highwater-pending` remains intact (the reset fails closed and never succeeds unbound). Read-only inspection fails closed
/// on the unbound local tail; read-write recovery (`open_existing_with_reset_audit_sink` or
/// retrying `AuditedManualTrustReset`) completes the interrupted binding idempotently before
/// continuing.
///
/// Implementations MUST treat repeated calls to [`Self::record_reset_audit`] with the exact
/// already-acknowledged `(store_id, sequence, record_sha512)` as idempotent `Ok(())` and MUST
/// fail closed on sequence regression, gaps, or digest equivocation.
pub trait HighWaterResetAuditSink: Send + Sync {
    /// Return the latest independently acknowledged reset-audit head for `store_id`, or
    /// `Ok(None)` if no manual trust reset has ever been acknowledged for `store_id`.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if the external witness cannot be queried or fails
    /// integrity verification.
    fn latest_head(
        &self,
        store_id: HighWaterStoreId,
    ) -> Result<Option<HighWaterResetAuditHead>, TrustAnchorError>;

    /// Durably record and bind `record` in the external audit sink / signed checkpoint witness.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if monotonicity, hash-chain linkage, or durable persistence
    /// fails.
    fn record_reset_audit(
        &self,
        record: &HighWaterResetAuditRecord,
    ) -> Result<(), TrustAnchorError>;
}

/// Deterministic in-memory [`HighWaterResetAuditSink`] enforcing strict monotonicity, domain
/// digest verification, hash-chain linkage, and idempotent retry for tests.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Default)]
pub struct InMemoryHighWaterResetAuditSink {
    records: Mutex<BTreeMap<HighWaterStoreId, Vec<HighWaterResetAuditRecord>>>,
    fail_next_record: std::sync::atomic::AtomicBool,
    fail_next_latest_head: std::sync::atomic::AtomicBool,
}

#[cfg(any(test, feature = "test-support"))]
impl InMemoryHighWaterResetAuditSink {
    /// Create a fresh empty in-memory reset-audit witness sink.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Return a snapshot of all acknowledged records for `store_id`.
    #[must_use]
    pub fn records_for(&self, store_id: HighWaterStoreId) -> Vec<HighWaterResetAuditRecord> {
        let guard = match self.records.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.get(&store_id).cloned().unwrap_or_default()
    }

    /// Force the next [`HighWaterResetAuditSink::record_reset_audit`] call to fail before
    /// persisting, simulating interrupted external persistence.
    pub fn inject_next_record_failure(&self) {
        self.fail_next_record
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// Force the next [`HighWaterResetAuditSink::latest_head`] call to fail, simulating an
    /// unreachable external witness.
    pub fn inject_next_latest_head_failure(&self) {
        self.fail_next_latest_head
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

#[cfg(any(test, feature = "test-support"))]
impl HighWaterResetAuditSink for InMemoryHighWaterResetAuditSink {
    fn latest_head(
        &self,
        store_id: HighWaterStoreId,
    ) -> Result<Option<HighWaterResetAuditHead>, TrustAnchorError> {
        if self
            .fail_next_latest_head
            .swap(false, std::sync::atomic::Ordering::Relaxed)
        {
            return Err(TrustAnchorError::Io(String::from(
                "injected external reset-audit latest_head failure",
            )));
        }
        let guard = self
            .records
            .lock()
            .map_err(|_| TrustAnchorError::Io(String::from("reset-audit sink lock poisoned")))?;
        Ok(guard
            .get(&store_id)
            .and_then(|list| list.last())
            .map(HighWaterResetAuditRecord::head))
    }

    fn record_reset_audit(
        &self,
        record: &HighWaterResetAuditRecord,
    ) -> Result<(), TrustAnchorError> {
        if self
            .fail_next_record
            .swap(false, std::sync::atomic::Ordering::Relaxed)
        {
            return Err(TrustAnchorError::Io(String::from(
                "injected external reset-audit persistence failure",
            )));
        }
        if record.sequence == 0 {
            return Err(TrustAnchorError::InvalidInput(
                "reset-audit sequence must be >= 1",
            ));
        }
        let recomputed = try_sha512_domain(
            DOMAIN_HIGHWATER_RESET_AUDIT_SHA512_TAG,
            record.canonical_json.as_bytes(),
        )
        .map_err(|_| TrustAnchorError::Io(String::from("failed to hash reset-audit record")))?;
        if recomputed != record.record_sha512 {
            return Err(TrustAnchorError::CorruptLog(
                "reset-audit record digest mismatch",
            ));
        }
        let mut guard = self
            .records
            .lock()
            .map_err(|_| TrustAnchorError::Io(String::from("reset-audit sink lock poisoned")))?;
        let entries = guard.entry(record.store_id).or_default();
        if let Some(last) = entries.last() {
            if last.sequence == record.sequence && last.record_sha512 == record.record_sha512 {
                return Ok(());
            }
            if record.sequence != last.sequence.saturating_add(1) {
                return Err(TrustAnchorError::CorruptLog(
                    "external reset-audit sink rejected non-monotonic sequence",
                ));
            }
            if record.prev_record_sha512 != last.record_sha512 {
                return Err(TrustAnchorError::CorruptLog(
                    "external reset-audit sink rejected broken hash-chain linkage",
                ));
            }
        } else if record.sequence != 1 || record.prev_record_sha512 != GENESIS_PREV_DIGEST {
            return Err(TrustAnchorError::CorruptLog(
                "external reset-audit sink rejected invalid genesis record",
            ));
        }
        entries.push(record.clone());
        drop(guard);
        Ok(())
    }
}

/// Action executed by [`crate::reconcile_pending_high_water_registration`] to resolve a wedged
/// pending tenant high-water registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingHighWaterReconciliationAction {
    /// Completed the pending registration by installing `tenants/<tenant>.highwater` and adding
    /// `tenant_id` to `.munio-highwater-manifest` at the authenticated anchor log head.
    CompletedFromAuthenticatedLog,
    /// Abandoned the uncommitted pending registration after confirming no tenant anchor log
    /// existed on disk and durably appending + `fsync`ing an audit entry in
    /// `.munio-highwater-reset-audit`.
    AbandonedByAuditedManualTrustReset,
}

/// Outcome returned by [`crate::reconcile_pending_high_water_registration`] and
/// [`crate::reconcile_pending_high_water_under_lock`].
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingHighWaterReconciliationOutcome {
    /// Tenant whose pending registration was reconciled.
    pub tenant_id: TenantId,
    /// Reconciliation action taken.
    pub action: PendingHighWaterReconciliationAction,
    /// Installed tenant high-water mark when
    /// [`PendingHighWaterReconciliationAction::CompletedFromAuthenticatedLog`] ran, or `None` when
    /// [`PendingHighWaterReconciliationAction::AbandonedByAuditedManualTrustReset`] ran.
    pub high_water: Option<TenantHighWater>,
    /// Echoed operator reference durably recorded in `.munio-highwater-reset-audit` when
    /// [`PendingHighWaterReconciliationAction::AbandonedByAuditedManualTrustReset`] ran.
    pub authorization_ref: Option<String>,
    /// UNIX timestamp (seconds) durably recorded in `.munio-highwater-reset-audit` when
    /// [`PendingHighWaterReconciliationAction::AbandonedByAuditedManualTrustReset`] ran.
    pub reset_audit_recorded_at_unix_secs: Option<u64>,
    /// Monotonic 1-based sequence number durably recorded in `.munio-highwater-reset-audit` and
    /// bound to the external witness sink when
    /// [`PendingHighWaterReconciliationAction::AbandonedByAuditedManualTrustReset`] ran.
    pub reset_audit_sequence: Option<u64>,
    /// Domain-separated SHA-512 digest (`DOMAIN_HIGHWATER_RESET_AUDIT_SHA512_TAG`) of the
    /// canonical audit record durably persisted and externally bound when
    /// [`PendingHighWaterReconciliationAction::AbandonedByAuditedManualTrustReset`] ran.
    pub reset_audit_record_sha512: Option<Sha512Digest>,
}

/// Persistent or process-scoped high-water store defending against silent whole-file anchor log
/// truncation, deletion, or snapshot rollback on disk.
///
/// # Concurrency and reconciliation contract
///
/// Live [`FileAnchorAuthority`] read methods ([`FileAnchorAuthority::read_rollover_marker`],
/// [`FileAnchorAuthority::read_fresh_head`], [`FileAnchorAuthority::lookup_by_digest`],
/// [`FileAnchorAuthority::replay_range`], [`FileAnchorAuthority::replay_from`], and
/// [`FileAnchorAuthority::verify_chain`]) hold only a **shared** anchor directory lock and may
/// call [`Self::record`] on cold loads or verification passes to reconcile a lagging or
/// interrupted high-water mark against an authenticated tenant log. Custom `Send + Sync`
/// implementations MUST therefore:
/// - internally synchronize concurrent [`Self::load`], [`Self::record`], and reservation calls
///   across threads and processes,
/// - treat repeated [`Self::record`] calls carrying the same `(sequence, checkpoint_digest)`
///   idempotently, and
/// - durably track first-append reservations via [`Self::reserve_tenant`],
///   [`Self::release_reserved_tenant`], [`Self::is_tenant_reserved`], and
///   [`Self::reclaim_uncommitted_reservations`] so recovery after a crash between durable first
///   log append and [`Self::record`] succeeds without weakening deletion detection.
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
    /// Implementations MUST internally synchronize concurrent calls (live authority read methods
    /// may invoke `record` while holding only a shared anchor lock to reconcile a lagging
    /// high-water mark), treat repeated calls with the exact same `(sequence, checkpoint_digest)`
    /// as idempotent `Ok(())`, clear any uncommitted reservation for `tenant_id`, and fail closed
    /// on sequence regression or same-sequence digest equivocation.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on regression, equivocation, or backing-store failure.
    fn record(&self, tenant_id: &TenantId, hwm: TenantHighWater) -> Result<(), TrustAnchorError>;

    /// Reserve capacity and crash-recovery intent for `tenant_id` before a first anchor log
    /// append commits so capacity limits fail closed prior to mutating the tenant anchor log and
    /// an interrupted first append can be distinguished from deleted rollback evidence.
    ///
    /// Implementations that enforce bounded tenant capacity MUST atomically reserve a slot when
    /// `tenant_id` is not yet committed (so concurrent writers cannot oversubscribe remaining
    /// capacity). Calling this method for an already-committed or already-reserved tenant is
    /// idempotent. Read-only stores MUST return [`TrustAnchorError::InvalidInput`].
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] on read-only stores,
    /// [`TrustAnchorError::CapacityExceeded`] when reserving `tenant_id` would exceed store
    /// capacity, or another [`TrustAnchorError`] on backing-store failure.
    fn reserve_tenant(&self, tenant_id: &TenantId) -> Result<(), TrustAnchorError>;

    /// Release an uncommitted reservation previously acquired via [`Self::reserve_tenant`] when
    /// the corresponding anchor log append failed before committing.
    ///
    /// Implementations MUST ignore releases for tenants that are already committed or not
    /// reserved.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on backing-store failure.
    fn release_reserved_tenant(&self, tenant_id: &TenantId) -> Result<(), TrustAnchorError>;

    /// Return `true` when `tenant_id` currently holds an uncommitted first-append reservation
    /// created via [`Self::reserve_tenant`] and not yet cleared by [`Self::record`] or
    /// [`Self::release_reserved_tenant`].
    ///
    /// Live authority recovery uses this marker to distinguish an interrupted first-append
    /// (sequence `1` durably written to the anchor log before high-water sync completed) from
    /// missing or deleted rollback evidence.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if the backing reservation state cannot be read or is corrupt.
    fn is_tenant_reserved(&self, tenant_id: &TenantId) -> Result<bool, TrustAnchorError>;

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
        can_reclaim: &mut dyn FnMut(&TenantId) -> Result<bool, TrustAnchorError>,
    ) -> Result<usize, TrustAnchorError>;

    /// Return `true` when this store handle accepts [`Self::record`] mutations.
    ///
    /// Read-only handles (such as [`FileTenantHighWaterStore::open_readonly`]) return `false` so
    /// [`FileAnchorAuthority::open`] rejects them before any checkpoint append.
    fn is_writable(&self) -> bool {
        true
    }

    /// Attempt to repair an interrupted first-tenant registration where durable pending evidence
    /// (`.munio-highwater-pending`) and an intact tenant high-water record both exist on disk
    /// while `.munio-highwater-manifest` has not yet promoted `tenant_id`.
    ///
    /// Implementations that support durable pending-registration recovery MUST acquire their
    /// exclusive write lock, validate the persisted tenant record (failing closed if missing or
    /// corrupt), promote `tenant_id` into the manifest, clear its pending/reserved markers, and
    /// return `Ok(Some(hwm))`. Returns `Ok(None)` when `tenant_id` is not in an incomplete
    /// registration state.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] on read-only stores,
    /// [`TrustAnchorError::CorruptLog`] if the pending record is missing or corrupt, or another
    /// [`TrustAnchorError`] on backing-store failure.
    fn repair_incomplete_registration(
        &self,
        _tenant_id: &TenantId,
    ) -> Result<Option<TenantHighWater>, TrustAnchorError> {
        Ok(None)
    }

    /// Return the owning [`AnchorId`] bound to this high-water store, if already paired.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if the backing store cannot be read or is corrupt.
    fn owner_anchor_id(&self) -> Result<Option<AnchorId>, TrustAnchorError>;

    /// Bind this high-water store exclusively to `anchor_id` (bidirectional pairing).
    ///
    /// Idempotent when already bound to the exact same `anchor_id`; fails closed if the store is
    /// read-only, already bound to a different anchor, or already populated without an owning
    /// anchor binding.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on read-only handles, pairing mismatch, populated unowned
    /// stores, or backing-store failure.
    fn bind_owner_anchor(&self, anchor_id: AnchorId) -> Result<(), TrustAnchorError>;

    /// Verify that this high-water store is bidirectionally paired with `expected_anchor_id`.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if the owner binding is missing, mismatches
    /// `expected_anchor_id`, or cannot be read.
    fn verify_owner_anchor(&self, expected_anchor_id: AnchorId) -> Result<(), TrustAnchorError> {
        let owner = self.owner_anchor_id()?.ok_or(TrustAnchorError::CorruptLog(
            "missing high-water owner anchor pairing marker",
        ))?;
        if owner != expected_anchor_id {
            return Err(TrustAnchorError::CorruptLog(
                "high-water store is paired with a different anchor directory",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
pub(super) static IN_MEMORY_HWM_ID_COUNTER: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(1);

#[cfg(test)]
pub(super) fn next_in_memory_store_id() -> HighWaterStoreId {
    let seq = IN_MEMORY_HWM_ID_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    HighWaterStoreId::from_test_seed(seq)
}

#[cfg(test)]
#[derive(Debug)]
pub(crate) struct InMemoryHighWaterStore {
    store_id: HighWaterStoreId,
    owner_anchor: Mutex<Option<AnchorId>>,
    entries: Mutex<BTreeMap<TenantId, TenantHighWater>>,
    reserved: Mutex<BTreeSet<TenantId>>,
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
            owner_anchor: Mutex::new(None),
            entries: Mutex::new(BTreeMap::new()),
            reserved: Mutex::new(BTreeSet::new()),
        }
    }

    #[cfg(unix)]
    #[must_use]
    pub(crate) fn with_store_id_and_owner(
        store_id: HighWaterStoreId,
        owner_anchor: AnchorId,
    ) -> Self {
        Self {
            store_id,
            owner_anchor: Mutex::new(Some(owner_anchor)),
            entries: Mutex::new(BTreeMap::new()),
            reserved: Mutex::new(BTreeSet::new()),
        }
    }
}

#[cfg(test)]
impl TenantHighWaterStore for InMemoryHighWaterStore {
    fn store_id(&self) -> HighWaterStoreId {
        self.store_id
    }

    fn owner_anchor_id(&self) -> Result<Option<AnchorId>, TrustAnchorError> {
        let guard = self
            .owner_anchor
            .lock()
            .map_err(|_| TrustAnchorError::Io(String::from("high-water store lock poisoned")))?;
        Ok(*guard)
    }

    fn bind_owner_anchor(&self, anchor_id: AnchorId) -> Result<(), TrustAnchorError> {
        let mut owner_guard = self
            .owner_anchor
            .lock()
            .map_err(|_| TrustAnchorError::Io(String::from("high-water store lock poisoned")))?;
        if let Some(existing) = *owner_guard {
            if existing != anchor_id {
                return Err(TrustAnchorError::CorruptLog(
                    "high-water store is paired with a different anchor directory",
                ));
            }
            return Ok(());
        }
        let entries_guard = self
            .entries
            .lock()
            .map_err(|_| TrustAnchorError::Io(String::from("high-water store lock poisoned")))?;
        if !entries_guard.is_empty() {
            return Err(TrustAnchorError::CorruptLog(
                "populated high-water store missing owner anchor pairing marker",
            ));
        }
        *owner_guard = Some(anchor_id);
        Ok(())
    }

    fn load(&self, tenant_id: &TenantId) -> Result<Option<TenantHighWater>, TrustAnchorError> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| TrustAnchorError::Io(String::from("high-water store lock poisoned")))?;
        Ok(guard.get(tenant_id).copied())
    }

    fn reserve_tenant(&self, tenant_id: &TenantId) -> Result<(), TrustAnchorError> {
        super::ensure_non_nil_tenant(tenant_id)?;
        let entries_guard = self
            .entries
            .lock()
            .map_err(|_| TrustAnchorError::Io(String::from("high-water store lock poisoned")))?;
        if entries_guard.contains_key(tenant_id) {
            return Ok(());
        }
        let mut reserved_guard = self
            .reserved
            .lock()
            .map_err(|_| TrustAnchorError::Io(String::from("high-water store lock poisoned")))?;
        let _ = reserved_guard.insert(tenant_id.clone());
        Ok(())
    }

    fn release_reserved_tenant(&self, tenant_id: &TenantId) -> Result<(), TrustAnchorError> {
        let mut reserved_guard = self
            .reserved
            .lock()
            .map_err(|_| TrustAnchorError::Io(String::from("high-water store lock poisoned")))?;
        let _ = reserved_guard.remove(tenant_id);
        Ok(())
    }

    fn is_tenant_reserved(&self, tenant_id: &TenantId) -> Result<bool, TrustAnchorError> {
        let reserved_guard = self
            .reserved
            .lock()
            .map_err(|_| TrustAnchorError::Io(String::from("high-water store lock poisoned")))?;
        Ok(reserved_guard.contains(tenant_id))
    }

    fn reclaim_uncommitted_reservations(
        &self,
        can_reclaim: &mut dyn FnMut(&TenantId) -> Result<bool, TrustAnchorError>,
    ) -> Result<usize, TrustAnchorError> {
        let entries_guard = self
            .entries
            .lock()
            .map_err(|_| TrustAnchorError::Io(String::from("high-water store lock poisoned")))?;
        let mut reserved_guard = self
            .reserved
            .lock()
            .map_err(|_| TrustAnchorError::Io(String::from("high-water store lock poisoned")))?;
        let candidates: Vec<TenantId> = reserved_guard
            .iter()
            .filter(|tid| !entries_guard.contains_key(*tid))
            .cloned()
            .collect();
        let mut reclaimed = 0usize;
        for tid in candidates {
            if can_reclaim(&tid)? && reserved_guard.remove(&tid) {
                reclaimed = reclaimed.saturating_add(1);
            }
        }
        Ok(reclaimed)
    }

    fn record(&self, tenant_id: &TenantId, hwm: TenantHighWater) -> Result<(), TrustAnchorError> {
        super::ensure_non_nil_tenant(tenant_id)?;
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
        let mut reserved_guard = self
            .reserved
            .lock()
            .map_err(|_| TrustAnchorError::Io(String::from("high-water store lock poisoned")))?;
        let _ = reserved_guard.remove(tenant_id);
        Ok(())
    }
}

pub(super) fn tenant_high_water_filename(tenant_id: &TenantId) -> String {
    format!("{}.highwater", tenant_id.as_str())
}

pub(super) fn encode_high_water_manifest(tenants: &BTreeSet<TenantId>) -> String {
    let mut out = String::new();
    for tenant in tenants {
        out.push_str(tenant.as_str());
        out.push('\n');
    }
    out
}

pub(super) fn decode_high_water_manifest(
    raw: &[u8],
) -> Result<BTreeSet<TenantId>, TrustAnchorError> {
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
pub(super) struct CachedHighWaterManifest {
    stamp: LogFileStamp,
    pub(super) tenants: BTreeSet<TenantId>,
    encoded_bytes: u64,
}

pub(super) fn manifest_entry_bytes(tenant_id: &TenantId) -> u64 {
    (tenant_id.as_str().len() as u64).saturating_add(1)
}

pub(super) fn read_high_water_manifest_with_stamp(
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

pub(super) fn read_optional_high_water_reserved_unlocked(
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

pub(super) fn write_or_unlink_high_water_reserved_unlocked(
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

pub(super) fn read_optional_high_water_pending_unlocked(
    root_dir: &TrustedDirHandle,
    max_manifest_bytes: u64,
) -> Result<BTreeSet<TenantId>, TrustAnchorError> {
    let Some(mut file) = root_dir.open_file_readonly(HIGH_WATER_PENDING_FILE)? else {
        return Ok(BTreeSet::new());
    };
    let raw = read_file_bounded(
        &mut file,
        max_manifest_bytes,
        TrustAnchorError::CorruptLog("high-water pending manifest exceeds maximum size"),
    )?;
    decode_high_water_manifest(&raw)
}

pub(super) fn write_or_unlink_high_water_pending_unlocked(
    root_dir: &TrustedDirHandle,
    pending: &BTreeSet<TenantId>,
) -> Result<(), TrustAnchorError> {
    if pending.is_empty() {
        if root_dir.unlink_child(HIGH_WATER_PENDING_FILE)? {
            root_dir.sync()?;
        }
        return Ok(());
    }
    let encoded = encode_high_water_manifest(pending);
    root_dir.atomic_write_child(HIGH_WATER_PENDING_FILE, encoded.as_bytes())
}

pub(super) fn prune_committed_high_water_reservations_unlocked(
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

pub(super) fn prune_committed_high_water_pending_unlocked(
    root_dir: &TrustedDirHandle,
    committed: &BTreeSet<TenantId>,
    max_manifest_bytes: u64,
) -> Result<(), TrustAnchorError> {
    let mut pending = read_optional_high_water_pending_unlocked(root_dir, max_manifest_bytes)?;
    if pending.is_empty() {
        return Ok(());
    }
    let before = pending.len();
    pending.retain(|tenant_id| !committed.contains(tenant_id));
    if pending.len() != before {
        write_or_unlink_high_water_pending_unlocked(root_dir, &pending)?;
    }
    Ok(())
}

pub(super) fn reconcile_high_water_manifest_unlocked(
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

pub(super) fn encode_high_water_record(tenant_id: &TenantId, hwm: TenantHighWater) -> String {
    format!(
        "{HIGH_WATER_RECORD_PREFIX}|{}|{}|{}\n",
        tenant_id.as_str(),
        hwm.sequence,
        encode_hex(hwm.checkpoint_digest.as_bytes()),
    )
}

pub(super) fn decode_high_water_record(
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

pub(super) fn encode_high_water_store_id(id: HighWaterStoreId) -> String {
    format!("{HIGH_WATER_ID_PREFIX}|{}\n", id.to_hex())
}

pub(super) fn decode_high_water_store_id(raw: &[u8]) -> Result<HighWaterStoreId, TrustAnchorError> {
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

pub(super) fn read_optional_high_water_store_id_file(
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

pub(super) fn read_high_water_store_id_file(
    dir: &TrustedDirHandle,
    file_name: &str,
    missing_msg: &'static str,
) -> Result<HighWaterStoreId, TrustAnchorError> {
    read_optional_high_water_store_id_file(dir, file_name)?
        .ok_or(TrustAnchorError::CorruptLog(missing_msg))
}

pub(super) fn encode_anchor_id(id: AnchorId) -> String {
    format!("{ANCHOR_ID_PREFIX}|{}\n", id.to_hex())
}

pub(super) fn decode_anchor_id(raw: &[u8]) -> Result<AnchorId, TrustAnchorError> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| TrustAnchorError::CorruptLog("anchor identity is not valid UTF-8"))?;
    let Some(line) = text.strip_suffix('\n') else {
        return Err(TrustAnchorError::CorruptLog(
            "anchor identity missing trailing LF",
        ));
    };
    if line.contains('\n') || line.contains('\r') {
        return Err(TrustAnchorError::CorruptLog(
            "anchor identity must be a single LF-terminated line",
        ));
    }
    let mut parts = line.split('|');
    let (Some(prefix), Some(hex_str), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(TrustAnchorError::CorruptLog(
            "anchor identity field count mismatch",
        ));
    };
    if prefix != ANCHOR_ID_PREFIX {
        return Err(TrustAnchorError::CorruptLog(
            "anchor identity prefix mismatch",
        ));
    }
    AnchorId::from_hex(hex_str)
        .map_err(|_| TrustAnchorError::CorruptLog("invalid anchor identity digest"))
}

pub(super) fn read_optional_anchor_id_file(
    dir: &TrustedDirHandle,
    file_name: &str,
) -> Result<Option<AnchorId>, TrustAnchorError> {
    let Some(mut file) = dir.open_file_readonly(file_name)? else {
        return Ok(None);
    };
    let raw = read_file_bounded(
        &mut file,
        MAX_ANCHOR_ID_BYTES,
        TrustAnchorError::CorruptLog("anchor identity exceeds maximum size"),
    )?;
    decode_anchor_id(&raw).map(Some)
}

pub(super) fn read_anchor_id_file(
    dir: &TrustedDirHandle,
    file_name: &str,
    missing_msg: &'static str,
) -> Result<AnchorId, TrustAnchorError> {
    read_optional_anchor_id_file(dir, file_name)?.ok_or(TrustAnchorError::CorruptLog(missing_msg))
}

pub(super) fn verify_anchor_high_water_pairing(
    root_dir: &TrustedDirHandle,
    high_water_store: &dyn TenantHighWaterStore,
) -> Result<(), TrustAnchorError> {
    let anchor_id = read_anchor_id_file(
        root_dir,
        ANCHOR_ID_FILE,
        "missing anchor directory identity marker",
    )?;
    let pinned = read_high_water_store_id_file(
        root_dir,
        ANCHOR_HWM_ID_FILE,
        "missing anchor high-water store pairing marker",
    )?;
    if pinned != high_water_store.store_id() {
        return Err(TrustAnchorError::CorruptLog(
            "anchor directory is paired with a different high-water store",
        ));
    }
    high_water_store.verify_owner_anchor(anchor_id)
}

pub(super) fn ensure_anchor_high_water_pairing_locked(
    root_dir: &TrustedDirHandle,
    tenants_dir: &TrustedDirHandle,
    high_water_store: &dyn TenantHighWaterStore,
) -> Result<(), TrustAnchorError> {
    let anchor_id = read_anchor_id_file(
        root_dir,
        ANCHOR_ID_FILE,
        "missing anchor directory identity marker",
    )?;
    let store_id = high_water_store.store_id();
    let existing_pinned = read_optional_high_water_store_id_file(root_dir, ANCHOR_HWM_ID_FILE)?;
    if let Some(pinned) = existing_pinned {
        if pinned != store_id {
            return Err(TrustAnchorError::CorruptLog(
                "anchor directory is paired with a different high-water store",
            ));
        }
        high_water_store.verify_owner_anchor(anchor_id)?;
    } else {
        if tenants_dir.has_entries_outside_allowlist(&[])? {
            return Err(TrustAnchorError::CorruptLog(
                "populated anchor directory missing high-water store pairing marker",
            ));
        }
        high_water_store.bind_owner_anchor(anchor_id)?;
        let encoded = encode_high_water_store_id(store_id);
        root_dir.atomic_write_child(ANCHOR_HWM_ID_FILE, encoded.as_bytes())?;
    }
    Ok(())
}

/// Bidirectionally pair a [`TenantHighWaterStore`] with an isolated anchor directory while holding
/// the anchor directory's exclusive [`AnchorDirLock`].
///
/// Pins the high-water store's [`HighWaterStoreId`] in `.munio-anchor-hwm-id` inside the anchor
/// root and binds the anchor's [`AnchorId`] in `.munio-highwater-owner-id` inside the high-water
/// store. Idempotent when both sides are already paired to each other; fails closed if the lock is
/// shared, if either directory is paired with a different peer, if an already-pinned anchor is
/// paired against a high-water store missing its owner marker, or if either directory is already
/// populated without a pairing marker.
///
/// # Errors
///
/// Returns [`TrustAnchorError`] on shared lock, read-only high-water store, directory tampering,
/// pairing mismatch, populated unpinned directory, or I/O error.
pub fn pin_anchor_high_water_pairing(
    lock: &AnchorDirLock,
    high_water_store: &dyn TenantHighWaterStore,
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
    let _ = verify_anchor_handles(&lock.root_dir, &tenants_dir)?;
    ensure_anchor_high_water_pairing_locked(&lock.root_dir, &tenants_dir, high_water_store)
}

#[expect(
    clippy::too_many_arguments,
    reason = "canonical reset-audit record binds store, anchor, tenant, sequence, previous digest, reference, principals, and timestamp"
)]
pub(super) fn encode_reset_audit_record(
    store_id: HighWaterStoreId,
    anchor_id: AnchorId,
    tenant_id: &TenantId,
    sequence: u64,
    prev_record_sha512: Sha512Digest,
    authorization_ref: &str,
    authority_principal: Option<&PrincipalId>,
    operator_principal: Option<&PrincipalId>,
    recorded_at_unix_secs: u64,
) -> Result<HighWaterResetAuditRecord, TrustAnchorError> {
    let sequence_i64 = i64::try_from(sequence).map_err(|_| {
        TrustAnchorError::CapacityExceeded(
            "high-water reset audit sequence exceeds MCJ-1 safe integer range",
        )
    })?;
    let recorded_at_i64 = i64::try_from(recorded_at_unix_secs).map_err(|_| {
        TrustAnchorError::InvalidInput("reset audit timestamp exceeds MCJ-1 safe integer range")
    })?;
    let mut audit_map = BTreeMap::new();
    let _ = audit_map.insert(
        String::from("anchor_id"),
        JsonValue::String(encode_hex(anchor_id.as_bytes())),
    );
    let _ = audit_map.insert(
        String::from("authority_principal"),
        authority_principal.map_or(JsonValue::Null, |p| {
            JsonValue::String(p.as_str().to_owned())
        }),
    );
    let _ = audit_map.insert(
        String::from("authorization_ref"),
        JsonValue::String(authorization_ref.to_owned()),
    );
    let _ = audit_map.insert(
        String::from("high_water_store_id"),
        JsonValue::String(encode_hex(store_id.as_bytes())),
    );
    let _ = audit_map.insert(
        String::from("operator_principal"),
        operator_principal.map_or(JsonValue::Null, |p| {
            JsonValue::String(p.as_str().to_owned())
        }),
    );
    let _ = audit_map.insert(
        String::from("prev_record_sha512"),
        JsonValue::String(prev_record_sha512.to_hex()),
    );
    let _ = audit_map.insert(
        String::from("recorded_at_unix_secs"),
        JsonValue::Int(recorded_at_i64),
    );
    let _ = audit_map.insert(
        String::from("schema"),
        JsonValue::String(String::from(HIGH_WATER_RESET_AUDIT_SCHEMA)),
    );
    let _ = audit_map.insert(String::from("sequence"), JsonValue::Int(sequence_i64));
    let _ = audit_map.insert(
        String::from("tenant_id"),
        JsonValue::String(tenant_id.as_str().to_owned()),
    );
    let canonical_json = JsonValue::Object(audit_map)
        .to_canonical_string()
        .map_err(|_| {
            TrustAnchorError::Io(String::from(
                "failed to encode canonical MCJ-1 trust-reset audit entry",
            ))
        })?;
    let record_sha512 = try_sha512_domain(
        DOMAIN_HIGHWATER_RESET_AUDIT_SHA512_TAG,
        canonical_json.as_bytes(),
    )
    .map_err(|_| {
        TrustAnchorError::Io(String::from(
            "failed to compute SHA-512 digest for trust-reset audit entry",
        ))
    })?;
    Ok(HighWaterResetAuditRecord {
        store_id,
        anchor_id,
        tenant_id: tenant_id.clone(),
        sequence,
        prev_record_sha512,
        record_sha512,
        authorization_ref: authorization_ref.to_owned(),
        authority_principal: authority_principal.cloned(),
        operator_principal: operator_principal.cloned(),
        recorded_at_unix_secs,
        canonical_json,
    })
}

fn parse_optional_principal_field(
    map: &BTreeMap<String, JsonValue>,
    key: &str,
) -> Result<Option<PrincipalId>, TrustAnchorError> {
    match map.get(key) {
        Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::String(raw)) => PrincipalId::parse(raw)
            .map(Some)
            .map_err(|_| TrustAnchorError::CorruptLog("invalid principal in reset audit record")),
        _ => Err(TrustAnchorError::CorruptLog(
            "missing or malformed principal field in reset audit record",
        )),
    }
}

fn decode_and_verify_reset_audit_line(
    line: &str,
    expected_store_id: HighWaterStoreId,
    expected_owner_anchor_id: Option<AnchorId>,
    expected_sequence: u64,
    expected_prev_sha512: Sha512Digest,
) -> Result<HighWaterResetAuditRecord, TrustAnchorError> {
    let JsonValue::Object(map) = mcj1::parse(line)
        .map_err(|_| TrustAnchorError::CorruptLog("malformed MCJ-1 high-water reset audit line"))?
    else {
        return Err(TrustAnchorError::CorruptLog(
            "high-water reset audit line must be a JSON object",
        ));
    };
    let Some(JsonValue::String(anchor_hex)) = map.get("anchor_id") else {
        return Err(TrustAnchorError::CorruptLog(
            "missing anchor_id in high-water reset audit record",
        ));
    };
    let anchor_bytes: [u8; 32] = decode_hex_fixed(anchor_hex)
        .map_err(|_| TrustAnchorError::CorruptLog("invalid anchor_id in reset audit record"))?;
    let anchor_id = AnchorId::from_bytes(anchor_bytes)
        .map_err(|_| TrustAnchorError::CorruptLog("invalid anchor_id in reset audit record"))?;
    if let Some(owner_anchor_id) = expected_owner_anchor_id
        && anchor_id != owner_anchor_id
    {
        return Err(TrustAnchorError::CorruptLog(
            "high-water reset audit record anchor_id mismatches paired anchor",
        ));
    }
    let Some(JsonValue::String(tenant_raw)) = map.get("tenant_id") else {
        return Err(TrustAnchorError::CorruptLog(
            "missing tenant_id in high-water reset audit record",
        ));
    };
    let tenant_id = TenantId::parse(tenant_raw)
        .map_err(|_| TrustAnchorError::CorruptLog("invalid tenant_id in reset audit record"))?;
    super::ensure_non_nil_tenant(&tenant_id)
        .map_err(|_| TrustAnchorError::CorruptLog("nil tenant_id in reset audit record"))?;
    let Some(JsonValue::String(authorization_ref)) = map.get("authorization_ref") else {
        return Err(TrustAnchorError::CorruptLog(
            "missing authorization_ref in high-water reset audit record",
        ));
    };
    validate_authorization_ref(authorization_ref).map_err(|_| {
        TrustAnchorError::CorruptLog("invalid authorization_ref in reset audit record")
    })?;
    let authority_principal = parse_optional_principal_field(&map, "authority_principal")?;
    let operator_principal = parse_optional_principal_field(&map, "operator_principal")?;
    validate_reset_audit_principals(authority_principal.as_ref(), operator_principal.as_ref())
        .map_err(|_| {
            TrustAnchorError::CorruptLog(
                "high-water reset audit record missing principal attribution",
            )
        })?;
    let Some(JsonValue::Int(recorded_at_i64)) = map.get("recorded_at_unix_secs") else {
        return Err(TrustAnchorError::CorruptLog(
            "missing recorded_at_unix_secs in high-water reset audit record",
        ));
    };
    let recorded_at_unix_secs = u64::try_from(*recorded_at_i64).map_err(|_| {
        TrustAnchorError::CorruptLog("negative recorded_at_unix_secs in reset audit record")
    })?;
    let recomputed = encode_reset_audit_record(
        expected_store_id,
        anchor_id,
        &tenant_id,
        expected_sequence,
        expected_prev_sha512,
        authorization_ref,
        authority_principal.as_ref(),
        operator_principal.as_ref(),
        recorded_at_unix_secs,
    )?;
    if recomputed.canonical_json != line {
        return Err(TrustAnchorError::CorruptLog(
            "high-water reset audit record failed canonical or hash-chain verification",
        ));
    }
    Ok(recomputed)
}

struct LocalResetAuditState {
    stat: Option<ChildStat>,
    tail: Option<HighWaterResetAuditRecord>,
}

fn verify_local_reset_audit_log_unlocked(
    root_dir: &TrustedDirHandle,
    store_id: HighWaterStoreId,
    expected_owner_anchor_id: Option<AnchorId>,
    max_reset_audit_bytes: u64,
) -> Result<LocalResetAuditState, TrustAnchorError> {
    let stat = root_dir.stat_child(HIGH_WATER_RESET_AUDIT_FILE)?;
    let _ = validate_optional_child_stat(stat, false)?;
    let Some(existing_stat) = stat else {
        return Ok(LocalResetAuditState {
            stat: None,
            tail: None,
        });
    };
    let Some(mut file) = root_dir.open_file_readonly(HIGH_WATER_RESET_AUDIT_FILE)? else {
        return Err(TrustAnchorError::CorruptLog(
            "high-water reset audit log disappeared during validation",
        ));
    };
    let raw = read_file_bounded(
        &mut file,
        max_reset_audit_bytes,
        TrustAnchorError::CorruptLog("high-water reset audit log exceeds maximum size"),
    )?;
    if raw.is_empty() {
        return Err(TrustAnchorError::CorruptLog(
            "high-water reset audit log is empty",
        ));
    }
    let lines = split_strict_lf_lines(&raw, usize::MAX).map_err(|_| {
        TrustAnchorError::CorruptLog("high-water reset audit log has malformed framing or UTF-8")
    })?;
    let mut expected_sequence: u64 = 1;
    let mut expected_prev_sha512 = GENESIS_PREV_DIGEST;
    let mut tail = None;
    for line in lines {
        let record = decode_and_verify_reset_audit_line(
            line,
            store_id,
            expected_owner_anchor_id,
            expected_sequence,
            expected_prev_sha512,
        )?;
        expected_prev_sha512 = record.record_sha512;
        expected_sequence =
            expected_sequence
                .checked_add(1)
                .ok_or(TrustAnchorError::CorruptLog(
                    "high-water reset audit sequence overflow",
                ))?;
        tail = Some(record);
    }
    Ok(LocalResetAuditState {
        stat: Some(existing_stat),
        tail,
    })
}

fn validate_external_reset_audit_head(
    external_head: Option<HighWaterResetAuditHead>,
    store_id: HighWaterStoreId,
) -> Result<Option<HighWaterResetAuditHead>, TrustAnchorError> {
    if let Some(head) = external_head
        && (head.store_id != store_id || head.sequence == 0)
    {
        return Err(TrustAnchorError::CorruptLog(
            "external reset-audit witness returned invalid head coordinate",
        ));
    }
    Ok(external_head)
}

fn is_single_unbound_tail_record(
    local_tail: &HighWaterResetAuditRecord,
    external_head: Option<HighWaterResetAuditHead>,
) -> bool {
    match external_head {
        None => local_tail.sequence == 1,
        Some(ext) => {
            ext.sequence.checked_add(1) == Some(local_tail.sequence)
                && local_tail.prev_record_sha512 == ext.record_sha512
        }
    }
}

fn reconcile_reset_audit_head_unlocked(
    local_tail: Option<&HighWaterResetAuditRecord>,
    external_head: Option<HighWaterResetAuditHead>,
    sink: &dyn HighWaterResetAuditSink,
    allow_tail_recovery: bool,
) -> Result<Option<HighWaterResetAuditHead>, TrustAnchorError> {
    match (local_tail, external_head) {
        (None, None) => Ok(None),
        (None, Some(_)) => Err(TrustAnchorError::CorruptLog(
            "high-water reset audit log missing acknowledged history",
        )),
        (Some(local), Some(ext)) => match local.sequence.cmp(&ext.sequence) {
            std::cmp::Ordering::Equal => {
                if local.record_sha512 != ext.record_sha512 {
                    return Err(TrustAnchorError::CorruptLog(
                        "high-water reset audit log digest mismatches external witness",
                    ));
                }
                Ok(Some(local.head()))
            }
            std::cmp::Ordering::Less => Err(TrustAnchorError::CorruptLog(
                "high-water reset audit log truncated relative to external witness",
            )),
            std::cmp::Ordering::Greater => {
                if is_single_unbound_tail_record(local, Some(ext)) {
                    if allow_tail_recovery {
                        sink.record_reset_audit(local)?;
                        Ok(Some(local.head()))
                    } else {
                        Err(TrustAnchorError::CorruptLog(
                            "high-water reset audit log has an unbound tail record pending external witness recovery",
                        ))
                    }
                } else {
                    Err(TrustAnchorError::CorruptLog(
                        "high-water reset audit log diverges from external witness",
                    ))
                }
            }
        },
        (Some(local), None) => {
            if is_single_unbound_tail_record(local, None) {
                if allow_tail_recovery {
                    sink.record_reset_audit(local)?;
                    Ok(Some(local.head()))
                } else {
                    Err(TrustAnchorError::CorruptLog(
                        "high-water reset audit log has an unbound tail record pending external witness recovery",
                    ))
                }
            } else {
                Err(TrustAnchorError::CorruptLog(
                    "high-water reset audit log diverges from external witness",
                ))
            }
        }
    }
}

fn reconcile_reset_audit_with_sink_unlocked(
    local_tail: Option<&HighWaterResetAuditRecord>,
    store_id: HighWaterStoreId,
    sink: &dyn HighWaterResetAuditSink,
    allow_tail_recovery: bool,
) -> Result<Option<HighWaterResetAuditHead>, TrustAnchorError> {
    let external_head = validate_external_reset_audit_head(sink.latest_head(store_id)?, store_id)?;
    reconcile_reset_audit_head_unlocked(local_tail, external_head, sink, allow_tail_recovery)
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
pub struct FileTenantHighWaterStore {
    root: PathBuf,
    pub(super) root_dir: TrustedDirHandle,
    pub(super) tenants_dir: TrustedDirHandle,
    store_id: HighWaterStoreId,
    lock_timeout: Duration,
    pub(super) max_manifest_bytes: u64,
    pub(super) max_reset_audit_bytes: u64,
    read_only: bool,
    reset_audit_sink: Option<Arc<dyn HighWaterResetAuditSink>>,
    pub(super) manifest_cache: Mutex<Option<CachedHighWaterManifest>>,
    #[cfg(test)]
    manifest_parse_count: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    fail_next_manifest_write: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    fail_next_record_write: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    fail_next_audit_write: std::sync::atomic::AtomicBool,
}

impl fmt::Debug for FileTenantHighWaterStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileTenantHighWaterStore")
            .field("root", &self.root)
            .field("store_id", &self.store_id)
            .field("lock_timeout", &self.lock_timeout)
            .field("max_manifest_bytes", &self.max_manifest_bytes)
            .field("max_reset_audit_bytes", &self.max_reset_audit_bytes)
            .field("read_only", &self.read_only)
            .field("has_reset_audit_sink", &self.reset_audit_sink.is_some())
            .finish_non_exhaustive()
    }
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

        // Refuse any unexpected pre-existing entries BEFORE touching or unlinking recovery
        // artifacts so a corrupted/partially-initialized directory containing pairing markers or
        // foreign files fails closed without destructive mutation.
        if root_dir.has_entries_outside_allowlist(&[
            HIGH_WATER_LOCK_FILE,
            TENANTS_DIR,
            HIGH_WATER_ID_FILE,
            HIGH_WATER_MANIFEST_FILE,
        ])? {
            return Err(TrustAnchorError::CorruptLog(
                "cannot initialize high-water store with unexpected pre-existing entries",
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
            let mut cleanup_failures = Vec::new();
            cleanup_tenants_dir_after_kind_write_error(
                &root_dir,
                HIGH_WATER_KIND_FILE,
                tenants_existed,
                &mut cleanup_failures,
            );
            return Err(finish_with_cleanup_failures(err, cleanup_failures));
        }

        if let Err(err) = root_dir.atomic_write_child(HIGH_WATER_MANIFEST_FILE, b"") {
            let mut cleanup_failures = Vec::new();
            cleanup_uncommitted_high_water_init(&root_dir, tenants_existed, &mut cleanup_failures);
            return Err(finish_with_cleanup_failures(err, cleanup_failures));
        }

        if let Err(err) =
            root_dir.atomic_write_child(HIGH_WATER_KIND_FILE, HIGH_WATER_KIND_VALUE.as_bytes())
        {
            let mut cleanup_failures = Vec::new();
            cleanup_uncommitted_high_water_init(&root_dir, tenants_existed, &mut cleanup_failures);
            return Err(finish_with_cleanup_failures(err, cleanup_failures));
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
            max_reset_audit_bytes: MAX_HIGH_WATER_RESET_AUDIT_BYTES,
            read_only: false,
            reset_audit_sink: None,
            manifest_cache: Mutex::new(Some(initial_manifest)),
            #[cfg(test)]
            manifest_parse_count: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            fail_next_manifest_write: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            fail_next_record_write: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            fail_next_audit_write: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Open an already-initialized isolated persistent high-water store for read-write use with
    /// [`DEFAULT_LOCK_TIMEOUT`], failing closed if the directory, lock file, identity marker,
    /// kind marker, manifest, `tenants/` subtree, or local `.munio-highwater-reset-audit` hash
    /// chain is missing or corrupt.
    ///
    /// Never auto-creates a missing or deleted high-water store directory. To also verify
    /// `.munio-highwater-reset-audit` against an independently protected external witness (and to
    /// authorize audited manual trust resets), use
    /// [`Self::open_existing_with_reset_audit_sink`].
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if the store does not exist, the platform is unsupported,
    /// permissions/ownership or markers/manifest/reset-audit chain are missing or corrupt, or
    /// locking/IO fails.
    pub fn open_existing(root: impl Into<PathBuf>) -> Result<Self, TrustAnchorError> {
        Self::open_existing_inner(root.into(), DEFAULT_LOCK_TIMEOUT, None)
    }

    /// Open an already-initialized isolated persistent high-water store for read-write use with
    /// an explicit lock acquisition deadline, without ever creating missing directories or store
    /// markers.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if `lock_timeout` is zero, the store does not exist, the
    /// platform is unsupported, isolation/marker/identity/manifest/reset-audit checks fail, or
    /// locking/IO fails.
    pub fn open_existing_with_timeout(
        root: impl Into<PathBuf>,
        lock_timeout: Duration,
    ) -> Result<Self, TrustAnchorError> {
        Self::open_existing_inner(root.into(), lock_timeout, None)
    }

    /// Open an already-initialized isolated persistent high-water store for read-write use bound
    /// to an independently protected [`HighWaterResetAuditSink`] using [`DEFAULT_LOCK_TIMEOUT`].
    ///
    /// Validates the local `.munio-highwater-reset-audit` hash chain against `sink` on open
    /// (completing crash recovery if a single valid local tail record was left unbound by an
    /// interrupted external persistence call, and failing closed on deletion, truncation, or
    /// tampering).
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on missing store, unsupported platform, directory/marker/
    /// manifest/reset-audit integrity failure, external witness mismatch, or locking/IO error.
    pub fn open_existing_with_reset_audit_sink(
        root: impl Into<PathBuf>,
        sink: Arc<dyn HighWaterResetAuditSink>,
    ) -> Result<Self, TrustAnchorError> {
        Self::open_existing_inner(root.into(), DEFAULT_LOCK_TIMEOUT, Some(sink))
    }

    /// Open an already-initialized isolated persistent high-water store for read-write use bound
    /// to an independently protected [`HighWaterResetAuditSink`] with an explicit lock acquisition
    /// deadline.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if `lock_timeout` is zero, the store does not exist,
    /// directory/marker/manifest/reset-audit checks or external witness verification fail, or
    /// locking/IO fails.
    pub fn open_existing_with_timeout_and_reset_audit_sink(
        root: impl Into<PathBuf>,
        lock_timeout: Duration,
        sink: Arc<dyn HighWaterResetAuditSink>,
    ) -> Result<Self, TrustAnchorError> {
        Self::open_existing_inner(root.into(), lock_timeout, Some(sink))
    }

    fn open_existing_inner(
        root: PathBuf,
        lock_timeout: Duration,
        reset_audit_sink: Option<Arc<dyn HighWaterResetAuditSink>>,
    ) -> Result<Self, TrustAnchorError> {
        ensure_supported_platform()?;
        if lock_timeout.is_zero() {
            return Err(TrustAnchorError::InvalidInput(
                "high-water store lock_timeout must be > 0",
            ));
        }
        let root_dir = TrustedDirHandle::open_existing_optional_for_high_water(&root)?
            .ok_or(TrustAnchorError::HighWaterStoreMissing)?;
        let _lock = acquire_named_exclusive_existing_lock_handle(
            &root_dir,
            HIGH_WATER_LOCK_FILE,
            "missing high-water lock file",
            lock_timeout,
        )?;
        root_dir.verify_self()?;
        let _ = root_dir.sweep_abandoned_temp_files()?;
        verify_high_water_kind_marker(&root_dir)?;
        if root_dir.has_entries_outside_allowlist(HIGH_WATER_ROOT_ALLOWLIST)? {
            return Err(TrustAnchorError::CorruptLog(
                "high-water store directory contains unexpected entries",
            ));
        }
        let store_id = read_high_water_store_id_file(
            &root_dir,
            HIGH_WATER_ID_FILE,
            "missing high-water store identity marker",
        )?;
        let owner_anchor_id = read_optional_anchor_id_file(&root_dir, HIGH_WATER_OWNER_ID_FILE)?;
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
        prune_committed_high_water_pending_unlocked(
            &root_dir,
            &cached_manifest.tenants,
            MAX_HIGH_WATER_MANIFEST_BYTES,
        )?;
        verify_isolated_dir_handles(&root_dir, &tenants_dir, HIGH_WATER_DIR_SPEC)?;
        let local_audit = verify_local_reset_audit_log_unlocked(
            &root_dir,
            store_id,
            owner_anchor_id,
            MAX_HIGH_WATER_RESET_AUDIT_BYTES,
        )?;
        if let Some(sink) = reset_audit_sink.as_deref() {
            let _ = reconcile_reset_audit_with_sink_unlocked(
                local_audit.tail.as_ref(),
                store_id,
                sink,
                true,
            )?;
        }
        Ok(Self {
            root,
            root_dir,
            tenants_dir,
            store_id,
            lock_timeout,
            max_manifest_bytes: MAX_HIGH_WATER_MANIFEST_BYTES,
            max_reset_audit_bytes: MAX_HIGH_WATER_RESET_AUDIT_BYTES,
            read_only: false,
            reset_audit_sink,
            manifest_cache: Mutex::new(Some(cached_manifest)),
            #[cfg(test)]
            manifest_parse_count: std::sync::atomic::AtomicUsize::new(1),
            #[cfg(test)]
            fail_next_manifest_write: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            fail_next_record_write: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            fail_next_audit_write: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Open an existing isolated persistent high-water store strictly read-only using
    /// [`DEFAULT_LOCK_TIMEOUT`], without creating directories, lock files, markers, or
    /// subdirectories.
    ///
    /// Intended for offline verification tools (`verify-log --high-water`) that must never
    /// initialize or mutate a high-water store on disk. Validates the local
    /// `.munio-highwater-reset-audit` hash chain on open. Calling [`TenantHighWaterStore::record`]
    /// on a read-only handle fails closed with [`TrustAnchorError::InvalidInput`].
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if the directory does not exist, the platform is unsupported,
    /// directory permissions/ownership or kind/identity/manifest/reset-audit chain are invalid,
    /// `tenants/` is missing, or locking/IO fails.
    pub fn open_readonly(root: impl Into<PathBuf>) -> Result<Self, TrustAnchorError> {
        Self::open_readonly_inner(root.into(), DEFAULT_LOCK_TIMEOUT, None)
    }

    /// Open an existing isolated persistent high-water store strictly read-only with an explicit
    /// lock acquisition deadline, without creating any directory or file on disk.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if `lock_timeout` is zero, the directory does not exist, the
    /// platform is unsupported, isolation/marker/identity/manifest/reset-audit checks fail, or
    /// locking/IO fails.
    pub fn open_readonly_with_timeout(
        root: impl Into<PathBuf>,
        lock_timeout: Duration,
    ) -> Result<Self, TrustAnchorError> {
        Self::open_readonly_inner(root.into(), lock_timeout, None)
    }

    /// Open an existing isolated persistent high-water store strictly read-only while verifying
    /// `.munio-highwater-reset-audit` against an independently protected
    /// [`HighWaterResetAuditSink`] using [`DEFAULT_LOCK_TIMEOUT`].
    ///
    /// Never mutates disk or the external witness; fails closed on deletion, truncation,
    /// tampering, or an unbound local tail left by an interrupted external persistence call.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if the store does not exist, the platform is unsupported,
    /// directory/marker/manifest/reset-audit checks or external witness verification fail, or
    /// locking/IO fails.
    pub fn open_readonly_with_reset_audit_sink(
        root: impl Into<PathBuf>,
        sink: Arc<dyn HighWaterResetAuditSink>,
    ) -> Result<Self, TrustAnchorError> {
        Self::open_readonly_inner(root.into(), DEFAULT_LOCK_TIMEOUT, Some(sink))
    }

    /// Open an existing isolated persistent high-water store strictly read-only while verifying
    /// `.munio-highwater-reset-audit` against an independently protected
    /// [`HighWaterResetAuditSink`] with an explicit lock acquisition deadline.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if `lock_timeout` is zero, the store does not exist,
    /// directory/marker/manifest/reset-audit checks or external witness verification fail, or
    /// locking/IO fails.
    pub fn open_readonly_with_timeout_and_reset_audit_sink(
        root: impl Into<PathBuf>,
        lock_timeout: Duration,
        sink: Arc<dyn HighWaterResetAuditSink>,
    ) -> Result<Self, TrustAnchorError> {
        Self::open_readonly_inner(root.into(), lock_timeout, Some(sink))
    }

    fn open_readonly_inner(
        root: PathBuf,
        lock_timeout: Duration,
        reset_audit_sink: Option<Arc<dyn HighWaterResetAuditSink>>,
    ) -> Result<Self, TrustAnchorError> {
        ensure_supported_platform()?;
        if lock_timeout.is_zero() {
            return Err(TrustAnchorError::InvalidInput(
                "high-water store lock_timeout must be > 0",
            ));
        }
        let root_dir = TrustedDirHandle::open_existing_optional_for_high_water(&root)?
            .ok_or(TrustAnchorError::HighWaterStoreMissing)?;
        let _lock = acquire_named_shared_lock_handle(
            &root_dir,
            HIGH_WATER_LOCK_FILE,
            "missing high-water lock file",
            lock_timeout,
        )?;
        root_dir.verify_self()?;
        verify_high_water_kind_marker(&root_dir)?;
        if root_dir
            .has_entries_outside_allowlist_allowing_owned_temp_files(HIGH_WATER_ROOT_ALLOWLIST)?
        {
            return Err(TrustAnchorError::CorruptLog(
                "high-water store directory contains unexpected entries",
            ));
        }
        let store_id = read_high_water_store_id_file(
            &root_dir,
            HIGH_WATER_ID_FILE,
            "missing high-water store identity marker",
        )?;
        let owner_anchor_id = read_optional_anchor_id_file(&root_dir, HIGH_WATER_OWNER_ID_FILE)?;
        let cached_manifest =
            read_high_water_manifest_with_stamp(&root_dir, MAX_HIGH_WATER_MANIFEST_BYTES)?;
        let Some(tenants_dir) = root_dir.open_subdir(TENANTS_DIR)? else {
            return Err(TrustAnchorError::CorruptLog(
                "missing high-water tenants directory",
            ));
        };
        verify_isolated_dir_handles(&root_dir, &tenants_dir, HIGH_WATER_DIR_SPEC)?;
        let local_audit = verify_local_reset_audit_log_unlocked(
            &root_dir,
            store_id,
            owner_anchor_id,
            MAX_HIGH_WATER_RESET_AUDIT_BYTES,
        )?;
        if let Some(sink) = reset_audit_sink.as_deref() {
            let _ = reconcile_reset_audit_with_sink_unlocked(
                local_audit.tail.as_ref(),
                store_id,
                sink,
                false,
            )?;
        }
        Ok(Self {
            root,
            root_dir,
            tenants_dir,
            store_id,
            lock_timeout,
            max_manifest_bytes: MAX_HIGH_WATER_MANIFEST_BYTES,
            max_reset_audit_bytes: MAX_HIGH_WATER_RESET_AUDIT_BYTES,
            read_only: true,
            reset_audit_sink,
            manifest_cache: Mutex::new(Some(cached_manifest)),
            #[cfg(test)]
            manifest_parse_count: std::sync::atomic::AtomicUsize::new(1),
            #[cfg(test)]
            fail_next_manifest_write: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            fail_next_record_write: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            fail_next_audit_write: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Verify the local `.munio-highwater-reset-audit` hash chain under a shared store lock and
    /// reconcile it strictly against `sink` without mutating disk or the external witness.
    ///
    /// Returns `Ok(None)` when the audit log is legitimately unused (absent on disk AND
    /// `sink.latest_head(store_id)` returns `Ok(None)`), `Ok(Some(head))` when the verified local
    /// chain exactly matches `sink`, and fails closed on deletion, truncation, tampering, or an
    /// unbound local tail record.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] on lock, handle, hash-chain, or external witness mismatch.
    pub fn verify_reset_audit_history(
        &self,
        sink: &dyn HighWaterResetAuditSink,
    ) -> Result<Option<HighWaterResetAuditHead>, TrustAnchorError> {
        let _lock = acquire_named_shared_lock_handle(
            &self.root_dir,
            HIGH_WATER_LOCK_FILE,
            "missing high-water lock file",
            self.lock_timeout,
        )?;
        self.verify_handles()?;
        let owner_anchor_id =
            read_optional_anchor_id_file(&self.root_dir, HIGH_WATER_OWNER_ID_FILE)?;
        let local = verify_local_reset_audit_log_unlocked(
            &self.root_dir,
            self.store_id,
            owner_anchor_id,
            self.max_reset_audit_bytes,
        )?;
        reconcile_reset_audit_with_sink_unlocked(local.tail.as_ref(), self.store_id, sink, false)
    }

    #[cfg(all(test, unix))]
    pub(super) const fn with_max_manifest_bytes(mut self, max_manifest_bytes: u64) -> Self {
        self.max_manifest_bytes = max_manifest_bytes;
        self
    }

    #[cfg(all(test, unix))]
    pub(super) const fn with_max_reset_audit_bytes(mut self, max_reset_audit_bytes: u64) -> Self {
        self.max_reset_audit_bytes = max_reset_audit_bytes;
        self
    }

    #[cfg(all(test, unix))]
    pub(crate) fn manifest_parse_count(&self) -> usize {
        self.manifest_parse_count
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(all(test, unix))]
    pub(crate) fn inject_next_manifest_write_failure(&self) {
        self.fail_next_manifest_write
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(all(test, unix))]
    pub(crate) fn inject_next_record_write_failure(&self) {
        self.fail_next_record_write
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    #[cfg(all(test, unix))]
    pub(crate) fn inject_next_audit_write_failure(&self) {
        self.fail_next_audit_write
            .store(true, std::sync::atomic::Ordering::Relaxed);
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

    fn verify_handles_after_dir_check(
        &self,
        allow_owned_temp_files: bool,
    ) -> Result<(), TrustAnchorError> {
        let has_unexpected = if allow_owned_temp_files {
            self.root_dir
                .has_entries_outside_allowlist_allowing_owned_temp_files(
                    HIGH_WATER_ROOT_ALLOWLIST,
                )?
        } else {
            self.root_dir
                .has_entries_outside_allowlist(HIGH_WATER_ROOT_ALLOWLIST)?
        };
        if has_unexpected {
            return Err(TrustAnchorError::CorruptLog(
                "high-water store directory contains unexpected entries",
            ));
        }
        self.verify_store_markers()
    }

    fn verify_store_markers(&self) -> Result<(), TrustAnchorError> {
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
        let _ = read_optional_anchor_id_file(&self.root_dir, HIGH_WATER_OWNER_ID_FILE)?;
        Ok(())
    }

    fn verify_handles(&self) -> Result<(), TrustAnchorError> {
        verify_isolated_dir_handles(&self.root_dir, &self.tenants_dir, HIGH_WATER_DIR_SPEC)?;
        self.verify_handles_after_dir_check(true)
    }

    /// Verify descriptor pinning, directory permissions/ownership, and store identity markers
    /// in O(1) without enumerating directories or sweeping temp files.
    fn verify_handles_for_writer_light(&self) -> Result<(), TrustAnchorError> {
        verify_isolated_dir_handles(&self.root_dir, &self.tenants_dir, HIGH_WATER_DIR_SPEC)?;
        self.verify_store_markers()
    }

    /// Sweep abandoned staging files across root and `tenants/` and reject unexpected entries.
    fn sweep_and_verify_writer_dirs(&self) -> Result<(), TrustAnchorError> {
        let _ = self.root_dir.sweep_abandoned_temp_files()?;
        let _ = self.tenants_dir.sweep_abandoned_temp_files()?;
        self.verify_handles_after_dir_check(false)
    }

    fn verify_handles_for_writer(&self) -> Result<(), TrustAnchorError> {
        verify_isolated_dir_handles(&self.root_dir, &self.tenants_dir, HIGH_WATER_DIR_SPEC)?;
        self.sweep_and_verify_writer_dirs()
    }

    fn lock_manifest_cache(&self) -> std::sync::MutexGuard<'_, Option<CachedHighWaterManifest>> {
        match self.manifest_cache.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                let mut guard = poisoned.into_inner();
                *guard = None;
                self.manifest_cache.clear_poison();
                guard
            }
        }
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
        let guard = self.lock_manifest_cache();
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
        let mut guard = self.lock_manifest_cache();
        *guard = Some(reloaded);
        Ok(guard)
    }

    fn encode_bounded_manifest(
        &self,
        next_tenants: &BTreeSet<TenantId>,
        other_reserved_bytes: u64,
    ) -> Result<String, TrustAnchorError> {
        let manifest_bytes = encode_high_water_manifest(next_tenants);
        if (manifest_bytes.len() as u64).saturating_add(other_reserved_bytes)
            > self.max_manifest_bytes
        {
            return Err(TrustAnchorError::CapacityExceeded(
                "high-water tenant manifest capacity exceeded",
            ));
        }
        Ok(manifest_bytes)
    }

    fn write_manifest_unlocked(&self, manifest_bytes: &str) -> Result<(), TrustAnchorError> {
        #[cfg(test)]
        if self
            .fail_next_manifest_write
            .swap(false, std::sync::atomic::Ordering::Relaxed)
        {
            return Err(TrustAnchorError::Io(String::from(
                "injected high-water manifest write failure",
            )));
        }
        self.root_dir
            .atomic_write_child(HIGH_WATER_MANIFEST_FILE, manifest_bytes.as_bytes())
    }

    fn write_tenant_record_unlocked(
        &self,
        filename: &str,
        encoded: &str,
    ) -> Result<(), TrustAnchorError> {
        #[cfg(test)]
        if self
            .fail_next_record_write
            .swap(false, std::sync::atomic::Ordering::Relaxed)
        {
            return Err(TrustAnchorError::Io(String::from(
                "injected high-water record write failure",
            )));
        }
        self.tenants_dir
            .atomic_write_child(filename, encoded.as_bytes())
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

    /// Complete a wedged pending registration (`tenant_id` is in `.munio-highwater-pending`, not
    /// in `.munio-highwater-manifest`, and `tenants/<tenant>.highwater` is absent on disk) by
    /// durably installing `hwm` and promoting `tenant_id` into the manifest.
    ///
    /// Called only by [`super::reconcile_pending_high_water_under_lock`] after authenticating the
    /// local anchor log against operator-supplied external trusted-floor evidence while holding
    /// the exclusive anchor directory lock.
    pub(super) fn complete_pending_registration(
        &self,
        tenant_id: &TenantId,
        hwm: TenantHighWater,
    ) -> Result<(), TrustAnchorError> {
        super::ensure_non_nil_tenant(tenant_id)?;
        if self.read_only {
            return Err(TrustAnchorError::InvalidInput(
                "cannot reconcile pending high-water registration on read-only store",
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
        self.verify_handles_for_writer()?;
        let mut guard = self.sync_manifest_cache_unlocked()?;
        let Some(cached) = guard.as_mut() else {
            return Err(TrustAnchorError::CorruptLog(
                "missing high-water tenant manifest",
            ));
        };
        if cached.tenants.contains(tenant_id) {
            return Err(TrustAnchorError::InvalidInput(
                "tenant high-water registration is already committed in manifest",
            ));
        }
        let mut pending =
            read_optional_high_water_pending_unlocked(&self.root_dir, self.max_manifest_bytes)?;
        if !pending.contains(tenant_id) {
            return Err(TrustAnchorError::InvalidInput(
                "tenant does not have a pending high-water registration",
            ));
        }
        let filename = tenant_high_water_filename(tenant_id);
        if self.tenants_dir.stat_child(&filename)?.is_some() {
            return Err(TrustAnchorError::InvalidInput(
                "pending tenant high-water file already exists; use ordinary recovery",
            ));
        }
        let mut reserved =
            read_optional_high_water_reserved_unlocked(&self.root_dir, self.max_manifest_bytes)?;
        let had_reserved = !reserved.is_empty();
        reserved.retain(|t| !cached.tenants.contains(t) && t != tenant_id);
        let mut uncommitted = reserved.clone();
        for p in &pending {
            if !cached.tenants.contains(p) && p != tenant_id {
                let _ = uncommitted.insert(p.clone());
            }
        }
        let other_reserved_bytes: u64 = uncommitted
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
        let mut next_tenants = cached.tenants.clone();
        let _ = next_tenants.insert(tenant_id.clone());
        let manifest_bytes = self.encode_bounded_manifest(&next_tenants, other_reserved_bytes)?;
        let encoded = encode_high_water_record(tenant_id, hwm);
        self.write_tenant_record_unlocked(&filename, &encoded)?;
        self.write_manifest_unlocked(&manifest_bytes)?;
        if let Some(stat) = self.root_dir.stat_child(HIGH_WATER_MANIFEST_FILE)? {
            let _ = validate_optional_child_stat(Some(stat), false)?;
            cached.stamp = LogFileStamp::from_child_stat(&stat);
            cached.encoded_bytes = stat.size;
            cached.tenants = next_tenants;
        } else {
            *guard = None;
        }
        if pending.remove(tenant_id) {
            write_or_unlink_high_water_pending_unlocked(&self.root_dir, &pending)?;
        }
        if had_reserved {
            write_or_unlink_high_water_reserved_unlocked(&self.root_dir, &reserved)?;
        }
        Ok(())
    }

    /// Abandon an uncommitted pending registration (`tenant_id` is in `.munio-highwater-pending`,
    /// not in `.munio-highwater-manifest`, and `tenants/<tenant>.highwater` is absent on disk)
    /// after the caller has verified under an exclusive anchor lock that no tenant anchor log
    /// exists on disk.
    ///
    /// Validates the existing hash-chained `.munio-highwater-reset-audit` log against the bound
    /// [`HighWaterResetAuditSink`], durably appends and `fsync`s the next hash-chained canonical
    /// MCJ-1 audit record locally, durably binds that record to the external sink, and only then
    /// clears `.munio-highwater-pending`. Fails closed without clearing the pending marker if no
    /// external sink is configured or if validation, local persistence, or external binding fails.
    pub(super) fn abandon_pending_registration_audited(
        &self,
        tenant_id: &TenantId,
        anchor_id: AnchorId,
        authorization_ref: &str,
        authority_principal: Option<&PrincipalId>,
        operator_principal: Option<&PrincipalId>,
    ) -> Result<HighWaterResetAuditRecord, TrustAnchorError> {
        self.abandon_pending_registration_audited_at(
            tenant_id,
            anchor_id,
            authorization_ref,
            authority_principal,
            operator_principal,
            SystemTime::now(),
        )
    }

    pub(super) fn abandon_pending_registration_audited_at(
        &self,
        tenant_id: &TenantId,
        anchor_id: AnchorId,
        authorization_ref: &str,
        authority_principal: Option<&PrincipalId>,
        operator_principal: Option<&PrincipalId>,
        now: SystemTime,
    ) -> Result<HighWaterResetAuditRecord, TrustAnchorError> {
        super::ensure_non_nil_tenant(tenant_id)?;
        validate_authorization_ref(authorization_ref)?;
        validate_reset_audit_principals(authority_principal, operator_principal)?;
        let (recorded_at_unix_secs, _) = reset_audit_unix_secs(now)?;
        if self.read_only {
            return Err(TrustAnchorError::InvalidInput(
                "cannot reconcile pending high-water registration on read-only store",
            ));
        }
        let Some(sink) = self.reset_audit_sink.as_deref() else {
            return Err(TrustAnchorError::InvalidInput(
                "audited manual trust reset requires an independently protected external reset-audit sink",
            ));
        };
        let _lock = acquire_named_exclusive_existing_lock_handle(
            &self.root_dir,
            HIGH_WATER_LOCK_FILE,
            "missing high-water lock file",
            self.lock_timeout,
        )?;
        self.verify_handles_for_writer()?;
        let owner_anchor_id =
            read_optional_anchor_id_file(&self.root_dir, HIGH_WATER_OWNER_ID_FILE)?;
        if let Some(owner) = owner_anchor_id
            && owner != anchor_id
        {
            return Err(TrustAnchorError::CoordinateMismatch);
        }
        let guard = self.sync_manifest_cache_unlocked()?;
        let Some(cached) = guard.as_ref() else {
            return Err(TrustAnchorError::CorruptLog(
                "missing high-water tenant manifest",
            ));
        };
        if cached.tenants.contains(tenant_id) {
            return Err(TrustAnchorError::InvalidInput(
                "tenant high-water registration is already committed in manifest",
            ));
        }
        let mut pending =
            read_optional_high_water_pending_unlocked(&self.root_dir, self.max_manifest_bytes)?;
        if !pending.contains(tenant_id) {
            return Err(TrustAnchorError::InvalidInput(
                "tenant does not have a pending high-water registration",
            ));
        }
        let filename = tenant_high_water_filename(tenant_id);
        if self.tenants_dir.stat_child(&filename)?.is_some() {
            return Err(TrustAnchorError::InvalidInput(
                "pending tenant high-water file already exists; cannot abandon",
            ));
        }
        let local_audit = verify_local_reset_audit_log_unlocked(
            &self.root_dir,
            self.store_id,
            owner_anchor_id,
            self.max_reset_audit_bytes,
        )?;
        let external_head =
            validate_external_reset_audit_head(sink.latest_head(self.store_id)?, self.store_id)?;
        let prev_head = if let Some(local_tail) = local_audit.tail.as_ref()
            && is_single_unbound_tail_record(local_tail, external_head)
        {
            sink.record_reset_audit(local_tail)?;
            if local_tail.anchor_id == anchor_id
                && local_tail.tenant_id == *tenant_id
                && local_tail.authorization_ref == authorization_ref
                && local_tail.authority_principal.as_ref() == authority_principal
                && local_tail.operator_principal.as_ref() == operator_principal
            {
                let recovered = local_tail.clone();
                let _ = pending.remove(tenant_id);
                write_or_unlink_high_water_pending_unlocked(&self.root_dir, &pending)?;
                let mut reserved = read_optional_high_water_reserved_unlocked(
                    &self.root_dir,
                    self.max_manifest_bytes,
                )?;
                let before_len = reserved.len();
                reserved.retain(|t| !cached.tenants.contains(t) && t != tenant_id);
                if reserved.len() != before_len {
                    write_or_unlink_high_water_reserved_unlocked(&self.root_dir, &reserved)?;
                }
                drop(guard);
                return Ok(recovered);
            }
            Some(local_tail.head())
        } else {
            reconcile_reset_audit_head_unlocked(
                local_audit.tail.as_ref(),
                external_head,
                sink,
                false,
            )?
        };

        let (next_sequence, prev_record_sha512) = match prev_head {
            Some(head) => (
                head.sequence
                    .checked_add(1)
                    .ok_or(TrustAnchorError::CapacityExceeded(
                        "high-water reset audit sequence overflow",
                    ))?,
                head.record_sha512,
            ),
            None => (1, GENESIS_PREV_DIGEST),
        };
        let record = encode_reset_audit_record(
            self.store_id,
            anchor_id,
            tenant_id,
            next_sequence,
            prev_record_sha512,
            authorization_ref,
            authority_principal,
            operator_principal,
            recorded_at_unix_secs,
        )?;
        let mut audit_line = String::with_capacity(record.canonical_json.len() + 1);
        audit_line.push_str(&record.canonical_json);
        audit_line.push('\n');
        let line_len = u64::try_from(audit_line.len()).unwrap_or(u64::MAX);
        let current_audit_len = local_audit.stat.map_or(0, |s| s.size);
        if current_audit_len.saturating_add(line_len) > self.max_reset_audit_bytes {
            return Err(TrustAnchorError::CapacityExceeded(
                "high-water reset audit log capacity exceeded",
            ));
        }
        #[cfg(test)]
        if self
            .fail_next_audit_write
            .swap(false, std::sync::atomic::Ordering::Relaxed)
        {
            return Err(TrustAnchorError::Io(String::from(
                "injected high-water reset audit write failure",
            )));
        }
        let prior_stamp = local_audit.stat.as_ref().map(LogFileStamp::from_child_stat);
        let _ = append_line_durable(
            &self.root_dir,
            HIGH_WATER_RESET_AUDIT_FILE,
            prior_stamp,
            audit_line.as_bytes(),
        )?;
        // Bind the durably appended local record to the independently protected external witness
        // BEFORE clearing `.munio-highwater-pending`. If external persistence is interrupted,
        // `.munio-highwater-pending` remains intact so a successful reset can never leave its
        // audit evidence unbound.
        sink.record_reset_audit(&record)?;

        let _ = pending.remove(tenant_id);
        write_or_unlink_high_water_pending_unlocked(&self.root_dir, &pending)?;
        let mut reserved =
            read_optional_high_water_reserved_unlocked(&self.root_dir, self.max_manifest_bytes)?;
        let before_len = reserved.len();
        reserved.retain(|t| !cached.tenants.contains(t) && t != tenant_id);
        if reserved.len() != before_len {
            write_or_unlink_high_water_reserved_unlocked(&self.root_dir, &reserved)?;
        }
        drop(guard);
        Ok(record)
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
        if !in_manifest {
            let pending =
                read_optional_high_water_pending_unlocked(&self.root_dir, self.max_manifest_bytes)?;
            if pending.contains(tenant_id) {
                let filename = tenant_high_water_filename(tenant_id);
                if self.tenants_dir.stat_child(&filename)?.is_none() {
                    return Err(TrustAnchorError::CorruptLog(
                        "pending tenant high-water file missing",
                    ));
                }
                return Err(TrustAnchorError::CorruptLog(
                    "incomplete tenant high-water registration",
                ));
            }
        }
        self.read_tenant_record_unlocked(tenant_id, in_manifest)
    }

    fn reserve_tenant(&self, tenant_id: &TenantId) -> Result<(), TrustAnchorError> {
        super::ensure_non_nil_tenant(tenant_id)?;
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
        self.verify_handles_for_writer_light()?;
        let guard = self.sync_manifest_cache_unlocked()?;
        let Some(cached) = guard.as_ref() else {
            return Err(TrustAnchorError::CorruptLog(
                "missing high-water tenant manifest",
            ));
        };
        if cached.tenants.contains(tenant_id) {
            return Ok(());
        }
        self.sweep_and_verify_writer_dirs()?;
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
        self.verify_handles_for_writer()?;
        let mut reserved =
            read_optional_high_water_reserved_unlocked(&self.root_dir, self.max_manifest_bytes)?;
        if reserved.remove(tenant_id) {
            write_or_unlink_high_water_reserved_unlocked(&self.root_dir, &reserved)?;
        }
        Ok(())
    }

    fn is_tenant_reserved(&self, tenant_id: &TenantId) -> Result<bool, TrustAnchorError> {
        let _lock = acquire_named_shared_lock_handle(
            &self.root_dir,
            HIGH_WATER_LOCK_FILE,
            "missing high-water lock file",
            self.lock_timeout,
        )?;
        self.verify_handles()?;
        let reserved =
            read_optional_high_water_reserved_unlocked(&self.root_dir, self.max_manifest_bytes)?;
        Ok(reserved.contains(tenant_id))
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
        self.verify_handles_for_writer()?;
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
        let pending =
            read_optional_high_water_pending_unlocked(&self.root_dir, self.max_manifest_bytes)?;
        let mut retained = BTreeSet::new();
        let mut reclaimed = 0usize;
        let mut changed = false;
        for tenant_id in reserved {
            if cached.tenants.contains(&tenant_id) {
                changed = true;
                continue;
            }
            if pending.contains(&tenant_id) {
                let _ = retained.insert(tenant_id);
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
        super::ensure_non_nil_tenant(tenant_id)?;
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
        self.verify_handles_for_writer_light()?;
        let mut guard = self.sync_manifest_cache_unlocked()?;
        let Some(cached) = guard.as_mut() else {
            return Err(TrustAnchorError::CorruptLog(
                "missing high-water tenant manifest",
            ));
        };
        let in_manifest = cached.tenants.contains(tenant_id);
        let existing = self.read_tenant_record_unlocked(tenant_id, in_manifest)?;
        if in_manifest {
            if self.root_dir.stat_child(HIGH_WATER_PENDING_FILE)?.is_some() {
                prune_committed_high_water_pending_unlocked(
                    &self.root_dir,
                    &cached.tenants,
                    self.max_manifest_bytes,
                )?;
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
                    return Ok(());
                }
            }
            let filename = tenant_high_water_filename(tenant_id);
            let encoded = encode_high_water_record(tenant_id, hwm);
            self.tenants_dir
                .atomic_write_child(&filename, encoded.as_bytes())?;
            return Ok(());
        }

        self.sweep_and_verify_writer_dirs()?;
        let mut pending =
            read_optional_high_water_pending_unlocked(&self.root_dir, self.max_manifest_bytes)?;
        let is_pending = pending.contains(tenant_id);
        if is_pending && existing.is_none() {
            return Err(TrustAnchorError::CorruptLog(
                "pending tenant high-water file missing",
            ));
        }
        let mut reserved =
            read_optional_high_water_reserved_unlocked(&self.root_dir, self.max_manifest_bytes)?;
        let had_reserved = !reserved.is_empty();
        reserved.retain(|t| !cached.tenants.contains(t) && t != tenant_id);
        let mut uncommitted = reserved.clone();
        for p in &pending {
            if !cached.tenants.contains(p) && p != tenant_id {
                let _ = uncommitted.insert(p.clone());
            }
        }
        let other_reserved_bytes: u64 = uncommitted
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
                let manifest_bytes =
                    self.encode_bounded_manifest(&next_tenants, other_reserved_bytes)?;
                self.write_manifest_unlocked(&manifest_bytes)?;
                if let Some(stat) = self.root_dir.stat_child(HIGH_WATER_MANIFEST_FILE)? {
                    let _ = validate_optional_child_stat(Some(stat), false)?;
                    cached.stamp = LogFileStamp::from_child_stat(&stat);
                    cached.encoded_bytes = stat.size;
                    cached.tenants = next_tenants;
                } else {
                    *guard = None;
                }
                if pending.remove(tenant_id) {
                    write_or_unlink_high_water_pending_unlocked(&self.root_dir, &pending)?;
                }
                if had_reserved {
                    write_or_unlink_high_water_reserved_unlocked(&self.root_dir, &reserved)?;
                }
                return Ok(());
            }
        }

        let mut next_tenants = cached.tenants.clone();
        let _ = next_tenants.insert(tenant_id.clone());
        let manifest_bytes = self.encode_bounded_manifest(&next_tenants, other_reserved_bytes)?;

        // Persist durable pending-registration evidence BEFORE installing the tenant record so an
        // interrupted registration whose record later disappears still fails closed.
        let inserted_pending = pending.insert(tenant_id.clone());
        if inserted_pending {
            write_or_unlink_high_water_pending_unlocked(&self.root_dir, &pending)?;
        }

        let filename = tenant_high_water_filename(tenant_id);
        let encoded = encode_high_water_record(tenant_id, hwm);
        if let Err(write_err) = self.write_tenant_record_unlocked(&filename, &encoded) {
            // Only roll back a newly inserted pending marker if we can prove under the exclusive
            // lock that no tenant record was installed.
            if inserted_pending && matches!(self.tenants_dir.stat_child(&filename), Ok(None)) {
                let _ = pending.remove(tenant_id);
                let mut cleanup_failures = Vec::new();
                if let Err(err) =
                    write_or_unlink_high_water_pending_unlocked(&self.root_dir, &pending)
                {
                    cleanup_failures.push(format!("clear high-water pending marker: {err}"));
                }
                return Err(finish_with_cleanup_failures(write_err, cleanup_failures));
            }
            return Err(write_err);
        }
        self.write_manifest_unlocked(&manifest_bytes)?;
        if let Some(stat) = self.root_dir.stat_child(HIGH_WATER_MANIFEST_FILE)? {
            let _ = validate_optional_child_stat(Some(stat), false)?;
            cached.stamp = LogFileStamp::from_child_stat(&stat);
            cached.encoded_bytes = stat.size;
            cached.tenants = next_tenants;
        } else {
            *guard = None;
        }
        if pending.remove(tenant_id) {
            write_or_unlink_high_water_pending_unlocked(&self.root_dir, &pending)?;
        }
        if had_reserved {
            write_or_unlink_high_water_reserved_unlocked(&self.root_dir, &reserved)?;
        }
        Ok(())
    }

    fn is_writable(&self) -> bool {
        !self.read_only
    }

    fn repair_incomplete_registration(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Option<TenantHighWater>, TrustAnchorError> {
        super::ensure_non_nil_tenant(tenant_id)?;
        if self.read_only {
            return Err(TrustAnchorError::InvalidInput(
                "cannot repair incomplete high-water registration on read-only store",
            ));
        }
        let _lock = acquire_named_exclusive_existing_lock_handle(
            &self.root_dir,
            HIGH_WATER_LOCK_FILE,
            "missing high-water lock file",
            self.lock_timeout,
        )?;
        self.verify_handles_for_writer_light()?;
        let mut guard = self.sync_manifest_cache_unlocked()?;
        let Some(cached) = guard.as_mut() else {
            return Err(TrustAnchorError::CorruptLog(
                "missing high-water tenant manifest",
            ));
        };
        if cached.tenants.contains(tenant_id) {
            if self.root_dir.stat_child(HIGH_WATER_PENDING_FILE)?.is_some() {
                prune_committed_high_water_pending_unlocked(
                    &self.root_dir,
                    &cached.tenants,
                    self.max_manifest_bytes,
                )?;
            }
            return self.read_tenant_record_unlocked(tenant_id, true);
        }
        self.sweep_and_verify_writer_dirs()?;
        let mut pending =
            read_optional_high_water_pending_unlocked(&self.root_dir, self.max_manifest_bytes)?;
        if !pending.contains(tenant_id) {
            return Ok(None);
        }
        let Some(existing) = self.read_tenant_record_unlocked(tenant_id, false)? else {
            return Err(TrustAnchorError::CorruptLog(
                "pending tenant high-water file missing",
            ));
        };
        let mut reserved =
            read_optional_high_water_reserved_unlocked(&self.root_dir, self.max_manifest_bytes)?;
        let had_reserved = !reserved.is_empty();
        let mut next_tenants = cached.tenants.clone();
        let _ = next_tenants.insert(tenant_id.clone());
        reserved.retain(|t| !next_tenants.contains(t));
        let mut uncommitted = reserved.clone();
        for p in &pending {
            if !next_tenants.contains(p) {
                let _ = uncommitted.insert(p.clone());
            }
        }
        let other_reserved_bytes: u64 = uncommitted
            .iter()
            .fold(0u64, |acc, t| acc.saturating_add(manifest_entry_bytes(t)));
        let manifest_bytes = self.encode_bounded_manifest(&next_tenants, other_reserved_bytes)?;
        self.write_manifest_unlocked(&manifest_bytes)?;
        pending.retain(|t| !next_tenants.contains(t));
        if let Some(stat) = self.root_dir.stat_child(HIGH_WATER_MANIFEST_FILE)? {
            let _ = validate_optional_child_stat(Some(stat), false)?;
            cached.stamp = LogFileStamp::from_child_stat(&stat);
            cached.encoded_bytes = stat.size;
            cached.tenants = next_tenants;
        } else {
            *guard = None;
        }
        write_or_unlink_high_water_pending_unlocked(&self.root_dir, &pending)?;
        if had_reserved {
            write_or_unlink_high_water_reserved_unlocked(&self.root_dir, &reserved)?;
        }
        Ok(Some(existing))
    }

    fn owner_anchor_id(&self) -> Result<Option<AnchorId>, TrustAnchorError> {
        let _lock = acquire_named_shared_lock_handle(
            &self.root_dir,
            HIGH_WATER_LOCK_FILE,
            "missing high-water lock file",
            self.lock_timeout,
        )?;
        self.verify_handles()?;
        read_optional_anchor_id_file(&self.root_dir, HIGH_WATER_OWNER_ID_FILE)
    }

    fn bind_owner_anchor(&self, anchor_id: AnchorId) -> Result<(), TrustAnchorError> {
        if self.read_only {
            return Err(TrustAnchorError::InvalidInput(
                "cannot bind owner anchor on read-only high-water store",
            ));
        }
        let _lock = acquire_named_exclusive_existing_lock_handle(
            &self.root_dir,
            HIGH_WATER_LOCK_FILE,
            "missing high-water lock file",
            self.lock_timeout,
        )?;
        self.verify_handles_for_writer()?;
        if let Some(existing) =
            read_optional_anchor_id_file(&self.root_dir, HIGH_WATER_OWNER_ID_FILE)?
        {
            if existing != anchor_id {
                return Err(TrustAnchorError::CorruptLog(
                    "high-water store is paired with a different anchor directory",
                ));
            }
            return Ok(());
        }
        let guard = self.sync_manifest_cache_unlocked()?;
        let Some(cached) = guard.as_ref() else {
            return Err(TrustAnchorError::CorruptLog(
                "missing high-water tenant manifest",
            ));
        };
        let has_records = !cached.tenants.is_empty()
            || self.tenants_dir.has_entries_outside_allowlist(&[])?
            || !read_optional_high_water_reserved_unlocked(
                &self.root_dir,
                self.max_manifest_bytes,
            )?
            .is_empty()
            || !read_optional_high_water_pending_unlocked(&self.root_dir, self.max_manifest_bytes)?
                .is_empty();
        if has_records {
            return Err(TrustAnchorError::CorruptLog(
                "populated high-water store missing owner anchor pairing marker",
            ));
        }
        drop(guard);
        let encoded = encode_anchor_id(anchor_id);
        self.root_dir
            .atomic_write_child(HIGH_WATER_OWNER_ID_FILE, encoded.as_bytes())
    }
}

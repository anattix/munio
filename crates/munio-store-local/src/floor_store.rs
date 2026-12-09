//! Crash-recoverable, write-ahead-logged local monotonic trust-floor store.
//!
//! Enforces `munio_kernel::trust::evaluate_trust_floor` and
//! `munio_kernel::trust::commit_advance` before persisting any checkpoint. Every floor advance
//! requires a durably recorded pending intent (`pending.journal`) and verified anchor
//! acknowledgement (`AnchorAckState::AssertedVerified`), and commits through a durable
//! write-ahead log (`commit.wal`) under an OS-backed exclusive directory lock so crashes between
//! active-floor publication and `floors.journal` append recover idempotently on reopen.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::TenantId;
use munio_contracts::ports::{FloorCheckpoint, MonotonicFloorStore};
use munio_kernel::KernelError;
use munio_kernel::trust::{
    AdvanceOutcome, AnchorAckState, MAX_RECONCILABLE_FLOOR, MAX_RECONCILE_ADVANCE, PendingAdvance,
    commit_advance, evaluate_trust_floor,
};

use crate::LocalStoreError;
#[cfg(unix)]
use crate::staging::FileStamp;
#[cfg(test)]
use crate::staging::atomic_write_raw_unchecked;
use crate::staging::{
    ChunkedPrefixDigest, DirIdentity, ExclusiveDirLock, FLOOR_STORE_KIND, MAX_STAGED_FILE_BYTES,
    SharedDirLock, append_line_and_sync_in_verified_dir, atomic_write_in_verified_dir,
    atomic_write_raw_in_verified_dir, check_plain_regular_file, ensure_confined_subdir_durable,
    find_ascii_byte, hash_file_prefix, is_munio_orphan_temp_name, list_generation_files,
    lock_existing_store_exclusive, lock_existing_store_shared, max_generation_number,
    open_and_initialize_store_root, open_regular_file_read, parse_canonical_u64,
    preflight_append_target, prepare_existing_store_for_repair,
    quarantine_corrupt_wal_bytes_in_verified_dir, quarantine_torn_tail_bytes_in_verified_dir,
    quarantine_unrelated_floor_bytes_in_verified_dir, read_bounded_from_file,
    read_regular_file_bounded, read_regular_utf8_bounded, read_regular_utf8_in_verified_dir,
    reclaim_orphan_temp_files_verified, split_lf_lines, sync_dir_identity,
    validate_lf_framing_bytes, verify_existing_plain_dir_with_identity,
    verify_optional_plain_subdir, write_next_generation_file_with_floor_in_verified_dir,
};

/// Default maximum number of concurrent distinct pending advance sequences permitted per tenant
/// in `pending.journal`.
///
/// Paired with the bounded admitted-tenant population (`max_tenants`, automatically derived or
/// set explicitly via [`LocalFloorStore::open_with_tenant_limits`]), each admitted tenant receives
/// a dedicated reserved byte budget in `pending.journal` calculated from
/// [`MAX_PENDING_RECORD_BYTES`] (`240` bytes/record).
pub const DEFAULT_MAX_PENDING_INTENTS_PER_TENANT: usize = 64;

/// Maximum encoded byte length of a single canonical pending advance intent line (`240` bytes):
/// `pending-v1|` (11) + 36-byte UUID `tenant_id` + `|` + 20-digit `trust_root_id` + `|` +
/// 20-digit `role_id` + `|` + 20-digit `sequence` + `|` + 128-char hex SHA-512 digest + `\n` (1).
pub const MAX_PENDING_RECORD_BYTES: u64 = 240;

/// Maximum encoded byte length of a single canonical floor checkpoint line (`190` bytes):
/// `v1|` (3) + 36-byte UUID `tenant_id` + `|` + 20-digit `epoch` + `|` + 128-char hex SHA-512
/// digest + `\n` (1).
pub const MAX_FLOOR_RECORD_BYTES: u64 = 190;

/// Maximum encoded byte length of a single canonical `commit.wal` line (`430` bytes):
/// `wal-v2|` (7) + 36-byte UUID `tenant_id` + `|` + 20-digit `trust_root_id` + `|` +
/// 20-digit `role_id` + `|` + 20-digit `sequence` + `|` + 128-char hex SHA-512 digest +
/// `|anchor|` (8) + 36-byte UUID `anchor.tenant_id` + `|` + 20-digit `anchor.epoch` + `|` +
/// 128-char hex SHA-512 digest + `\n` (1).
pub const MAX_COMMIT_WAL_RECORD_BYTES: u64 = 430;

/// Dedicated bounded I/O cap (`4 KiB`) for `commit.wal` writes and reads, independent of the
/// configured journal capacity bound (`max_bytes`) so tight tenant limits such as
/// `max_bytes == MAX_PENDING_RECORD_BYTES` (`240` bytes) can still commit and recover full
/// `wal-v2` transitions.
pub const MAX_COMMIT_WAL_BYTES: u64 = 4_096;

/// Default high-water utilization percentage (`80%`) of `floors.journal` capacity at which
/// [`LocalFloorStore::journal_status`] recommends proactive compaction via
/// [`LocalFloorStore::compact_if_needed`] or [`LocalFloorStore::compact_floor_journal`].
pub const DEFAULT_FLOOR_JOURNAL_HIGH_WATER_PERCENT: u64 = 80;

/// Default maximum number of retained `floors.journal.gen.<08u>` compaction archives.
///
/// Explicit [`LocalFloorStore::compact_floor_journal`] and [`LocalFloorStore::compact_if_needed`]
/// fail closed with [`LocalStoreError::CapacityExceeded`] when this retention limit is reached
/// until older archives are pruned via [`LocalFloorStore::prune_floor_generation_archives`].
/// Automatic multi-tenant safety-net compaction inside
/// [`LocalFloorStore::commit_anchored_advance`] rotates oldest archives automatically so a busy
/// tenant cannot stall sibling tenants at the retention cap. Override per handle via
/// [`LocalFloorStore::with_archive_limits`].
pub const DEFAULT_MAX_FLOOR_GENERATION_ARCHIVES: usize = 64;

/// Default maximum number of retained `pending.journal.gen.<08u>` withdrawal archives.
///
/// When [`LocalFloorStore::withdraw_pending_intent`] runs at or above this limit, it
/// automatically rotates (prunes) the oldest pending generation archive(s) under the exclusive
/// store lock before writing the new archive so pending cleanup and recovery remain bounded
/// without stalling. Override per handle via [`LocalFloorStore::with_archive_limits`].
pub const DEFAULT_MAX_PENDING_GENERATION_ARCHIVES: usize = 64;

/// Maximum admitted trust-floor epoch (`u64::MAX - 2`, matching
/// [`munio_kernel::trust::MAX_RECONCILABLE_FLOOR`]) so local anchored advances can never pin a
/// tenant at an un-reconcilable terminal ceiling.
pub const MAX_ADMITTED_FLOOR_EPOCH: u64 = MAX_RECONCILABLE_FLOOR;

/// Maximum single-step epoch jump (`1_000_000`, matching
/// [`munio_kernel::trust::MAX_RECONCILE_ADVANCE`]) permitted by [`LocalFloorStore::record_pending_intent`]
/// and [`LocalFloorStore::commit_anchored_advance`] above the tenant's current active floor
/// (`0` when no active floor exists yet).
pub const MAX_ANCHORED_EPOCH_ADVANCE: u64 = MAX_RECONCILE_ADVANCE;

/// Caller-asserted external trust-anchor checkpoint passed to
/// [`LocalFloorStore::commit_anchored_advance`].
///
/// # Validation Boundary
///
/// `AssertedAnchor` is a type-level boundary that distinguishes an externally verified
/// trust-anchor checkpoint from a raw [`FloorCheckpoint`]. Constructing an `AssertedAnchor`
/// validates **only** that `checkpoint.epoch` lies within `1..=MAX_ADMITTED_FLOOR_EPOCH`.
///
/// Cryptographic authenticity (signature and trust-root verification, quorum/threshold checks)
/// and freshness (fetching the current external anchor head rather than replaying a stale
/// acknowledgement) remain strictly the caller's responsibility before calling
/// [`Self::asserted_verified`].
///
/// # Examples
///
/// ```
/// use munio_contracts::digest::Sha512Digest;
/// use munio_contracts::ids::TenantId;
/// use munio_contracts::ports::FloorCheckpoint;
/// use munio_store_local::AssertedAnchor;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// // Obtain and cryptographically verify the checkpoint against the tenant's trusted anchor
/// // root before wrapping it; `AssertedAnchor::asserted_verified` checks only epoch bounds.
/// let externally_verified = FloorCheckpoint {
///     tenant_id: TenantId::parse("11111111-2222-3333-4444-555555555501")?,
///     epoch: 42,
///     state_digest: Sha512Digest::from_bytes([0x42; 64]),
/// };
/// let anchor = AssertedAnchor::asserted_verified(externally_verified)?;
/// assert_eq!(anchor.checkpoint().epoch, 42);
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertedAnchor(FloorCheckpoint);

impl AssertedAnchor {
    /// Wrap a caller-verified external trust-anchor checkpoint after validating its epoch bounds
    /// (`1..=MAX_ADMITTED_FLOOR_EPOCH`).
    ///
    /// This constructor performs **only** epoch-range validation; it does **not** perform
    /// cryptographic signature or freshness verification. Callers MUST invoke this constructor
    /// only after verifying the checkpoint's cryptographic authenticity and freshness against the
    /// tenant's trusted anchor root.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::InvalidInput`] if `checkpoint.epoch == 0` or
    /// `checkpoint.epoch > MAX_ADMITTED_FLOOR_EPOCH`.
    pub fn asserted_verified(checkpoint: FloorCheckpoint) -> Result<Self, LocalStoreError> {
        if checkpoint.epoch == 0 || checkpoint.epoch > MAX_ADMITTED_FLOOR_EPOCH {
            return Err(LocalStoreError::InvalidInput(
                "asserted anchor epoch must be in 1..=MAX_ADMITTED_FLOOR_EPOCH",
            ));
        }
        Ok(Self(checkpoint))
    }

    /// Borrow the underlying caller-asserted [`FloorCheckpoint`].
    #[must_use]
    pub fn checkpoint(&self) -> &FloorCheckpoint {
        &self.0
    }
}

const FLOOR_RECORD_VERSION: &str = "v1";
const PENDING_RECORD_VERSION: &str = "pending-v1";
const WAL_RECORD_VERSION: &str = "wal-v2";
const WAL_ANCHOR_NONE_TAG: &str = "none";
const WAL_ANCHOR_SOME_TAG: &str = "anchor";
const FLOORS_JOURNAL_FILE: &str = "floors.journal";
const PENDING_JOURNAL_FILE: &str = "pending.journal";
const FLOORS_GENERATIONS_META_FILE: &str = "floors.generations.meta";
const PENDING_GENERATIONS_META_FILE: &str = "pending.generations.meta";
const FLOOR_GENERATIONS_META_VERSION: &str = "gen-meta-v1";
const MAX_FLOOR_GENERATIONS_META_BYTES: u64 = 128;
const COMMIT_WAL_FILE: &str = "commit.wal";

fn validate_anchored_epoch_ceiling_and_step(
    current_epoch: u64,
    candidate_epoch: u64,
) -> Result<(), LocalStoreError> {
    if candidate_epoch > MAX_ADMITTED_FLOOR_EPOCH {
        return Err(LocalStoreError::InvalidInput(
            "candidate floor epoch exceeds MAX_ADMITTED_FLOOR_EPOCH",
        ));
    }
    if candidate_epoch > current_epoch.saturating_add(MAX_ANCHORED_EPOCH_ADVANCE) {
        return Err(LocalStoreError::InvalidInput(
            "candidate floor advance exceeds MAX_ANCHORED_EPOCH_ADVANCE",
        ));
    }
    Ok(())
}

fn encode_floor_generations_meta(highest_generation: u64) -> String {
    format!("{FLOOR_GENERATIONS_META_VERSION}|{highest_generation}\n")
}

fn decode_floor_generations_meta(raw: &str) -> Result<u64, LocalStoreError> {
    let lines = split_lf_lines(raw, "non-canonical generations metadata")?;
    let [line] = lines.as_slice() else {
        return Err(LocalStoreError::CorruptedRecord(
            "generations metadata must contain exactly one line",
        ));
    };
    let mut parts = line.split('|');
    let (Some(version), Some(gen_str), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(LocalStoreError::CorruptedRecord(
            "invalid generations metadata format",
        ));
    };
    if version != FLOOR_GENERATIONS_META_VERSION {
        return Err(LocalStoreError::CorruptedRecord(
            "invalid generations metadata version",
        ));
    }
    let highest_gen = parse_canonical_u64(gen_str, "invalid generations metadata count")?;
    if highest_gen == 0 {
        return Err(LocalStoreError::CorruptedRecord(
            "generations metadata count must be non-zero",
        ));
    }
    Ok(highest_gen)
}

fn read_floor_generations_meta(root: &Path, meta_file: &str) -> Result<u64, LocalStoreError> {
    let path = root.join(meta_file);
    let Some((file, _fmeta)) = open_regular_file_read(&path)? else {
        return Ok(0);
    };
    let bytes =
        read_bounded_from_file(file, MAX_FLOOR_GENERATIONS_META_BYTES).map_err(
            |err| match err {
                LocalStoreError::InvalidInput(_) => LocalStoreError::CorruptedRecord(
                    "generations metadata exceeds maximum permitted size",
                ),
                other => other,
            },
        )?;
    let text = String::from_utf8(bytes)
        .map_err(|_| LocalStoreError::CorruptedRecord("stored file is not valid utf-8"))?;
    decode_floor_generations_meta(&text)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CommitWalEntry {
    pending: PendingAdvance,
    anchor: Option<FloorCheckpoint>,
}

fn parse_checkpoint_fields(fields: &[&str]) -> Result<FloorCheckpoint, LocalStoreError> {
    let [tenant_raw, epoch_raw, digest_raw] = *fields else {
        return Err(LocalStoreError::CorruptedRecord(
            "unexpected floor record field count",
        ));
    };
    let tenant_id = TenantId::parse(tenant_raw)
        .map_err(|_| LocalStoreError::CorruptedRecord("invalid tenant_id"))?;
    let epoch = parse_canonical_u64(epoch_raw, "invalid epoch integer")?;
    let state_digest = Sha512Digest::from_hex(digest_raw)
        .map_err(|_| LocalStoreError::CorruptedRecord("invalid sha512 digest"))?;
    Ok(FloorCheckpoint {
        tenant_id,
        epoch,
        state_digest,
    })
}

fn encode_checkpoint(cp: &FloorCheckpoint) -> String {
    format!(
        "{FLOOR_RECORD_VERSION}|{}|{}|{}\n",
        cp.tenant_id.as_str(),
        cp.epoch,
        cp.state_digest.to_hex()
    )
}

fn decode_checkpoint(line: &str) -> Result<FloorCheckpoint, LocalStoreError> {
    if line.contains('\r') {
        return Err(LocalStoreError::CorruptedRecord(
            "non-canonical carriage return in floor record",
        ));
    }
    let trimmed = line.strip_suffix('\n').unwrap_or(line);
    let fields: Vec<&str> = trimmed.split('|').collect();
    let Some((&version, rest)) = fields.split_first() else {
        return Err(LocalStoreError::CorruptedRecord("missing version field"));
    };
    if version != FLOOR_RECORD_VERSION {
        return Err(LocalStoreError::CorruptedRecord(
            "unexpected floor record version",
        ));
    }
    parse_checkpoint_fields(rest)
}

fn encode_pending(pending: &PendingAdvance) -> String {
    format!(
        "{PENDING_RECORD_VERSION}|{}|{}|{}|{}|{}\n",
        pending.tenant_id,
        pending.trust_root_id,
        pending.role_id,
        pending.sequence,
        pending.checkpoint_digest.to_hex()
    )
}

fn parse_pending_fields(fields: &[&str]) -> Result<PendingAdvance, LocalStoreError> {
    let [
        tenant_raw,
        trust_root_raw,
        role_raw,
        sequence_raw,
        digest_raw,
    ] = *fields
    else {
        return Err(LocalStoreError::CorruptedRecord(
            "unexpected pending record field count",
        ));
    };
    let tenant_id = TenantId::parse(tenant_raw)
        .map_err(|_| LocalStoreError::CorruptedRecord("invalid pending tenant_id"))?;
    let trust_root_id = parse_canonical_u64(trust_root_raw, "invalid pending trust_root_id")?;
    let role_id = parse_canonical_u64(role_raw, "invalid pending role_id")?;
    let sequence = parse_canonical_u64(sequence_raw, "invalid pending sequence")?;
    let checkpoint_digest = Sha512Digest::from_hex(digest_raw)
        .map_err(|_| LocalStoreError::CorruptedRecord("invalid pending sha512 digest"))?;
    Ok(PendingAdvance {
        tenant_id,
        trust_root_id,
        role_id,
        sequence,
        checkpoint_digest,
    })
}

fn decode_pending(line: &str) -> Result<PendingAdvance, LocalStoreError> {
    if line.contains('\r') {
        return Err(LocalStoreError::CorruptedRecord(
            "non-canonical carriage return in pending record",
        ));
    }
    let trimmed = line.strip_suffix('\n').unwrap_or(line);
    let fields: Vec<&str> = trimmed.split('|').collect();
    let Some((&version, rest)) = fields.split_first() else {
        return Err(LocalStoreError::CorruptedRecord("missing pending version"));
    };
    if version != PENDING_RECORD_VERSION {
        return Err(LocalStoreError::CorruptedRecord(
            "unexpected pending record version",
        ));
    }
    parse_pending_fields(rest)
}

fn encode_wal(entry: &CommitWalEntry) -> String {
    match &entry.anchor {
        None => format!(
            "{WAL_RECORD_VERSION}|{}|{}|{}|{}|{}|{WAL_ANCHOR_NONE_TAG}\n",
            entry.pending.tenant_id,
            entry.pending.trust_root_id,
            entry.pending.role_id,
            entry.pending.sequence,
            entry.pending.checkpoint_digest.to_hex()
        ),
        Some(anchor) => format!(
            "{WAL_RECORD_VERSION}|{}|{}|{}|{}|{}|{WAL_ANCHOR_SOME_TAG}|{}|{}|{}\n",
            entry.pending.tenant_id,
            entry.pending.trust_root_id,
            entry.pending.role_id,
            entry.pending.sequence,
            entry.pending.checkpoint_digest.to_hex(),
            anchor.tenant_id.as_str(),
            anchor.epoch,
            anchor.state_digest.to_hex()
        ),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WalFieldRanges {
    NoneAnchor([(usize, usize); 5]),
    SomeAnchor([(usize, usize); 5], [(usize, usize); 3]),
}

fn split_wal_field_ranges(bytes: &[u8]) -> Result<WalFieldRanges, LocalStoreError> {
    let Some(line) =
        validate_lf_framing_bytes(bytes, "unterminated or non-canonical commit WAL record")?
    else {
        return Err(LocalStoreError::CorruptedRecord(
            "commit WAL record must contain exactly one line",
        ));
    };
    if find_ascii_byte(line, b'\n').is_some() {
        return Err(LocalStoreError::CorruptedRecord(
            "commit WAL record must contain exactly one line",
        ));
    }
    let version_bytes = WAL_RECORD_VERSION.as_bytes();
    if line.len() <= version_bytes.len()
        || &line[..version_bytes.len()] != version_bytes
        || line[version_bytes.len()] != b'|'
    {
        return Err(LocalStoreError::CorruptedRecord(
            "invalid commit WAL record",
        ));
    }

    let base = version_bytes.len() + 1;
    let mut ranges = [(0usize, 0usize); 9];
    let mut count = 0usize;
    let mut start = base;
    #[expect(
        clippy::needless_range_loop,
        reason = "index loop keeps bounded Kani verification free of slice-iterator pointer overhead"
    )]
    for idx in base..line.len() {
        if line[idx] == b'|' {
            if count + 1 >= ranges.len() {
                return Err(LocalStoreError::CorruptedRecord(
                    "invalid commit WAL record",
                ));
            }
            ranges[count] = (start, idx);
            count += 1;
            start = idx + 1;
        }
    }
    ranges[count] = (start, line.len());
    count += 1;

    let (tag_start, tag_end) = ranges[5];
    let tag = &line[tag_start..tag_end];
    if count == 6 && tag == WAL_ANCHOR_NONE_TAG.as_bytes() {
        Ok(WalFieldRanges::NoneAnchor([
            ranges[0], ranges[1], ranges[2], ranges[3], ranges[4],
        ]))
    } else if count == 9 && tag == WAL_ANCHOR_SOME_TAG.as_bytes() {
        Ok(WalFieldRanges::SomeAnchor(
            [ranges[0], ranges[1], ranges[2], ranges[3], ranges[4]],
            [ranges[6], ranges[7], ranges[8]],
        ))
    } else {
        Err(LocalStoreError::CorruptedRecord(
            "invalid commit WAL record",
        ))
    }
}

fn decode_wal(raw: &str) -> Result<CommitWalEntry, LocalStoreError> {
    let slice = |(start, end): (usize, usize)| &raw[start..end];
    match split_wal_field_ranges(raw.as_bytes())? {
        WalFieldRanges::NoneAnchor(p) => {
            let pending_fields = [
                slice(p[0]),
                slice(p[1]),
                slice(p[2]),
                slice(p[3]),
                slice(p[4]),
            ];
            let pending = parse_pending_fields(&pending_fields)?;
            Ok(CommitWalEntry {
                pending,
                anchor: None,
            })
        }
        WalFieldRanges::SomeAnchor(p, a) => {
            let pending_fields = [
                slice(p[0]),
                slice(p[1]),
                slice(p[2]),
                slice(p[3]),
                slice(p[4]),
            ];
            let anchor_fields = [slice(a[0]), slice(a[1]), slice(a[2])];
            let pending = parse_pending_fields(&pending_fields)?;
            let anchor = parse_checkpoint_fields(&anchor_fields)?;
            Ok(CommitWalEntry {
                pending,
                anchor: Some(anchor),
            })
        }
    }
}

fn checkpoint_from_pending(pending: &PendingAdvance) -> FloorCheckpoint {
    FloorCheckpoint {
        tenant_id: pending.tenant_id.clone(),
        epoch: pending.sequence,
        state_digest: pending.checkpoint_digest,
    }
}

fn floor_file_name(tenant_id: &TenantId) -> String {
    format!("{}.floor", tenant_id.as_str())
}

fn parse_floor_journal_lines(raw: &str) -> Result<Vec<FloorCheckpoint>, LocalStoreError> {
    if !raw.is_empty() && !raw.ends_with('\n') {
        return Err(LocalStoreError::TornJournalTail(
            "unterminated trailing line in floor journal",
        ));
    }
    let mut out = Vec::new();
    for line in split_lf_lines(raw, "non-canonical line ending in floor journal")? {
        if line.is_empty() {
            return Err(LocalStoreError::CorruptedRecord(
                "blank line in floor journal",
            ));
        }
        out.push(decode_checkpoint(line)?);
    }
    Ok(out)
}

fn parse_pending_journal_lines(raw: &str) -> Result<Vec<PendingAdvance>, LocalStoreError> {
    if !raw.is_empty() && !raw.ends_with('\n') {
        return Err(LocalStoreError::TornJournalTail(
            "unterminated trailing line in pending journal",
        ));
    }
    let mut out = Vec::new();
    for line in split_lf_lines(raw, "non-canonical line ending in pending journal")? {
        if line.is_empty() {
            return Err(LocalStoreError::CorruptedRecord(
                "blank line in pending journal",
            ));
        }
        out.push(decode_pending(line)?);
    }
    Ok(out)
}

/// Evidence-preserving result of [`LocalFloorStore::repair_torn_journal_tail`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorJournalRepair {
    /// Quarantined unterminated trailing bytes from `floors.journal`, if any.
    pub floors_torn_bytes: Option<Vec<u8>>,
    /// Quarantined unterminated trailing bytes from `pending.journal`, if any.
    pub pending_torn_bytes: Option<Vec<u8>>,
}

/// Summary of an explicit lock-guarded [`LocalFloorStore::compact_floor_journal`] operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorJournalCompaction {
    /// Name of the immutable prior-generation archive file (for example,
    /// `floors.journal.gen.00000001`), or `None` when `floors.journal` was absent or empty.
    pub archived_generation: Option<String>,
    /// Number of historical journal entries present before compaction.
    pub previous_entries: usize,
    /// Number of active per-tenant floor checkpoints written into the compacted journal.
    pub retained_entries: usize,
}

/// Summary of an explicit lock-guarded [`LocalFloorStore::withdraw_pending_intent`] operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingIntentWithdrawal {
    /// Name of the immutable archived generation file (for example,
    /// `pending.journal.gen.00000001`), or `None` when no matching pending intent existed.
    pub archived_generation: Option<String>,
    /// Number of matching pending intent entries removed from `pending.journal`.
    pub removed_entries: usize,
    /// Number of unresolved pending intent entries remaining in `pending.journal`.
    pub remaining_entries: usize,
}

/// Summary of an explicit [`LocalFloorStore::quarantine_unrelated_floor_entries`] operator
/// recovery action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorDirQuarantine {
    /// Sorted filenames of unrelated dot-prefixed regular files (such as `.DS_Store`) moved out
    /// of `floors/` into durable `floors.unrelated.quarantine.<pid>.<seq>` files at the store root.
    pub quarantined_names: Vec<String>,
}

/// Capacity and maintenance status of `floors.journal` reported by
/// [`LocalFloorStore::journal_status`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorJournalStatus {
    /// Current byte size of `floors.journal` on disk.
    pub active_bytes: u64,
    /// Configured maximum byte capacity of `floors.journal`.
    pub max_bytes: u64,
    /// Early-warning compaction threshold (`DEFAULT_FLOOR_JOURNAL_HIGH_WATER_PERCENT`% of
    /// `max_bytes`).
    pub high_water_bytes: u64,
    /// Number of active tenants with committed floor checkpoints.
    pub tenant_count: usize,
    /// Byte size required to retain only the latest active floor checkpoint per tenant after
    /// compaction.
    pub retained_bytes: u64,
    /// Historical journal bytes that compaction can reclaim (`active_bytes - retained_bytes`).
    pub reclaimable_bytes: u64,
    /// `true` when `active_bytes >= high_water_bytes` and compaction can reclaim historical bytes
    /// (`reclaimable_bytes > 0`).
    pub compaction_recommended: bool,
    /// `true` when the latest per-tenant checkpoints alone (`retained_bytes`) already meet or
    /// exceed `high_water_bytes`, signalling that operators must raise `max_bytes` or shard
    /// tenants rather than relying on compaction alone.
    pub retained_exceeds_high_water: bool,
    /// Current number of retained `floors.journal.gen.<08u>` compaction archive files on disk.
    pub floor_archive_count: usize,
    /// Remaining `floors.journal.gen.<08u>` archive slots before reaching this handle's
    /// `max_floor_generation_archives` cap (`0` when at or above cap).
    pub floor_archive_headroom: usize,
    /// Current number of retained `pending.journal.gen.<08u>` withdrawal archive files on disk.
    pub pending_archive_count: usize,
    /// Remaining `pending.journal.gen.<08u>` archive slots before reaching this handle's
    /// `max_pending_generation_archives` cap (`0` when at or above cap).
    pub pending_archive_headroom: usize,
}

fn is_quarantinable_unrelated_dot_entry(name: &str) -> bool {
    if !name.starts_with('.') || name == "." || name == ".." {
        return false;
    }
    if name.contains('/') || name.contains('\\') || name.contains('\0') {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    !lower.ends_with(".floor") && !lower.starts_with(".tmp.") && !lower.starts_with(".munio")
}

fn fold_monotonic_floor_entries(
    latest_by_tenant: &mut BTreeMap<TenantId, FloorCheckpoint>,
    entries: &[FloorCheckpoint],
) -> Result<(), LocalStoreError> {
    for entry in entries {
        if let Some(prev) = latest_by_tenant.get(&entry.tenant_id) {
            match entry.epoch.cmp(&prev.epoch) {
                std::cmp::Ordering::Greater => {
                    let _ = latest_by_tenant.insert(entry.tenant_id.clone(), entry.clone());
                }
                std::cmp::Ordering::Equal => {
                    if entry.state_digest != prev.state_digest {
                        return Err(LocalStoreError::CorruptedRecord(
                            "conflicting floor journal entries for same tenant epoch",
                        ));
                    }
                }
                std::cmp::Ordering::Less => {
                    return Err(LocalStoreError::CorruptedRecord(
                        "non-monotonic floor journal epoch regression",
                    ));
                }
            }
        } else {
            let _ = latest_by_tenant.insert(entry.tenant_id.clone(), entry.clone());
        }
    }
    Ok(())
}

fn latest_journal_entry_for_tenant(
    journal: &[FloorCheckpoint],
    tenant_id: &TenantId,
) -> Result<Option<FloorCheckpoint>, LocalStoreError> {
    let mut latest: Option<FloorCheckpoint> = None;
    for entry in journal {
        if entry.tenant_id != *tenant_id {
            continue;
        }
        if let Some(prev) = &latest {
            match entry.epoch.cmp(&prev.epoch) {
                std::cmp::Ordering::Greater => {
                    latest = Some(entry.clone());
                }
                std::cmp::Ordering::Equal => {
                    if entry.state_digest != prev.state_digest {
                        return Err(LocalStoreError::CorruptedRecord(
                            "conflicting floor journal entries for same tenant epoch",
                        ));
                    }
                }
                std::cmp::Ordering::Less => {
                    return Err(LocalStoreError::CorruptedRecord(
                        "non-monotonic floor journal epoch regression",
                    ));
                }
            }
        } else {
            latest = Some(entry.clone());
        }
    }
    Ok(latest)
}

fn verify_floors_and_journal_consistent(
    active_floors: &BTreeMap<TenantId, FloorCheckpoint>,
    journal: &[FloorCheckpoint],
) -> Result<(), LocalStoreError> {
    let mut latest_by_tenant: BTreeMap<TenantId, FloorCheckpoint> = BTreeMap::new();
    for entry in journal {
        let Some(active) = active_floors.get(&entry.tenant_id) else {
            return Err(LocalStoreError::CorruptedRecord(
                "floor journal references tenant without active floor file",
            ));
        };
        if entry.epoch > active.epoch {
            return Err(LocalStoreError::CorruptedRecord(
                "floor journal epoch exceeds active floor file",
            ));
        }
        if entry.epoch == active.epoch && entry.state_digest != active.state_digest {
            return Err(LocalStoreError::CorruptedRecord(
                "floor journal digest diverges from active floor file",
            ));
        }
        if let Some(prev) = latest_by_tenant.get(&entry.tenant_id) {
            match entry.epoch.cmp(&prev.epoch) {
                std::cmp::Ordering::Greater => {
                    latest_by_tenant.insert(entry.tenant_id.clone(), entry.clone());
                }
                std::cmp::Ordering::Equal => {
                    if entry.state_digest != prev.state_digest {
                        return Err(LocalStoreError::CorruptedRecord(
                            "conflicting floor journal entries for same tenant epoch",
                        ));
                    }
                }
                std::cmp::Ordering::Less => {
                    return Err(LocalStoreError::CorruptedRecord(
                        "non-monotonic floor journal epoch regression",
                    ));
                }
            }
        } else {
            latest_by_tenant.insert(entry.tenant_id.clone(), entry.clone());
        }
    }
    for (tenant_id, active) in active_floors {
        match latest_by_tenant.get(tenant_id) {
            Some(latest) if latest == active => {}
            Some(_) => {
                return Err(LocalStoreError::CorruptedRecord(
                    "active floor file does not match latest floor journal entry",
                ));
            }
            None => {
                return Err(LocalStoreError::CorruptedRecord(
                    "active floor file is missing from floor journal",
                ));
            }
        }
    }
    Ok(())
}

fn repair_single_journal_tail<T>(
    root: &Path,
    root_id: &DirIdentity,
    file_name: &str,
    max_bytes: u64,
    parse_fn: impl FnOnce(&str) -> Result<Vec<T>, LocalStoreError>,
) -> Result<Option<Vec<u8>>, LocalStoreError> {
    let path = root.join(file_name);
    let Some(bytes) = read_regular_file_bounded(&path, max_bytes)? else {
        return Ok(None);
    };
    if bytes.is_empty() || bytes.ends_with(b"\n") {
        let text = String::from_utf8(bytes)
            .map_err(|_| LocalStoreError::CorruptedRecord("stored file is not valid utf-8"))?;
        let _ = parse_fn(&text)?;
        return Ok(None);
    }
    let split_at = bytes
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |idx| idx + 1);
    let (prefix, tail) = bytes.split_at(split_at);
    let prefix_text = std::str::from_utf8(prefix)
        .map_err(|_| LocalStoreError::CorruptedRecord("journal prefix is not valid utf-8"))?;
    let _ = parse_fn(prefix_text)?;
    let quarantined = quarantine_torn_tail_bytes_in_verified_dir(
        root, root_id, file_name, prefix, tail, max_bytes,
    )?;
    Ok(Some(quarantined))
}

fn validate_floor_tenant_limits(
    max_bytes: u64,
    max_pending_intents_per_tenant: usize,
    max_tenants: usize,
) -> Result<(), LocalStoreError> {
    if max_bytes == 0 || max_pending_intents_per_tenant == 0 || max_tenants == 0 {
        return Err(LocalStoreError::InvalidInput(
            "floor store capacity bounds must be non-zero",
        ));
    }
    let max_tenants_u64 = u64::try_from(max_tenants)
        .map_err(|_| LocalStoreError::InvalidInput("tenant pending reservation overflows u64"))?;
    let required_pending = u64::try_from(max_pending_intents_per_tenant)
        .ok()
        .and_then(|p| max_tenants_u64.checked_mul(p))
        .and_then(|n| n.checked_mul(MAX_PENDING_RECORD_BYTES))
        .ok_or(LocalStoreError::InvalidInput(
            "tenant pending reservation overflows u64",
        ))?;
    // `floors.journal` must hold both the retained latest checkpoint snapshot for all admitted
    // tenants (`max_tenants * MAX_FLOOR_RECORD_BYTES`) and at least one additional worst-case
    // floor checkpoint record (`+ MAX_FLOOR_RECORD_BYTES`) so any admitted tenant can advance
    // without stalling before or after compaction.
    let required_floor = max_tenants_u64
        .saturating_add(1)
        .saturating_mul(MAX_FLOOR_RECORD_BYTES);
    if required_pending > max_bytes || required_floor > max_bytes {
        return Err(LocalStoreError::InvalidInput(
            "configured tenant limits exceed reserved floor or pending byte capacity",
        ));
    }
    Ok(())
}

#[derive(Debug, Default)]
struct PendingDurability {
    len: Option<u64>,
    #[cfg(unix)]
    file_id: Option<(u64, u64)>,
}

#[derive(Debug, Default)]
struct FloorJournalCache {
    latest_by_tenant: BTreeMap<TenantId, FloorCheckpoint>,
    synced_len: u64,
    digest: ChunkedPrefixDigest,
    #[cfg(unix)]
    synced_stamp: Option<FileStamp>,
    #[cfg(test)]
    last_sync_bytes_read: u64,
    #[cfg(test)]
    noop_syncs: usize,
    #[cfg(test)]
    incremental_syncs: usize,
    #[cfg(test)]
    full_reloads: usize,
}

impl FloorJournalCache {
    fn clear(&mut self) {
        self.latest_by_tenant.clear();
        self.synced_len = 0;
        self.digest = ChunkedPrefixDigest::default();
        #[cfg(unix)]
        {
            self.synced_stamp = None;
        }
    }
}

const _: () = {
    assert!(MAX_PENDING_RECORD_BYTES >= MAX_FLOOR_RECORD_BYTES);
};

fn derive_max_floor_tenants(
    max_bytes: u64,
    max_pending_intents_per_tenant: usize,
) -> Result<usize, LocalStoreError> {
    if max_bytes == 0 || max_pending_intents_per_tenant == 0 {
        return Err(LocalStoreError::InvalidInput(
            "floor store capacity bounds must be non-zero",
        ));
    }
    let per_tenant_pending = u64::try_from(max_pending_intents_per_tenant)
        .ok()
        .and_then(|n| n.checked_mul(MAX_PENDING_RECORD_BYTES))
        .ok_or(LocalStoreError::InvalidInput(
            "floor store pending reservation overflows u64",
        ))?;
    let pending_tenants = max_bytes / per_tenant_pending;
    let floor_tenants = (max_bytes / MAX_FLOOR_RECORD_BYTES).saturating_sub(1);
    let count = pending_tenants.min(floor_tenants);
    if count == 0 {
        return Err(LocalStoreError::InvalidInput(
            "floor store byte capacity cannot fit a single tenant's worst-case reservation",
        ));
    }
    Ok(usize::try_from(count.min(1_024)).unwrap_or(1_024))
}

/// Local filesystem implementation of [`MonotonicFloorStore`] with strict anchor-first two-phase
/// commits and crash-safe write-ahead recovery.
///
/// Unanchored direct calls to [`MonotonicFloorStore::compare_and_advance`] fail closed with
/// [`LocalStoreError::UnsupportedOperation`]; callers must persist an intent with
/// [`Self::record_pending_intent`] and commit with [`Self::commit_anchored_advance`].
///
/// # Tenant-Wide Epoch Sequencing and Capacity Maintenance
///
/// Active floors are stored per tenant (`floors/<tenant_id>.floor`) in accordance with
/// [`MonotonicFloorStore`]. Sequence numbers (`PendingAdvance::sequence`) therefore share a
/// single strictly monotonic tenant-wide epoch space across all `(trust_root_id, role_id)` pairs
/// for that tenant:
/// - [`Self::record_pending_intent`] rejects any sequence `<= current_floor.epoch` with
///   [`KernelError::TrustFloorDowngrade`], and rejects conflicting pending intents targeting the
///   same `(tenant_id, sequence)`.
/// - Committing a tenant checkpoint at `epoch` automatically purges all pending intents for that
///   tenant whose `sequence <= epoch`.
/// - Operators should monitor [`Self::journal_status`] and run [`Self::compact_if_needed`] (or
///   [`Self::compact_floor_journal`]) whenever `compaction_recommended` becomes `true` (at
///   [`DEFAULT_FLOOR_JOURNAL_HIGH_WATER_PERCENT`]% utilization) for proactive compaction. As a
///   multi-tenant safety net, if `floors.journal` reaches `max_bytes` during
///   [`Self::commit_anchored_advance`] while historical entries are reclaimable, the commit
///   automatically compacts `floors.journal` under the already-held exclusive lock (preserving
///   history in `floors.journal.gen.<08u>` and rotating oldest archives if the retention cap is
///   reached) before writing the WAL so one active tenant cannot stall sibling tenants. Likewise,
///   [`Self::withdraw_pending_intent`] rotates oldest `pending.journal.gen.<08u>` archives when
///   the pending retention cap is reached so abandoned intents can always be cleaned up.
/// - If OS metadata files (such as macOS `.DS_Store`) appear inside `floors/`, normal store
///   operations intentionally fail closed; operators can explicitly move only unrelated
///   dot-prefixed regular files into durable root quarantine via
///   [`Self::quarantine_unrelated_floor_entries`].
///
/// # Cache Invalidation, Concurrency, and Lock Contention
///
/// When no `commit.wal` recovery is pending, read-only queries ([`Self::current_floor`],
/// [`Self::read_journal`], [`Self::journal_status`]) acquire a non-blocking [`crate::SharedDirLock`]
/// (allowing concurrent readers without contention). Every post-open operation re-verifies root
/// directory identity and `.munio-store-kind` without recreating a deleted store root. On Unix,
/// [`Self::current_floor`] caches the validated latest checkpoint map for `floors.journal` keyed
/// by `(dev, ino, mtime, ctime, len)` and verifies one rolling `<= 4 KiB` chunk per unchanged read
/// (`O(1)` I/O regardless of journal size, scrubbing all chunks within `ceil(len / 4096)` reads).
/// Whenever `commit.wal` is present, reads drop the shared lock and upgrade to
/// [`crate::ExclusiveDirLock`] before replaying recovery so shared locks never mutate files.
/// Callers must treat [`LocalStoreError::LockContended`] as retryable and must never interpret
/// lock contention as absence of a persisted floor checkpoint.
///
/// Directory-flush crash durability applies on Unix (subject to underlying filesystem flush
/// guarantees); on Windows, directory-handle flushes (`sync_dir`) are no-ops and stronger
/// power-loss rename guarantees require a reviewed OS-specific implementation and native crash
/// testing.
///
/// The store's parent directory must not be writable by untrusted principals.
#[derive(Debug)]
pub struct LocalFloorStore {
    root: PathBuf,
    root_id: DirIdentity,
    floors_id: DirIdentity,
    max_bytes: u64,
    max_pending_intents_per_tenant: usize,
    max_tenants: usize,
    max_floor_generation_archives: usize,
    max_pending_generation_archives: usize,
    pending_durability: Mutex<PendingDurability>,
    floor_cache: Mutex<FloorJournalCache>,
}

impl Clone for LocalFloorStore {
    fn clone(&self) -> Self {
        Self {
            root: self.root.clone(),
            root_id: self.root_id.clone(),
            floors_id: self.floors_id.clone(),
            max_bytes: self.max_bytes,
            max_pending_intents_per_tenant: self.max_pending_intents_per_tenant,
            max_tenants: self.max_tenants,
            max_floor_generation_archives: self.max_floor_generation_archives,
            max_pending_generation_archives: self.max_pending_generation_archives,
            pending_durability: Mutex::new(PendingDurability::default()),
            floor_cache: Mutex::new(FloorJournalCache::default()),
        }
    }
}

impl LocalFloorStore {
    fn open_internal(
        root: PathBuf,
        max_bytes: u64,
        max_pending_intents_per_tenant: usize,
        max_tenants: usize,
    ) -> Result<Self, LocalStoreError> {
        let (root_id, _lock) = open_and_initialize_store_root(
            &root,
            FLOOR_STORE_KIND,
            &[
                "receipts.journal",
                "receipts.sealed.index",
                "receipts.generations.meta",
                "rotation.wal",
            ],
        )?;
        let floors_dir = root.join("floors");
        let floors_id = ensure_confined_subdir_durable(&root, "floors")?;
        let _ = reclaim_orphan_temp_files_verified(&root, &root_id)?;
        let _ = reclaim_orphan_temp_files_verified(&floors_dir, &floors_id)?;
        let store = Self {
            root,
            root_id,
            floors_id,
            max_bytes,
            max_pending_intents_per_tenant,
            max_tenants,
            max_floor_generation_archives: DEFAULT_MAX_FLOOR_GENERATION_ARCHIVES,
            max_pending_generation_archives: DEFAULT_MAX_PENDING_GENERATION_ARCHIVES,
            pending_durability: Mutex::new(PendingDurability::default()),
            floor_cache: Mutex::new(FloorJournalCache::default()),
        };
        store.recover_wal_locked()?;
        let _ = read_floor_generations_meta(&store.root, FLOORS_GENERATIONS_META_FILE)?;
        let _ = read_floor_generations_meta(&store.root, PENDING_GENERATIONS_META_FILE)?;
        let journal = store.read_journal_unlocked()?;
        let active_floors = store.read_all_active_floors_unlocked()?;
        verify_floors_and_journal_consistent(&active_floors, &journal)?;
        store.refresh_floor_cache_from_disk_locked()?;
        let pending_entries = store.read_pending_unlocked()?;
        let mut admitted_tenants: BTreeSet<TenantId> = active_floors.keys().cloned().collect();
        let mut pending_sequences_by_tenant: BTreeMap<TenantId, BTreeSet<u64>> = BTreeMap::new();
        for item in &pending_entries {
            let _ = admitted_tenants.insert(item.tenant_id.clone());
            let _ = pending_sequences_by_tenant
                .entry(item.tenant_id.clone())
                .or_default()
                .insert(item.sequence);
        }
        if admitted_tenants.len() > max_tenants {
            return Err(LocalStoreError::CapacityExceeded(
                "existing admitted tenants exceed configured max_tenants limit",
            ));
        }
        if pending_sequences_by_tenant
            .values()
            .any(|seqs| seqs.len() > max_pending_intents_per_tenant)
        {
            return Err(LocalStoreError::CapacityExceeded(
                "existing tenant pending intents exceed configured per-tenant limit",
            ));
        }
        Ok(store)
    }

    /// Open or initialize a local floor store rooted at `root` with explicit file byte,
    /// per-tenant pending-intent, and admitted-tenant population bounds.
    ///
    /// Fails closed with [`LocalStoreError::InvalidInput`] if any bound is zero or if
    /// `max_tenants * max_pending_intents_per_tenant * MAX_PENDING_RECORD_BYTES` or
    /// `(max_tenants + 1) * MAX_FLOOR_RECORD_BYTES` exceeds `max_bytes`, guaranteeing every
    /// admitted tenant a dedicated reserved byte budget in `pending.journal` plus retained
    /// snapshot space and at least one additional worst-case checkpoint record in `floors.journal`
    /// so advances can always progress and compact cleanly. Also fails closed with
    /// [`LocalStoreError::CapacityExceeded`] if the existing store on disk already contains more
    /// distinct admitted tenants than `max_tenants` or any tenant with more pending intents than
    /// `max_pending_intents_per_tenant`.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::InvalidInput`], [`LocalStoreError::CapacityExceeded`],
    /// [`LocalStoreError::StoreKindMismatch`], [`LocalStoreError::TornJournalTail`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::LockContended`], or
    /// [`LocalStoreError::Io`].
    pub fn open_with_tenant_limits(
        root: impl Into<PathBuf>,
        max_bytes: u64,
        max_pending_intents_per_tenant: usize,
        max_tenants: usize,
    ) -> Result<Self, LocalStoreError> {
        validate_floor_tenant_limits(max_bytes, max_pending_intents_per_tenant, max_tenants)?;
        Self::open_internal(
            root.into(),
            max_bytes,
            max_pending_intents_per_tenant,
            max_tenants,
        )
    }

    /// Open or initialize a local floor store rooted at `root` with explicit file byte and
    /// per-tenant pending-intent capacity bounds, automatically bounding the admitted tenant
    /// population to
    /// `min(max_bytes / (max_pending_intents_per_tenant * MAX_PENDING_RECORD_BYTES), (max_bytes / MAX_FLOOR_RECORD_BYTES).saturating_sub(1), 1024)`
    /// (inspectable via [`Self::max_tenants`]) so each admitted tenant has guaranteed worst-case
    /// pending-intent byte capacity and `floors.journal` always has room for the retained snapshot
    /// plus at least one next worst-case floor advance.
    ///
    /// Fails closed with [`LocalStoreError::InvalidInput`] if either bound is zero, if the
    /// per-tenant reservation overflows `u64`, or if `max_bytes` cannot fit at least one tenant's
    /// worst-case reservation, and with [`LocalStoreError::CapacityExceeded`] if existing
    /// admitted tenants on disk exceed the derived `max_tenants` or any existing tenant exceeds
    /// `max_pending_intents_per_tenant`.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::InvalidInput`] if bounds are invalid or undersized,
    /// [`LocalStoreError::CapacityExceeded`] if existing tenants exceed derived `max_tenants`, or
    /// [`LocalStoreError::StoreKindMismatch`], [`LocalStoreError::TornJournalTail`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::LockContended`], or
    /// [`LocalStoreError::Io`].
    pub fn open_with_limits(
        root: impl Into<PathBuf>,
        max_bytes: u64,
        max_pending_intents_per_tenant: usize,
    ) -> Result<Self, LocalStoreError> {
        let max_tenants = derive_max_floor_tenants(max_bytes, max_pending_intents_per_tenant)?;
        Self::open_internal(
            root.into(),
            max_bytes,
            max_pending_intents_per_tenant,
            max_tenants,
        )
    }

    #[cfg(test)]
    fn open_with_max_bytes_and_tenants(
        root: impl Into<PathBuf>,
        max_bytes: u64,
        max_tenants: usize,
    ) -> Result<Self, LocalStoreError> {
        if max_bytes == 0 || max_tenants == 0 {
            return Err(LocalStoreError::InvalidInput(
                "floor store capacity bounds must be non-zero",
            ));
        }
        Self::open_internal(
            root.into(),
            max_bytes,
            DEFAULT_MAX_PENDING_INTENTS_PER_TENANT,
            max_tenants,
        )
    }

    #[cfg(test)]
    fn open_with_max_bytes(
        root: impl Into<PathBuf>,
        max_bytes: u64,
    ) -> Result<Self, LocalStoreError> {
        Self::open_with_max_bytes_and_tenants(root, max_bytes, 1)
    }

    /// Open or initialize a local floor store rooted at `root` with default bounds
    /// ([`MAX_STAGED_FILE_BYTES`] per file, [`DEFAULT_MAX_PENDING_INTENTS_PER_TENANT`] = `64`
    /// pending intents per tenant, yielding `1,024` admitted tenants via [`Self::max_tenants`]).
    ///
    /// Acquires the exclusive store lock, verifies store-kind isolation (`.munio-store-kind`)
    /// before creating `floors/`, reclaims orphaned `.tmp.*` staging files, replays any
    /// interrupted `commit.wal` transition idempotently, and validates both `floors.journal` and
    /// `pending.journal` fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreKindMismatch`], [`LocalStoreError::TornJournalTail`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::LockContended`], or
    /// [`LocalStoreError::Io`].
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, LocalStoreError> {
        Self::open_with_limits(
            root,
            MAX_STAGED_FILE_BYTES,
            DEFAULT_MAX_PENDING_INTENTS_PER_TENANT,
        )
    }

    /// Return the root directory of this floor store.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Return the effective maximum number of distinct tenants admitted by this floor store handle.
    #[must_use]
    pub fn max_tenants(&self) -> usize {
        self.max_tenants
    }

    /// Return the maximum number of retained `floors.journal.gen.<08u>` compaction archives for
    /// this handle.
    #[must_use]
    pub fn max_floor_generation_archives(&self) -> usize {
        self.max_floor_generation_archives
    }

    /// Return the maximum number of retained `pending.journal.gen.<08u>` withdrawal archives for
    /// this handle.
    #[must_use]
    pub fn max_pending_generation_archives(&self) -> usize {
        self.max_pending_generation_archives
    }

    /// Configure explicit non-zero retention limits for `floors.journal.gen.<08u>` compaction
    /// archives and `pending.journal.gen.<08u>` withdrawal archives on this handle.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::InvalidInput`] if either retention limit is zero.
    pub fn with_archive_limits(
        mut self,
        max_floor_generation_archives: usize,
        max_pending_generation_archives: usize,
    ) -> Result<Self, LocalStoreError> {
        if max_floor_generation_archives == 0 || max_pending_generation_archives == 0 {
            return Err(LocalStoreError::InvalidInput(
                "floor and pending generation archive limits must be non-zero",
            ));
        }
        self.max_floor_generation_archives = max_floor_generation_archives;
        self.max_pending_generation_archives = max_pending_generation_archives;
        Ok(self)
    }

    fn floors_dir(&self) -> PathBuf {
        self.root.join("floors")
    }

    fn verify_floors_dir_locked(&self) -> Result<(), LocalStoreError> {
        let _ = verify_existing_plain_dir_with_identity(&self.floors_dir(), Some(&self.floors_id))?;
        Ok(())
    }

    fn lock_exclusive_verified(&self) -> Result<ExclusiveDirLock, LocalStoreError> {
        let lock = lock_existing_store_exclusive(&self.root, FLOOR_STORE_KIND, &self.root_id)?;
        self.verify_floors_dir_locked()?;
        Ok(lock)
    }

    fn lock_shared_verified(&self) -> Result<SharedDirLock, LocalStoreError> {
        let lock = lock_existing_store_shared(&self.root, FLOOR_STORE_KIND, &self.root_id)?;
        self.verify_floors_dir_locked()?;
        Ok(lock)
    }

    fn journal_path(&self) -> PathBuf {
        self.root.join(FLOORS_JOURNAL_FILE)
    }

    fn pending_journal_path(&self) -> PathBuf {
        self.root.join(PENDING_JOURNAL_FILE)
    }

    fn wal_path(&self) -> PathBuf {
        self.root.join(COMMIT_WAL_FILE)
    }

    fn lock_pending_durability(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, PendingDurability>, LocalStoreError> {
        self.pending_durability.lock().map_err(|_| {
            LocalStoreError::PoisonedState("floor store pending durability state mutex is poisoned")
        })
    }

    fn lock_floor_cache(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, FloorJournalCache>, LocalStoreError> {
        self.floor_cache.lock().map_err(|_| {
            LocalStoreError::PoisonedState("floor store journal cache mutex is poisoned")
        })
    }

    fn invalidate_floor_cache(&self) -> Result<(), LocalStoreError> {
        self.lock_floor_cache()?.clear();
        Ok(())
    }

    #[cfg(test)]
    fn last_floor_sync_bytes_read(&self) -> Result<u64, LocalStoreError> {
        Ok(self.lock_floor_cache()?.last_sync_bytes_read)
    }

    #[cfg(test)]
    fn floor_sync_stats(&self) -> Result<(usize, usize, usize), LocalStoreError> {
        let cache = self.lock_floor_cache()?;
        Ok((
            cache.noop_syncs,
            cache.incremental_syncs,
            cache.full_reloads,
        ))
    }

    fn wal_absent_checked(&self) -> Result<bool, LocalStoreError> {
        match fs::symlink_metadata(self.wal_path()) {
            Ok(_) => Ok(false),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(true),
            Err(err) => Err(LocalStoreError::Io(err)),
        }
    }

    fn refresh_floor_cache_from_disk_locked(&self) -> Result<(), LocalStoreError> {
        let mut cache = self.lock_floor_cache()?;
        cache.clear();
        #[cfg(test)]
        crate::staging::fault_injection::maybe_fail_floor_cache_refresh()?;
        let Some((file, fmeta)) = open_regular_file_read(&self.journal_path())? else {
            return Ok(());
        };
        let file_len = fmeta.len();
        if file_len > self.max_bytes {
            return Err(LocalStoreError::CapacityExceeded(
                "floor journal exceeds configured capacity bound",
            ));
        }
        let buf = read_bounded_from_file(file, self.max_bytes)?;
        let text = String::from_utf8(buf.clone())
            .map_err(|_| LocalStoreError::CorruptedRecord("stored file is not valid utf-8"))?;
        let entries = parse_floor_journal_lines(&text)?;
        let mut latest = BTreeMap::new();
        fold_monotonic_floor_entries(&mut latest, &entries)?;
        cache.latest_by_tenant = latest;
        cache.synced_len = file_len;
        cache.digest = ChunkedPrefixDigest::from_bytes(&buf);
        #[cfg(unix)]
        {
            cache.synced_stamp = Some(FileStamp::from_meta(&fmeta));
        }
        Ok(())
    }

    fn sync_cached_journal_latest_for_tenant_locked(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Option<FloorCheckpoint>, LocalStoreError> {
        let mut cache = self.lock_floor_cache()?;
        #[cfg(test)]
        {
            cache.last_sync_bytes_read = 0;
        }
        let Some((mut file, fmeta)) = open_regular_file_read(&self.journal_path())? else {
            cache.clear();
            return Ok(None);
        };
        let file_len = fmeta.len();
        if file_len > self.max_bytes {
            return Err(LocalStoreError::CapacityExceeded(
                "floor journal exceeds configured capacity bound",
            ));
        }
        #[cfg(unix)]
        let current_stamp = FileStamp::from_meta(&fmeta);

        // Fast path 1 (Unix): unchanged stamp & length; verify one <= 4 KiB rolling chunk (`O(1)`).
        #[cfg(unix)]
        if cache.synced_stamp == Some(current_stamp) && file_len == cache.synced_len {
            let (matched, bytes_read) = cache.digest.verify_next_chunk(&mut file)?;
            #[cfg(test)]
            {
                cache.last_sync_bytes_read = bytes_read;
            }
            #[cfg(not(test))]
            let _ = bytes_read;
            if matched {
                #[cfg(test)]
                {
                    cache.noop_syncs += 1;
                }
                return Ok(cache.latest_by_tenant.get(tenant_id).cloned());
            }
            cache.clear();
            let _ = file.seek(SeekFrom::Start(0))?;
        }

        // Fast path 2 (Unix): incremental append on the same inode; verify prior prefix hash,
        // then parse only newly appended bytes.
        #[cfg(unix)]
        let try_incremental = file_len > cache.synced_len
            && cache
                .synced_stamp
                .is_some_and(|prev| (prev.dev, prev.ino) == (current_stamp.dev, current_stamp.ino));
        #[cfg(not(unix))]
        let try_incremental = false;

        if try_incremental {
            if hash_file_prefix(&file, cache.synced_len)? == Some(cache.digest.full_hash()) {
                let delta = file_len - cache.synced_len;
                let mut buf =
                    Vec::with_capacity(usize::try_from(delta).unwrap_or(0).min(64 * 1024));
                let _ = (&file)
                    .take(delta.saturating_add(1))
                    .read_to_end(&mut buf)?;
                #[cfg(test)]
                {
                    cache.last_sync_bytes_read = cache.synced_len.saturating_add(buf.len() as u64);
                }
                if (buf.len() as u64) != delta {
                    return Err(LocalStoreError::InvalidInput(
                        "floor journal size changed concurrently during locked read",
                    ));
                }
                let text = String::from_utf8(buf).map_err(|_| {
                    LocalStoreError::CorruptedRecord("stored file is not valid utf-8")
                })?;
                let delta_entries = parse_floor_journal_lines(&text)?;
                let mut staged = cache.latest_by_tenant.clone();
                fold_monotonic_floor_entries(&mut staged, &delta_entries)?;
                cache.latest_by_tenant = staged;
                cache.digest.update(text.as_bytes());
                cache.synced_len = file_len;
                #[cfg(unix)]
                {
                    cache.synced_stamp = Some(current_stamp);
                }
                #[cfg(test)]
                {
                    cache.incremental_syncs += 1;
                }
                return Ok(cache.latest_by_tenant.get(tenant_id).cloned());
            }
            cache.clear();
            let _ = file.seek(SeekFrom::Start(0))?;
        }

        let buf = read_bounded_from_file(file, self.max_bytes)?;
        #[cfg(test)]
        {
            cache.last_sync_bytes_read = buf.len() as u64;
            cache.full_reloads += 1;
        }
        let text = String::from_utf8(buf.clone())
            .map_err(|_| LocalStoreError::CorruptedRecord("stored file is not valid utf-8"))?;
        let entries = parse_floor_journal_lines(&text)?;
        let mut rebuilt = BTreeMap::new();
        fold_monotonic_floor_entries(&mut rebuilt, &entries)?;
        cache.latest_by_tenant = rebuilt;
        cache.synced_len = file_len;
        cache.digest = ChunkedPrefixDigest::from_bytes(&buf);
        #[cfg(unix)]
        {
            cache.synced_stamp = Some(current_stamp);
        }
        Ok(cache.latest_by_tenant.get(tenant_id).cloned())
    }

    fn read_verified_floor_cached_locked(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Option<FloorCheckpoint>, LocalStoreError> {
        let latest_journal = self.sync_cached_journal_latest_for_tenant_locked(tenant_id)?;
        let active = self.read_floor_unlocked(tenant_id)?;
        match (active, latest_journal) {
            (None, None) => Ok(None),
            (Some(active_cp), Some(journal_cp)) if active_cp == journal_cp => Ok(Some(active_cp)),
            (None, Some(_)) => Err(LocalStoreError::CorruptedRecord(
                "floor journal references tenant without active floor file",
            )),
            (Some(_), None) => Err(LocalStoreError::CorruptedRecord(
                "active floor file is missing from floor journal",
            )),
            (Some(active_cp), Some(journal_cp)) => {
                if journal_cp.epoch > active_cp.epoch {
                    Err(LocalStoreError::CorruptedRecord(
                        "floor journal epoch exceeds active floor file",
                    ))
                } else if journal_cp.epoch == active_cp.epoch {
                    Err(LocalStoreError::CorruptedRecord(
                        "floor journal digest diverges from active floor file",
                    ))
                } else {
                    Err(LocalStoreError::CorruptedRecord(
                        "active floor file does not match latest floor journal entry",
                    ))
                }
            }
        }
    }

    fn invalidate_pending_durability(&self) -> Result<(), LocalStoreError> {
        let mut dur = self.lock_pending_durability()?;
        dur.len = None;
        #[cfg(unix)]
        {
            dur.file_id = None;
        }
        Ok(())
    }

    fn mark_pending_durable(&self) -> Result<(), LocalStoreError> {
        let meta = fs::symlink_metadata(self.pending_journal_path())?;
        let mut dur = self.lock_pending_durability()?;
        dur.len = Some(meta.len());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            dur.file_id = Some((meta.dev(), meta.ino()));
        }
        Ok(())
    }

    fn is_pending_durably_verified(&self) -> Result<bool, LocalStoreError> {
        let dur = self.lock_pending_durability()?;
        let Some(expected_len) = dur.len else {
            return Ok(false);
        };
        let meta = match fs::symlink_metadata(self.pending_journal_path()) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(LocalStoreError::Io(err)),
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if dur.file_id != Some((meta.dev(), meta.ino())) {
                return Ok(false);
            }
        }
        Ok(meta.len() == expected_len)
    }

    fn ensure_pending_durable_locked(
        &self,
        entries: &[PendingAdvance],
    ) -> Result<(), LocalStoreError> {
        if entries.is_empty() || self.is_pending_durably_verified()? {
            return Ok(());
        }
        self.invalidate_pending_durability()?;
        let pending_path = self.pending_journal_path();
        let Some((file, _fmeta)) = open_regular_file_read(&pending_path)? else {
            return Err(LocalStoreError::CorruptedRecord(
                "pending journal disappeared during locked sync",
            ));
        };
        // Unverified pending journal (fresh handle, clone, reopened handle, or externally grown
        // after another handle's failed sync): conservatively move exact validated raw bytes
        // (preserving any redundant lines verbatim) onto a fresh durable inode instead of trusting
        // a no-op fsync on an inode whose prior writeback error may already have been consumed.
        let raw_bytes = read_bounded_from_file(file, self.max_bytes).map_err(|err| match err {
            LocalStoreError::InvalidInput(_) => {
                LocalStoreError::CapacityExceeded("pending journal exceeds maximum permitted size")
            }
            other => other,
        })?;
        let _ = atomic_write_raw_in_verified_dir(
            &self.root,
            &self.root_id,
            PENDING_JOURNAL_FILE,
            &raw_bytes,
            self.max_bytes,
        )?;
        self.mark_pending_durable()?;
        Ok(())
    }

    fn read_verified_floor_unlocked(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Option<FloorCheckpoint>, LocalStoreError> {
        let journal = self.read_journal_unlocked()?;
        let latest_journal = latest_journal_entry_for_tenant(&journal, tenant_id)?;
        let active = self.read_floor_unlocked(tenant_id)?;
        match (active, latest_journal) {
            (None, None) => Ok(None),
            (Some(active_cp), Some(journal_cp)) if active_cp == journal_cp => Ok(Some(active_cp)),
            (None, Some(_)) => Err(LocalStoreError::CorruptedRecord(
                "floor journal references tenant without active floor file",
            )),
            (Some(_), None) => Err(LocalStoreError::CorruptedRecord(
                "active floor file is missing from floor journal",
            )),
            (Some(active_cp), Some(journal_cp)) => {
                if journal_cp.epoch > active_cp.epoch {
                    Err(LocalStoreError::CorruptedRecord(
                        "floor journal epoch exceeds active floor file",
                    ))
                } else if journal_cp.epoch == active_cp.epoch {
                    Err(LocalStoreError::CorruptedRecord(
                        "floor journal digest diverges from active floor file",
                    ))
                } else {
                    Err(LocalStoreError::CorruptedRecord(
                        "active floor file does not match latest floor journal entry",
                    ))
                }
            }
        }
    }

    fn read_floor_unlocked(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Option<FloorCheckpoint>, LocalStoreError> {
        let file_name = floor_file_name(tenant_id);
        let Some(raw) = read_regular_utf8_in_verified_dir(
            &self.floors_dir(),
            &self.floors_id,
            &file_name,
            MAX_FLOOR_RECORD_BYTES,
        )?
        else {
            return Ok(None);
        };
        let lines = split_lf_lines(&raw, "non-canonical floor record")?;
        let [line] = lines.as_slice() else {
            return Err(LocalStoreError::CorruptedRecord(
                "floor file must contain exactly one line",
            ));
        };
        let checkpoint = decode_checkpoint(line)?;
        if checkpoint.tenant_id != *tenant_id {
            return Err(LocalStoreError::CorruptedRecord(
                "floor file tenant_id does not match requested tenant",
            ));
        }
        Ok(Some(checkpoint))
    }

    fn read_all_active_floors_unlocked(
        &self,
    ) -> Result<BTreeMap<TenantId, FloorCheckpoint>, LocalStoreError> {
        let floors_dir = self.floors_dir();
        self.verify_floors_dir_locked()?;
        let entries = fs::read_dir(&floors_dir)?;
        let mut active = BTreeMap::new();
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                return Err(LocalStoreError::CorruptedRecord(
                    "non-utf8 entry in floors directory",
                ));
            };
            if is_munio_orphan_temp_name(name_str) {
                continue;
            }
            let Some(stem) = name_str.strip_suffix(".floor") else {
                return Err(LocalStoreError::CorruptedRecord(
                    "unexpected file in floors directory",
                ));
            };
            let tenant_id = TenantId::parse(stem).map_err(|_| {
                LocalStoreError::CorruptedRecord("invalid tenant_id in floor filename")
            })?;
            let Some(checkpoint) = self.read_floor_unlocked(&tenant_id)? else {
                return Err(LocalStoreError::CorruptedRecord(
                    "active floor file disappeared during locked scan",
                ));
            };
            let _ = active.insert(tenant_id, checkpoint);
        }
        self.verify_floors_dir_locked()?;
        Ok(active)
    }

    fn read_journal_unlocked(&self) -> Result<Vec<FloorCheckpoint>, LocalStoreError> {
        let Some(raw) = read_regular_utf8_bounded(&self.journal_path(), self.max_bytes)? else {
            return Ok(Vec::new());
        };
        parse_floor_journal_lines(&raw)
    }

    fn read_pending_unlocked(&self) -> Result<Vec<PendingAdvance>, LocalStoreError> {
        let Some(raw) = read_regular_utf8_bounded(&self.pending_journal_path(), self.max_bytes)?
        else {
            return Ok(Vec::new());
        };
        parse_pending_journal_lines(&raw)
    }

    fn write_pending_compacted_locked(
        &self,
        remaining: &[PendingAdvance],
    ) -> Result<(), LocalStoreError> {
        let mut body = String::new();
        for item in remaining {
            body.push_str(&encode_pending(item));
        }
        let _ = atomic_write_raw_in_verified_dir(
            &self.root,
            &self.root_id,
            PENDING_JOURNAL_FILE,
            body.as_bytes(),
            self.max_bytes,
        )?;
        Ok(())
    }

    fn write_floor_journal_atomic_locked(
        &self,
        entries: &[FloorCheckpoint],
    ) -> Result<(), LocalStoreError> {
        let mut body = String::new();
        for entry in entries {
            body.push_str(&encode_checkpoint(entry));
        }
        let _ = atomic_write_raw_in_verified_dir(
            &self.root,
            &self.root_id,
            FLOORS_JOURNAL_FILE,
            body.as_bytes(),
            self.max_bytes,
        )?;
        Ok(())
    }

    fn apply_wal_locked(&self, wal_entry: &CommitWalEntry) -> Result<(), LocalStoreError> {
        let target = checkpoint_from_pending(&wal_entry.pending);
        let encoded = encode_checkpoint(&target);

        // 0. Validate `floors.journal` monotonicity and cross-check it against `current` and
        //    `target` BEFORE mutating the active floor file so WAL replay can never regress below
        //    a journaled epoch even if the active floor file was deleted or rewound.
        let journal = self.read_journal_unlocked()?;
        let latest_journal = latest_journal_entry_for_tenant(&journal, &target.tenant_id)?;
        let current = self.read_floor_unlocked(&target.tenant_id)?;

        // 1. Validate admission if the active floor does not yet equal `target`, then
        //    unconditionally rewrite and fsync the active floor file and `floors/` directory so
        //    even previously visible bytes after a failed sync establish fresh-inode durability.
        if current.as_ref() == Some(&target) {
            if let Some(ref latest) = latest_journal {
                if latest.epoch > target.epoch {
                    return Err(LocalStoreError::CorruptedRecord(
                        "floor journal epoch exceeds committed WAL checkpoint",
                    ));
                }
                if latest.epoch == target.epoch && latest.state_digest != target.state_digest {
                    return Err(LocalStoreError::CorruptedRecord(
                        "floor journal diverges from committed WAL checkpoint",
                    ));
                }
            }
        } else {
            if current.as_ref() != latest_journal.as_ref() {
                return Err(LocalStoreError::CorruptedRecord(
                    "active floor file does not match latest floor journal entry",
                ));
            }
            if let Some(ref anchor) = wal_entry.anchor {
                let _ = AssertedAnchor::asserted_verified(anchor.clone())?;
            }
            let _ = evaluate_trust_floor(current.as_ref(), wal_entry.anchor.as_ref(), &target)?;
            validate_anchored_epoch_ceiling_and_step(
                current.as_ref().map_or(0, |cp| cp.epoch),
                target.epoch,
            )?;
        }
        let file_name = floor_file_name(&target.tenant_id);
        let _ = atomic_write_in_verified_dir(
            &self.floors_dir(),
            &self.floors_id,
            &file_name,
            encoded.as_bytes(),
            self.max_bytes,
        )?;

        // 2. Ensure `floors.journal` contains the exact committed transition and is durably
        //    flushed. When the entry is already visible (for example, after an interrupted append
        //    whose fsync failed with EIO), perform a validated atomic rewrite rather than trusting
        //    page-cache visibility or a no-op fsync on the old inode.
        self.invalidate_floor_cache()?;
        if latest_journal.as_ref() == Some(&target) {
            self.write_floor_journal_atomic_locked(&journal)?;
        } else {
            append_line_and_sync_in_verified_dir(
                &self.root,
                &self.root_id,
                FLOORS_JOURNAL_FILE,
                &encoded,
                self.max_bytes,
            )?;
        }
        self.refresh_floor_cache_from_disk_locked()?;

        // 3. Durably compact the resolved intent and any superseded intents (`sequence <= epoch`)
        //    for the committed tenant out of `pending.journal` before deleting `commit.wal`.
        let pending_entries = self.read_pending_unlocked()?;
        let remaining: Vec<PendingAdvance> = pending_entries
            .iter()
            .filter(|item| !(item.tenant_id == target.tenant_id && item.sequence <= target.epoch))
            .cloned()
            .collect();
        let pending_exists = match fs::symlink_metadata(self.pending_journal_path()) {
            Ok(_) => true,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => return Err(LocalStoreError::Io(err)),
        };
        if pending_exists {
            self.invalidate_pending_durability()?;
            self.write_pending_compacted_locked(&remaining)?;
            self.mark_pending_durable()?;
        }

        // 4. Remove `commit.wal` and flush parent directory entry deletion only after every
        //    preceding durability barrier succeeded.
        let _ = verify_existing_plain_dir_with_identity(&self.root, Some(&self.root_id))?;
        fs::remove_file(self.wal_path())?;
        sync_dir_identity(&self.root, &self.root_id)?;
        Ok(())
    }

    fn recover_wal_locked(&self) -> Result<(), LocalStoreError> {
        let Some(raw) = read_regular_utf8_bounded(&self.wal_path(), MAX_COMMIT_WAL_BYTES)? else {
            return Ok(());
        };
        let wal_entry = decode_wal(&raw)?;
        self.apply_wal_locked(&wal_entry)
    }

    /// Explicitly repair torn trailing lines on `floors.journal` and `pending.journal` without
    /// discarding evidence or committed state.
    ///
    /// Acquires the exclusive store lock, validates every complete `\n`-terminated line (failing
    /// closed on any mid-file corruption), copies any unterminated trailing bytes to durable
    /// `<journal>.torn.<pid>.<seq>` quarantine files, atomically rewrites the affected journals
    /// to their validated prefixes, and replays any pending `commit.wal` transition idempotently.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::Kernel`],
    /// [`LocalStoreError::LockContended`], [`LocalStoreError::InvalidInput`], or
    /// [`LocalStoreError::Io`].
    /// Explicitly repair torn trailing lines on `floors.journal` and `pending.journal` using
    /// explicit capacity bounds matching [`Self::open_with_tenant_limits`].
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::CapacityExceeded`],
    /// [`LocalStoreError::LockContended`], [`LocalStoreError::InvalidInput`], or
    /// [`LocalStoreError::Io`].
    pub fn repair_torn_journal_tail_with_limits(
        root: impl AsRef<Path>,
        max_bytes: u64,
        max_pending_intents_per_tenant: usize,
        max_tenants: usize,
    ) -> Result<FloorJournalRepair, LocalStoreError> {
        validate_floor_tenant_limits(max_bytes, max_pending_intents_per_tenant, max_tenants)?;
        let root = root.as_ref().to_path_buf();
        let (root_id, _lock) = prepare_existing_store_for_repair(&root, FLOOR_STORE_KIND)?;
        let floors_dir = root.join("floors");
        let existing_floors_id = verify_optional_plain_subdir(&floors_dir)?;
        let floors_torn_bytes = repair_single_journal_tail(
            &root,
            &root_id,
            FLOORS_JOURNAL_FILE,
            max_bytes,
            parse_floor_journal_lines,
        )?;
        let pending_torn_bytes = repair_single_journal_tail(
            &root,
            &root_id,
            PENDING_JOURNAL_FILE,
            max_bytes,
            parse_pending_journal_lines,
        )?;
        let wal_exists = match fs::symlink_metadata(root.join(COMMIT_WAL_FILE)) {
            Ok(_) => true,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
            Err(err) => return Err(LocalStoreError::Io(err)),
        };
        if wal_exists {
            let floors_id = match existing_floors_id {
                Some(id) => id,
                None => ensure_confined_subdir_durable(&root, "floors")?,
            };
            let store = Self {
                root,
                root_id,
                floors_id,
                max_bytes,
                max_pending_intents_per_tenant,
                max_tenants,
                max_floor_generation_archives: DEFAULT_MAX_FLOOR_GENERATION_ARCHIVES,
                max_pending_generation_archives: DEFAULT_MAX_PENDING_GENERATION_ARCHIVES,
                pending_durability: Mutex::new(PendingDurability::default()),
                floor_cache: Mutex::new(FloorJournalCache::default()),
            };
            store.recover_wal_locked()?;
        }
        Ok(FloorJournalRepair {
            floors_torn_bytes,
            pending_torn_bytes,
        })
    }

    /// Explicitly repair torn trailing lines on `floors.journal` and `pending.journal` using
    /// default capacity bounds ([`MAX_STAGED_FILE_BYTES`] and
    /// [`DEFAULT_MAX_PENDING_INTENTS_PER_TENANT`]).
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::LockContended`],
    /// [`LocalStoreError::InvalidInput`], or [`LocalStoreError::Io`].
    pub fn repair_torn_journal_tail(
        root: impl AsRef<Path>,
    ) -> Result<FloorJournalRepair, LocalStoreError> {
        Self::repair_torn_journal_tail_with_limits(
            root,
            MAX_STAGED_FILE_BYTES,
            DEFAULT_MAX_PENDING_INTENTS_PER_TENANT,
            derive_max_floor_tenants(
                MAX_STAGED_FILE_BYTES,
                DEFAULT_MAX_PENDING_INTENTS_PER_TENANT,
            )?,
        )
    }

    /// Explicitly quarantine an undecodable `commit.wal` file using explicit capacity bounds
    /// matching [`Self::open_with_tenant_limits`], also compacting any pending intents already
    /// superseded by committed active floors (`sequence <= active_floor.epoch`) out of
    /// `pending.journal` before removing `commit.wal`.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::InvalidInput`], [`LocalStoreError::TornJournalTail`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::LockContended`], or
    /// [`LocalStoreError::Io`].
    pub fn repair_corrupt_wal_with_limits(
        root: impl AsRef<Path>,
        max_bytes: u64,
        max_pending_intents_per_tenant: usize,
        max_tenants: usize,
    ) -> Result<Option<Vec<u8>>, LocalStoreError> {
        validate_floor_tenant_limits(max_bytes, max_pending_intents_per_tenant, max_tenants)?;
        let root = root.as_ref().to_path_buf();
        let (root_id, _lock) = prepare_existing_store_for_repair(&root, FLOOR_STORE_KIND)?;
        let wal_path = root.join(COMMIT_WAL_FILE);
        let max_wal_read = max_bytes.max(MAX_COMMIT_WAL_BYTES);
        let Some(raw_bytes) = read_regular_file_bounded(&wal_path, max_wal_read)? else {
            return Ok(None);
        };
        if (raw_bytes.len() as u64) <= MAX_COMMIT_WAL_BYTES
            && let Ok(text) = std::str::from_utf8(&raw_bytes)
            && decode_wal(text).is_ok()
        {
            return Err(LocalStoreError::InvalidInput(
                "commit.wal is decodable; recover via open instead of corrupt-WAL quarantine",
            ));
        }

        let floors_id = verify_optional_plain_subdir(&root.join("floors"))?;
        let journal = match read_regular_utf8_bounded(&root.join(FLOORS_JOURNAL_FILE), max_bytes)? {
            Some(raw) => parse_floor_journal_lines(&raw)?,
            None => Vec::new(),
        };
        let pending_entries =
            match read_regular_utf8_bounded(&root.join(PENDING_JOURNAL_FILE), max_bytes)? {
                Some(raw) => parse_pending_journal_lines(&raw)?,
                None => Vec::new(),
            };
        let active_floors = if let Some(floors_id) = floors_id {
            let store = Self {
                root: root.clone(),
                root_id: root_id.clone(),
                floors_id,
                max_bytes,
                max_pending_intents_per_tenant,
                max_tenants,
                max_floor_generation_archives: DEFAULT_MAX_FLOOR_GENERATION_ARCHIVES,
                max_pending_generation_archives: DEFAULT_MAX_PENDING_GENERATION_ARCHIVES,
                pending_durability: Mutex::new(PendingDurability::default()),
                floor_cache: Mutex::new(FloorJournalCache::default()),
            };
            store.read_all_active_floors_unlocked()?
        } else {
            BTreeMap::new()
        };
        verify_floors_and_journal_consistent(&active_floors, &journal)?;

        let retained_pending: Vec<PendingAdvance> = pending_entries
            .iter()
            .filter(|entry| {
                !active_floors
                    .get(&entry.tenant_id)
                    .is_some_and(|floor| entry.sequence <= floor.epoch)
            })
            .cloned()
            .collect();
        if retained_pending.len() != pending_entries.len() {
            let mut body = String::new();
            for item in &retained_pending {
                body.push_str(&encode_pending(item));
            }
            let _ = atomic_write_raw_in_verified_dir(
                &root,
                &root_id,
                PENDING_JOURNAL_FILE,
                body.as_bytes(),
                max_bytes,
            )?;
        }

        let _ = quarantine_corrupt_wal_bytes_in_verified_dir(
            &root,
            &root_id,
            COMMIT_WAL_FILE,
            &raw_bytes,
            max_wal_read,
        )?;
        let _ = verify_existing_plain_dir_with_identity(&root, Some(&root_id))?;
        fs::remove_file(&wal_path)?;
        sync_dir_identity(&root, &root_id)?;
        Ok(Some(raw_bytes))
    }

    /// Explicitly quarantine an undecodable `commit.wal` file after verifying that `floors/`,
    /// `floors.journal`, and `pending.journal` parse cleanly and remain mutually consistent,
    /// compacting any pending intents already superseded by committed active floors.
    ///
    /// Returns `Ok(None)` when `commit.wal` is absent, or `Ok(Some(corrupt_bytes))` after
    /// purging any superseded pending intents, copying the undecodable WAL bytes to a durable
    /// `commit.wal.corrupt.<pid>.<seq>` quarantine file, removing `commit.wal`, and syncing the
    /// store directory.
    ///
    /// Fails closed without modifying `commit.wal` if `commit.wal` is actually decodable (use
    /// normal recovery via [`Self::open`] instead) or if active floor files and `floors.journal`
    /// are inconsistent or corrupted.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::InvalidInput`], [`LocalStoreError::TornJournalTail`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::LockContended`], or
    /// [`LocalStoreError::Io`].
    pub fn repair_corrupt_wal(root: impl AsRef<Path>) -> Result<Option<Vec<u8>>, LocalStoreError> {
        Self::repair_corrupt_wal_with_limits(
            root,
            MAX_STAGED_FILE_BYTES,
            DEFAULT_MAX_PENDING_INTENTS_PER_TENANT,
            derive_max_floor_tenants(
                MAX_STAGED_FILE_BYTES,
                DEFAULT_MAX_PENDING_INTENTS_PER_TENANT,
            )?,
        )
    }

    /// Explicitly quarantine unrelated dot-prefixed regular files inside `floors/` using explicit
    /// capacity bounds matching [`Self::open_with_tenant_limits`].
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::LockContended`],
    /// [`LocalStoreError::InvalidInput`], or [`LocalStoreError::Io`].
    pub fn quarantine_unrelated_floor_entries_with_limits(
        root: impl AsRef<Path>,
        max_bytes: u64,
        max_pending_intents_per_tenant: usize,
        max_tenants: usize,
    ) -> Result<FloorDirQuarantine, LocalStoreError> {
        validate_floor_tenant_limits(max_bytes, max_pending_intents_per_tenant, max_tenants)?;
        let root = root.as_ref().to_path_buf();
        let (root_id, _lock) = prepare_existing_store_for_repair(&root, FLOOR_STORE_KIND)?;
        let floors_dir = root.join("floors");
        let Some(floors_id) = verify_optional_plain_subdir(&floors_dir)? else {
            return Ok(FloorDirQuarantine {
                quarantined_names: Vec::new(),
            });
        };
        let _ = verify_existing_plain_dir_with_identity(&floors_dir, Some(&floors_id))?;
        let entries = fs::read_dir(&floors_dir)?;

        let mut candidates: Vec<(String, PathBuf)> = Vec::new();
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                return Err(LocalStoreError::CorruptedRecord(
                    "non-utf8 entry in floors directory",
                ));
            };
            if is_munio_orphan_temp_name(name_str) {
                continue;
            }
            if let Some(stem) = name_str.strip_suffix(".floor")
                && TenantId::parse(stem).is_ok()
            {
                continue;
            }
            if !is_quarantinable_unrelated_dot_entry(name_str) {
                return Err(LocalStoreError::CorruptedRecord(
                    "unexpected non-quarantinable entry in floors directory",
                ));
            }
            let path = entry.path();
            let lmeta = fs::symlink_metadata(&path)?;
            if check_plain_regular_file(&lmeta).is_err() {
                return Err(LocalStoreError::CorruptedRecord(
                    "non-regular unexpected entry in floors directory",
                ));
            }
            candidates.push((String::from(name_str), path));
        }

        if candidates.is_empty() {
            return Ok(FloorDirQuarantine {
                quarantined_names: Vec::new(),
            });
        }
        candidates.sort_by(|a, b| a.0.cmp(&b.0));
        let mut quarantined_names = Vec::with_capacity(candidates.len());
        for (name, path) in candidates {
            let _ = verify_existing_plain_dir_with_identity(&floors_dir, Some(&floors_id))?;
            let Some(bytes) = read_regular_file_bounded(&path, max_bytes)? else {
                continue;
            };
            let _ = quarantine_unrelated_floor_bytes_in_verified_dir(
                &root, &root_id, &bytes, max_bytes,
            )?;
            let _ = verify_existing_plain_dir_with_identity(&floors_dir, Some(&floors_id))?;
            fs::remove_file(&path)?;
            quarantined_names.push(name);
        }
        sync_dir_identity(&floors_dir, &floors_id)?;
        sync_dir_identity(&root, &root_id)?;
        Ok(FloorDirQuarantine { quarantined_names })
    }

    /// Explicitly quarantine unrelated dot-prefixed regular files (for example, OS metadata files
    /// such as `.DS_Store`) found inside `floors/` into durable root-level quarantine files
    /// (`floors.unrelated.quarantine.<pid>.<seq>`) so normal store operations can resume safely.
    ///
    /// Normal store operations intentionally fail closed on **every** unexpected entry in
    /// `floors/`. This recovery routine validates every entry in `floors/` before mutating
    /// anything:
    /// - Canonical `<tenant_id>.floor` files and valid Munio orphan `.tmp.*` files are preserved.
    /// - Only plain regular dot-prefixed files that are not floor-like (`*.floor`), not staging
    ///   temps (`.tmp.*`), and not reserved Munio metadata (`.munio*`) are eligible for quarantine.
    /// - Any floor-like, ambiguous, non-dot, non-UTF-8, symlink, FIFO, or directory entry fails
    ///   closed with [`LocalStoreError::CorruptedRecord`] without modifying `floors/`.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::LockContended`],
    /// [`LocalStoreError::InvalidInput`], or [`LocalStoreError::Io`].
    pub fn quarantine_unrelated_floor_entries(
        root: impl AsRef<Path>,
    ) -> Result<FloorDirQuarantine, LocalStoreError> {
        Self::quarantine_unrelated_floor_entries_with_limits(
            root,
            MAX_STAGED_FILE_BYTES,
            DEFAULT_MAX_PENDING_INTENTS_PER_TENANT,
            derive_max_floor_tenants(
                MAX_STAGED_FILE_BYTES,
                DEFAULT_MAX_PENDING_INTENTS_PER_TENANT,
            )?,
        )
    }

    fn compute_journal_status_locked(&self) -> Result<FloorJournalStatus, LocalStoreError> {
        let existing_raw =
            read_regular_utf8_bounded(&self.journal_path(), self.max_bytes)?.unwrap_or_default();
        let existing_journal = parse_floor_journal_lines(&existing_raw)?;
        let active_floors = self.read_all_active_floors_unlocked()?;
        verify_floors_and_journal_consistent(&active_floors, &existing_journal)?;

        let active_bytes = existing_raw.len() as u64;
        let retained_bytes = active_floors.values().fold(0u64, |acc, cp| {
            acc.saturating_add(encode_checkpoint(cp).len() as u64)
        });
        let reclaimable_bytes = active_bytes.saturating_sub(retained_bytes);
        let high_water_bytes = ((u128::from(self.max_bytes)
            * u128::from(DEFAULT_FLOOR_JOURNAL_HIGH_WATER_PERCENT))
            / 100) as u64;
        let high_water_bytes = high_water_bytes.max(1);
        let retained_exceeds_high_water = retained_bytes >= high_water_bytes;
        let compaction_recommended = active_bytes >= high_water_bytes && reclaimable_bytes > 0;
        let floor_archive_count = list_generation_files(&self.root, FLOORS_JOURNAL_FILE)?.len();
        let floor_archive_headroom = self
            .max_floor_generation_archives
            .saturating_sub(floor_archive_count);
        let pending_archive_count = list_generation_files(&self.root, PENDING_JOURNAL_FILE)?.len();
        let pending_archive_headroom = self
            .max_pending_generation_archives
            .saturating_sub(pending_archive_count);
        Ok(FloorJournalStatus {
            active_bytes,
            max_bytes: self.max_bytes,
            high_water_bytes,
            tenant_count: active_floors.len(),
            retained_bytes,
            reclaimable_bytes,
            compaction_recommended,
            retained_exceeds_high_water,
            floor_archive_count,
            floor_archive_headroom,
            pending_archive_count,
            pending_archive_headroom,
        })
    }

    /// Inspect the current byte utilization, retained snapshot size, reclaimable historical bytes,
    /// and early-warning compaction recommendation for `floors.journal`.
    ///
    /// Uses [`crate::SharedDirLock`] when no `commit.wal` recovery is pending and upgrades to
    /// [`ExclusiveDirLock`] if WAL replay is required.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::TornJournalTail`], [`LocalStoreError::CorruptedRecord`],
    /// [`LocalStoreError::Kernel`], [`LocalStoreError::LockContended`],
    /// [`LocalStoreError::InvalidInput`], or [`LocalStoreError::Io`].
    pub fn journal_status(&self) -> Result<FloorJournalStatus, LocalStoreError> {
        {
            let _shared = self.lock_shared_verified()?;
            if self.wal_absent_checked()? {
                return self.compute_journal_status_locked();
            }
        }
        let _lock = self.lock_exclusive_verified()?;
        self.recover_wal_locked()?;
        self.compute_journal_status_locked()
    }

    fn compact_floor_journal_locked(
        &self,
        auto_prune_oldest: bool,
    ) -> Result<FloorJournalCompaction, LocalStoreError> {
        let existing_raw =
            read_regular_utf8_bounded(&self.journal_path(), self.max_bytes)?.unwrap_or_default();
        let existing_journal = parse_floor_journal_lines(&existing_raw)?;
        let active_floors = self.read_all_active_floors_unlocked()?;
        verify_floors_and_journal_consistent(&active_floors, &existing_journal)?;

        let previous_entries = existing_journal.len();
        let retained: Vec<FloorCheckpoint> = active_floors.into_values().collect();
        let retained_entries = retained.len();
        if retained.is_empty() {
            return Ok(FloorJournalCompaction {
                archived_generation: None,
                previous_entries: 0,
                retained_entries: 0,
            });
        }

        let mut retained_body = String::new();
        for entry in &retained {
            retained_body.push_str(&encode_checkpoint(entry));
        }
        if (retained_body.len() as u64) > self.max_bytes {
            return Err(LocalStoreError::CapacityExceeded(
                "compacted floor journal exceeds configured capacity bound",
            ));
        }
        if existing_raw == retained_body {
            return Ok(FloorJournalCompaction {
                archived_generation: None,
                previous_entries,
                retained_entries,
            });
        }
        let existing_archives = list_generation_files(&self.root, FLOORS_JOURNAL_FILE)?;
        let floor_gen = max_generation_number(&self.root, FLOORS_JOURNAL_FILE)?.max(
            read_floor_generations_meta(&self.root, FLOORS_GENERATIONS_META_FILE)?,
        );
        if existing_archives.len() >= self.max_floor_generation_archives {
            if auto_prune_oldest {
                let _ = self.prune_generation_archives_locked(
                    FLOORS_JOURNAL_FILE,
                    FLOORS_GENERATIONS_META_FILE,
                    self.max_floor_generation_archives.saturating_sub(1),
                )?;
            } else {
                return Err(LocalStoreError::CapacityExceeded(
                    "maximum retained floor generation archive count reached; prune old archives before compacting",
                ));
            }
        }

        let (gen_name, next_gen) = write_next_generation_file_with_floor_in_verified_dir(
            &self.root,
            &self.root_id,
            FLOORS_JOURNAL_FILE,
            floor_gen,
            existing_raw.as_bytes(),
            self.max_bytes,
        )?;
        self.write_floor_generations_meta_locked(FLOORS_GENERATIONS_META_FILE, next_gen)?;
        let archived_generation = Some(gen_name);
        self.invalidate_floor_cache()?;
        let _ = atomic_write_raw_in_verified_dir(
            &self.root,
            &self.root_id,
            FLOORS_JOURNAL_FILE,
            retained_body.as_bytes(),
            self.max_bytes,
        )?;
        self.refresh_floor_cache_from_disk_locked()?;
        Ok(FloorJournalCompaction {
            archived_generation,
            previous_entries,
            retained_entries,
        })
    }

    fn write_floor_generations_meta_locked(
        &self,
        meta_file: &str,
        highest_generation: u64,
    ) -> Result<(), LocalStoreError> {
        let body = encode_floor_generations_meta(highest_generation);
        let _ = atomic_write_raw_in_verified_dir(
            &self.root,
            &self.root_id,
            meta_file,
            body.as_bytes(),
            MAX_FLOOR_GENERATIONS_META_BYTES,
        )?;
        Ok(())
    }

    fn prune_generation_archives_locked(
        &self,
        base_name: &str,
        meta_file: &str,
        retain_latest: usize,
    ) -> Result<usize, LocalStoreError> {
        let archives = list_generation_files(&self.root, base_name)?;
        let remove_count = archives.len().saturating_sub(retain_latest);
        if remove_count == 0 {
            return Ok(0);
        }
        let on_disk_max = max_generation_number(&self.root, base_name)?;
        let meta_max = read_floor_generations_meta(&self.root, meta_file)?;
        let highest_gen = on_disk_max.max(meta_max);
        self.write_floor_generations_meta_locked(meta_file, highest_gen)?;
        for name in archives.iter().take(remove_count) {
            let _ = verify_existing_plain_dir_with_identity(&self.root, Some(&self.root_id))?;
            let path = self.root.join(name);
            let lmeta = fs::symlink_metadata(&path)?;
            check_plain_regular_file(&lmeta)?;
            fs::remove_file(&path)?;
        }
        sync_dir_identity(&self.root, &self.root_id)?;
        Ok(remove_count)
    }

    /// Prune the oldest `floors.journal.gen.<08u>` compaction archives under the exclusive store
    /// lock, retaining the newest `retain_latest` archives and syncing the store root directory.
    ///
    /// Persists the highest seen generation number in `floors.generations.meta` before unlinking
    /// archives so subsequent compactions always allocate strictly monotonic generation numbers
    /// even after pruning all archives (`retain_latest == 0`) across process restarts.
    ///
    /// Returns the number of archive files removed. Calling this with `retain_latest` greater than
    /// or equal to the current archive count is a no-op returning `Ok(0)`.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::LockContended`],
    /// [`LocalStoreError::InvalidInput`], or [`LocalStoreError::Io`].
    pub fn prune_floor_generation_archives(
        &mut self,
        retain_latest: usize,
    ) -> Result<usize, LocalStoreError> {
        let _lock = self.lock_exclusive_verified()?;
        self.recover_wal_locked()?;
        self.prune_generation_archives_locked(
            FLOORS_JOURNAL_FILE,
            FLOORS_GENERATIONS_META_FILE,
            retain_latest,
        )
    }

    /// Prune the oldest `pending.journal.gen.<08u>` withdrawal archives under the exclusive store
    /// lock, retaining the newest `retain_latest` archives and syncing the store root directory.
    ///
    /// Persists the highest seen generation number in `pending.generations.meta` before unlinking
    /// archives so subsequent withdrawals always allocate strictly monotonic generation numbers
    /// even after pruning all archives (`retain_latest == 0`) across process restarts.
    ///
    /// Returns the number of archive files removed. Calling this with `retain_latest` greater than
    /// or equal to the current archive count is a no-op returning `Ok(0)`.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::CorruptedRecord`], [`LocalStoreError::LockContended`],
    /// [`LocalStoreError::InvalidInput`], or [`LocalStoreError::Io`].
    pub fn prune_pending_generation_archives(
        &mut self,
        retain_latest: usize,
    ) -> Result<usize, LocalStoreError> {
        let _lock = self.lock_exclusive_verified()?;
        self.recover_wal_locked()?;
        self.prune_generation_archives_locked(
            PENDING_JOURNAL_FILE,
            PENDING_GENERATIONS_META_FILE,
            retain_latest,
        )
    }

    /// Compact `floors.journal` under the exclusive store lock while preserving full history in an
    /// immutable sibling generation archive (`floors.journal.gen.<08u>`).
    ///
    /// Replays any in-flight `commit.wal` first, validates consistency between all active
    /// `floors/<tenant_id>.floor` files and `floors.journal`, checks that the retained snapshot
    /// fits within `max_bytes` before archiving, writes the prior journal bytes to a newly
    /// allocated `create_new` generation archive, atomically replaces `floors.journal` with a
    /// deterministic snapshot containing the latest active floor checkpoint per tenant, and
    /// refreshes the in-memory journal cache from disk.
    ///
    /// If a post-compaction cache refresh fails with [`LocalStoreError::Io`], the compacted
    /// `floors.journal` and generation archive are already durable on disk and subsequent calls
    /// reload from disk safely.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::TornJournalTail`], [`LocalStoreError::CorruptedRecord`],
    /// [`LocalStoreError::CapacityExceeded`], [`LocalStoreError::Kernel`],
    /// [`LocalStoreError::LockContended`], [`LocalStoreError::InvalidInput`], or
    /// [`LocalStoreError::Io`].
    pub fn compact_floor_journal(&mut self) -> Result<FloorJournalCompaction, LocalStoreError> {
        let _lock = self.lock_exclusive_verified()?;
        self.recover_wal_locked()?;
        self.compact_floor_journal_locked(false)
    }

    /// Proactively compact `floors.journal` if and only if [`Self::journal_status`] reports
    /// `compaction_recommended == true` (utilization at or above
    /// [`DEFAULT_FLOOR_JOURNAL_HIGH_WATER_PERCENT`]% with reclaimable historical entries).
    ///
    /// Returns `Ok(None)` when `floors.journal` is below high-water or already compacted to latest
    /// per-tenant checkpoints (zero reclaimable bytes), avoiding unnecessary generation archives.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::TornJournalTail`], [`LocalStoreError::CorruptedRecord`],
    /// [`LocalStoreError::CapacityExceeded`], [`LocalStoreError::Kernel`],
    /// [`LocalStoreError::LockContended`], [`LocalStoreError::InvalidInput`], or
    /// [`LocalStoreError::Io`].
    pub fn compact_if_needed(&mut self) -> Result<Option<FloorJournalCompaction>, LocalStoreError> {
        let _lock = self.lock_exclusive_verified()?;
        self.recover_wal_locked()?;
        let status = self.compute_journal_status_locked()?;
        if !status.compaction_recommended {
            return Ok(None);
        }
        self.compact_floor_journal_locked(false).map(Some)
    }

    /// Durably record an unacknowledged pending advance intent without modifying the active floor.
    ///
    /// Replays any in-flight WAL first, rejects uncommittable `0` and out-of-range sequences above
    /// [`MAX_ADMITTED_FLOOR_EPOCH`] at intake, enforces tenant-wide monotonic sequence numbering
    /// (rejecting `pending.sequence <= current_floor.epoch` with
    /// [`KernelError::TrustFloorDowngrade`]) and bounded single-step advances
    /// (`<= current_floor.epoch + MAX_ANCHORED_EPOCH_ADVANCE`), deduplicates identical pending
    /// intents idempotently (re-establishing file and directory durability whenever prior
    /// durability is unverified), rejects conflicting intents for the same `(tenant_id, sequence)`,
    /// and enforces the per-tenant outstanding-intent quota (`max_pending_intents_per_tenant`,
    /// defaulting to [`DEFAULT_MAX_PENDING_INTENTS_PER_TENANT`]) so one tenant cannot exhaust
    /// shared `pending.journal` capacity for other tenants.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::Kernel`] on zero or stale sequence
    /// (`sequence <= current_floor.epoch`, treating an absent active floor as epoch `0`),
    /// [`LocalStoreError::CapacityExceeded`] when the tenant reaches its outstanding-intent quota
    /// or `pending.journal` reaches its byte bound,
    /// [`LocalStoreError::InvalidInput`] on over-ceiling (`> MAX_ADMITTED_FLOOR_EPOCH`),
    /// over-step (`> current + MAX_ANCHORED_EPOCH_ADVANCE`), or conflicting pending intents,
    /// [`LocalStoreError::TornJournalTail`], [`LocalStoreError::CorruptedRecord`],
    /// [`LocalStoreError::LockContended`], or [`LocalStoreError::Io`].
    pub fn record_pending_intent(
        &mut self,
        pending: &PendingAdvance,
    ) -> Result<(), LocalStoreError> {
        let _lock = self.lock_exclusive_verified()?;
        self.recover_wal_locked()?;
        let current = self.read_verified_floor_unlocked(&pending.tenant_id)?;
        let current_epoch = current.as_ref().map_or(0, |cp| cp.epoch);
        if pending.sequence <= current_epoch {
            return Err(LocalStoreError::Kernel(KernelError::TrustFloorDowngrade {
                current: current_epoch,
                candidate: pending.sequence,
            }));
        }
        validate_anchored_epoch_ceiling_and_step(current_epoch, pending.sequence)?;
        let existing = self.read_pending_unlocked()?;
        let active_floors = self.read_all_active_floors_unlocked()?;
        let mut admitted_tenants: BTreeSet<TenantId> = active_floors.keys().cloned().collect();
        let mut exact_match = false;
        let mut pending_sequences_by_tenant: BTreeMap<TenantId, BTreeSet<u64>> = BTreeMap::new();
        let mut tenant_pending_bytes = 0u64;
        for item in &existing {
            let _ = admitted_tenants.insert(item.tenant_id.clone());
            let _ = pending_sequences_by_tenant
                .entry(item.tenant_id.clone())
                .or_default()
                .insert(item.sequence);
            if item.tenant_id == pending.tenant_id {
                tenant_pending_bytes =
                    tenant_pending_bytes.saturating_add(encode_pending(item).len() as u64);
            }
            if item == pending {
                exact_match = true;
                continue;
            }
            if item.tenant_id == pending.tenant_id && item.sequence == pending.sequence {
                return Err(LocalStoreError::InvalidInput(
                    "conflicting pending advance intent for same tenant sequence",
                ));
            }
        }
        if exact_match {
            self.ensure_pending_durable_locked(&existing)?;
            return Ok(());
        }
        if admitted_tenants.len() > self.max_tenants
            || (!admitted_tenants.contains(&pending.tenant_id)
                && admitted_tenants.len() >= self.max_tenants)
        {
            return Err(LocalStoreError::CapacityExceeded(
                "maximum admitted tenant capacity reached",
            ));
        }
        if pending_sequences_by_tenant
            .values()
            .any(|seqs| seqs.len() > self.max_pending_intents_per_tenant)
        {
            return Err(LocalStoreError::CapacityExceeded(
                "existing tenant pending intents exceed configured per-tenant limit",
            ));
        }
        if pending_sequences_by_tenant
            .get(&pending.tenant_id)
            .map_or(0, BTreeSet::len)
            >= self.max_pending_intents_per_tenant
        {
            return Err(LocalStoreError::CapacityExceeded(
                "tenant exceeded maximum outstanding pending advance intents",
            ));
        }
        let line = encode_pending(pending);
        let was_verified = self.is_pending_durably_verified()?;
        self.invalidate_pending_durability()?;
        let per_tenant_pending_bytes = self.max_bytes / (self.max_tenants as u64);
        if tenant_pending_bytes.saturating_add(line.len() as u64) > per_tenant_pending_bytes {
            return Err(LocalStoreError::CapacityExceeded(
                "tenant exceeded reserved pending journal byte capacity",
            ));
        }
        let existing_lmeta = preflight_append_target(
            &self.pending_journal_path(),
            line.len() as u64,
            self.max_bytes,
        )?;
        if existing_lmeta.is_none() || was_verified {
            append_line_and_sync_in_verified_dir(
                &self.root,
                &self.root_id,
                PENDING_JOURNAL_FILE,
                &line,
                self.max_bytes,
            )?;
        } else {
            let mut combined =
                read_regular_file_bounded(&self.pending_journal_path(), self.max_bytes)?
                    .unwrap_or_default();
            combined.extend_from_slice(line.as_bytes());
            let _ = atomic_write_raw_in_verified_dir(
                &self.root,
                &self.root_id,
                PENDING_JOURNAL_FILE,
                &combined,
                self.max_bytes,
            )?;
        }
        self.mark_pending_durable()?;
        Ok(())
    }

    /// Explicitly withdraw an abandoned unacknowledged pending advance intent for
    /// `(tenant_id, sequence)` while archiving the pre-withdrawal `pending.journal` verbatim into
    /// an immutable sibling generation file (`pending.journal.gen.<08u>`).
    ///
    /// Replays any in-flight `commit.wal` first so committed transitions are never undermined,
    /// leaves active floor checkpoints and `floors.journal` untouched, rotates oldest
    /// `pending.journal.gen.<08u>` archive(s) automatically if the configured archive retention
    /// limit is reached so cleanup never stalls, and atomically replaces `pending.journal` with
    /// the remaining unresolved intents on a fresh durable inode.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::TornJournalTail`], [`LocalStoreError::CorruptedRecord`],
    /// [`LocalStoreError::Kernel`], [`LocalStoreError::LockContended`],
    /// [`LocalStoreError::InvalidInput`], or [`LocalStoreError::Io`].
    pub fn withdraw_pending_intent(
        &mut self,
        tenant_id: &TenantId,
        sequence: u64,
    ) -> Result<PendingIntentWithdrawal, LocalStoreError> {
        let _lock = self.lock_exclusive_verified()?;
        self.recover_wal_locked()?;
        let Some(existing_raw) =
            read_regular_utf8_bounded(&self.pending_journal_path(), self.max_bytes)?
        else {
            return Ok(PendingIntentWithdrawal {
                archived_generation: None,
                removed_entries: 0,
                remaining_entries: 0,
            });
        };
        let existing = parse_pending_journal_lines(&existing_raw)?;
        let mut remaining = Vec::with_capacity(existing.len());
        let mut removed_entries = 0usize;
        for item in existing {
            if item.tenant_id == *tenant_id && item.sequence == sequence {
                removed_entries += 1;
            } else {
                remaining.push(item);
            }
        }
        if removed_entries == 0 {
            return Ok(PendingIntentWithdrawal {
                archived_generation: None,
                removed_entries: 0,
                remaining_entries: remaining.len(),
            });
        }
        let existing_archives = list_generation_files(&self.root, PENDING_JOURNAL_FILE)?;
        let pending_gen = max_generation_number(&self.root, PENDING_JOURNAL_FILE)?.max(
            read_floor_generations_meta(&self.root, PENDING_GENERATIONS_META_FILE)?,
        );
        if existing_archives.len() >= self.max_pending_generation_archives {
            let _ = self.prune_generation_archives_locked(
                PENDING_JOURNAL_FILE,
                PENDING_GENERATIONS_META_FILE,
                self.max_pending_generation_archives.saturating_sub(1),
            )?;
        }
        let (gen_name, next_gen) = write_next_generation_file_with_floor_in_verified_dir(
            &self.root,
            &self.root_id,
            PENDING_JOURNAL_FILE,
            pending_gen,
            existing_raw.as_bytes(),
            self.max_bytes,
        )?;
        self.write_floor_generations_meta_locked(PENDING_GENERATIONS_META_FILE, next_gen)?;
        let archived_generation = Some(gen_name);
        self.invalidate_pending_durability()?;
        self.write_pending_compacted_locked(&remaining)?;
        self.mark_pending_durable()?;
        Ok(PendingIntentWithdrawal {
            archived_generation,
            removed_entries,
            remaining_entries: remaining.len(),
        })
    }

    /// Reconcile any interrupted `commit.wal` transition, verify durability of any non-empty
    /// `pending.journal` (re-establishing fresh-inode file and directory sync when unverified),
    /// and return all remaining unresolved pending advance intents.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::TornJournalTail`], [`LocalStoreError::CorruptedRecord`],
    /// [`LocalStoreError::LockContended`], or [`LocalStoreError::Io`].
    pub fn recover_pending(&self) -> Result<Vec<PendingAdvance>, LocalStoreError> {
        let _lock = self.lock_exclusive_verified()?;
        self.recover_wal_locked()?;
        let entries = self.read_pending_unlocked()?;
        self.ensure_pending_durable_locked(&entries)?;
        Ok(entries)
    }

    /// Execute an anchor-first two-phase floor commit backed by a durable write-ahead log.
    ///
    /// Commits `next` to disk if and only if:
    /// 1. `next` matches `pending` (`tenant_id`, `epoch == sequence`, `state_digest`).
    /// 2. `munio_kernel::trust::commit_advance(pending, ack)` yields [`AdvanceOutcome::Committed`].
    /// 3. A matching unresolved pending intent exists in `pending.journal`.
    /// 4. `munio_kernel::trust::evaluate_trust_floor(current, anchor, &next)` admits the advance.
    /// 5. `floors.journal` passes pre-append integrity and capacity validation (automatically
    ///    compacting reclaimable historical entries into `floors.journal.gen.<08u>` under the
    ///    already-held exclusive lock if `floors.journal` is full so one active tenant cannot
    ///    stall sibling tenants).
    ///
    /// Writes `commit.wal` atomically before updating the active floor or `floors.journal`, then
    /// refreshes the in-memory journal cache, purges all resolved or superseded intents
    /// (`sequence <= next.epoch`) for `next.tenant_id` out of `pending.journal`, and removes
    /// `commit.wal`. Because `commit.wal` is the durable commit point, any `Err` returned after
    /// `commit.wal` becomes durable (including I/O failures during active-floor rewrite, journal
    /// append, cache refresh, pending compaction, or WAL cleanup) may leave the transition
    /// committed on disk and pending idempotent WAL replay; callers must never assume an error
    /// means the advance did not commit and should re-read [`Self::current_floor`] to observe
    /// reconciled state.
    ///
    /// # Anchor Freshness Policy
    ///
    /// - `ack` MUST always be [`AnchorAckState::AssertedVerified`] matching every coordinate and
    ///   digest of `pending`; passing `anchor: None` never bypasses acknowledgement validation or
    ///   local monotonic successor admission.
    /// - Passing `anchor: Some(latest)` (wrapped as an [`AssertedAnchor`]) additionally enforces
    ///   freshness against an independently obtained latest external anchor checkpoint
    ///   (`AnchorEpochAhead` and `AnchorDigestMismatch` checks in [`evaluate_trust_floor`]).
    /// - Passing `anchor: None` omits that external latest-checkpoint comparison and is valid only
    ///   when no external latest checkpoint is consulted (for example, offline local succession
    ///   from a single acknowledged transition). Callers whose policy requires rejecting stale
    ///   acknowledgements when an external anchor has moved ahead MUST fetch and validate the
    ///   latest external checkpoint explicitly rather than deriving it from an old acknowledgement.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::AnchorNotCommitted`], [`LocalStoreError::PendingIntentRequired`],
    /// [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::CapacityExceeded`], [`LocalStoreError::Kernel`],
    /// [`LocalStoreError::TornJournalTail`], [`LocalStoreError::CorruptedRecord`],
    /// [`LocalStoreError::LockContended`], [`LocalStoreError::InvalidInput`], or
    /// [`LocalStoreError::Io`].
    pub fn commit_anchored_advance(
        &mut self,
        pending: &PendingAdvance,
        ack: &AnchorAckState,
        next: FloorCheckpoint,
        anchor: Option<&AssertedAnchor>,
    ) -> Result<(), LocalStoreError> {
        if next.tenant_id != pending.tenant_id
            || next.epoch != pending.sequence
            || next.state_digest != pending.checkpoint_digest
        {
            return Err(LocalStoreError::InvalidInput(
                "candidate checkpoint does not match pending advance",
            ));
        }
        let outcome = commit_advance(pending, ack);
        if outcome != AdvanceOutcome::Committed {
            return Err(LocalStoreError::AnchorNotCommitted(outcome));
        }

        let _lock = self.lock_exclusive_verified()?;
        self.recover_wal_locked()?;

        let current = self.read_verified_floor_unlocked(&next.tenant_id)?;
        let pending_entries = self.read_pending_unlocked()?;
        if !pending_entries.iter().any(|item| item == pending) {
            return Err(LocalStoreError::PendingIntentRequired);
        }
        let anchor_cp = anchor.map(AssertedAnchor::checkpoint);
        let _ = evaluate_trust_floor(current.as_ref(), anchor_cp, &next)?;
        validate_anchored_epoch_ceiling_and_step(
            current.as_ref().map_or(0, |cp| cp.epoch),
            next.epoch,
        )?;
        self.ensure_pending_durable_locked(&pending_entries)?;

        let encoded = encode_checkpoint(&next);
        if let Err(err) =
            preflight_append_target(&self.journal_path(), encoded.len() as u64, self.max_bytes)
        {
            if matches!(err, LocalStoreError::CapacityExceeded(_)) {
                let status = self.compute_journal_status_locked()?;
                if status.reclaimable_bytes > 0 {
                    let _ = self.compact_floor_journal_locked(true)?;
                    let _ = preflight_append_target(
                        &self.journal_path(),
                        encoded.len() as u64,
                        self.max_bytes,
                    )?;
                } else {
                    return Err(err);
                }
            } else {
                return Err(err);
            }
        }

        let wal_entry = CommitWalEntry {
            pending: pending.clone(),
            anchor: anchor_cp.cloned(),
        };
        let wal_encoded = encode_wal(&wal_entry);
        let _ = atomic_write_raw_in_verified_dir(
            &self.root,
            &self.root_id,
            COMMIT_WAL_FILE,
            wal_encoded.as_bytes(),
            MAX_COMMIT_WAL_BYTES,
        )?;
        self.apply_wal_locked(&wal_entry)
    }

    /// Read and validate all committed floor transitions from the append-only journal.
    ///
    /// Uses [`crate::SharedDirLock`] when no `commit.wal` recovery is pending, and upgrades to
    /// [`ExclusiveDirLock`] to complete any interrupted `commit.wal` transition before reading so
    /// callers observe crash-reconciled history.
    ///
    /// # Errors
    ///
    /// Returns [`LocalStoreError::StoreNotFound`], [`LocalStoreError::StoreKindMismatch`],
    /// [`LocalStoreError::TornJournalTail`], [`LocalStoreError::CorruptedRecord`],
    /// [`LocalStoreError::InvalidInput`], [`LocalStoreError::LockContended`], or
    /// [`LocalStoreError::Io`].
    pub fn read_journal(&self) -> Result<Vec<FloorCheckpoint>, LocalStoreError> {
        {
            let _shared = self.lock_shared_verified()?;
            if self.wal_absent_checked()? {
                let journal = self.read_journal_unlocked()?;
                let active_floors = self.read_all_active_floors_unlocked()?;
                verify_floors_and_journal_consistent(&active_floors, &journal)?;
                return Ok(journal);
            }
        }
        let _lock = self.lock_exclusive_verified()?;
        self.recover_wal_locked()?;
        let journal = self.read_journal_unlocked()?;
        let active_floors = self.read_all_active_floors_unlocked()?;
        verify_floors_and_journal_consistent(&active_floors, &journal)?;
        Ok(journal)
    }
}

impl MonotonicFloorStore for LocalFloorStore {
    type Error = LocalStoreError;

    fn current_floor(&self, tenant_id: &TenantId) -> Result<Option<FloorCheckpoint>, Self::Error> {
        {
            let _shared = self.lock_shared_verified()?;
            if self.wal_absent_checked()? {
                return self.read_verified_floor_cached_locked(tenant_id);
            }
        }
        let _lock = self.lock_exclusive_verified()?;
        self.recover_wal_locked()?;
        self.read_verified_floor_cached_locked(tenant_id)
    }

    fn compare_and_advance(&mut self, _next: FloorCheckpoint) -> Result<(), Self::Error> {
        Err(LocalStoreError::UnsupportedOperation(
            "unanchored compare_and_advance is disabled; use record_pending_intent and commit_anchored_advance",
        ))
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(32)]
    #[kani::solver(cadical)]
    fn kani_wal_frame_roundtrip_and_framing_rejection() {
        // Valid `none` and `anchor` WAL v2 frames with arbitrary single-byte non-delimiter
        // payloads always roundtrip through `split_wal_field_ranges`, and mutating their
        // trailing LF to missing LF or CRLF always fails closed.
        let mut p = [0u8; 5];
        let mut i = 0;
        while i < 5 {
            let b: u8 = kani::any();
            kani::assume(b != b'|' && b != b'\n' && b != b'\r');
            p[i] = b;
            i += 1;
        }
        let mut a = [0u8; 3];
        let mut j = 0;
        while j < 3 {
            let b: u8 = kani::any();
            kani::assume(b != b'|' && b != b'\n' && b != b'\r');
            a[j] = b;
            j += 1;
        }
        let mode: u8 = kani::any();
        kani::assume(mode < 5);

        let mut buf = [0u8; 30];
        let len: usize;
        if mode < 3 {
            let base = [
                b'w', b'a', b'l', b'-', b'v', b'2', b'|', p[0], b'|', p[1], b'|', p[2], b'|', p[3],
                b'|', p[4], b'|', b'n', b'o', b'n', b'e',
            ];
            let mut k = 0;
            while k < base.len() {
                buf[k] = base[k];
                k += 1;
            }
            if mode == 0 {
                buf[21] = b'\n';
                len = 22;
            } else if mode == 1 {
                len = 21;
            } else {
                buf[21] = b'\r';
                buf[22] = b'\n';
                len = 23;
            }
        } else {
            let base = [
                b'w', b'a', b'l', b'-', b'v', b'2', b'|', p[0], b'|', p[1], b'|', p[2], b'|', p[3],
                b'|', p[4], b'|', b'a', b'n', b'c', b'h', b'o', b'r', b'|', a[0], b'|', a[1], b'|',
                a[2],
            ];
            let mut k = 0;
            while k < base.len() {
                buf[k] = base[k];
                k += 1;
            }
            if mode == 3 {
                buf[29] = b'\n';
                len = 30;
            } else {
                len = 29;
            }
        }

        let parsed = split_wal_field_ranges(&buf[..len]);
        kani::cover!(
            matches!(parsed, Ok(WalFieldRanges::NoneAnchor(_))),
            "wal framing reaches none-anchor acceptance"
        );
        kani::cover!(
            matches!(parsed, Ok(WalFieldRanges::SomeAnchor(_, _))),
            "wal framing reaches anchored acceptance"
        );
        kani::cover!(parsed.is_err(), "wal framing reaches rejection");
        match mode {
            0 => match parsed {
                Ok(WalFieldRanges::NoneAnchor(r)) => {
                    assert_eq!(&buf[r[0].0..r[0].1], &[p[0]]);
                    assert_eq!(&buf[r[1].0..r[1].1], &[p[1]]);
                    assert_eq!(&buf[r[2].0..r[2].1], &[p[2]]);
                    assert_eq!(&buf[r[3].0..r[3].1], &[p[3]]);
                    assert_eq!(&buf[r[4].0..r[4].1], &[p[4]]);
                }
                _ => unreachable!(),
            },
            3 => match parsed {
                Ok(WalFieldRanges::SomeAnchor(pr, ar)) => {
                    assert_eq!(&buf[pr[0].0..pr[0].1], &[p[0]]);
                    assert_eq!(&buf[pr[4].0..pr[4].1], &[p[4]]);
                    assert_eq!(&buf[ar[0].0..ar[0].1], &[a[0]]);
                    assert_eq!(&buf[ar[1].0..ar[1].1], &[a[1]]);
                    assert_eq!(&buf[ar[2].0..ar[2].1], &[a[2]]);
                }
                _ => unreachable!(),
            },
            _ => {
                assert!(parsed.is_err());
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(26)]
    #[kani::solver(cadical)]
    fn kani_wal_frame_arbitrary_input_strict_grammar() {
        // Arbitrary byte slices up to 24 bytes cover both the shortest valid `NoneAnchor`
        // (17 bytes: `wal-v2||||||none\n`) and `SomeAnchor` (22 bytes: `wal-v2||||||anchor|||\n`)
        // frames plus non-empty field bytes, and can only be accepted if they strictly match
        // single-line LF framing, version `wal-v2|`, and exact pipe/tag arity.
        let mut raw = [0u8; 24];
        let mut m = 0;
        while m < raw.len() {
            raw[m] = kani::any();
            m += 1;
        }
        let len: usize = kani::any();
        kani::assume(len <= raw.len());
        let mut accepted_none_anchor = false;
        let mut accepted_some_anchor = false;
        let mut rejected = false;
        if let Ok(parsed) = split_wal_field_ranges(&raw[..len]) {
            assert!(len >= 17);
            assert_eq!(raw[len - 1], b'\n');
            assert_eq!(&raw[..7], b"wal-v2|");
            let mut pipes = 0usize;
            let mut n = 0;
            while n + 1 < len {
                assert!(raw[n] != b'\r' && raw[n] != b'\n');
                if raw[n] == b'|' {
                    pipes += 1;
                }
                n += 1;
            }
            match parsed {
                WalFieldRanges::NoneAnchor(_) => {
                    assert_eq!(pipes, 6);
                    accepted_none_anchor = true;
                }
                WalFieldRanges::SomeAnchor(_, _) => {
                    assert!(len >= 22);
                    assert_eq!(pipes, 9);
                    accepted_some_anchor = true;
                }
            }
        } else {
            rejected = true;
        }
        kani::cover!(
            accepted_none_anchor,
            "arbitrary WAL input reaches NoneAnchor acceptance"
        );
        kani::cover!(
            accepted_some_anchor,
            "arbitrary WAL input reaches SomeAnchor acceptance"
        );
        kani::cover!(rejected, "arbitrary WAL input reaches grammar rejection");
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};

    use munio_kernel::KernelError;
    use munio_kernel::trust::AnchorAckRecord;

    use super::*;
    use crate::staging::{append_line_and_sync, fault_injection};
    use crate::{DurableReceiptJournal, LocalStagingStore, SharedDirLock};

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let base = std::env::var_os("MUNIO_TEST_TMPDIR")
            .filter(|v| !v.is_empty())
            .map_or_else(std::env::temp_dir, PathBuf::from);
        let dir = base.join(format!("munio-store-local-{label}-{pid}-{seq}"));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn sample_tenant(suffix: &str) -> Result<TenantId, LocalStoreError> {
        TenantId::parse(&format!("11111111-2222-3333-4444-5555555555{suffix}"))
            .map_err(|_| LocalStoreError::InvalidInput("test tenant"))
    }

    fn digest(byte: u8) -> Sha512Digest {
        Sha512Digest::from_bytes([byte; 64])
    }

    fn asserted_anchor(cp: &FloorCheckpoint) -> Result<AssertedAnchor, LocalStoreError> {
        AssertedAnchor::asserted_verified(cp.clone())
    }

    fn make_pending_and_ack(
        tenant: &TenantId,
        seq: u64,
        byte: u8,
    ) -> (PendingAdvance, AnchorAckState, FloorCheckpoint) {
        let d = digest(byte);
        let pending = PendingAdvance {
            tenant_id: tenant.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: seq,
            checkpoint_digest: d,
        };
        let ack = AnchorAckState::AssertedVerified(AnchorAckRecord {
            tenant_id: tenant.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: seq,
            checkpoint_digest: d,
        });
        let cp = FloorCheckpoint {
            tenant_id: tenant.clone(),
            epoch: seq,
            state_digest: d,
        };
        (pending, ack, cp)
    }

    #[test]
    fn anchored_commits_enforce_monotonicity_pending_intent_and_fail_closed_unanchored_advance()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("floor-monotonic");
        let tenant = sample_tenant("01")?;
        let mut store = LocalFloorStore::open(&dir)?;
        assert_eq!(store.root(), dir.as_path());
        assert_eq!(store.current_floor(&tenant)?, None);
        assert!(store.read_journal()?.is_empty());
        assert!(store.recover_pending()?.is_empty());

        let (p1, ack1, cp1) = make_pending_and_ack(&tenant, 1, 0x11);

        // Unanchored MonotonicFloorStore::compare_and_advance fails closed with UnsupportedOperation.
        assert!(matches!(
            store.compare_and_advance(cp1.clone()),
            Err(LocalStoreError::UnsupportedOperation(_))
        ));
        // Commit without durable pending intent fails closed with PendingIntentRequired.
        assert!(matches!(
            store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?)),
            Err(LocalStoreError::PendingIntentRequired)
        ));
        assert_eq!(store.current_floor(&tenant)?, None);

        // Record pending intent idempotently and reject conflicting digest for same sequence.
        store.record_pending_intent(&p1)?;
        store.record_pending_intent(&p1)?;
        assert_eq!(store.recover_pending()?, vec![p1.clone()]);
        let conflict_pending = PendingAdvance {
            checkpoint_digest: digest(0x99),
            ..p1.clone()
        };
        assert!(matches!(
            store.record_pending_intent(&conflict_pending),
            Err(LocalStoreError::InvalidInput(_))
        ));

        // Commit epoch 1 and verify pending intent is compacted cleanly.
        store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?))?;
        assert_eq!(store.current_floor(&tenant)?, Some(cp1.clone()));
        assert!(store.recover_pending()?.is_empty());
        assert!(!dir.join(COMMIT_WAL_FILE).exists());

        // Equal-epoch replay and downgrade are rejected fail-closed at `record_pending_intent`
        // (tenant-wide monotonic epoch rule), and non-contiguous epoch jumps are rejected on commit.
        assert!(matches!(
            store.record_pending_intent(&p1),
            Err(LocalStoreError::Kernel(KernelError::TrustFloorDowngrade {
                current: 1,
                candidate: 1
            }))
        ));
        let (p0, ack0, cp0) = make_pending_and_ack(&tenant, 0, 0x00);
        assert!(matches!(
            store.record_pending_intent(&p0),
            Err(LocalStoreError::Kernel(KernelError::TrustFloorDowngrade {
                current: 1,
                candidate: 0
            }))
        ));
        // Even if a stale intent was recorded prior to a floor advance, `commit_anchored_advance`
        // still enforces kernel monotonicity fail-closed.
        append_line_and_sync(&dir.join(PENDING_JOURNAL_FILE), &encode_pending(&p0))?;
        assert!(matches!(
            store.commit_anchored_advance(&p0, &ack0, cp0, None),
            Err(LocalStoreError::Kernel(KernelError::TrustFloorDowngrade {
                current: 1,
                candidate: 0
            }))
        ));
        fs::write(dir.join(PENDING_JOURNAL_FILE), "")?;
        let (p3, ack3, cp3) = make_pending_and_ack(&tenant, 3, 0x33);
        store.record_pending_intent(&p3)?;
        assert!(matches!(
            store.commit_anchored_advance(&p3, &ack3, cp3, None),
            Err(LocalStoreError::Kernel(
                KernelError::EpochJumpNotPermitted {
                    expected: 2,
                    candidate: 3
                }
            ))
        ));

        let (p2, ack2, cp2) = make_pending_and_ack(&tenant, 2, 0x22);
        store.record_pending_intent(&p2)?;
        store.commit_anchored_advance(&p2, &ack2, cp2.clone(), Some(&asserted_anchor(&cp2)?))?;

        let reopened = LocalFloorStore::open(&dir)?;
        assert_eq!(reopened.current_floor(&tenant)?, Some(cp2.clone()));
        assert_eq!(reopened.read_journal()?, vec![cp1, cp2]);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn anchored_two_phase_commit_validates_ack_and_pending_coordinates()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("anchored-commit");
        let tenant = sample_tenant("02")?;
        let mut store = LocalFloorStore::open(&dir)?;

        let (pending, ack, cp1) = make_pending_and_ack(&tenant, 1, 0xAA);
        store.record_pending_intent(&pending)?;
        assert_eq!(store.current_floor(&tenant)?, None);

        assert!(matches!(
            store.commit_anchored_advance(&pending, &AnchorAckState::Absent, cp1.clone(), None),
            Err(LocalStoreError::AnchorNotCommitted(AdvanceOutcome::Pending))
        ));
        assert!(matches!(
            store.commit_anchored_advance(&pending, &AnchorAckState::Uncertain, cp1.clone(), None),
            Err(LocalStoreError::AnchorNotCommitted(AdvanceOutcome::Unknown))
        ));
        let conflict_ack = AnchorAckState::AssertedVerified(AnchorAckRecord {
            tenant_id: tenant.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            checkpoint_digest: digest(0xBB),
        });
        assert!(matches!(
            store.commit_anchored_advance(&pending, &conflict_ack, cp1.clone(), None),
            Err(LocalStoreError::AnchorNotCommitted(
                AdvanceOutcome::Conflict
            ))
        ));
        let mismatch_ack = AnchorAckState::AssertedVerified(AnchorAckRecord {
            tenant_id: tenant.clone(),
            trust_root_id: 1,
            role_id: 2,
            sequence: 1,
            checkpoint_digest: digest(0xAA),
        });
        assert!(matches!(
            store.commit_anchored_advance(&pending, &mismatch_ack, cp1.clone(), None),
            Err(LocalStoreError::AnchorNotCommitted(
                AdvanceOutcome::Mismatch
            ))
        ));
        let ahead_anchor = FloorCheckpoint {
            tenant_id: tenant.clone(),
            epoch: 2,
            state_digest: digest(0xCC),
        };
        assert!(matches!(
            store.commit_anchored_advance(
                &pending,
                &ack,
                cp1.clone(),
                Some(&asserted_anchor(&ahead_anchor)?)
            ),
            Err(LocalStoreError::Kernel(KernelError::AnchorEpochAhead {
                anchor: 2,
                candidate: 1
            }))
        ));
        let other_tenant = sample_tenant("99")?;
        for mismatched in [
            FloorCheckpoint {
                tenant_id: other_tenant,
                epoch: 1,
                state_digest: digest(0xAA),
            },
            FloorCheckpoint {
                tenant_id: tenant.clone(),
                epoch: 2,
                state_digest: digest(0xAA),
            },
            FloorCheckpoint {
                tenant_id: tenant.clone(),
                epoch: 1,
                state_digest: digest(0xBB),
            },
        ] {
            assert!(matches!(
                store.commit_anchored_advance(&pending, &ack, mismatched, None),
                Err(LocalStoreError::InvalidInput(_))
            ));
        }
        assert_eq!(store.current_floor(&tenant)?, None);

        store.commit_anchored_advance(
            &pending,
            &ack,
            cp1.clone(),
            Some(&asserted_anchor(&cp1)?),
        )?;
        assert_eq!(store.current_floor(&tenant)?, Some(cp1));
        assert!(store.recover_pending()?.is_empty());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    fn wal_entry(pending: &PendingAdvance, anchor: Option<&FloorCheckpoint>) -> CommitWalEntry {
        CommitWalEntry {
            pending: pending.clone(),
            anchor: anchor.cloned(),
        }
    }

    #[test]
    fn wal_recovery_reconciles_all_mid_commit_crash_points_and_torn_journal_tail()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("wal-recovery");
        let tenant = sample_tenant("0c")?;
        let mut store = LocalFloorStore::open(&dir)?;

        // Crash point 1: `commit.wal` persisted before active floor or journal written.
        let (p1, _, cp1) = make_pending_and_ack(&tenant, 1, 0x11);
        store.record_pending_intent(&p1)?;
        fs::write(dir.join(COMMIT_WAL_FILE), encode_wal(&wal_entry(&p1, None)))?;
        let reopened1 = LocalFloorStore::open(&dir)?;
        assert_eq!(reopened1.current_floor(&tenant)?, Some(cp1.clone()));
        assert_eq!(reopened1.read_journal()?, vec![cp1.clone()]);
        assert!(reopened1.recover_pending()?.is_empty());
        assert!(!dir.join(COMMIT_WAL_FILE).exists());

        // Crash point 2: active floor updated to epoch 2, crash BEFORE `floors.journal` append.
        let (p2, _, cp2) = make_pending_and_ack(&tenant, 2, 0x22);
        store.record_pending_intent(&p2)?;
        fs::write(dir.join(COMMIT_WAL_FILE), encode_wal(&wal_entry(&p2, None)))?;
        fs::write(
            dir.join("floors").join(floor_file_name(&tenant)),
            encode_checkpoint(&cp2),
        )?;
        // Reading floor or reopening completes journal append and compacts pending idempotently.
        assert_eq!(store.current_floor(&tenant)?, Some(cp2.clone()));
        assert_eq!(store.read_journal()?, vec![cp1.clone(), cp2.clone()]);
        assert!(store.recover_pending()?.is_empty());
        assert!(!dir.join(COMMIT_WAL_FILE).exists());

        // Crash point 3: floor AND journal updated for epoch 3, crash BEFORE pending compaction/WAL delete.
        let (p3, _, cp3) = make_pending_and_ack(&tenant, 3, 0x33);
        store.record_pending_intent(&p3)?;
        fs::write(dir.join(COMMIT_WAL_FILE), encode_wal(&wal_entry(&p3, None)))?;
        fs::write(
            dir.join("floors").join(floor_file_name(&tenant)),
            encode_checkpoint(&cp3),
        )?;
        append_line_and_sync(&dir.join(FLOORS_JOURNAL_FILE), &encode_checkpoint(&cp3))?;
        let reopened3 = LocalFloorStore::open(&dir)?;
        assert_eq!(reopened3.current_floor(&tenant)?, Some(cp3.clone()));
        // Must NOT duplicate cp3 in `floors.journal`.
        assert_eq!(
            reopened3.read_journal()?,
            vec![cp1.clone(), cp2.clone(), cp3.clone()]
        );
        assert!(reopened3.recover_pending()?.is_empty());

        // Crash point 4: epoch 4 active floor written, `floors.journal` has a torn partial line
        // appended before crash -> open fails closed with `TornJournalTail`; explicit repair
        // quarantines torn bytes and replays `commit.wal` cleanly.
        let (p4, _, cp4) = make_pending_and_ack(&tenant, 4, 0x44);
        store.record_pending_intent(&p4)?;
        fs::write(dir.join(COMMIT_WAL_FILE), encode_wal(&wal_entry(&p4, None)))?;
        fs::write(
            dir.join("floors").join(floor_file_name(&tenant)),
            encode_checkpoint(&cp4),
        )?;
        let partial_tail = "v1|11111111-2222-3333-4444-55555555550c|4|truncated";
        append_line_and_sync(&dir.join(FLOORS_JOURNAL_FILE), partial_tail)?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::TornJournalTail(_))
        ));
        let repair = LocalFloorStore::repair_torn_journal_tail(&dir)?;
        assert_eq!(
            repair,
            FloorJournalRepair {
                floors_torn_bytes: Some(partial_tail.as_bytes().to_vec()),
                pending_torn_bytes: None,
            }
        );
        // Repairing again when clean is a no-op returning None for both journals.
        assert_eq!(
            LocalFloorStore::repair_torn_journal_tail(&dir)?,
            FloorJournalRepair {
                floors_torn_bytes: None,
                pending_torn_bytes: None,
            }
        );

        let reopened4 = LocalFloorStore::open(&dir)?;
        assert_eq!(reopened4.current_floor(&tenant)?, Some(cp4.clone()));
        assert_eq!(reopened4.read_journal()?, vec![cp1, cp2, cp3, cp4]);
        assert!(reopened4.recover_pending()?.is_empty());

        // Verify torn tail quarantine artifact was preserved on disk.
        let mut found_quarantine = false;
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if name.to_string_lossy().starts_with("floors.journal.torn.") {
                assert_eq!(fs::read(entry.path())?, partial_tail.as_bytes());
                found_quarantine = true;
            }
        }
        assert!(found_quarantine);

        // Torn `pending.journal` tail is also quarantined and recovered without losing committed state.
        let torn_pending = "pending-v1|11111111-2222-3333-4444-55555555550c|1|1|5|partial";
        append_line_and_sync(&dir.join(PENDING_JOURNAL_FILE), torn_pending)?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::TornJournalTail(_))
        ));
        let repair_pending = LocalFloorStore::repair_torn_journal_tail(&dir)?;
        assert_eq!(
            repair_pending,
            FloorJournalRepair {
                floors_torn_bytes: None,
                pending_torn_bytes: Some(torn_pending.as_bytes().to_vec()),
            }
        );
        assert!(LocalFloorStore::open(&dir)?.recover_pending()?.is_empty());

        // Legacy `wal-v1` records are rejected fail-closed as corrupted WAL records, and a
        // tampered anchorless `wal-v2|...|none` skipping an epoch (4 -> 6) fails closed via
        // kernel monotonicity.
        let (p6, _, _) = make_pending_and_ack(&tenant, 6, 0x66);
        let legacy_v1 = format!(
            "wal-v1|{}|{}|{}|{}|{}\n",
            p6.tenant_id.as_str(),
            p6.trust_root_id,
            p6.role_id,
            p6.sequence,
            p6.checkpoint_digest.to_hex()
        );
        fs::write(dir.join(COMMIT_WAL_FILE), legacy_v1)?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        fs::write(dir.join(COMMIT_WAL_FILE), encode_wal(&wal_entry(&p6, None)))?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::Kernel(
                KernelError::EpochJumpNotPermitted {
                    expected: 5,
                    candidate: 6
                }
            ))
        ));
        fs::remove_file(dir.join(COMMIT_WAL_FILE))?;

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn anchored_recovery_and_advance_from_absent_or_lagging_floor_and_wal_replay()
    -> Result<(), LocalStoreError> {
        let tenant = sample_tenant("0d")?;
        let (p1, ack1, cp1) = make_pending_and_ack(&tenant, 1, 0x11);
        let (_, _, cp4) = make_pending_and_ack(&tenant, 4, 0x44);
        let (p5, ack5, cp5) = make_pending_and_ack(&tenant, 5, 0x55);

        // Scenarios: (label, seed_epoch_1, anchor_checkpoint, expected_journal)
        let scenarios: [(&str, bool, &FloorCheckpoint); 4] = [
            ("absent-exact-anchor", false, &cp5),
            ("absent-anchor-successor", false, &cp4),
            ("lagging-exact-anchor", true, &cp5),
            ("lagging-anchor-successor", true, &cp4),
        ];

        for (label, seed_first, anchor) in scenarios {
            // 1. Live `commit_anchored_advance` path.
            let dir = temp_dir(&format!("live-{label}"));
            let mut store = LocalFloorStore::open(&dir)?;
            let mut expected_journal = Vec::new();
            if seed_first {
                store.record_pending_intent(&p1)?;
                store.commit_anchored_advance(
                    &p1,
                    &ack1,
                    cp1.clone(),
                    Some(&asserted_anchor(&cp1)?),
                )?;
                expected_journal.push(cp1.clone());
            }
            store.record_pending_intent(&p5)?;
            store.commit_anchored_advance(
                &p5,
                &ack5,
                cp5.clone(),
                Some(&asserted_anchor(anchor)?),
            )?;
            expected_journal.push(cp5.clone());

            assert_eq!(store.current_floor(&tenant)?, Some(cp5.clone()));
            assert_eq!(store.read_journal()?, expected_journal);
            assert!(store.recover_pending()?.is_empty());
            assert!(!dir.join(COMMIT_WAL_FILE).exists());
            let reopened = LocalFloorStore::open(&dir)?;
            assert_eq!(reopened.current_floor(&tenant)?, Some(cp5.clone()));
            assert_eq!(reopened.read_journal()?, expected_journal);
            let _ = fs::remove_dir_all(&dir);

            // 2. Crash immediately after durable `commit.wal` write (before active floor update).
            let crash_dir = temp_dir(&format!("crash-{label}"));
            let mut crash_store = LocalFloorStore::open(&crash_dir)?;
            if seed_first {
                crash_store.record_pending_intent(&p1)?;
                crash_store.commit_anchored_advance(
                    &p1,
                    &ack1,
                    cp1.clone(),
                    Some(&asserted_anchor(&cp1)?),
                )?;
            }
            crash_store.record_pending_intent(&p5)?;
            fs::write(
                crash_dir.join(COMMIT_WAL_FILE),
                encode_wal(&wal_entry(&p5, Some(anchor))),
            )?;
            drop(crash_store);

            let recovered = LocalFloorStore::open(&crash_dir)?;
            assert_eq!(recovered.current_floor(&tenant)?, Some(cp5.clone()));
            assert_eq!(recovered.read_journal()?, expected_journal);
            assert!(recovered.recover_pending()?.is_empty());
            assert!(!crash_dir.join(COMMIT_WAL_FILE).exists());
            // Reopening again after recovery stays clean and consistent.
            let reopened_after = LocalFloorStore::open(&crash_dir)?;
            assert_eq!(reopened_after.current_floor(&tenant)?, Some(cp5.clone()));
            assert_eq!(reopened_after.read_journal()?, expected_journal);
            let _ = fs::remove_dir_all(&crash_dir);
        }

        Ok(())
    }

    #[test]
    fn commit_anchored_advance_and_wal_replay_match_kernel_decision_grid()
    -> Result<(), LocalStoreError> {
        let tenant = sample_tenant("0e")?;
        let other_tenant = sample_tenant("0f")?;
        let current_options: [Option<u64>; 4] = [None, Some(1), Some(2), Some(5)];
        // (anchor_epoch, same_digest_as_candidate, same_tenant_as_candidate)
        let anchor_options: [Option<(u64, bool, bool)>; 7] = [
            None,
            Some((1, true, true)),
            Some((4, true, true)),
            Some((5, true, true)),
            Some((5, false, true)),
            Some((6, true, true)),
            Some((5, true, false)),
        ];
        let candidate_epochs: [u64; 7] = [0, 1, 2, 3, 5, 6, 7];

        for current_opt in current_options {
            for anchor_opt in anchor_options {
                for candidate_epoch in candidate_epochs {
                    let current_cp = current_opt.map(|e| FloorCheckpoint {
                        tenant_id: tenant.clone(),
                        epoch: e,
                        state_digest: digest(0x10 + (e as u8)),
                    });
                    let (pending, ack, candidate_cp) = make_pending_and_ack(
                        &tenant,
                        candidate_epoch,
                        0x80 + (candidate_epoch as u8),
                    );
                    let anchor_cp =
                        anchor_opt.map(|(a_epoch, same_digest, same_tenant)| FloorCheckpoint {
                            tenant_id: if same_tenant {
                                tenant.clone()
                            } else {
                                other_tenant.clone()
                            },
                            epoch: a_epoch,
                            state_digest: if same_digest {
                                candidate_cp.state_digest
                            } else {
                                digest(0xFE)
                            },
                        });

                    let expected = evaluate_trust_floor(
                        current_cp.as_ref(),
                        anchor_cp.as_ref(),
                        &candidate_cp,
                    );

                    // 1. Live commit agreement with `evaluate_trust_floor`.
                    let dir = temp_dir("grid-live");
                    let mut store = LocalFloorStore::open(&dir)?;
                    if let Some(ref cur) = current_cp {
                        fs::write(
                            dir.join("floors").join(floor_file_name(&tenant)),
                            encode_checkpoint(cur),
                        )?;
                        fs::write(dir.join(FLOORS_JOURNAL_FILE), encode_checkpoint(cur))?;
                    }
                    if pending.sequence <= current_cp.as_ref().map_or(0, |cur| cur.epoch) {
                        assert!(matches!(
                            store.record_pending_intent(&pending),
                            Err(LocalStoreError::Kernel(
                                KernelError::TrustFloorDowngrade { .. }
                            ))
                        ));
                        // Seed pending directly to verify `commit_anchored_advance` also matches
                        // the kernel decision grid if an older or zero pending intent exists.
                        fs::write(dir.join(PENDING_JOURNAL_FILE), encode_pending(&pending))?;
                    } else {
                        store.record_pending_intent(&pending)?;
                    }
                    let asserted_anchor_opt =
                        anchor_cp.as_ref().map(asserted_anchor).transpose()?;
                    let live_res = store.commit_anchored_advance(
                        &pending,
                        &ack,
                        candidate_cp.clone(),
                        asserted_anchor_opt.as_ref(),
                    );
                    match (&expected, &live_res) {
                        (Ok(_), Ok(())) => {
                            assert_eq!(store.current_floor(&tenant)?, Some(candidate_cp.clone()));
                            assert!(store.recover_pending()?.is_empty());
                            assert!(!dir.join(COMMIT_WAL_FILE).exists());
                        }
                        (Err(exp_err), Err(LocalStoreError::Kernel(act_err))) => {
                            assert_eq!(act_err, exp_err);
                            assert!(!dir.join(COMMIT_WAL_FILE).exists());
                            assert_eq!(store.current_floor(&tenant)?, current_cp);
                        }
                        _ => {
                            return Err(LocalStoreError::InvalidInput(
                                "live commit diverged from kernel trust floor decision",
                            ));
                        }
                    }
                    let _ = fs::remove_dir_all(&dir);

                    // 2. WAL-only restart recovery agreement with `evaluate_trust_floor`.
                    let wal_dir = temp_dir("grid-wal");
                    let mut wal_store = LocalFloorStore::open(&wal_dir)?;
                    if let Some(ref cur) = current_cp {
                        fs::write(
                            wal_dir.join("floors").join(floor_file_name(&tenant)),
                            encode_checkpoint(cur),
                        )?;
                        fs::write(wal_dir.join(FLOORS_JOURNAL_FILE), encode_checkpoint(cur))?;
                    }
                    if pending.sequence == 0
                        || current_cp
                            .as_ref()
                            .is_some_and(|cur| pending.sequence <= cur.epoch)
                    {
                        fs::write(wal_dir.join(PENDING_JOURNAL_FILE), encode_pending(&pending))?;
                    } else {
                        wal_store.record_pending_intent(&pending)?;
                    }
                    fs::write(
                        wal_dir.join(COMMIT_WAL_FILE),
                        encode_wal(&wal_entry(&pending, anchor_cp.as_ref())),
                    )?;
                    drop(wal_store);

                    let replay_res = LocalFloorStore::open(&wal_dir);
                    match (&expected, &replay_res) {
                        (Ok(_), Ok(reopened)) => {
                            assert_eq!(
                                reopened.current_floor(&tenant)?,
                                Some(candidate_cp.clone())
                            );
                            assert!(reopened.recover_pending()?.is_empty());
                            assert!(!wal_dir.join(COMMIT_WAL_FILE).exists());
                            assert_eq!(reopened.read_journal()?.last(), Some(&candidate_cp));
                        }
                        (Err(exp_err), Err(LocalStoreError::Kernel(act_err))) => {
                            assert_eq!(act_err, exp_err);
                        }
                        _ => {
                            return Err(LocalStoreError::InvalidInput(
                                "WAL replay diverged from kernel trust floor decision",
                            ));
                        }
                    }
                    let _ = fs::remove_dir_all(&wal_dir);
                }
            }
        }
        Ok(())
    }

    #[test]
    fn detects_corrupted_records_store_kind_mismatches_and_reclaims_orphan_tmps()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("floor-corrupt");
        let tenant_a = sample_tenant("0a")?;
        let tenant_b = sample_tenant("0b")?;
        let mut store = LocalFloorStore::open(&dir)?;

        // Opening another store kind on the same directory fails closed with StoreKindMismatch.
        assert!(matches!(
            DurableReceiptJournal::open(&dir),
            Err(LocalStoreError::StoreKindMismatch {
                expected: "munio-receipt-journal-v1",
                ..
            })
        ));
        assert!(matches!(
            LocalStagingStore::open(&dir),
            Err(LocalStoreError::StoreKindMismatch {
                expected: "munio-staging-store-v1",
                ..
            })
        ));

        // Only Munio-pattern orphan `.tmp.<confined>.<pid>.<seq>` regular files are reclaimed;
        // unrelated `.tmp.*` files in root are preserved, and unrelated `.tmp.*` files in
        // `floors/` fail closed instead of being silently ignored.
        fs::write(dir.join(".tmp.orphan.42.1"), b"junk")?;
        fs::write(dir.join(".tmp.unrelated"), b"keep")?;
        fs::write(dir.join("floors").join(".tmp.floor.42.2"), b"junk")?;
        let _ = LocalFloorStore::open(&dir)?;
        assert!(!dir.join(".tmp.orphan.42.1").exists());
        assert!(dir.join(".tmp.unrelated").exists());
        assert!(!dir.join("floors").join(".tmp.floor.42.2").exists());
        fs::remove_file(dir.join(".tmp.unrelated"))?;
        fs::write(dir.join("floors").join(".tmp.unrelated"), b"stray")?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        fs::remove_file(dir.join("floors").join(".tmp.unrelated"))?;

        // Tenant mismatch inside per-tenant floor file is rejected.
        let bad_owner = FloorCheckpoint {
            tenant_id: tenant_b,
            epoch: 1,
            state_digest: digest(0x44),
        };
        let path_a = dir.join("floors").join(floor_file_name(&tenant_a));
        fs::write(&path_a, encode_checkpoint(&bad_owner))?;
        assert!(matches!(
            store.current_floor(&tenant_a),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        fs::remove_file(&path_a)?;

        // Malformed checkpoint and pending/WAL encodings are rejected.
        for bad in [
            "v2|11111111-2222-3333-4444-55555555550a|1|00\n",
            "v1|not-a-uuid|1|00\n",
            "v1|11111111-2222-3333-4444-55555555550a|notanint|00\n",
            "v1|11111111-2222-3333-4444-55555555550a|1|nothex\n",
            "v1|11111111-2222-3333-4444-55555555550a|1|00|extra\n",
            "v1|11111111-2222-3333-4444-55555555550a\n",
        ] {
            assert!(matches!(
                decode_checkpoint(bad),
                Err(LocalStoreError::CorruptedRecord(_))
            ));
        }
        for bad_pending in [
            "pending-v2|11111111-2222-3333-4444-55555555550a|1|1|1|00\n",
            "pending-v1|bad|1|1|1|00\n",
            "pending-v1|11111111-2222-3333-4444-55555555550a|bad|1|1|00\n",
            "pending-v1|11111111-2222-3333-4444-55555555550a|1|bad|1|00\n",
            "pending-v1|11111111-2222-3333-4444-55555555550a|1|1|bad|00\n",
            "pending-v1|11111111-2222-3333-4444-55555555550a|1|1|1|badhex\n",
            "pending-v1|11111111-2222-3333-4444-55555555550a|1|1|1|00|extra\n",
        ] {
            assert!(matches!(
                decode_pending(bad_pending),
                Err(LocalStoreError::CorruptedRecord(_))
            ));
        }
        let valid_hex = digest(0x11).to_hex();
        for bad_wal in [
            String::from("wal-v1|no-newline"),
            String::from("\n"),
            format!("wal-v1|11111111-2222-3333-4444-55555555550a|1|1|1|{valid_hex}\n"),
            format!("wal-v1|11111111-2222-3333-4444-55555555550a|1|1|1|{valid_hex}|extra\n"),
            format!("wal-v3|11111111-2222-3333-4444-55555555550a|1|1|1|{valid_hex}|none\n"),
            format!("wal-v2|11111111-2222-3333-4444-55555555550a|1|1|1|{valid_hex}\n"),
            format!("wal-v2|11111111-2222-3333-4444-55555555550a|1|1|1|{valid_hex}|bogus\n"),
            format!("wal-v2|11111111-2222-3333-4444-55555555550a|1|1|1|{valid_hex}|none|extra\n"),
            format!(
                "wal-v2|11111111-2222-3333-4444-55555555550a|1|1|1|{valid_hex}|anchor|11111111-2222-3333-4444-55555555550a|1\n"
            ),
            format!(
                "wal-v2|11111111-2222-3333-4444-55555555550a|1|1|1|{valid_hex}|anchor|11111111-2222-3333-4444-55555555550a|1|{valid_hex}|extra\n"
            ),
            format!(
                "wal-v2|11111111-2222-3333-4444-55555555550a|1|1|1|{valid_hex}|none\nwal-v2|11111111-2222-3333-4444-55555555550a|1|1|1|{valid_hex}|none\n"
            ),
        ] {
            assert!(matches!(
                decode_wal(&bad_wal),
                Err(LocalStoreError::CorruptedRecord(_))
            ));
        }

        // Blank line in journal is CorruptedRecord; unterminated trailing line is TornJournalTail.
        fs::write(dir.join(FLOORS_JOURNAL_FILE), "\n")?;
        assert!(matches!(
            store.read_journal(),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        let unterminated = format!("v1|{}|1|{}", tenant_a.as_str(), digest(0x44).to_hex());
        fs::write(dir.join(FLOORS_JOURNAL_FILE), &unterminated)?;
        assert!(matches!(
            store.read_journal(),
            Err(LocalStoreError::TornJournalTail(_))
        ));
        fs::write(dir.join(FLOORS_JOURNAL_FILE), "")?;
        assert!(store.read_journal()?.is_empty());

        // Pending journal blank line / torn tail fail closed.
        fs::write(dir.join(PENDING_JOURNAL_FILE), "\n")?;
        assert!(matches!(
            store.recover_pending(),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        fs::write(dir.join(PENDING_JOURNAL_FILE), "pending-v1|partial")?;
        assert!(matches!(
            store.recover_pending(),
            Err(LocalStoreError::TornJournalTail(_))
        ));
        fs::write(dir.join(PENDING_JOURNAL_FILE), "")?;

        // Divergent active floor vs commit.wal fails closed on recovery.
        let (p_wal, _, _) = make_pending_and_ack(&tenant_a, 1, 0x11);
        let divergent = FloorCheckpoint {
            tenant_id: tenant_a.clone(),
            epoch: 1,
            state_digest: digest(0xEE),
        };
        fs::write(&path_a, encode_checkpoint(&divergent))?;
        fs::write(dir.join(FLOORS_JOURNAL_FILE), encode_checkpoint(&divergent))?;
        fs::write(
            dir.join(COMMIT_WAL_FILE),
            encode_wal(&wal_entry(&p_wal, None)),
        )?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::Kernel(_))
        ));
        fs::remove_file(dir.join(COMMIT_WAL_FILE))?;
        fs::remove_file(&path_a)?;
        fs::write(dir.join(FLOORS_JOURNAL_FILE), "")?;

        // Divergent journal entry vs commit.wal fails closed on recovery before mutating active floor.
        fs::write(dir.join(FLOORS_JOURNAL_FILE), encode_checkpoint(&divergent))?;
        fs::write(
            dir.join(COMMIT_WAL_FILE),
            encode_wal(&wal_entry(&p_wal, None)),
        )?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        fs::remove_file(dir.join(COMMIT_WAL_FILE))?;
        assert!(!path_a.exists());
        fs::write(dir.join(FLOORS_JOURNAL_FILE), "")?;

        // Unterminated floor file fails closed.
        let encoded_a = encode_checkpoint(&divergent);
        fs::write(&path_a, encoded_a.strip_suffix('\n').unwrap_or(&encoded_a))?;
        assert!(matches!(
            store.current_floor(&tenant_a),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        fs::remove_file(&path_a)?;

        // Non-regular journal target fails preflight before mutating active floor.
        let (p_a, ack_a, cp_a) = make_pending_and_ack(&tenant_a, 1, 0x66);
        store.record_pending_intent(&p_a)?;
        let journal_dir = dir.join(FLOORS_JOURNAL_FILE);
        let _ = fs::remove_file(&journal_dir);
        fs::create_dir_all(&journal_dir)?;
        assert!(matches!(
            store.commit_anchored_advance(&p_a, &ack_a, cp_a, None),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            store.current_floor(&tenant_a),
            Err(LocalStoreError::InvalidInput(_))
        ));
        fs::remove_dir(&journal_dir)?;
        assert_eq!(store.current_floor(&tenant_a)?, None);

        // Lock contention is surfaced cleanly.
        let _held = ExclusiveDirLock::acquire(&dir)?;
        assert!(matches!(
            store.record_pending_intent(&p_a),
            Err(LocalStoreError::LockContended)
        ));
        assert!(matches!(
            store.current_floor(&tenant_a),
            Err(LocalStoreError::LockContended)
        ));

        drop(_held);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    #[ignore = "subprocess helper"]
    fn os_lock_holder_helper_for_subprocess_crash_recovery() -> Result<(), LocalStoreError> {
        let lock_dir = std::env::var("MUNIO_TEST_LOCK_HOLDER_DIR")
            .map_err(|_| LocalStoreError::InvalidInput("missing lock holder dir env"))?;
        let _guard = ExclusiveDirLock::acquire(Path::new(&lock_dir))?;
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(b"LOCKED\n")?;
        stdout.flush()?;
        // Hold lock until parent terminates this child abruptly (simulating SIGKILL / crash).
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
        Ok(())
    }

    #[test]
    fn os_exclusive_lock_releases_automatically_after_abrupt_process_termination()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("lock-crash-recovery");
        fs::create_dir_all(&dir)?;

        let exe = std::env::current_exe()?;
        let mut child = Command::new(exe)
            .args([
                "--ignored",
                "--exact",
                "floor_store::tests::os_lock_holder_helper_for_subprocess_crash_recovery",
                "--nocapture",
            ])
            .env("MUNIO_TEST_LOCK_HOLDER_DIR", &dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;

        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(LocalStoreError::InvalidInput("missing child stdout"));
        };
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                let _ = child.kill();
                let _ = child.wait();
                return Err(LocalStoreError::InvalidInput(
                    "child exited before acquiring lock",
                ));
            }
            if line.trim() == "LOCKED" {
                break;
            }
        }

        // While child holds the OS lock, parent acquisition MUST fail with LockContended.
        assert!(matches!(
            ExclusiveDirLock::acquire(&dir),
            Err(LocalStoreError::LockContended)
        ));

        // Abruptly kill the child (Drop never runs); OS kernel releases the lock immediately.
        child.kill()?;
        let _ = child.wait()?;

        let reacquired = ExclusiveDirLock::acquire(&dir)?;
        drop(reacquired);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    #[ignore = "subprocess helper"]
    fn torn_quarantine_collision_helper_for_fresh_process() -> Result<(), LocalStoreError> {
        let store_dir = std::env::var("MUNIO_TEST_QUARANTINE_COLLISION_DIR")
            .map_err(|_| LocalStoreError::InvalidInput("missing quarantine collision dir env"))?;
        let dir = Path::new(&store_dir);
        let pid = std::process::id();
        let sentinel_path = dir.join(format!("floors.journal.torn.{pid}.0"));
        fs::write(&sentinel_path, b"prior-quarantine-sentinel")?;
        let repair = LocalFloorStore::repair_torn_journal_tail(dir)?;
        assert_eq!(
            repair.floors_torn_bytes.as_deref(),
            Some(b"v1|partial-tail-bytes".as_slice())
        );
        assert_eq!(fs::read(&sentinel_path)?, b"prior-quarantine-sentinel");
        let next_path = dir.join(format!("floors.journal.torn.{pid}.1"));
        assert_eq!(fs::read(&next_path)?, b"v1|partial-tail-bytes");
        Ok(())
    }

    #[test]
    fn public_repair_preserves_existing_quarantine_file_on_pid_seq_collision()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("public-quarantine-collision");
        let _store = LocalFloorStore::open(&dir)?;
        append_line_and_sync(&dir.join(FLOORS_JOURNAL_FILE), "v1|partial-tail-bytes")?;

        let exe = std::env::current_exe()?;
        let status = Command::new(exe)
            .args([
                "--ignored",
                "--exact",
                "floor_store::tests::torn_quarantine_collision_helper_for_fresh_process",
            ])
            .env("MUNIO_TEST_QUARANTINE_COLLISION_DIR", &dir)
            .status()?;
        assert!(status.success());

        let reopened = LocalFloorStore::open(&dir)?;
        assert!(reopened.read_journal()?.is_empty());
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn fault_injection_durability_barriers_for_pending_intents_and_wal_recovery()
    -> Result<(), LocalStoreError> {
        let _guard = fault_injection::arm();
        let dir = temp_dir("floor-fault-durability");
        let tenant = sample_tenant("f1")?;
        let mut store = LocalFloorStore::open(&dir)?;
        let (p1, ack1, cp1) = make_pending_and_ack(&tenant, 1, 0x11);
        let (p2, _, _) = make_pending_and_ack(&tenant, 2, 0x22);

        // 1. File-sync failure on `record_pending_intent`: bytes are visible on disk, but
        //    same-handle retry MUST NOT treat visible bytes as durable until file + dir sync pass.
        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            store.record_pending_intent(&p1),
            Err(LocalStoreError::Io(_))
        ));
        assert!(dir.join(PENDING_JOURNAL_FILE).exists());

        // Same-handle retry with a directory-sync failure still fails closed.
        fault_injection::fail_next_dir_syncs(1);
        assert!(matches!(
            store.record_pending_intent(&p1),
            Err(LocalStoreError::Io(_))
        ));

        // Same-handle retry once I/O recovers performs a validated atomic rewrite + file & dir sync.
        fault_injection::reset_counts();
        store.record_pending_intent(&p1)?;
        assert!(fault_injection::file_sync_successes() >= 1);
        assert!(fault_injection::dir_sync_successes() >= 1);

        // 2. Reopen handle after file-sync failure on `p2`: fresh handle has unverified durability
        //    and MUST establish file + dir sync before acknowledging `p2`.
        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            store.record_pending_intent(&p2),
            Err(LocalStoreError::Io(_))
        ));
        let mut reopened = LocalFloorStore::open(&dir)?;
        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            reopened.record_pending_intent(&p2),
            Err(LocalStoreError::Io(_))
        ));
        fault_injection::reset_counts();
        reopened.record_pending_intent(&p2)?;
        assert!(fault_injection::file_sync_successes() >= 1);
        assert!(fault_injection::dir_sync_successes() >= 1);

        // Verified duplicate on the same handle takes the fast path without rewriting or syncing.
        fault_injection::reset_counts();
        reopened.record_pending_intent(&p2)?;
        assert_eq!(fault_injection::file_sync_successes(), 0);

        // External atomic replacement of `pending.journal` (same length, new inode) invalidates
        // handle durability and forces a durable rewrite on duplicate hit.
        let pending_bytes = fs::read(dir.join(PENDING_JOURNAL_FILE))?;
        let swap_path = dir.join(".swap-pending");
        fs::write(&swap_path, &pending_bytes)?;
        fs::rename(&swap_path, dir.join(PENDING_JOURNAL_FILE))?;
        fault_injection::reset_counts();
        reopened.record_pending_intent(&p2)?;
        assert!(fault_injection::file_sync_successes() >= 1);

        // External append to `pending.journal` (same inode, larger length) invalidates handle
        // durability and forces a durable rewrite on duplicate hit for `p2`.
        let (p3_ext, _, _) = make_pending_and_ack(&tenant, 3, 0x33);
        let mut pending_file = fs::OpenOptions::new()
            .append(true)
            .open(dir.join(PENDING_JOURNAL_FILE))?;
        use std::io::Write;
        pending_file.write_all(encode_pending(&p3_ext).as_bytes())?;
        drop(pending_file);
        fault_injection::reset_counts();
        reopened.record_pending_intent(&p2)?;
        assert!(fault_injection::file_sync_successes() >= 1);

        // Failed new append clears prior durability verification so `recover_pending` and
        // duplicate `record_pending_intent` both fail closed on ongoing sync errors and re-sync
        // durably once I/O recovers instead of trusting stale cached durability.
        let (p4_fail, _, _) = make_pending_and_ack(&tenant, 4, 0x44);
        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            reopened.record_pending_intent(&p4_fail),
            Err(LocalStoreError::Io(_))
        ));
        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            reopened.recover_pending(),
            Err(LocalStoreError::Io(_))
        ));
        fault_injection::fail_next_dir_syncs(1);
        assert!(matches!(
            reopened.recover_pending(),
            Err(LocalStoreError::Io(_))
        ));
        fault_injection::reset_counts();
        let recovered_intents = reopened.recover_pending()?;
        assert_eq!(recovered_intents.len(), 4);
        assert!(fault_injection::file_sync_successes() >= 1);
        assert!(fault_injection::dir_sync_successes() >= 1);

        // Once verified durable on this handle, subsequent `recover_pending` takes the fast path.
        fault_injection::reset_counts();
        assert_eq!(reopened.recover_pending()?.len(), 4);
        assert_eq!(fault_injection::file_sync_successes(), 0);

        // Another failed append invalidates durability again before a duplicate `record_pending_intent`.
        let (p5_fail, _, _) = make_pending_and_ack(&tenant, 5, 0x55);
        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            reopened.record_pending_intent(&p5_fail),
            Err(LocalStoreError::Io(_))
        ));
        fault_injection::reset_counts();
        reopened.record_pending_intent(&p2)?;
        assert!(fault_injection::file_sync_successes() >= 1);

        // Remove `p3_ext` and `p4_fail` so `pending.journal` returns to `[p1, p2]` for WAL test.
        fs::write(
            dir.join(PENDING_JOURNAL_FILE),
            format!("{}{}", encode_pending(&p1), encode_pending(&p2)),
        )?;

        // 3. WAL recovery when active floor AND `floors.journal` bytes ALREADY match on disk:
        //    must unconditionally sync active floor, `floors/`, `floors.journal`, and compacted
        //    `pending.journal`, keeping `commit.wal` on any file-sync or directory-sync error.
        fs::write(
            dir.join("floors").join(floor_file_name(&tenant)),
            encode_checkpoint(&cp1),
        )?;
        fs::write(dir.join(FLOORS_JOURNAL_FILE), encode_checkpoint(&cp1))?;
        fs::write(
            dir.join(COMMIT_WAL_FILE),
            encode_wal(&wal_entry(&p1, Some(&cp1))),
        )?;

        // Fail file sync during WAL replay (active floor rewrite) -> WAL must stay on disk.
        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::Io(_))
        ));
        assert!(dir.join(COMMIT_WAL_FILE).exists());

        // Fail directory sync during WAL replay -> WAL must stay on disk.
        fault_injection::fail_next_dir_syncs(1);
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::Io(_))
        ));
        assert!(dir.join(COMMIT_WAL_FILE).exists());

        // Succeeding replay performs file syncs (floor + floors.journal + pending.journal) and
        // directory syncs (`floors/`, `floors.journal` dir, `pending.journal` dir, WAL unlink dir).
        fault_injection::reset_counts();
        let recovered = LocalFloorStore::open(&dir)?;
        assert!(fault_injection::file_sync_successes() >= 3);
        assert!(fault_injection::dir_sync_successes() >= 4);
        assert!(!dir.join(COMMIT_WAL_FILE).exists());
        assert_eq!(recovered.current_floor(&tenant)?, Some(cp1.clone()));
        assert_eq!(recovered.read_journal()?, vec![cp1.clone()]);
        // `p1` was compacted while `p2` (sequence 2 > epoch 1) remains pending.
        assert_eq!(recovered.recover_pending()?, vec![p2]);

        // Ensure normal commit on a clean store also still works cleanly.
        let mut clean = LocalFloorStore::open(&dir)?;
        assert!(matches!(
            clean.commit_anchored_advance(&p1, &ack1, checkpoint_from_pending(&p1), None),
            Err(LocalStoreError::PendingIntentRequired)
        ));

        // Direct WAL replay when `pending.journal` does not exist must not materialize an empty
        // `pending.journal` file.
        let no_pending_dir = temp_dir("wal-replay-no-pending");
        let _init = LocalFloorStore::open(&no_pending_dir)?;
        fs::write(
            no_pending_dir.join(COMMIT_WAL_FILE),
            encode_wal(&wal_entry(&p1, Some(&cp1))),
        )?;
        let replayed = LocalFloorStore::open(&no_pending_dir)?;
        assert_eq!(replayed.current_floor(&tenant)?, Some(cp1));
        assert!(!no_pending_dir.join(PENDING_JOURNAL_FILE).exists());
        let _ = fs::remove_dir_all(&no_pending_dir);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn tenant_wide_sequences_interleave_across_roles_and_reject_stale_or_conflicting_intents()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("tenant-wide-roles");
        let tenant = sample_tenant("f3")?;
        let mut store = LocalFloorStore::open(&dir)?;

        let make_role = |trust_root_id: u64, role_id: u64, seq: u64, byte: u8| {
            let d = digest(byte);
            let pending = PendingAdvance {
                tenant_id: tenant.clone(),
                trust_root_id,
                role_id,
                sequence: seq,
                checkpoint_digest: d,
            };
            let ack = AnchorAckState::AssertedVerified(AnchorAckRecord {
                tenant_id: tenant.clone(),
                trust_root_id,
                role_id,
                sequence: seq,
                checkpoint_digest: d,
            });
            let cp = FloorCheckpoint {
                tenant_id: tenant.clone(),
                epoch: seq,
                state_digest: d,
            };
            (pending, ack, cp)
        };

        // Interleave commits from role 1 (seq 1), role 2 (seq 2), role 1 (seq 3).
        let (r1_s1, a1_s1, cp1) = make_role(1, 1, 1, 0x11);
        store.record_pending_intent(&r1_s1)?;
        store.commit_anchored_advance(
            &r1_s1,
            &a1_s1,
            cp1.clone(),
            Some(&asserted_anchor(&cp1)?),
        )?;

        // Role 2 cannot record sequence <= current tenant floor (1).
        let (r2_stale, _, _) = make_role(1, 2, 1, 0x12);
        assert!(matches!(
            store.record_pending_intent(&r2_stale),
            Err(LocalStoreError::Kernel(KernelError::TrustFloorDowngrade {
                current: 1,
                candidate: 1
            }))
        ));

        let (r2_s2, a2_s2, cp2) = make_role(1, 2, 2, 0x22);
        store.record_pending_intent(&r2_s2)?;
        // Role 1 cannot record a conflicting intent at the same tenant sequence (2).
        let (r1_conflict_s2, _, _) = make_role(1, 1, 2, 0x22);
        assert!(matches!(
            store.record_pending_intent(&r1_conflict_s2),
            Err(LocalStoreError::InvalidInput(_))
        ));
        store.commit_anchored_advance(
            &r2_s2,
            &a2_s2,
            cp2.clone(),
            Some(&asserted_anchor(&cp2)?),
        )?;

        let (r1_s3, a1_s3, cp3) = make_role(2, 1, 3, 0x33);
        store.record_pending_intent(&r1_s3)?;
        store.commit_anchored_advance(
            &r1_s3,
            &a1_s3,
            cp3.clone(),
            Some(&asserted_anchor(&cp3)?),
        )?;

        assert_eq!(store.current_floor(&tenant)?, Some(cp3.clone()));
        assert_eq!(store.read_journal()?, vec![cp1, cp2, cp3]);
        assert!(store.recover_pending()?.is_empty());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn floor_journal_compaction_and_pending_purge_recover_at_capacity()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("floor-compaction-cap");
        let tenant = sample_tenant("f4")?;
        let (p1, ack1, cp1) = make_pending_and_ack(&tenant, 1, 0x11);
        let (p2, ack2, cp2) = make_pending_and_ack(&tenant, 2, 0x22);
        let (p3, ack3, cp3) = make_pending_and_ack(&tenant, 3, 0x33);

        // Size `max_bytes` to hold exactly 2 floor journal records (and 3 pending lines).
        let floor_line_len = encode_checkpoint(&cp1).len() as u64;
        let pending_line_len = encode_pending(&p1).len() as u64;
        let max_bytes = (floor_line_len * 2).max(pending_line_len * 2);
        let mut store = LocalFloorStore::open_with_max_bytes(&dir, max_bytes)?;

        // Compaction on an empty store is a clean no-op.
        assert_eq!(
            store.compact_floor_journal()?,
            FloorJournalCompaction {
                archived_generation: None,
                previous_entries: 0,
                retained_entries: 0,
            }
        );

        store.record_pending_intent(&p1)?;
        store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?))?;
        store.record_pending_intent(&p2)?;
        store.commit_anchored_advance(&p2, &ack2, cp2.clone(), Some(&asserted_anchor(&cp2)?))?;

        // `floors.journal` is now at exact capacity (2 lines with 1 reclaimable historical line);
        // committing epoch 3 automatically compacts `floors.journal` into `floors.journal.gen.00000001`
        // (archiving `[cp1, cp2]`, retaining `[cp2]`) and commits `cp3` cleanly.
        store.record_pending_intent(&p3)?;
        store.commit_anchored_advance(&p3, &ack3, cp3.clone(), Some(&asserted_anchor(&cp3)?))?;
        let archived = fs::read_to_string(dir.join("floors.journal.gen.00000001"))?;
        assert_eq!(
            parse_floor_journal_lines(&archived)?,
            vec![cp1, cp2.clone()]
        );
        assert_eq!(store.current_floor(&tenant)?, Some(cp3.clone()));
        assert_eq!(store.read_journal()?, vec![cp2, cp3.clone()]);

        // Explicit `compact_floor_journal()` archives `[cp2, cp3]` into gen 2 and retains `[cp3]`.
        let compaction = store.compact_floor_journal()?;
        assert_eq!(
            compaction,
            FloorJournalCompaction {
                archived_generation: Some(String::from("floors.journal.gen.00000002")),
                previous_entries: 2,
                retained_entries: 1,
            }
        );
        assert_eq!(store.read_journal()?, vec![cp3]);

        // Pending journal superseded purge: fill pending capacity with abandoned seq 4 + seq 5,
        // commit seq 5 (with external anchor at 5), and verify BOTH seq 4 and seq 5 are purged so
        // new intents at seq 6 can be recorded without exhausting capacity.
        let (p4_abandoned, _, _) = make_pending_and_ack(&tenant, 4, 0x44);
        let (p5, ack5, cp5) = make_pending_and_ack(&tenant, 5, 0x55);
        let (p6, _, _) = make_pending_and_ack(&tenant, 6, 0x66);
        store.record_pending_intent(&p4_abandoned)?;
        store.record_pending_intent(&p5)?;
        assert!(matches!(
            store.record_pending_intent(&p6),
            Err(LocalStoreError::CapacityExceeded(_))
        ));
        store.commit_anchored_advance(&p5, &ack5, cp5.clone(), Some(&asserted_anchor(&cp5)?))?;
        assert!(store.recover_pending()?.is_empty());
        // Capacity reclaimed in `pending.journal`: recording seq 6 now succeeds.
        store.record_pending_intent(&p6)?;
        assert_eq!(store.recover_pending()?, vec![p6]);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn commit_anchored_advance_freshness_policy_for_some_and_none_anchor()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("anchor-freshness-policy");
        let tenant = sample_tenant("f5")?;
        let mut store = LocalFloorStore::open(&dir)?;

        let (p1, ack1, cp1) = make_pending_and_ack(&tenant, 1, 0x11);
        store.record_pending_intent(&p1)?;

        // With `anchor: Some(ahead)`, a stale verified ack is rejected with `AnchorEpochAhead`.
        let newer_external_anchor = FloorCheckpoint {
            tenant_id: tenant.clone(),
            epoch: 4,
            state_digest: digest(0x44),
        };
        assert!(matches!(
            store.commit_anchored_advance(
                &p1,
                &ack1,
                cp1.clone(),
                Some(&asserted_anchor(&newer_external_anchor)?)
            ),
            Err(LocalStoreError::Kernel(KernelError::AnchorEpochAhead {
                anchor: 4,
                candidate: 1
            }))
        ));
        // With `anchor: Some(mismatched_digest)`, a verified ack is rejected with `AnchorDigestMismatch`.
        let mismatched_anchor = FloorCheckpoint {
            tenant_id: tenant.clone(),
            epoch: 1,
            state_digest: digest(0xFF),
        };
        assert!(matches!(
            store.commit_anchored_advance(
                &p1,
                &ack1,
                cp1.clone(),
                Some(&asserted_anchor(&mismatched_anchor)?)
            ),
            Err(LocalStoreError::Kernel(KernelError::AnchorDigestMismatch))
        ));
        // With `anchor: None`, external latest-checkpoint comparison is omitted, while verified
        // `ack` validation and local monotonic succession remain strictly enforced.
        assert!(matches!(
            store.commit_anchored_advance(&p1, &AnchorAckState::Absent, cp1.clone(), None),
            Err(LocalStoreError::AnchorNotCommitted(AdvanceOutcome::Pending))
        ));
        store.commit_anchored_advance(&p1, &ack1, cp1.clone(), None)?;
        assert_eq!(store.current_floor(&tenant)?, Some(cp1));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn repair_corrupt_wal_quarantines_undecodable_wal_only_when_state_consistent()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("repair-corrupt-wal");
        let tenant = sample_tenant("f6")?;
        let mut store = LocalFloorStore::open(&dir)?;
        let (p1, ack1, cp1) = make_pending_and_ack(&tenant, 1, 0x11);
        store.record_pending_intent(&p1)?;
        store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?))?;
        let (p2, ack2, cp2) = make_pending_and_ack(&tenant, 2, 0x22);
        store.record_pending_intent(&p2)?;
        store.commit_anchored_advance(&p2, &ack2, cp2.clone(), Some(&asserted_anchor(&cp2)?))?;

        // Fresh store with absent `floors/` directory: corrupt WAL quarantines cleanly.
        let fresh_dir = temp_dir("repair-corrupt-wal-fresh");
        let _fresh = LocalFloorStore::open(&fresh_dir)?;
        fs::remove_dir(fresh_dir.join("floors"))?;
        assert!(!fresh_dir.join("floors").exists());
        fs::write(fresh_dir.join(COMMIT_WAL_FILE), b"bad-wal-bytes")?;
        assert_eq!(
            LocalFloorStore::repair_corrupt_wal(&fresh_dir)?.as_deref(),
            Some(b"bad-wal-bytes".as_slice())
        );
        let _ = fs::remove_dir_all(&fresh_dir);

        // No WAL -> returns Ok(None).
        assert_eq!(LocalFloorStore::repair_corrupt_wal(&dir)?, None);

        // Decodable WAL -> fails closed with InvalidInput and leaves WAL intact.
        let (p3, _, cp3) = make_pending_and_ack(&tenant, 3, 0x33);
        let valid_wal = encode_wal(&wal_entry(&p3, Some(&cp3)));
        fs::write(dir.join(COMMIT_WAL_FILE), &valid_wal)?;
        assert!(matches!(
            LocalFloorStore::repair_corrupt_wal(&dir),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(dir.join(COMMIT_WAL_FILE).exists());

        // Undecodable WAL with inconsistent active floor vs `floors.journal` fails closed without
        // removing `commit.wal`.
        let corrupt_wal = b"wal-v2|corrupted-truncated-bytes";
        fs::write(dir.join(COMMIT_WAL_FILE), corrupt_wal)?;
        fs::write(
            dir.join("floors").join(floor_file_name(&tenant)),
            encode_checkpoint(&cp3),
        )?;
        assert!(matches!(
            LocalFloorStore::repair_corrupt_wal(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(dir.join(COMMIT_WAL_FILE).exists());

        // Restore active floor to `cp2` (epoch 2). Conflicting duplicate of historical epoch 1 in
        // `floors.journal` (below active epoch 2) fails closed without removing WAL.
        fs::write(
            dir.join("floors").join(floor_file_name(&tenant)),
            encode_checkpoint(&cp2),
        )?;
        let cp1_conflict = FloorCheckpoint {
            tenant_id: tenant.clone(),
            epoch: 1,
            state_digest: digest(0xFE),
        };
        let orig_journal = fs::read_to_string(dir.join(FLOORS_JOURNAL_FILE))?;
        fs::write(
            dir.join(FLOORS_JOURNAL_FILE),
            format!(
                "{}{}{}",
                encode_checkpoint(&cp1),
                encode_checkpoint(&cp1_conflict),
                encode_checkpoint(&cp2),
            ),
        )?;
        assert!(matches!(
            LocalFloorStore::repair_corrupt_wal(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(dir.join(COMMIT_WAL_FILE).exists());

        // Non-monotonic epoch regression (`[cp1, cp2, cp1]`) also fails closed without removing WAL.
        fs::write(
            dir.join(FLOORS_JOURNAL_FILE),
            format!("{orig_journal}{}", encode_checkpoint(&cp1)),
        )?;
        assert!(matches!(
            LocalFloorStore::repair_corrupt_wal(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(dir.join(COMMIT_WAL_FILE).exists());

        // Idempotent duplicate of identical historical epoch (`[cp1, cp1, cp2]`) is consistent and
        // allows quarantine.
        fs::write(
            dir.join(FLOORS_JOURNAL_FILE),
            format!(
                "{}{}{}",
                encode_checkpoint(&cp1),
                encode_checkpoint(&cp1),
                encode_checkpoint(&cp2),
            ),
        )?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        let quarantined = LocalFloorStore::repair_corrupt_wal(&dir)?;
        assert_eq!(quarantined.as_deref(), Some(corrupt_wal.as_slice()));
        assert!(!dir.join(COMMIT_WAL_FILE).exists());
        // Restore canonical `[cp1, cp2]` journal for final assertion.
        fs::write(dir.join(FLOORS_JOURNAL_FILE), &orig_journal)?;

        // Verify quarantine evidence file exists and matches exact corrupt bytes.
        let mut found = false;
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with("commit.wal.corrupt.")
            {
                assert_eq!(fs::read(entry.path())?, corrupt_wal);
                found = true;
            }
        }
        assert!(found);

        let reopened = LocalFloorStore::open(&dir)?;
        assert_eq!(reopened.current_floor(&tenant)?, Some(cp2.clone()));
        assert_eq!(reopened.read_journal()?, vec![cp1, cp2]);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn floor_and_journal_cross_check_blocks_rollback_deletion_and_tampering()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("floor-journal-cross-check");
        let tenant_a = sample_tenant("a1")?;
        let tenant_b = sample_tenant("b2")?;
        let mut store = LocalFloorStore::open(&dir)?;

        let (p1, ack1, cp1) = make_pending_and_ack(&tenant_a, 1, 0x11);
        store.record_pending_intent(&p1)?;
        store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?))?;
        let (p2, ack2, cp2) = make_pending_and_ack(&tenant_a, 2, 0x22);
        store.record_pending_intent(&p2)?;
        store.commit_anchored_advance(&p2, &ack2, cp2.clone(), Some(&asserted_anchor(&cp2)?))?;

        let floor_a_path = dir.join("floors").join(floor_file_name(&tenant_a));
        let (p3, ack3, cp3) = make_pending_and_ack(&tenant_a, 3, 0x33);
        let (p1_replay, _, _) = make_pending_and_ack(&tenant_a, 1, 0x99);

        // 1. Deleting `floors/<tenant>.floor` while `floors.journal` records epoch 2 MUST fail
        //    closed everywhere instead of resetting the floor to `None`.
        fs::remove_file(&floor_a_path)?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            store.current_floor(&tenant_a),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            store.read_journal(),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            store.record_pending_intent(&p1_replay),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            store.record_pending_intent(&p3),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            store.commit_anchored_advance(&p3, &ack3, cp3.clone(), Some(&asserted_anchor(&cp3)?)),
            Err(LocalStoreError::CorruptedRecord(_))
        ));

        // 2. Rewinding `floors/<tenant>.floor` back to epoch 1 while `floors.journal` records
        //    epoch 2 MUST fail closed everywhere with the rollback diagnostic.
        fs::write(&floor_a_path, encode_checkpoint(&cp1))?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            store.current_floor(&tenant_a),
            Err(LocalStoreError::CorruptedRecord(
                "floor journal epoch exceeds active floor file"
            ))
        ));
        assert!(matches!(
            store.read_journal(),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            store.record_pending_intent(&p2),
            Err(LocalStoreError::CorruptedRecord(
                "floor journal epoch exceeds active floor file"
            ))
        ));

        // 3. Tampering `floors/<tenant>.floor` digest at epoch 2 MUST fail closed everywhere with
        //    the digest-divergence diagnostic.
        let cp2_tampered = FloorCheckpoint {
            tenant_id: tenant_a.clone(),
            epoch: 2,
            state_digest: digest(0xFE),
        };
        fs::write(&floor_a_path, encode_checkpoint(&cp2_tampered))?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            store.current_floor(&tenant_a),
            Err(LocalStoreError::CorruptedRecord(
                "floor journal digest diverges from active floor file"
            ))
        ));
        assert!(matches!(
            store.read_journal(),
            Err(LocalStoreError::CorruptedRecord(_))
        ));

        // 3b. Advancing `floors/<tenant>.floor` ahead of `floors.journal` (epoch 3 vs journal
        //     epoch 2) MUST fail closed with the active-ahead diagnostic.
        fs::write(&floor_a_path, encode_checkpoint(&cp3))?;
        assert!(matches!(
            store.current_floor(&tenant_a),
            Err(LocalStoreError::CorruptedRecord(
                "active floor file does not match latest floor journal entry"
            ))
        ));

        // Restore `floors/<tenant_a>.floor` to canonical `cp2`.
        fs::write(&floor_a_path, encode_checkpoint(&cp2))?;

        // 4. Planting an orphan `floors/<tenant_b>.floor` missing from `floors.journal` MUST fail
        //    closed on `open`, `current_floor`, and `read_journal`.
        let (_, _, cp_b1) = make_pending_and_ack(&tenant_b, 1, 0xB1);
        let floor_b_path = dir.join("floors").join(floor_file_name(&tenant_b));
        fs::write(&floor_b_path, encode_checkpoint(&cp_b1))?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            store.current_floor(&tenant_b),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            store.read_journal(),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        fs::remove_file(&floor_b_path)?;

        // 5. Non-monotonic `floors.journal` (`[cp1, cp2, cp1]`) fails closed on `open`,
        //    `current_floor`, and `read_journal`.
        let orig_journal = fs::read_to_string(dir.join(FLOORS_JOURNAL_FILE))?;
        fs::write(
            dir.join(FLOORS_JOURNAL_FILE),
            format!("{orig_journal}{}", encode_checkpoint(&cp1)),
        )?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            store.current_floor(&tenant_a),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            store.read_journal(),
            Err(LocalStoreError::CorruptedRecord(_))
        ));

        // 5b. Duplicate equal-epoch journal entry with identical digest is accepted idempotently,
        //     while a duplicate equal-epoch entry with a conflicting digest fails closed.
        fs::write(
            dir.join(FLOORS_JOURNAL_FILE),
            format!("{orig_journal}{}", encode_checkpoint(&cp2)),
        )?;
        assert_eq!(store.current_floor(&tenant_a)?, Some(cp2.clone()));

        fs::write(
            dir.join(FLOORS_JOURNAL_FILE),
            format!("{orig_journal}{}", encode_checkpoint(&cp2_tampered)),
        )?;
        assert!(matches!(
            store.current_floor(&tenant_a),
            Err(LocalStoreError::CorruptedRecord(
                "conflicting floor journal entries for same tenant epoch"
            ))
        ));

        // Restore canonical journal and verify normal operation and epoch 3 advance succeed.
        fs::write(dir.join(FLOORS_JOURNAL_FILE), &orig_journal)?;
        let mut reopened = LocalFloorStore::open(&dir)?;
        assert_eq!(reopened.current_floor(&tenant_a)?, Some(cp2.clone()));
        assert_eq!(reopened.read_journal()?, vec![cp1, cp2]);
        reopened.record_pending_intent(&p3)?;
        reopened.commit_anchored_advance(&p3, &ack3, cp3.clone(), Some(&asserted_anchor(&cp3)?))?;
        assert_eq!(reopened.current_floor(&tenant_a)?, Some(cp3));

        // 6. A failed subsequent pending write invalidates cached durability so `recover_pending`
        //    must re-establish durability on disk rather than relying on the stale verified cache.
        let line_len = encode_pending(&p3).len() as u64;
        let bound_dir = temp_dir("pending-invalidate-on-err");
        let mut bounded = LocalFloorStore::open_with_max_bytes(&bound_dir, line_len + 8)?;
        let (pb1, _, _) = make_pending_and_ack(&tenant_b, 1, 0xA1);
        let (pb2, _, _) = make_pending_and_ack(&tenant_b, 2, 0xA2);
        bounded.record_pending_intent(&pb1)?;
        // Second append exceeds `max_bytes` AFTER `invalidate_pending_durability()` runs.
        assert!(matches!(
            bounded.record_pending_intent(&pb2),
            Err(LocalStoreError::CapacityExceeded(_))
        ));
        {
            let _guard = crate::staging::fault_injection::arm();
            crate::staging::fault_injection::fail_next_dir_syncs(1);
            assert!(matches!(
                bounded.recover_pending(),
                Err(LocalStoreError::Io(_))
            ));
        }
        assert_eq!(bounded.recover_pending()?, vec![pb1]);

        let _ = fs::remove_dir_all(&bound_dir);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn pending_queries_preserve_bytes_and_inode_and_recover_fresh_inode_on_eio()
    -> Result<(), LocalStoreError> {
        let _guard = fault_injection::arm();
        let dir = temp_dir("pending-evidence-preserve");
        let tenant = sample_tenant("e7")?;
        let _init = LocalFloorStore::open(&dir)?;
        let (p1, _, _) = make_pending_and_ack(&tenant, 1, 0x11);
        let (p2, _, _) = make_pending_and_ack(&tenant, 2, 0x22);

        let raw_pending = format!(
            "{}{}{}",
            encode_pending(&p1),
            encode_pending(&p1),
            encode_pending(&p2)
        );
        let pending_path = dir.join(PENDING_JOURNAL_FILE);
        fs::write(&pending_path, raw_pending.as_bytes())?;

        #[cfg(unix)]
        let id_before = {
            use std::os::unix::fs::MetadataExt;
            let meta = fs::symlink_metadata(&pending_path)?;
            (meta.dev(), meta.ino())
        };

        // Fresh handle `recover_pending` conservatively establishes fresh-inode durability while
        // preserving exact raw bytes (including duplicate lines) verbatim; subsequent queries and
        // duplicate `record_pending_intent` on the verified handle keep that fresh inode with zero
        // extra syncs.
        let mut fresh = LocalFloorStore::open(&dir)?;
        fault_injection::reset_counts();
        let recovered = fresh.recover_pending()?;
        assert_eq!(recovered.len(), 3);
        assert!(fault_injection::file_sync_successes() >= 1);
        assert!(fault_injection::dir_sync_successes() >= 1);
        assert_eq!(fs::read(&pending_path)?, raw_pending.as_bytes());
        #[cfg(unix)]
        let id_after_verify = {
            use std::os::unix::fs::MetadataExt;
            let meta = fs::symlink_metadata(&pending_path)?;
            let id = (meta.dev(), meta.ino());
            assert_ne!(id, id_before);
            id
        };
        fault_injection::reset_counts();
        assert_eq!(fresh.recover_pending()?.len(), 3);
        fresh.record_pending_intent(&p1)?;
        assert_eq!(fault_injection::file_sync_successes(), 0);
        assert_eq!(fault_injection::dir_sync_successes(), 0);
        assert_eq!(fs::read(&pending_path)?, raw_pending.as_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = fs::symlink_metadata(&pending_path)?;
            assert_eq!((meta.dev(), meta.ino()), id_after_verify);
        }
        drop(fresh);

        // File-sync EIO on a fresh handle fails closed without marking durable; retry succeeds via
        // a fresh inode while preserving exact raw bytes (including duplicate lines) verbatim.
        let eio_handle = LocalFloorStore::open(&dir)?;
        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            eio_handle.recover_pending(),
            Err(LocalStoreError::Io(_))
        ));
        assert_eq!(eio_handle.recover_pending()?.len(), 3);
        assert_eq!(fs::read(&pending_path)?, raw_pending.as_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = fs::symlink_metadata(&pending_path)?;
            assert_ne!((meta.dev(), meta.ino()), id_after_verify);
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn floor_store_decoders_reject_non_canonical_line_endings_and_integers()
    -> Result<(), LocalStoreError> {
        let tenant = sample_tenant("f4")?;
        let digest = Sha512Digest::from_bytes([0x66; 64]).to_hex();

        // Canonical boundary integers (`"0"` and `"10"`) succeed.
        let cp0 = decode_checkpoint(&format!("v1|{}|0|{digest}\n", tenant.as_str()))?;
        assert_eq!(cp0.epoch, 0);
        let cp10 = decode_checkpoint(&format!("v1|{}|10|{digest}\n", tenant.as_str()))?;
        assert_eq!(cp10.epoch, 10);
        let p0 = decode_pending(&format!("pending-v1|{}|0|10|0|{digest}\n", tenant.as_str()))?;
        assert_eq!((p0.trust_root_id, p0.role_id, p0.sequence), (0, 10, 0));

        // Non-canonical integers (`+1`, `-1`, `00`, `01`, `001`) fail closed across floor, pending,
        // and WAL decoders.
        for bad_int in ["+1", "-1", "00", "01", "001", ""] {
            assert!(matches!(
                decode_checkpoint(&format!("v1|{}|{bad_int}|{digest}\n", tenant.as_str())),
                Err(LocalStoreError::CorruptedRecord(_))
            ));
            assert!(matches!(
                decode_pending(&format!(
                    "pending-v1|{}|{bad_int}|1|1|{digest}\n",
                    tenant.as_str()
                )),
                Err(LocalStoreError::CorruptedRecord(_))
            ));
            assert!(matches!(
                decode_pending(&format!(
                    "pending-v1|{}|1|{bad_int}|1|{digest}\n",
                    tenant.as_str()
                )),
                Err(LocalStoreError::CorruptedRecord(_))
            ));
            assert!(matches!(
                decode_pending(&format!(
                    "pending-v1|{}|1|1|{bad_int}|{digest}\n",
                    tenant.as_str()
                )),
                Err(LocalStoreError::CorruptedRecord(_))
            ));
            assert!(matches!(
                decode_wal(&format!(
                    "wal-v2|{}|1|1|2|{digest}|anchor|{}|{bad_int}|{digest}\n",
                    tenant.as_str(),
                    tenant.as_str()
                )),
                Err(LocalStoreError::CorruptedRecord(_))
            ));
        }

        // CRLF (`\r\n`) endings fail closed across all decoders and journal parsers.
        let crlf_cp = format!("v1|{}|1|{digest}\r\n", tenant.as_str());
        assert!(matches!(
            decode_checkpoint(&crlf_cp),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            parse_floor_journal_lines(&crlf_cp),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        let crlf_pending = format!("pending-v1|{}|1|1|1|{digest}\r\n", tenant.as_str());
        assert!(matches!(
            decode_pending(&crlf_pending),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        assert!(matches!(
            parse_pending_journal_lines(&crlf_pending),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        let crlf_wal = format!("wal-v2|{}|1|1|1|{digest}|none\r\n", tenant.as_str());
        assert!(matches!(
            decode_wal(&crlf_wal),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        let valid_none_wal = format!("wal-v2|{}|1|1|1|{digest}|none\n", tenant.as_str());
        for bad_wal in [
            String::new(),
            format!("{valid_none_wal}{valid_none_wal}"),
            String::from("wal-v2\n"),
            format!("wal-v1|{}|1|1|1|{digest}|none\n", tenant.as_str()),
            format!("wal-v2|{}|1|1|1|{digest}|other\n", tenant.as_str()),
            format!("wal-v2|{}|1|1|1|{digest}|nonx\n", tenant.as_str()),
            format!("wal-v2|{}|1|1|1|{digest}|anchor\n", tenant.as_str()),
            format!(
                "wal-v2|{}|1|1|1|{digest}|anchox|{}|1|{digest}\n",
                tenant.as_str(),
                tenant.as_str()
            ),
            format!(
                "wal-v2|{}|1|1|1|{digest}|none|{}|1|{digest}\n",
                tenant.as_str(),
                tenant.as_str()
            ),
            format!(
                "wal-v2|{}|1|1|1|{digest}|anchor|{}|1|{digest}|extra\n",
                tenant.as_str(),
                tenant.as_str()
            ),
        ] {
            assert!(matches!(
                decode_wal(&bad_wal),
                Err(LocalStoreError::CorruptedRecord(_))
            ));
        }

        // Active `.floor` file rejects CRLF, multi-line content within `MAX_FLOOR_RECORD_BYTES`,
        // and oversized files exceeding `MAX_FLOOR_RECORD_BYTES`.
        let dir = temp_dir("floor-non-canonical");
        let _init = LocalFloorStore::open(&dir)?;
        let floor_path = dir.join("floors").join(floor_file_name(&tenant));
        let good_line = encode_checkpoint(&cp10);
        fs::write(&floor_path, crlf_cp.as_bytes())?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        fs::write(&floor_path, format!("{good_line}x\n").as_bytes())?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        fs::write(&floor_path, format!("{good_line}{good_line}").as_bytes())?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::InvalidInput(
                "file exceeds maximum permitted size"
            ))
        ));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn failed_pending_append_recovery_survives_intervening_successful_append_and_preserves_raw_bytes()
    -> Result<(), LocalStoreError> {
        let _guard = fault_injection::arm();
        let dir = temp_dir("pending-sticky-fresh-inode");
        let tenant = sample_tenant("e8")?;
        let (p0, _, _) = make_pending_and_ack(&tenant, 1, 0x10);
        let (p_a, _, _) = make_pending_and_ack(&tenant, 2, 0x20);
        let (p_b, _, _) = make_pending_and_ack(&tenant, 3, 0x30);
        let (p_c, _, _) = make_pending_and_ack(&tenant, 4, 0x40);
        let (p_d, _, _) = make_pending_and_ack(&tenant, 5, 0x50);
        let (p_e, _, _) = make_pending_and_ack(&tenant, 6, 0x60);

        let mut store = LocalFloorStore::open(&dir)?;
        let pending_path = dir.join(PENDING_JOURNAL_FILE);
        let seed_raw = format!("{}{}", encode_pending(&p0), encode_pending(&p0));
        fs::write(&pending_path, seed_raw.as_bytes())?;
        assert_eq!(store.recover_pending()?.len(), 2);

        #[cfg(unix)]
        let inode_before_a = {
            use std::os::unix::fs::MetadataExt;
            let m = fs::symlink_metadata(&pending_path)?;
            (m.dev(), m.ino())
        };

        // 1. Pending append A writes bytes to the existing inode and fails at `sync_file`.
        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            store.record_pending_intent(&p_a),
            Err(LocalStoreError::Io(_))
        ));

        // 2. Intervening successful append B MUST rewrite the validated raw prefix (including
        //    redundant `p0` lines and `p_a`) plus `p_b` onto a fresh inode BEFORE acknowledging B.
        fault_injection::reset_counts();
        store.record_pending_intent(&p_b)?;
        assert!(fault_injection::file_sync_successes() >= 1);
        assert!(fault_injection::dir_sync_successes() >= 1);
        let expected_after_b =
            format!("{seed_raw}{}{}", encode_pending(&p_a), encode_pending(&p_b));
        assert_eq!(fs::read(&pending_path)?, expected_after_b.as_bytes());
        #[cfg(unix)]
        let inode_after_b = {
            use std::os::unix::fs::MetadataExt;
            let m = fs::symlink_metadata(&pending_path)?;
            let id = (m.dev(), m.ino());
            assert_ne!(id, inode_before_a);
            id
        };

        // Retrying A now observes the already-recovered fresh durable inode.
        store.record_pending_intent(&p_a)?;
        assert_eq!(fs::read(&pending_path)?, expected_after_b.as_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let m = fs::symlink_metadata(&pending_path)?;
            assert_eq!((m.dev(), m.ino()), inode_after_b);
        }

        // 3. Subsequent normal append C after recovery appends in place on the healthy fresh inode.
        store.record_pending_intent(&p_c)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let m = fs::symlink_metadata(&pending_path)?;
            assert_eq!((m.dev(), m.ino()), inode_after_b);
        }

        // 4. Failed D followed by failed E keeps the fresh-inode requirement sticky so retrying D
        //    replaces the inode.
        fault_injection::fail_next_file_syncs(2);
        assert!(matches!(
            store.record_pending_intent(&p_d),
            Err(LocalStoreError::Io(_))
        ));
        assert!(matches!(
            store.record_pending_intent(&p_e),
            Err(LocalStoreError::Io(_))
        ));
        store.record_pending_intent(&p_d)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let m = fs::symlink_metadata(&pending_path)?;
            assert_ne!((m.dev(), m.ino()), inode_after_b);
        }
        let recovered = store.recover_pending()?;
        assert!(recovered.contains(&p_d));
        assert!(!recovered.contains(&p_e));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn pending_intent_per_tenant_quota_isolates_tenants_and_withdraw_archives_evidence()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("pending-quota-withdraw");
        // Zero capacity bounds fail closed.
        assert!(matches!(
            LocalFloorStore::open_with_limits(&dir, 0, 2),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            LocalFloorStore::open_with_limits(&dir, MAX_STAGED_FILE_BYTES, 0),
            Err(LocalStoreError::InvalidInput(_))
        ));

        let mut store = LocalFloorStore::open_with_limits(&dir, MAX_STAGED_FILE_BYTES, 2)?;
        let tenant_a = sample_tenant("a1")?;
        let tenant_b = sample_tenant("b1")?;

        // Withdrawing when `pending.journal` does not yet exist is a clean no-op.
        assert_eq!(
            store.withdraw_pending_intent(&tenant_a, 1)?,
            PendingIntentWithdrawal {
                archived_generation: None,
                removed_entries: 0,
                remaining_entries: 0,
            }
        );

        let (a1, a1_ack, a1_cp) = make_pending_and_ack(&tenant_a, 1, 0xA1);
        let (a2, _, _) = make_pending_and_ack(&tenant_a, 2, 0xA2);
        let (a3, _, _) = make_pending_and_ack(&tenant_a, 3, 0xA3);
        let (b1, _, _) = make_pending_and_ack(&tenant_b, 1, 0xB1);

        // Seed a redundant duplicate line for `a1` so we verify both distinct-sequence counting
        // and verbatim archive preservation on withdrawal.
        store.record_pending_intent(&a1)?;
        let pending_path = dir.join(PENDING_JOURNAL_FILE);
        let dup_raw = format!("{}{}", encode_pending(&a1), encode_pending(&a1));
        fs::write(&pending_path, dup_raw.as_bytes())?;

        // Tenant A fills its 2-intent quota (`a1`, `a2`); exact retry still succeeds, 3rd distinct
        // sequence fails closed with `CapacityExceeded`, while Tenant B remains completely
        // unaffected.
        store.record_pending_intent(&a2)?;
        store.record_pending_intent(&a1)?;
        assert!(matches!(
            store.record_pending_intent(&a3),
            Err(LocalStoreError::CapacityExceeded(_))
        ));
        store.record_pending_intent(&b1)?;

        // Withdrawing a non-matching `(tenant_a, 99)` or `(tenant_b, 2)` leaves state untouched
        // and creates no archive.
        assert_eq!(
            store.withdraw_pending_intent(&tenant_a, 99)?,
            PendingIntentWithdrawal {
                archived_generation: None,
                removed_entries: 0,
                remaining_entries: 4,
            }
        );
        assert_eq!(
            store.withdraw_pending_intent(&tenant_b, 2)?,
            PendingIntentWithdrawal {
                archived_generation: None,
                removed_entries: 0,
                remaining_entries: 4,
            }
        );

        let pre_withdraw_raw = fs::read(&pending_path)?;
        // Withdraw abandoned `(tenant_a, 1)` (removing both redundant lines while preserving
        // `(tenant_a, 2)` and `(tenant_b, 1)`).
        let withdrawal = store.withdraw_pending_intent(&tenant_a, 1)?;
        assert_eq!(
            withdrawal,
            PendingIntentWithdrawal {
                archived_generation: Some(String::from("pending.journal.gen.00000001")),
                removed_entries: 2,
                remaining_entries: 2,
            }
        );
        assert_eq!(
            fs::read(dir.join("pending.journal.gen.00000001"))?,
            pre_withdraw_raw
        );
        let remaining = store.recover_pending()?;
        assert_eq!(remaining, vec![a2.clone(), b1.clone()]);

        // Withdrawn intent cannot be committed without re-recording it, and freeing the slot
        // allows tenant A to record `a3`.
        assert!(matches!(
            store.commit_anchored_advance(&a1, &a1_ack, a1_cp, None),
            Err(LocalStoreError::PendingIntentRequired)
        ));
        store.record_pending_intent(&a3)?;
        assert!(store.recover_pending()?.contains(&a3));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn pending_sync_failure_recovery_enforces_fresh_inode_across_reopen_clone_and_second_handle()
    -> Result<(), LocalStoreError> {
        let _guard = fault_injection::arm();
        let dir = temp_dir("pending-cross-handle-recovery");
        let tenant = sample_tenant("e6")?;
        let (p0, _, _) = make_pending_and_ack(&tenant, 1, 0x10);
        let (p1, _, _) = make_pending_and_ack(&tenant, 2, 0x20);
        let (p2, _, _) = make_pending_and_ack(&tenant, 3, 0x30);
        let (p3, _, _) = make_pending_and_ack(&tenant, 4, 0x40);
        let (p4, _, _) = make_pending_and_ack(&tenant, 5, 0x50);
        let (p5, _, _) = make_pending_and_ack(&tenant, 6, 0x60);
        let (p6, _, _) = make_pending_and_ack(&tenant, 7, 0x70);
        let (p7, _, _) = make_pending_and_ack(&tenant, 8, 0x80);

        let pending_path = dir.join(PENDING_JOURNAL_FILE);
        let mut primary = LocalFloorStore::open(&dir)?;
        let seed_raw = format!("{}{}", encode_pending(&p0), encode_pending(&p0));
        fs::write(&pending_path, seed_raw.as_bytes())?;
        assert_eq!(primary.recover_pending()?.len(), 2);

        // Helper closure to snapshot `(dev, ino)` on Unix.
        #[cfg(unix)]
        let inode_of = |path: &Path| -> Result<(u64, u64), LocalStoreError> {
            use std::os::unix::fs::MetadataExt;
            let m = fs::symlink_metadata(path)?;
            Ok((m.dev(), m.ino()))
        };

        // 1. Drop and reopen after failed in-place append -> `recover_pending` replaces inode
        //    and preserves raw duplicate-bearing bytes verbatim.
        #[cfg(unix)]
        let ino1 = inode_of(&pending_path)?;
        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            primary.record_pending_intent(&p1),
            Err(LocalStoreError::Io(_))
        ));
        let expected1 = format!("{seed_raw}{}", encode_pending(&p1));
        drop(primary);
        let mut reopened = LocalFloorStore::open(&dir)?;
        assert_eq!(reopened.recover_pending()?.len(), 3);
        assert_eq!(fs::read(&pending_path)?, expected1.as_bytes());
        #[cfg(unix)]
        let ino2 = {
            let id = inode_of(&pending_path)?;
            assert_ne!(id, ino1);
            id
        };

        // 2. Clone created BEFORE failure and clone created AFTER failure both enforce fresh inode:
        //    pre-cloned handle recovers via duplicate `record_pending_intent`; post-cloned handle
        //    recovers via new `record_pending_intent`.
        let mut clone_before = reopened.clone();
        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            reopened.record_pending_intent(&p2),
            Err(LocalStoreError::Io(_))
        ));
        let expected2 = format!("{expected1}{}", encode_pending(&p2));
        let mut clone_after = reopened.clone();
        clone_before.record_pending_intent(&p2)?;
        assert_eq!(fs::read(&pending_path)?, expected2.as_bytes());
        #[cfg(unix)]
        let ino3 = {
            let id = inode_of(&pending_path)?;
            assert_ne!(id, ino2);
            id
        };

        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            clone_before.record_pending_intent(&p3),
            Err(LocalStoreError::Io(_))
        ));
        let expected3 = format!("{expected2}{}{}", encode_pending(&p3), encode_pending(&p4));
        clone_after.record_pending_intent(&p4)?;
        assert_eq!(fs::read(&pending_path)?, expected3.as_bytes());
        #[cfg(unix)]
        assert_ne!(inode_of(&pending_path)?, ino3);

        // 3. Pre-existing second handle (both unverified and pre-verified) observes another
        //    writer's failed in-place append (length growth `L1 -> L2` on the same inode) and
        //    recovers onto a fresh durable inode with raw bytes preserved verbatim.
        let dir2 = temp_dir("pending-pre-existing-handle");
        let mut h_writer = LocalFloorStore::open(&dir2)?;
        let h_reader_unverified = LocalFloorStore::open(&dir2)?;
        let p_path2 = dir2.join(PENDING_JOURNAL_FILE);
        h_writer.record_pending_intent(&p5)?;
        #[cfg(unix)]
        let ino_a = inode_of(&p_path2)?;
        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            h_writer.record_pending_intent(&p6),
            Err(LocalStoreError::Io(_))
        ));
        let expected_dir2 = format!("{}{}", encode_pending(&p5), encode_pending(&p6));
        assert_eq!(h_reader_unverified.recover_pending()?.len(), 2);
        assert_eq!(fs::read(&p_path2)?, expected_dir2.as_bytes());
        #[cfg(unix)]
        let ino_b = {
            let id = inode_of(&p_path2)?;
            assert_ne!(id, ino_a);
            id
        };
        // `h_reader_unverified` is now verified at `(ino_b, expected_dir2.len())`. Simulate an
        // in-place append of `p7` on `ino_b` whose fsync failed (leaving `ino_b` longer without
        // replacing the inode): `h_reader_unverified` must detect `len` mismatch and rewrite onto
        // a fresh durable inode `ino_c != ino_b`.
        let mut raw_append = fs::OpenOptions::new().append(true).open(&p_path2)?;
        raw_append.write_all(encode_pending(&p7).as_bytes())?;
        drop(raw_append);
        let expected_dir2_after_p7 = format!("{expected_dir2}{}", encode_pending(&p7));
        assert_eq!(h_reader_unverified.recover_pending()?.len(), 3);
        assert_eq!(fs::read(&p_path2)?, expected_dir2_after_p7.as_bytes());
        #[cfg(unix)]
        let ino_c = {
            let id = inode_of(&p_path2)?;
            assert_ne!(id, ino_b);
            id
        };
        // Subsequent new append through `h_writer` (whose cached durability was invalidated) also
        // enforces a fresh inode on the first unverified write.
        let (p8, _, _) = make_pending_and_ack(&tenant, 9, 0x90);
        let expected_dir2_after_p8 = format!("{expected_dir2_after_p7}{}", encode_pending(&p8));
        h_writer.record_pending_intent(&p8)?;
        assert_eq!(fs::read(&p_path2)?, expected_dir2_after_p8.as_bytes());
        #[cfg(unix)]
        assert_ne!(inode_of(&p_path2)?, ino_c);

        // 4. Cross-handle deletion of `pending.journal` while `h_writer` still holds cached
        //    durability metadata treats `NotFound` as unverified (`Ok(false)`) rather than an I/O
        //    error so the next `record_pending_intent` cleanly recreates the file.
        let (p9, _, _) = make_pending_and_ack(&tenant, 10, 0xA0);
        fs::remove_file(&p_path2)?;
        assert!(!h_writer.is_pending_durably_verified()?);
        h_writer.record_pending_intent(&p9)?;
        assert_eq!(h_writer.recover_pending()?, vec![p9]);

        let _ = fs::remove_dir_all(&dir2);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn repair_requires_existing_initialized_floor_store_and_atomic_generation_archive()
    -> Result<(), LocalStoreError> {
        let _guard = fault_injection::arm();
        let missing = temp_dir("repair-missing-root");
        assert!(!missing.exists());
        assert!(matches!(
            LocalFloorStore::repair_torn_journal_tail(&missing),
            Err(LocalStoreError::StoreNotFound)
        ));
        assert!(matches!(
            LocalFloorStore::repair_corrupt_wal(&missing),
            Err(LocalStoreError::StoreNotFound)
        ));
        assert!(!missing.exists());

        // Existing empty directory must fail closed with StoreNotFound without creating `.munio.lock`
        // or `.munio-store-kind`.
        let empty = temp_dir("repair-empty-root");
        fs::create_dir_all(&empty)?;
        assert!(matches!(
            LocalFloorStore::repair_torn_journal_tail(&empty),
            Err(LocalStoreError::StoreNotFound)
        ));
        assert!(matches!(
            LocalFloorStore::repair_corrupt_wal(&empty),
            Err(LocalStoreError::StoreNotFound)
        ));
        assert!(!empty.join(".munio.lock").exists());
        assert!(!empty.join(crate::staging::STORE_KIND_FILE).exists());

        // Non-directory path (regular file) fails closed with InvalidInput.
        let file_path = empty.join("not-a-dir");
        fs::write(&file_path, b"x")?;
        assert!(matches!(
            LocalFloorStore::repair_torn_journal_tail(&file_path),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            LocalFloorStore::repair_corrupt_wal(&file_path),
            Err(LocalStoreError::InvalidInput(_))
        ));

        // Symlink root must be rejected without following.
        #[cfg(unix)]
        {
            let target_dir = temp_dir("repair-symlink-target");
            let _store = LocalFloorStore::open(&target_dir)?;
            let symlink_root = empty.join("symlink-root");
            std::os::unix::fs::symlink(&target_dir, &symlink_root)?;
            assert!(matches!(
                LocalFloorStore::repair_torn_journal_tail(&symlink_root),
                Err(LocalStoreError::InvalidInput(_))
            ));
            assert!(matches!(
                LocalFloorStore::repair_corrupt_wal(&symlink_root),
                Err(LocalStoreError::InvalidInput(_))
            ));
            let _ = fs::remove_dir_all(&target_dir);
        }

        // Failed `sync_file` during `compact_floor_journal` generation archival must not leave a
        // truncated `.gen.00000001` archive or orphaned temp file behind.
        let compact_dir = temp_dir("atomic-gen-archive");
        let tenant = sample_tenant("f9")?;
        let mut store = LocalFloorStore::open(&compact_dir)?;
        let (p1, ack1, cp1) = make_pending_and_ack(&tenant, 1, 0x11);
        store.record_pending_intent(&p1)?;
        store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?))?;
        let (p2, ack2, cp2) = make_pending_and_ack(&tenant, 2, 0x22);
        store.record_pending_intent(&p2)?;
        store.commit_anchored_advance(&p2, &ack2, cp2.clone(), Some(&asserted_anchor(&cp2)?))?;

        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            store.compact_floor_journal(),
            Err(LocalStoreError::Io(_))
        ));
        assert!(!compact_dir.join("floors.journal.gen.00000001").exists());
        for entry in fs::read_dir(&compact_dir)? {
            let name = entry?.file_name();
            let s = name.to_string_lossy();
            assert!(!s.starts_with(".tmp."), "leaked temp file {s}");
        }
        // Retry without fault publishes generation 1 cleanly.
        let compaction = store.compact_floor_journal()?;
        assert_eq!(
            compaction.archived_generation.as_deref(),
            Some("floors.journal.gen.00000001")
        );
        assert!(compact_dir.join("floors.journal.gen.00000001").exists());

        let _ = fs::remove_dir_all(&compact_dir);
        let _ = fs::remove_dir_all(&empty);
        Ok(())
    }

    #[test]
    fn unchanged_floor_reads_use_shared_lock_and_bounded_io() -> Result<(), LocalStoreError> {
        let dir = temp_dir("floor-bounded-reads");
        let tenant = sample_tenant("81")?;
        let mut store = LocalFloorStore::open(&dir)?;

        // Commit 40 advances (~7 KiB in `floors.journal`, > 1 verification chunk).
        let mut latest = None;
        for epoch in 1..=40u64 {
            let (pending, ack, cp) = make_pending_and_ack(&tenant, epoch, (epoch & 0xff) as u8);
            store.record_pending_intent(&pending)?;
            store.commit_anchored_advance(
                &pending,
                &ack,
                cp.clone(),
                Some(&asserted_anchor(&cp)?),
            )?;
            latest = Some(cp);
        }
        let journal_len = fs::metadata(dir.join(FLOORS_JOURNAL_FILE))?.len();
        assert!(journal_len > crate::staging::VERIFICATION_CHUNK_BYTES);

        // Concurrent reader lock (`SharedDirLock`) does NOT block `current_floor`, `read_journal`,
        // or `journal_status` when no `commit.wal` is pending.
        let shared = SharedDirLock::acquire(&dir)?;
        assert_eq!(store.current_floor(&tenant)?, latest);
        #[cfg(unix)]
        assert!(
            store.last_floor_sync_bytes_read()? <= crate::staging::VERIFICATION_CHUNK_BYTES,
            "unchanged current_floor read {} bytes > 4096",
            store.last_floor_sync_bytes_read()?
        );
        #[cfg(not(unix))]
        assert!(store.last_floor_sync_bytes_read()? <= journal_len);
        assert_eq!(store.read_journal()?.len(), 40);
        let status = store.journal_status()?;
        assert_eq!(status.active_bytes, journal_len);
        drop(shared);

        // External append from a second handle triggers incremental sync on the first handle.
        let mut peer = LocalFloorStore::open(&dir)?;
        let (p41, ack41, cp41) = make_pending_and_ack(&tenant, 41, 0x41);
        peer.record_pending_intent(&p41)?;
        peer.commit_anchored_advance(&p41, &ack41, cp41.clone(), Some(&asserted_anchor(&cp41)?))?;
        assert_eq!(store.current_floor(&tenant)?, Some(cp41.clone()));
        assert_eq!(store.current_floor(&tenant)?, Some(cp41));
        #[cfg(unix)]
        assert!(store.last_floor_sync_bytes_read()? <= crate::staging::VERIFICATION_CHUNK_BYTES);

        // In-place corruption in `floors.journal` is detected by rolling chunk verification.
        let mut raw = fs::read(dir.join(FLOORS_JOURNAL_FILE))?;
        raw[5000] = b'!';
        fs::write(dir.join(FLOORS_JOURNAL_FILE), &raw)?;
        let chunks =
            usize::try_from(journal_len.div_ceil(crate::staging::VERIFICATION_CHUNK_BYTES))
                .unwrap_or(8);
        let mut detected = false;
        for _ in 0..=chunks {
            if matches!(
                store.current_floor(&tenant),
                Err(LocalStoreError::CorruptedRecord(_))
            ) {
                detected = true;
                break;
            }
        }
        assert!(
            detected,
            "rolling chunk verification must detect in-place floor journal corruption"
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn floor_reserved_tenant_capacity_isolates_many_tenants_on_pending_intents()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("floor-reserved-tenants");
        let probe_tenant = sample_tenant("01")?;
        let worst_pending = PendingAdvance {
            tenant_id: probe_tenant.clone(),
            trust_root_id: u64::MAX,
            role_id: u64::MAX,
            sequence: u64::MAX,
            checkpoint_digest: Sha512Digest::from_bytes([0xab; 64]),
        };
        assert_eq!(
            encode_pending(&worst_pending).len() as u64,
            MAX_PENDING_RECORD_BYTES
        );
        let worst_floor = FloorCheckpoint {
            tenant_id: probe_tenant,
            epoch: u64::MAX,
            state_digest: Sha512Digest::from_bytes([0xcd; 64]),
        };
        assert_eq!(
            encode_checkpoint(&worst_floor).len() as u64,
            MAX_FLOOR_RECORD_BYTES
        );

        // Invalid or oversubscribed tenant limits fail closed at open time.
        assert!(matches!(
            LocalFloorStore::open_with_tenant_limits(&dir, 0, 2, 2),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            LocalFloorStore::open_with_tenant_limits(&dir, 4096, 2, 0),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            LocalFloorStore::open_with_tenant_limits(&dir, MAX_PENDING_RECORD_BYTES * 4 - 1, 2, 2,),
            Err(LocalStoreError::InvalidInput(_))
        ));

        // Reserve capacity for 4 tenants x 3 worst-case pending intents each.
        let reserved_bytes = MAX_PENDING_RECORD_BYTES * 4 * 3;
        let mut store = LocalFloorStore::open_with_tenant_limits(&dir, reserved_bytes, 3, 4)?;
        let tenants: Vec<TenantId> = (1..=5u8)
            .map(|i| sample_tenant(&format!("{i:02x}")))
            .collect::<Result<_, _>>()?;
        // Seed 20-digit base floors for the 4 admitted tenants so subsequent `+1..=+3` intents
        // exercise exact worst-case 240-byte records within `MAX_ANCHORED_EPOCH_ADVANCE`.
        let base_20_digit_epoch: u64 = 10_000_000_000_000_000_000;
        let mut seeded_journal = String::new();
        for (t_idx, t) in tenants[..4].iter().enumerate() {
            let base_cp = FloorCheckpoint {
                tenant_id: t.clone(),
                epoch: base_20_digit_epoch,
                state_digest: Sha512Digest::from_bytes([(t_idx as u8) + 0xA0; 64]),
            };
            let encoded = encode_checkpoint(&base_cp);
            assert_eq!(encoded.len() as u64, MAX_FLOOR_RECORD_BYTES);
            fs::write(dir.join("floors").join(floor_file_name(t)), &encoded)?;
            seeded_journal.push_str(&encoded);
        }
        fs::write(dir.join(FLOORS_JOURNAL_FILE), &seeded_journal)?;

        // Tenants 0..3 fill 100% of their pending quota with worst-case 240-byte committable intents.
        for (t_idx, t) in tenants[..3].iter().enumerate() {
            for seq in 1..=3u64 {
                let p = PendingAdvance {
                    tenant_id: t.clone(),
                    trust_root_id: u64::MAX,
                    role_id: u64::MAX,
                    sequence: base_20_digit_epoch + seq,
                    checkpoint_digest: Sha512Digest::from_bytes([(t_idx as u8) + 1; 64]),
                };
                assert_eq!(encode_pending(&p).len() as u64, MAX_PENDING_RECORD_BYTES);
                store.record_pending_intent(&p)?;
            }
        }

        // Over-ceiling `u64::MAX` and `MAX_ADMITTED_FLOOR_EPOCH + 1` sequences are rejected at
        // intake so tenants cannot burn quota on uncommittable intents.
        for bad_seq in [MAX_ADMITTED_FLOOR_EPOCH + 1, u64::MAX] {
            let uncommittable = PendingAdvance {
                tenant_id: tenants[3].clone(),
                trust_root_id: u64::MAX,
                role_id: u64::MAX,
                sequence: bad_seq,
                checkpoint_digest: Sha512Digest::from_bytes([0x44; 64]),
            };
            assert!(matches!(
                store.record_pending_intent(&uncommittable),
                Err(LocalStoreError::InvalidInput(_))
            ));
        }

        // Tenant 3 (4th admitted slot) STILL gets all 3 worst-case pending intents cleanly.
        for seq in 1..=3u64 {
            let p = PendingAdvance {
                tenant_id: tenants[3].clone(),
                trust_root_id: u64::MAX,
                role_id: u64::MAX,
                sequence: base_20_digit_epoch + seq,
                checkpoint_digest: Sha512Digest::from_bytes([0x44; 64]),
            };
            assert_eq!(encode_pending(&p).len() as u64, MAX_PENDING_RECORD_BYTES);
            store.record_pending_intent(&p)?;
        }

        // Tenant 4 (5th tenant beyond `max_tenants = 4`) is rejected fail-closed.
        let (extra, _, _) = make_pending_and_ack(&tenants[4], 1, 0x55);
        assert!(matches!(
            store.record_pending_intent(&extra),
            Err(LocalStoreError::CapacityExceeded(_))
        ));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn quarantine_unrelated_floor_entries_recovers_dot_files_while_failing_closed_on_ambiguous()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("floor-unrelated-quarantine");
        let tenant = sample_tenant("91")?;
        let mut store = LocalFloorStore::open(&dir)?;
        let (p1, ack1, cp1) = make_pending_and_ack(&tenant, 1, 0x11);
        store.record_pending_intent(&p1)?;
        store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?))?;
        drop(store);

        // Plant macOS `.DS_Store` inside `floors/`: normal open & read MUST fail closed.
        let ds_store = dir.join("floors").join(".DS_Store");
        fs::write(&ds_store, b"finder-metadata-bytes")?;
        assert!(matches!(
            LocalFloorStore::open(&dir),
            Err(LocalStoreError::CorruptedRecord(_))
        ));

        // Explicit quarantine moves `.DS_Store` out to root quarantine without losing committed floor.
        let report = LocalFloorStore::quarantine_unrelated_floor_entries(&dir)?;
        assert_eq!(report.quarantined_names, vec![String::from(".DS_Store")]);
        assert!(!ds_store.exists());
        let quarantined_files: Vec<_> = fs::read_dir(&dir)?
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("floors.unrelated.quarantine.")
            })
            .collect();
        assert_eq!(quarantined_files.len(), 1);
        assert_eq!(
            fs::read(quarantined_files[0].path())?,
            b"finder-metadata-bytes"
        );

        // Reopen succeeds cleanly and committed floor is intact.
        let reopened = LocalFloorStore::open(&dir)?;
        assert_eq!(reopened.current_floor(&tenant)?, Some(cp1));
        drop(reopened);

        // Quarantine on clean `floors/` is a clean no-op.
        let noop = LocalFloorStore::quarantine_unrelated_floor_entries(&dir)?;
        assert!(noop.quarantined_names.is_empty());

        // Floor-like, staging-like, non-dot, and directory entries MUST fail closed without
        // mutating `floors/` even if a valid `.DS_Store` is present alongside them.
        for (label, file_name, is_dir) in [
            ("floor-like", ".hidden.floor", false),
            ("tmp-like", ".tmp.foreign", false),
            ("munio-like", ".munio-extra", false),
            ("plain-non-dot", "stray.txt", false),
            ("dot-dir", ".hidden-dir", true),
        ] {
            fs::write(&ds_store, b"keep-me-until-all-valid")?;
            let bad = dir.join("floors").join(file_name);
            if is_dir {
                fs::create_dir(&bad)?;
            } else {
                fs::write(&bad, b"bad")?;
            }
            assert!(
                matches!(
                    LocalFloorStore::quarantine_unrelated_floor_entries(&dir),
                    Err(LocalStoreError::CorruptedRecord(_))
                ),
                "expected fail-closed for {label}"
            );
            assert!(
                ds_store.exists(),
                "all-or-nothing quarantine must not move .DS_Store when {label} fails validation"
            );
            if is_dir {
                fs::remove_dir(&bad)?;
            } else {
                fs::remove_file(&bad)?;
            }
            fs::remove_file(&ds_store)?;
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn floor_journal_status_and_proactive_compact_if_needed_prevent_hard_stop()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("floor-high-water-compact");
        let t1 = sample_tenant("a1")?;
        let t2 = sample_tenant("a2")?;
        let (p1, ack1, cp1) = make_pending_and_ack(&t1, 1, 0x11);
        let floor_line_len = encode_checkpoint(&cp1).len() as u64;
        // Budget for 5 floor lines (~950 bytes); 80% high-water = 4 lines.
        let max_bytes = floor_line_len * 5;
        let mut store = LocalFloorStore::open_with_max_bytes(&dir, max_bytes)?;

        // Empty store: below high-water, compact_if_needed is None.
        let s0 = store.journal_status()?;
        assert_eq!(s0.active_bytes, 0);
        assert_eq!(s0.high_water_bytes, (max_bytes * 80) / 100);
        assert_eq!(s0.tenant_count, 0);
        assert!(!s0.compaction_recommended);
        assert!(!s0.retained_exceeds_high_water);
        assert_eq!(store.compact_if_needed()?, None);

        // Commit 3 advances for t1 (60% utilization): still below 80% high-water.
        store.record_pending_intent(&p1)?;
        store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?))?;
        for epoch in 2..=3u64 {
            let (p, ack, cp) = make_pending_and_ack(&t1, epoch, epoch as u8);
            store.record_pending_intent(&p)?;
            store.commit_anchored_advance(&p, &ack, cp.clone(), Some(&asserted_anchor(&cp)?))?;
        }
        let s3 = store.journal_status()?;
        assert_eq!(s3.active_bytes, floor_line_len * 3);
        assert_eq!(s3.retained_bytes, floor_line_len);
        assert_eq!(s3.reclaimable_bytes, floor_line_len * 2);
        assert!(!s3.compaction_recommended);
        assert_eq!(store.compact_if_needed()?, None);

        // Commit 4th advance (80% utilization >= high-water): early warning triggers!
        let (p4, ack4, cp4) = make_pending_and_ack(&t1, 4, 0x44);
        store.record_pending_intent(&p4)?;
        store.commit_anchored_advance(&p4, &ack4, cp4.clone(), Some(&asserted_anchor(&cp4)?))?;
        let s4 = store.journal_status()?;
        assert!(s4.compaction_recommended);
        assert!(!s4.retained_exceeds_high_water);
        assert_eq!(s4.reclaimable_bytes, floor_line_len * 3);

        // `compact_if_needed` archives generation 1 and reclaims historical entries cleanly.
        let compacted = store.compact_if_needed()?;
        assert_eq!(
            compacted,
            Some(FloorJournalCompaction {
                archived_generation: Some(String::from("floors.journal.gen.00000001")),
                previous_entries: 4,
                retained_entries: 1,
            })
        );
        assert_eq!(store.current_floor(&t1)?, Some(cp4));
        let s_after = store.journal_status()?;
        assert_eq!(s_after.active_bytes, floor_line_len);
        assert_eq!(s_after.reclaimable_bytes, 0);
        assert!(!s_after.compaction_recommended);
        assert_eq!(store.compact_if_needed()?, None);

        // When retained latest checkpoints themselves reach high-water (zero reclaimable bytes),
        // `retained_exceeds_high_water` is `true` while `compaction_recommended` stays `false` so
        // `compact_if_needed` does not churn empty archives.
        let tight_dir = temp_dir("floor-retained-high-water");
        let tight_max = (MAX_PENDING_RECORD_BYTES * 2)
            .max(MAX_FLOOR_RECORD_BYTES * 3)
            .max(floor_line_len * 2);
        let mut tight = LocalFloorStore::open_with_tenant_limits(&tight_dir, tight_max, 1, 2)?;
        let (ta_p, ta_ack, ta_cp) = make_pending_and_ack(&t1, 1, 0x01);
        let (tb_p, tb_ack, tb_cp) = make_pending_and_ack(&t2, 1, 0x02);
        tight.record_pending_intent(&ta_p)?;
        tight.commit_anchored_advance(
            &ta_p,
            &ta_ack,
            ta_cp.clone(),
            Some(&asserted_anchor(&ta_cp)?),
        )?;
        tight.record_pending_intent(&tb_p)?;
        tight.commit_anchored_advance(
            &tb_p,
            &tb_ack,
            tb_cp.clone(),
            Some(&asserted_anchor(&tb_cp)?),
        )?;
        // Reopen with tight max_bytes = floor_line_len * 2 (2 retained tenants = 100% >= 80%).
        let mut tight_reopened =
            LocalFloorStore::open_with_max_bytes_and_tenants(&tight_dir, floor_line_len * 2, 2)?;
        let st = tight_reopened.journal_status()?;
        assert_eq!(st.tenant_count, 2);
        assert_eq!(st.high_water_bytes, ((floor_line_len * 2) * 80) / 100);
        assert_eq!(st.reclaimable_bytes, 0);
        assert!(st.retained_exceeds_high_water);
        assert!(!st.compaction_recommended);
        assert_eq!(tight_reopened.compact_if_needed()?, None);
        // Explicit compaction when already compacted to latest checkpoints is a no-op without
        // churning redundant generation archives.
        let exact_compact = tight_reopened.compact_floor_journal()?;
        assert_eq!(exact_compact.archived_generation, None);
        assert_eq!(exact_compact.retained_entries, 2);
        assert!(list_generation_files(&tight_dir, FLOORS_JOURNAL_FILE)?.is_empty());

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&tight_dir);
        Ok(())
    }

    #[test]
    fn floor_store_boundaries_cache_modes_and_quarantine_edges() -> Result<(), LocalStoreError> {
        // 1. Direct edge cases for `is_quarantinable_unrelated_dot_entry`.
        assert!(is_quarantinable_unrelated_dot_entry(".DS_Store"));
        assert!(is_quarantinable_unrelated_dot_entry("._appledouble"));
        assert!(!is_quarantinable_unrelated_dot_entry("."));
        assert!(!is_quarantinable_unrelated_dot_entry(".."));
        assert!(!is_quarantinable_unrelated_dot_entry("plain"));
        assert!(!is_quarantinable_unrelated_dot_entry(".a/b"));
        assert!(!is_quarantinable_unrelated_dot_entry(".a\\b"));
        assert!(!is_quarantinable_unrelated_dot_entry(".a\0b"));
        assert!(!is_quarantinable_unrelated_dot_entry(".hidden.floor"));
        assert!(!is_quarantinable_unrelated_dot_entry(".tmp.foreign"));
        assert!(!is_quarantinable_unrelated_dot_entry(".munio-store-kind"));

        // 2. Exact math and fail-closed rejection for `derive_max_floor_tenants`.
        assert_eq!(derive_max_floor_tenants(2_400, 2)?, 5);
        assert_eq!(
            derive_max_floor_tenants(MAX_PENDING_RECORD_BYTES * 2, 2)?,
            1
        );
        assert!(matches!(
            derive_max_floor_tenants(MAX_FLOOR_RECORD_BYTES * 2 - 1, 1),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert_eq!(derive_max_floor_tenants(MAX_FLOOR_RECORD_BYTES * 2, 1)?, 1);
        assert_eq!(
            derive_max_floor_tenants(MAX_FLOOR_RECORD_BYTES * 3 - 1, 1)?,
            1
        );
        assert_eq!(derive_max_floor_tenants(MAX_FLOOR_RECORD_BYTES * 3, 1)?, 2);
        assert!(matches!(
            derive_max_floor_tenants(0, 2),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            derive_max_floor_tenants(1_900, 0),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            derive_max_floor_tenants(MAX_PENDING_RECORD_BYTES * 2 - 1, 2),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            derive_max_floor_tenants(MAX_STAGED_FILE_BYTES, usize::MAX),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            LocalFloorStore::open_with_limits(
                temp_dir("floor-undersized-limits"),
                MAX_PENDING_RECORD_BYTES * 2 - 1,
                2
            ),
            Err(LocalStoreError::InvalidInput(_))
        ));

        // 3. Individual zero bounds and exact capacity boundary on `open_with_tenant_limits`.
        let dir = temp_dir("floor-boundaries-and-cache");
        let req = MAX_PENDING_RECORD_BYTES * 2 * 2;
        assert!(matches!(
            LocalFloorStore::open_with_tenant_limits(&dir, 0, 2, 2),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            LocalFloorStore::open_with_tenant_limits(&dir, req, 0, 2),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            LocalFloorStore::open_with_tenant_limits(&dir, req, 2, 0),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            LocalFloorStore::open_with_tenant_limits(&dir, req - 1, 2, 2),
            Err(LocalStoreError::InvalidInput(_))
        ));
        let mut store = LocalFloorStore::open_with_tenant_limits(&dir, req, 2, 2)?;
        let reader = LocalFloorStore::open_with_tenant_limits(&dir, req, 2, 2)?;

        let t1 = sample_tenant("c1")?;
        let t2 = sample_tenant("c2")?;
        let t3 = sample_tenant("c3")?;

        // 4. Cache invalidation & exact sync mode transitions on Unix.
        // Empty store -> external commit via `store` -> `reader` (whose `synced_len == 0`) MUST
        // perform a full reload (never incremental from empty).
        let (p1, ack1, cp1) = make_pending_and_ack(&t1, 1, 0x11);
        store.record_pending_intent(&p1)?;
        store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?))?;
        assert_eq!(reader.current_floor(&t1)?, Some(cp1.clone()));
        let (noop0, inc0, full0) = reader.floor_sync_stats()?;
        assert_eq!((noop0, inc0, full0), (0, 0, 1));

        // Unchanged read uses Fast Path 1 (noop sync).
        assert_eq!(reader.current_floor(&t1)?, Some(cp1.clone()));
        #[cfg(unix)]
        assert_eq!(reader.floor_sync_stats()?, (1, 0, 1));

        // Explicit `invalidate_floor_cache` clears cached state so the next read reloads fully.
        reader.invalidate_floor_cache()?;
        assert_eq!(reader.lock_floor_cache()?.synced_len, 0);
        assert!(reader.lock_floor_cache()?.latest_by_tenant.is_empty());
        assert_eq!(reader.current_floor(&t1)?, Some(cp1.clone()));
        #[cfg(unix)]
        assert_eq!(reader.floor_sync_stats()?, (1, 0, 2));

        // Second handle appends epoch 2 on the same inode -> `reader` uses Fast Path 2
        // (incremental sync).
        let (p2, ack2, cp2) = make_pending_and_ack(&t1, 2, 0x22);
        store.record_pending_intent(&p2)?;
        store.commit_anchored_advance(&p2, &ack2, cp2.clone(), Some(&asserted_anchor(&cp2)?))?;
        assert_eq!(reader.current_floor(&t1)?, Some(cp2.clone()));
        #[cfg(unix)]
        assert_eq!(reader.floor_sync_stats()?, (1, 1, 2));

        // External inode replacement at larger length (rewrite journal to a new inode with a
        // fresh extra entry via staging + rename) MUST fall back to full reload (never
        // incremental across different inodes).
        let (p3, ack3, cp3) = make_pending_and_ack(&t1, 3, 0x33);
        store.record_pending_intent(&p3)?;
        store.commit_anchored_advance(&p3, &ack3, cp3.clone(), Some(&asserted_anchor(&cp3)?))?;
        let journal_bytes = fs::read(dir.join(FLOORS_JOURNAL_FILE))?;
        let _ = atomic_write_raw_unchecked(&dir, FLOORS_JOURNAL_FILE, &journal_bytes, req)?;
        assert_eq!(reader.current_floor(&t1)?, Some(cp3.clone()));
        #[cfg(unix)]
        assert_eq!(reader.floor_sync_stats()?, (1, 1, 3));

        // External same-length rewrite on a new inode (stamp changes, length equal) MUST fall
        // back to full reload (neither noop nor incremental).
        let _ = atomic_write_raw_unchecked(&dir, FLOORS_JOURNAL_FILE, &journal_bytes, req)?;
        assert_eq!(reader.current_floor(&t1)?, Some(cp3.clone()));
        #[cfg(unix)]
        assert_eq!(reader.floor_sync_stats()?, (1, 1, 4));

        // External same-length in-place rewrite on the SAME inode (mtime changes, `(dev, ino)`
        // and `file_len` stay equal) MUST ALSO fall back to full reload rather than entering
        // Fast Path 2 (`incremental_syncs` stays `1`, `full_reloads` increments to `5`).
        {
            let f = fs::OpenOptions::new()
                .write(true)
                .open(dir.join(FLOORS_JOURNAL_FILE))?;
            f.set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(10))?;
            f.sync_all()?;
        }
        assert_eq!(reader.current_floor(&t1)?, Some(cp3.clone()));
        #[cfg(unix)]
        assert_eq!(reader.floor_sync_stats()?, (1, 1, 5));

        // External same-inode prefix mutation + append MUST reject prefix hash mismatch and fall
        // back to full reload (catching the corrupted prefix).
        {
            let mut tampered = journal_bytes.clone();
            let first_digest_pos = tampered
                .iter()
                .rposition(|&b| b == b'|')
                .unwrap_or(0)
                .saturating_sub(1);
            // Corrupt an early byte in line 1's version tag and append a valid-looking extra line.
            tampered[0] = b'X';
            let _ = first_digest_pos;
            tampered.extend_from_slice(encode_checkpoint(&cp3).as_bytes());
            let mut f = fs::OpenOptions::new()
                .write(true)
                .open(dir.join(FLOORS_JOURNAL_FILE))?;
            std::io::Write::write_all(&mut f, &tampered)?;
            f.sync_all()?;
        }
        assert!(matches!(
            reader.current_floor(&t1),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        // Restore clean journal bytes.
        let _ = atomic_write_raw_unchecked(&dir, FLOORS_JOURNAL_FILE, &journal_bytes, req)?;
        assert_eq!(reader.current_floor(&t1)?, Some(cp3.clone()));

        // Exact `file_len == max_bytes` succeeds in `sync_cached_journal_latest_for_tenant_locked`
        // while `file_len == max_bytes + 1` returns `CapacityExceeded`.
        let exact_len = journal_bytes.len() as u64;
        let exact_store = LocalFloorStore::open_with_max_bytes(&dir, exact_len)?;
        assert_eq!(exact_store.current_floor(&t1)?, Some(cp3.clone()));
        {
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(dir.join(FLOORS_JOURNAL_FILE))?;
            std::io::Write::write_all(&mut f, b"\n")?;
            f.sync_all()?;
        }
        assert!(matches!(
            exact_store.current_floor(&t1),
            Err(LocalStoreError::CapacityExceeded(_))
        ));
        let _ = atomic_write_raw_unchecked(&dir, FLOORS_JOURNAL_FILE, &journal_bytes, req)?;

        // 5. Admitted-tenant cap & per-tenant reserved pending byte boundary under `max_tenants = 2`.
        let (t2_p1, _t2_ack1, _t2_cp1) = make_pending_and_ack(&t2, 1, 0x41);
        store.record_pending_intent(&t2_p1)?;
        // `t1` is already admitted, so it can still record a new pending intent while `t3` fails.
        let (t1_p4, _, _) = make_pending_and_ack(&t1, 4, 0x44);
        store.record_pending_intent(&t1_p4)?;
        let (t3_p1, _, _) = make_pending_and_ack(&t3, 1, 0x45);
        assert!(matches!(
            store.record_pending_intent(&t3_p1),
            Err(LocalStoreError::CapacityExceeded(_))
        ));

        // Test exact per-tenant pending byte reservation (`per_tenant_pending_bytes = max_bytes / 2`)
        // using valid duplicate lines for `t2` (so `t2` has only 1 distinct sequence < `max_pending`).
        let dup_dir = temp_dir("floor-pending-byte-boundary");
        let (d_p1, _, _) = make_pending_and_ack(&t2, 1, 0x51);
        let (d_p2, _, _) = make_pending_and_ack(&t2, 2, 0x52);
        let line1 = encode_pending(&d_p1);
        let line2 = encode_pending(&d_p2);
        // `per_tenant_pending_bytes` = `line1.len() * 3 + line2.len()` (exact fit for 3 dups + line2),
        // large enough to satisfy `open_with_tenant_limits(..., 2, 2)`.
        let exact_per_tenant = (line1.len() as u64) * 3 + (line2.len() as u64);
        let dup_max_bytes = exact_per_tenant * 2;
        let mut dup_store =
            LocalFloorStore::open_with_tenant_limits(&dup_dir, dup_max_bytes, 2, 2)?;
        // Write 3 valid duplicate copies of `d_p1` (still only 1 distinct sequence for `t2`).
        let mut seeded = String::new();
        for _ in 0..3 {
            seeded.push_str(&line1);
        }
        let _ = atomic_write_raw_unchecked(
            &dup_dir,
            PENDING_JOURNAL_FILE,
            seeded.as_bytes(),
            dup_max_bytes,
        )?;
        // Exact boundary `tenant_pending_bytes + line2.len() == exact_per_tenant` SUCCEEDS.
        dup_store.record_pending_intent(&d_p2)?;

        // Now with 1 byte tighter budget (`exact_per_tenant - 1` per tenant -> `dup_max_bytes - 2`),
        // adding `d_p2` exceeds `per_tenant_pending_bytes` by 1 byte and FAILS with `CapacityExceeded`.
        let dup_dir_tight = temp_dir("floor-pending-byte-over");
        let tight_total = (exact_per_tenant - 1) * 2;
        let mut dup_store_tight =
            LocalFloorStore::open_with_tenant_limits(&dup_dir_tight, tight_total, 2, 2)?;
        let _ = atomic_write_raw_unchecked(
            &dup_dir_tight,
            PENDING_JOURNAL_FILE,
            seeded.as_bytes(),
            tight_total,
        )?;
        assert!(matches!(
            dup_store_tight.record_pending_intent(&d_p2),
            Err(LocalStoreError::CapacityExceeded(_))
        ));

        // 6. `quarantine_unrelated_floor_entries`: missing `floors/` returns `Ok(empty)`, while a
        // non-directory `floors` path fails closed with `Err(InvalidInput)`.
        let q_dir = temp_dir("floor-quarantine-missing-and-err");
        let _ = LocalFloorStore::open(&q_dir)?;
        fs::remove_dir(q_dir.join("floors"))?;
        let q_empty = LocalFloorStore::quarantine_unrelated_floor_entries(&q_dir)?;
        assert!(q_empty.quarantined_names.is_empty());
        fs::write(q_dir.join("floors"), b"not-a-dir")?;
        assert!(matches!(
            LocalFloorStore::quarantine_unrelated_floor_entries(&q_dir),
            Err(LocalStoreError::InvalidInput(_))
        ));

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dup_dir);
        let _ = fs::remove_dir_all(&dup_dir_tight);
        let _ = fs::remove_dir_all(&q_dir);
        Ok(())
    }

    #[test]
    fn multi_tenant_auto_compaction_prevents_noisy_neighbor_floor_stall_and_respects_zero_reclaim()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("floor-multitenant-autocompact");
        let t_noisy = sample_tenant("c1")?;
        let t_sibling = sample_tenant("c2")?;
        let (p_ref, _, cp_ref) = make_pending_and_ack(&t_noisy, 1, 0x01);
        let floor_line_len = encode_checkpoint(&cp_ref).len() as u64;
        let pending_line_len = encode_pending(&p_ref).len() as u64;
        // Room for 4 floor lines and 2 admitted tenants (1 pending each).
        let max_bytes = (floor_line_len * 4)
            .max(pending_line_len * 2)
            .max(MAX_PENDING_RECORD_BYTES * 2);
        let mut store = LocalFloorStore::open_with_tenant_limits(&dir, max_bytes, 1, 2)?;
        assert_eq!(store.max_tenants(), 2);

        // Tenant A advances repeatedly until `floors.journal` has zero spare room for another line.
        let line_capacity = usize::try_from(max_bytes / floor_line_len).unwrap_or(4);
        for epoch in 1..=(line_capacity as u64) {
            let (p, ack, cp) = make_pending_and_ack(&t_noisy, epoch, epoch as u8);
            store.record_pending_intent(&p)?;
            store.commit_anchored_advance(&p, &ack, cp.clone(), Some(&asserted_anchor(&cp)?))?;
        }
        assert!(
            store.journal_status()?.active_bytes + floor_line_len > max_bytes,
            "floors.journal must be full before sibling commit"
        );
        assert!(!dir.join("floors.journal.gen.00000001").exists());

        // Sibling tenant B commits cleanly without stalling: `commit_anchored_advance` compacts
        // `floors.journal` automatically under the exclusive lock and archives Tenant A's history.
        let (pb, ackb, cpb) = make_pending_and_ack(&t_sibling, 1, 0xB1);
        store.record_pending_intent(&pb)?;
        store.commit_anchored_advance(&pb, &ackb, cpb.clone(), Some(&asserted_anchor(&cpb)?))?;
        assert!(dir.join("floors.journal.gen.00000001").exists());
        assert_eq!(store.current_floor(&t_sibling)?, Some(cpb.clone()));
        assert_eq!(
            store.current_floor(&t_noisy)?.map(|c| c.epoch),
            Some(line_capacity as u64)
        );
        assert_eq!(store.read_journal()?.len(), 2);

        // When `reclaimable_bytes == 0` (retained latest checkpoints fill `max_bytes` completely,
        // even when stored in reverse tenant order so compaction would otherwise reorder and
        // create an archive), `commit_anchored_advance` fails closed with `CapacityExceeded`
        // WITHOUT creating a spurious generation archive or rewriting `floors.journal`.
        let tight_dir = temp_dir("floor-zero-reclaim-cap");
        let tight_open_max = (MAX_PENDING_RECORD_BYTES * 2).max(MAX_FLOOR_RECORD_BYTES * 3);
        let mut tight = LocalFloorStore::open_with_tenant_limits(&tight_dir, tight_open_max, 1, 2)?;
        let (pa1, acka1, cpa1) = make_pending_and_ack(&t_noisy, 1, 0x11);
        let (pb1, ackb1, cpb1) = make_pending_and_ack(&t_sibling, 1, 0x22);
        // Commit the lexicographically larger tenant (`t_sibling`) first so `floors.journal`
        // differs in line order from canonical sorted compaction output while having
        // `reclaimable_bytes == 0`.
        tight.record_pending_intent(&pb1)?;
        tight.commit_anchored_advance(
            &pb1,
            &ackb1,
            cpb1.clone(),
            Some(&asserted_anchor(&cpb1)?),
        )?;
        tight.record_pending_intent(&pa1)?;
        tight.commit_anchored_advance(
            &pa1,
            &acka1,
            cpa1.clone(),
            Some(&asserted_anchor(&cpa1)?),
        )?;
        let journal_before_tight_fail = fs::read(tight_dir.join(FLOORS_JOURNAL_FILE))?;
        // Record a pending intent for epoch 2 under larger budget, then reopen with
        // `max_bytes == floor_line_len * 2` (exact size of the 2 retained checkpoints, 0 reclaimable).
        let (pa2, acka2, cpa2) = make_pending_and_ack(&t_noisy, 2, 0x33);
        tight.record_pending_intent(&pa2)?;
        // Reopening a 2-tenant store with `max_tenants = 1` fails closed immediately.
        assert!(matches!(
            LocalFloorStore::open_with_tenant_limits(&tight_dir, MAX_FLOOR_RECORD_BYTES * 2, 1, 1),
            Err(LocalStoreError::CapacityExceeded(_))
        ));
        let mut tight_reopened =
            LocalFloorStore::open_with_max_bytes_and_tenants(&tight_dir, floor_line_len * 2, 2)?;
        assert_eq!(tight_reopened.journal_status()?.reclaimable_bytes, 0);
        assert!(matches!(
            tight_reopened.commit_anchored_advance(
                &pa2,
                &acka2,
                cpa2.clone(),
                Some(&asserted_anchor(&cpa2)?)
            ),
            Err(LocalStoreError::CapacityExceeded(_))
        ));
        assert!(list_generation_files(&tight_dir, FLOORS_JOURNAL_FILE)?.is_empty());
        assert_eq!(
            fs::read(tight_dir.join(FLOORS_JOURNAL_FILE))?,
            journal_before_tight_fail
        );

        // Default `LocalFloorStore::open` exposes `max_tenants() == 1_024`.
        let def_dir = temp_dir("floor-default-max-tenants");
        let def_store = LocalFloorStore::open(&def_dir)?;
        assert_eq!(def_store.max_tenants(), 1_024);

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&tight_dir);
        let _ = fs::remove_dir_all(&def_dir);
        Ok(())
    }

    #[test]
    fn open_floor_store_handle_fails_closed_when_root_disappears_or_is_swapped()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("floor-root-swap");
        let t = sample_tenant("c3")?;
        let mut store = LocalFloorStore::open(&dir)?;
        let (p1, ack1, cp1) = make_pending_and_ack(&t, 1, 0x11);
        store.record_pending_intent(&p1)?;
        store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?))?;
        let (p2, ack2, cp2) = make_pending_and_ack(&t, 2, 0x22);

        // Tamper `.munio-store-kind` in place -> StoreKindMismatch across reads and writes.
        fs::write(dir.join(".munio-store-kind"), "munio-receipt-journal-v1\n")?;
        assert!(matches!(
            store.current_floor(&t),
            Err(LocalStoreError::StoreKindMismatch {
                expected: "munio-floor-store-v1",
                ..
            })
        ));
        assert!(matches!(
            store.read_journal(),
            Err(LocalStoreError::StoreKindMismatch {
                expected: "munio-floor-store-v1",
                ..
            })
        ));
        assert!(matches!(
            store.journal_status(),
            Err(LocalStoreError::StoreKindMismatch {
                expected: "munio-floor-store-v1",
                ..
            })
        ));
        assert!(matches!(
            store.record_pending_intent(&p2),
            Err(LocalStoreError::StoreKindMismatch {
                expected: "munio-floor-store-v1",
                ..
            })
        ));
        assert!(matches!(
            store.withdraw_pending_intent(&t, 2),
            Err(LocalStoreError::StoreKindMismatch {
                expected: "munio-floor-store-v1",
                ..
            })
        ));
        assert!(matches!(
            store.recover_pending(),
            Err(LocalStoreError::StoreKindMismatch {
                expected: "munio-floor-store-v1",
                ..
            })
        ));
        assert!(matches!(
            store.compact_floor_journal(),
            Err(LocalStoreError::StoreKindMismatch {
                expected: "munio-floor-store-v1",
                ..
            })
        ));
        assert!(matches!(
            store.compact_if_needed(),
            Err(LocalStoreError::StoreKindMismatch {
                expected: "munio-floor-store-v1",
                ..
            })
        ));
        assert!(matches!(
            store.commit_anchored_advance(&p2, &ack2, cp2.clone(), Some(&asserted_anchor(&cp2)?)),
            Err(LocalStoreError::StoreKindMismatch {
                expected: "munio-floor-store-v1",
                ..
            })
        ));

        // Remove root directory -> StoreNotFound without recreating `dir`.
        fs::remove_dir_all(&dir)?;
        assert!(matches!(
            store.current_floor(&t),
            Err(LocalStoreError::StoreNotFound)
        ));
        assert!(matches!(
            store.read_journal(),
            Err(LocalStoreError::StoreNotFound)
        ));
        assert!(matches!(
            store.journal_status(),
            Err(LocalStoreError::StoreNotFound)
        ));
        assert!(matches!(
            store.record_pending_intent(&p2),
            Err(LocalStoreError::StoreNotFound)
        ));
        assert!(matches!(
            store.commit_anchored_advance(&p2, &ack2, cp2.clone(), Some(&asserted_anchor(&cp2)?)),
            Err(LocalStoreError::StoreNotFound)
        ));
        assert!(!dir.exists());

        // Replace with empty dir -> StoreNotFound without dropping `.munio.lock`.
        fs::create_dir_all(&dir)?;
        assert!(matches!(
            store.current_floor(&t),
            Err(LocalStoreError::StoreNotFound)
        ));
        assert!(matches!(
            store.record_pending_intent(&p2),
            Err(LocalStoreError::StoreNotFound)
        ));
        assert!(!dir.join(".munio.lock").exists());

        // Replace with a freshly opened floor store at the same path -> stale handle (and its
        // clone) MUST fail closed on Unix due to root `(dev, ino)` mismatch.
        #[cfg(unix)]
        {
            let _fresh = LocalFloorStore::open(&dir)?;
            let cloned = store.clone();
            assert!(matches!(
                store.current_floor(&t),
                Err(LocalStoreError::StoreNotFound)
            ));
            assert!(matches!(
                cloned.current_floor(&t),
                Err(LocalStoreError::StoreNotFound)
            ));
            assert!(matches!(
                store.record_pending_intent(&p2),
                Err(LocalStoreError::StoreNotFound)
            ));
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn post_commit_cache_refresh_errors_propagate_and_compaction_warms_cache()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("floor-cache-refresh-err");
        let t = sample_tenant("c4")?;
        let mut store = LocalFloorStore::open(&dir)?;
        let (p1, ack1, cp1) = make_pending_and_ack(&t, 1, 0x11);
        let (p2, ack2, cp2) = make_pending_and_ack(&t, 2, 0x22);

        // 1. Injected post-append cache refresh error propagates from `commit_anchored_advance`
        //    while leaving `commit.wal` intact for idempotent recovery on the next call.
        store.record_pending_intent(&p1)?;
        {
            let _fault = fault_injection::arm();
            fault_injection::fail_next_floor_cache_refreshes(1);
            assert!(matches!(
                store.commit_anchored_advance(
                    &p1,
                    &ack1,
                    cp1.clone(),
                    Some(&asserted_anchor(&cp1)?)
                ),
                Err(LocalStoreError::Io(_))
            ));
        }
        assert!(dir.join(COMMIT_WAL_FILE).exists());
        assert_eq!(store.current_floor(&t)?, Some(cp1));
        assert!(!dir.join(COMMIT_WAL_FILE).exists());

        // 2. Normal advance + `compact_floor_journal` warms the cache so the very next
        //    `current_floor()` takes the Unix noop fast path without a full reload.
        store.record_pending_intent(&p2)?;
        store.commit_anchored_advance(&p2, &ack2, cp2.clone(), Some(&asserted_anchor(&cp2)?))?;
        let (_, _, full_before) = store.floor_sync_stats()?;
        let _ = store.compact_floor_journal()?;
        assert_eq!(store.current_floor(&t)?, Some(cp2.clone()));
        #[cfg(unix)]
        {
            let (noops_after, _, full_after) = store.floor_sync_stats()?;
            assert!(noops_after >= 1);
            assert_eq!(full_after, full_before);
        }
        #[cfg(not(unix))]
        let _ = full_before;

        // 3. Injected post-compaction cache refresh error propagates from `compact_floor_journal`
        //    while leaving compacted state durable on disk.
        let (p3, ack3, cp3) = make_pending_and_ack(&t, 3, 0x33);
        store.record_pending_intent(&p3)?;
        store.commit_anchored_advance(&p3, &ack3, cp3.clone(), Some(&asserted_anchor(&cp3)?))?;
        {
            let _fault = fault_injection::arm();
            fault_injection::fail_next_floor_cache_refreshes(1);
            assert!(matches!(
                store.compact_floor_journal(),
                Err(LocalStoreError::Io(_))
            ));
        }
        assert_eq!(store.current_floor(&t)?, Some(cp3));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn floor_journal_duplicate_and_divergence_diagnostics_are_exact() -> Result<(), LocalStoreError>
    {
        let dir = temp_dir("floor-dup-and-divergence");
        let t = sample_tenant("c5")?;
        let mut store = LocalFloorStore::open(&dir)?;
        let (p1, ack1, cp1) = make_pending_and_ack(&t, 1, 0x11);
        let (p2, _, cp2) = make_pending_and_ack(&t, 2, 0x22);
        let (p3, _, _) = make_pending_and_ack(&t, 3, 0x33);
        store.record_pending_intent(&p1)?;
        store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?))?;

        let floor_path = dir.join("floors").join(floor_file_name(&t));
        let journal_path = dir.join(FLOORS_JOURNAL_FILE);
        let line1 = encode_checkpoint(&cp1);
        let line2 = encode_checkpoint(&cp2);

        // 1. Exact duplicate valid line in `floors.journal` is accepted idempotently by
        //    `latest_journal_entry_for_tenant` (`record_pending_intent`) and `current_floor`.
        fs::write(&journal_path, format!("{line1}{line1}"))?;
        assert_eq!(store.current_floor(&t)?, Some(cp1.clone()));
        store.record_pending_intent(&p2)?;

        // 2. Conflicting digest at the same epoch fails closed with the exact diagnostic.
        let cp1_conflict = FloorCheckpoint {
            tenant_id: t.clone(),
            epoch: 1,
            state_digest: digest(0x99),
        };
        let line1_conflict = encode_checkpoint(&cp1_conflict);
        fs::write(&journal_path, format!("{line1}{line1_conflict}"))?;
        assert!(matches!(
            store.record_pending_intent(&p3),
            Err(LocalStoreError::CorruptedRecord(
                "conflicting floor journal entries for same tenant epoch"
            ))
        ));

        // 3. All three active-vs-journal divergence branches return their exact diagnostics on
        //    BOTH `read_verified_floor_unlocked` (`record_pending_intent`) AND
        //    `read_verified_floor_cached_locked` (`current_floor`).
        // (a) journal epoch > active epoch
        fs::write(&floor_path, &line1)?;
        fs::write(&journal_path, format!("{line1}{line2}"))?;
        assert!(matches!(
            store.record_pending_intent(&p3),
            Err(LocalStoreError::CorruptedRecord(
                "floor journal epoch exceeds active floor file"
            ))
        ));
        assert!(matches!(
            store.current_floor(&t),
            Err(LocalStoreError::CorruptedRecord(
                "floor journal epoch exceeds active floor file"
            ))
        ));

        // (b) journal epoch == active epoch with divergent digest
        fs::write(&floor_path, &line1_conflict)?;
        fs::write(&journal_path, &line1)?;
        assert!(matches!(
            store.record_pending_intent(&p3),
            Err(LocalStoreError::CorruptedRecord(
                "floor journal digest diverges from active floor file"
            ))
        ));
        assert!(matches!(
            store.current_floor(&t),
            Err(LocalStoreError::CorruptedRecord(
                "floor journal digest diverges from active floor file"
            ))
        ));

        // (c) journal epoch < active epoch
        fs::write(&floor_path, &line2)?;
        fs::write(&journal_path, &line1)?;
        assert!(matches!(
            store.record_pending_intent(&p3),
            Err(LocalStoreError::CorruptedRecord(
                "active floor file does not match latest floor journal entry"
            ))
        ));
        assert!(matches!(
            store.current_floor(&t),
            Err(LocalStoreError::CorruptedRecord(
                "active floor file does not match latest floor journal entry"
            ))
        ));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn floors_subdir_confinement_rejects_symlinks_and_protects_outside_files()
    -> Result<(), LocalStoreError> {
        use std::os::unix::fs::symlink;

        let t = sample_tenant("83")?;
        let external = temp_dir("floors-symlink-outside");
        fs::create_dir_all(&external)?;
        let ext_tmp = external.join(".tmp.sentinel.42.1");
        let ext_dot = external.join(".DS_Store");
        let ext_floor = external.join(floor_file_name(&t));
        fs::write(&ext_tmp, b"outside-tmp-sentinel")?;
        fs::write(&ext_dot, b"outside-dot-sentinel")?;
        fs::write(&ext_floor, b"outside-floor-sentinel")?;

        // 1. Pre-existing symlinked store root fails closed on open without touching target.
        let symlink_root = temp_dir("floor-symlink-root");
        symlink(&external, &symlink_root)?;
        assert!(matches!(
            LocalFloorStore::open(&symlink_root),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert_eq!(fs::read(&ext_tmp)?, b"outside-tmp-sentinel");
        let _ = fs::remove_file(&symlink_root);

        // 2. Pre-existing `root/floors -> external` fails closed on `open` BEFORE any orphan
        //    reclamation or floor writes, leaving every outside file untouched.
        let dir_pre = temp_dir("floors-symlink-pre-open");
        fs::create_dir_all(&dir_pre)?;
        symlink(&external, dir_pre.join("floors"))?;
        assert!(matches!(
            LocalFloorStore::open(&dir_pre),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert_eq!(fs::read(&ext_tmp)?, b"outside-tmp-sentinel");
        assert_eq!(fs::read(&ext_dot)?, b"outside-dot-sentinel");
        assert_eq!(fs::read(&ext_floor)?, b"outside-floor-sentinel");
        let _ = fs::remove_dir_all(&dir_pre);

        // 3. Live handle + clone + all static repair paths fail closed if `floors/` is swapped
        //    with a symlink to `external`, leaving all outside files untouched.
        let dir = temp_dir("floors-symlink-live");
        let mut store = LocalFloorStore::open(&dir)?;
        let cloned = store.clone();
        let (p1, ack1, cp1) = make_pending_and_ack(&t, 1, 0x41);
        store.record_pending_intent(&p1)?;
        store.commit_anchored_advance(&p1, &ack1, cp1, None)?;
        let (p2, ack2, cp2) = make_pending_and_ack(&t, 2, 0x42);
        store.record_pending_intent(&p2)?;
        let (p3, _, _) = make_pending_and_ack(&t, 3, 0x43);

        fs::remove_dir_all(dir.join("floors"))?;
        symlink(&external, dir.join("floors"))?;

        assert!(matches!(
            store.current_floor(&t),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            cloned.current_floor(&t),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            store.read_journal(),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            store.journal_status(),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            store.record_pending_intent(&p3),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            store.withdraw_pending_intent(&t, 2),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            store.recover_pending(),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            store.commit_anchored_advance(&p2, &ack2, cp2, None),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            store.compact_floor_journal(),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            store.compact_if_needed(),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            LocalFloorStore::repair_torn_journal_tail(&dir),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            LocalFloorStore::quarantine_unrelated_floor_entries(&dir),
            Err(LocalStoreError::InvalidInput(_))
        ));
        fs::write(dir.join(COMMIT_WAL_FILE), b"corrupt-wal-bytes")?;
        assert!(matches!(
            LocalFloorStore::repair_corrupt_wal(&dir),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert_eq!(fs::read(&ext_tmp)?, b"outside-tmp-sentinel");
        assert_eq!(fs::read(&ext_dot)?, b"outside-dot-sentinel");
        assert_eq!(fs::read(&ext_floor)?, b"outside-floor-sentinel");

        // 4. Replacing `floors/` with a freshly created real directory (even if Linux/Unix would
        //    otherwise recycle inodes) fails closed with `StoreNotFound` because `LocalFloorStore`
        //    pins `floors_id`.
        fs::remove_file(dir.join("floors"))?;
        fs::create_dir(dir.join("floors"))?;
        assert!(matches!(
            store.current_floor(&t),
            Err(LocalStoreError::StoreNotFound)
        ));
        assert!(matches!(
            cloned.read_journal(),
            Err(LocalStoreError::StoreNotFound)
        ));

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&external);
        Ok(())
    }

    #[test]
    fn floor_repair_with_limits_recovers_oversized_journals_and_rejects_invalid_bounds()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("floor-repair-with-limits");
        let t = sample_tenant("d2")?;

        // Invalid bounds are rejected across all three `*_with_limits` repair entry points.
        assert!(matches!(
            LocalFloorStore::repair_torn_journal_tail_with_limits(&dir, 0, 1, 1),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            LocalFloorStore::repair_corrupt_wal_with_limits(&dir, 1024, 10, 10),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            LocalFloorStore::quarantine_unrelated_floor_entries_with_limits(&dir, 1024, 0, 1),
            Err(LocalStoreError::InvalidInput(_))
        ));

        // Failed open on a populated foreign directory leaves NO `.munio.lock` behind.
        let foreign = temp_dir("floor-foreign-no-lock");
        fs::create_dir_all(&foreign)?;
        fs::write(foreign.join("existing.txt"), b"hello")?;
        assert!(matches!(
            LocalFloorStore::open(&foreign),
            Err(LocalStoreError::InvalidInput(
                "cannot initialize store in a non-empty directory"
            ))
        ));
        assert!(!foreign.join(".munio.lock").exists());
        let _ = fs::remove_dir_all(&foreign);

        // Configure a store whose `max_bytes` exceeds `MAX_STAGED_FILE_BYTES` (16 MiB + 1 MiB)
        // and construct a >16 MiB `pending.journal` with a torn trailing line plus a pending WAL.
        let large_max_bytes = MAX_STAGED_FILE_BYTES + (1024 * 1024);
        let max_pending = 200;
        let max_tenants = 4;
        let mut store = LocalFloorStore::open_with_tenant_limits(
            &dir,
            large_max_bytes,
            max_pending,
            max_tenants,
        )?;
        let (pending_1, ack_1, cp_1) = make_pending_and_ack(&t, 1, 0x31);
        store.record_pending_intent(&pending_1)?;
        store.commit_anchored_advance(
            &pending_1,
            &ack_1,
            cp_1.clone(),
            Some(&asserted_anchor(&cp_1)?),
        )?;
        drop(store);

        // Fill `pending.journal` just past `MAX_STAGED_FILE_BYTES` with valid duplicate pending
        // lines for sequence 2, plus a torn trailing fragment.
        let (pending_2, _ack_2, cp_2) = make_pending_and_ack(&t, 2, 0x32);
        let pending_line = encode_pending(&pending_2);
        let repeat_count =
            (usize::try_from(MAX_STAGED_FILE_BYTES).unwrap_or(0) / pending_line.len()) + 2;
        let mut oversized_pending = String::with_capacity(pending_line.len() * repeat_count + 32);
        for _ in 0..repeat_count {
            oversized_pending.push_str(&pending_line);
        }
        let torn_fragment = b"pending-v1|torn-tail";
        let mut raw_pending = oversized_pending.into_bytes();
        raw_pending.extend_from_slice(torn_fragment);
        assert!((raw_pending.len() as u64) > MAX_STAGED_FILE_BYTES);
        assert!((raw_pending.len() as u64) < large_max_bytes);
        fs::write(dir.join(PENDING_JOURNAL_FILE), &raw_pending)?;

        // Also stage a valid `commit.wal` for sequence 2 so WAL replay runs during repair under
        // the configured oversized limits.
        let wal = CommitWalEntry {
            pending: pending_2,
            anchor: Some(cp_2.clone()),
        };
        fs::write(dir.join(COMMIT_WAL_FILE), encode_wal(&wal))?;

        // Default `repair_torn_journal_tail` (16 MiB cap) rejects the >16 MiB journal cleanly.
        assert!(matches!(
            LocalFloorStore::repair_torn_journal_tail(&dir),
            Err(LocalStoreError::InvalidInput(_))
        ));

        // `repair_torn_journal_tail_with_limits` with the configured bounds repairs the torn tail
        // AND replays `commit.wal` cleanly!
        let repaired = LocalFloorStore::repair_torn_journal_tail_with_limits(
            &dir,
            large_max_bytes,
            max_pending,
            max_tenants,
        )?;
        assert_eq!(repaired.floors_torn_bytes, None);
        assert_eq!(repaired.pending_torn_bytes, Some(torn_fragment.to_vec()));
        assert!(!dir.join(COMMIT_WAL_FILE).exists());

        // `repair_corrupt_wal_with_limits` also handles stores with >16 MiB `pending.journal`.
        fs::write(
            dir.join(PENDING_JOURNAL_FILE),
            &raw_pending[..raw_pending.len() - torn_fragment.len()],
        )?;
        fs::write(dir.join(COMMIT_WAL_FILE), b"not-a-valid-wal\n")?;
        assert!(matches!(
            LocalFloorStore::repair_corrupt_wal(&dir),
            Err(LocalStoreError::InvalidInput(_))
        ));
        let quarantined_wal = LocalFloorStore::repair_corrupt_wal_with_limits(
            &dir,
            large_max_bytes,
            max_pending,
            max_tenants,
        )?;
        assert_eq!(
            quarantined_wal.as_deref(),
            Some(b"not-a-valid-wal\n".as_slice())
        );
        assert!(!dir.join(COMMIT_WAL_FILE).exists());

        // `quarantine_unrelated_floor_entries_with_limits` respects explicit `max_bytes`.
        let small_clutter = vec![b'x'; 2048];
        fs::write(dir.join("floors").join(".DS_Store"), &small_clutter)?;
        assert!(matches!(
            LocalFloorStore::quarantine_unrelated_floor_entries_with_limits(&dir, 1024, 1, 1),
            Err(LocalStoreError::InvalidInput(_))
        ));
        let q = LocalFloorStore::quarantine_unrelated_floor_entries_with_limits(
            &dir,
            large_max_bytes,
            max_pending,
            max_tenants,
        )?;
        assert_eq!(q.quarantined_names, vec![String::from(".DS_Store")]);

        // Reopen with configured limits and verify epoch 2 was durably committed.
        let reopened = LocalFloorStore::open_with_tenant_limits(
            &dir,
            large_max_bytes,
            max_pending,
            max_tenants,
        )?;
        assert_eq!(reopened.current_floor(&t)?, Some(cp_2));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn repair_corrupt_wal_compacts_superseded_pending_intents_to_preserve_quota()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("floor-corrupt-wal-pending-compact");
        let t1 = sample_tenant("e1")?;
        let t2 = sample_tenant("e2")?;
        let max_bytes = MAX_PENDING_RECORD_BYTES * 4;
        let mut store = LocalFloorStore::open_with_tenant_limits(&dir, max_bytes, 1, 2)?;

        let (p1, ack1, cp1) = make_pending_and_ack(&t1, 1, 0x11);
        store.record_pending_intent(&p1)?;
        store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?))?;

        // Record an unresolved future intent for t2 (must be retained across repair).
        let (p2_t2, _, _) = make_pending_and_ack(&t2, 2, 0x22);
        store.record_pending_intent(&p2_t2)?;

        // Simulate crash after active floor + floors.journal committed t1@1 but before pending.journal
        // purged t1@1, paired with a corrupted commit.wal.
        let stale_pending = format!("{}{}", encode_pending(&p1), encode_pending(&p2_t2));
        fs::write(dir.join(PENDING_JOURNAL_FILE), stale_pending.as_bytes())?;
        fs::write(dir.join(COMMIT_WAL_FILE), b"corrupt-wal-payload\n")?;

        let quarantined = LocalFloorStore::repair_corrupt_wal_with_limits(&dir, max_bytes, 1, 2)?;
        assert_eq!(
            quarantined.as_deref(),
            Some(b"corrupt-wal-payload\n".as_slice())
        );

        let mut reopened = LocalFloorStore::open_with_tenant_limits(&dir, max_bytes, 1, 2)?;
        assert_eq!(reopened.recover_pending()?, vec![p2_t2]);
        // With superseded t1@1 compacted out of pending.journal, t1 can record sequence 2 despite
        // max_pending_intents_per_tenant = 1.
        let (p2_t1, _, _) = make_pending_and_ack(&t1, 2, 0x33);
        reopened.record_pending_intent(&p2_t1)?;

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn floor_and_pending_generation_archives_enforce_retention_cap_and_prune()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("floor-archive-retention-and-prune");
        let t = sample_tenant("e3")?;
        let mut store = LocalFloorStore::open(&dir)?;

        let (p1, ack1, cp1) = make_pending_and_ack(&t, 1, 0x01);
        store.record_pending_intent(&p1)?;
        store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?))?;
        let (p2, ack2, cp2) = make_pending_and_ack(&t, 2, 0x02);
        store.record_pending_intent(&p2)?;
        store.commit_anchored_advance(&p2, &ack2, cp2.clone(), Some(&asserted_anchor(&cp2)?))?;

        // First compaction archives generation 1; immediate repeat compaction is a no-op with zero
        // extra archives.
        let first = store.compact_floor_journal()?;
        assert_eq!(
            first.archived_generation.as_deref(),
            Some("floors.journal.gen.00000001")
        );
        let repeat = store.compact_floor_journal()?;
        assert_eq!(repeat.archived_generation, None);
        assert_eq!(list_generation_files(&dir, FLOORS_JOURNAL_FILE)?.len(), 1);

        // Populate remaining generation archive slots up to DEFAULT_MAX_FLOOR_GENERATION_ARCHIVES
        // so the cap is hit cleanly.
        for gen_idx in 2..=DEFAULT_MAX_FLOOR_GENERATION_ARCHIVES {
            fs::write(
                dir.join(format!("floors.journal.gen.{gen_idx:08}")),
                encode_checkpoint(&cp1).as_bytes(),
            )?;
        }
        let (p3, ack3, cp3) = make_pending_and_ack(&t, 3, 0x03);
        store.record_pending_intent(&p3)?;
        store.commit_anchored_advance(&p3, &ack3, cp3.clone(), Some(&asserted_anchor(&cp3)?))?;
        assert!(matches!(
            store.compact_floor_journal(),
            Err(LocalStoreError::CapacityExceeded(_))
        ));

        // Pruning oldest archives retains the newest 2 and restores compaction headroom.
        assert_eq!(store.prune_floor_generation_archives(2)?, 62);
        assert_eq!(store.prune_floor_generation_archives(2)?, 0);
        let remaining_floor_gens = list_generation_files(&dir, FLOORS_JOURNAL_FILE)?;
        assert_eq!(
            remaining_floor_gens,
            vec![
                String::from("floors.journal.gen.00000063"),
                String::from("floors.journal.gen.00000064"),
            ]
        );
        let post_prune = store.compact_floor_journal()?;
        assert_eq!(
            post_prune.archived_generation.as_deref(),
            Some("floors.journal.gen.00000065")
        );

        // Pending generation archive cap rotates oldest archive automatically so withdrawal
        // cannot stall at the retention cap, while explicit pruning also works.
        let (p4, _, _) = make_pending_and_ack(&t, 4, 0x04);
        store.record_pending_intent(&p4)?;
        for gen_idx in 1..=DEFAULT_MAX_PENDING_GENERATION_ARCHIVES {
            fs::write(
                dir.join(format!("pending.journal.gen.{gen_idx:08}")),
                encode_pending(&p4).as_bytes(),
            )?;
        }
        let status_at_pending_cap = store.journal_status()?;
        assert_eq!(
            status_at_pending_cap.pending_archive_count,
            DEFAULT_MAX_PENDING_GENERATION_ARCHIVES
        );
        assert_eq!(status_at_pending_cap.pending_archive_headroom, 0);
        let withdrawn_at_cap = store.withdraw_pending_intent(&t, 4)?;
        assert_eq!(
            withdrawn_at_cap.archived_generation.as_deref(),
            Some("pending.journal.gen.00000065")
        );
        assert_eq!(withdrawn_at_cap.removed_entries, 1);
        let pending_gens_after_auto_rotate = list_generation_files(&dir, PENDING_JOURNAL_FILE)?;
        assert_eq!(
            pending_gens_after_auto_rotate.len(),
            DEFAULT_MAX_PENDING_GENERATION_ARCHIVES
        );
        assert!(!dir.join("pending.journal.gen.00000001").exists());
        assert!(dir.join("pending.journal.gen.00000002").exists());
        assert!(dir.join("pending.journal.gen.00000065").exists());

        assert_eq!(store.prune_pending_generation_archives(1)?, 63);
        assert_eq!(store.prune_pending_generation_archives(5)?, 0);
        assert_eq!(
            list_generation_files(&dir, PENDING_JOURNAL_FILE)?,
            vec![String::from("pending.journal.gen.00000065")]
        );
        let (p5, _, _) = make_pending_and_ack(&t, 5, 0x05);
        store.record_pending_intent(&p5)?;
        let withdrawn = store.withdraw_pending_intent(&t, 5)?;
        assert_eq!(
            withdrawn.archived_generation.as_deref(),
            Some("pending.journal.gen.00000066")
        );
        assert_eq!(withdrawn.removed_entries, 1);
        let status_after = store.journal_status()?;
        assert_eq!(status_after.pending_archive_count, 2);
        assert_eq!(
            status_after.pending_archive_headroom,
            DEFAULT_MAX_PENDING_GENERATION_ARCHIVES - 2
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn floor_store_commits_recovers_and_repairs_wal_at_minimum_max_bytes_bound()
    -> Result<(), LocalStoreError> {
        // `validate_floor_tenant_limits` permits `max_bytes == MAX_FLOOR_RECORD_BYTES * 2` (`380`),
        // which is smaller than a `Some(anchor)` `wal-v2` record (`430` bytes max). Verify commit,
        // reopen WAL recovery, and corrupt-WAL quarantine all succeed with dedicated
        // `MAX_COMMIT_WAL_RECORD_BYTES` headroom.
        let dir = temp_dir("floor-min-max-bytes-wal");
        let t = sample_tenant("e4")?;
        let mut store =
            LocalFloorStore::open_with_tenant_limits(&dir, MAX_FLOOR_RECORD_BYTES * 2, 1, 1)?;

        let base_epoch: u64 = 10_000_000_000_000_000_000;
        let base_cp = FloorCheckpoint {
            tenant_id: t.clone(),
            epoch: base_epoch,
            state_digest: digest(0xA0),
        };
        let encoded_base = encode_checkpoint(&base_cp);
        assert_eq!(encoded_base.len() as u64, MAX_FLOOR_RECORD_BYTES);
        fs::write(dir.join("floors").join(floor_file_name(&t)), &encoded_base)?;
        fs::write(dir.join(FLOORS_JOURNAL_FILE), &encoded_base)?;

        let max_epoch = base_epoch + 1;
        let max_pending = PendingAdvance {
            tenant_id: t.clone(),
            trust_root_id: u64::MAX,
            role_id: u64::MAX,
            sequence: max_epoch,
            checkpoint_digest: digest(0xA1),
        };
        let max_cp = FloorCheckpoint {
            tenant_id: t.clone(),
            epoch: max_epoch,
            state_digest: digest(0xA1),
        };
        let max_ack = AnchorAckState::AssertedVerified(AnchorAckRecord {
            tenant_id: t.clone(),
            trust_root_id: u64::MAX,
            role_id: u64::MAX,
            sequence: max_epoch,
            checkpoint_digest: digest(0xA1),
        });
        let encoded_max_wal = encode_wal(&CommitWalEntry {
            pending: max_pending.clone(),
            anchor: Some(max_cp.clone()),
        });
        assert_eq!(encoded_max_wal.len() as u64, MAX_COMMIT_WAL_RECORD_BYTES);
        assert!(encoded_max_wal.len() as u64 > MAX_FLOOR_RECORD_BYTES * 2);

        store.record_pending_intent(&max_pending)?;
        store.commit_anchored_advance(
            &max_pending,
            &max_ack,
            max_cp.clone(),
            Some(&asserted_anchor(&max_cp)?),
        )?;
        assert_eq!(store.current_floor(&t)?, Some(max_cp.clone()));
        assert!(!dir.join(COMMIT_WAL_FILE).exists());
        drop(store);

        // Stage a 430-byte `commit.wal` on a fresh minimum-bound store and verify `open` recovers
        // it idempotently.
        let rec_dir = temp_dir("floor-min-max-bytes-wal-recover");
        let mut rec_store =
            LocalFloorStore::open_with_tenant_limits(&rec_dir, MAX_FLOOR_RECORD_BYTES * 2, 1, 1)?;
        fs::write(
            rec_dir.join("floors").join(floor_file_name(&t)),
            &encoded_base,
        )?;
        fs::write(rec_dir.join(FLOORS_JOURNAL_FILE), &encoded_base)?;
        rec_store.record_pending_intent(&max_pending)?;
        drop(rec_store);
        fs::write(rec_dir.join(COMMIT_WAL_FILE), encoded_max_wal.as_bytes())?;
        let recovered =
            LocalFloorStore::open_with_tenant_limits(&rec_dir, MAX_FLOOR_RECORD_BYTES * 2, 1, 1)?;
        assert_eq!(recovered.current_floor(&t)?, Some(max_cp));
        assert!(!rec_dir.join(COMMIT_WAL_FILE).exists());
        drop(recovered);

        // Verify `repair_corrupt_wal_with_limits` quarantines corrupt WALs larger than
        // `MAX_FLOOR_RECORD_BYTES * 2` at `max_bytes == 380`, AND larger than `MAX_COMMIT_WAL_BYTES`
        // when `max_bytes > MAX_COMMIT_WAL_BYTES`.
        let medium_corrupt = vec![b'x'; 512];
        fs::write(rec_dir.join(COMMIT_WAL_FILE), &medium_corrupt)?;
        assert_eq!(
            LocalFloorStore::repair_corrupt_wal_with_limits(
                &rec_dir,
                MAX_FLOOR_RECORD_BYTES * 2,
                1,
                1,
            )?
            .as_deref(),
            Some(medium_corrupt.as_slice())
        );
        assert!(!rec_dir.join(COMMIT_WAL_FILE).exists());

        let large_corrupt = vec![b'y'; 5_000];
        fs::write(rec_dir.join(COMMIT_WAL_FILE), &large_corrupt)?;
        assert_eq!(
            LocalFloorStore::repair_corrupt_wal_with_limits(&rec_dir, 8_192, 1, 1)?.as_deref(),
            Some(large_corrupt.as_slice())
        );
        assert!(!rec_dir.join(COMMIT_WAL_FILE).exists());

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&rec_dir);
        Ok(())
    }

    #[test]
    fn floor_store_fails_closed_when_internal_mutex_is_poisoned() -> Result<(), LocalStoreError> {
        let dir = temp_dir("floor-mutex-poison");
        let t = sample_tenant("e5")?;
        let mut store = LocalFloorStore::open(&dir)?;
        let (p1, ack1, cp1) = make_pending_and_ack(&t, 1, 0x11);
        store.record_pending_intent(&p1)?;
        store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?))?;

        // Poison `floor_cache` mutex and verify reads/mutations fail closed with `PoisonedState`.
        let poison_cache = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = store.floor_cache.lock();
            #[expect(
                clippy::panic,
                reason = "test intentionally poisons a mutex to verify fail-closed recovery"
            )]
            {
                panic!("simulated panic while holding floor_cache mutex");
            }
        }));
        assert!(poison_cache.is_err());
        assert!(matches!(
            store.current_floor(&t),
            Err(LocalStoreError::PoisonedState(_))
        ));
        assert!(matches!(
            store.invalidate_floor_cache(),
            Err(LocalStoreError::PoisonedState(_))
        ));

        // Poison `pending_durability` mutex on a fresh handle and verify pending paths fail closed.
        let mut store2 = LocalFloorStore::open(&dir)?;
        let (p2, _, _) = make_pending_and_ack(&t, 2, 0x22);
        store2.record_pending_intent(&p2)?;
        let poison_pending = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = store2.pending_durability.lock();
            #[expect(
                clippy::panic,
                reason = "test intentionally poisons a mutex to verify fail-closed recovery"
            )]
            {
                panic!("simulated panic while holding pending_durability mutex");
            }
        }));
        assert!(poison_pending.is_err());
        assert!(matches!(
            store2.recover_pending(),
            Err(LocalStoreError::PoisonedState(_))
        ));
        assert!(matches!(
            store2.record_pending_intent(&p2),
            Err(LocalStoreError::PoisonedState(_))
        ));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn floor_auto_compaction_and_pending_withdrawal_rotate_archives_at_cap_and_report_headroom()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("floor-auto-rotate-archives");
        let t_noisy = sample_tenant("e6")?;
        let t_sibling = sample_tenant("e7")?;
        let (sample_p, _, sample_cp) = make_pending_and_ack(&t_noisy, 1, 0x01);
        let floor_line_len = encode_checkpoint(&sample_cp).len() as u64;
        let _ = sample_p;
        // Budget fits 2 tenants' pending intents and 3 worst-case floor journal lines (2 retained + 1 spare).
        let max_bytes = (MAX_PENDING_RECORD_BYTES * 2).max(MAX_FLOOR_RECORD_BYTES * 3);
        let _ = floor_line_len;
        let store = LocalFloorStore::open_with_tenant_limits(&dir, max_bytes, 1, 2)?;
        assert_eq!(
            store.max_floor_generation_archives(),
            DEFAULT_MAX_FLOOR_GENERATION_ARCHIVES
        );
        assert_eq!(
            store.max_pending_generation_archives(),
            DEFAULT_MAX_PENDING_GENERATION_ARCHIVES
        );
        assert!(matches!(
            store.clone().with_archive_limits(0, 2),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            store.clone().with_archive_limits(2, 0),
            Err(LocalStoreError::InvalidInput(_))
        ));
        let mut store = store.with_archive_limits(2, 2)?;
        assert_eq!(store.max_floor_generation_archives(), 2);
        assert_eq!(store.max_pending_generation_archives(), 2);
        let cloned = store.clone();
        assert_eq!(cloned.max_floor_generation_archives(), 2);
        assert_eq!(cloned.max_pending_generation_archives(), 2);

        let st0 = store.journal_status()?;
        assert_eq!(st0.floor_archive_count, 0);
        assert_eq!(st0.floor_archive_headroom, 2);
        assert_eq!(st0.pending_archive_count, 0);
        assert_eq!(st0.pending_archive_headroom, 2);

        // Noisy tenant drives multiple compactions until floor archive cap (2) is reached.
        let mut epoch = 1u64;
        for _ in 0..8 {
            let (p, ack, cp) = make_pending_and_ack(&t_noisy, epoch, (epoch as u8).wrapping_add(1));
            store.record_pending_intent(&p)?;
            store.commit_anchored_advance(&p, &ack, cp.clone(), Some(&asserted_anchor(&cp)?))?;
            epoch += 1;
        }
        let archives_before_sibling = list_generation_files(&dir, FLOORS_JOURNAL_FILE)?;
        assert_eq!(archives_before_sibling.len(), 2);
        let st_cap = store.journal_status()?;
        assert_eq!(st_cap.floor_archive_count, 2);
        assert_eq!(st_cap.floor_archive_headroom, 0);

        // Explicit manual compaction still fails closed at cap when reclaimable bytes exist.
        let (p_extra, ack_extra, cp_extra) = make_pending_and_ack(&t_noisy, epoch, 0x33);
        store.record_pending_intent(&p_extra)?;
        store.commit_anchored_advance(
            &p_extra,
            &ack_extra,
            cp_extra.clone(),
            Some(&asserted_anchor(&cp_extra)?),
        )?;
        epoch += 1;
        if store.journal_status()?.reclaimable_bytes == 0 {
            let (p_fill, ack_fill, cp_fill) = make_pending_and_ack(&t_noisy, epoch, 0x34);
            store.record_pending_intent(&p_fill)?;
            store.commit_anchored_advance(
                &p_fill,
                &ack_fill,
                cp_fill.clone(),
                Some(&asserted_anchor(&cp_fill)?),
            )?;
            epoch += 1;
        }
        assert!(matches!(
            store.compact_floor_journal(),
            Err(LocalStoreError::CapacityExceeded(_))
        ));

        // Fill `floors.journal` completely to force automatic safety-net compaction during sibling
        // commit while archive count is already at the cap of 2.
        while store.journal_status()?.active_bytes + floor_line_len <= max_bytes {
            let (p, ack, cp) = make_pending_and_ack(&t_noisy, epoch, (epoch as u8).wrapping_add(9));
            store.record_pending_intent(&p)?;
            store.commit_anchored_advance(&p, &ack, cp.clone(), Some(&asserted_anchor(&cp)?))?;
            epoch += 1;
        }
        let archives_pre_sibling = list_generation_files(&dir, FLOORS_JOURNAL_FILE)?;
        assert_eq!(archives_pre_sibling.len(), 2);
        let oldest_pre_sibling = archives_pre_sibling[0].clone();
        let newest_pre_sibling = archives_pre_sibling[1].clone();

        // Sibling tenant commits cleanly; auto-compaction rotates out only the oldest archive so
        // total retained archives stay bounded at 2.
        let (ps, acks, cps) = make_pending_and_ack(&t_sibling, 1, 0x77);
        store.record_pending_intent(&ps)?;
        store.commit_anchored_advance(&ps, &acks, cps.clone(), Some(&asserted_anchor(&cps)?))?;
        assert_eq!(store.current_floor(&t_sibling)?, Some(cps));
        let archives_post_sibling = list_generation_files(&dir, FLOORS_JOURNAL_FILE)?;
        assert_eq!(archives_post_sibling.len(), 2);
        assert!(!dir.join(&oldest_pre_sibling).exists());
        assert_eq!(archives_post_sibling[0], newest_pre_sibling);
        assert_ne!(archives_post_sibling[1], newest_pre_sibling);

        // Pending withdrawals at cap (2) also rotate oldest pending archive automatically without
        // stalling sibling cleanup.
        for seq in 2..=5u64 {
            let (pw, _, _) = make_pending_and_ack(&t_sibling, seq, (seq as u8) + 0x80);
            store.record_pending_intent(&pw)?;
            let wd = store.withdraw_pending_intent(&t_sibling, seq)?;
            assert_eq!(wd.removed_entries, 1);
            assert!(wd.archived_generation.is_some());
        }
        let pending_archives = list_generation_files(&dir, PENDING_JOURNAL_FILE)?;
        assert_eq!(
            pending_archives,
            vec![
                String::from("pending.journal.gen.00000003"),
                String::from("pending.journal.gen.00000004"),
            ]
        );
        let st_final = store.journal_status()?;
        assert_eq!(st_final.pending_archive_count, 2);
        assert_eq!(st_final.pending_archive_headroom, 0);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn floor_store_reopen_rejects_existing_admitted_tenants_exceeding_max_tenants()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("floor-reopen-max-tenants");
        let t1 = sample_tenant("e8")?;
        let t2 = sample_tenant("e9")?;
        let t3 = sample_tenant("ea")?;
        let mut store = LocalFloorStore::open(&dir)?;

        let (p1, ack1, cp1) = make_pending_and_ack(&t1, 1, 0x11);
        store.record_pending_intent(&p1)?;
        store.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&asserted_anchor(&cp1)?))?;
        let (p2, _, _) = make_pending_and_ack(&t2, 1, 0x22);
        store.record_pending_intent(&p2)?;
        drop(store);

        // Two admitted tenants (one active, one pending-only): `max_tenants == 2` succeeds,
        // `max_tenants == 1` fails closed on reopen.
        let reopened_ok =
            LocalFloorStore::open_with_tenant_limits(&dir, MAX_FLOOR_RECORD_BYTES * 3, 1, 2)?;
        assert_eq!(reopened_ok.max_tenants(), 2);
        drop(reopened_ok);

        assert!(matches!(
            LocalFloorStore::open_with_tenant_limits(&dir, MAX_FLOOR_RECORD_BYTES * 3, 1, 1),
            Err(LocalStoreError::CapacityExceeded(_))
        ));
        assert!(matches!(
            LocalFloorStore::open_with_limits(&dir, MAX_FLOOR_RECORD_BYTES * 2, 1),
            Err(LocalStoreError::CapacityExceeded(_))
        ));

        // Add a third pending-only tenant and confirm `max_tenants == 2` now fails closed too.
        let mut store = LocalFloorStore::open(&dir)?;
        let (p3, _, _) = make_pending_and_ack(&t3, 1, 0x33);
        store.record_pending_intent(&p3)?;
        drop(store);
        assert!(matches!(
            LocalFloorStore::open_with_tenant_limits(&dir, MAX_FLOOR_RECORD_BYTES * 3, 1, 2),
            Err(LocalStoreError::CapacityExceeded(_))
        ));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn floor_journal_cache_mismatch_clears_stale_stamp_on_failed_reload()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("floor-cache-clear-on-mismatch");
        let t = sample_tenant("eb")?;
        let mut store = LocalFloorStore::open(&dir)?;
        // Grow `floors.journal` beyond 2 rolling 4 KiB chunks (> 8 KiB) so chunk 0 and chunk 1
        // are distinct rolling verification windows.
        for epoch in 1..=60u64 {
            let (p, ack, cp) = make_pending_and_ack(&t, epoch, (epoch as u8).wrapping_add(1));
            store.record_pending_intent(&p)?;
            store.commit_anchored_advance(&p, &ack, cp.clone(), Some(&asserted_anchor(&cp)?))?;
        }
        let journal_path = dir.join(FLOORS_JOURNAL_FILE);
        let original = fs::read(&journal_path)?;
        assert!(original.len() > 8_192);

        // Prime cache and reset rolling cursor to chunk 0.
        assert_eq!(store.current_floor(&t)?.map(|c| c.epoch), Some(60));
        // Overwrite bytes in chunk 0 in-place with invalid syntax while keeping file length
        // identical, then pin the cached FileStamp to the mutated metadata so a stale stamp
        // would falsely hit the fast path on the next read if `cache.clear()` were skipped.
        let mut tampered = original.clone();
        tampered[0..4].copy_from_slice(b"XXXX");
        {
            use std::io::Write;
            let mut f = fs::OpenOptions::new().write(true).open(&journal_path)?;
            f.write_all(&tampered)?;
            f.sync_all()?;
        }
        let new_meta = fs::symlink_metadata(&journal_path)?;
        {
            let mut cache = store.lock_floor_cache()?;
            cache.synced_stamp = Some(FileStamp::from_meta(&new_meta));
            cache.digest = ChunkedPrefixDigest::from_bytes(&original);
        }

        // First read detects chunk-0 mismatch, clears cache, reloads, and fails closed.
        assert!(matches!(
            store.current_floor(&t),
            Err(LocalStoreError::CorruptedRecord(_))
        ));
        // Second read MUST ALSO fail closed (never advance rolling cursor to clean chunk 1 and
        // serve stale cached data).
        assert!(matches!(
            store.current_floor(&t),
            Err(LocalStoreError::CorruptedRecord(_))
        ));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn floor_journal_capacity_reserves_snapshot_plus_next_advance_and_bounds_floor_files()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("floor-snapshot-plus-one-and-file-bound");
        let t1 = sample_tenant("e1")?;
        let t2 = sample_tenant("e2")?;

        // 1. `max_bytes` below `(max_tenants + 1) * MAX_FLOOR_RECORD_BYTES` fails closed on both
        //    `open_with_tenant_limits` and `open_with_limits`, even when `max_bytes` fits
        //    `max_tenants * MAX_PENDING_RECORD_BYTES` (240 < 380).
        assert!(matches!(
            LocalFloorStore::open_with_tenant_limits(&dir, MAX_PENDING_RECORD_BYTES, 1, 1),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            LocalFloorStore::open_with_tenant_limits(&dir, MAX_FLOOR_RECORD_BYTES * 2 - 1, 1, 1),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            LocalFloorStore::open_with_tenant_limits(&dir, MAX_FLOOR_RECORD_BYTES * 3 - 1, 1, 2),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            LocalFloorStore::open_with_limits(&dir, MAX_FLOOR_RECORD_BYTES * 2 - 1, 1),
            Err(LocalStoreError::InvalidInput(_))
        ));

        // 2. Exact boundary `2 * MAX_FLOOR_RECORD_BYTES` (`380`) for `max_tenants = 1, max_pending = 1`
        //    allows advancing worst-case 190-byte floor records through two successive advances
        //    (triggering automatic compaction on the second advance) without stalling.
        let mut store =
            LocalFloorStore::open_with_tenant_limits(&dir, MAX_FLOOR_RECORD_BYTES * 2, 1, 1)?;
        let base_epoch: u64 = 10_000_000_000_000_000_000;
        let base_cp = FloorCheckpoint {
            tenant_id: t1.clone(),
            epoch: base_epoch,
            state_digest: digest(0xAA),
        };
        let encoded_base = encode_checkpoint(&base_cp);
        assert_eq!(encoded_base.len() as u64, MAX_FLOOR_RECORD_BYTES);
        fs::write(dir.join("floors").join(floor_file_name(&t1)), &encoded_base)?;
        fs::write(dir.join(FLOORS_JOURNAL_FILE), &encoded_base)?;
        for epoch in [base_epoch + 1, base_epoch + 2] {
            let (pending, ack, cp) = make_pending_and_ack(&t1, epoch, 0xAB);
            assert_eq!(encode_checkpoint(&cp).len() as u64, MAX_FLOOR_RECORD_BYTES);
            store.record_pending_intent(&pending)?;
            store.commit_anchored_advance(
                &pending,
                &ack,
                cp.clone(),
                Some(&asserted_anchor(&cp)?),
            )?;
        }
        assert_eq!(
            store.current_floor(&t1)?.map(|c| c.epoch),
            Some(base_epoch + 2)
        );
        assert!(dir.join("floors.journal.gen.00000001").exists());
        drop(store);

        // 3. Oversized `.floor` file (> MAX_FLOOR_RECORD_BYTES) fails closed even when smaller
        //    than `self.max_bytes`.
        let oversize_dir = temp_dir("floor-oversized-file-bound");
        let mut oversize_store = LocalFloorStore::open(&oversize_dir)?;
        let (p1, ack1, cp1) = make_pending_and_ack(&t2, 1, 0x22);
        oversize_store.record_pending_intent(&p1)?;
        oversize_store.commit_anchored_advance(
            &p1,
            &ack1,
            cp1.clone(),
            Some(&asserted_anchor(&cp1)?),
        )?;
        let floor_path = oversize_dir.join("floors").join(floor_file_name(&t2));
        fs::write(
            &floor_path,
            vec![b'a'; (MAX_FLOOR_RECORD_BYTES as usize) + 64],
        )?;
        assert!(matches!(
            oversize_store.current_floor(&t2),
            Err(LocalStoreError::InvalidInput(
                "file exceeds maximum permitted size"
            ))
        ));
        assert!(matches!(
            LocalFloorStore::open(&oversize_dir),
            Err(LocalStoreError::InvalidInput(
                "file exceeds maximum permitted size"
            ))
        ));

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&oversize_dir);
        Ok(())
    }

    #[test]
    fn floor_store_rejects_reopen_and_peer_writes_when_existing_pending_exceeds_quota()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("floor-reopen-over-pending-quota");
        let t1 = sample_tenant("f1")?;
        let t2 = sample_tenant("f2")?;
        let t3 = sample_tenant("f3")?;

        let mut wide =
            LocalFloorStore::open_with_tenant_limits(&dir, MAX_PENDING_RECORD_BYTES * 6, 3, 2)?;
        let mut narrow =
            LocalFloorStore::open_with_tenant_limits(&dir, MAX_PENDING_RECORD_BYTES * 6, 1, 2)?;

        let (p1, _, _) = make_pending_and_ack(&t1, 1, 0x01);
        let (p2, _, _) = make_pending_and_ack(&t1, 2, 0x02);
        wide.record_pending_intent(&p1)?;
        wide.record_pending_intent(&p2)?;

        // Reopening with `max_pending_intents_per_tenant = 1` fails closed immediately because `t1`
        // already holds 2 pending intents.
        assert!(matches!(
            LocalFloorStore::open_with_tenant_limits(&dir, MAX_PENDING_RECORD_BYTES * 6, 1, 2),
            Err(LocalStoreError::CapacityExceeded(_))
        ));
        assert!(matches!(
            LocalFloorStore::open_with_limits(&dir, MAX_PENDING_RECORD_BYTES * 6, 1),
            Err(LocalStoreError::CapacityExceeded(_))
        ));

        // Peer handle opened earlier with tighter `max_pending_intents_per_tenant = 1` also fails
        // closed on new pending writes for sibling tenant `t2` once `t1` exceeds quota, while
        // idempotent replay of an existing pending intent still succeeds.
        narrow.record_pending_intent(&p1)?;
        let (p_t2, _, _) = make_pending_and_ack(&t2, 1, 0x10);
        assert!(matches!(
            narrow.record_pending_intent(&p_t2),
            Err(LocalStoreError::CapacityExceeded(_))
        ));

        // Similarly, if a wider peer handle admits `t2` and `t3` (3 admitted tenants total)
        // beyond `narrow_tenants.max_tenants = 2`, `narrow_tenants` fails closed on new writes
        // even for an already-admitted tenant.
        let mut wide3 =
            LocalFloorStore::open_with_tenant_limits(&dir, MAX_PENDING_RECORD_BYTES * 9, 3, 3)?;
        wide3.record_pending_intent(&p_t2)?;
        let (p_t3, _, _) = make_pending_and_ack(&t3, 1, 0x20);
        wide3.record_pending_intent(&p_t3)?;
        let mut narrow_tenants =
            LocalFloorStore::open_with_tenant_limits(&dir, MAX_PENDING_RECORD_BYTES * 9, 3, 3)?;
        narrow_tenants.max_tenants = 2;
        let (p1_3, _, _) = make_pending_and_ack(&t1, 3, 0x03);
        assert!(matches!(
            narrow_tenants.record_pending_intent(&p1_3),
            Err(LocalStoreError::CapacityExceeded(_))
        ));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn asserted_anchor_and_epoch_step_bounds_fail_closed_across_intake_commit_and_wal()
    -> Result<(), LocalStoreError> {
        let tenant = sample_tenant("f4")?;

        // 1. `AssertedAnchor::asserted_verified` enforces `1..=MAX_ADMITTED_FLOOR_EPOCH`.
        for bad_epoch in [0u64, MAX_ADMITTED_FLOOR_EPOCH + 1, u64::MAX] {
            let bad_cp = FloorCheckpoint {
                tenant_id: tenant.clone(),
                epoch: bad_epoch,
                state_digest: digest(0x01),
            };
            assert!(matches!(
                AssertedAnchor::asserted_verified(bad_cp),
                Err(LocalStoreError::InvalidInput(_))
            ));
        }
        for ok_epoch in [1u64, MAX_ADMITTED_FLOOR_EPOCH] {
            let ok_cp = FloorCheckpoint {
                tenant_id: tenant.clone(),
                epoch: ok_epoch,
                state_digest: digest(0x02),
            };
            let asserted = AssertedAnchor::asserted_verified(ok_cp.clone())?;
            assert_eq!(asserted.checkpoint(), &ok_cp);
        }

        // 2. Zero-sequence pending intents fail closed before consuming a 1-slot tenant quota.
        let dir = temp_dir("floor-bounds-intake");
        let mut store =
            LocalFloorStore::open_with_tenant_limits(&dir, MAX_FLOOR_RECORD_BYTES * 8, 1, 1)?;
        let (p_zero, _, _) = make_pending_and_ack(&tenant, 0, 0x00);
        assert!(matches!(
            store.record_pending_intent(&p_zero),
            Err(LocalStoreError::Kernel(KernelError::TrustFloorDowngrade {
                current: 0,
                candidate: 0,
            }))
        ));
        assert!(store.recover_pending()?.is_empty());
        // Over-delta above empty floor (`0 + MAX_ANCHORED_EPOCH_ADVANCE + 1`) fails closed.
        let (p_over_delta_empty, _, cp_over_delta_empty) =
            make_pending_and_ack(&tenant, MAX_ANCHORED_EPOCH_ADVANCE + 1, 0x03);
        assert!(matches!(
            store.record_pending_intent(&p_over_delta_empty),
            Err(LocalStoreError::InvalidInput(_))
        ));
        // Exact delta boundary above empty floor (`MAX_ANCHORED_EPOCH_ADVANCE`) succeeds and commits.
        let (p_exact_delta_empty, ack_exact_empty, cp_exact_empty) =
            make_pending_and_ack(&tenant, MAX_ANCHORED_EPOCH_ADVANCE, 0x04);
        store.record_pending_intent(&p_exact_delta_empty)?;
        store.commit_anchored_advance(
            &p_exact_delta_empty,
            &ack_exact_empty,
            cp_exact_empty.clone(),
            Some(&asserted_anchor(&cp_exact_empty)?),
        )?;
        assert_eq!(store.current_floor(&tenant)?, Some(cp_exact_empty.clone()));

        // 3. Relative step boundary above a non-zero active floor (`current = 5`).
        let rel_dir = temp_dir("floor-bounds-relative");
        let mut rel_store = LocalFloorStore::open(&rel_dir)?;
        let (p5, ack5, cp5) = make_pending_and_ack(&tenant, 5, 0x05);
        rel_store.record_pending_intent(&p5)?;
        rel_store.commit_anchored_advance(
            &p5,
            &ack5,
            cp5.clone(),
            Some(&asserted_anchor(&cp5)?),
        )?;
        let (p_over_rel, ack_over_rel, cp_over_rel) =
            make_pending_and_ack(&tenant, 5 + MAX_ANCHORED_EPOCH_ADVANCE + 1, 0x06);
        assert!(matches!(
            rel_store.record_pending_intent(&p_over_rel),
            Err(LocalStoreError::InvalidInput(_))
        ));
        // Even if seeded directly in `pending.journal` with a matching external anchor,
        // `commit_anchored_advance` rejects over-step via `validate_anchored_epoch_ceiling_and_step`.
        fs::write(
            rel_dir.join(PENDING_JOURNAL_FILE),
            encode_pending(&p_over_rel),
        )?;
        assert!(matches!(
            rel_store.commit_anchored_advance(
                &p_over_rel,
                &ack_over_rel,
                cp_over_rel.clone(),
                Some(&asserted_anchor(&cp_over_rel)?),
            ),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(!rel_dir.join(COMMIT_WAL_FILE).exists());
        fs::write(rel_dir.join(PENDING_JOURNAL_FILE), "")?;
        // Exact boundary `5 + MAX_ANCHORED_EPOCH_ADVANCE` is accepted and commits cleanly.
        let (p_ok_rel, ack_ok_rel, cp_ok_rel) =
            make_pending_and_ack(&tenant, 5 + MAX_ANCHORED_EPOCH_ADVANCE, 0x07);
        rel_store.record_pending_intent(&p_ok_rel)?;
        rel_store.commit_anchored_advance(
            &p_ok_rel,
            &ack_ok_rel,
            cp_ok_rel.clone(),
            Some(&asserted_anchor(&cp_ok_rel)?),
        )?;
        assert_eq!(rel_store.current_floor(&tenant)?, Some(cp_ok_rel));

        // 4. Ceiling check (`MAX_ADMITTED_FLOOR_EPOCH` accepted, `MAX_ADMITTED_FLOOR_EPOCH + 1`
        //    rejected even on a contiguous `+1` step where `evaluate_trust_floor` admits it).
        let ceil_dir = temp_dir("floor-bounds-ceiling");
        let mut ceil_store = LocalFloorStore::open(&ceil_dir)?;
        let near_ceil = FloorCheckpoint {
            tenant_id: tenant.clone(),
            epoch: MAX_ADMITTED_FLOOR_EPOCH - 1,
            state_digest: digest(0x08),
        };
        let encoded_near = encode_checkpoint(&near_ceil);
        fs::write(
            ceil_dir.join("floors").join(floor_file_name(&tenant)),
            &encoded_near,
        )?;
        fs::write(ceil_dir.join(FLOORS_JOURNAL_FILE), &encoded_near)?;
        let (p_at_ceil, ack_at_ceil, cp_at_ceil) =
            make_pending_and_ack(&tenant, MAX_ADMITTED_FLOOR_EPOCH, 0x0A);
        ceil_store.record_pending_intent(&p_at_ceil)?;
        ceil_store.commit_anchored_advance(
            &p_at_ceil,
            &ack_at_ceil,
            cp_at_ceil.clone(),
            Some(&asserted_anchor(&cp_at_ceil)?),
        )?;
        assert_eq!(ceil_store.current_floor(&tenant)?, Some(cp_at_ceil.clone()));
        let (p_over_ceil, ack_over_ceil, cp_over_ceil) =
            make_pending_and_ack(&tenant, MAX_ADMITTED_FLOOR_EPOCH + 1, 0x09);
        assert!(matches!(
            ceil_store.record_pending_intent(&p_over_ceil),
            Err(LocalStoreError::InvalidInput(_))
        ));
        fs::write(
            ceil_dir.join(PENDING_JOURNAL_FILE),
            encode_pending(&p_over_ceil),
        )?;
        assert!(matches!(
            ceil_store.commit_anchored_advance(&p_over_ceil, &ack_over_ceil, cp_over_ceil, None),
            Err(LocalStoreError::InvalidInput(_))
        ));
        assert!(!ceil_dir.join(COMMIT_WAL_FILE).exists());

        // 5. Crafted `commit.wal` replay rejects invalid anchor epochs, over-step, and over-ceiling,
        //    while accepting exact boundary `MAX_ANCHORED_EPOCH_ADVANCE`.
        for bad_anchor_epoch in [0u64, MAX_ADMITTED_FLOOR_EPOCH + 1] {
            let wal_dir = temp_dir("floor-wal-bad-anchor");
            let mut s = LocalFloorStore::open(&wal_dir)?;
            let (p1, _, _) = make_pending_and_ack(&tenant, 1, 0x11);
            s.record_pending_intent(&p1)?;
            let bad_anchor = FloorCheckpoint {
                tenant_id: tenant.clone(),
                epoch: bad_anchor_epoch,
                state_digest: digest(0x11),
            };
            fs::write(
                wal_dir.join(COMMIT_WAL_FILE),
                encode_wal(&wal_entry(&p1, Some(&bad_anchor))),
            )?;
            drop(s);
            assert!(matches!(
                LocalFloorStore::open(&wal_dir),
                Err(LocalStoreError::InvalidInput(_))
            ));
            let _ = fs::remove_dir_all(&wal_dir);
        }

        // Over-delta WAL (`0 -> MAX_ANCHORED_EPOCH_ADVANCE + 1`, with matching anchor) fails closed.
        let wal_delta_dir = temp_dir("floor-wal-over-delta");
        let wal_delta_store = LocalFloorStore::open(&wal_delta_dir)?;
        drop(wal_delta_store);
        fs::write(
            wal_delta_dir.join(COMMIT_WAL_FILE),
            encode_wal(&wal_entry(&p_over_delta_empty, Some(&cp_over_delta_empty))),
        )?;
        assert!(matches!(
            LocalFloorStore::open(&wal_delta_dir),
            Err(LocalStoreError::InvalidInput(_))
        ));

        // Over-ceiling WAL (`MAX_ADMITTED_FLOOR_EPOCH -> MAX_ADMITTED_FLOOR_EPOCH + 1`) fails.
        let wal_ceil_dir = temp_dir("floor-wal-over-ceil");
        let wal_ceil_store = LocalFloorStore::open(&wal_ceil_dir)?;
        drop(wal_ceil_store);
        let encoded_at_ceil = encode_checkpoint(&cp_at_ceil);
        fs::write(
            wal_ceil_dir.join("floors").join(floor_file_name(&tenant)),
            &encoded_at_ceil,
        )?;
        fs::write(wal_ceil_dir.join(FLOORS_JOURNAL_FILE), &encoded_at_ceil)?;
        fs::write(
            wal_ceil_dir.join(COMMIT_WAL_FILE),
            encode_wal(&wal_entry(&p_over_ceil, None)),
        )?;
        assert!(matches!(
            LocalFloorStore::open(&wal_ceil_dir),
            Err(LocalStoreError::InvalidInput(_))
        ));

        // Exact boundary WAL (`0 -> MAX_ANCHORED_EPOCH_ADVANCE`, with matching anchor) replays cleanly.
        let wal_ok_dir = temp_dir("floor-wal-exact-delta");
        let mut wal_ok_store = LocalFloorStore::open(&wal_ok_dir)?;
        wal_ok_store.record_pending_intent(&p_exact_delta_empty)?;
        fs::write(
            wal_ok_dir.join(COMMIT_WAL_FILE),
            encode_wal(&wal_entry(&p_exact_delta_empty, Some(&cp_exact_empty))),
        )?;
        drop(wal_ok_store);
        let reopened_ok = LocalFloorStore::open(&wal_ok_dir)?;
        assert_eq!(
            reopened_ok.current_floor(&tenant)?.map(|c| c.epoch),
            Some(MAX_ANCHORED_EPOCH_ADVANCE)
        );

        for d in [
            dir,
            rel_dir,
            ceil_dir,
            wal_delta_dir,
            wal_ceil_dir,
            wal_ok_dir,
        ] {
            let _ = fs::remove_dir_all(&d);
        }
        Ok(())
    }

    #[test]
    fn commit_anchored_advance_reestablishes_unverified_pending_before_publishing_wal()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("floor-unverified-pending-commit");
        let tenant = sample_tenant("f5")?;
        let mut handle_a = LocalFloorStore::open(&dir)?;
        let (p1, ack1, cp1) = make_pending_and_ack(&tenant, 1, 0x51);

        // Fail the file sync inside `record_pending_intent` so `p1` bytes become visible in
        // `pending.journal` without a durable witness.
        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            handle_a.record_pending_intent(&p1),
            Err(LocalStoreError::Io(_))
        ));
        assert!(dir.join(PENDING_JOURNAL_FILE).exists());
        drop(handle_a);

        // Reopen with a fresh handle whose pending durability cache is unverified. Inject a file
        // sync failure on the `ensure_pending_durable_locked` rewrite: `commit_anchored_advance`
        // MUST fail closed BEFORE publishing `commit.wal`.
        let mut handle_b = LocalFloorStore::open(&dir)?;
        let verified = asserted_anchor(&cp1)?;
        fault_injection::fail_next_file_syncs(1);
        assert!(matches!(
            handle_b.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&verified)),
            Err(LocalStoreError::Io(_))
        ));
        assert!(!dir.join(COMMIT_WAL_FILE).exists());
        assert_eq!(handle_b.current_floor(&tenant)?, None);

        // Retry without fault injection succeeds durably.
        handle_b.commit_anchored_advance(&p1, &ack1, cp1.clone(), Some(&verified))?;
        assert_eq!(handle_b.current_floor(&tenant)?, Some(cp1));
        assert!(!dir.join(COMMIT_WAL_FILE).exists());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn floor_and_pending_generation_numbers_remain_monotonic_across_cap_one_and_full_prune()
    -> Result<(), LocalStoreError> {
        let dir = temp_dir("floor-gen-monotonic-meta");
        let tenant = sample_tenant("f6")?;
        // 2 * MAX_FLOOR_RECORD_BYTES = 380 bytes: 2 small entries (171 * 2 = 342) fit, every
        // subsequent advance triggers automatic compaction.
        let mut store =
            LocalFloorStore::open_with_tenant_limits(&dir, MAX_FLOOR_RECORD_BYTES * 2, 1, 1)?
                .with_archive_limits(1, 1)?;

        // Seed 2 epochs so journal is near full, then 3 advances trigger 3 automatic compactions
        // under `max_floor_generation_archives = 1`.
        for epoch in 1..=2u64 {
            let (p, ack, cp) = make_pending_and_ack(&tenant, epoch, epoch as u8);
            store.record_pending_intent(&p)?;
            store.commit_anchored_advance(&p, &ack, cp.clone(), Some(&asserted_anchor(&cp)?))?;
        }
        assert!(!dir.join(FLOORS_GENERATIONS_META_FILE).exists());

        for (idx, epoch) in (3..=5u64).enumerate() {
            let expected_gen = (idx as u64) + 1;
            let (p, ack, cp) = make_pending_and_ack(&tenant, epoch, epoch as u8);
            store.record_pending_intent(&p)?;
            store.commit_anchored_advance(&p, &ack, cp.clone(), Some(&asserted_anchor(&cp)?))?;
            let archives = list_generation_files(&dir, FLOORS_JOURNAL_FILE)?;
            assert_eq!(
                archives,
                vec![format!("floors.journal.gen.{expected_gen:08}")]
            );
            assert_eq!(
                fs::read_to_string(dir.join(FLOORS_GENERATIONS_META_FILE))?,
                format!("gen-meta-v1|{expected_gen}\n")
            );
        }

        // Explicitly prune ALL floor archives (`retain_latest = 0`) and reopen: next compaction
        // MUST allocate generation 00000004 (never reusing 00000001).
        assert_eq!(store.prune_floor_generation_archives(0)?, 1);
        assert!(list_generation_files(&dir, FLOORS_JOURNAL_FILE)?.is_empty());
        drop(store);

        let mut store =
            LocalFloorStore::open_with_tenant_limits(&dir, MAX_FLOOR_RECORD_BYTES * 2, 1, 1)?
                .with_archive_limits(1, 1)?;
        let (p6, ack6, cp6) = make_pending_and_ack(&tenant, 6, 0x06);
        store.record_pending_intent(&p6)?;
        store.commit_anchored_advance(&p6, &ack6, cp6.clone(), Some(&asserted_anchor(&cp6)?))?;
        assert_eq!(
            list_generation_files(&dir, FLOORS_JOURNAL_FILE)?,
            vec!["floors.journal.gen.00000004".to_string()]
        );
        assert_eq!(
            fs::read_to_string(dir.join(FLOORS_GENERATIONS_META_FILE))?,
            "gen-meta-v1|4\n"
        );

        // Legacy upgrade path: remove `floors.generations.meta` while `00000004` exists on disk,
        // then call `prune_floor_generation_archives(0)` -> meta MUST be persisted at 4 before
        // unlinking, so next compaction allocates 00000005.
        fs::remove_file(dir.join(FLOORS_GENERATIONS_META_FILE))?;
        assert_eq!(store.prune_floor_generation_archives(0)?, 1);
        assert_eq!(
            fs::read_to_string(dir.join(FLOORS_GENERATIONS_META_FILE))?,
            "gen-meta-v1|4\n"
        );
        drop(store);

        let mut store =
            LocalFloorStore::open_with_tenant_limits(&dir, MAX_FLOOR_RECORD_BYTES * 2, 1, 1)?
                .with_archive_limits(1, 1)?;
        let (p7, ack7, cp7) = make_pending_and_ack(&tenant, 7, 0x07);
        store.record_pending_intent(&p7)?;
        store.commit_anchored_advance(&p7, &ack7, cp7.clone(), Some(&asserted_anchor(&cp7)?))?;
        assert_eq!(
            list_generation_files(&dir, FLOORS_JOURNAL_FILE)?,
            vec!["floors.journal.gen.00000005".to_string()]
        );

        // High-water non-regression during prune: if meta is ahead of remaining on-disk archives
        // (`9 > 5`), pruning `retain_latest = 0` must preserve `9` and next explicit compaction
        // allocates `10`.
        fs::write(dir.join(FLOORS_GENERATIONS_META_FILE), "gen-meta-v1|9\n")?;
        assert_eq!(store.prune_floor_generation_archives(0)?, 1);
        assert_eq!(
            fs::read_to_string(dir.join(FLOORS_GENERATIONS_META_FILE))?,
            "gen-meta-v1|9\n"
        );
        let comp10 = store.compact_floor_journal()?;
        assert_eq!(
            comp10.archived_generation.as_deref(),
            Some("floors.journal.gen.00000010")
        );
        assert_eq!(
            fs::read_to_string(dir.join(FLOORS_GENERATIONS_META_FILE))?,
            "gen-meta-v1|10\n"
        );

        // Pending withdrawal under `max_pending_generation_archives = 1` stays monotonic across
        // automatic rotation AND explicit `prune_pending_generation_archives(0)` + reopen.
        for (idx, seq) in (20..=22u64).enumerate() {
            let expected_gen = (idx as u64) + 1;
            let (p, _, _) = make_pending_and_ack(&tenant, seq, 0x20);
            store.record_pending_intent(&p)?;
            let wd = store.withdraw_pending_intent(&tenant, seq)?;
            assert_eq!(
                wd.archived_generation.as_deref(),
                Some(format!("pending.journal.gen.{expected_gen:08}").as_str())
            );
            assert_eq!(
                fs::read_to_string(dir.join(PENDING_GENERATIONS_META_FILE))?,
                format!("gen-meta-v1|{expected_gen}\n")
            );
        }
        assert_eq!(store.prune_pending_generation_archives(0)?, 1);
        assert!(list_generation_files(&dir, PENDING_JOURNAL_FILE)?.is_empty());
        drop(store);

        let mut store =
            LocalFloorStore::open_with_tenant_limits(&dir, MAX_FLOOR_RECORD_BYTES * 2, 1, 1)?
                .with_archive_limits(1, 1)?;
        let (p23, _, _) = make_pending_and_ack(&tenant, 23, 0x23);
        store.record_pending_intent(&p23)?;
        let wd4 = store.withdraw_pending_intent(&tenant, 23)?;
        assert_eq!(
            wd4.archived_generation.as_deref(),
            Some("pending.journal.gen.00000004")
        );
        drop(store);

        // Cross-store isolation: directories containing `floors.generations.meta` or
        // `pending.generations.meta` cannot be opened as a receipt journal or staging store.
        for meta_name in [FLOORS_GENERATIONS_META_FILE, PENDING_GENERATIONS_META_FILE] {
            let foreign_dir = temp_dir("foreign-gen-meta");
            fs::create_dir_all(&foreign_dir)?;
            fs::write(foreign_dir.join(meta_name), "gen-meta-v1|1\n")?;
            assert!(matches!(
                DurableReceiptJournal::open(&foreign_dir),
                Err(LocalStoreError::StoreKindMismatch { .. })
            ));
            assert!(matches!(
                LocalStagingStore::open(&foreign_dir),
                Err(LocalStoreError::StoreKindMismatch { .. })
            ));
            let _ = fs::remove_dir_all(&foreign_dir);
        }

        // Corrupt generations metadata files fail closed on `LocalFloorStore::open`.
        let corrupt_payloads: &[&[u8]] = &[
            b"",
            b"gen-meta-v1|1\ngen-meta-v1|2\n",
            b"gen-meta-v1\n",
            b"gen-meta-v1|1|extra\n",
            b"gen-meta-v2|1\n",
            b"gen-meta-v1|abc\n",
            b"gen-meta-v1|01\n",
            b"gen-meta-v1|0\n",
            b"gen-meta-v1|1\r\n",
            &[0xff, 0xfe, b'\n'],
        ];
        for meta_name in [FLOORS_GENERATIONS_META_FILE, PENDING_GENERATIONS_META_FILE] {
            let saved = fs::read(dir.join(meta_name))?;
            for bad in corrupt_payloads {
                fs::write(dir.join(meta_name), bad)?;
                assert!(matches!(
                    LocalFloorStore::open_with_tenant_limits(
                        &dir,
                        MAX_FLOOR_RECORD_BYTES * 2,
                        1,
                        1
                    ),
                    Err(LocalStoreError::CorruptedRecord(_))
                ));
            }
            let oversized = vec![b'a'; (MAX_FLOOR_GENERATIONS_META_BYTES as usize) + 1];
            fs::write(dir.join(meta_name), &oversized)?;
            assert!(matches!(
                LocalFloorStore::open_with_tenant_limits(&dir, MAX_FLOOR_RECORD_BYTES * 2, 1, 1),
                Err(LocalStoreError::CorruptedRecord(_))
            ));
            fs::write(dir.join(meta_name), &saved)?;
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn floor_persisted_decoders_property_roundtrip_and_no_panic() -> Result<(), LocalStoreError> {
        let iterations = std::env::var("MUNIO_FUZZ_ITERATIONS")
            .ok()
            .and_then(|raw| raw.parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(256);
        let mut state = std::env::var("MUNIO_FUZZ_SEED")
            .ok()
            .and_then(|raw| {
                raw.strip_prefix("0x").map_or_else(
                    || raw.parse::<u64>().ok(),
                    |hex| u64::from_str_radix(hex, 16).ok(),
                )
            })
            .unwrap_or(0x464c_4f4f_5250_524f)
            ^ 0x21;
        let mut next_u64 = || {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };

        for iter in 0..iterations {
            let mut digest_bytes = [0_u8; 64];
            for chunk in digest_bytes.as_chunks_mut::<8>().0 {
                chunk.copy_from_slice(&next_u64().to_le_bytes());
            }
            let digest = Sha512Digest::from_bytes(digest_bytes);
            let tenant = TenantId::parse(&format!(
                "11111111-2222-3333-4444-{:012x}",
                next_u64() & 0xffff_ffff_ffff
            ))
            .map_err(|_| LocalStoreError::InvalidInput("tenant"))?;
            let epoch = next_u64();

            let cp = FloorCheckpoint {
                tenant_id: tenant.clone(),
                epoch,
                state_digest: digest,
            };
            let encoded_cp = encode_checkpoint(&cp);
            assert_eq!(decode_checkpoint(&encoded_cp)?, cp);

            let pending = PendingAdvance {
                tenant_id: tenant,
                trust_root_id: next_u64(),
                role_id: next_u64(),
                sequence: next_u64(),
                checkpoint_digest: digest,
            };
            let encoded_pending = encode_pending(&pending);
            assert_eq!(decode_pending(&encoded_pending)?, pending);

            let wal = CommitWalEntry {
                pending,
                anchor: if (next_u64() & 1) == 0 {
                    Some(cp)
                } else {
                    None
                },
            };
            let encoded_wal = encode_wal(&wal);
            assert_eq!(decode_wal(&encoded_wal)?, wal);

            let gen_num = (next_u64() % u64::MAX).saturating_add(1);
            let encoded_meta = encode_floor_generations_meta(gen_num);
            assert_eq!(decode_floor_generations_meta(&encoded_meta)?, gen_num);

            // Mutated and arbitrary strings must never panic; any admitted decode must round-trip.
            let mut raw = match iter % 4 {
                0 => encoded_cp.into_bytes(),
                1 => encoded_pending.into_bytes(),
                2 => encoded_wal.into_bytes(),
                _ => encoded_meta.into_bytes(),
            };
            if !raw.is_empty() {
                let flips = 1 + usize::try_from(next_u64() % 4).unwrap_or(0);
                for _ in 0..flips {
                    let pos = usize::try_from(next_u64()).unwrap_or(0) % raw.len();
                    raw[pos] = u8::try_from(next_u64() & 0xff).unwrap_or(0);
                }
            }
            let text = String::from_utf8_lossy(&raw);
            if let Ok(decoded) = decode_checkpoint(&text) {
                assert_eq!(decode_checkpoint(&encode_checkpoint(&decoded))?, decoded);
            }
            if let Ok(decoded) = decode_pending(&text) {
                assert_eq!(decode_pending(&encode_pending(&decoded))?, decoded);
            }
            if let Ok(decoded) = decode_wal(&text) {
                assert_eq!(decode_wal(&encode_wal(&decoded))?, decoded);
            }
            if let Ok(decoded) = decode_floor_generations_meta(&text) {
                assert!(decoded > 0);
                assert_eq!(
                    decode_floor_generations_meta(&encode_floor_generations_meta(decoded))?,
                    decoded
                );
            }
        }
        Ok(())
    }
}

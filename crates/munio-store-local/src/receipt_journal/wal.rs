//! Transactional `rotation.wal` framing, generation archive loading, and crash recovery.
//!
//! # Invariants
//!
//! - Every rotation commits through `rotation.wal` (`rot-v2`) binding the target generation name,
//!   active journal SHA-256, previous sealed-index presence and SHA-256, next sealed-index
//!   SHA-256, and record counts via domain-separated SHA-256 digests.
//! - Replaying a valid `rotation.wal` under the exclusive store lock converges the generation
//!   archive, `receipts.generations.meta`, `receipts.sealed.index`, and truncated
//!   `receipts.journal` idempotently across all intermediate crash points.

use std::collections::BTreeMap;
use std::path::Path;

use munio_contracts::digest::{
    DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG, DOMAIN_ROTATION_WAL_ACTIVE_SHA256_TAG,
    DOMAIN_ROTATION_WAL_SEALED_NEXT_SHA256_TAG, DOMAIN_ROTATION_WAL_SEALED_PREV_SHA256_TAG,
    Sha256Digest,
};
use munio_contracts::ids::TenantId;
use munio_contracts::ports::{ReceiptId, ReceiptRecord};
use munio_crypto::digest::try_sha256_domain;

use crate::LocalStoreError;
use crate::staging::{
    DirIdentity, atomic_write_raw_in_verified_dir, list_contiguous_generation_files_verified,
    open_regular_file_read_in_verified_dir, parse_canonical_u64, parse_generation_suffix,
    read_bounded_from_file, read_regular_utf8_in_verified_dir, remove_file_in_verified_dir,
    split_lf_lines, stat_entry_exists_nofollow_in_verified_dir,
    stat_regular_entry_nofollow_in_verified_dir, sync_dir_identity,
};

use super::state::{encode_receipt_list, parse_receipt_chunk_into};
use super::witness::{JournalFileKind, invalidate_shared_witness, record_shared_witness};
use super::{
    MAX_GENERATIONS_META_BYTES, MAX_ROTATION_WAL_BYTES, RECEIPTS_GENERATIONS_META_FILE,
    RECEIPTS_GENERATIONS_META_VERSION, RECEIPTS_JOURNAL_FILE, RECEIPTS_SEALED_INDEX_FILE,
    ROTATION_WAL_FILE, ROTATION_WAL_VERSION, ReceiptJournalRotation,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RotationWalEntry {
    pub(super) generation: String,
    pub(super) generation_number: u64,
    pub(super) active_len: u64,
    pub(super) active_digest: Sha256Digest,
    pub(super) sealed_prev_len: u64,
    pub(super) sealed_prev_digest: Sha256Digest,
    pub(super) sealed_next_len: u64,
    pub(super) sealed_next_digest: Sha256Digest,
    pub(super) rotated_records: usize,
    pub(super) total_sealed_records: usize,
}

pub(super) fn encode_rotation_wal(entry: &RotationWalEntry) -> String {
    format!(
        "{ROTATION_WAL_VERSION}|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
        entry.generation,
        entry.active_len,
        entry.active_digest.to_hex(),
        entry.sealed_prev_len,
        entry.sealed_prev_digest.to_hex(),
        entry.sealed_next_len,
        entry.sealed_next_digest.to_hex(),
        entry.rotated_records,
        entry.total_sealed_records,
    )
}

fn parse_canonical_usize(raw: &str, msg: &'static str) -> Result<usize, LocalStoreError> {
    let val = parse_canonical_u64(raw, msg)?;
    usize::try_from(val).map_err(|_| LocalStoreError::CorruptedRecord(msg))
}

pub(super) fn parse_rotation_generation_number(generation: &str) -> Result<u64, LocalStoreError> {
    let gen_prefix = format!("{RECEIPTS_JOURNAL_FILE}.gen.");
    let Some(gen_suffix) = generation.strip_prefix(&gen_prefix) else {
        return Err(LocalStoreError::CorruptedRecord(
            "invalid generation name in rotation WAL",
        ));
    };
    parse_generation_suffix(gen_suffix)
}

pub(super) fn encode_generations_meta(highest_generation: u64) -> String {
    format!("{RECEIPTS_GENERATIONS_META_VERSION}|{highest_generation}\n")
}

pub(super) fn decode_generations_meta(raw: &str) -> Result<u64, LocalStoreError> {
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
    if version != RECEIPTS_GENERATIONS_META_VERSION {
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

pub(super) fn has_generations_meta(
    root: &Path,
    root_id: &DirIdentity,
) -> Result<bool, LocalStoreError> {
    Ok(
        open_regular_file_read_in_verified_dir(root, root_id, RECEIPTS_GENERATIONS_META_FILE)?
            .is_some(),
    )
}

pub(super) fn read_generations_meta_strict(
    root: &Path,
    root_id: &DirIdentity,
) -> Result<Option<u64>, LocalStoreError> {
    let Some((file, _fmeta)) =
        open_regular_file_read_in_verified_dir(root, root_id, RECEIPTS_GENERATIONS_META_FILE)?
    else {
        return Ok(None);
    };
    let bytes =
        read_bounded_from_file(file, MAX_GENERATIONS_META_BYTES).map_err(|err| match err {
            LocalStoreError::InvalidInput(_) => LocalStoreError::CorruptedRecord(
                "generations metadata exceeds maximum permitted size",
            ),
            other => other,
        })?;
    let text = String::from_utf8(bytes)
        .map_err(|_| LocalStoreError::CorruptedRecord("stored file is not valid utf-8"))?;
    decode_generations_meta(&text).map(Some)
}

pub(super) fn decode_rotation_wal(raw: &str) -> Result<RotationWalEntry, LocalStoreError> {
    if raw.contains('\r') {
        return Err(LocalStoreError::CorruptedRecord(
            "non-canonical carriage return in rotation WAL",
        ));
    }
    let Some(line) = raw.strip_suffix('\n') else {
        return Err(LocalStoreError::CorruptedRecord(
            "rotation WAL must end with newline",
        ));
    };
    if line.contains('\n') {
        return Err(LocalStoreError::CorruptedRecord(
            "rotation WAL must contain exactly one line",
        ));
    }
    let mut parts = line.split('|');
    let version = parts.next().ok_or(LocalStoreError::CorruptedRecord(
        "missing rotation WAL version",
    ))?;
    if version != ROTATION_WAL_VERSION {
        return Err(LocalStoreError::CorruptedRecord(
            "unexpected rotation WAL version",
        ));
    }
    let generation = parts.next().ok_or(LocalStoreError::CorruptedRecord(
        "missing generation name in rotation WAL",
    ))?;
    let generation_number = parse_rotation_generation_number(generation)?;
    let active_len = parse_canonical_u64(
        parts.next().ok_or(LocalStoreError::CorruptedRecord(
            "missing active length in rotation WAL",
        ))?,
        "invalid active length in rotation WAL",
    )?;
    if active_len == 0 {
        return Err(LocalStoreError::CorruptedRecord(
            "rotation WAL active length must be non-zero",
        ));
    }
    let active_digest = Sha256Digest::from_hex(parts.next().ok_or(
        LocalStoreError::CorruptedRecord("missing active digest in rotation WAL"),
    )?)
    .map_err(|_| LocalStoreError::CorruptedRecord("invalid active digest in rotation WAL"))?;
    let sealed_prev_len = parse_canonical_u64(
        parts.next().ok_or(LocalStoreError::CorruptedRecord(
            "missing previous sealed length in rotation WAL",
        ))?,
        "invalid previous sealed length in rotation WAL",
    )?;
    let sealed_prev_digest = Sha256Digest::from_hex(parts.next().ok_or(
        LocalStoreError::CorruptedRecord("missing previous sealed digest in rotation WAL"),
    )?)
    .map_err(|_| {
        LocalStoreError::CorruptedRecord("invalid previous sealed digest in rotation WAL")
    })?;
    let sealed_next_len = parse_canonical_u64(
        parts.next().ok_or(LocalStoreError::CorruptedRecord(
            "missing next sealed length in rotation WAL",
        ))?,
        "invalid next sealed length in rotation WAL",
    )?;
    if sealed_next_len == 0 {
        return Err(LocalStoreError::CorruptedRecord(
            "rotation WAL next sealed length must be non-zero",
        ));
    }
    let sealed_next_digest = Sha256Digest::from_hex(parts.next().ok_or(
        LocalStoreError::CorruptedRecord("missing next sealed digest in rotation WAL"),
    )?)
    .map_err(|_| LocalStoreError::CorruptedRecord("invalid next sealed digest in rotation WAL"))?;
    let rotated_records = parse_canonical_usize(
        parts.next().ok_or(LocalStoreError::CorruptedRecord(
            "missing rotated record count in rotation WAL",
        ))?,
        "invalid rotated record count in rotation WAL",
    )?;
    let total_sealed_records = parse_canonical_usize(
        parts.next().ok_or(LocalStoreError::CorruptedRecord(
            "missing total sealed record count in rotation WAL",
        ))?,
        "invalid total sealed record count in rotation WAL",
    )?;
    if total_sealed_records == 0 || rotated_records > total_sealed_records {
        return Err(LocalStoreError::CorruptedRecord(
            "inconsistent record counts in rotation WAL",
        ));
    }
    if parts.next().is_some() {
        return Err(LocalStoreError::CorruptedRecord(
            "trailing fields in rotation WAL",
        ));
    }
    Ok(RotationWalEntry {
        generation: String::from(generation),
        generation_number,
        active_len,
        active_digest,
        sealed_prev_len,
        sealed_prev_digest,
        sealed_next_len,
        sealed_next_digest,
        rotated_records,
        total_sealed_records,
    })
}

pub(super) fn has_pending_rotation_wal(
    root: &Path,
    root_id: &DirIdentity,
) -> Result<bool, LocalStoreError> {
    stat_entry_exists_nofollow_in_verified_dir(root, root_id, ROTATION_WAL_FILE)
}

pub(super) fn read_bounded_or_capacity(
    root: &Path,
    root_id: &DirIdentity,
    file_name: &str,
    max_bytes: u64,
    capacity_msg: &'static str,
) -> Result<Option<Vec<u8>>, LocalStoreError> {
    let Some((file, _fmeta)) = open_regular_file_read_in_verified_dir(root, root_id, file_name)?
    else {
        return Ok(None);
    };
    read_bounded_from_file(file, max_bytes)
        .map(Some)
        .map_err(|err| match err {
            LocalStoreError::InvalidInput(_) => LocalStoreError::CapacityExceeded(capacity_msg),
            other => other,
        })
}

pub(super) struct AppliedRotation {
    pub(super) summary: ReceiptJournalRotation,
    pub(super) sealed_records: Vec<ReceiptRecord>,
    pub(super) sealed_bytes: Vec<u8>,
}

pub(super) struct ValidatedRotationWal {
    raw_active: Vec<u8>,
    combined_sealed: Vec<ReceiptRecord>,
    sealed_next_bytes: Vec<u8>,
}

pub(super) fn validate_rotation_wal_locked(
    root: &Path,
    root_id: &DirIdentity,
    wal: &RotationWalEntry,
    max_active_bytes: u64,
    max_sealed_bytes: u64,
) -> Result<ValidatedRotationWal, LocalStoreError> {
    if wal.active_len > max_active_bytes {
        return Err(LocalStoreError::CapacityExceeded(
            "active receipt journal exceeds configured capacity bound",
        ));
    }
    if wal.sealed_next_len > max_sealed_bytes {
        return Err(LocalStoreError::CapacityExceeded(
            "sealed receipt index exceeds configured capacity bound",
        ));
    }

    let gen_bytes = read_bounded_or_capacity(
        root,
        root_id,
        &wal.generation,
        max_active_bytes,
        "active receipt journal exceeds configured capacity bound",
    )?;
    let active_bytes = read_bounded_or_capacity(
        root,
        root_id,
        RECEIPTS_JOURNAL_FILE,
        max_active_bytes,
        "active receipt journal exceeds configured capacity bound",
    )?;

    if let Some(ref bytes) = gen_bytes
        && ((bytes.len() as u64) != wal.active_len
            || try_sha256_domain(DOMAIN_ROTATION_WAL_ACTIVE_SHA256_TAG, bytes)?
                != wal.active_digest)
    {
        return Err(LocalStoreError::CorruptedRecord(
            "archived generation does not match rotation WAL",
        ));
    }
    if let Some(ref bytes) = active_bytes
        && !bytes.is_empty()
        && ((bytes.len() as u64) != wal.active_len
            || try_sha256_domain(DOMAIN_ROTATION_WAL_ACTIVE_SHA256_TAG, bytes)?
                != wal.active_digest)
    {
        return Err(LocalStoreError::CorruptedRecord(
            "active receipt journal does not match rotation WAL",
        ));
    }

    let raw_active = if let Some(bytes) = gen_bytes.as_ref() {
        bytes.clone()
    } else if let Some(bytes) = active_bytes.as_ref().filter(|b| !b.is_empty()) {
        bytes.clone()
    } else {
        return Err(LocalStoreError::CorruptedRecord(
            "rotation WAL active journal payload is missing",
        ));
    };
    let raw_active_text = std::str::from_utf8(&raw_active)
        .map_err(|_| LocalStoreError::CorruptedRecord("stored file is not valid utf-8"))?;

    let cur_sealed = read_bounded_or_capacity(
        root,
        root_id,
        RECEIPTS_SEALED_INDEX_FILE,
        max_sealed_bytes,
        "sealed receipt index exceeds configured capacity bound",
    )?;
    let cur_sealed_bytes = cur_sealed.as_deref().unwrap_or(&[]);
    let cur_sealed_len = cur_sealed_bytes.len() as u64;
    let matches_prev = cur_sealed_len == wal.sealed_prev_len
        && try_sha256_domain(DOMAIN_ROTATION_WAL_SEALED_PREV_SHA256_TAG, cur_sealed_bytes)?
            == wal.sealed_prev_digest;
    let matches_next = cur_sealed_len == wal.sealed_next_len
        && try_sha256_domain(DOMAIN_ROTATION_WAL_SEALED_NEXT_SHA256_TAG, cur_sealed_bytes)?
            == wal.sealed_next_digest;

    let empty_entries: &[ReceiptRecord] = &[];
    let empty_index: BTreeMap<(TenantId, ReceiptId), usize> = BTreeMap::new();

    let (combined_sealed, sealed_next_bytes) = if matches_prev {
        let prev_records = if let Some(ref prev_bytes) = cur_sealed {
            let prev_text = std::str::from_utf8(prev_bytes)
                .map_err(|_| LocalStoreError::CorruptedRecord("stored file is not valid utf-8"))?;
            parse_receipt_chunk_into(
                prev_text,
                &(empty_entries, &empty_index),
                &(empty_entries, &empty_index),
            )?
        } else {
            Vec::new()
        };
        let mut prev_index = BTreeMap::new();
        for (idx, rec) in prev_records.iter().enumerate() {
            prev_index.insert((rec.tenant_id.clone(), rec.receipt_id.clone()), idx);
        }
        let rotated = parse_receipt_chunk_into(
            raw_active_text,
            &(&prev_records, &prev_index),
            &(empty_entries, &empty_index),
        )?;
        if rotated.len() != wal.rotated_records {
            return Err(LocalStoreError::CorruptedRecord(
                "rotation WAL rotated record count mismatch",
            ));
        }
        let mut combined = Vec::with_capacity(prev_records.len() + rotated.len());
        combined.extend(prev_records);
        combined.extend(rotated);
        if combined.len() != wal.total_sealed_records {
            return Err(LocalStoreError::CorruptedRecord(
                "rotation WAL total sealed record count mismatch",
            ));
        }
        let encoded = encode_receipt_list(&combined);
        let bytes = encoded.into_bytes();
        if (bytes.len() as u64) != wal.sealed_next_len
            || try_sha256_domain(DOMAIN_ROTATION_WAL_SEALED_NEXT_SHA256_TAG, &bytes)?
                != wal.sealed_next_digest
        {
            return Err(LocalStoreError::CorruptedRecord(
                "reconstructed sealed receipt index does not match rotation WAL",
            ));
        }
        (combined, bytes)
    } else if matches_next {
        if gen_bytes.is_none() {
            return Err(LocalStoreError::CorruptedRecord(
                "rotation WAL archive missing after sealed index update",
            ));
        }
        let sealed_bytes = cur_sealed.ok_or(LocalStoreError::CorruptedRecord(
            "sealed receipt index missing during rotation WAL recovery",
        ))?;
        let sealed_text = std::str::from_utf8(&sealed_bytes)
            .map_err(|_| LocalStoreError::CorruptedRecord("stored file is not valid utf-8"))?;
        let sealed_records = parse_receipt_chunk_into(
            sealed_text,
            &(empty_entries, &empty_index),
            &(empty_entries, &empty_index),
        )?;
        if sealed_records.len() != wal.total_sealed_records {
            return Err(LocalStoreError::CorruptedRecord(
                "sealed receipt index count does not match rotation WAL",
            ));
        }
        let mut sealed_index = BTreeMap::new();
        for (idx, rec) in sealed_records.iter().enumerate() {
            sealed_index.insert((rec.tenant_id.clone(), rec.receipt_id.clone()), idx);
        }
        let remaining = parse_receipt_chunk_into(
            raw_active_text,
            &(&sealed_records, &sealed_index),
            &(empty_entries, &empty_index),
        )?;
        if !remaining.is_empty() {
            return Err(LocalStoreError::CorruptedRecord(
                "sealed receipt index missing records from rotation WAL active journal",
            ));
        }
        (sealed_records, sealed_bytes)
    } else {
        return Err(LocalStoreError::CorruptedRecord(
            "sealed receipt index does not match rotation WAL",
        ));
    };

    Ok(ValidatedRotationWal {
        raw_active,
        combined_sealed,
        sealed_next_bytes,
    })
}

pub(super) fn apply_rotation_wal_locked(
    root_id: &DirIdentity,
    root: &Path,
    wal: &RotationWalEntry,
    max_active_bytes: u64,
    max_sealed_bytes: u64,
) -> Result<AppliedRotation, LocalStoreError> {
    let ValidatedRotationWal {
        raw_active,
        combined_sealed,
        sealed_next_bytes,
    } = validate_rotation_wal_locked(root, root_id, wal, max_active_bytes, max_sealed_bytes)?;

    invalidate_shared_witness(root_id, root, JournalFileKind::SealedIndex)?;
    invalidate_shared_witness(root_id, root, JournalFileKind::ActiveJournal)?;
    let _ = atomic_write_raw_in_verified_dir(
        root,
        root_id,
        &wal.generation,
        &raw_active,
        max_active_bytes,
    )?;
    let _ = atomic_write_raw_in_verified_dir(
        root,
        root_id,
        RECEIPTS_SEALED_INDEX_FILE,
        &sealed_next_bytes,
        max_sealed_bytes,
    )?;
    let _ = atomic_write_raw_in_verified_dir(
        root,
        root_id,
        RECEIPTS_JOURNAL_FILE,
        b"",
        max_active_bytes,
    )?;
    let gen_meta_body = encode_generations_meta(wal.generation_number);
    let _ = atomic_write_raw_in_verified_dir(
        root,
        root_id,
        RECEIPTS_GENERATIONS_META_FILE,
        gen_meta_body.as_bytes(),
        MAX_GENERATIONS_META_BYTES,
    )?;
    remove_file_in_verified_dir(root, root_id, ROTATION_WAL_FILE)?;
    sync_dir_identity(root, root_id)?;
    let sealed_meta =
        stat_regular_entry_nofollow_in_verified_dir(root, root_id, RECEIPTS_SEALED_INDEX_FILE)?
            .ok_or(LocalStoreError::CorruptedRecord(
                "sealed receipt index disappeared after rotation",
            ))?;
    let active_meta =
        stat_regular_entry_nofollow_in_verified_dir(root, root_id, RECEIPTS_JOURNAL_FILE)?.ok_or(
            LocalStoreError::CorruptedRecord("active receipt journal disappeared after rotation"),
        )?;
    record_shared_witness(
        root_id,
        root,
        JournalFileKind::SealedIndex,
        sealed_meta,
        try_sha256_domain(
            DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG,
            &sealed_next_bytes,
        )?,
    )?;
    record_shared_witness(
        root_id,
        root,
        JournalFileKind::ActiveJournal,
        active_meta,
        try_sha256_domain(DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG, b"")?,
    )?;

    Ok(AppliedRotation {
        summary: ReceiptJournalRotation {
            archived_generation: Some(wal.generation.clone()),
            rotated_records: wal.rotated_records,
            total_sealed_records: wal.total_sealed_records,
        },
        sealed_records: combined_sealed,
        sealed_bytes: sealed_next_bytes,
    })
}

type IndexedReceipts = (
    Vec<ReceiptRecord>,
    BTreeMap<(TenantId, ReceiptId), usize>,
    u64,
);

pub(super) fn load_archived_generation_records(
    root: &Path,
    root_id: &DirIdentity,
    max_archive_bytes: u64,
    strict_meta: bool,
) -> Result<Option<IndexedReceipts>, LocalStoreError> {
    let generations =
        list_contiguous_generation_files_verified(root, root_id, RECEIPTS_JOURNAL_FILE)?;
    if strict_meta {
        let recorded_highest = read_generations_meta_strict(root, root_id)?;
        if generations.is_empty() {
            if recorded_highest.is_some() {
                return Err(LocalStoreError::CorruptedRecord(
                    "generations metadata present without archived receipt generations",
                ));
            }
            return Ok(None);
        }
        let Some(highest_gen) = recorded_highest else {
            return Err(LocalStoreError::CorruptedRecord(
                "missing generations metadata for archived receipt generations",
            ));
        };
        if highest_gen != generations.len() as u64 {
            return Err(LocalStoreError::CorruptedRecord(
                "archived receipt generations do not match recorded highest generation",
            ));
        }
    } else {
        let _ =
            open_regular_file_read_in_verified_dir(root, root_id, RECEIPTS_GENERATIONS_META_FILE)?;
        if generations.is_empty() {
            return Ok(None);
        }
    }
    let highest_gen = generations.len() as u64;
    let empty_entries: &[ReceiptRecord] = &[];
    let empty_index: BTreeMap<(TenantId, ReceiptId), usize> = BTreeMap::new();
    let mut entries: Vec<ReceiptRecord> = Vec::new();
    let mut index: BTreeMap<(TenantId, ReceiptId), usize> = BTreeMap::new();
    for gen_name in generations {
        let bytes = read_bounded_or_capacity(
            root,
            root_id,
            &gen_name,
            max_archive_bytes,
            "archived receipt generation exceeds configured capacity bound",
        )?
        .ok_or(LocalStoreError::CorruptedRecord(
            "archived receipt generation disappeared during verification",
        ))?;
        let text = String::from_utf8(bytes)
            .map_err(|_| LocalStoreError::CorruptedRecord("stored file is not valid utf-8"))?;
        let staged =
            parse_receipt_chunk_into(&text, &(&entries, &index), &(empty_entries, &empty_index))?;
        for record in staged {
            let key = (record.tenant_id.clone(), record.receipt_id.clone());
            let idx = entries.len();
            index.insert(key, idx);
            entries.push(record);
        }
    }
    Ok(Some((entries, index, highest_gen)))
}

pub(super) fn recover_rotation_wal_locked(
    root_id: &DirIdentity,
    root: &Path,
    max_active_bytes: u64,
    max_sealed_bytes: u64,
) -> Result<Option<AppliedRotation>, LocalStoreError> {
    let Some(raw) = read_regular_utf8_in_verified_dir(
        root,
        root_id,
        ROTATION_WAL_FILE,
        MAX_ROTATION_WAL_BYTES,
    )?
    else {
        return Ok(None);
    };
    let wal = decode_rotation_wal(&raw)?;
    apply_rotation_wal_locked(root_id, root, &wal, max_active_bytes, max_sealed_bytes).map(Some)
}

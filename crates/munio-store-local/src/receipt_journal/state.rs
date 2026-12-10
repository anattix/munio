//! Receipt line wire codec and bounded-I/O incremental in-memory `JournalState`.
//!
//! # Invariants
//!
//! - `JournalState` maintains strict tenant-scoped isolation across sealed and active receipts,
//!   enforcing idempotent replay vs `ConflictingReceipt` detection and per-tenant quotas.
//! - Unchanged reads verify file identity and bounded `4 KiB` rolling chunk fingerprints without
//!   re-reading full journals, falling back to full verified rebuild on replacement or truncation.
//! - Sealed-index completeness is fail-closed whenever contiguous generation archives or
//!   `receipts.generations.meta` exist on disk.

use std::collections::BTreeMap;
use std::fs::{self, Metadata};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use munio_contracts::digest::Sha512Digest;
#[cfg(any(not(unix), test))]
use munio_contracts::digest::{DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG, Sha256Digest};
use munio_contracts::ids::TenantId;
use munio_contracts::ports::{ReceiptId, ReceiptRecord};
#[cfg(any(not(unix), test))]
use munio_crypto::digest::try_sha256_domain;

use crate::LocalStoreError;
#[cfg(unix)]
use crate::staging::FileStamp;
use crate::staging::{
    ChunkedPrefixDigest, DirIdentity, has_generation_archives, hash_file_prefix,
    open_regular_file_read, parse_canonical_u64, read_bounded_from_file, split_lf_lines,
};

use super::wal::{has_generations_meta, load_archived_generation_records};
use super::witness::{JournalFileKind, matches_shared_witness};
use super::{RECEIPT_RECORD_VERSION, RECEIPTS_JOURNAL_FILE, RECEIPTS_SEALED_INDEX_FILE};

pub(super) fn encode_receipt(record: &ReceiptRecord) -> String {
    format!(
        "{RECEIPT_RECORD_VERSION}|{}|{}|{}|{}\n",
        record.receipt_id,
        record.tenant_id.as_str(),
        record.floor_epoch,
        record.payload_digest.to_hex()
    )
}

pub(super) fn decode_receipt(line: &str) -> Result<ReceiptRecord, LocalStoreError> {
    if line.contains('\r') {
        return Err(LocalStoreError::CorruptedRecord(
            "non-canonical carriage return in receipt record",
        ));
    }
    let trimmed = line.strip_suffix('\n').unwrap_or(line);
    let mut parts = trimmed.split('|');
    let version = parts
        .next()
        .ok_or(LocalStoreError::CorruptedRecord("missing receipt version"))?;
    if version != RECEIPT_RECORD_VERSION {
        return Err(LocalStoreError::CorruptedRecord(
            "unexpected receipt record version",
        ));
    }
    let receipt_id = parts
        .next()
        .ok_or(LocalStoreError::CorruptedRecord("missing receipt_id"))?;
    let tenant_raw = parts
        .next()
        .ok_or(LocalStoreError::CorruptedRecord("missing tenant_id"))?;
    let epoch_raw = parts
        .next()
        .ok_or(LocalStoreError::CorruptedRecord("missing floor_epoch"))?;
    let digest_raw = parts
        .next()
        .ok_or(LocalStoreError::CorruptedRecord("missing payload_digest"))?;
    if parts.next().is_some() {
        return Err(LocalStoreError::CorruptedRecord(
            "trailing fields in receipt record",
        ));
    }
    let receipt_id = ReceiptId::parse(receipt_id)
        .map_err(|_| LocalStoreError::CorruptedRecord("invalid receipt_id in journal"))?;
    let tenant_id = TenantId::parse(tenant_raw)
        .map_err(|_| LocalStoreError::CorruptedRecord("invalid tenant_id in journal"))?;
    let floor_epoch = parse_canonical_u64(epoch_raw, "invalid floor_epoch in journal")?;
    let payload_digest = Sha512Digest::from_hex(digest_raw)
        .map_err(|_| LocalStoreError::CorruptedRecord("invalid payload_digest in journal"))?;
    Ok(ReceiptRecord::new(
        receipt_id,
        tenant_id,
        floor_epoch,
        payload_digest,
    ))
}

#[cfg(any(not(unix), test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ContentFingerprint {
    len: u64,
    hash: Sha256Digest,
}

#[cfg(any(not(unix), test))]
impl ContentFingerprint {
    pub(super) fn try_of_bytes(bytes: &[u8]) -> Result<Self, LocalStoreError> {
        let hash = try_sha256_domain(DOMAIN_JOURNAL_PREFIX_FINGERPRINT_SHA256_TAG, bytes)?;
        Ok(Self {
            len: bytes.len() as u64,
            hash,
        })
    }
}

#[derive(Debug, Default)]
pub(super) struct JournalState {
    pub(super) sealed_entries: Vec<ReceiptRecord>,
    pub(super) sealed_index: BTreeMap<(TenantId, ReceiptId), usize>,
    pub(super) sealed_tenant_counts: BTreeMap<TenantId, usize>,
    pub(super) sealed_synced_len: u64,
    pub(super) sealed_digest: ChunkedPrefixDigest,
    #[cfg(unix)]
    pub(super) sealed_synced_stamp: Option<FileStamp>,
    pub(super) sealed_durable_len: Option<u64>,
    #[cfg(unix)]
    pub(super) sealed_durable_file_id: Option<(u64, u64)>,
    #[cfg(any(not(unix), test))]
    pub(super) sealed_durable_fingerprint: Option<ContentFingerprint>,

    pub(super) active_entries: Vec<ReceiptRecord>,
    pub(super) active_index: BTreeMap<(TenantId, ReceiptId), usize>,
    pub(super) active_tenant_counts: BTreeMap<TenantId, usize>,
    pub(super) active_synced_offset: u64,
    pub(super) active_digest: ChunkedPrefixDigest,
    #[cfg(unix)]
    pub(super) active_synced_stamp: Option<FileStamp>,
    pub(super) active_durable_len: Option<u64>,
    #[cfg(unix)]
    pub(super) active_durable_file_id: Option<(u64, u64)>,
    #[cfg(any(not(unix), test))]
    pub(super) active_durable_fingerprint: Option<ContentFingerprint>,

    #[cfg(test)]
    pub(super) sealed_reloads: usize,
    #[cfg(test)]
    pub(super) active_noop_syncs: usize,
    #[cfg(test)]
    pub(super) active_incremental_syncs: usize,
    #[cfg(test)]
    pub(super) active_full_reloads: usize,
    #[cfg(test)]
    pub(super) last_sync_bytes_read: u64,
}

pub(super) fn encode_receipt_list(entries: &[ReceiptRecord]) -> String {
    let mut body = String::new();
    for entry in entries {
        body.push_str(&encode_receipt(entry));
    }
    body
}

pub(super) fn parse_receipt_chunk_into(
    chunk: &str,
    existing_sealed: &(&[ReceiptRecord], &BTreeMap<(TenantId, ReceiptId), usize>),
    existing_active: &(&[ReceiptRecord], &BTreeMap<(TenantId, ReceiptId), usize>),
) -> Result<Vec<ReceiptRecord>, LocalStoreError> {
    if !chunk.is_empty() && !chunk.ends_with('\n') {
        return Err(LocalStoreError::TornJournalTail(
            "unterminated trailing line in receipt journal",
        ));
    }
    let mut staged: Vec<ReceiptRecord> = Vec::new();
    let mut staged_index: BTreeMap<(TenantId, ReceiptId), usize> = BTreeMap::new();
    for line in split_lf_lines(chunk, "non-canonical line ending in receipt journal")? {
        if line.is_empty() {
            return Err(LocalStoreError::CorruptedRecord(
                "blank line in receipt journal",
            ));
        }
        let record = decode_receipt(line)?;
        let key = (record.tenant_id.clone(), record.receipt_id.clone());
        if let Some(&sealed_idx) = existing_sealed.1.get(&key) {
            if existing_sealed.0[sealed_idx] != record {
                return Err(LocalStoreError::ConflictingReceipt);
            }
            continue;
        }
        if let Some(&active_idx) = existing_active.1.get(&key) {
            if existing_active.0[active_idx] != record {
                return Err(LocalStoreError::ConflictingReceipt);
            }
            continue;
        }
        if let Some(&staged_idx) = staged_index.get(&key) {
            if staged[staged_idx] != record {
                return Err(LocalStoreError::ConflictingReceipt);
            }
            continue;
        }
        let idx = staged.len();
        staged_index.insert(key, idx);
        staged.push(record);
    }
    Ok(staged)
}

impl JournalState {
    pub(super) fn clear_active(&mut self) {
        self.active_entries.clear();
        self.active_index.clear();
        self.active_tenant_counts.clear();
        self.active_synced_offset = 0;
        self.active_digest = ChunkedPrefixDigest::default();
        self.active_durable_len = None;
        #[cfg(unix)]
        {
            self.active_synced_stamp = None;
            self.active_durable_file_id = None;
        }
        #[cfg(any(not(unix), test))]
        {
            self.active_durable_fingerprint = None;
        }
    }

    pub(super) fn tenant_receipt_count(&self, tenant_id: &TenantId) -> usize {
        self.sealed_tenant_counts
            .get(tenant_id)
            .copied()
            .unwrap_or(0)
            + self
                .active_tenant_counts
                .get(tenant_id)
                .copied()
                .unwrap_or(0)
    }

    pub(super) fn is_tenant_admitted(&self, tenant_id: &TenantId) -> bool {
        self.sealed_tenant_counts.contains_key(tenant_id)
            || self.active_tenant_counts.contains_key(tenant_id)
    }

    pub(super) fn admitted_tenant_count(&self) -> usize {
        let extra_active = self
            .active_tenant_counts
            .keys()
            .filter(|t| !self.sealed_tenant_counts.contains_key(*t))
            .count();
        self.sealed_tenant_counts.len() + extra_active
    }

    pub(super) fn any_tenant_exceeds_quota(&self, max_receipts_per_tenant: usize) -> bool {
        self.sealed_tenant_counts
            .keys()
            .chain(self.active_tenant_counts.keys())
            .any(|tenant_id| self.tenant_receipt_count(tenant_id) > max_receipts_per_tenant)
    }

    #[cfg(test)]
    pub(super) fn has_sealed_for(&self, tenant_id: &TenantId) -> bool {
        self.sealed_tenant_counts
            .get(tenant_id)
            .copied()
            .unwrap_or(0)
            > 0
    }

    #[cfg(test)]
    pub(super) fn has_active_for(&self, tenant_id: &TenantId) -> bool {
        self.active_tenant_counts
            .get(tenant_id)
            .copied()
            .unwrap_or(0)
            > 0
    }

    pub(super) fn invalidate_sealed_durability(&mut self) {
        self.sealed_durable_len = None;
        #[cfg(unix)]
        {
            self.sealed_durable_file_id = None;
        }
        #[cfg(any(not(unix), test))]
        {
            self.sealed_durable_fingerprint = None;
        }
    }

    pub(super) fn mark_sealed_durable(&mut self, meta: &Metadata) {
        self.sealed_durable_len = Some(meta.len());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            self.sealed_durable_file_id = Some((meta.dev(), meta.ino()));
        }
    }

    #[cfg(any(not(unix), test))]
    pub(super) fn set_sealed_durable_fingerprint(
        &mut self,
        bytes: &[u8],
    ) -> Result<(), LocalStoreError> {
        self.sealed_durable_fingerprint = Some(ContentFingerprint::try_of_bytes(bytes)?);
        Ok(())
    }

    #[cfg(any(not(unix), test))]
    pub(super) fn matches_durable_sealed_content(
        &self,
        bytes: &[u8],
    ) -> Result<bool, LocalStoreError> {
        Ok(self.sealed_durable_fingerprint == Some(ContentFingerprint::try_of_bytes(bytes)?))
    }

    pub(super) fn is_sealed_durable_at(&self, path: &Path) -> Result<bool, LocalStoreError> {
        let Some(expected_len) = self.sealed_durable_len else {
            return Ok(false);
        };
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(LocalStoreError::Io(err)),
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if self.sealed_durable_file_id != Some((meta.dev(), meta.ino())) {
                return Ok(false);
            }
        }
        Ok(meta.len() == expected_len)
    }

    pub(super) fn invalidate_active_durability(&mut self) {
        self.active_durable_len = None;
        #[cfg(unix)]
        {
            self.active_durable_file_id = None;
        }
        #[cfg(any(not(unix), test))]
        {
            self.active_durable_fingerprint = None;
        }
    }

    pub(super) fn mark_active_durable(&mut self, meta: &Metadata) {
        self.active_durable_len = Some(meta.len());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            self.active_durable_file_id = Some((meta.dev(), meta.ino()));
        }
    }

    #[cfg(any(not(unix), test))]
    pub(super) fn set_active_durable_fingerprint(
        &mut self,
        len: u64,
    ) -> Result<(), LocalStoreError> {
        self.active_durable_fingerprint = Some(ContentFingerprint {
            len,
            hash: self.active_digest.try_full_hash()?,
        });
        Ok(())
    }

    #[cfg(any(not(unix), test))]
    pub(super) fn matches_durable_active_content(&self, len: u64, hash: Sha256Digest) -> bool {
        self.active_durable_fingerprint == Some(ContentFingerprint { len, hash })
    }

    #[cfg(any(not(unix), test))]
    pub(super) fn try_retain_durable_active_noop(&mut self, len: u64, hash: Sha256Digest) -> bool {
        let matched = self.matches_durable_active_content(len, hash);
        #[cfg(test)]
        if matched {
            self.active_noop_syncs += 1;
        }
        matched
    }

    pub(super) fn is_active_durable_at(&self, path: &Path) -> Result<bool, LocalStoreError> {
        let Some(expected_len) = self.active_durable_len else {
            return Ok(false);
        };
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(LocalStoreError::Io(err)),
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if self.active_durable_file_id != Some((meta.dev(), meta.ino())) {
                return Ok(false);
            }
        }
        Ok(meta.len() == expected_len)
    }

    pub(super) fn can_serve_read_shared(
        &self,
        sealed_path: &Path,
        active_path: &Path,
    ) -> Result<bool, LocalStoreError> {
        let sealed_ready = match fs::symlink_metadata(sealed_path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
            Ok(meta) => {
                if !self.is_sealed_durable_at(sealed_path)? {
                    false
                } else {
                    #[cfg(unix)]
                    {
                        self.sealed_synced_stamp == Some(FileStamp::from_meta(&meta))
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = meta;
                        true
                    }
                }
            }
            Err(err) => return Err(LocalStoreError::Io(err)),
        };
        if !sealed_ready {
            return Ok(false);
        }
        match fs::symlink_metadata(active_path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(true),
            Ok(meta) => {
                if !self.is_active_durable_at(active_path)? {
                    return Ok(false);
                }
                #[cfg(unix)]
                {
                    if self.active_synced_stamp != Some(FileStamp::from_meta(&meta)) {
                        return Ok(false);
                    }
                }
                #[cfg(not(unix))]
                let _ = meta;
                Ok(true)
            }
            Err(err) => Err(LocalStoreError::Io(err)),
        }
    }

    pub(super) fn ingest_active_lines(&mut self, chunk: &str) -> Result<(), LocalStoreError> {
        let staged = parse_receipt_chunk_into(
            chunk,
            &(&self.sealed_entries, &self.sealed_index),
            &(&self.active_entries, &self.active_index),
        )?;
        for record in staged {
            *self
                .active_tenant_counts
                .entry(record.tenant_id.clone())
                .or_insert(0) += 1;
            let key = (record.tenant_id.clone(), record.receipt_id.clone());
            let idx = self.active_entries.len();
            self.active_index.insert(key, idx);
            self.active_entries.push(record);
        }
        Ok(())
    }

    pub(super) fn sync_sealed_from_root(
        &mut self,
        root_id: &DirIdentity,
        root: &Path,
        max_active_bytes: u64,
        max_sealed_bytes: u64,
    ) -> Result<bool, LocalStoreError> {
        let path = root.join(RECEIPTS_SEALED_INDEX_FILE);
        let Some((file, fmeta)) = open_regular_file_read(&path)? else {
            if !self.sealed_entries.is_empty()
                || has_generation_archives(root, RECEIPTS_JOURNAL_FILE)?
                || has_generations_meta(root)?
            {
                return Err(LocalStoreError::CorruptedRecord(
                    "sealed receipt index is missing despite rotated receipt history",
                ));
            }
            return Ok(false);
        };
        #[cfg(unix)]
        let mut file = file;
        let file_len = fmeta.len();
        if file_len > max_sealed_bytes {
            return Err(LocalStoreError::CapacityExceeded(
                "sealed receipt index exceeds configured capacity bound",
            ));
        }
        #[cfg(unix)]
        let stamp = FileStamp::from_meta(&fmeta);
        #[cfg(unix)]
        if self.sealed_synced_stamp == Some(stamp) && file_len == self.sealed_synced_len {
            let (matched, bytes_read) = self.sealed_digest.verify_next_chunk(&mut file)?;
            #[cfg(test)]
            {
                self.last_sync_bytes_read = self.last_sync_bytes_read.saturating_add(bytes_read);
            }
            #[cfg(not(test))]
            let _ = bytes_read;
            if matched {
                return Ok(false);
            }
            self.sealed_synced_stamp = None;
            self.sealed_synced_len = 0;
            self.sealed_digest = ChunkedPrefixDigest::default();
            let _ = file.seek(SeekFrom::Start(0))?;
        }

        let buf = read_bounded_from_file(file, max_sealed_bytes).map_err(|err| match err {
            LocalStoreError::InvalidInput(_) => LocalStoreError::CapacityExceeded(
                "sealed receipt index exceeds configured capacity bound",
            ),
            other => other,
        })?;
        #[cfg(test)]
        {
            self.last_sync_bytes_read = self.last_sync_bytes_read.saturating_add(buf.len() as u64);
        }
        #[cfg(not(unix))]
        if self.matches_durable_sealed_content(&buf)? {
            return Ok(false);
        }
        let digest = ChunkedPrefixDigest::try_from_bytes(&buf)?;
        let text = String::from_utf8(buf)
            .map_err(|_| LocalStoreError::CorruptedRecord("stored file is not valid utf-8"))?;
        let empty_entries: &[ReceiptRecord] = &[];
        let empty_index: BTreeMap<(TenantId, ReceiptId), usize> = BTreeMap::new();
        let records = parse_receipt_chunk_into(
            &text,
            &(empty_entries, &empty_index),
            &(empty_entries, &empty_index),
        )?;
        if records.is_empty()
            && (!self.sealed_entries.is_empty()
                || has_generation_archives(root, RECEIPTS_JOURNAL_FILE)?
                || has_generations_meta(root)?)
        {
            return Err(LocalStoreError::CorruptedRecord(
                "sealed receipt index is empty despite rotated receipt history",
            ));
        }
        let mut rebuilt_entries = Vec::with_capacity(records.len());
        let mut rebuilt_index = BTreeMap::new();
        let mut rebuilt_tenant_counts: BTreeMap<TenantId, usize> = BTreeMap::new();
        for record in records {
            *rebuilt_tenant_counts
                .entry(record.tenant_id.clone())
                .or_insert(0) += 1;
            let key = (record.tenant_id.clone(), record.receipt_id.clone());
            let idx = rebuilt_entries.len();
            rebuilt_index.insert(key, idx);
            rebuilt_entries.push(record);
        }
        // Fail closed before mutating cached state if a live handle's previously observed sealed
        // receipts were truncated or replaced on disk.
        for prior in &self.sealed_entries {
            let key = (prior.tenant_id.clone(), prior.receipt_id.clone());
            match rebuilt_index.get(&key) {
                Some(&idx) if rebuilt_entries.get(idx) == Some(prior) => {}
                _ => {
                    return Err(LocalStoreError::CorruptedRecord(
                        "sealed receipt index dropped or modified previously committed receipts",
                    ));
                }
            }
        }
        // On open and on every full sealed reload, cross-check `receipts.sealed.index` against the
        // exact union of retained `receipts.journal.gen.*` archives and `receipts.generations.meta`
        // so valid-prefix truncation, valid-record replacement, or tail archive deletion cannot
        // silently erase committed history across reopens.
        if let Some((archive_entries, _archive_index, _highest_gen)) =
            load_archived_generation_records(root, max_active_bytes.max(max_sealed_bytes), true)?
        {
            if rebuilt_entries.len() != archive_entries.len() {
                return Err(LocalStoreError::CorruptedRecord(
                    "sealed receipt index does not match archived receipt generations",
                ));
            }
            for archived in &archive_entries {
                let key = (archived.tenant_id.clone(), archived.receipt_id.clone());
                match rebuilt_index.get(&key) {
                    Some(&idx) if rebuilt_entries.get(idx) == Some(archived) => {}
                    _ => {
                        return Err(LocalStoreError::CorruptedRecord(
                            "sealed receipt index does not match archived receipt generations",
                        ));
                    }
                }
            }
        }
        self.sealed_entries = rebuilt_entries;
        self.sealed_index = rebuilt_index;
        self.sealed_tenant_counts = rebuilt_tenant_counts;
        self.sealed_synced_len = file_len;
        self.sealed_digest = digest;
        if matches_shared_witness(
            root_id,
            root,
            JournalFileKind::SealedIndex,
            &fmeta,
            self.sealed_digest.try_full_hash()?,
        )? {
            self.mark_sealed_durable(&fmeta);
            #[cfg(any(not(unix), test))]
            self.set_sealed_durable_fingerprint(text.as_bytes())?;
        } else {
            self.invalidate_sealed_durability();
        }
        #[cfg(unix)]
        {
            self.sealed_synced_stamp = Some(stamp);
        }
        #[cfg(test)]
        {
            self.sealed_reloads += 1;
        }
        Ok(true)
    }

    pub(super) fn sync_from_root(
        &mut self,
        root_id: &DirIdentity,
        root: &Path,
        max_bytes: u64,
        max_sealed_bytes: u64,
    ) -> Result<(), LocalStoreError> {
        #[cfg(test)]
        {
            self.last_sync_bytes_read = 0;
        }
        let sealed_changed =
            self.sync_sealed_from_root(root_id, root, max_bytes, max_sealed_bytes)?;
        if sealed_changed {
            // Re-validate active entries against the updated sealed index.
            #[cfg(unix)]
            {
                self.active_synced_stamp = None;
            }
            #[cfg(not(unix))]
            {
                self.invalidate_active_durability();
            }
        }
        self.sync_active_from_path(root_id, root, &root.join(RECEIPTS_JOURNAL_FILE), max_bytes)
    }

    fn verify_acknowledged_active_preserved(
        &self,
        rebuilt_entries: &[ReceiptRecord],
        rebuilt_index: &BTreeMap<(TenantId, ReceiptId), usize>,
    ) -> Result<(), LocalStoreError> {
        for prior in &self.active_entries {
            let key = (prior.tenant_id.clone(), prior.receipt_id.clone());
            let in_active = rebuilt_index
                .get(&key)
                .is_some_and(|&idx| rebuilt_entries.get(idx) == Some(prior));
            let in_sealed = self
                .sealed_index
                .get(&key)
                .is_some_and(|&idx| self.sealed_entries.get(idx) == Some(prior));
            if !in_active && !in_sealed {
                return Err(LocalStoreError::CorruptedRecord(
                    "active receipt journal dropped or modified previously committed receipts",
                ));
            }
        }
        Ok(())
    }

    pub(super) fn sync_active_from_path(
        &mut self,
        root_id: &DirIdentity,
        root: &Path,
        path: &Path,
        max_bytes: u64,
    ) -> Result<(), LocalStoreError> {
        let Some((mut file, fmeta)) = open_regular_file_read(path)? else {
            let empty_index = BTreeMap::new();
            self.verify_acknowledged_active_preserved(&[], &empty_index)?;
            self.clear_active();
            return Ok(());
        };

        let file_len = fmeta.len();
        if file_len > max_bytes {
            return Err(LocalStoreError::CapacityExceeded(
                "active receipt journal exceeds configured capacity bound",
            ));
        }

        #[cfg(unix)]
        let current_stamp = FileStamp::from_meta(&fmeta);

        // Fast path 1: identical inode, length, mtime, and ctime. Verify one `<= 4 KiB` rolling
        // chunk in round-robin order (`O(1)` I/O per unchanged read) so small files (`<= 4 KiB`)
        // detect in-place same-length rewrites immediately and larger files scrub every chunk in
        // bounded rounds without performing journal-sized reads on every unchanged lookup.
        #[cfg(unix)]
        if self.active_synced_stamp == Some(current_stamp) && file_len == self.active_synced_offset
        {
            let (matched, bytes_read) = self.active_digest.verify_next_chunk(&mut file)?;
            #[cfg(test)]
            {
                self.last_sync_bytes_read = self.last_sync_bytes_read.saturating_add(bytes_read);
            }
            #[cfg(not(test))]
            let _ = bytes_read;
            if matched {
                #[cfg(test)]
                {
                    self.active_noop_syncs += 1;
                }
                return Ok(());
            }
            self.active_synced_stamp = None;
            self.active_synced_offset = 0;
            self.active_digest = ChunkedPrefixDigest::default();
            let _ = file.seek(SeekFrom::Start(0))?;
        }

        // Fast path 2: same inode and strictly larger length with non-empty prior prefix.
        // Verify full domain-separated SHA-256 prefix hash over `0..active_synced_offset` before
        // trusting the incremental tail; any in-place rewrite or inode reuse falls back to a full
        // reload.
        #[cfg(unix)]
        let try_incremental = self.active_synced_offset > 0
            && file_len > self.active_synced_offset
            && self
                .active_synced_stamp
                .is_some_and(|prev| (prev.dev, prev.ino) == (current_stamp.dev, current_stamp.ino));
        #[cfg(not(unix))]
        let try_incremental = false;

        if try_incremental {
            if hash_file_prefix(&file, self.active_synced_offset)?
                == Some(self.active_digest.try_full_hash()?)
            {
                #[cfg(test)]
                {
                    self.last_sync_bytes_read = self
                        .last_sync_bytes_read
                        .saturating_add(self.active_synced_offset);
                }
                let delta = file_len - self.active_synced_offset;
                let mut buf =
                    Vec::with_capacity(usize::try_from(delta).unwrap_or(0).min(64 * 1024));
                let _ = (&file)
                    .take(delta.saturating_add(1))
                    .read_to_end(&mut buf)?;
                #[cfg(test)]
                {
                    self.last_sync_bytes_read =
                        self.last_sync_bytes_read.saturating_add(buf.len() as u64);
                }
                if (buf.len() as u64) != delta {
                    return Err(LocalStoreError::InvalidInput(
                        "journal size changed concurrently during locked read",
                    ));
                }
                let text = String::from_utf8(buf).map_err(|_| {
                    LocalStoreError::CorruptedRecord("stored file is not valid utf-8")
                })?;
                self.ingest_active_lines(&text)?;
                self.active_digest.try_update(text.as_bytes())?;
                self.active_synced_offset = file_len;
                if matches_shared_witness(
                    root_id,
                    root,
                    JournalFileKind::ActiveJournal,
                    &fmeta,
                    self.active_digest.try_full_hash()?,
                )? {
                    self.mark_active_durable(&fmeta);
                    #[cfg(any(not(unix), test))]
                    self.set_active_durable_fingerprint(file_len)?;
                } else {
                    self.invalidate_active_durability();
                }
                #[cfg(unix)]
                {
                    self.active_synced_stamp = Some(current_stamp);
                }
                #[cfg(test)]
                {
                    self.active_incremental_syncs += 1;
                }
                return Ok(());
            }
            #[cfg(unix)]
            {
                self.active_synced_stamp = None;
            }
            self.active_synced_offset = 0;
            self.active_digest = ChunkedPrefixDigest::default();
            let _ = file.seek(SeekFrom::Start(0))?;
        }

        let mut buf = Vec::with_capacity(usize::try_from(file_len).unwrap_or(0).min(64 * 1024));
        let _ = file
            .take(max_bytes.saturating_add(1))
            .read_to_end(&mut buf)?;
        #[cfg(test)]
        {
            self.last_sync_bytes_read = self.last_sync_bytes_read.saturating_add(buf.len() as u64);
        }
        if (buf.len() as u64) > max_bytes {
            return Err(LocalStoreError::CapacityExceeded(
                "active receipt journal exceeds configured capacity bound",
            ));
        }
        let digest = ChunkedPrefixDigest::try_from_bytes(&buf)?;
        #[cfg(not(unix))]
        if self.try_retain_durable_active_noop(buf.len() as u64, digest.try_full_hash()?) {
            return Ok(());
        }
        // Full fail-closed reload (first open, file replacement/new inode, metadata rewrite at
        // equal length, chunk/prefix hash mismatch, truncation, or unverified/changed content on
        // non-Unix).
        #[cfg(test)]
        {
            self.active_full_reloads += 1;
        }
        let text = String::from_utf8(buf)
            .map_err(|_| LocalStoreError::CorruptedRecord("stored file is not valid utf-8"))?;
        let empty_entries: &[ReceiptRecord] = &[];
        let empty_index: BTreeMap<(TenantId, ReceiptId), usize> = BTreeMap::new();
        let records = parse_receipt_chunk_into(
            &text,
            &(&self.sealed_entries, &self.sealed_index),
            &(empty_entries, &empty_index),
        )?;
        let mut rebuilt_entries = Vec::with_capacity(records.len());
        let mut rebuilt_index = BTreeMap::new();
        let mut rebuilt_tenant_counts: BTreeMap<TenantId, usize> = BTreeMap::new();
        for record in records {
            *rebuilt_tenant_counts
                .entry(record.tenant_id.clone())
                .or_insert(0) += 1;
            let key = (record.tenant_id.clone(), record.receipt_id.clone());
            let idx = rebuilt_entries.len();
            rebuilt_index.insert(key, idx);
            rebuilt_entries.push(record);
        }
        // Fail closed before mutating cached state if previously observed active receipts were
        // dropped or altered on disk without being folded into `receipts.sealed.index`.
        self.verify_acknowledged_active_preserved(&rebuilt_entries, &rebuilt_index)?;
        self.active_entries = rebuilt_entries;
        self.active_index = rebuilt_index;
        self.active_tenant_counts = rebuilt_tenant_counts;
        self.active_synced_offset = file_len;
        self.active_digest = digest;
        if matches_shared_witness(
            root_id,
            root,
            JournalFileKind::ActiveJournal,
            &fmeta,
            self.active_digest.try_full_hash()?,
        )? {
            self.mark_active_durable(&fmeta);
            #[cfg(any(not(unix), test))]
            self.set_active_durable_fingerprint(file_len)?;
        } else {
            self.invalidate_active_durability();
        }
        #[cfg(unix)]
        {
            self.active_synced_stamp = Some(current_stamp);
        }
        Ok(())
    }
}

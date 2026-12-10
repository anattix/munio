//! In-process shared durability witness registry for peer receipt-journal handles.
//!
//! # Invariants
//!
//! - Witnesses are keyed by pinned directory identity (`DirWitnessKey`) and bind file identity
//!   (Unix `(dev, ino)`), length, and domain-separated SHA-256 content hash.
//! - Live peer handles reuse verified durability without inode churn; registry entries clean up
//!   automatically when the last handle to a directory is dropped.

use std::collections::BTreeMap;
use std::fs::Metadata;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock, Weak};

use munio_contracts::digest::Sha256Digest;

use crate::LocalStoreError;
use crate::staging::{DirIdentity, DirWitnessKey};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum JournalFileKind {
    SealedIndex,
    ActiveJournal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct DurabilityWitness {
    #[cfg(unix)]
    file_id: (u64, u64),
    len: u64,
    content_hash: Sha256Digest,
}

#[derive(Debug, Default)]
pub(super) struct SharedDirWitnesses {
    sealed: Option<DurabilityWitness>,
    active: Option<DurabilityWitness>,
}

impl SharedDirWitnesses {
    fn slot(&self, kind: JournalFileKind) -> Option<DurabilityWitness> {
        match kind {
            JournalFileKind::SealedIndex => self.sealed,
            JournalFileKind::ActiveJournal => self.active,
        }
    }

    fn slot_mut(&mut self, kind: JournalFileKind) -> &mut Option<DurabilityWitness> {
        match kind {
            JournalFileKind::SealedIndex => &mut self.sealed,
            JournalFileKind::ActiveJournal => &mut self.active,
        }
    }
}

type SharedWitnessMap = BTreeMap<DirWitnessKey, Weak<Mutex<SharedDirWitnesses>>>;

static SHARED_DURABILITY_WITNESSES: OnceLock<Mutex<SharedWitnessMap>> = OnceLock::new();

fn shared_witness_registry() -> &'static Mutex<SharedWitnessMap> {
    SHARED_DURABILITY_WITNESSES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn lock_shared_witness_registry()
-> Result<std::sync::MutexGuard<'static, SharedWitnessMap>, LocalStoreError> {
    shared_witness_registry().lock().map_err(|_| {
        LocalStoreError::PoisonedState("receipt journal shared witness registry mutex is poisoned")
    })
}

pub(super) fn lock_dir_witnesses(
    entry: &Mutex<SharedDirWitnesses>,
) -> Result<std::sync::MutexGuard<'_, SharedDirWitnesses>, LocalStoreError> {
    entry.lock().map_err(|_| {
        LocalStoreError::PoisonedState("receipt journal directory witness mutex is poisoned")
    })
}

#[derive(Debug)]
pub(super) struct SharedDirWitnessHandle {
    key: DirWitnessKey,
    entry: Arc<Mutex<SharedDirWitnesses>>,
}

impl SharedDirWitnessHandle {
    pub(super) fn acquire(root_id: &DirIdentity, root: &Path) -> Result<Self, LocalStoreError> {
        let key = root_id.witness_key(root);
        let mut map = lock_shared_witness_registry()?;
        let entry = if let Some(existing) = map.get(&key).and_then(Weak::upgrade) {
            existing
        } else {
            let fresh = Arc::new(Mutex::new(SharedDirWitnesses::default()));
            map.insert(key.clone(), Arc::downgrade(&fresh));
            fresh
        };
        Ok(Self { key, entry })
    }
}

impl Drop for SharedDirWitnessHandle {
    fn drop(&mut self) {
        if let Ok(mut map) = shared_witness_registry().lock() {
            let should_remove = map.get(&self.key).is_some_and(|weak| {
                Arc::strong_count(&self.entry) == 1
                    && std::ptr::eq(weak.as_ptr(), Arc::as_ptr(&self.entry))
            });
            if should_remove {
                let _ = map.remove(&self.key);
            }
        }
    }
}

pub(super) fn witness_from_meta(meta: &Metadata, content_hash: Sha256Digest) -> DurabilityWitness {
    #[cfg(unix)]
    let file_id = {
        use std::os::unix::fs::MetadataExt;
        (meta.dev(), meta.ino())
    };
    DurabilityWitness {
        #[cfg(unix)]
        file_id,
        len: meta.len(),
        content_hash,
    }
}

fn lookup_live_dir_witnesses(
    root_id: &DirIdentity,
    root: &Path,
) -> Result<Option<Arc<Mutex<SharedDirWitnesses>>>, LocalStoreError> {
    let key = root_id.witness_key(root);
    let map = lock_shared_witness_registry()?;
    Ok(map.get(&key).and_then(Weak::upgrade))
}

pub(super) fn record_shared_witness(
    root_id: &DirIdentity,
    root: &Path,
    kind: JournalFileKind,
    meta: &Metadata,
    content_hash: Sha256Digest,
) -> Result<(), LocalStoreError> {
    if let Some(entry) = lookup_live_dir_witnesses(root_id, root)? {
        let witness = witness_from_meta(meta, content_hash);
        *lock_dir_witnesses(&entry)?.slot_mut(kind) = Some(witness);
    }
    Ok(())
}

pub(super) fn invalidate_shared_witness(
    root_id: &DirIdentity,
    root: &Path,
    kind: JournalFileKind,
) -> Result<(), LocalStoreError> {
    if let Some(entry) = lookup_live_dir_witnesses(root_id, root)? {
        *lock_dir_witnesses(&entry)?.slot_mut(kind) = None;
    }
    Ok(())
}

pub(super) fn matches_shared_witness(
    root_id: &DirIdentity,
    root: &Path,
    kind: JournalFileKind,
    meta: &Metadata,
    content_hash: Sha256Digest,
) -> Result<bool, LocalStoreError> {
    let Some(entry) = lookup_live_dir_witnesses(root_id, root)? else {
        return Ok(false);
    };
    let expected = witness_from_meta(meta, content_hash);
    Ok(lock_dir_witnesses(&entry)?.slot(kind) == Some(expected))
}

#[cfg(test)]
pub(super) fn clear_shared_witnesses_for_dir(dir: &Path) -> Result<(), LocalStoreError> {
    let dir_id = crate::staging::capture_dir_identity(dir)?;
    invalidate_shared_witness(&dir_id, dir, JournalFileKind::SealedIndex)?;
    invalidate_shared_witness(&dir_id, dir, JournalFileKind::ActiveJournal)?;
    Ok(())
}

#[cfg(test)]
pub(super) fn has_live_shared_witness_for_dir(dir: &Path) -> Result<bool, LocalStoreError> {
    let dir_id = crate::staging::capture_dir_identity(dir)?;
    Ok(lookup_live_dir_witnesses(&dir_id, dir)?.is_some())
}

#[cfg(test)]
pub(super) fn has_shared_witness_registry_entry_for_dir(
    dir: &Path,
) -> Result<bool, LocalStoreError> {
    let dir_id = crate::staging::capture_dir_identity(dir)?;
    let key = dir_id.witness_key(dir);
    let map = lock_shared_witness_registry()?;
    Ok(map.contains_key(&key))
}

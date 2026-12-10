//! Bounded I/O readers, SHA-256 helpers, and hash-probe work budgets.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read as _;
use std::path::Path;
use std::time::Duration;

use super::markup::parse_hex_byte;

/// Maximum stderr bytes collected from a single bounded Git subprocess (1 MiB).
pub(super) const MAX_GIT_STDERR_BYTES: usize = 1024 * 1024;

/// Default wall-clock timeout for a single bounded Git subprocess.
pub(super) const DEFAULT_GIT_COMMAND_TIMEOUT: Duration = Duration::from_secs(60);

/// Maximum single file or stdin payload size scanned by hygiene checks (4 MiB).
pub(crate) const MAX_HYGIENE_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum aggregate bytes scanned across a repository tree (64 MiB).
pub(crate) const MAX_HYGIENE_AGGREGATE_BYTES: usize = 64 * 1024 * 1024;

/// Maximum distinct candidate digests retained in a single scan's hash memoization table.
pub(super) const MAX_HASH_MEMO_ENTRIES: usize = 16_384;

/// Maximum uncached SHA-256 digest computations permitted in a single scan before failing closed.
pub(super) const MAX_HASH_OPS_PER_SCAN: usize = 262_144;

/// Read at most `max_bytes` from `reader`, failing closed with `"oversized-hygiene-input"`
/// if more than `max_bytes` are available (immune to TOCTOU file growth).
pub(crate) fn read_bounded<R: std::io::Read>(
    reader: R,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    reader
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("io-error: {e}"))?;
    if buf.len() > max_bytes {
        return Err("oversized-hygiene-input".to_owned());
    }
    Ok(buf)
}

/// Open `path` and read at most `max_bytes`, failing closed on oversized files.
pub(crate) fn read_file_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    let file = fs::File::open(path).map_err(|e| format!("io-error: {e}"))?;
    read_bounded(file, max_bytes)
}

pub(super) struct HashMemo {
    pub(super) cache: HashMap<String, [u8; 32]>,
    pub(super) max_entries: usize,
    max_hash_ops: usize,
    pub(super) hash_ops: usize,
    pub(super) budget_exceeded: bool,
    pub(super) hits: usize,
}

impl HashMemo {
    pub(super) fn new() -> Self {
        Self::with_limits(MAX_HASH_MEMO_ENTRIES, MAX_HASH_OPS_PER_SCAN)
    }

    pub(super) fn with_limits(max_entries: usize, max_hash_ops: usize) -> Self {
        Self {
            cache: HashMap::new(),
            max_entries,
            max_hash_ops,
            hash_ops: 0,
            budget_exceeded: false,
            hits: 0,
        }
    }

    pub(super) fn lookup_or_hash(&mut self, term: &str) -> Option<[u8; 32]> {
        if self.budget_exceeded {
            return None;
        }
        if let Some(&digest) = self.cache.get(term) {
            self.hits += 1;
            return Some(digest);
        }
        if self.hash_ops >= self.max_hash_ops {
            self.budget_exceeded = true;
            return None;
        }
        self.hash_ops += 1;
        let digest = sha256_bytes(term.as_bytes());
        if self.cache.len() < self.max_entries {
            self.cache.insert(term.to_owned(), digest);
        }
        Some(digest)
    }

    pub(super) fn contains_hash(&mut self, term: &str, hashes: &HashSet<[u8; 32]>) -> bool {
        self.lookup_or_hash(term)
            .is_some_and(|digest| hashes.contains(&digest))
    }

    pub(super) fn get_prefix(
        &mut self,
        term: &str,
        prefixes: &HashMap<[u8; 32], usize>,
    ) -> Option<usize> {
        self.lookup_or_hash(term)
            .and_then(|digest| prefixes.get(&digest).copied())
    }
}

/// Pure-Rust FIPS 180-4 SHA-256 returning 32 raw digest bytes.
pub(super) fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    *munio_crypto::digest::sha256(data).as_bytes()
}

pub(super) fn hex_to_sha256_bytes(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let (pairs, _) = bytes.as_chunks::<2>();
    for (idx, chunk) in pairs.iter().enumerate() {
        out[idx] = parse_hex_byte(chunk)?;
    }
    Some(out)
}

/// Pure-Rust FIPS 180-4 SHA-256 returning 64 lowercase hexadecimal characters,
/// delegating to the shared workspace implementation in `munio-crypto`.
pub(crate) fn sha256_hex(data: &[u8]) -> String {
    munio_crypto::digest::sha256(data).to_hex()
}

pub(super) fn is_lower_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

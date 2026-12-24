//! Work budgets, bounded I/O helpers, hash memoization, and SHA-256 primitives.

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::io::Read as _;
use std::path::Path;

use super::markup::parse_hex_byte;

/// Maximum single file or stdin payload size scanned by hygiene checks (4 MiB).
pub(crate) const MAX_HYGIENE_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum aggregate bytes scanned across a repository tree (64 MiB).
pub(crate) const MAX_HYGIENE_AGGREGATE_BYTES: usize = 64 * 1024 * 1024;

/// Maximum distinct candidate digests retained in a single scan's hash memoization table
/// (shared across raw, HTML-stripped, and Markdown-stripped views).
pub(super) const MAX_HASH_MEMO_ENTRIES: usize = 65_536;

/// Maximum aggregate retained candidate key bytes in a single scan's hash memoization table
/// (shared across raw, HTML-stripped, and Markdown-stripped views), preventing large variable-length
/// keys from inflating memory usage even while entry count stays below [`MAX_HASH_MEMO_ENTRIES`].
pub(super) const MAX_HASH_MEMO_BYTES: usize = 2 * 1024 * 1024;

/// Baseline cumulative uncached SHA-256 digest allowance for a single scan across all normalized
/// views before failing closed.
pub(super) const MAX_HASH_OPS_PER_SCAN: usize = 262_144;

/// Linear uncached SHA-256 digest allowance per normalized input byte above
/// [`MAX_HASH_OPS_PER_SCAN`], bounded above by [`MAX_HASH_OPS_HARD_CAP`].
pub(super) const MAX_HASH_OPS_PER_NORMALIZED_BYTE: usize = 1;

/// Additional cumulative uncached SHA-256 digest allowance per probe-eligible camelCase/PascalCase
/// case segment across scanned views, bounded above by [`MAX_HASH_OPS_HARD_CAP`].
pub(super) const MAX_HASH_OPS_PER_ELIGIBLE_SEGMENT: usize = 40;

/// Hard upper bound on cumulative uncached SHA-256 digest computations across all normalized
/// views (raw, HTML-stripped, and Markdown-stripped) of a single scanned input (4 ops/byte at
/// [`MAX_HYGIENE_FILE_BYTES`], i.e. 16,777,216 ops).
pub(super) const MAX_HASH_OPS_HARD_CAP: usize = MAX_HYGIENE_FILE_BYTES * 4;

/// Maximum cumulative lookup probes (cache hits plus uncached SHA-256 digests) allowed per
/// permitted hash operation before failing closed.
pub(super) const MAX_HASH_PROBES_PER_HASH_OP: usize = 4;

/// Hard upper bound on cumulative lookup probes (cache hits plus uncached SHA-256 digests) across
/// all normalized views of a single scanned input (`MAX_HASH_OPS_HARD_CAP *
/// MAX_HASH_PROBES_PER_HASH_OP`, i.e. 67,108,864 probes at [`MAX_HYGIENE_FILE_BYTES`]).
pub(super) const MAX_HASH_PROBES_HARD_CAP: usize = MAX_HYGIENE_FILE_BYTES * 16;

/// Cumulative candidate byte allowance per permitted lookup probe across all normalized views
/// (charging both cache hits and uncached digests as well as pre-construction multi-segment probes),
/// bounded above by [`MAX_CANDIDATE_BYTES_HARD_CAP`].
pub(super) const MAX_CANDIDATE_BYTES_PER_PROBE: usize = 64;

/// Hard upper bound on cumulative candidate bytes processed across all normalized views of a single
/// scanned input (`MAX_HYGIENE_FILE_BYTES * 64`, i.e. 256 MiB).
pub(super) const MAX_CANDIDATE_BYTES_HARD_CAP: usize = MAX_HYGIENE_FILE_BYTES * 64;

/// Multiplier for cumulative ratio/percentage context-scanning operations per initial normalized
/// input byte across raw, HTML-stripped, and Markdown-stripped views.
pub(super) const MAX_RATIO_OPS_PER_NORMALIZED_BYTE: usize = 3;

/// Hard upper bound on cumulative ratio/percentage context-scanning operations across all
/// normalized views of a single scanned input.
pub(super) const MAX_RATIO_OPS_HARD_CAP: usize =
    MAX_HYGIENE_FILE_BYTES * MAX_RATIO_OPS_PER_NORMALIZED_BYTE;

pub(super) fn max_hash_ops_for_normalized_len(norm_len: usize) -> usize {
    max_hash_ops_for_workload(norm_len, 0)
}

pub(super) fn max_hash_ops_for_workload(norm_len: usize, eligible_segments: usize) -> usize {
    let workload_allowance = norm_len
        .saturating_mul(MAX_HASH_OPS_PER_NORMALIZED_BYTE)
        .saturating_add(eligible_segments.saturating_mul(MAX_HASH_OPS_PER_ELIGIBLE_SEGMENT));
    MAX_HASH_OPS_PER_SCAN
        .max(workload_allowance)
        .min(MAX_HASH_OPS_HARD_CAP)
}

pub(super) fn max_probes_for_hash_ops(max_hash_ops: usize) -> usize {
    max_hash_ops
        .saturating_mul(MAX_HASH_PROBES_PER_HASH_OP)
        .min(MAX_HASH_PROBES_HARD_CAP)
}

pub(super) fn max_candidate_bytes_for_probes(max_probes: usize) -> usize {
    max_probes
        .saturating_mul(MAX_CANDIDATE_BYTES_PER_PROBE)
        .min(MAX_CANDIDATE_BYTES_HARD_CAP)
}

pub(super) fn max_ratio_ops_for_normalized_len(norm_len: usize) -> usize {
    MAX_HASH_OPS_PER_SCAN
        .max(norm_len.saturating_mul(MAX_RATIO_OPS_PER_NORMALIZED_BYTE))
        .min(MAX_RATIO_OPS_HARD_CAP)
}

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

#[cfg(unix)]
use crate::supervisor::UNIX_SAFE_OPEN_FLAGS;

/// Target-specific `errno` value returned by `open(O_NOFOLLOW)` when the final path component is
/// a symbolic link (`ELOOP` on Linux/macOS/OpenBSD, `EMLINK` on FreeBSD, `EFTYPE` on NetBSD).
#[cfg(all(
    unix,
    any(
        target_os = "macos",
        target_os = "ios",
        target_os = "openbsd",
        target_os = "dragonfly",
    )
))]
const UNIX_NOFOLLOW_ERRNO: i32 = 62; // ELOOP

#[cfg(target_os = "freebsd")]
const UNIX_NOFOLLOW_ERRNO: i32 = 31; // EMLINK

#[cfg(target_os = "netbsd")]
const UNIX_NOFOLLOW_ERRNO: i32 = 79; // EFTYPE

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "mips32r6",
        target_arch = "mips64r6",
    )
))]
const UNIX_NOFOLLOW_ERRNO: i32 = 90; // ELOOP (MIPS)

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(target_arch = "sparc", target_arch = "sparc64")
))]
const UNIX_NOFOLLOW_ERRNO: i32 = 62; // ELOOP (SPARC)

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(
        target_arch = "mips",
        target_arch = "mips64",
        target_arch = "mips32r6",
        target_arch = "mips64r6",
        target_arch = "sparc",
        target_arch = "sparc64",
    ))
))]
const UNIX_NOFOLLOW_ERRNO: i32 = 40; // ELOOP (asm-generic)

/// Open `path` without following a final symlink component or blocking on FIFOs on Unix,
/// mapping symlink errors to `"non-regular-hygiene-file"`.
fn open_regular_file_nofollow(path: &Path) -> Result<fs::File, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;

        fs::OpenOptions::new()
            .read(true)
            .custom_flags(UNIX_SAFE_OPEN_FLAGS)
            .open(path)
            .map_err(|e| {
                if e.raw_os_error() == Some(UNIX_NOFOLLOW_ERRNO) {
                    "non-regular-hygiene-file".to_owned()
                } else {
                    format!("io-error: {e}")
                }
            })
    }
    #[cfg(not(unix))]
    {
        fs::File::open(path).map_err(|e| format!("io-error: {e}"))
    }
}

pub(super) fn read_regular_file_utf8_bounded_with_hook<F: FnOnce(&Path)>(
    path: &Path,
    max_bytes: usize,
    before_open: F,
) -> Result<String, String> {
    let lmeta = fs::symlink_metadata(path).map_err(|e| format!("io-error: {e}"))?;
    if !lmeta.file_type().is_file() {
        return Err("non-regular-hygiene-file".to_owned());
    }
    before_open(path);
    let file = open_regular_file_nofollow(path)?;
    let fmeta = file.metadata().map_err(|e| format!("io-error: {e}"))?;
    if !fmeta.file_type().is_file() {
        return Err("non-regular-hygiene-file".to_owned());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
            return Err("non-regular-hygiene-file".to_owned());
        }
    }
    let bytes = read_bounded(file, max_bytes)?;
    String::from_utf8(bytes).map_err(|e| format!("utf8-error: {e}"))
}

/// Read a regular UTF-8 file up to `max_bytes`, rejecting symlinks, directories, FIFOs, and
/// other non-regular entries atomically on Unix (`O_NOFOLLOW` + device/inode identity check)
/// and failing closed on oversized or non-UTF-8 inputs.
pub(super) fn read_regular_file_utf8_bounded(
    path: &Path,
    max_bytes: usize,
) -> Result<String, String> {
    read_regular_file_utf8_bounded_with_hook(path, max_bytes, |_| {})
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum HygieneBudgetKind {
    HashOps,
    Probes,
    CandidateBytes,
    Lookahead,
    RatioOps,
    DigestFailed,
}

impl HygieneBudgetKind {
    pub(super) const fn error_code(self) -> &'static str {
        match self {
            Self::HashOps => "hygiene-work-budget-exceeded: hash-ops",
            Self::Probes => "hygiene-work-budget-exceeded: probes",
            Self::CandidateBytes => "hygiene-work-budget-exceeded: candidate-bytes",
            Self::Lookahead => "hygiene-work-budget-exceeded: lookahead",
            Self::RatioOps => "hygiene-work-budget-exceeded: ratio-ops",
            Self::DigestFailed => "hygiene-digest-failed",
        }
    }
}

pub(super) struct RatioWorkBudget {
    pub(super) used: usize,
    pub(super) limit: usize,
}

impl RatioWorkBudget {
    pub(super) fn for_normalized_len(norm_len: usize) -> Self {
        Self {
            used: 0,
            limit: max_ratio_ops_for_normalized_len(norm_len),
        }
    }

    #[cfg(test)]
    pub(super) fn with_used_and_limit(used: usize, limit: usize) -> Self {
        Self { used, limit }
    }

    pub(super) fn charge(&mut self) -> Result<(), String> {
        self.used = self.used.saturating_add(1);
        if self.used > self.limit {
            return Err(HygieneBudgetKind::RatioOps.error_code().to_owned());
        }
        Ok(())
    }
}

/// Maximum distinct candidate digests retained in a cross-file tree scan's shared digest cache.
pub(super) const MAX_TREE_DIGEST_CACHE_ENTRIES: usize = 262_144;

/// Maximum aggregate retained candidate key bytes (8 MiB) in a cross-file tree scan's shared digest cache.
pub(super) const MAX_TREE_DIGEST_CACHE_BYTES: usize = 8_388_608;

/// Per-instance randomly seeded fast hasher for internal hygiene caches.
///
/// Uses a per-instance seed drawn from [`RandomState`] to preserve HashDoS resistance while
/// avoiding SipHash-1-3 debug-mode overhead on hot in-memory lookup tables.
#[derive(Debug, Clone, Copy)]
pub(super) struct HygieneBuildHasher {
    pub(super) seed: u64,
}

impl HygieneBuildHasher {
    #[cfg(test)]
    pub(super) const fn with_seed(seed: u64) -> Self {
        Self { seed }
    }
}

impl Default for HygieneBuildHasher {
    fn default() -> Self {
        Self {
            seed: RandomState::new().hash_one(0x9e37_79b9_7f4a_7c15_u64),
        }
    }
}

pub(super) struct HygieneHasher {
    state: u64,
}

impl HygieneHasher {
    fn mix(&mut self, word: u64) {
        self.state = (self.state.rotate_left(5) ^ word).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
}

impl Hasher for HygieneHasher {
    fn finish(&self) -> u64 {
        self.state
    }

    fn write(&mut self, bytes: &[u8]) {
        let (chunks, rem) = bytes.as_chunks::<8>();
        for chunk in chunks {
            self.mix(u64::from_le_bytes(*chunk));
        }
        if !rem.is_empty() {
            let mut tail = [0u8; 8];
            tail[..rem.len()].copy_from_slice(rem);
            self.mix(u64::from_le_bytes(tail));
        }
        self.mix(bytes.len() as u64);
    }

    fn write_u8(&mut self, i: u8) {
        self.mix(u64::from(i));
    }

    fn write_u16(&mut self, i: u16) {
        self.mix(u64::from(i));
    }

    fn write_u64(&mut self, i: u64) {
        self.mix(i);
    }

    fn write_u128(&mut self, i: u128) {
        self.mix(i as u64);
        self.mix((i >> 64) as u64);
    }

    fn write_usize(&mut self, i: usize) {
        self.mix(i as u64);
    }
}

impl BuildHasher for HygieneBuildHasher {
    type Hasher = HygieneHasher;

    fn build_hasher(&self) -> Self::Hasher {
        HygieneHasher { state: self.seed }
    }
}

/// Per-instance randomly seeded fast hasher for `[u8; 32]` SHA-256 digest lookup tables.
#[derive(Debug, Clone, Copy)]
pub(super) struct DigestBuildHasher {
    pub(super) seed: u64,
}

impl DigestBuildHasher {
    #[cfg(test)]
    pub(super) const fn with_seed(seed: u64) -> Self {
        Self { seed }
    }
}

impl Default for DigestBuildHasher {
    fn default() -> Self {
        Self {
            seed: RandomState::new().hash_one(0xbf58_476d_1ce4_e5b9_u64),
        }
    }
}

pub(super) struct DigestHasher {
    state: u64,
}

impl Hasher for DigestHasher {
    fn finish(&self) -> u64 {
        self.state
    }

    fn write(&mut self, bytes: &[u8]) {
        if let Some((first, _)) = bytes.split_first_chunk::<8>() {
            self.state ^= u64::from_le_bytes(*first);
        }
    }
}

impl BuildHasher for DigestBuildHasher {
    type Hasher = DigestHasher;

    fn build_hasher(&self) -> Self::Hasher {
        DigestHasher { state: self.seed }
    }
}

pub(super) type FastMap<K, V> = HashMap<K, V, HygieneBuildHasher>;
pub(super) type FastSet<K> = HashSet<K, HygieneBuildHasher>;
pub(super) type DigestMap<V> = HashMap<[u8; 32], V, DigestBuildHasher>;
pub(super) type DigestSet = HashSet<[u8; 32], DigestBuildHasher>;

pub(super) struct HashMemo {
    pub(super) cache: FastMap<String, [u8; 32]>,
    pub(super) max_entries: usize,
    pub(super) max_cache_bytes: usize,
    pub(super) cache_bytes: usize,
    pub(super) max_hash_ops: usize,
    pub(super) max_probes: usize,
    pub(super) max_candidate_bytes: usize,
    pub(super) candidate_bytes: usize,
    pub(super) fixed_limit: bool,
    pub(super) scanned_norm_len: usize,
    pub(super) scanned_eligible_segments: usize,
    pub(super) hash_ops: usize,
    pub(super) budget_exceeded: Option<HygieneBudgetKind>,
    pub(super) hits: usize,
    pub(super) lookahead_bytes: usize,
    pub(super) shared_digests: Option<DigestCache>,
}

/// Bounded read-through SHA-256 digest cache shared across sibling files in a tree,
/// patch, or history scan. Consulting this cache avoids recomputing identical SHA-256
/// digests across files without altering per-file [`HashMemo`] budget accounting.
#[derive(Debug)]
pub(super) struct DigestCache {
    pub(super) entries: FastMap<String, [u8; 32]>,
    pub(super) max_entries: usize,
    pub(super) bytes: usize,
    pub(super) max_bytes: usize,
}

impl Default for DigestCache {
    fn default() -> Self {
        Self {
            entries: FastMap::default(),
            max_entries: MAX_TREE_DIGEST_CACHE_ENTRIES,
            bytes: 0,
            max_bytes: MAX_TREE_DIGEST_CACHE_BYTES,
        }
    }
}

impl DigestCache {
    #[cfg(test)]
    pub(super) fn with_limits(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            entries: FastMap::default(),
            max_entries,
            bytes: 0,
            max_bytes,
        }
    }

    pub(super) fn get_or_hash(
        &mut self,
        term: &str,
    ) -> Result<[u8; 32], munio_crypto::digest::DigestError> {
        if let Some(&digest) = self.entries.get(term) {
            return Ok(digest);
        }
        let digest = try_sha256_bytes(term.as_bytes())?;
        if self.entries.len() < self.max_entries
            && self.bytes.saturating_add(term.len()) <= self.max_bytes
        {
            self.bytes = self.bytes.saturating_add(term.len());
            self.entries.insert(term.to_owned(), digest);
        }
        Ok(digest)
    }
}

impl HashMemo {
    #[cfg(test)]
    pub(super) fn new() -> Self {
        Self::with_limits(MAX_HASH_MEMO_ENTRIES, MAX_HASH_OPS_PER_SCAN)
    }

    pub(super) fn for_normalized_len(norm_len: usize) -> Self {
        let max_hash_ops = max_hash_ops_for_normalized_len(norm_len);
        let max_probes = max_probes_for_hash_ops(max_hash_ops);
        Self {
            cache: FastMap::default(),
            max_entries: MAX_HASH_MEMO_ENTRIES,
            max_cache_bytes: MAX_HASH_MEMO_BYTES,
            cache_bytes: 0,
            max_hash_ops,
            max_probes,
            max_candidate_bytes: max_candidate_bytes_for_probes(max_probes),
            candidate_bytes: 0,
            fixed_limit: false,
            scanned_norm_len: 0,
            scanned_eligible_segments: 0,
            hash_ops: 0,
            budget_exceeded: None,
            hits: 0,
            lookahead_bytes: 0,
            shared_digests: None,
        }
    }

    #[cfg(test)]
    pub(super) fn with_limits(max_entries: usize, max_hash_ops: usize) -> Self {
        let max_probes = max_probes_for_hash_ops(max_hash_ops);
        Self {
            cache: FastMap::default(),
            max_entries,
            max_cache_bytes: MAX_HASH_MEMO_BYTES,
            cache_bytes: 0,
            max_hash_ops,
            max_probes,
            max_candidate_bytes: max_candidate_bytes_for_probes(max_probes),
            candidate_bytes: 0,
            fixed_limit: true,
            scanned_norm_len: 0,
            scanned_eligible_segments: 0,
            hash_ops: 0,
            budget_exceeded: None,
            hits: 0,
            lookahead_bytes: 0,
            shared_digests: None,
        }
    }

    #[cfg(test)]
    pub(super) fn with_byte_limits(
        max_entries: usize,
        max_cache_bytes: usize,
        max_hash_ops: usize,
        max_candidate_bytes: usize,
    ) -> Self {
        let mut memo = Self::with_limits(max_entries, max_hash_ops);
        memo.max_cache_bytes = max_cache_bytes;
        memo.max_candidate_bytes = max_candidate_bytes;
        memo
    }

    pub(super) fn is_budget_exceeded(&self) -> bool {
        self.budget_exceeded.is_some()
    }

    pub(super) fn budget_error(&self) -> Option<String> {
        self.budget_exceeded
            .map(|kind| kind.error_code().to_owned())
    }

    pub(super) fn record_view_workload(&mut self, view_norm_len: usize, eligible_segments: usize) {
        if self.fixed_limit {
            return;
        }
        self.scanned_norm_len = self.scanned_norm_len.saturating_add(view_norm_len);
        self.scanned_eligible_segments = self
            .scanned_eligible_segments
            .saturating_add(eligible_segments);
        self.max_hash_ops = self.max_hash_ops.max(max_hash_ops_for_workload(
            self.scanned_norm_len,
            self.scanned_eligible_segments,
        ));
        self.max_probes = self
            .max_probes
            .max(max_probes_for_hash_ops(self.max_hash_ops));
        self.max_candidate_bytes = self
            .max_candidate_bytes
            .max(max_candidate_bytes_for_probes(self.max_probes));
    }

    pub(super) fn charge_candidate_bytes(&mut self, bytes: usize) -> bool {
        if self.is_budget_exceeded() {
            return false;
        }
        let next = self.candidate_bytes.saturating_add(bytes);
        if next > self.max_candidate_bytes {
            self.budget_exceeded = Some(HygieneBudgetKind::CandidateBytes);
            return false;
        }
        self.candidate_bytes = next;
        true
    }

    pub(super) fn total_probes(&self) -> usize {
        self.hash_ops
            .saturating_add(self.hits)
            .saturating_add(self.lookahead_bytes)
    }

    pub(super) fn charge_lookahead_byte(&mut self) -> bool {
        if self.is_budget_exceeded() {
            return false;
        }
        if self.total_probes() >= self.max_probes {
            self.budget_exceeded = Some(HygieneBudgetKind::Lookahead);
            return false;
        }
        self.lookahead_bytes += 1;
        true
    }

    pub(super) fn charge_cached_probes(&mut self, count: usize) -> Result<(), String> {
        if let Some(err) = self.budget_error() {
            return Err(err);
        }
        if count == 0 {
            return Ok(());
        }
        let remaining = self.max_probes.saturating_sub(self.total_probes());
        if count > remaining {
            self.hits = self.hits.saturating_add(remaining);
            self.budget_exceeded = Some(HygieneBudgetKind::Probes);
            return Err(HygieneBudgetKind::Probes.error_code().to_owned());
        }
        self.hits = self.hits.saturating_add(count);
        Ok(())
    }

    pub(super) fn lookup_or_hash(&mut self, term: &str) -> Option<[u8; 32]> {
        if self.is_budget_exceeded() {
            return None;
        }
        if self.total_probes() >= self.max_probes {
            self.budget_exceeded = Some(HygieneBudgetKind::Probes);
            return None;
        }
        if !self.charge_candidate_bytes(term.len()) {
            return None;
        }
        if let Some(&digest) = self.cache.get(term) {
            self.hits += 1;
            return Some(digest);
        }
        if self.hash_ops >= self.max_hash_ops {
            self.budget_exceeded = Some(HygieneBudgetKind::HashOps);
            return None;
        }
        self.hash_ops += 1;
        let Ok(digest) = (match self.shared_digests.as_mut() {
            Some(shared) => shared.get_or_hash(term),
            None => try_sha256_bytes(term.as_bytes()),
        }) else {
            self.budget_exceeded = Some(HygieneBudgetKind::DigestFailed);
            return None;
        };
        if self.cache.len() < self.max_entries
            && self.cache_bytes.saturating_add(term.len()) <= self.max_cache_bytes
        {
            self.cache_bytes = self.cache_bytes.saturating_add(term.len());
            self.cache.insert(term.to_owned(), digest);
        }
        Some(digest)
    }

    pub(super) fn contains_hash<S: BuildHasher>(
        &mut self,
        term: &str,
        hashes: &HashSet<[u8; 32], S>,
    ) -> bool {
        self.lookup_or_hash(term)
            .is_some_and(|digest| hashes.contains(&digest))
    }

    pub(super) fn get_prefix<S: BuildHasher>(
        &mut self,
        term: &str,
        prefixes: &HashMap<[u8; 32], usize, S>,
    ) -> Option<usize> {
        self.lookup_or_hash(term)
            .and_then(|digest| prefixes.get(&digest).copied())
    }
}

/// Pure-Rust FIPS 180-4 SHA-256 returning 32 raw digest bytes.
pub(super) fn try_sha256_bytes(data: &[u8]) -> Result<[u8; 32], munio_crypto::digest::DigestError> {
    munio_crypto::digest::try_sha256(data).map(|digest| *digest.as_bytes())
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
pub(crate) fn try_sha256_hex(data: &[u8]) -> Result<String, munio_crypto::digest::DigestError> {
    munio_crypto::digest::try_sha256(data).map(|digest| digest.to_hex())
}

pub(super) fn is_lower_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

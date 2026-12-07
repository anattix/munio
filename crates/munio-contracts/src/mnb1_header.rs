//! Bounded 512-byte POSIX ustar (`MNB-1`) bundle archive header parser.
//!
//! Enforces ustar magic/version, unsigned header checksum, overflow-checked octal parsing,
//! permission-bit bounds (`0o000..=0o777`), entry size and count limits, and strict cross-platform
//! syntactic relative-path confinement (no `..`, no NUL, no control/non-ASCII bytes, no `\` or `:`,
//! no Windows-forbidden characters, no Windows reserved device names, no trailing dots or spaces,
//! and bounded to the 100 + 155 byte ustar path fields).
//!
//! Header validation enforces syntactic path confinement only; archive extraction implementations
//! must additionally enforce:
//! - Archive-wide path uniqueness and collision rejection across entries via [`Mnb1PathSet`]:
//!   exact duplicate paths (after directory trailing-slash normalization), ASCII case-fold
//!   collisions on case-insensitive filesystems such as APFS and NTFS (both on leaf names and
//!   shared ancestor directories, for example `Manifest.json` vs `manifest.json` or `Dir/a` vs
//!   `dir/b`), and file/directory prefix conflicts in either order (for example `a` as a regular
//!   file alongside `a/b`, or `a` as both a file and a directory).
//! - OS-level destination confinement (for example `O_NOFOLLOW`, `openat2`, or canonicalized root
//!   checks) against pre-existing symlinks or mount points.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Fixed byte length of a POSIX ustar archive header block.
pub const USTAR_HEADER_LEN: usize = 512;

/// Maximum combined path length in bytes (`prefix <= 155`, `'/'`, `name <= 100`, total `<= 255`).
pub const MAX_USTAR_PATH_LEN: usize = 255;

/// Default maximum number of archive entries admitted by [`Mnb1PathSet::new`].
pub const DEFAULT_MAX_ARCHIVE_ENTRIES: usize = 4_096;

/// Caller-declared archive bounds enforced during header parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mnb1Limits {
    /// Maximum permitted payload size in bytes for a single archive entry.
    pub max_entry_bytes: u64,
    /// Maximum permitted number of entries in the archive.
    pub max_entries: usize,
}

/// Validated metadata extracted from a 512-byte ustar header block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mnb1EntryHeader {
    /// Confined relative entry path (`/`-separated, `<= 255` bytes).
    pub path: String,
    /// Unix file mode bits parsed from the octal mode field.
    pub mode: u32,
    /// Entry payload size in bytes parsed from the octal size field.
    pub size: u64,
    /// Entry modification time (Unix epoch seconds) parsed from the octal mtime field.
    pub mtime: u64,
    /// POSIX ustar typeflag byte (only regular file `b'0'` / `b'\0'` or directory `b'5'`).
    pub typeflag: u8,
}

/// Typed rejection reasons for `MNB-1` archive headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Mnb1HeaderError {
    /// Entry index meets or exceeds `limits.max_entries`.
    EntryCountExceeded,
    /// Missing or invalid `"ustar\0"` magic or `"00"` version field.
    InvalidMagic,
    /// Unsigned ustar header checksum does not match the recorded checksum field.
    InvalidChecksum,
    /// An octal numeric field is empty, contains non-octal bytes, or overflows.
    InvalidOctalField,
    /// Permission mode sets bits outside `0o000..=0o777` (such as setuid, setgid, or sticky).
    UnsupportedMode,
    /// Declared entry size exceeds `limits.max_entry_bytes`.
    EntrySizeExceeded,
    /// Directory entry (`typeflag == b'5'`) declares a non-zero payload size.
    NonZeroDirectorySize,
    /// Entry typeflag is not an admitted regular file (`'0'`/`'\0'`) or directory (`'5'`).
    UnsupportedTypeflag,
    /// Entry path violates cross-platform relative confinement, character, or length rules.
    InvalidPath,
}

impl fmt::Display for Mnb1HeaderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EntryCountExceeded => f.write_str("MNB-1 archive entry count exceeds limit"),
            Self::InvalidMagic => f.write_str("MNB-1 header does not have valid ustar magic"),
            Self::InvalidChecksum => f.write_str("MNB-1 header checksum mismatch"),
            Self::InvalidOctalField => f.write_str("MNB-1 header contains invalid octal field"),
            Self::UnsupportedMode => {
                f.write_str("MNB-1 entry mode sets bits outside 0o000..=0o777")
            }
            Self::EntrySizeExceeded => f.write_str("MNB-1 entry size exceeds limit"),
            Self::NonZeroDirectorySize => {
                f.write_str("MNB-1 directory entry must declare zero payload size")
            }
            Self::UnsupportedTypeflag => f.write_str("MNB-1 entry typeflag is not supported"),
            Self::InvalidPath => f.write_str("MNB-1 entry path violates confinement rules"),
        }
    }
}

impl core::error::Error for Mnb1HeaderError {}

/// Compute the unsigned ustar header checksum (treating bytes `148..156` as ASCII spaces).
#[must_use]
pub fn compute_checksum(header: &[u8; USTAR_HEADER_LEN]) -> u32 {
    let mut sum: u32 = 0;
    for (i, &b) in header.iter().enumerate() {
        let byte = if (148..156).contains(&i) { b' ' } else { b };
        sum += u32::from(byte);
    }
    sum
}

/// Parse a NUL/space-padded ASCII octal field into `u64` with checked arithmetic.
fn parse_octal_u64(field: &[u8]) -> Result<u64, Mnb1HeaderError> {
    let start = field.iter().position(|&b| b != b' ').unwrap_or(field.len());
    let rel_end = field[start..]
        .iter()
        .position(|&b| b == 0 || b == b' ')
        .unwrap_or(field.len() - start);
    let end = start + rel_end;
    // Every remaining byte after the first NUL or trailing space must be NUL or space.
    for &b in &field[end..] {
        if b != 0 && b != b' ' {
            return Err(Mnb1HeaderError::InvalidOctalField);
        }
    }
    if start == end {
        return Err(Mnb1HeaderError::InvalidOctalField);
    }
    let mut value: u64 = 0;
    for &b in &field[start..end] {
        if !(b'0'..=b'7').contains(&b) {
            return Err(Mnb1HeaderError::InvalidOctalField);
        }
        value = value
            .checked_mul(8)
            .and_then(|v| v.checked_add(u64::from(b - b'0')))
            .ok_or(Mnb1HeaderError::InvalidOctalField)?;
    }
    Ok(value)
}

/// Extract a NUL-terminated ASCII slice from a fixed ustar field, rejecting embedded NULs
/// followed by non-NUL bytes or non-ASCII/control bytes.
fn extract_ustar_str(field: &[u8]) -> Result<&str, Mnb1HeaderError> {
    let len = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    if field[len..].iter().any(|&b| b != 0) {
        return Err(Mnb1HeaderError::InvalidPath);
    }
    core::str::from_utf8(&field[..len]).map_err(|_| Mnb1HeaderError::InvalidPath)
}

/// Returns `true` if `trimmed` (the segment stem before its first `'.'`, already stripped of
/// trailing ASCII spaces) matches a Windows reserved device name
/// (`CON`, `PRN`, `AUX`, `NUL`, `COM1`..=`COM9`, `LPT1`..=`LPT9`), case-insensitively.
fn is_windows_reserved_device_stem_trimmed(trimmed: &[u8]) -> bool {
    match trimmed.len() {
        3 => {
            let a = trimmed[0].to_ascii_uppercase();
            let b = trimmed[1].to_ascii_uppercase();
            let c = trimmed[2].to_ascii_uppercase();
            matches!(
                (a, b, c),
                (b'C', b'O', b'N') | (b'P', b'R', b'N') | (b'A', b'U', b'X') | (b'N', b'U', b'L')
            )
        }
        4 => {
            let a = trimmed[0].to_ascii_uppercase();
            let b = trimmed[1].to_ascii_uppercase();
            let c = trimmed[2].to_ascii_uppercase();
            let d = trimmed[3];
            matches!((a, b, c), (b'C', b'O', b'M') | (b'L', b'P', b'T'))
                && (b'1'..=b'9').contains(&d)
        }
        _ => false,
    }
}

fn validate_segment(seg: &[u8], stem_trimmed_len: usize) -> Result<(), Mnb1HeaderError> {
    // Rejects empty segments (`//`), `.`, `..`, and any segment ending in `.` or space.
    if seg.is_empty() || seg.ends_with(b".") || seg.ends_with(b" ") {
        return Err(Mnb1HeaderError::InvalidPath);
    }
    if is_windows_reserved_device_stem_trimmed(&seg[..stem_trimmed_len]) {
        return Err(Mnb1HeaderError::InvalidPath);
    }
    Ok(())
}

/// Validate a confined relative archive path in raw bytes in a single linear pass.
///
/// Rejects empty paths, paths exceeding [`MAX_USTAR_PATH_LEN`] bytes, non-printable ASCII,
/// NUL/control bytes, backslashes, colons (drive prefixes and NTFS alternate data streams),
/// `$` (conservatively excluding Windows console/special device names such as `CONIN$`,
/// `CONOUT$`, `CLOCK$`, and their extension forms), Windows-forbidden characters
/// (`<`, `>`, `"`, `|`, `?`, `*`), leading/trailing `/`, empty segments (`//`), `.` or `..`
/// components, segments ending in `.` or space, and Windows reserved device names
/// (`CON`, `PRN`, `AUX`, `NUL`, `COM1`..=`COM9`, `LPT1`..=`LPT9`, bare or with extensions,
/// case-insensitive, including stems with trailing ASCII spaces immediately before `'.'`).
/// Archive-wide collision checks are enforced by [`Mnb1PathSet`], and extraction-time filesystem
/// confinement remains an adapter obligation.
fn validate_confined_path_bytes(bytes: &[u8]) -> Result<(), Mnb1HeaderError> {
    if bytes.is_empty() || bytes.len() > MAX_USTAR_PATH_LEN {
        return Err(Mnb1HeaderError::InvalidPath);
    }
    let mut seg_start: usize = 0;
    let mut stem_trimmed_len: usize = 0;
    let mut saw_dot = false;
    for (idx, &b) in bytes.iter().enumerate() {
        if !(0x20..=0x7E).contains(&b)
            || matches!(
                b,
                b'\\' | b':' | b'$' | b'<' | b'>' | b'"' | b'|' | b'?' | b'*'
            )
        {
            return Err(Mnb1HeaderError::InvalidPath);
        }
        if b == b'/' {
            let seg = &bytes[seg_start..idx];
            validate_segment(seg, stem_trimmed_len)?;
            seg_start = idx + 1;
            stem_trimmed_len = 0;
            saw_dot = false;
        } else if !saw_dot {
            if b == b'.' {
                saw_dot = true;
            } else if b != b' ' {
                stem_trimmed_len = (idx - seg_start) + 1;
            }
        }
    }
    let seg = &bytes[seg_start..];
    validate_segment(seg, stem_trimmed_len)
}

/// Validate entry count, mode, typeflag, and size bounds for an `MNB-1` archive entry.
fn validate_entry_bounds(
    mode: u32,
    size: u64,
    typeflag: u8,
    limits: Mnb1Limits,
    entry_index: usize,
) -> Result<(), Mnb1HeaderError> {
    if entry_index >= limits.max_entries {
        return Err(Mnb1HeaderError::EntryCountExceeded);
    }
    if mode & !0o777 != 0 {
        return Err(Mnb1HeaderError::UnsupportedMode);
    }
    if typeflag != b'0' && typeflag != 0 && typeflag != b'5' {
        return Err(Mnb1HeaderError::UnsupportedTypeflag);
    }
    if typeflag == b'5' && size != 0 {
        return Err(Mnb1HeaderError::NonZeroDirectorySize);
    }
    if size > limits.max_entry_bytes {
        return Err(Mnb1HeaderError::EntrySizeExceeded);
    }
    Ok(())
}

/// Parse and validate a 512-byte POSIX ustar `MNB-1` archive header block.
///
/// For directory entries (`typeflag == b'5'`), at most one trailing `'/'` is stripped before
/// canonical path confinement checks so standard tar directory headers (such as `"bundle/"`)
/// normalize cleanly to `"bundle"` while `"/"`, `"bundle//"`, and regular files ending in `'/'`
/// remain rejected.
///
/// # Errors
///
/// Returns a typed [`Mnb1HeaderError`] if entry limits, ustar magic, checksum, octal fields,
/// permission mode bits, entry size, typeflag, or path confinement fail validation.
pub fn parse(
    header: &[u8; USTAR_HEADER_LEN],
    limits: Mnb1Limits,
    entry_index: usize,
) -> Result<Mnb1EntryHeader, Mnb1HeaderError> {
    if entry_index >= limits.max_entries {
        return Err(Mnb1HeaderError::EntryCountExceeded);
    }
    if &header[257..263] != b"ustar\0" || &header[263..265] != b"00" {
        return Err(Mnb1HeaderError::InvalidMagic);
    }
    let recorded_checksum = parse_octal_u64(&header[148..156])?;
    let expected_checksum = u64::from(compute_checksum(header));
    if recorded_checksum != expected_checksum {
        return Err(Mnb1HeaderError::InvalidChecksum);
    }

    let mode_u64 = parse_octal_u64(&header[100..108])?;
    let mode = u32::try_from(mode_u64).map_err(|_| Mnb1HeaderError::InvalidOctalField)?;
    let size = parse_octal_u64(&header[124..136])?;
    let mtime = parse_octal_u64(&header[136..148])?;
    let typeflag = header[156];
    validate_entry_bounds(mode, size, typeflag, limits, entry_index)?;

    let name = extract_ustar_str(&header[0..100])?;
    let prefix = extract_ustar_str(&header[345..500])?;
    let mut path = if prefix.is_empty() {
        String::from(name)
    } else if name.is_empty() {
        return Err(Mnb1HeaderError::InvalidPath);
    } else {
        let mut combined = String::with_capacity(prefix.len() + 1 + name.len());
        combined.push_str(prefix);
        combined.push('/');
        combined.push_str(name);
        combined
    };
    if typeflag == b'5' && path.ends_with('/') {
        path.pop();
    }
    validate_confined_path_bytes(path.as_bytes())?;

    Ok(Mnb1EntryHeader {
        path,
        mode,
        size,
        mtime,
        typeflag,
    })
}

/// Typed archive-wide path collision rejection reasons enforced by [`Mnb1PathSet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Mnb1ArchivePathError {
    /// Archive entry count reached the maximum admitted by this [`Mnb1PathSet`].
    EntryCountExceeded,
    /// Entry path does not satisfy single-header confinement rules.
    InvalidPath,
    /// Entry typeflag is not a regular file (`'0'` / `'\0'`) or directory (`'5'`).
    UnsupportedTypeflag,
    /// An identical normalized entry path was already admitted in the archive.
    DuplicatePath,
    /// Entry path or one of its ancestor directories collides under ASCII case-folding with an
    /// already admitted path (which would alias on case-insensitive filesystems such as APFS/NTFS).
    CaseFoldCollision,
    /// Entry conflicts between a regular file and a directory prefix or directory entry (in either
    /// admission order, for example `a` alongside `a/b`).
    FileDirectoryConflict,
}

impl fmt::Display for Mnb1ArchivePathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EntryCountExceeded => {
                f.write_str("MNB-1 archive path set entry count exceeds limit")
            }
            Self::InvalidPath => f.write_str("MNB-1 archive entry path violates confinement rules"),
            Self::UnsupportedTypeflag => {
                f.write_str("MNB-1 archive entry typeflag is not supported")
            }
            Self::DuplicatePath => f.write_str("MNB-1 archive contains duplicate entry path"),
            Self::CaseFoldCollision => {
                f.write_str("MNB-1 archive contains ASCII case-fold path collision")
            }
            Self::FileDirectoryConflict => {
                f.write_str("MNB-1 archive contains file/directory prefix conflict")
            }
        }
    }
}

impl core::error::Error for Mnb1ArchivePathError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathEntryKind {
    File,
    ExplicitDir,
    ImplicitDir,
}

/// Archive-wide path admission set rejecting exact duplicates, ASCII case-fold collisions (on
/// leaves and shared ancestor directories), and file/directory prefix conflicts in any entry order.
///
/// Total admitted entry cardinality is strictly bounded (defaulting to
/// [`DEFAULT_MAX_ARCHIVE_ENTRIES`] or configured via [`Mnb1PathSet::with_limits`]) so adversarial
/// streams cannot cause unbounded memory growth. Admission is atomic: a rejected entry leaves the
/// set unmodified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mnb1PathSet {
    entries: BTreeMap<String, (String, PathEntryKind)>,
    admitted_count: usize,
    max_entries: usize,
}

impl Default for Mnb1PathSet {
    fn default() -> Self {
        Self::new()
    }
}

impl Mnb1PathSet {
    /// Construct an empty archive path admission set bounded by [`DEFAULT_MAX_ARCHIVE_ENTRIES`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            admitted_count: 0,
            max_entries: DEFAULT_MAX_ARCHIVE_ENTRIES,
        }
    }

    /// Construct an empty archive path admission set bounded by `limits.max_entries`.
    #[must_use]
    pub const fn with_limits(limits: Mnb1Limits) -> Self {
        Self {
            entries: BTreeMap::new(),
            admitted_count: 0,
            max_entries: limits.max_entries,
        }
    }

    /// Maximum number of archive entries admitted by this set.
    #[must_use]
    pub const fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Number of archive entries admitted into this set.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.admitted_count
    }

    /// Returns `true` if no archive entries have been admitted yet.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.admitted_count == 0
    }

    /// Validate and admit `entry` into the archive path set.
    ///
    /// # Errors
    ///
    /// Returns [`Mnb1ArchivePathError::EntryCountExceeded`] if this set has already admitted
    /// `self.max_entries()` entries, [`Mnb1ArchivePathError::InvalidPath`] if `entry.path` violates
    /// single-entry confinement rules, [`Mnb1ArchivePathError::UnsupportedTypeflag`] if
    /// `entry.typeflag` is not `'0'`, `'\0'`, or `'5'`, [`Mnb1ArchivePathError::DuplicatePath`] if
    /// the exact normalized path was already admitted, [`Mnb1ArchivePathError::CaseFoldCollision`]
    /// if the path or any ancestor directory differs only by ASCII case from an admitted entry, or
    /// [`Mnb1ArchivePathError::FileDirectoryConflict`] if a regular file and a directory (or
    /// descendant path) share the same prefix.
    pub fn admit(&mut self, entry: &Mnb1EntryHeader) -> Result<(), Mnb1ArchivePathError> {
        if self.admitted_count == self.max_entries {
            return Err(Mnb1ArchivePathError::EntryCountExceeded);
        }
        validate_confined_path_bytes(entry.path.as_bytes())
            .map_err(|_| Mnb1ArchivePathError::InvalidPath)?;
        if entry.typeflag != b'0' && entry.typeflag != 0 && entry.typeflag != b'5' {
            return Err(Mnb1ArchivePathError::UnsupportedTypeflag);
        }
        let is_dir = entry.typeflag == b'5';

        let mut pending_ancestors: Vec<(String, String)> = Vec::new();
        for (idx, &b) in entry.path.as_bytes().iter().enumerate() {
            if b == b'/' {
                let ancestor = &entry.path[..idx];
                let key = ancestor.to_ascii_lowercase();
                match self.entries.get(&key) {
                    Some((_, PathEntryKind::File)) => {
                        return Err(Mnb1ArchivePathError::FileDirectoryConflict);
                    }
                    Some((
                        existing_exact,
                        PathEntryKind::ExplicitDir | PathEntryKind::ImplicitDir,
                    )) => {
                        if existing_exact != ancestor {
                            return Err(Mnb1ArchivePathError::CaseFoldCollision);
                        }
                    }
                    None => {
                        pending_ancestors.push((key, String::from(ancestor)));
                    }
                }
            }
        }

        let leaf_key = entry.path.to_ascii_lowercase();
        let new_kind = if is_dir {
            PathEntryKind::ExplicitDir
        } else {
            PathEntryKind::File
        };
        if let Some((existing_exact, existing_kind)) = self.entries.get(&leaf_key) {
            match (existing_kind, is_dir) {
                (PathEntryKind::File, true)
                | (PathEntryKind::ExplicitDir | PathEntryKind::ImplicitDir, false) => {
                    return Err(Mnb1ArchivePathError::FileDirectoryConflict);
                }
                (PathEntryKind::File, false) | (PathEntryKind::ExplicitDir, true) => {
                    if existing_exact == &entry.path {
                        return Err(Mnb1ArchivePathError::DuplicatePath);
                    }
                    return Err(Mnb1ArchivePathError::CaseFoldCollision);
                }
                (PathEntryKind::ImplicitDir, true) => {
                    if existing_exact != &entry.path {
                        return Err(Mnb1ArchivePathError::CaseFoldCollision);
                    }
                }
            }
        }

        for (key, exact) in pending_ancestors {
            self.entries
                .insert(key, (exact, PathEntryKind::ImplicitDir));
        }
        self.entries
            .insert(leaf_key, (entry.path.clone(), new_kind));
        self.admitted_count += 1;
        Ok(())
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(14)]
    #[kani::solver(cadical)]
    fn kani_mnb1_header_bounds() {
        let mut octal = [0u8; 12];
        let mut i = 0;
        while i < 12 {
            octal[i] = kani::any();
            i += 1;
        }
        let mode: u32 = kani::any();
        let max_entry_bytes: u64 = kani::any();
        let entry_index: usize = kani::any();
        let max_entries: usize = kani::any();
        let typeflag: u8 = kani::any();
        let limits = Mnb1Limits {
            max_entry_bytes,
            max_entries,
        };
        if let Ok(size) = parse_octal_u64(&octal) {
            let res = validate_entry_bounds(mode, size, typeflag, limits, entry_index);
            // Independent post-condition invariants on every admitted entry.
            if res.is_ok() {
                assert!(entry_index < max_entries);
                assert!(mode <= 0o777);
                assert!(size <= max_entry_bytes);
                assert!(typeflag == b'0' || typeflag == 0 || typeflag == b'5');
                if typeflag == b'5' {
                    assert_eq!(size, 0);
                }
            }
            // Independent rejection guarantees (no bypass of any bound).
            if entry_index >= max_entries || mode > 0o777 || size > max_entry_bytes {
                assert!(res.is_err());
            }
            if typeflag == b'5' && size > 0 {
                assert!(res.is_err());
            }
            if entry_index >= max_entries {
                assert_eq!(res, Err(Mnb1HeaderError::EntryCountExceeded));
            } else if mode & !0o777 != 0 {
                assert_eq!(res, Err(Mnb1HeaderError::UnsupportedMode));
            } else if typeflag != b'0' && typeflag != 0 && typeflag != b'5' {
                assert_eq!(res, Err(Mnb1HeaderError::UnsupportedTypeflag));
            } else if typeflag == b'5' && size != 0 {
                assert_eq!(res, Err(Mnb1HeaderError::NonZeroDirectorySize));
            } else if size > max_entry_bytes {
                assert_eq!(res, Err(Mnb1HeaderError::EntrySizeExceeded));
            } else {
                assert_eq!(res, Ok(()));
            }
        }
    }

    /// Bounded path-to-segment confinement proof over unconstrained symbolic paths of length
    /// `0..=10` bytes (`0x00..=0xFF`).
    ///
    /// Together with [`kani_mnb1_segment_reserved_names`] (unconstrained single segments of length
    /// `0..=10` bytes, `0x00..=0xFF`, excluding `'/'`) and [`kani_mnb1_path_full_length_bounds`]
    /// (exact length-gate proof for empty `0`-byte and over-length `256..=512`-byte inputs), these
    /// three Kani harnesses verify the bounded symbolic obligations below:
    /// 1. `kani_mnb1_path_full_length_bounds` proves empty (`0`) and over-length (`256..=512`)
    ///    paths are rejected before scanning bytes.
    /// 2. `kani_mnb1_path_confined` proves that any admitted path of `1..=10` arbitrary bytes has
    ///    no leading/trailing `'/'`, contains only allowed printable ASCII bytes, and every
    ///    `'/'`-delimited segment `seg` is non-empty, neither `"."` nor `".."`, does not end in
    ///    `'.'` or `' '`, and satisfies `validate_segment(seg, trimmed_len).is_ok()` for its exact
    ///    space-trimmed pre-dot stem length `trimmed_len`.
    /// 3. `kani_mnb1_segment_reserved_names` proves over all unconstrained `0..=10`-byte single
    ///    segments (no `'/'`) that `validate_segment` (and single-segment
    ///    `validate_confined_path_bytes`) rejects every case-insensitive Windows reserved device
    ///    stem (with arbitrary trailing spaces before `'.'`) and never admits a reserved stem.
    ///
    /// Longer admissible paths (`11..=255` bytes, including the `255`/`256`-byte ustar prefix+name
    /// boundary) are verified separately by unit tests rather than symbolic model checking.
    #[kani::proof]
    #[kani::unwind(12)]
    #[kani::solver(cadical)]
    fn kani_mnb1_path_confined() {
        let len: usize = kani::any();
        kani::assume(len <= 10);
        let mut buf = [0u8; 10];
        let mut i = 0;
        while i < len {
            buf[i] = kani::any();
            i += 1;
        }
        let slice = &buf[..len];
        if validate_confined_path_bytes(slice).is_ok() {
            assert!(!slice.is_empty());
            assert!(slice.len() <= MAX_USTAR_PATH_LEN);
            assert_ne!(slice[0], b'/');
            assert_ne!(slice[slice.len() - 1], b'/');
            let idx: usize = kani::any();
            kani::assume(idx < slice.len());
            let b = slice[idx];
            assert!((0x20..=0x7E).contains(&b));
            assert!(!matches!(
                b,
                b'\\' | b':' | b'$' | b'<' | b'>' | b'"' | b'|' | b'?' | b'*'
            ));

            // Universally quantify over every `/`-delimited segment `slice[seg_start..seg_end]`.
            let seg_start: usize = kani::any();
            let seg_end: usize = kani::any();
            kani::assume(seg_start <= seg_end && seg_end <= slice.len());
            kani::assume(seg_start == 0 || slice[seg_start - 1] == b'/');
            kani::assume(seg_end == slice.len() || slice[seg_end] == b'/');
            let mut k = seg_start;
            let mut trimmed_len: usize = 0;
            let mut saw_dot = false;
            while k < seg_end {
                let c = slice[k];
                kani::assume(c != b'/');
                if !saw_dot {
                    if c == b'.' {
                        saw_dot = true;
                    } else if c != b' ' {
                        trimmed_len = (k - seg_start) + 1;
                    }
                }
                k += 1;
            }
            let seg = &slice[seg_start..seg_end];
            assert!(!seg.is_empty());
            assert!(seg != b".");
            assert!(seg != b"..");
            let last = seg[seg.len() - 1];
            assert_ne!(last, b'.');
            assert_ne!(last, b' ');
            assert!(validate_segment(seg, trimmed_len).is_ok());
        }
    }

    /// Complementary segment-level bidirectional proof over unconstrained 10-byte single segments
    /// (`0..=255`, free of `'/'`), proving exact rejection of all case-insensitive Windows reserved
    /// device stems (`CON`, `PRN`, `AUX`, `NUL`, `COM1`..=`COM9`, `LPT1`..=`LPT9`) including stems
    /// with arbitrary trailing ASCII spaces before `'.'`.
    #[kani::proof]
    #[kani::unwind(12)]
    #[kani::solver(cadical)]
    fn kani_mnb1_segment_reserved_names() {
        let len: usize = kani::any();
        kani::assume(len <= 10);
        let mut buf = [0u8; 10];
        let mut i = 0;
        while i < len {
            let b: u8 = kani::any();
            kani::assume(b != b'/');
            buf[i] = b;
            i += 1;
        }
        let seg = &buf[..len];

        // Independent reference specification: locate first '.', then trim trailing ASCII spaces.
        let mut dot = 0;
        while dot < seg.len() && seg[dot] != b'.' {
            dot += 1;
        }
        let mut trimmed_end = dot;
        while trimmed_end > 0 && seg[trimmed_end - 1] == b' ' {
            trimmed_end -= 1;
        }
        let stem = &seg[..trimmed_end];
        let is_reserved = if stem.len() == 3 {
            let s0 = stem[0].to_ascii_uppercase();
            let s1 = stem[1].to_ascii_uppercase();
            let s2 = stem[2].to_ascii_uppercase();
            matches!(
                (s0, s1, s2),
                (b'C', b'O', b'N') | (b'P', b'R', b'N') | (b'A', b'U', b'X') | (b'N', b'U', b'L')
            )
        } else if stem.len() == 4 {
            let s0 = stem[0].to_ascii_uppercase();
            let s1 = stem[1].to_ascii_uppercase();
            let s2 = stem[2].to_ascii_uppercase();
            let s3 = stem[3];
            matches!((s0, s1, s2), (b'C', b'O', b'M') | (b'L', b'P', b'T'))
                && (b'1'..=b'9').contains(&s3)
        } else {
            false
        };

        let seg_res = validate_segment(seg, trimmed_end);
        let path_res = validate_confined_path_bytes(seg);

        if is_reserved {
            assert_eq!(seg_res, Err(Mnb1HeaderError::InvalidPath));
            assert_eq!(path_res, Err(Mnb1HeaderError::InvalidPath));
        }
        if seg_res.is_ok() {
            assert!(!seg.is_empty());
            assert!(seg != b".");
            assert!(seg != b"..");
            assert_ne!(seg[seg.len() - 1], b'.');
            assert_ne!(seg[seg.len() - 1], b' ');
            assert!(!is_reserved);
        }
        if path_res.is_ok() {
            assert!(seg_res.is_ok());
            assert!(!is_reserved);
        }
    }

    /// Independent length-fence proof spanning empty (`0`) and over-length
    /// (`MAX_USTAR_PATH_LEN < len <= 512`) paths.
    ///
    /// Proves that `validate_confined_path_bytes` rejects every empty or over-length slice
    /// immediately before scanning any payload bytes (bounded by `unwind(2)`), complementing
    /// `kani_mnb1_path_confined` (exhaustive 10-byte syntactic confinement) and the 255/256-byte
    /// ustar prefix+name unit boundary tests.
    #[kani::proof]
    #[kani::unwind(2)]
    #[kani::solver(cadical)]
    fn kani_mnb1_path_full_length_bounds() {
        let mut buf = [b'a'; 512];
        buf[0] = kani::any();
        buf[MAX_USTAR_PATH_LEN - 1] = kani::any();
        buf[MAX_USTAR_PATH_LEN] = kani::any();
        buf[511] = kani::any();
        let bad_len: usize = kani::any();
        kani::assume(bad_len == 0 || (bad_len > MAX_USTAR_PATH_LEN && bad_len <= buf.len()));
        assert_eq!(
            validate_confined_path_bytes(&buf[..bad_len]),
            Err(Mnb1HeaderError::InvalidPath)
        );
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;

    fn make_valid_header_with_mode(
        name: &str,
        prefix: &str,
        mode: u32,
        size: u64,
        typeflag: u8,
    ) -> [u8; 512] {
        let mut hdr = [0u8; 512];
        hdr[0..name.len()].copy_from_slice(name.as_bytes());
        let mode_oct = format!("{mode:07o}");
        hdr[100..107].copy_from_slice(mode_oct.as_bytes());
        let size_oct = format!("{size:011o}");
        hdr[124..135].copy_from_slice(size_oct.as_bytes());
        hdr[136..147].copy_from_slice(b"14700000000");
        hdr[156] = typeflag;
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        hdr[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
        let cksum = compute_checksum(&hdr);
        let cksum_oct = format!("{cksum:06o}");
        hdr[148..154].copy_from_slice(cksum_oct.as_bytes());
        hdr[154] = 0;
        hdr[155] = b' ';
        hdr
    }

    fn make_valid_header(name: &str, prefix: &str, size: u64, typeflag: u8) -> [u8; 512] {
        make_valid_header_with_mode(name, prefix, 0o644, size, typeflag)
    }

    #[test]
    fn parses_valid_file_directory_and_prefixed_ustar_headers() -> Result<(), Mnb1HeaderError> {
        let limits = Mnb1Limits {
            max_entry_bytes: 1024,
            max_entries: 16,
        };
        let hdr = make_valid_header("manifest.json", "bundle/meta", 512, b'0');
        let entry = parse(&hdr, limits, 0)?;
        assert_eq!(entry.path, "bundle/meta/manifest.json");
        assert_eq!(entry.mode, 0o644);
        assert_eq!(entry.size, 512);
        assert_eq!(entry.mtime, 0o14700000000);
        assert_eq!(entry.typeflag, b'0');

        let dir_hdr = make_valid_header("bundle", "", 0, b'5');
        let dir = parse(&dir_hdr, limits, 1)?;
        assert_eq!(dir.path, "bundle");
        assert_eq!(dir.typeflag, b'5');

        // Standard tar directory header with a single trailing '/' normalizes cleanly.
        let dir_slash_hdr = make_valid_header("bundle/sub/", "", 0, b'5');
        let dir_slash = parse(&dir_slash_hdr, limits, 2)?;
        assert_eq!(dir_slash.path, "bundle/sub");
        assert_eq!(dir_slash.typeflag, b'5');

        let nul_type = make_valid_header("a.bin", "", 0, 0);
        assert_eq!(parse(&nul_type, limits, 0)?.typeflag, 0);

        // Non-reserved similar names and dot-prefixed files are admitted.
        for ok_name in [
            ".gitignore",
            ".hidden",
            "CONSOLE",
            "COM0",
            "COM10",
            "LPT0",
            "NULL",
            "a.b",
            "a/b.c.d",
        ] {
            let ok_hdr = make_valid_header(ok_name, "", 0, b'0');
            assert_eq!(parse(&ok_hdr, limits, 0)?.path, ok_name);
        }

        // Maximum allowed mode 0o777 succeeds.
        let max_mode_hdr = make_valid_header_with_mode("exec.sh", "", 0o777, 0, b'0');
        assert_eq!(parse(&max_mode_hdr, limits, 0)?.mode, 0o777);
        Ok(())
    }

    #[test]
    fn rejects_invalid_magic_checksum_octal_limits_typeflag_mode_and_paths() {
        let limits = Mnb1Limits {
            max_entry_bytes: 100,
            max_entries: 2,
        };
        let valid = make_valid_header("ok.txt", "", 10, b'0');
        assert_eq!(
            parse(&valid, limits, 2),
            Err(Mnb1HeaderError::EntryCountExceeded)
        );

        let mut bad_magic = valid;
        bad_magic[257] = b'x';
        assert_eq!(
            parse(&bad_magic, limits, 0),
            Err(Mnb1HeaderError::InvalidMagic)
        );

        let mut bad_ver = valid;
        bad_ver[263] = b'1';
        assert_eq!(
            parse(&bad_ver, limits, 0),
            Err(Mnb1HeaderError::InvalidMagic)
        );

        let mut bad_cksum = valid;
        bad_cksum[0] = b'z';
        assert_eq!(
            parse(&bad_cksum, limits, 0),
            Err(Mnb1HeaderError::InvalidChecksum)
        );

        // Special permission bits (setuid, setgid, sticky) and file-type bits are rejected.
        for special_mode in [0o1000, 0o2755, 0o4755, 0o1777, 0o100_644] {
            let hdr = make_valid_header_with_mode("suid.bin", "", special_mode, 0, b'0');
            assert_eq!(
                parse(&hdr, limits, 0),
                Err(Mnb1HeaderError::UnsupportedMode)
            );
        }

        let big = make_valid_header("ok.txt", "", 101, b'0');
        assert_eq!(
            parse(&big, limits, 0),
            Err(Mnb1HeaderError::EntrySizeExceeded)
        );
        let exact_max_size = make_valid_header("ok.txt", "", 100, b'0');
        assert_eq!(parse(&exact_max_size, limits, 1).map(|e| e.size), Ok(100));
        // Direct boundary checks on `validate_entry_bounds`.
        assert_eq!(
            validate_entry_bounds(0o644, 100, b'0', limits, 2),
            Err(Mnb1HeaderError::EntryCountExceeded)
        );
        assert_eq!(validate_entry_bounds(0o777, 100, b'0', limits, 1), Ok(()));
        assert_eq!(
            validate_entry_bounds(0o1000, 100, b'0', limits, 1),
            Err(Mnb1HeaderError::UnsupportedMode)
        );
        assert_eq!(
            validate_entry_bounds(0o644, 101, b'0', limits, 1),
            Err(Mnb1HeaderError::EntrySizeExceeded)
        );

        let dir_with_size = make_valid_header("dir", "", 1, b'5');
        assert_eq!(
            parse(&dir_with_size, limits, 0),
            Err(Mnb1HeaderError::NonZeroDirectorySize)
        );
        // Directory root "/" or double trailing slash "dir//" remain rejected.
        for bad_dir in ["/", "dir//", "a/b//"] {
            let hdr = make_valid_header(bad_dir, "", 0, b'5');
            assert_eq!(parse(&hdr, limits, 0), Err(Mnb1HeaderError::InvalidPath));
        }

        let symlink = make_valid_header("link", "", 0, b'2');
        assert_eq!(
            parse(&symlink, limits, 0),
            Err(Mnb1HeaderError::UnsupportedTypeflag)
        );

        // Octal edge cases: leading/trailing spaces, non-octal digit, trailing garbage, empty, overflow.
        assert_eq!(parse_octal_u64(b"   007  "), Ok(7));
        assert_eq!(parse_octal_u64(b"   007"), Ok(7));
        assert_eq!(
            parse_octal_u64(b"008"),
            Err(Mnb1HeaderError::InvalidOctalField)
        );
        assert_eq!(
            parse_octal_u64(b"007 1"),
            Err(Mnb1HeaderError::InvalidOctalField)
        );
        assert_eq!(
            parse_octal_u64(b"   \0"),
            Err(Mnb1HeaderError::InvalidOctalField)
        );
        assert_eq!(
            parse_octal_u64(b"77777777777777777777777"),
            Err(Mnb1HeaderError::InvalidOctalField)
        );

        // Non-octal digits in mode field fail octal parsing.
        let mut bad_mode = make_valid_header("a.txt", "", 0, b'0');
        bad_mode[100..108].copy_from_slice(b"0000999\0");
        let cksum = compute_checksum(&bad_mode);
        let cksum_oct = format!("{cksum:06o}");
        bad_mode[148..154].copy_from_slice(cksum_oct.as_bytes());
        assert_eq!(
            parse(&bad_mode, limits, 0),
            Err(Mnb1HeaderError::InvalidOctalField)
        );

        // Cross-platform path confinement checks (POSIX + Windows ADS, reserved names, chars, trailing dot/space).
        for bad_name in [
            "",
            "/etc/passwd",
            "a/b/",
            "a/../b",
            "./a",
            "a//b",
            "a\\b",
            "C:foo",
            "a/b:ads",
            "a\x01b",
            "a<b",
            "a>b",
            "a\"b",
            "a|b",
            "a?b",
            "a*b",
            "trail.",
            "a/trail.",
            "sp ",
            "a/sp ",
            "CON",
            "con.txt",
            "CON .txt",
            "con   .txt",
            "a/con.txt/b",
            "dir/con .txt",
            "PRN",
            "prn.log",
            "PRN  .log",
            "AUX",
            "x/aux.txt",
            "aux .ext/file.txt",
            "NUL",
            "nul.bin",
            "nul .a.b",
            "COM1",
            "com9.txt",
            "COM1 .tar",
            "com9   .txt",
            "a/COM1.tar.gz",
            "CON.a.b",
            "LPT1",
            "lpt9.dat",
            "LPT1 .bin",
            "lpt9  .gz",
            "CONIN$",
            "conin$",
            "CONOUT$",
            "conout$",
            "CLOCK$",
            "a/CONIN$.txt",
            "dir/conout$.log",
            "a$b",
        ] {
            let hdr = make_valid_header(bad_name, "", 0, b'0');
            assert_eq!(
                parse(&hdr, limits, 0),
                Err(Mnb1HeaderError::InvalidPath),
                "expected InvalidPath for {bad_name:?}"
            );
        }

        // Legitimate non-reserved names with spaces remain admitted.
        for ok_name in ["my file.txt", "cone .txt", "dir/sub file.v2.tar"] {
            let hdr = make_valid_header(ok_name, "", 0, b'0');
            assert!(
                parse(&hdr, limits, 0).is_ok(),
                "expected valid path for {ok_name:?}"
            );
        }

        // Prefix present with empty name is rejected.
        let empty_name_with_prefix = make_valid_header("", "dir", 0, b'0');
        assert_eq!(
            parse(&empty_name_with_prefix, limits, 0),
            Err(Mnb1HeaderError::InvalidPath)
        );

        // Embedded NUL followed by non-NUL in name is rejected.
        let mut embedded_nul = make_valid_header("a.txt", "", 0, b'0');
        embedded_nul[5] = 0;
        embedded_nul[6] = b'x';
        let cksum = compute_checksum(&embedded_nul);
        let cksum_oct = format!("{cksum:06o}");
        embedded_nul[148..154].copy_from_slice(cksum_oct.as_bytes());
        assert_eq!(
            parse(&embedded_nul, limits, 0),
            Err(Mnb1HeaderError::InvalidPath)
        );

        // 255-byte combined path succeeds; 256-byte combined path is rejected.
        let p155 = "p".repeat(155);
        let n99 = "n".repeat(99);
        let max_ok = make_valid_header(&n99, &p155, 0, b'0');
        assert_eq!(parse(&max_ok, limits, 0).map(|e| e.path.len()), Ok(255));
        let n100 = "n".repeat(100);
        let over_255 = make_valid_header(&n100, &p155, 0, b'0');
        assert_eq!(
            parse(&over_255, limits, 0),
            Err(Mnb1HeaderError::InvalidPath)
        );

        // Display and Error coverage for all error variants.
        for err in [
            Mnb1HeaderError::EntryCountExceeded,
            Mnb1HeaderError::InvalidMagic,
            Mnb1HeaderError::InvalidChecksum,
            Mnb1HeaderError::InvalidOctalField,
            Mnb1HeaderError::UnsupportedMode,
            Mnb1HeaderError::EntrySizeExceeded,
            Mnb1HeaderError::NonZeroDirectorySize,
            Mnb1HeaderError::UnsupportedTypeflag,
            Mnb1HeaderError::InvalidPath,
        ] {
            assert!(!format!("{err}").is_empty());
            let dyn_err: &dyn core::error::Error = &err;
            assert!(dyn_err.source().is_none());
        }
    }

    #[test]
    fn path_set_rejects_duplicates_case_fold_collisions_and_file_dir_conflicts()
    -> Result<(), Mnb1ArchivePathError> {
        fn entry(path: &str, typeflag: u8) -> Mnb1EntryHeader {
            Mnb1EntryHeader {
                path: String::from(path),
                mode: 0o644,
                size: 0,
                mtime: 0,
                typeflag,
            }
        }

        let mut set = Mnb1PathSet::new();
        assert!(set.is_empty());
        assert_eq!(set.len(), 0);

        // Valid hierarchy: explicit dir -> subdir -> regular file -> NUL-typeflag regular file.
        set.admit(&entry("bundle", b'5'))?;
        set.admit(&entry("bundle/meta", b'5'))?;
        set.admit(&entry("bundle/meta/manifest.json", b'0'))?;
        set.admit(&entry("bundle/meta/readme.txt", 0))?;
        assert!(!set.is_empty());
        assert_eq!(set.len(), 4);

        // Exact duplicates rejected for both files and directories.
        assert_eq!(
            set.admit(&entry("bundle/meta/manifest.json", b'0')),
            Err(Mnb1ArchivePathError::DuplicatePath)
        );
        assert_eq!(
            set.admit(&entry("bundle", b'5')),
            Err(Mnb1ArchivePathError::DuplicatePath)
        );

        // ASCII case-fold collisions rejected on leaves and on ancestor directories.
        assert_eq!(
            set.admit(&entry("bundle/meta/Manifest.JSON", b'0')),
            Err(Mnb1ArchivePathError::CaseFoldCollision)
        );
        assert_eq!(
            set.admit(&entry("Bundle", b'5')),
            Err(Mnb1ArchivePathError::CaseFoldCollision)
        );
        assert_eq!(
            set.admit(&entry("Bundle/other.txt", b'0')),
            Err(Mnb1ArchivePathError::CaseFoldCollision)
        );

        // File/directory conflicts rejected in both orders (file-as-ancestor, file-vs-dir, dir-vs-file).
        assert_eq!(
            set.admit(&entry("bundle/meta/manifest.json/child", b'0')),
            Err(Mnb1ArchivePathError::FileDirectoryConflict)
        );
        assert_eq!(
            set.admit(&entry("bundle/meta/manifest.json", b'5')),
            Err(Mnb1ArchivePathError::FileDirectoryConflict)
        );
        assert_eq!(
            set.admit(&entry("bundle/meta", b'0')),
            Err(Mnb1ArchivePathError::FileDirectoryConflict)
        );

        // Implicit ancestor directory created by a child path may be upgraded by an exact-case
        // directory entry, rejects a case-fold directory entry, rejects a file at the ancestor,
        // and rejects a subsequent duplicate explicit directory entry.
        set.admit(&entry("pkg/sub/file.bin", b'0'))?;
        assert_eq!(
            set.admit(&entry("pkg", b'0')),
            Err(Mnb1ArchivePathError::FileDirectoryConflict)
        );
        assert_eq!(
            set.admit(&entry("Pkg", b'5')),
            Err(Mnb1ArchivePathError::CaseFoldCollision)
        );
        set.admit(&entry("pkg", b'5'))?;
        assert_eq!(
            set.admit(&entry("pkg", b'5')),
            Err(Mnb1ArchivePathError::DuplicatePath)
        );

        // Manual invalid path and unsupported typeflag are rejected without mutating the set.
        let count_before = set.len();
        assert_eq!(
            set.admit(&entry("../escape", b'0')),
            Err(Mnb1ArchivePathError::InvalidPath)
        );
        assert_eq!(
            set.admit(&entry("symlink", b'2')),
            Err(Mnb1ArchivePathError::UnsupportedTypeflag)
        );
        // Atomic rollback: failed admission with fresh ancestors must not pollute the set.
        assert_eq!(
            set.admit(&entry("fresh/nested/../../bad", b'0')),
            Err(Mnb1ArchivePathError::InvalidPath)
        );
        assert_eq!(set.len(), count_before);

        // Default and explicit cardinality limits prevent unbounded memory growth.
        assert_eq!(set.max_entries(), DEFAULT_MAX_ARCHIVE_ENTRIES);
        assert_eq!(
            Mnb1PathSet::default().max_entries(),
            DEFAULT_MAX_ARCHIVE_ENTRIES
        );

        let mut zero_cap = Mnb1PathSet::with_limits(Mnb1Limits {
            max_entry_bytes: 0,
            max_entries: 0,
        });
        assert_eq!(zero_cap.max_entries(), 0);
        assert_eq!(
            zero_cap.admit(&entry("a.txt", b'0')),
            Err(Mnb1ArchivePathError::EntryCountExceeded)
        );
        assert!(zero_cap.is_empty());

        let mut bounded = Mnb1PathSet::with_limits(Mnb1Limits {
            max_entry_bytes: 1024,
            max_entries: 2,
        });
        assert_eq!(bounded.max_entries(), 2);
        bounded.admit(&entry("dir/one.txt", b'0'))?;
        bounded.admit(&entry("dir/two.txt", b'0'))?;
        assert_eq!(bounded.len(), 2);
        assert_eq!(
            bounded.admit(&entry("fresh/three.txt", b'0')),
            Err(Mnb1ArchivePathError::EntryCountExceeded)
        );
        assert_eq!(bounded.len(), 2);

        // Display and Error coverage for all archive path error variants.
        for err in [
            Mnb1ArchivePathError::EntryCountExceeded,
            Mnb1ArchivePathError::InvalidPath,
            Mnb1ArchivePathError::UnsupportedTypeflag,
            Mnb1ArchivePathError::DuplicatePath,
            Mnb1ArchivePathError::CaseFoldCollision,
            Mnb1ArchivePathError::FileDirectoryConflict,
        ] {
            assert!(!format!("{err}").is_empty());
            let dyn_err: &dyn core::error::Error = &err;
            assert!(dyn_err.source().is_none());
        }
        Ok(())
    }
}

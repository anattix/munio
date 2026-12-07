//! Bounded 512-byte POSIX ustar (`MNB-1`) bundle archive header parser.
//!
//! Enforces ustar magic/version, unsigned header checksum, overflow-checked octal parsing,
//! permission-bit bounds (`0o000..=0o777`), entry size and count limits, and strict cross-platform
//! syntactic relative-path confinement (no `..`, no NUL, no control/non-ASCII bytes, no `\` or `:`,
//! no Windows-forbidden characters, no Windows reserved device names, no trailing dots or spaces,
//! and bounded to the 100 + 155 byte ustar path fields).
//!
//! Header validation enforces syntactic path confinement only; archive extraction implementations
//! must additionally enforce OS-level destination confinement (for example `O_NOFOLLOW`,
//! `openat2`, or canonicalized root checks) against pre-existing symlinks or mount points.

use alloc::string::String;
use core::fmt;

/// Fixed byte length of a POSIX ustar archive header block.
pub const USTAR_HEADER_LEN: usize = 512;

/// Maximum combined path length in bytes (`prefix <= 155`, `'/'`, `name <= 100`, total `<= 255`).
pub const MAX_USTAR_PATH_LEN: usize = 255;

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

/// Returns `true` if `stem` (the portion of a path segment before its first `'.'`), after
/// trimming any trailing ASCII spaces, matches a Windows reserved device name
/// (`CON`, `PRN`, `AUX`, `NUL`, `COM1`..=`COM9`, `LPT1`..=`LPT9`), case-insensitively.
fn is_windows_reserved_device_stem(stem: &[u8]) -> bool {
    let mut trimmed = stem;
    while let Some((&b' ', rest)) = trimmed.split_last() {
        trimmed = rest;
    }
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

fn validate_segment(seg: &[u8], stem_len: usize) -> Result<(), Mnb1HeaderError> {
    // Rejects empty segments (`//`), `.`, `..`, and any segment ending in `.` or space.
    if seg.is_empty() || seg.ends_with(b".") || seg.ends_with(b" ") {
        return Err(Mnb1HeaderError::InvalidPath);
    }
    if is_windows_reserved_device_stem(&seg[..stem_len]) {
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
/// Extraction-time filesystem confinement remains an adapter obligation.
fn validate_confined_path_bytes(bytes: &[u8]) -> Result<(), Mnb1HeaderError> {
    if bytes.is_empty() || bytes.len() > MAX_USTAR_PATH_LEN {
        return Err(Mnb1HeaderError::InvalidPath);
    }
    let mut seg_start: usize = 0;
    let mut stem_end: Option<usize> = None;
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
            let stem_len = stem_end.map_or(seg.len(), |dot| dot - seg_start);
            validate_segment(seg, stem_len)?;
            seg_start = idx + 1;
            stem_end = None;
        } else if b == b'.' && stem_end.is_none() {
            stem_end = Some(idx);
        }
    }
    let seg = &bytes[seg_start..];
    let stem_len = stem_end.map_or(seg.len(), |dot| dot - seg_start);
    validate_segment(seg, stem_len)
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
            while k < seg_end {
                kani::assume(slice[k] != b'/');
                k += 1;
            }
            let seg = &slice[seg_start..seg_end];
            assert!(!seg.is_empty());
            assert!(seg != b".");
            assert!(seg != b"..");
            let last = seg[seg.len() - 1];
            assert_ne!(last, b'.');
            assert_ne!(last, b' ');
            let mut dot = 0;
            while dot < seg.len() && seg[dot] != b'.' {
                dot += 1;
            }
            let mut trimmed_end = dot;
            while trimmed_end > 0 && seg[trimmed_end - 1] == b' ' {
                trimmed_end -= 1;
            }
            let stem = &seg[..trimmed_end];
            if stem.len() == 3 {
                let s0 = stem[0].to_ascii_uppercase();
                let s1 = stem[1].to_ascii_uppercase();
                let s2 = stem[2].to_ascii_uppercase();
                assert!(!matches!(
                    (s0, s1, s2),
                    (b'C', b'O', b'N')
                        | (b'P', b'R', b'N')
                        | (b'A', b'U', b'X')
                        | (b'N', b'U', b'L')
                ));
            } else if stem.len() == 4 {
                let s0 = stem[0].to_ascii_uppercase();
                let s1 = stem[1].to_ascii_uppercase();
                let s2 = stem[2].to_ascii_uppercase();
                let s3 = stem[3];
                assert!(
                    !(matches!((s0, s1, s2), (b'C', b'O', b'M') | (b'L', b'P', b'T'))
                        && (b'1'..=b'9').contains(&s3))
                );
            }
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
}

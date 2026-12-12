//! Deterministic `MNB-1` uncompressed POSIX ustar writer and strict canonical reader.
//!
//! `MNB-1` restricts POSIX ustar archives to a single canonical representation:
//! - Entries are regular files only (`typeflag == b'0'`), mode `0o644` (`"0000644\0"`).
//! - `uid`, `gid`, and `mtime` are strictly zero (`"0000000\0"`, `"00000000000\0"`).
//! - `uname`, `gname`, `linkname`, `devmajor`, `devminor`, and padding bytes `500..512` are zero.
//! - Entries appear in strict lexical UTF-8 byte order with no duplicates, case-fold collisions,
//!   or file/directory prefix conflicts (enforced via [`Mnb1PathSet`]).
//! - Every payload is padded to a 512-byte boundary with zero bytes only.
//! - The archive terminates with exactly two 512-byte zero EOF blocks and zero trailing bytes.

use std::collections::BTreeMap;

use munio_contracts::mnb1_header::{
    Mnb1EntryHeader, Mnb1PathSet, USTAR_HEADER_LEN, compute_checksum, parse as parse_ustar_header,
};

use crate::error::BundleError;
use crate::limits::BundleLimits;

/// Fixed regular-file mode mandated by `MNB-1` (`0o644`).
pub const MNB1_REGULAR_FILE_MODE: u32 = 0o644;

/// Maximum octal payload size representable in an 11-digit POSIX ustar size field (`8 GiB - 1`).
pub const MAX_USTAR_OCTAL_SIZE: u64 = 0o77_777_777_777;

/// Canonical `mode` field bytes (`0o644`).
const CANONICAL_MODE_FIELD: [u8; 8] = *b"0000644\0";
/// Canonical `uid` and `gid` field bytes (`0`).
const CANONICAL_ZERO_ID_FIELD: [u8; 8] = *b"0000000\0";
/// Canonical `mtime` field bytes (`0`).
const CANONICAL_ZERO_MTIME_FIELD: [u8; 12] = *b"00000000000\0";
/// Two 512-byte EOF zero blocks.
const EOF_BLOCK_COUNT: usize = 2;
/// Minimum valid archive length: two 512-byte zero EOF blocks.
const MIN_ARCHIVE_LEN: usize = EOF_BLOCK_COUNT * USTAR_HEADER_LEN;

/// Single validated entry inside a parsed `MNB-1` ustar archive with owned payload bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveEntry {
    /// Confined relative UTF-8 entry path.
    pub path: String,
    /// Raw entry payload bytes.
    pub content: Vec<u8>,
}

/// Single validated entry borrowing its raw payload slice directly from the caller's `MNB-1`
/// archive buffer without allocating or copying payload bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BorrowedArchiveEntry<'a> {
    /// Confined relative UTF-8 entry path.
    pub path: String,
    /// Borrowed raw entry payload bytes inside the source archive buffer.
    pub content: &'a [u8],
}

/// Format an unsigned integer as fixed-width zero-padded ASCII octal followed by `'\0'`.
fn write_canonical_octal(value: u64, dst: &mut [u8]) -> Result<(), BundleError> {
    if dst.len() < 2 {
        return Err(BundleError::ArchiveFormat {
            detail: "octal field too narrow",
        });
    }
    let digits = dst.len() - 1;
    let mut rem = value;
    for slot in dst[..digits].iter_mut().rev() {
        let digit = (rem & 7) as u8;
        *slot = b'0' + digit;
        rem >>= 3;
    }
    if rem != 0 {
        return Err(BundleError::SizeLimit {
            dimension: "ustar_octal_size",
        });
    }
    dst[digits] = 0;
    Ok(())
}

/// Format the 8-byte ustar checksum field (`6` zero-padded octal digits + `'\0'` + `' '`).
fn format_checksum_field(checksum: u32) -> [u8; 8] {
    let mut field = [b'0'; 8];
    let mut rem = checksum;
    for slot in field[..6].iter_mut().rev() {
        *slot = b'0' + ((rem & 7) as u8);
        rem >>= 3;
    }
    field[6] = 0;
    field[7] = b' ';
    field
}

/// Split a validated path into canonical ustar `(prefix, name)` components.
///
/// Paths up to `100` bytes use an empty `prefix`. Longer paths (`101..=255` bytes) split at the
/// rightmost `'/'` such that `prefix.len() <= 155` and `name.len() <= 100`.
fn split_ustar_path(path: &str) -> Result<(&str, &str), BundleError> {
    if path.len() <= 100 {
        return Ok(("", path));
    }
    let bytes = path.as_bytes();
    let mut split_at: Option<usize> = None;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'/' {
            let prefix_len = idx;
            let name_len = bytes.len() - idx - 1;
            if prefix_len > 0 && prefix_len <= 155 && name_len > 0 && name_len <= 100 {
                split_at = Some(idx);
            }
        }
    }
    let Some(idx) = split_at else {
        return Err(BundleError::InvalidEntryPath {
            path: BundleError::sanitize(path),
        });
    };
    Ok((&path[..idx], &path[idx + 1..]))
}

/// Encode a single canonical 512-byte `MNB-1` POSIX ustar header block.
fn encode_canonical_header(path: &str, size: u64) -> Result<[u8; USTAR_HEADER_LEN], BundleError> {
    if size > MAX_USTAR_OCTAL_SIZE {
        return Err(BundleError::SizeLimit {
            dimension: "ustar_octal_size",
        });
    }
    let (prefix, name) = split_ustar_path(path)?;
    let mut block = [0u8; USTAR_HEADER_LEN];
    block[..name.len()].copy_from_slice(name.as_bytes());
    block[100..108].copy_from_slice(&CANONICAL_MODE_FIELD);
    block[108..116].copy_from_slice(&CANONICAL_ZERO_ID_FIELD);
    block[116..124].copy_from_slice(&CANONICAL_ZERO_ID_FIELD);
    write_canonical_octal(size, &mut block[124..136])?;
    block[136..148].copy_from_slice(&CANONICAL_ZERO_MTIME_FIELD);
    block[156] = b'0';
    block[257..263].copy_from_slice(b"ustar\0");
    block[263..265].copy_from_slice(b"00");
    if !prefix.is_empty() {
        block[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    }
    let checksum = compute_checksum(&block);
    block[148..156].copy_from_slice(&format_checksum_field(checksum));
    Ok(block)
}

/// Verify that a parsed 512-byte ustar block obeys every strict `MNB-1` canonical field rule.
fn verify_canonical_header_bytes(
    block: &[u8; USTAR_HEADER_LEN],
    parsed: &Mnb1EntryHeader,
    limits: BundleLimits,
) -> Result<(), BundleError> {
    if parsed.path.len() > limits.max_path_bytes {
        return Err(BundleError::SizeLimit {
            dimension: "path_bytes",
        });
    }
    if parsed.typeflag != b'0' {
        return Err(BundleError::NonCanonicalHeader {
            detail: "typeflag must be regular file '0'",
        });
    }
    if parsed.mode != MNB1_REGULAR_FILE_MODE || block[100..108] != CANONICAL_MODE_FIELD {
        return Err(BundleError::NonCanonicalHeader {
            detail: "mode must be canonical 0644",
        });
    }
    if block[108..116] != CANONICAL_ZERO_ID_FIELD || block[116..124] != CANONICAL_ZERO_ID_FIELD {
        return Err(BundleError::NonCanonicalHeader {
            detail: "uid and gid must be canonical zero",
        });
    }
    if parsed.mtime != 0 || block[136..148] != CANONICAL_ZERO_MTIME_FIELD {
        return Err(BundleError::NonCanonicalHeader {
            detail: "mtime must be canonical zero",
        });
    }
    let mut expected_size_field = [0u8; 12];
    write_canonical_octal(parsed.size, &mut expected_size_field)?;
    if block[124..136] != expected_size_field {
        return Err(BundleError::NonCanonicalHeader {
            detail: "size field must be canonical zero-padded octal",
        });
    }
    let expected_checksum = format_checksum_field(compute_checksum(block));
    if block[148..156] != expected_checksum {
        return Err(BundleError::NonCanonicalHeader {
            detail: "checksum field must be canonical zero-padded octal",
        });
    }
    if block[157..257].iter().any(|&b| b != 0) {
        return Err(BundleError::NonCanonicalHeader {
            detail: "linkname must be empty",
        });
    }
    if block[265..345].iter().any(|&b| b != 0) {
        return Err(BundleError::NonCanonicalHeader {
            detail: "uname, gname, devmajor, and devminor must be empty",
        });
    }
    if block[500..512].iter().any(|&b| b != 0) {
        return Err(BundleError::NonCanonicalHeader {
            detail: "header trailing padding must be zero",
        });
    }
    let (expected_prefix, expected_name) = split_ustar_path(&parsed.path)?;
    let mut expected_name_field = [0u8; 100];
    expected_name_field[..expected_name.len()].copy_from_slice(expected_name.as_bytes());
    if block[..100] != expected_name_field {
        return Err(BundleError::NonCanonicalHeader {
            detail: "name split is not canonical",
        });
    }
    let mut expected_prefix_field = [0u8; 155];
    expected_prefix_field[..expected_prefix.len()].copy_from_slice(expected_prefix.as_bytes());
    if block[345..500] != expected_prefix_field {
        return Err(BundleError::NonCanonicalHeader {
            detail: "prefix split is not canonical",
        });
    }
    Ok(())
}

/// Write a deterministic uncompressed `MNB-1` POSIX ustar archive from `(path, content)` pairs.
///
/// Entries are canonically ordered in strict lexical UTF-8 byte order; duplicate paths,
/// ASCII case-fold collisions, file/directory prefix conflicts, invalid paths, and limit
/// violations fail closed.
///
/// # Errors
///
/// Returns [`BundleError`] if limits are exceeded, any path violates confinement or collision
/// rules, or header encoding fails.
pub fn write_mnb1_archive<'a, I>(entries: I, limits: BundleLimits) -> Result<Vec<u8>, BundleError>
where
    I: IntoIterator<Item = (&'a str, &'a [u8])>,
{
    let header_limits = limits.to_header_limits()?;
    let mut ordered: BTreeMap<&'a str, &'a [u8]> = BTreeMap::new();
    let mut path_set = Mnb1PathSet::with_limits(header_limits);
    let mut total_expanded: u64 = 0;

    for (path, content) in entries {
        if path.len() > limits.max_path_bytes {
            return Err(BundleError::SizeLimit {
                dimension: "path_bytes",
            });
        }
        let size = u64::try_from(content.len()).map_err(|_| BundleError::SizeLimit {
            dimension: "single_object_bytes",
        })?;
        if size > header_limits.max_entry_bytes {
            return Err(BundleError::SizeLimit {
                dimension: "single_object_bytes",
            });
        }
        total_expanded = total_expanded
            .checked_add(size)
            .filter(|&sum| sum <= limits.max_total_expanded_bytes)
            .ok_or(BundleError::SizeLimit {
                dimension: "total_expanded_bytes",
            })?;
        let header_meta = Mnb1EntryHeader {
            path: path.to_owned(),
            mode: MNB1_REGULAR_FILE_MODE,
            size,
            mtime: 0,
            typeflag: b'0',
        };
        path_set.admit(&header_meta)?;
        ordered.insert(path, content);
    }

    let mut out = Vec::new();
    for (idx, (path, content)) in ordered.iter().enumerate() {
        let size = u64::try_from(content.len()).map_err(|_| BundleError::SizeLimit {
            dimension: "single_object_bytes",
        })?;
        let header = encode_canonical_header(path, size)?;
        // Self-check every emitted header against the normative parser.
        let parsed = parse_ustar_header(&header, header_limits, idx)?;
        verify_canonical_header_bytes(&header, &parsed, limits)?;
        out.extend_from_slice(&header);
        out.extend_from_slice(content);
        let rem = content.len() % USTAR_HEADER_LEN;
        if rem != 0 {
            out.resize(out.len() + (USTAR_HEADER_LEN - rem), 0u8);
        }
    }

    out.resize(out.len() + EOF_BLOCK_COUNT * USTAR_HEADER_LEN, 0u8);
    Ok(out)
}

/// Parse and strictly validate an uncompressed `MNB-1` POSIX ustar archive, returning entries
/// whose payload slices borrow directly from `bytes` without duplicating payload buffers.
///
/// Enforces every `MNB-1` archive invariant fail-closed:
/// - Block alignment (`bytes.len() % 512 == 0`, at least two 512-byte zero EOF blocks).
/// - Strict canonical ustar headers (`mode == 0644`, `uid == gid == mtime == 0`, empty
///   owner/group/linkname/devices, canonical octal fields, canonical `prefix`/`name` split).
/// - Strict lexical UTF-8 entry order (`prev < curr`) and `Mnb1PathSet` collision rejection.
/// - Admission bounds (`max_archive_entries`, `max_total_expanded_bytes`, per-entry size,
///   `max_path_bytes`).
/// - Zero-only payload padding and exact two-block zero EOF trailer with zero trailing bytes.
///
/// # Errors
///
/// Returns [`BundleError`] on any archive framing, limit, ordering, path, or canonicality defect.
pub fn read_mnb1_archive_borrowed<'a>(
    bytes: &'a [u8],
    limits: BundleLimits,
) -> Result<Vec<BorrowedArchiveEntry<'a>>, BundleError> {
    let header_limits = limits.to_header_limits()?;
    if bytes.len() < MIN_ARCHIVE_LEN || !bytes.len().is_multiple_of(USTAR_HEADER_LEN) {
        return Err(BundleError::ArchiveFormat {
            detail: "archive must be 512-byte aligned with two EOF blocks",
        });
    }

    let mut path_set = Mnb1PathSet::with_limits(header_limits);
    let mut entries = Vec::new();
    let mut prev_path: Option<String> = None;
    let mut total_expanded: u64 = 0;
    let mut offset: usize = 0;
    let mut saw_eof = false;

    while offset < bytes.len() {
        let Some(header_slice) = bytes.get(offset..offset + USTAR_HEADER_LEN) else {
            return Err(BundleError::ArchiveFormat {
                detail: "truncated header block",
            });
        };
        let header: &[u8; USTAR_HEADER_LEN] =
            header_slice
                .try_into()
                .map_err(|_| BundleError::ArchiveFormat {
                    detail: "invalid header block size",
                })?;

        if header.iter().all(|&b| b == 0) {
            // Must be followed by exactly one more 512-byte zero block and EOF.
            let remaining = bytes.len() - offset;
            if remaining != EOF_BLOCK_COUNT * USTAR_HEADER_LEN {
                return Err(BundleError::ArchiveFormat {
                    detail: "EOF trailer must be exactly two 512-byte zero blocks",
                });
            }
            if bytes[offset + USTAR_HEADER_LEN..].iter().any(|&b| b != 0) {
                return Err(BundleError::ArchiveFormat {
                    detail: "non-zero byte inside second EOF block",
                });
            }
            saw_eof = true;
            break;
        }

        let parsed =
            parse_ustar_header(header, header_limits, entries.len()).map_err(|err| match err {
                munio_contracts::mnb1_header::Mnb1HeaderError::EntryCountExceeded => {
                    BundleError::SizeLimit {
                        dimension: "archive_entry_count",
                    }
                }
                munio_contracts::mnb1_header::Mnb1HeaderError::EntrySizeExceeded => {
                    BundleError::SizeLimit {
                        dimension: "single_object_bytes",
                    }
                }
                other => BundleError::Header(other),
            })?;
        verify_canonical_header_bytes(header, &parsed, limits)?;

        if let Some(prev) = &prev_path
            && prev.as_bytes() >= parsed.path.as_bytes()
        {
            return Err(BundleError::NonLexicalOrder);
        }
        path_set.admit(&parsed)?;

        total_expanded = total_expanded
            .checked_add(parsed.size)
            .filter(|&sum| sum <= limits.max_total_expanded_bytes)
            .ok_or(BundleError::SizeLimit {
                dimension: "total_expanded_bytes",
            })?;

        let payload_len = usize::try_from(parsed.size).map_err(|_| BundleError::SizeLimit {
            dimension: "single_object_bytes",
        })?;
        let payload_start = offset + USTAR_HEADER_LEN;
        let payload_end =
            payload_start
                .checked_add(payload_len)
                .ok_or(BundleError::ArchiveFormat {
                    detail: "payload offset overflow",
                })?;
        let rem = payload_len % USTAR_HEADER_LEN;
        let pad_len = if rem == 0 { 0 } else { USTAR_HEADER_LEN - rem };
        let next_offset = payload_end
            .checked_add(pad_len)
            .ok_or(BundleError::ArchiveFormat {
                detail: "padded offset overflow",
            })?;
        if next_offset > bytes.len() {
            return Err(BundleError::ArchiveFormat {
                detail: "truncated entry payload or padding",
            });
        }
        if bytes[payload_end..next_offset].iter().any(|&b| b != 0) {
            return Err(BundleError::ArchiveFormat {
                detail: "non-zero payload padding byte",
            });
        }

        prev_path = Some(parsed.path.clone());
        entries.push(BorrowedArchiveEntry {
            path: parsed.path,
            content: &bytes[payload_start..payload_end],
        });
        offset = next_offset;
    }

    if !saw_eof {
        return Err(BundleError::ArchiveFormat {
            detail: "missing two-block zero EOF trailer",
        });
    }
    Ok(entries)
}

/// Parse and strictly validate an uncompressed `MNB-1` POSIX ustar archive, returning owned
/// [`ArchiveEntry`] values.
///
/// Convenience wrapper around [`read_mnb1_archive_borrowed`] for callers that require owned
/// payloads; verification and import paths should prefer [`read_mnb1_archive_borrowed`] to avoid
/// duplicating archive payload buffers in memory.
///
/// # Errors
///
/// Returns [`BundleError`] on any archive framing, limit, ordering, path, or canonicality defect.
pub fn read_mnb1_archive(
    bytes: &[u8],
    limits: BundleLimits,
) -> Result<Vec<ArchiveEntry>, BundleError> {
    let borrowed = read_mnb1_archive_borrowed(bytes, limits)?;
    Ok(borrowed
        .into_iter()
        .map(|entry| ArchiveEntry {
            path: entry.path,
            content: entry.content.to_vec(),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use munio_contracts::mnb1_header::{Mnb1ArchivePathError, USTAR_HEADER_LEN, compute_checksum};

    use super::{
        ArchiveEntry, BorrowedArchiveEntry, MNB1_REGULAR_FILE_MODE, format_checksum_field,
        read_mnb1_archive, read_mnb1_archive_borrowed, write_mnb1_archive,
    };
    use crate::error::BundleError;
    use crate::limits::BundleLimits;

    fn rechecksum(block: &mut [u8; USTAR_HEADER_LEN]) {
        let sum = compute_checksum(block);
        block[148..156].copy_from_slice(&format_checksum_field(sum));
    }

    #[test]
    fn deterministic_write_and_read_round_trip() -> Result<(), BundleError> {
        let a = write_mnb1_archive(
            [
                ("trust/timestamp.json", b"{}".as_slice()),
                ("manifest.json", b"{\"a\":1}".as_slice()),
                ("objects/sha256/0123", b"payload-bytes".as_slice()),
            ],
            BundleLimits::DEFAULT,
        )?;
        let b = write_mnb1_archive(
            [
                ("objects/sha256/0123", b"payload-bytes".as_slice()),
                ("manifest.json", b"{\"a\":1}".as_slice()),
                ("trust/timestamp.json", b"{}".as_slice()),
            ],
            BundleLimits::DEFAULT,
        )?;
        assert_eq!(a, b);
        let parsed = read_mnb1_archive(&a, BundleLimits::DEFAULT)?;
        assert_eq!(
            parsed,
            vec![
                ArchiveEntry {
                    path: "manifest.json".to_owned(),
                    content: b"{\"a\":1}".to_vec(),
                },
                ArchiveEntry {
                    path: "objects/sha256/0123".to_owned(),
                    content: b"payload-bytes".to_vec(),
                },
                ArchiveEntry {
                    path: "trust/timestamp.json".to_owned(),
                    content: b"{}".to_vec(),
                },
            ]
        );
        // Borrowed reader returns payload slices pointing directly into the input archive buffer.
        let borrowed = read_mnb1_archive_borrowed(&a, BundleLimits::DEFAULT)?;
        let buf_range = a.as_ptr_range();
        assert_eq!(
            borrowed,
            vec![
                BorrowedArchiveEntry {
                    path: "manifest.json".to_owned(),
                    content: b"{\"a\":1}",
                },
                BorrowedArchiveEntry {
                    path: "objects/sha256/0123".to_owned(),
                    content: b"payload-bytes",
                },
                BorrowedArchiveEntry {
                    path: "trust/timestamp.json".to_owned(),
                    content: b"{}",
                },
            ]
        );
        for entry in &borrowed {
            assert!(buf_range.contains(&entry.content.as_ptr()));
        }
        // Empty payload (0 bytes) and exact 512-byte payload (0 padding) round-trip cleanly.
        let exact_block = vec![0xABu8; USTAR_HEADER_LEN];
        let edge = write_mnb1_archive(
            [("a.bin", b"".as_slice()), ("b.bin", exact_block.as_slice())],
            BundleLimits::DEFAULT,
        )?;
        let parsed_edge = read_mnb1_archive(&edge, BundleLimits::DEFAULT)?;
        assert_eq!(parsed_edge.len(), 2);
        assert!(parsed_edge[0].content.is_empty());
        assert_eq!(parsed_edge[1].content, exact_block);
        assert_eq!(MNB1_REGULAR_FILE_MODE, 0o644);
        Ok(())
    }

    #[test]
    fn long_path_splits_canonically_across_prefix_and_name() -> Result<(), BundleError> {
        let dir = "objects/".to_owned() + &"a".repeat(80);
        let leaf = "b".repeat(80) + ".bin";
        let long_path = format!("{dir}/{leaf}");
        assert!(long_path.len() > 100 && long_path.len() <= 240);
        let archive = write_mnb1_archive(
            [(long_path.as_str(), b"hi".as_slice())],
            BundleLimits::DEFAULT,
        )?;
        let parsed = read_mnb1_archive(&archive, BundleLimits::DEFAULT)?;
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].path, long_path);

        // Single component > 100 bytes cannot split across ustar prefix/name.
        let unsplittable = "x".repeat(105);
        assert!(matches!(
            write_mnb1_archive(
                [(unsplittable.as_str(), b"hi".as_slice())],
                BundleLimits::DEFAULT,
            ),
            Err(BundleError::InvalidEntryPath { .. })
        ));
        Ok(())
    }

    #[test]
    fn rejects_non_canonical_headers_ordering_padding_and_eof() -> Result<(), BundleError> {
        let valid = write_mnb1_archive(
            [
                ("a.txt", b"hello".as_slice()),
                ("b.txt", b"world".as_slice()),
            ],
            BundleLimits::DEFAULT,
        )?;

        // 1. Non-0644 mode (executable 0755).
        let mut bad_mode = valid.clone();
        bad_mode[100..108].copy_from_slice(b"0000755\0");
        let mut h: [u8; 512] = bad_mode[..512]
            .try_into()
            .map_err(|_| BundleError::ArchiveFormat { detail: "len" })?;
        rechecksum(&mut h);
        bad_mode[..512].copy_from_slice(&h);
        assert!(matches!(
            read_mnb1_archive(&bad_mode, BundleLimits::DEFAULT),
            Err(BundleError::NonCanonicalHeader { .. })
        ));

        // 1b. Non-canonical space-padded 0644 mode (parsed mode == 0644, raw field non-canonical).
        let mut space_mode = valid.clone();
        space_mode[100..108].copy_from_slice(b"   0644\0");
        let mut h: [u8; 512] = space_mode[..512]
            .try_into()
            .map_err(|_| BundleError::ArchiveFormat { detail: "len" })?;
        rechecksum(&mut h);
        space_mode[..512].copy_from_slice(&h);
        assert_eq!(
            read_mnb1_archive(&space_mode, BundleLimits::DEFAULT),
            Err(BundleError::NonCanonicalHeader {
                detail: "mode must be canonical 0644",
            })
        );

        // 2. Non-zero uid.
        let mut bad_uid = valid.clone();
        bad_uid[108..116].copy_from_slice(b"0000001\0");
        let mut h: [u8; 512] = bad_uid[..512]
            .try_into()
            .map_err(|_| BundleError::ArchiveFormat { detail: "len" })?;
        rechecksum(&mut h);
        bad_uid[..512].copy_from_slice(&h);
        assert!(matches!(
            read_mnb1_archive(&bad_uid, BundleLimits::DEFAULT),
            Err(BundleError::NonCanonicalHeader { .. })
        ));

        // 3. Non-zero mtime.
        let mut bad_mtime = valid.clone();
        bad_mtime[136..148].copy_from_slice(b"00000000001\0");
        let mut h: [u8; 512] = bad_mtime[..512]
            .try_into()
            .map_err(|_| BundleError::ArchiveFormat { detail: "len" })?;
        rechecksum(&mut h);
        bad_mtime[..512].copy_from_slice(&h);
        assert!(matches!(
            read_mnb1_archive(&bad_mtime, BundleLimits::DEFAULT),
            Err(BundleError::NonCanonicalHeader { .. })
        ));

        // 3b. Non-canonical space-padded 0 mtime (parsed mtime == 0, raw field non-canonical).
        let mut space_mtime = valid.clone();
        space_mtime[136..148].copy_from_slice(b"          0\0");
        let mut h: [u8; 512] = space_mtime[..512]
            .try_into()
            .map_err(|_| BundleError::ArchiveFormat { detail: "len" })?;
        rechecksum(&mut h);
        space_mtime[..512].copy_from_slice(&h);
        assert_eq!(
            read_mnb1_archive(&space_mtime, BundleLimits::DEFAULT),
            Err(BundleError::NonCanonicalHeader {
                detail: "mtime must be canonical zero",
            })
        );

        // 4. Non-canonical space-padded size field.
        let mut bad_size = valid.clone();
        bad_size[124..136].copy_from_slice(b"         05\0");
        let mut h: [u8; 512] = bad_size[..512]
            .try_into()
            .map_err(|_| BundleError::ArchiveFormat { detail: "len" })?;
        rechecksum(&mut h);
        bad_size[..512].copy_from_slice(&h);
        assert!(matches!(
            read_mnb1_archive(&bad_size, BundleLimits::DEFAULT),
            Err(BundleError::NonCanonicalHeader { .. })
        ));

        // 5. Non-canonical space-padded checksum field.
        let mut bad_chk = valid.clone();
        bad_chk[148] = b' ';
        assert!(matches!(
            read_mnb1_archive(&bad_chk, BundleLimits::DEFAULT),
            Err(BundleError::NonCanonicalHeader { .. }) | Err(BundleError::Header(_))
        ));

        // 6. Directory typeflag ('5') with size 0 rejected as non-canonical.
        let mut dir_entry = valid.clone();
        dir_entry[124..136].copy_from_slice(b"00000000000\0");
        dir_entry[156] = b'5';
        let mut h: [u8; 512] = dir_entry[..512]
            .try_into()
            .map_err(|_| BundleError::ArchiveFormat { detail: "len" })?;
        rechecksum(&mut h);
        dir_entry[..512].copy_from_slice(&h);
        assert!(matches!(
            read_mnb1_archive(&dir_entry, BundleLimits::DEFAULT),
            Err(BundleError::NonCanonicalHeader { .. })
        ));

        // 7. Non-empty uname, linkname, and trailing header bytes rejected.
        for (offset, byte) in [(157usize, b'x'), (265, b'r'), (505, 1u8)] {
            let mut mutated = valid.clone();
            mutated[offset] = byte;
            let mut h: [u8; 512] = mutated[..512]
                .try_into()
                .map_err(|_| BundleError::ArchiveFormat { detail: "len" })?;
            rechecksum(&mut h);
            mutated[..512].copy_from_slice(&h);
            assert!(matches!(
                read_mnb1_archive(&mutated, BundleLimits::DEFAULT),
                Err(BundleError::NonCanonicalHeader { .. })
            ));
        }

        // 8. Non-lexical entry order rejected (swap entry 0 and entry 1).
        let mut swapped = Vec::new();
        swapped.extend_from_slice(&valid[1024..2048]);
        swapped.extend_from_slice(&valid[0..1024]);
        swapped.extend_from_slice(&valid[2048..]);
        assert_eq!(
            read_mnb1_archive(&swapped, BundleLimits::DEFAULT),
            Err(BundleError::NonLexicalOrder)
        );

        // 9. Non-zero padding byte rejected.
        let mut bad_pad = valid.clone();
        bad_pad[512 + 5] = 0xFF;
        assert!(matches!(
            read_mnb1_archive(&bad_pad, BundleLimits::DEFAULT),
            Err(BundleError::ArchiveFormat { .. })
        ));

        // 10. Extra trailing zero block or non-zero byte in 2nd EOF block or missing EOF.
        let mut extra_eof = valid.clone();
        extra_eof.extend_from_slice(&[0u8; 512]);
        assert!(matches!(
            read_mnb1_archive(&extra_eof, BundleLimits::DEFAULT),
            Err(BundleError::ArchiveFormat { .. })
        ));

        let mut dirty_eof = valid.clone();
        let len = dirty_eof.len();
        dirty_eof[len - 1] = 1;
        assert!(matches!(
            read_mnb1_archive(&dirty_eof, BundleLimits::DEFAULT),
            Err(BundleError::ArchiveFormat { .. })
        ));

        let truncated = &valid[..valid.len() - 1024];
        assert_eq!(
            read_mnb1_archive(truncated, BundleLimits::DEFAULT),
            Err(BundleError::ArchiveFormat {
                detail: "missing two-block zero EOF trailer",
            })
        );

        let unaligned = &valid[..valid.len() - 1];
        assert_eq!(
            read_mnb1_archive(unaligned, BundleLimits::DEFAULT),
            Err(BundleError::ArchiveFormat {
                detail: "archive must be 512-byte aligned with two EOF blocks",
            })
        );

        // Empty archive (exact two-block zero EOF) succeeds; single zero block and empty slice fail.
        assert_eq!(super::MIN_ARCHIVE_LEN, 1024);
        assert_eq!(
            read_mnb1_archive(&[0u8; 1024], BundleLimits::DEFAULT)?,
            vec![]
        );
        assert_eq!(
            read_mnb1_archive(&[0u8; 512], BundleLimits::DEFAULT),
            Err(BundleError::ArchiveFormat {
                detail: "archive must be 512-byte aligned with two EOF blocks",
            })
        );
        assert_eq!(
            read_mnb1_archive(&[], BundleLimits::DEFAULT),
            Err(BundleError::ArchiveFormat {
                detail: "archive must be 512-byte aligned with two EOF blocks",
            })
        );
        Ok(())
    }

    #[test]
    fn enforces_path_collisions_and_size_limits() -> Result<(), BundleError> {
        // Case-fold collision on write rejected via Mnb1PathSet.
        assert_eq!(
            write_mnb1_archive(
                [
                    ("manifest.json", b"{}".as_slice()),
                    ("Manifest.json", b"{}".as_slice()),
                ],
                BundleLimits::DEFAULT,
            ),
            Err(BundleError::PathCollision(
                Mnb1ArchivePathError::CaseFoldCollision
            ))
        );

        // Total expanded bytes limit enforced on read and write.
        let tight = BundleLimits {
            max_manifest_objects: 2,
            max_total_expanded_bytes: 8,
            max_single_object_bytes: 8,
            max_manifest_bytes: 8,
            max_nesting_depth: 8,
            max_path_bytes: 32,
            max_detached_signatures: 1,
            max_signature_file_bytes: 8,
        };
        assert_eq!(
            write_mnb1_archive(
                [
                    ("a.txt", b"12345".as_slice()),
                    ("b.txt", b"6789".as_slice())
                ],
                tight,
            ),
            Err(BundleError::SizeLimit {
                dimension: "total_expanded_bytes",
            })
        );
        let valid = write_mnb1_archive(
            [
                ("a.txt", b"12345".as_slice()),
                ("b.txt", b"6789".as_slice()),
            ],
            BundleLimits::DEFAULT,
        )?;
        assert_eq!(
            read_mnb1_archive(&valid, tight),
            Err(BundleError::SizeLimit {
                dimension: "total_expanded_bytes",
            })
        );

        // Path length limit enforced on read and write (exact limit succeeds, +1 fails).
        let exact_path = "a".repeat(32);
        let valid_exact_path = write_mnb1_archive([(exact_path.as_str(), b"x".as_slice())], tight)?;
        assert_eq!(read_mnb1_archive(&valid_exact_path, tight)?.len(), 1);

        let long = "a".repeat(33);
        assert_eq!(
            write_mnb1_archive([(long.as_str(), b"x".as_slice())], tight),
            Err(BundleError::SizeLimit {
                dimension: "path_bytes",
            })
        );
        let valid_long =
            write_mnb1_archive([(long.as_str(), b"x".as_slice())], BundleLimits::DEFAULT)?;
        assert_eq!(
            read_mnb1_archive(&valid_long, tight),
            Err(BundleError::SizeLimit {
                dimension: "path_bytes",
            })
        );

        // Single object size limit enforced on write and read (exact limit succeeds, +1 fails).
        let exact_payload = [b'z'; 8];
        let valid_exact_payload = write_mnb1_archive([("a.txt", exact_payload.as_slice())], tight)?;
        assert_eq!(
            read_mnb1_archive(&valid_exact_payload, tight)?[0].content,
            exact_payload
        );

        let big_payload = [b'z'; 9];
        assert_eq!(
            write_mnb1_archive([("a.txt", big_payload.as_slice())], tight),
            Err(BundleError::SizeLimit {
                dimension: "single_object_bytes",
            })
        );
        let valid_big =
            write_mnb1_archive([("a.txt", big_payload.as_slice())], BundleLimits::DEFAULT)?;
        assert_eq!(
            read_mnb1_archive(&valid_big, tight),
            Err(BundleError::SizeLimit {
                dimension: "single_object_bytes",
            })
        );

        // Archive entry count limit enforced on read (tight allows 2 + 1 + 5 = 8 entries).
        let many_entries: Vec<(String, &[u8])> = (0..10)
            .map(|i| (format!("f{i:02}.txt"), b"x".as_slice()))
            .collect();
        let valid_many = write_mnb1_archive(
            many_entries.iter().map(|(k, v)| (k.as_str(), *v)),
            BundleLimits::DEFAULT,
        )?;
        assert_eq!(
            read_mnb1_archive(&valid_many, tight),
            Err(BundleError::SizeLimit {
                dimension: "archive_entry_count",
            })
        );

        // Non-ustar magic maps to BundleError::Header(InvalidMagic).
        let mut bad_magic = valid.clone();
        bad_magic[257..263].copy_from_slice(b"NOTAR\0");
        let mut h: [u8; 512] = bad_magic[..512]
            .try_into()
            .map_err(|_| BundleError::ArchiveFormat { detail: "len" })?;
        rechecksum(&mut h);
        bad_magic[..512].copy_from_slice(&h);
        assert!(matches!(
            read_mnb1_archive(&bad_magic, BundleLimits::DEFAULT),
            Err(BundleError::Header(
                munio_contracts::mnb1_header::Mnb1HeaderError::InvalidMagic
            ))
        ));

        // Non-canonical prefix/name split (putting a short path into prefix) rejected.
        let mut bad_split = valid.clone();
        bad_split[0..100].fill(0);
        bad_split[0..5].copy_from_slice(b"a.txt");
        bad_split[345..348].copy_from_slice(b"dir");
        let mut h2: [u8; 512] = bad_split[..512]
            .try_into()
            .map_err(|_| BundleError::ArchiveFormat { detail: "len" })?;
        rechecksum(&mut h2);
        bad_split[..512].copy_from_slice(&h2);
        assert!(matches!(
            read_mnb1_archive(&bad_split, BundleLimits::DEFAULT),
            Err(BundleError::NonCanonicalHeader { .. })
        ));

        // Truncated payload inside block-aligned archive rejected.
        let mut trunc_payload = valid.clone();
        trunc_payload[124..136].copy_from_slice(b"00000010000\0");
        let mut h3: [u8; 512] = trunc_payload[..512]
            .try_into()
            .map_err(|_| BundleError::ArchiveFormat { detail: "len" })?;
        rechecksum(&mut h3);
        trunc_payload[..512].copy_from_slice(&h3);
        assert!(matches!(
            read_mnb1_archive(&trunc_payload, BundleLimits::DEFAULT),
            Err(BundleError::ArchiveFormat { .. })
        ));

        // Octal helper accepts narrowest 2-byte buffer, max octal size, and rejects overflow/1-byte.
        let mut narrow = [0u8; 2];
        super::write_canonical_octal(3, &mut narrow)?;
        assert_eq!(&narrow, b"3\0");
        let max_hdr = super::encode_canonical_header("a.txt", super::MAX_USTAR_OCTAL_SIZE)?;
        assert_eq!(&max_hdr[124..136], b"77777777777\0");

        let mut buf = [0u8; 12];
        assert!(matches!(
            super::write_canonical_octal(super::MAX_USTAR_OCTAL_SIZE + 1, &mut buf),
            Err(BundleError::SizeLimit {
                dimension: "ustar_octal_size"
            })
        ));
        let mut empty = [0u8; 1];
        assert!(matches!(
            super::write_canonical_octal(1, &mut empty),
            Err(BundleError::ArchiveFormat { .. })
        ));
        assert!(matches!(
            super::encode_canonical_header("a.txt", super::MAX_USTAR_OCTAL_SIZE + 1),
            Err(BundleError::SizeLimit {
                dimension: "ustar_octal_size"
            })
        ));

        // Exact split_ustar_path boundary checks (prefix_len 0 / 155 / 156, name_len 0 / 100 / 101).
        let exact_prefix = format!("{}/a.txt", "p".repeat(155));
        assert_eq!(
            super::split_ustar_path(&exact_prefix)?,
            ("p".repeat(155).as_str(), "a.txt")
        );
        let over_prefix = format!("{}/a.txt", "p".repeat(156));
        assert!(matches!(
            super::split_ustar_path(&over_prefix),
            Err(BundleError::InvalidEntryPath { .. })
        ));
        let exact_name = format!("dir01/{}", "n".repeat(100));
        assert_eq!(
            super::split_ustar_path(&exact_name)?,
            ("dir01", "n".repeat(100).as_str())
        );
        let over_name = format!("dir01/{}", "n".repeat(101));
        assert!(matches!(
            super::split_ustar_path(&over_name),
            Err(BundleError::InvalidEntryPath { .. })
        ));
        let leading_slash = format!("/{}", "a".repeat(100));
        assert!(matches!(
            super::split_ustar_path(&leading_slash),
            Err(BundleError::InvalidEntryPath { .. })
        ));
        let trailing_slash = format!("{}/", "p".repeat(101));
        assert!(matches!(
            super::split_ustar_path(&trailing_slash),
            Err(BundleError::InvalidEntryPath { .. })
        ));

        // Max-length 95-byte key_id signature path encodes and round-trips through POSIX ustar.
        let max_sig_path = format!(
            "signatures/timestamp/{}.json",
            "k".repeat(crate::manifest::MAX_KEY_ID_LEN)
        );
        let max_sig_archive = write_mnb1_archive(
            [(max_sig_path.as_str(), b"{}".as_slice())],
            BundleLimits::DEFAULT,
        )?;
        let parsed_max = read_mnb1_archive(&max_sig_archive, BundleLimits::DEFAULT)?;
        assert_eq!(parsed_max.len(), 1);
        assert_eq!(parsed_max[0].path, max_sig_path);
        Ok(())
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_write_canonical_octal_exact_range_and_format() {
        let value: u64 = kani::any();
        let mut buf = [0xFFu8; 12];
        let res = write_canonical_octal(value, &mut buf);
        assert_eq!(res.is_ok(), value <= MAX_USTAR_OCTAL_SIZE);
        if res.is_ok() {
            assert_eq!(buf[11], 0);
            let mut decoded: u64 = 0;
            let mut idx = 0usize;
            while idx < 11 {
                let b = buf[idx];
                assert!(b >= b'0' && b <= b'7');
                decoded = (decoded << 3) | u64::from(b - b'0');
                idx += 1;
            }
            assert_eq!(decoded, value);
        }
        kani::cover!(res.is_ok());
        kani::cover!(res.is_err());
    }

    #[kani::proof]
    fn kani_format_checksum_field_canonical_octal() {
        let checksum: u32 = kani::any();
        kani::assume(checksum <= 512 * 255);
        let field = format_checksum_field(checksum);
        assert_eq!(field[6], 0);
        assert_eq!(field[7], b' ');
        let mut decoded: u32 = 0;
        let mut idx = 0usize;
        while idx < 6 {
            let b = field[idx];
            assert!(b >= b'0' && b <= b'7');
            decoded = (decoded << 3) | u32::from(b - b'0');
            idx += 1;
        }
        assert_eq!(decoded, checksum);
        kani::cover!(checksum == 0);
        kani::cover!(checksum == 512 * 255);
    }
}

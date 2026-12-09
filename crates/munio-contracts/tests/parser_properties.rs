//! Bounded generative property tests for MCJ-1 canonical JSON and MNB-1 ustar header/path parsers.
//!
//! These targets use a dependency-free deterministic PRNG (`SplitMix64`) whose iteration budget
//! and seed can be widened via `MUNIO_FUZZ_ITERATIONS` and `MUNIO_FUZZ_SEED` for scheduled runs
//! while staying fast and reproducible during regular pull-request test execution.

use std::collections::BTreeMap;

use munio_contracts::mcj1::{
    self, JsonValue, MCJ1_MAX_DEPTH, MCJ1_MAX_NODES, MCJ1_MAX_SAFE_INT, MCJ1_MAX_STRING_BYTES,
    MCJ1_MIN_SAFE_INT,
};
use munio_contracts::mnb1_header::{
    self, MAX_USTAR_PATH_LEN, Mnb1ArchivePathError, Mnb1EntryHeader, Mnb1Limits, Mnb1PathSet,
    USTAR_HEADER_LEN,
};

const DEFAULT_ITERATIONS: usize = 256;
const DEFAULT_SEED: u64 = 0x4d55_4e49_4f50_524f;

struct DeterministicRng {
    state: u64,
}

impl DeterministicRng {
    fn from_env(domain_salt: u64) -> Self {
        let base_seed = std::env::var("MUNIO_FUZZ_SEED")
            .ok()
            .and_then(|raw| {
                raw.strip_prefix("0x").map_or_else(
                    || raw.parse::<u64>().ok(),
                    |hex| u64::from_str_radix(hex, 16).ok(),
                )
            })
            .unwrap_or(DEFAULT_SEED);
        Self {
            state: base_seed ^ domain_salt,
        }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, upper_exclusive: usize) -> usize {
        if upper_exclusive <= 1 {
            return 0;
        }
        let bound = u64::try_from(upper_exclusive).unwrap_or(u64::MAX);
        usize::try_from(self.next_u64() % bound).unwrap_or(0)
    }

    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    fn next_u8(&mut self) -> u8 {
        u8::try_from(self.next_u64() & 0xff).unwrap_or(0)
    }
}

fn iterations_from_env() -> usize {
    std::env::var("MUNIO_FUZZ_ITERATIONS")
        .ok()
        .and_then(|raw| raw.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_ITERATIONS)
}

fn gen_unicode_string(rng: &mut DeterministicRng, max_chars: usize) -> String {
    const INTERESTING_CHARS: &[char] = &[
        'a',
        'Z',
        '0',
        '"',
        '\\',
        '/',
        '\n',
        '\r',
        '\t',
        '\u{0000}',
        '\u{0008}',
        '\u{000c}',
        '\u{001f}',
        ' ',
        '~',
        '\u{00e9}',
        '\u{03bb}',
        '\u{2028}',
        '\u{2029}',
        '\u{d7ff}',
        '\u{e000}',
        '\u{fffe}',
        '\u{ffff}',
        '\u{10000}',
        '\u{1f680}',
        '\u{10ffff}',
    ];
    let len = rng.next_usize(max_chars.saturating_add(1));
    let mut out = String::with_capacity(len);
    for _ in 0..len {
        let ch = if rng.next_usize(3) == 0 {
            INTERESTING_CHARS[rng.next_usize(INTERESTING_CHARS.len())]
        } else {
            let code = 0x20 + u32::try_from(rng.next_usize(95)).unwrap_or(0);
            char::from_u32(code).unwrap_or('x')
        };
        out.push(ch);
    }
    out
}

fn gen_safe_int(rng: &mut DeterministicRng) -> i64 {
    match rng.next_usize(8) {
        0 => 0,
        1 => 1,
        2 => -1,
        3 => MCJ1_MAX_SAFE_INT,
        4 => MCJ1_MIN_SAFE_INT,
        5 => MCJ1_MAX_SAFE_INT - 1,
        6 => MCJ1_MIN_SAFE_INT + 1,
        _ => {
            let raw = rng.next_u64() & ((1_u64 << 53) - 1);
            let magnitude = i64::try_from(raw).unwrap_or(0);
            if rng.next_bool() {
                -magnitude
            } else {
                magnitude
            }
        }
    }
}

fn gen_json_value(rng: &mut DeterministicRng, depth: usize, budget: &mut usize) -> JsonValue {
    if *budget == 0 || depth >= 6 {
        return match rng.next_usize(4) {
            0 => JsonValue::Null,
            1 => JsonValue::Bool(rng.next_bool()),
            2 => JsonValue::Int(gen_safe_int(rng)),
            _ => JsonValue::String(gen_unicode_string(rng, 24)),
        };
    }
    *budget -= 1;
    match rng.next_usize(6) {
        0 => JsonValue::Null,
        1 => JsonValue::Bool(rng.next_bool()),
        2 => JsonValue::Int(gen_safe_int(rng)),
        3 => JsonValue::String(gen_unicode_string(rng, 48)),
        4 => {
            let count = rng.next_usize(6);
            let mut items = Vec::with_capacity(count);
            for _ in 0..count {
                if *budget == 0 {
                    break;
                }
                items.push(gen_json_value(rng, depth + 1, budget));
            }
            JsonValue::Array(items)
        }
        _ => {
            let count = rng.next_usize(6);
            let mut map = BTreeMap::new();
            for _ in 0..count {
                if *budget == 0 {
                    break;
                }
                let key = gen_unicode_string(rng, 16);
                let val = gen_json_value(rng, depth + 1, budget);
                map.insert(key, val);
            }
            JsonValue::Object(map)
        }
    }
}

fn gen_adversarial_json_text(rng: &mut DeterministicRng) -> String {
    const FRAGMENTS: &[&str] = &[
        "{",
        "}",
        "[",
        "]",
        ":",
        ",",
        "\"",
        "null",
        "true",
        "false",
        "-0",
        "0",
        "-1",
        "9007199254740991",
        "-9007199254740991",
        "9007199254740992",
        "-9007199254740992",
        "1.5",
        "1e2",
        "01",
        "\\\"",
        "\\\\",
        "\\n",
        "\\u0000",
        "\\u001f",
        "\\uD800",
        "\\uD83D\\uDE80",
        "\\uD83D\\u0041",
        "\\uDC00",
        "\\uFFFF",
        "\\x",
        " ",
        "\n",
        "\t",
        "\r",
        "a",
        "\u{e000}",
        "\u{1f680}",
    ];
    let len = rng.next_usize(180);
    let mut out = String::with_capacity(len * 4);
    for _ in 0..len {
        if rng.next_usize(5) == 0 {
            let byte = rng.next_u8();
            if byte.is_ascii() {
                out.push(char::from(byte));
            }
        } else {
            out.push_str(FRAGMENTS[rng.next_usize(FRAGMENTS.len())]);
        }
    }
    out
}

fn check_mcj1_roundtrip_and_idempotence(value: &JsonValue, context: &str) -> Result<(), String> {
    let canonical_first = value
        .to_canonical_string()
        .map_err(|err| format!("{context}: canonicalization of valid value failed: {err}"))?;
    let reparsed = mcj1::parse(&canonical_first).map_err(|err| {
        format!("{context}: reparsing canonical MCJ-1 failed: {err}; canonical={canonical_first:?}")
    })?;
    assert_eq!(
        &reparsed, value,
        "{context}: round-tripped JsonValue drifted"
    );
    let canonical_second = reparsed
        .to_canonical_string()
        .map_err(|err| format!("{context}: second canonicalization failed: {err}"))?;
    assert_eq!(
        canonical_first, canonical_second,
        "{context}: MCJ-1 canonicalization must be strictly idempotent"
    );
    Ok(())
}

#[test]
fn mcj1_generated_values_roundtrip_and_are_idempotent() -> Result<(), String> {
    let iterations = iterations_from_env();
    let mut rng = DeterministicRng::from_env(0x01);

    for iter in 0..iterations {
        let mut budget = 64;
        let value = gen_json_value(&mut rng, 0, &mut budget);
        check_mcj1_roundtrip_and_idempotence(&value, &format!("gen_value iter={iter}"))?;
    }

    // Long object with UTF-16 ordering edge keys spanning BMP and non-BMP planes.
    let mut utf16_edge = BTreeMap::new();
    utf16_edge.insert("\u{e000}".to_owned(), JsonValue::Int(1));
    utf16_edge.insert("\u{10000}".to_owned(), JsonValue::Int(2));
    utf16_edge.insert("\u{d7ff}".to_owned(), JsonValue::Int(3));
    utf16_edge.insert("\u{ffff}".to_owned(), JsonValue::Int(4));
    utf16_edge.insert("a".repeat(4_096), JsonValue::String("z".repeat(4_096)));
    let value = JsonValue::Object(utf16_edge);
    let canonical = value
        .to_canonical_string()
        .map_err(|err| format!("UTF-16 edge object canonicalization failed: {err}"))?;
    let pos_d7ff = canonical.find('\u{d7ff}');
    let pos_10000 = canonical.find('\u{10000}');
    let pos_e000 = canonical.find('\u{e000}');
    let pos_ffff = canonical.find('\u{ffff}');
    assert!(
        pos_d7ff < pos_10000 && pos_10000 < pos_e000 && pos_e000 < pos_ffff,
        "RFC 8785 UTF-16 code-unit key order violated: {canonical:?}"
    );
    check_mcj1_roundtrip_and_idempotence(&value, "utf16_edge")?;
    Ok(())
}

#[test]
fn mcj1_arbitrary_and_mutated_inputs_never_panic_and_satisfy_idempotence() -> Result<(), String> {
    let iterations = iterations_from_env();
    let mut rng = DeterministicRng::from_env(0x02);

    for iter in 0..iterations {
        let text = if iter % 3 == 0 {
            let mut budget = 32;
            let value = gen_json_value(&mut rng, 0, &mut budget);
            let mut base = value.to_canonical_string().unwrap_or_default();
            if !base.is_empty() {
                let mut bytes = base.into_bytes();
                let mutations = 1 + rng.next_usize(4);
                for _ in 0..mutations {
                    let pos = rng.next_usize(bytes.len());
                    bytes[pos] = rng.next_u8();
                }
                base = String::from_utf8_lossy(&bytes).into_owned();
            }
            base
        } else {
            gen_adversarial_json_text(&mut rng)
        };

        if let Ok(parsed) = mcj1::parse(&text) {
            check_mcj1_roundtrip_and_idempotence(&parsed, &format!("arbitrary iter={iter}"))?;
        }
    }

    // Long deeply nested and near-budget inputs must fail closed cleanly without panicking.
    let deep_open = "[".repeat(MCJ1_MAX_DEPTH + 4);
    let deep_close = "]".repeat(MCJ1_MAX_DEPTH + 4);
    let deep_input = format!("{deep_open}0{deep_close}");
    assert!(mcj1::parse(&deep_input).is_err());

    let mut over_nodes = String::with_capacity(MCJ1_MAX_NODES * 2 + 16);
    over_nodes.push('[');
    for i in 0..=MCJ1_MAX_NODES {
        if i > 0 {
            over_nodes.push(',');
        }
        over_nodes.push('0');
    }
    over_nodes.push(']');
    assert!(mcj1::parse(&over_nodes).is_err());

    let over_str = format!("\"{}\"", "a".repeat(MCJ1_MAX_STRING_BYTES + 1));
    assert!(mcj1::parse(&over_str).is_err());
    Ok(())
}

fn write_octal_field(dst: &mut [u8], value: u64) {
    let width = dst.len().saturating_sub(1);
    let formatted = format!("{value:0width$o}");
    let bytes = formatted.as_bytes();
    dst.fill(0);
    let copy_len = bytes.len().min(width);
    dst[..copy_len].copy_from_slice(&bytes[bytes.len() - copy_len..]);
}

fn write_ustar_checksum(header: &mut [u8; USTAR_HEADER_LEN]) {
    let checksum = mnb1_header::compute_checksum(header);
    let formatted = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(formatted.as_bytes());
}

fn gen_path_segment(rng: &mut DeterministicRng, max_len: usize) -> String {
    const SPECIALS: &[&str] = &[
        "",
        ".",
        "..",
        "CON",
        "con",
        "PRN.txt",
        "AUX.tar.gz",
        "NUL",
        "COM1",
        "LPT9.bin",
        "PROGRA~1",
        "file~12",
        "trail.",
        "trail ",
        "a:b",
        "a\\b",
        "bad*name",
        "bad?name",
        "bad<name>",
        "bad|name",
        "UpperCase",
        "uppercase",
    ];
    if rng.next_usize(5) == 0 {
        return SPECIALS[rng.next_usize(SPECIALS.len())].to_owned();
    }
    let len = 1 + rng.next_usize(max_len.max(1));
    let mut seg = String::with_capacity(len);
    for _ in 0..len {
        let alphabet = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-";
        let idx = rng.next_usize(alphabet.len());
        seg.push(char::from(alphabet[idx]));
    }
    seg
}

fn gen_full_range_path(rng: &mut DeterministicRng, target_max_len: usize) -> String {
    let seg_count = 1 + rng.next_usize(8);
    let mut path = String::new();
    for i in 0..seg_count {
        if i > 0 {
            path.push('/');
        }
        let remaining = target_max_len.saturating_sub(path.len());
        if remaining == 0 {
            break;
        }
        let seg = gen_path_segment(rng, remaining.min(48));
        if path.len() + seg.len() > target_max_len {
            path.push_str(&seg[..remaining]);
            break;
        }
        path.push_str(&seg);
    }
    path
}

fn build_ustar_header(
    prefix: &[u8],
    name: &[u8],
    mode: u64,
    size: u64,
    mtime: u64,
    typeflag: u8,
) -> [u8; USTAR_HEADER_LEN] {
    let mut header = [0_u8; USTAR_HEADER_LEN];
    let name_len = name.len().min(100);
    header[..name_len].copy_from_slice(&name[..name_len]);
    write_octal_field(&mut header[100..108], mode);
    write_octal_field(&mut header[124..136], size);
    write_octal_field(&mut header[136..148], mtime);
    header[156] = typeflag;
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let prefix_len = prefix.len().min(155);
    header[345..345 + prefix_len].copy_from_slice(&prefix[..prefix_len]);
    write_ustar_checksum(&mut header);
    header
}

fn assert_mnb1_entry_postconditions(entry: &Mnb1EntryHeader, limits: Mnb1Limits) {
    assert!(!entry.path.is_empty());
    assert!(entry.path.len() <= MAX_USTAR_PATH_LEN);
    assert!(entry.mode <= 0o777);
    assert!(entry.size <= limits.max_entry_bytes);
    assert!(matches!(entry.typeflag, b'0' | 0 | b'5'));
    if entry.typeflag == b'5' {
        assert_eq!(entry.size, 0);
    }
    assert!(entry.path.bytes().all(|b| (0x20..=0x7e).contains(&b)));
    assert!(!entry.path.starts_with('/'));
    assert!(!entry.path.ends_with('/'));
    assert!(!entry.path.contains('\\'));
    assert!(!entry.path.contains(':'));
    for seg in entry.path.split('/') {
        assert!(!seg.is_empty());
        assert_ne!(seg, ".");
        assert_ne!(seg, "..");
        assert!(!seg.ends_with('.'));
        assert!(!seg.ends_with(' '));
    }
}

#[test]
fn mnb1_header_full_range_and_arbitrary_blocks_never_panic() {
    let iterations = iterations_from_env();
    let mut rng = DeterministicRng::from_env(0x03);
    let limits = Mnb1Limits {
        max_entry_bytes: 1_048_576,
        max_entries: 4_096,
    };

    for iter in 0..iterations {
        let mut block = if iter % 4 == 0 {
            let mut raw = [0_u8; USTAR_HEADER_LEN];
            for byte in &mut raw {
                *byte = rng.next_u8();
            }
            if rng.next_bool() {
                raw[257..263].copy_from_slice(b"ustar\0");
                raw[263..265].copy_from_slice(b"00");
                write_ustar_checksum(&mut raw);
            }
            raw
        } else {
            let prefix = if rng.next_bool() {
                gen_full_range_path(&mut rng, 155)
            } else {
                String::new()
            };
            let name = gen_full_range_path(&mut rng, 100);
            let mode = match rng.next_usize(4) {
                0 => 0o644,
                1 => 0o755,
                2 => 0o4755,
                _ => u64::from(rng.next_u8()) << 4,
            };
            let typeflag = match rng.next_usize(5) {
                0 => b'0',
                1 => 0,
                2 => b'5',
                3 => b'2',
                _ => rng.next_u8(),
            };
            let size = if typeflag == b'5' && rng.next_bool() {
                0
            } else if rng.next_usize(6) == 0 {
                limits.max_entry_bytes + 1
            } else {
                rng.next_u64() % 4_096
            };
            let mut hdr = build_ustar_header(
                prefix.as_bytes(),
                name.as_bytes(),
                mode,
                size,
                1_700_000_000,
                typeflag,
            );
            if rng.next_usize(7) == 0 {
                let pos = rng.next_usize(USTAR_HEADER_LEN);
                hdr[pos] ^= 0xff;
            }
            hdr
        };

        let entry_idx = if rng.next_usize(16) == 0 {
            limits.max_entries
        } else {
            rng.next_usize(limits.max_entries)
        };
        if let Ok(entry) = mnb1_header::parse(&block, limits, entry_idx) {
            assert_mnb1_entry_postconditions(&entry, limits);
            // Re-admitting the parsed entry into a fresh path set must always succeed.
            let mut set = Mnb1PathSet::with_limits(limits);
            assert!(
                set.admit(&entry).is_ok(),
                "parsed entry must be admitted by Mnb1PathSet: {entry:?}"
            );
        }

        // Exact 255-byte boundary check (155-byte prefix + '/' + 99-byte name) on first iteration.
        if iter == 0 {
            let max_prefix = format!("{}/{}/{}", "p".repeat(50), "q".repeat(50), "r".repeat(53));
            assert_eq!(max_prefix.len(), 155);
            let max_name = format!("{}/{}", "a".repeat(49), "b".repeat(49));
            assert_eq!(max_name.len(), 99);
            block = build_ustar_header(
                max_prefix.as_bytes(),
                max_name.as_bytes(),
                0o644,
                128,
                1_700_000_000,
                b'0',
            );
            let parsed = mnb1_header::parse(&block, limits, 0);
            assert!(parsed.is_ok(), "255-byte combined path must be admitted");
            if let Ok(entry) = parsed {
                assert_eq!(entry.path.len(), MAX_USTAR_PATH_LEN);
                assert_mnb1_entry_postconditions(&entry, limits);
            }

            // 256-byte combined path (155-byte prefix + '/' + 100-byte name) must fail closed.
            let over_name = format!("{}/{}", "a".repeat(50), "b".repeat(49));
            assert_eq!(over_name.len(), 100);
            let over_block = build_ustar_header(
                max_prefix.as_bytes(),
                over_name.as_bytes(),
                0o644,
                128,
                1_700_000_000,
                b'0',
            );
            assert!(mnb1_header::parse(&over_block, limits, 0).is_err());
        }
    }
}

#[test]
fn mnb1_path_set_enforces_full_range_uniqueness_and_prefix_invariants() {
    let iterations = iterations_from_env();
    let mut rng = DeterministicRng::from_env(0x04);

    for _ in 0..iterations {
        let mut set = Mnb1PathSet::with_budgets(64, 256, 8_192);
        let mut admitted: Vec<Mnb1EntryHeader> = Vec::new();
        let batch = 2 + rng.next_usize(12);

        for _ in 0..batch {
            let max_len = 1 + rng.next_usize(MAX_USTAR_PATH_LEN + 8);
            let path = gen_full_range_path(&mut rng, max_len);
            let typeflag = match rng.next_usize(3) {
                0 => b'0',
                1 => b'5',
                _ => 0,
            };
            let entry = Mnb1EntryHeader {
                path,
                mode: 0o644,
                size: 0,
                mtime: 0,
                typeflag,
            };
            let result = set.admit(&entry);
            assert!(set.len() <= set.max_entries());
            assert!(set.retained_nodes() <= set.max_nodes());
            assert!(set.retained_bytes() <= set.max_path_bytes());
            if result.is_ok() {
                admitted.push(entry);
            }
        }

        // Every admitted entry must reject exact duplicate and flipped-ASCII-case variants.
        for entry in &admitted {
            let dup = set.admit(entry);
            assert!(
                matches!(
                    dup,
                    Err(Mnb1ArchivePathError::DuplicatePath
                        | Mnb1ArchivePathError::EntryCountExceeded)
                ),
                "re-admitting {entry:?} returned unexpected {dup:?}"
            );

            let flipped_path: String = entry
                .path
                .chars()
                .map(|c| {
                    if c.is_ascii_lowercase() {
                        c.to_ascii_uppercase()
                    } else if c.is_ascii_uppercase() {
                        c.to_ascii_lowercase()
                    } else {
                        c
                    }
                })
                .collect();
            if flipped_path != entry.path {
                let flipped = Mnb1EntryHeader {
                    path: flipped_path,
                    mode: entry.mode,
                    size: entry.size,
                    mtime: entry.mtime,
                    typeflag: entry.typeflag,
                };
                let res = set.admit(&flipped);
                assert!(
                    res.is_err(),
                    "case-folded sibling of {:?} must be rejected",
                    entry.path
                );
            }
        }
    }
}

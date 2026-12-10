//! Unicode normalization, confusable folding, and internal endpoint detection.

use super::markup::{
    decode_obfuscated_encodings_checked, strip_html_markup, strip_markdown_formatting,
};

pub(super) fn is_hostname_right_boundary(tail: &str) -> bool {
    let mut chars = tail.chars();
    match chars.next() {
        None => true,
        Some('.') => chars.next().is_none_or(|c| !is_word_char(c) && c != '-'),
        Some(c) => !is_word_char(c) && c != '-',
    }
}

pub(super) fn contains_domain_suffix(norm: &str, domain: &str) -> bool {
    if domain.is_empty() {
        return false;
    }
    let mut search_from = 0;
    for _ in 0..norm.len() {
        let Some(rel) = norm[search_from..].find(domain) else {
            break;
        };
        let start = search_from + rel;
        let end = start + domain.len();
        let before_ok = norm[..start]
            .chars()
            .next_back()
            .is_none_or(|c| c == '.' || !is_word_char(c));
        let after_ok = is_hostname_right_boundary(&norm[end..]);
        if before_ok && after_ok {
            return true;
        }
        search_from = start + 1;
    }
    false
}

pub(super) fn contains_reserved_internal_hostname(norm: &str) -> bool {
    const RESERVED_SUFFIXES: [(&str, usize); 2] = [(".internal", 2), (".cluster.local", 1)];
    for (suffix, min_labels) in RESERVED_SUFFIXES {
        for (dot_pos, _) in norm.match_indices(suffix) {
            let end = dot_pos + suffix.len();
            let after = &norm[end..];
            if is_hostname_right_boundary(after) {
                let mut host_start = dot_pos;
                for (idx, ch) in norm[..dot_pos].char_indices().rev() {
                    if ch.is_alphanumeric() || ch == '-' || ch == '.' {
                        host_start = idx;
                    } else {
                        break;
                    }
                }
                let host_prefix = &norm[host_start..dot_pos];
                let labels: Vec<&str> = host_prefix
                    .split('.')
                    .filter(|label| !label.is_empty())
                    .collect();
                if !labels.is_empty() {
                    let before = &norm[..host_start];
                    let preceded_by_scheme = before.ends_with("://");
                    let preceded_by_scheme_rel = before.strip_suffix("//").is_some_and(|head| {
                        head.chars().next_back().is_none_or(|c| !is_word_char(c))
                    });
                    let preceded_by_userinfo = before.strip_suffix('@').is_some_and(|head| {
                        head.chars().next_back().is_some_and(|c| !c.is_whitespace())
                    });
                    let followed_by_port = after.strip_prefix(':').is_some_and(|rest| {
                        rest.bytes().next().is_some_and(|b| b.is_ascii_digit())
                    });
                    if labels.len() >= min_labels
                        || preceded_by_scheme
                        || preceded_by_scheme_rel
                        || preceded_by_userinfo
                        || followed_by_port
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Reject any internal private-network endpoint in repository files (case-insensitive).
///
/// Matches ICANN-reserved `.internal` multi-label hostnames and authority/URL hosts generically
/// without embedding any private zone literal in public source. Additional private domain
/// suffixes may be supplied out-of-band via `forbidden_domain = ...` in `--extra-rules-file`.
pub(crate) fn validate_no_internal_endpoints(content: &str) -> Result<(), String> {
    let decoded = decode_obfuscated_encodings_checked(content)?;
    let norm = normalize_decoded_for_hygiene(&decoded);
    if contains_reserved_internal_hostname(&norm) {
        return Err("forbidden-internal-endpoint".to_owned());
    }
    let (stripped, html_changed) = strip_html_markup(&decoded)?;
    let md_source = if html_changed {
        let stripped_norm = normalize_for_hygiene_checked(&stripped)?;
        if contains_reserved_internal_hostname(&stripped_norm) {
            return Err("forbidden-internal-endpoint".to_owned());
        }
        stripped.as_str()
    } else {
        decoded.as_str()
    };
    let (md_stripped, md_changed) = strip_markdown_formatting(md_source);
    if md_changed {
        let md_norm = normalize_for_hygiene_checked(&md_stripped)?;
        if contains_reserved_internal_hostname(&md_norm) {
            return Err("forbidden-internal-endpoint".to_owned());
        }
    }
    Ok(())
}

pub(super) fn fold_confusable_latin(ch: char) -> char {
    match ch {
        // Cyrillic lowercase homoglyphs
        '\u{0430}' => 'a',
        '\u{0432}' => 'b',
        '\u{0441}' | '\u{04AB}' => 'c',
        '\u{0435}' | '\u{0451}' | '\u{0454}' | '\u{04BD}' | '\u{04BF}' => 'e',
        '\u{043D}' | '\u{04BB}' => 'h',
        '\u{0456}' | '\u{0457}' => 'i',
        '\u{0458}' => 'j',
        '\u{043A}' => 'k',
        '\u{04C0}' | '\u{04CF}' => 'l',
        '\u{043C}' => 'm',
        '\u{043E}' => 'o',
        '\u{0440}' => 'p',
        '\u{051B}' => 'q',
        '\u{0455}' => 's',
        '\u{0442}' => 't',
        '\u{051D}' => 'w',
        '\u{0445}' => 'x',
        '\u{0443}' | '\u{04AF}' => 'y',
        // Greek lowercase homoglyphs (including lunate sigma U+03F2 / U+03F9)
        '\u{03B1}' => 'a',
        '\u{03B2}' => 'b',
        '\u{03F2}' | '\u{03F9}' => 'c',
        '\u{03B5}' => 'e',
        '\u{03B6}' => 'z',
        '\u{03B7}' => 'h',
        '\u{03B9}' => 'i',
        '\u{03BA}' => 'k',
        '\u{03BC}' => 'm',
        '\u{03BD}' => 'n',
        '\u{03BF}' => 'o',
        '\u{03C1}' => 'p',
        '\u{03C4}' => 't',
        '\u{03C5}' => 'y',
        '\u{03C7}' => 'x',
        // Latin IPA, small-capital, modifier letters, Cherokee Supplement, and Armenian confusables
        '\u{0251}' | '\u{1D00}' | '\u{1D2C}' | '\u{1D43}' | '\u{AB7A}' => 'a',
        '\u{0299}' | '\u{13FC}' | '\u{1D2E}' | '\u{1D47}' => 'b',
        '\u{1D04}' | '\u{1D9C}' | '\u{ABAF}' => 'c',
        '\u{1D05}' | '\u{1D30}' | '\u{1D48}' | '\u{AB70}' => 'd',
        '\u{025B}' | '\u{1D07}' | '\u{1D31}' | '\u{1D49}' | '\u{AB7C}' => 'e',
        '\u{1DA0}' | '\u{A730}' => 'f',
        '\u{0261}' | '\u{0262}' | '\u{1D33}' | '\u{1D4D}' => 'g',
        '\u{029C}' | '\u{02B0}' | '\u{0570}' | '\u{1D34}' | '\u{AB8B}' => 'h',
        '\u{0269}' | '\u{026A}' | '\u{1D35}' | '\u{2071}' | '\u{AB96}' => 'i',
        '\u{0237}' | '\u{02B2}' | '\u{1D0A}' | '\u{1D36}' => 'j',
        '\u{1D0B}' | '\u{1D37}' | '\u{1D4F}' => 'k',
        '\u{029F}' | '\u{02E1}' | '\u{1D38}' => 'l',
        '\u{1D0D}' | '\u{1D39}' | '\u{1D50}' => 'm',
        '\u{0274}' | '\u{0578}' | '\u{1D3A}' | '\u{207F}' => 'n',
        '\u{0275}' | '\u{0585}' | '\u{1D0F}' | '\u{1D3C}' | '\u{1D52}' => 'o',
        '\u{1D18}' | '\u{1D3E}' | '\u{1D56}' => 'p',
        '\u{A7AF}' => 'q',
        '\u{027E}' | '\u{0280}' | '\u{02B3}' | '\u{1D3F}' => 'r',
        '\u{02E2}' | '\u{A731}' => 's',
        '\u{1D1B}' | '\u{1D40}' | '\u{1D57}' => 't',
        '\u{028A}' | '\u{057D}' | '\u{1D1C}' | '\u{1D41}' | '\u{1D58}' => 'u',
        '\u{028B}' | '\u{1D20}' | '\u{1D5B}' | '\u{ABA9}' => 'v',
        '\u{02B7}' | '\u{1D21}' | '\u{1D42}' | '\u{AB83}' => 'w',
        '\u{02E3}' => 'x',
        '\u{028F}' | '\u{02B8}' => 'y',
        '\u{1D22}' | '\u{1DBB}' | '\u{AB92}' => 'z',
        // Unicode full-stop variants used to obfuscate hostname label boundaries
        '\u{3002}' | '\u{FF61}' | '\u{FE52}' => '.',
        other => other,
    }
}

/// Per-byte source-casing provenance tracked during hygiene normalization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SourceCharCase {
    /// Positive lowercase provenance: plain ASCII `'a'..='z'`, fullwidth Latin lowercase
    /// (`U+FF41..=U+FF5A`), or lowercase Mathematical Alphanumeric Symbols (`U+1D400..=U+1D6A3`
    /// odd blocks). Eligible for the ordinary lowercase `-d`/`-r`/`-s`/`-y` inflection exemption.
    KnownLower,
    /// Positive uppercase provenance: plain ASCII `'A'..='Z'`, fullwidth Latin uppercase
    /// (`U+FF21..=U+FF3A`), or uppercase Mathematical Alphanumeric Symbols (`U+1D400..=U+1D6A3`
    /// even blocks). Eligible for the all-caps bare `-S` plural exception when the entire stem is
    /// `KnownUpper`.
    KnownUpper,
    /// Ambiguous or non-letter provenance (punctuation, digits, small-capital and modifier
    /// letters, Cyrillic/Greek/Armenian/Cherokee/IPA confusables, Latin diacritics, enclosed,
    /// regional, letterlike, and Roman-numeral foldings). Fails closed for both exemptions.
    Ambiguous,
}

/// Fold Mathematical Alphanumeric Symbols (`U+1D400..=U+1D6A3`, `U+1D7CE..=U+1D7FF`),
/// Enclosed Alphanumerics (`U+249C..=U+24E9`, `U+1F130..=U+1F189`), Regional Indicators
/// (`U+1F1E6..=U+1F1FF`), and BMP Letterlike Symbols (`U+2100..=U+214F`) to lowercase ASCII,
/// preserving positive uppercase/lowercase provenance only for the alternating Mathematical
/// Alphanumeric letter blocks (`U+1D400..=U+1D6A3`) and failing closed (`Ambiguous`) elsewhere.
pub(super) fn fold_math_alphanumeric_with_case(ch: char) -> Option<(char, SourceCharCase)> {
    let code = u32::from(ch);
    if (0x1D400..=0x1D6A3).contains(&code) {
        // 0x1D400 is an even multiple of 26 (4608 * 26); alternating 26-char blocks are
        // uppercase (even block index) then lowercase (odd block index).
        let offset = (code % 26) as u8;
        let case = if (code / 26).is_multiple_of(2) {
            SourceCharCase::KnownUpper
        } else {
            SourceCharCase::KnownLower
        };
        return Some((char::from(b'a' + offset), case));
    }
    if (0x1D7CE..=0x1D7FF).contains(&code) {
        let offset = ((code - 0x1D7CE) % 10) as u8;
        return Some((char::from(b'0' + offset), SourceCharCase::Ambiguous));
    }
    if (0x249C..=0x24B5).contains(&code) {
        return Some((
            char::from(b'a' + (code - 0x249C) as u8),
            SourceCharCase::Ambiguous,
        ));
    }
    if (0x24B6..=0x24CF).contains(&code) {
        return Some((
            char::from(b'a' + (code - 0x24B6) as u8),
            SourceCharCase::Ambiguous,
        ));
    }
    if (0x24D0..=0x24E9).contains(&code) {
        return Some((
            char::from(b'a' + (code - 0x24D0) as u8),
            SourceCharCase::Ambiguous,
        ));
    }
    if (0x1F130..=0x1F149).contains(&code) {
        return Some((
            char::from(b'a' + (code - 0x1F130) as u8),
            SourceCharCase::Ambiguous,
        ));
    }
    if (0x1F150..=0x1F169).contains(&code) {
        return Some((
            char::from(b'a' + (code - 0x1F150) as u8),
            SourceCharCase::Ambiguous,
        ));
    }
    if (0x1F170..=0x1F189).contains(&code) {
        return Some((
            char::from(b'a' + (code - 0x1F170) as u8),
            SourceCharCase::Ambiguous,
        ));
    }
    if (0x1F1E6..=0x1F1FF).contains(&code) {
        return Some((
            char::from(b'a' + (code - 0x1F1E6) as u8),
            SourceCharCase::Ambiguous,
        ));
    }
    let folded = match ch {
        '\u{212C}' => 'b',
        '\u{2102}' | '\u{212D}' => 'c',
        '\u{2145}' | '\u{2146}' => 'd',
        '\u{212E}' | '\u{212F}' | '\u{2130}' | '\u{2147}' => 'e',
        '\u{2131}' => 'f',
        '\u{210A}' => 'g',
        '\u{210B}' | '\u{210C}' | '\u{210D}' | '\u{210E}' => 'h',
        '\u{2110}' | '\u{2111}' | '\u{2139}' | '\u{2148}' => 'i',
        '\u{2149}' => 'j',
        '\u{2112}' | '\u{2113}' => 'l',
        '\u{2133}' => 'm',
        '\u{2115}' => 'n',
        '\u{2134}' => 'o',
        '\u{2119}' => 'p',
        '\u{211A}' => 'q',
        '\u{211B}' | '\u{211C}' | '\u{211D}' => 'r',
        '\u{2124}' | '\u{2128}' => 'z',
        _ => return None,
    };
    Some((folded, SourceCharCase::Ambiguous))
}

#[cfg(test)]
pub(super) fn fold_math_alphanumeric(ch: char) -> Option<char> {
    fold_math_alphanumeric_with_case(ch).map(|(folded, _)| folded)
}

/// Expand Unicode Roman numerals (`U+2160..=U+217F`) into their lowercase ASCII letter shapes.
pub(super) const fn expand_roman_numeral(ch: char) -> Option<&'static str> {
    const TABLE: [&str; 16] = [
        "i", "ii", "iii", "iv", "v", "vi", "vii", "viii", "ix", "x", "xi", "xii", "l", "c", "d",
        "m",
    ];
    let code = ch as u32;
    if code >= 0x2160 && code <= 0x216F {
        Some(TABLE[(code - 0x2160) as usize])
    } else if code >= 0x2170 && code <= 0x217F {
        Some(TABLE[(code - 0x2170) as usize])
    } else {
        None
    }
}

/// Fold precomposed Latin-1, Latin Extended-A, and Latin Extended Additional (`U+1E00..=U+1EFF`)
/// accented lowercase letters to base ASCII letters.
pub(super) fn fold_latin_diacritic(ch: char) -> char {
    match ch {
        '\u{00E0}'..='\u{00E5}'
        | '\u{0101}'
        | '\u{0103}'
        | '\u{0105}'
        | '\u{1E01}'
        | '\u{1E9A}'
        | '\u{1EA1}'
        | '\u{1EA3}'
        | '\u{1EA5}'
        | '\u{1EA7}'
        | '\u{1EA9}'
        | '\u{1EAB}'
        | '\u{1EAD}'
        | '\u{1EAF}'
        | '\u{1EB1}'
        | '\u{1EB3}'
        | '\u{1EB5}'
        | '\u{1EB7}' => 'a',
        '\u{1E03}' | '\u{1E05}' | '\u{1E07}' => 'b',
        '\u{00E7}' | '\u{0107}' | '\u{0109}' | '\u{010B}' | '\u{010D}' | '\u{1E09}' => 'c',
        '\u{010F}' | '\u{0111}' | '\u{1E0B}' | '\u{1E0D}' | '\u{1E0F}' | '\u{1E11}'
        | '\u{1E13}' => 'd',
        '\u{00E8}'..='\u{00EB}'
        | '\u{0113}'
        | '\u{0115}'
        | '\u{0117}'
        | '\u{0119}'
        | '\u{011B}'
        | '\u{1E15}'
        | '\u{1E17}'
        | '\u{1E19}'
        | '\u{1E1B}'
        | '\u{1E1D}'
        | '\u{1EB9}'
        | '\u{1EBB}'
        | '\u{1EBD}'
        | '\u{1EBF}'
        | '\u{1EC1}'
        | '\u{1EC3}'
        | '\u{1EC5}'
        | '\u{1EC7}' => 'e',
        '\u{1E1F}' => 'f',
        '\u{011D}' | '\u{011F}' | '\u{0121}' | '\u{0123}' | '\u{1E21}' => 'g',
        '\u{0125}' | '\u{0127}' | '\u{1E23}' | '\u{1E25}' | '\u{1E27}' | '\u{1E29}'
        | '\u{1E2B}' | '\u{1E96}' => 'h',
        '\u{00EC}'..='\u{00EF}'
        | '\u{0129}'
        | '\u{012B}'
        | '\u{012D}'
        | '\u{012F}'
        | '\u{0131}'
        | '\u{1E2D}'
        | '\u{1E2F}'
        | '\u{1EC9}'
        | '\u{1ECB}' => 'i',
        '\u{0135}' => 'j',
        '\u{0137}' | '\u{1E31}' | '\u{1E33}' | '\u{1E35}' => 'k',
        '\u{013A}' | '\u{013C}' | '\u{013E}' | '\u{0140}' | '\u{0142}' | '\u{1E37}'
        | '\u{1E39}' | '\u{1E3B}' | '\u{1E3D}' => 'l',
        '\u{1E3F}' | '\u{1E41}' | '\u{1E43}' => 'm',
        '\u{00F1}' | '\u{0144}' | '\u{0146}' | '\u{0148}' | '\u{1E45}' | '\u{1E47}'
        | '\u{1E49}' | '\u{1E4B}' => 'n',
        '\u{00F2}'..='\u{00F6}'
        | '\u{014D}'
        | '\u{014F}'
        | '\u{0151}'
        | '\u{1E4D}'
        | '\u{1E4F}'
        | '\u{1E51}'
        | '\u{1E53}'
        | '\u{1ECD}'
        | '\u{1ECF}'
        | '\u{1ED1}'
        | '\u{1ED3}'
        | '\u{1ED5}'
        | '\u{1ED7}'
        | '\u{1ED9}'
        | '\u{1EDB}'
        | '\u{1EDD}'
        | '\u{1EDF}'
        | '\u{1EE1}'
        | '\u{1EE3}' => 'o',
        '\u{1E55}' | '\u{1E57}' => 'p',
        '\u{0155}' | '\u{0157}' | '\u{0159}' | '\u{1E59}' | '\u{1E5B}' | '\u{1E5D}'
        | '\u{1E5F}' => 'r',
        '\u{015B}' | '\u{015D}' | '\u{015F}' | '\u{0161}' | '\u{1E61}' | '\u{1E63}'
        | '\u{1E65}' | '\u{1E67}' | '\u{1E69}' => 's',
        '\u{0163}' | '\u{0165}' | '\u{0167}' | '\u{1E6B}' | '\u{1E6D}' | '\u{1E6F}'
        | '\u{1E71}' | '\u{1E97}' => 't',
        '\u{00F9}'..='\u{00FC}'
        | '\u{0169}'
        | '\u{016B}'
        | '\u{016D}'
        | '\u{016F}'
        | '\u{0171}'
        | '\u{0173}'
        | '\u{1E73}'
        | '\u{1E75}'
        | '\u{1E77}'
        | '\u{1E79}'
        | '\u{1E7B}'
        | '\u{1EE5}'
        | '\u{1EE7}'
        | '\u{1EE9}'
        | '\u{1EEB}'
        | '\u{1EED}'
        | '\u{1EEF}'
        | '\u{1EF1}' => 'u',
        '\u{1E7D}' | '\u{1E7F}' => 'v',
        '\u{0175}' | '\u{1E81}' | '\u{1E83}' | '\u{1E85}' | '\u{1E87}' | '\u{1E89}'
        | '\u{1E98}' => 'w',
        '\u{1E8B}' | '\u{1E8D}' => 'x',
        '\u{00FD}' | '\u{00FF}' | '\u{0177}' | '\u{1E8F}' | '\u{1E99}' | '\u{1EF3}'
        | '\u{1EF5}' | '\u{1EF7}' | '\u{1EF9}' => 'y',
        '\u{017A}' | '\u{017C}' | '\u{017E}' | '\u{1E91}' | '\u{1E93}' | '\u{1E95}' => 'z',
        other => other,
    }
}

/// Returns `true` for Unicode bidirectional formatting controls (Trojan Source / visual
/// spoofing code points: ALM, LRM, RLM, LRE..RLO, LRI..PDI) that must be rejected rather
/// than silently stripped.
pub(super) const fn is_forbidden_bidi_control(ch: char) -> bool {
    matches!(
        ch as u32,
        0x061C | 0x200E..=0x200F | 0x202A..=0x202E | 0x2066..=0x2069
    )
}

/// Returns `true` for standard combining diacritical, soft-hyphen, zero-width,
/// variation-selector, shorthand format, and Unicode `Default_Ignorable_Code_Point` blocks
/// (excluding bidi controls, which are rejected by [`is_forbidden_bidi_control`]).
pub(super) const fn is_ignorable_obfuscation_char(ch: char) -> bool {
    matches!(
        ch as u32,
        0x00AD
            | 0x0300..=0x036F
            | 0x115F..=0x1160
            | 0x17B4..=0x17B5
            | 0x180B..=0x180F
            | 0x1AB0..=0x1AFF
            | 0x1DC0..=0x1DFF
            | 0x200B..=0x200D
            | 0x2060..=0x2065
            | 0x206A..=0x206F
            | 0x20D0..=0x20FF
            | 0x3164
            | 0xFE00..=0xFE0F
            | 0xFE20..=0xFE2F
            | 0xFEFF
            | 0xFFA0
            | 0xFFF0..=0xFFFB
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0000..=0xE0FFF
    )
}

/// Normalized hygiene text paired with per-byte source-casing provenance (`byte_case[i]` records
/// whether the source character emitting byte `i` of `text` was proven lowercase, proven
/// uppercase, or ambiguous/folded).
pub(super) struct NormalizedHygieneText {
    pub(super) text: String,
    pub(super) byte_case: Vec<SourceCharCase>,
}

/// Normalize encoded forms (HTML numeric entities, `%XX` percent-encoding, `\u`/`\x` escapes),
/// typographic punctuation, Unicode whitespace, combining marks, zero-width/format obfuscation
/// characters, fullwidth ASCII, Mathematical Alphanumeric Symbols, Latin diacritics, confusable
/// skeletons, and Unicode case, failing closed if nested encodings exceed
/// [`super::markup::MAX_DECODE_PASSES`].
pub(super) fn normalize_for_hygiene_with_case_checked(
    input: &str,
) -> Result<NormalizedHygieneText, String> {
    let decoded = decode_obfuscated_encodings_checked(input)?;
    Ok(normalize_decoded_for_hygiene_with_case(&decoded))
}

pub(super) fn normalize_for_hygiene_checked(input: &str) -> Result<String, String> {
    Ok(normalize_for_hygiene_with_case_checked(input)?.text)
}

pub(super) fn normalize_for_hygiene(input: &str) -> String {
    let decoded = decode_obfuscated_encodings_checked(input).unwrap_or_else(|_| input.to_owned());
    normalize_decoded_for_hygiene(&decoded)
}

pub(super) fn fold_unicode_digit(ch: char) -> Option<char> {
    let code = u32::from(ch);
    match ch {
        '\u{2070}' | '\u{24EA}' => Some('0'),
        '\u{00B9}' => Some('1'),
        '\u{00B2}' => Some('2'),
        '\u{00B3}' => Some('3'),
        '\u{2074}'..='\u{2079}' => char::from_u32(u32::from('0') + (code - 0x2070)),
        '\u{2080}'..='\u{2089}' => char::from_u32(u32::from('0') + (code - 0x2080)),
        '\u{2460}'..='\u{2468}' => char::from_u32(u32::from('1') + (code - 0x2460)),
        '\u{0660}'..='\u{0669}' => char::from_u32(u32::from('0') + (code - 0x0660)),
        '\u{06F0}'..='\u{06F9}' => char::from_u32(u32::from('0') + (code - 0x06F0)),
        '\u{0966}'..='\u{096F}' => char::from_u32(u32::from('0') + (code - 0x0966)),
        _ => None,
    }
}

pub(super) fn push_normalized_char(
    out: &mut String,
    byte_case: &mut Vec<SourceCharCase>,
    ch: char,
    case: SourceCharCase,
) {
    out.push(ch);
    for _ in 0..ch.len_utf8() {
        byte_case.push(case);
    }
}

pub(super) fn normalize_decoded_for_hygiene_with_case(decoded: &str) -> NormalizedHygieneText {
    let mut out = String::with_capacity(decoded.len());
    let mut byte_case = Vec::with_capacity(decoded.len());
    for ch in decoded.chars() {
        if is_ignorable_obfuscation_char(ch)
            || matches!(ch, '\u{00B7}' | '\u{2027}' | '\u{30FB}' | '\u{2022}')
        {
            continue;
        }
        if ch.is_whitespace() {
            push_normalized_char(&mut out, &mut byte_case, ' ', SourceCharCase::Ambiguous);
            continue;
        }
        match ch {
            '\u{2018}' | '\u{2019}' => {
                push_normalized_char(&mut out, &mut byte_case, '\'', SourceCharCase::Ambiguous);
            }
            '\u{201C}' | '\u{201D}' => {
                push_normalized_char(&mut out, &mut byte_case, '"', SourceCharCase::Ambiguous);
            }
            '\u{2010}'..='\u{2015}' | '\u{2212}' => {
                push_normalized_char(&mut out, &mut byte_case, '-', SourceCharCase::Ambiguous);
            }
            '\u{2044}' | '\u{2215}' => {
                push_normalized_char(&mut out, &mut byte_case, '/', SourceCharCase::Ambiguous);
            }
            '\u{FF01}'..='\u{FF5E}' => {
                if let Some(ascii) = char::from_u32(u32::from(ch) - 0xFEE0) {
                    let case = if ascii.is_ascii_uppercase() {
                        SourceCharCase::KnownUpper
                    } else if ascii.is_ascii_lowercase() {
                        SourceCharCase::KnownLower
                    } else {
                        SourceCharCase::Ambiguous
                    };
                    push_normalized_char(
                        &mut out,
                        &mut byte_case,
                        ascii.to_ascii_lowercase(),
                        case,
                    );
                }
            }
            other => {
                if let Some(roman) = expand_roman_numeral(other) {
                    out.push_str(roman);
                    byte_case.resize(out.len(), SourceCharCase::Ambiguous);
                } else if let Some(digit) = fold_unicode_digit(other) {
                    push_normalized_char(
                        &mut out,
                        &mut byte_case,
                        digit,
                        SourceCharCase::Ambiguous,
                    );
                } else if let Some((folded, case)) = fold_math_alphanumeric_with_case(other) {
                    push_normalized_char(&mut out, &mut byte_case, folded, case);
                } else if other.is_ascii_lowercase() {
                    push_normalized_char(
                        &mut out,
                        &mut byte_case,
                        other,
                        SourceCharCase::KnownLower,
                    );
                } else if other.is_ascii_uppercase() {
                    push_normalized_char(
                        &mut out,
                        &mut byte_case,
                        other.to_ascii_lowercase(),
                        SourceCharCase::KnownUpper,
                    );
                } else {
                    for lower in other.to_lowercase() {
                        if is_ignorable_obfuscation_char(lower) {
                            continue;
                        }
                        let folded = fold_confusable_latin(fold_latin_diacritic(lower));
                        push_normalized_char(
                            &mut out,
                            &mut byte_case,
                            folded,
                            SourceCharCase::Ambiguous,
                        );
                    }
                }
            }
        }
    }
    NormalizedHygieneText {
        text: out,
        byte_case,
    }
}

pub(super) fn normalize_decoded_for_hygiene(decoded: &str) -> String {
    normalize_decoded_for_hygiene_with_case(decoded).text
}

pub(super) fn is_word_char(ch: char) -> bool {
    ch.is_alphanumeric()
}

pub(super) fn is_term_separator(ch: char) -> bool {
    matches!(
        ch,
        ' ' | '-'
            | '_'
            | '.'
            | ':'
            | '/'
            | '#'
            | '~'
            | '|'
            | '+'
            | '\''
            | '@'
            | '*'
            | '`'
            | '"'
            | '('
            | ')'
            | '['
            | ']'
            | '{'
            | '}'
            | ','
            | ';'
            | '!'
            | '?'
            | '='
    )
}

pub(super) fn is_roman_or_spelled_cardinal(tok: &str) -> bool {
    matches!(
        tok,
        "i" | "ii"
            | "iii"
            | "iv"
            | "v"
            | "vi"
            | "vii"
            | "viii"
            | "ix"
            | "x"
            | "xi"
            | "xii"
            | "zero"
            | "one"
            | "two"
            | "three"
            | "four"
            | "five"
            | "six"
            | "seven"
            | "eight"
            | "nine"
            | "ten"
            | "eleven"
            | "twelve"
    )
}

pub(super) fn fold_digit_homoglyphs(tok: &str) -> String {
    tok.chars()
        .map(|c| match c {
            'o' => '0',
            'l' | 'i' => '1',
            other => other,
        })
        .collect()
}

/// Generate leetspeak-folded candidate tokens for mixed alphanumeric tokens
/// (only invoked when a token contains at least one ASCII digit and one ASCII letter).
pub(super) fn fold_leetspeak_candidates(tok: &str) -> Vec<String> {
    let has_digit = tok.bytes().any(|b| b.is_ascii_digit());
    let has_alpha = tok.bytes().any(|b| b.is_ascii_lowercase());
    if !has_digit || !has_alpha {
        return Vec::new();
    }
    let map_with_one = |one_ch: char| -> String {
        tok.chars()
            .map(|c| match c {
                '0' => 'o',
                '1' => one_ch,
                '3' => 'e',
                '4' => 'a',
                '5' => 's',
                '7' => 't',
                other => other,
            })
            .collect()
    };
    let mut out = vec![map_with_one('i')];
    if tok.contains('1') {
        out.push(map_with_one('l'));
    }
    out
}

pub(super) fn left_boundary_ok(text: &str, byte_idx: usize) -> bool {
    text[..byte_idx]
        .chars()
        .next_back()
        .is_none_or(|c| !is_word_char(c))
}

pub(super) fn right_boundary_ok(text: &str, byte_end: usize) -> bool {
    text[byte_end..]
        .chars()
        .next()
        .is_none_or(|c| !is_word_char(c))
}

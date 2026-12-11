//! Unicode confusable/diacritic/math/digit normalization, case provenance, and tokenization.

use super::markup::{StrippedMarkupMeta, decode_obfuscated_encodings_checked};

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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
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
    /// Non-ASCII Unicode uppercase letter provenance (`char::is_uppercase()`, e.g. Latin uppercase
    /// with diacritics or Cyrillic/Greek uppercase confusables). Establishes camelCase / PascalCase
    /// word boundaries without granting the ASCII/fullwidth/mathematical all-caps `-S` exemption.
    UnicodeUpper,
    /// Non-ASCII Unicode lowercase letter provenance (lowercase Latin diacritics and Cyrillic/Greek
    /// lowercase confusables, explicitly excluding small-capital and modifier letters). Establishes
    /// acronym-to-TitleCase word boundaries without ever granting the `KnownLower`
    /// `-d`/`-r`/`-s`/`-y` inflection exemption.
    UnicodeLower,
    /// Ambiguous or non-letter provenance (punctuation, digits, small-capital and modifier
    /// letters, enclosed, regional, letterlike, and Roman-numeral foldings). Fails closed for
    /// both exemptions and never fabricates a synthetic lowercase boundary.
    Ambiguous,
}

impl SourceCharCase {
    const fn is_uppercase(self) -> bool {
        matches!(self, Self::KnownUpper | Self::UnicodeUpper)
    }

    pub(super) const fn is_lowercase(self) -> bool {
        matches!(self, Self::KnownLower | Self::UnicodeLower)
    }
}

/// Return `true` for Unicode small-capital and modifier letters whose `char::is_lowercase()`
/// property is `true` in Unicode, so they remain [`SourceCharCase::Ambiguous`] instead of
/// fabricating acronym-to-TitleCase boundaries.
pub(super) fn is_small_capital_or_modifier_letter(ch: char) -> bool {
    matches!(
        ch,
        '\u{0262}'
            | '\u{026A}'
            | '\u{0274}'
            | '\u{0280}'
            | '\u{028F}'
            | '\u{0299}'
            | '\u{029C}'
            | '\u{029F}'
            | '\u{02B0}'..='\u{02FF}'
            | '\u{1D00}'..='\u{1DBF}'
            | '\u{2071}'
            | '\u{207F}'
            | '\u{A730}'
            | '\u{A731}'
            | '\u{A7AF}'
    )
}

pub(super) const fn is_leet_digit_byte(byte: u8) -> bool {
    matches!(byte, b'0' | b'1' | b'3' | b'4' | b'5' | b'7')
}

/// Fold Mathematical Alphanumeric Symbols (`U+1D400..=U+1D6A3`, `U+1D7CE..=U+1D7FF`),
/// Enclosed Alphanumerics (`U+249C..=U+24E9`, `U+1F130..=U+1F189`), Regional Indicators
/// (`U+1F1E6..=U+1F1FF`), and BMP Letterlike Symbols (`U+2100..=U+214F`) to lowercase ASCII.
///
/// Positive `KnownUpper`/`KnownLower` provenance is reserved for the alternating Mathematical
/// Alphanumeric letter blocks (`U+1D400..=U+1D6A3`). Uppercase enclosed capitals, regional
/// indicators, and uppercase BMP letterlike symbols preserve `UnicodeUpper` provenance so they
/// still establish camelCase/PascalCase boundaries without granting ASCII/math all-caps `-S`
/// plural exemptions; lowercase or caseless enclosed/letterlike symbols remain `Ambiguous`.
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
            SourceCharCase::UnicodeUpper,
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
            SourceCharCase::UnicodeUpper,
        ));
    }
    if (0x1F150..=0x1F169).contains(&code) {
        return Some((
            char::from(b'a' + (code - 0x1F150) as u8),
            SourceCharCase::UnicodeUpper,
        ));
    }
    if (0x1F170..=0x1F189).contains(&code) {
        return Some((
            char::from(b'a' + (code - 0x1F170) as u8),
            SourceCharCase::UnicodeUpper,
        ));
    }
    if (0x1F1E6..=0x1F1FF).contains(&code) {
        return Some((
            char::from(b'a' + (code - 0x1F1E6) as u8),
            SourceCharCase::UnicodeUpper,
        ));
    }
    let (folded, case) = match ch {
        '\u{212C}' => ('b', SourceCharCase::UnicodeUpper),
        '\u{2102}' | '\u{212D}' => ('c', SourceCharCase::UnicodeUpper),
        '\u{2145}' => ('d', SourceCharCase::UnicodeUpper),
        '\u{2146}' => ('d', SourceCharCase::Ambiguous),
        '\u{2130}' => ('e', SourceCharCase::UnicodeUpper),
        '\u{212E}' | '\u{212F}' | '\u{2147}' => ('e', SourceCharCase::Ambiguous),
        '\u{2131}' => ('f', SourceCharCase::UnicodeUpper),
        '\u{210A}' => ('g', SourceCharCase::Ambiguous),
        '\u{210B}' | '\u{210C}' | '\u{210D}' => ('h', SourceCharCase::UnicodeUpper),
        '\u{210E}' => ('h', SourceCharCase::Ambiguous),
        '\u{2110}' | '\u{2111}' => ('i', SourceCharCase::UnicodeUpper),
        '\u{2139}' | '\u{2148}' => ('i', SourceCharCase::Ambiguous),
        '\u{2149}' => ('j', SourceCharCase::Ambiguous),
        '\u{2112}' => ('l', SourceCharCase::UnicodeUpper),
        '\u{2113}' => ('l', SourceCharCase::Ambiguous),
        '\u{2133}' => ('m', SourceCharCase::UnicodeUpper),
        '\u{2115}' => ('n', SourceCharCase::UnicodeUpper),
        '\u{2134}' => ('o', SourceCharCase::Ambiguous),
        '\u{2119}' => ('p', SourceCharCase::UnicodeUpper),
        '\u{211A}' => ('q', SourceCharCase::UnicodeUpper),
        '\u{211B}' | '\u{211C}' | '\u{211D}' => ('r', SourceCharCase::UnicodeUpper),
        '\u{2124}' | '\u{2128}' => ('z', SourceCharCase::UnicodeUpper),
        _ => return None,
    };
    Some((folded, case))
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
/// uppercase, or ambiguous/folded), decoded-source ASCII provenance (`byte_ascii_origin[i]` is
/// `true` only when byte `i` originated directly from an ASCII character in the decoded text with
/// no adjacent stripped obfuscation or combining characters), and sorted byte offsets in `text`
/// where a decoded line break (`\n`, `\r`, `\u{0085}`, `\u{2028}`, `\u{2029}`) was folded to `' '`.
pub(super) struct NormalizedHygieneText {
    pub(super) text: String,
    pub(super) byte_case: Vec<SourceCharCase>,
    pub(super) byte_ascii_origin: Vec<bool>,
    pub(super) line_break_offsets: Vec<usize>,
    pub(super) stripped_markup_offsets: Vec<usize>,
    pub(super) preserved_generic_suffix_ends: Vec<usize>,
}

impl NormalizedHygieneText {
    pub(super) fn has_line_break_in_range(&self, start: usize, end: usize) -> bool {
        self.first_line_break_at_or_after(start)
            .is_some_and(|offset| offset < end)
    }

    pub(super) fn first_line_break_at_or_after(&self, start: usize) -> Option<usize> {
        let idx = self
            .line_break_offsets
            .partition_point(|&offset| offset < start);
        self.line_break_offsets.get(idx).copied()
    }

    pub(super) fn has_stripped_markup_strictly_inside(&self, start: usize, end: usize) -> bool {
        let idx = self
            .stripped_markup_offsets
            .partition_point(|&offset| offset <= start);
        self.stripped_markup_offsets
            .get(idx)
            .is_some_and(|&offset| offset < end)
    }

    pub(super) fn has_preserved_generic_suffix_at(&self, pos: usize) -> bool {
        self.preserved_generic_suffix_ends
            .binary_search(&pos)
            .is_ok()
    }
}

/// Normalize encoded forms (HTML numeric entities, `%XX` percent-encoding, `\u`/`\x` escapes),
/// typographic punctuation, Unicode whitespace, combining marks, zero-width/format obfuscation
/// characters, fullwidth ASCII, Mathematical Alphanumeric Symbols, Latin diacritics, confusable
/// skeletons, and Unicode case, failing closed if nested encodings exceed
/// [`super::markup::MAX_DECODE_PASSES`].
#[cfg(test)]
pub(super) fn normalize_for_hygiene_with_case_checked(
    input: &str,
) -> Result<NormalizedHygieneText, String> {
    let decoded = decode_obfuscated_encodings_checked(input)?;
    Ok(normalize_decoded_for_hygiene_with_case(&decoded))
}

#[cfg(test)]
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
    byte_ascii_origin: &mut Vec<bool>,
    ch: char,
    case: SourceCharCase,
    ascii_origin: bool,
) {
    out.push(ch);
    for _ in 0..ch.len_utf8() {
        byte_case.push(case);
        byte_ascii_origin.push(ascii_origin);
    }
}

pub(super) fn normalize_decoded_for_hygiene_with_case(decoded: &str) -> NormalizedHygieneText {
    normalize_decoded_for_hygiene_with_case_and_meta(decoded, None)
}

pub(super) fn normalize_decoded_for_hygiene_with_case_and_meta(
    decoded: &str,
    markup_meta: Option<&StrippedMarkupMeta>,
) -> NormalizedHygieneText {
    let mut out = String::with_capacity(decoded.len());
    let mut byte_case = Vec::with_capacity(decoded.len());
    let mut byte_ascii_origin = Vec::with_capacity(decoded.len());
    let mut line_break_offsets = Vec::new();
    let mut norm_meta = StrippedMarkupMeta::default();
    let mut s_rest: &[usize] = markup_meta.map_or(&[], |m| m.stripped_offsets.as_slice());
    let mut g_rest: &[usize] = markup_meta.map_or(&[], |m| m.generic_suffix_ends.as_slice());
    let mut stripped_ignorable = false;

    let flush_meta = |src_pos: usize,
                      out_len: usize,
                      s_rest: &mut &[usize],
                      g_rest: &mut &[usize],
                      norm_meta: &mut StrippedMarkupMeta| {
        let mut pushed_s = false;
        while let Some((&off, tail)) = s_rest.split_first() {
            if off <= src_pos {
                pushed_s = true;
                *s_rest = tail;
            } else {
                break;
            }
        }
        if pushed_s {
            norm_meta.push_stripped(out_len);
        }
        let mut pushed_g = false;
        while let Some((&off, tail)) = g_rest.split_first() {
            if off <= src_pos {
                pushed_g = true;
                *g_rest = tail;
            } else {
                break;
            }
        }
        if pushed_g {
            norm_meta.push_generic_suffix_end(out_len);
        }
    };

    for (src_idx, ch) in decoded.char_indices() {
        flush_meta(src_idx, out.len(), &mut s_rest, &mut g_rest, &mut norm_meta);
        if ch.is_ascii() {
            let (out_ch, case, ascii_origin) = match ch {
                'a'..='z' => (ch, SourceCharCase::KnownLower, !stripped_ignorable),
                'A'..='Z' => (
                    ch.to_ascii_lowercase(),
                    SourceCharCase::KnownUpper,
                    !stripped_ignorable,
                ),
                ' ' | '\t' | '\n' | '\r' | '\x0C' => {
                    if matches!(ch, '\n' | '\r') {
                        line_break_offsets.push(out.len());
                    }
                    (' ', SourceCharCase::Ambiguous, !stripped_ignorable)
                }
                '\x0B' => (' ', SourceCharCase::Ambiguous, false),
                _ => (ch, SourceCharCase::Ambiguous, !stripped_ignorable),
            };
            out.push(out_ch);
            byte_case.push(case);
            byte_ascii_origin.push(ascii_origin);
            stripped_ignorable = false;
            continue;
        }
        if is_ignorable_obfuscation_char(ch)
            || matches!(ch, '\u{00B7}' | '\u{2027}' | '\u{30FB}' | '\u{2022}')
        {
            if let Some(last) = byte_ascii_origin.last_mut() {
                *last = false;
            }
            norm_meta.push_stripped(out.len());
            stripped_ignorable = true;
            continue;
        }
        if ch.is_whitespace() {
            if matches!(ch, '\u{0085}' | '\u{2028}' | '\u{2029}') {
                line_break_offsets.push(out.len());
            }
            push_normalized_char(
                &mut out,
                &mut byte_case,
                &mut byte_ascii_origin,
                ' ',
                SourceCharCase::Ambiguous,
                false,
            );
            stripped_ignorable = false;
            continue;
        }
        match ch {
            '\u{2018}' | '\u{2019}' => {
                push_normalized_char(
                    &mut out,
                    &mut byte_case,
                    &mut byte_ascii_origin,
                    '\'',
                    SourceCharCase::Ambiguous,
                    false,
                );
                stripped_ignorable = false;
            }
            '\u{201C}' | '\u{201D}' => {
                push_normalized_char(
                    &mut out,
                    &mut byte_case,
                    &mut byte_ascii_origin,
                    '"',
                    SourceCharCase::Ambiguous,
                    false,
                );
                stripped_ignorable = false;
            }
            '\u{2010}'..='\u{2015}' | '\u{2212}' => {
                push_normalized_char(
                    &mut out,
                    &mut byte_case,
                    &mut byte_ascii_origin,
                    '-',
                    SourceCharCase::Ambiguous,
                    false,
                );
                stripped_ignorable = false;
            }
            '\u{2044}' | '\u{2215}' => {
                push_normalized_char(
                    &mut out,
                    &mut byte_case,
                    &mut byte_ascii_origin,
                    '/',
                    SourceCharCase::Ambiguous,
                    false,
                );
                stripped_ignorable = false;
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
                        &mut byte_ascii_origin,
                        ascii.to_ascii_lowercase(),
                        case,
                        false,
                    );
                    stripped_ignorable = false;
                }
            }
            other => {
                if let Some(roman) = expand_roman_numeral(other) {
                    let case = if other.is_uppercase() {
                        SourceCharCase::UnicodeUpper
                    } else {
                        SourceCharCase::Ambiguous
                    };
                    out.push_str(roman);
                    byte_case.resize(out.len(), case);
                    byte_ascii_origin.resize(out.len(), false);
                    stripped_ignorable = false;
                } else if let Some(digit) = fold_unicode_digit(other) {
                    push_normalized_char(
                        &mut out,
                        &mut byte_case,
                        &mut byte_ascii_origin,
                        digit,
                        SourceCharCase::Ambiguous,
                        false,
                    );
                    stripped_ignorable = false;
                } else if let Some((folded, case)) = fold_math_alphanumeric_with_case(other) {
                    push_normalized_char(
                        &mut out,
                        &mut byte_case,
                        &mut byte_ascii_origin,
                        folded,
                        case,
                        false,
                    );
                    stripped_ignorable = false;
                } else {
                    let case = if other.is_uppercase() {
                        SourceCharCase::UnicodeUpper
                    } else if other.is_lowercase() && !is_small_capital_or_modifier_letter(other) {
                        SourceCharCase::UnicodeLower
                    } else {
                        SourceCharCase::Ambiguous
                    };
                    for lower in other.to_lowercase() {
                        if is_ignorable_obfuscation_char(lower) {
                            if let Some(last) = byte_ascii_origin.last_mut() {
                                *last = false;
                            }
                            stripped_ignorable = true;
                            continue;
                        }
                        let folded = fold_confusable_latin(fold_latin_diacritic(lower));
                        push_normalized_char(
                            &mut out,
                            &mut byte_case,
                            &mut byte_ascii_origin,
                            folded,
                            case,
                            false,
                        );
                        stripped_ignorable = false;
                    }
                }
            }
        }
    }
    flush_meta(
        decoded.len(),
        out.len(),
        &mut s_rest,
        &mut g_rest,
        &mut norm_meta,
    );
    NormalizedHygieneText {
        text: out,
        byte_case,
        byte_ascii_origin,
        line_break_offsets,
        stripped_markup_offsets: norm_meta.stripped_offsets,
        preserved_generic_suffix_ends: norm_meta.generic_suffix_ends,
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

pub(super) fn is_lettered_prefix_case_b_separator(ch: char) -> bool {
    is_term_separator(ch) || matches!(ch, '<' | '>' | '&' | '\\')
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
    let has_leet_digit = tok.bytes().any(is_leet_digit_byte);
    let has_alpha = tok.bytes().any(|b| b.is_ascii_lowercase());
    if !has_leet_digit || !has_alpha {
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

/// Return `true` when `byte_idx` falls on an explicit camelCase / PascalCase word boundary
/// established by positive [`SourceCharCase`] provenance:
/// - non-uppercase preceding `KnownUpper` or `UnicodeUpper` (e.g. `myCobalt`, `v2Cobalt`,
///   `caféCobalt`, `myÉpoch1`, or Cyrillic capital `myСobalt`), or
/// - acronym-to-TitleCase uppercase -> uppercase followed by `KnownLower`, `UnicodeLower`, or a
///   leetspeak digit run (`0`/`1`/`3`/`4`/`5`/`7`) immediately leading into a lowercase letter
///   (e.g. `FOOCobalt`, `FOOCоbalt`, `FOOCöbalt`, `FOOC0balt`, `FOOEрoch1`).
///
/// Fully lowercase concatenations (no separator and no case transition) and uppercase-run to
/// lowercase transitions without a TitleCase boundary (for example `PREFIXcobalt`) intentionally
/// return `false`, and small-capital/modifier-letter or other ambiguous followers never fabricate
/// a synthetic boundary.
pub(super) fn is_case_transition_boundary(
    text: &str,
    byte_case: &[SourceCharCase],
    byte_idx: usize,
) -> bool {
    let Some(prev_idx) = byte_idx.checked_sub(1) else {
        return false;
    };
    let Some(&prev) = byte_case.get(prev_idx) else {
        return false;
    };
    let Some(&curr) = byte_case.get(byte_idx) else {
        return false;
    };
    if !curr.is_uppercase() {
        return false;
    }
    if !prev.is_uppercase() {
        return true;
    }
    let Some(curr_char) = text.get(byte_idx..).and_then(|tail| tail.chars().next()) else {
        return false;
    };
    let next_idx = byte_idx + curr_char.len_utf8();
    let Some(tail) = text.as_bytes().get(next_idx..) else {
        return false;
    };
    let leet_digits = tail.iter().take_while(|&&b| is_leet_digit_byte(b)).count();
    byte_case
        .get(next_idx + leet_digits)
        .is_some_and(|case| case.is_lowercase())
}

/// Precompute camelCase / PascalCase sub-token segments once per extracted word token so
/// cross-token matchers never re-segment adjacent tokens on consecutive iterations.
pub(super) fn precompute_token_case_segments<'a>(
    tokens: &[(&'a str, usize, usize)],
    norm: &str,
    byte_case: &[SourceCharCase],
) -> Vec<Vec<(&'a str, usize, usize)>> {
    tokens
        .iter()
        .map(|&(tok, start, end)| split_token_case_segments(tok, start, end, norm, byte_case))
        .collect()
}

/// Split a normalized word token into camelCase / PascalCase sub-tokens at explicit
/// [`is_case_transition_boundary`] positions. Returns an empty vector when no case transition
/// occurs inside `tok` (including single-case all-lowercase or all-uppercase alphanumeric tokens
/// such as hexadecimal digests, which have no camelCase signal and are scanned as whole tokens
/// plus digit-bounded alphabetic runs) so callers skip redundant re-scanning of unsplit tokens.
pub(super) fn split_token_case_segments<'a>(
    tok: &'a str,
    start: usize,
    end: usize,
    norm: &str,
    byte_case: &[SourceCharCase],
) -> Vec<(&'a str, usize, usize)> {
    if !byte_case
        .get(start..end)
        .is_some_and(|cases| cases.iter().any(|case| case.is_lowercase()))
    {
        return Vec::new();
    }
    let mut segments = Vec::new();
    let mut seg_start = start;
    for (rel_idx, _) in tok.char_indices().skip(1) {
        let abs_idx = start + rel_idx;
        if is_case_transition_boundary(norm, byte_case, abs_idx) {
            segments.push((&tok[seg_start - start..rel_idx], seg_start, abs_idx));
            seg_start = abs_idx;
        }
    }
    if !segments.is_empty() {
        segments.push((&tok[seg_start - start..], seg_start, end));
    }
    segments
}

/// Normalize a plaintext hygiene term into its canonical space-separated segment form and count.
pub(super) fn canonical_hygiene_term(term: &str) -> (String, usize) {
    let norm = normalize_for_hygiene(term);
    let segments: Vec<&str> = norm
        .split(is_term_separator)
        .filter(|s| !s.is_empty())
        .collect();
    let count = segments.len();
    (segments.join(" "), count)
}

/// Return `true` when `tok` is a transparent numbering connector between a configured numbered
/// prefix and its numeric, cardinal, or ordinal operand (`no`, `nr`, `num`, `number`).
pub(super) fn is_numbered_prefix_connector(tok: &str) -> bool {
    matches!(tok, "no" | "nr" | "num" | "number")
}

/// Return `true` when `tok` is a single-digit English numeric ordinal (`1st`..`9th`).
pub(super) fn is_numeric_ordinal_1_to_9(tok: &str) -> bool {
    matches!(
        tok,
        "1st" | "2nd" | "3rd" | "4th" | "5th" | "6th" | "7th" | "8th" | "9th"
    )
}

/// Return `true` when `tok` is a spelled-out English ordinal (`first`..`ninth`).
pub(super) fn is_spelled_ordinal_1_to_9(tok: &str) -> bool {
    matches!(
        tok,
        "first"
            | "second"
            | "third"
            | "fourth"
            | "fifth"
            | "sixth"
            | "seventh"
            | "eighth"
            | "ninth"
    )
}

/// Return `true` when `tok` is a supported numeric or spelled-out ordinal (`1st`..`9th` or
/// `first`..`ninth`).
pub(super) fn is_numbered_prefix_ordinal(tok: &str) -> bool {
    is_numeric_ordinal_1_to_9(tok) || is_spelled_ordinal_1_to_9(tok)
}

/// Return `true` when `unit` ends with `<digits>`, `<digits><ascii-lowercase>`, or a single-digit
/// English numeric ordinal (`1st`..`9th`) so concatenated numbered-prefix matchers can skip purely
/// alphabetic tokens and segments without hashing.
pub(super) fn has_trailing_numbered_suffix(unit: &str) -> bool {
    if unit.len() >= 3
        && unit
            .get(unit.len() - 3..)
            .is_some_and(is_numeric_ordinal_1_to_9)
    {
        return true;
    }
    let without_letter = unit
        .strip_suffix(|c: char| c.is_ascii_lowercase())
        .filter(|stem| stem.as_bytes().last().is_some_and(u8::is_ascii_digit))
        .unwrap_or(unit);
    without_letter
        .as_bytes()
        .last()
        .is_some_and(u8::is_ascii_digit)
}

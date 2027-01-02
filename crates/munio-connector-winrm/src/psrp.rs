//! Clean-room `[MS-PSRP]` (revision 21.0) binary fragment framing, bounded stateful reassembly,
//! 40-byte message headers, and RunspacePool / Pipeline state machines.

use std::collections::VecDeque;

use crate::error::WinRmError;
use crate::xml::{XmlDocument, parse_document_without_bom};

/// Fixed binary header size of an `[MS-PSRP]` fragment (`object_id[8] || fragment_id[8] ||
/// flags[1] || blob_length[4]`).
pub const PSRP_FRAGMENT_HEADER_BYTES: usize = 21;

/// Fixed binary header size of an `[MS-PSRP]` message (`destination[4] || message_type[4] ||
/// rpid[16] || pid[16]`).
pub const PSRP_MESSAGE_HEADER_BYTES: usize = 40;

/// Fragment flag bit indicating the first fragment of an object (`S` bit).
pub const PSRP_FLAG_START: u8 = 0x01;

/// Fragment flag bit indicating the final fragment of an object (`E` bit).
pub const PSRP_FLAG_END: u8 = 0x02;

/// Mask of valid fragment flag bits (bits `2..=7` are reserved and MUST be zero).
const PSRP_VALID_FLAGS_MASK: u8 = 0x03;

/// Maximum outbound payload bytes produced in a single PSRP fragment (`64 KiB`).
pub const MAX_PSRP_FRAGMENT_BYTES: usize = 64 * 1024;

/// Maximum inbound payload bytes admitted in a single PSRP fragment received from a peer.
///
/// Windows WinRM servers commonly emit single-fragment `[MS-PSRP]` frames larger than `64 KiB`
/// when `MaxEnvelopeSizekb` is `512 KiB`. Bounding inbound fragments to the maximum raw payload
/// that can fit inside a Base64-encoded [`crate::wsman::MAX_WSMAN_ENVELOPE_BYTES`] envelope
/// minus [`PSRP_FRAGMENT_HEADER_BYTES`] interoperates cleanly while keeping per-fragment memory
/// strictly bounded.
pub const MAX_INBOUND_PSRP_FRAGMENT_BYTES: usize =
    (crate::wsman::MAX_WSMAN_ENVELOPE_BYTES / 4) * 3 - PSRP_FRAGMENT_HEADER_BYTES;

/// Maximum admitted reassembled PSRP message size (`512 KiB`).
pub const MAX_PSRP_MESSAGE_BYTES: usize = 512 * 1024;

/// Maximum concurrent in-flight fragmented objects tracked by [`PsrpReassembler`].
pub const MAX_INFLIGHT_OBJECTS: usize = 16;

/// Maximum fragments admitted for a single PSRP object.
pub const MAX_FRAGMENTS_PER_OBJECT: u64 = 128;

/// Maximum fragments admitted in a single decoded WS-Man `<rsp:Stream>` chunk across distinct
/// objects (`4,096`), preventing stream-level chunk caps from prematurely rejecting valid batches
/// of many small single-fragment PSRP objects while [`PsrpReassembler`] still enforces
/// [`MAX_FRAGMENTS_PER_OBJECT`] per object.
pub const MAX_FRAGMENTS_PER_STREAM_CHUNK: usize = 4_096;

/// Maximum cumulative buffered bytes across all in-flight objects in [`PsrpReassembler`].
pub const MAX_REASSEMBLER_BUFFER_BYTES: usize = 1024 * 1024;

/// Maximum out-of-order completed object IDs remembered above the contiguous retired frontier to
/// prevent post-completion replay/injection.
///
/// Standard `[MS-PSRP]` peers emit contiguous positive object IDs (`1, 2, 3, ...`); out-of-order
/// completion within this 4,096-object window is supported and advances the contiguous frontier
/// once gaps fill, while permanently skipped peer object IDs are outside the supported contract
/// and fail closed once this ceiling is reached.
pub const MAX_COMPLETED_OBJECT_HISTORY: usize = 4_096;

/// `[MS-PSRP]` message destination: Client (`1`).
pub const PSRP_DESTINATION_CLIENT: u32 = 1;

/// `[MS-PSRP]` message destination: Server (`2`).
pub const PSRP_DESTINATION_SERVER: u32 = 2;

/// `[MS-PSRP]` message type: `SESSION_CAPABILITY`.
pub const PSRP_MSG_SESSION_CAPABILITY: u32 = 0x0001_0002;

/// `[MS-PSRP]` message type: `INIT_RUNSPACEPOOL`.
pub const PSRP_MSG_INIT_RUNSPACEPOOL: u32 = 0x0001_0004;

/// `[MS-PSRP]` message type: `RUNSPACEPOOL_STATE`.
pub const PSRP_MSG_RUNSPACEPOOL_STATE: u32 = 0x0002_1005;

/// `[MS-PSRP]` message type: `CREATE_PIPELINE`.
pub const PSRP_MSG_CREATE_PIPELINE: u32 = 0x0002_1006;

/// `[MS-PSRP]` message type: `APPLICATION_PRIVATE_DATA` (emitted by standard peers between
/// `SESSION_CAPABILITY` and `RUNSPACEPOOL_STATE(Opened)`).
pub const PSRP_MSG_APPLICATION_PRIVATE_DATA: u32 = 0x0002_1009;

/// `[MS-PSRP]` message type: `RUNSPACEPOOL_INIT_DATA` (reconnect/reattach lifecycle message).
pub const PSRP_MSG_RUNSPACEPOOL_INIT_DATA: u32 = 0x0002_100B;

/// `[MS-PSRP]` message type: `RUNSPACEPOOL_HOST_CALL`.
pub const PSRP_MSG_RUNSPACEPOOL_HOST_CALL: u32 = 0x0002_1100;

/// `[MS-PSRP]` message type: `PIPELINE_INPUT`.
pub const PSRP_MSG_PIPELINE_INPUT: u32 = 0x0004_1002;

/// `[MS-PSRP]` message type: `END_OF_PIPELINE_INPUT`.
pub const PSRP_MSG_END_OF_PIPELINE_INPUT: u32 = 0x0004_1003;

/// `[MS-PSRP]` message type: `PIPELINE_OUTPUT`.
pub const PSRP_MSG_PIPELINE_OUTPUT: u32 = 0x0004_1004;

/// `[MS-PSRP]` message type: `ERROR_RECORD`.
pub const PSRP_MSG_ERROR_RECORD: u32 = 0x0004_1005;

/// `[MS-PSRP]` message type: `PIPELINE_STATE`.
pub const PSRP_MSG_PIPELINE_STATE: u32 = 0x0004_1006;

/// `[MS-PSRP]` message type: `DEBUG_RECORD`.
pub const PSRP_MSG_DEBUG_RECORD: u32 = 0x0004_1007;

/// `[MS-PSRP]` message type: `VERBOSE_RECORD`.
pub const PSRP_MSG_VERBOSE_RECORD: u32 = 0x0004_1008;

/// `[MS-PSRP]` message type: `WARNING_RECORD`.
pub const PSRP_MSG_WARNING_RECORD: u32 = 0x0004_1009;

/// `[MS-PSRP]` message type: `PROGRESS_RECORD`.
pub const PSRP_MSG_PROGRESS_RECORD: u32 = 0x0004_1010;

/// `[MS-PSRP]` message type: `INFORMATION_RECORD`.
pub const PSRP_MSG_INFORMATION_RECORD: u32 = 0x0004_1011;

/// `[MS-PSRP]` message type: `PIPELINE_HOST_CALL`.
pub const PSRP_MSG_PIPELINE_HOST_CALL: u32 = 0x0004_1100;

/// Maximum admitted byte length of `APPLICATION_PRIVATE_DATA` XML payload (`64 KiB`).
pub const MAX_APPLICATION_PRIVATE_DATA_BYTES: usize = 64 * 1024;

/// Maximum admitted informational records (`Progress`/`Verbose`/`Warning`/`Debug`/`Information`)
/// retained per pipeline execution (records above this cap are counted and dropped).
pub const MAX_PIPELINE_INFO_RECORDS: usize = 128;

/// Maximum cumulative decoded bytes retained across all informational records per pipeline
/// (`64 KiB`; records exceeding this budget are counted and dropped).
pub const MAX_PIPELINE_INFO_BYTES: usize = 64 * 1024;

/// Maximum admitted non-terminating `ERROR_RECORD` entries retained per pipeline execution
/// (records above this cap are counted and dropped).
pub const MAX_PIPELINE_ERROR_RECORDS: usize = 64;

/// Maximum cumulative decoded bytes retained across all `ERROR_RECORD` entries per pipeline
/// (`32 KiB`; records exceeding this budget are counted and dropped).
pub const MAX_PIPELINE_ERROR_BYTES: usize = 32 * 1024;

fn hex_nibble(b: u8) -> Option<u16> {
    match b {
        b'0'..=b'9' => Some(u16::from(b - b'0')),
        b'a'..=b'f' => Some(u16::from(b - b'a' + 10)),
        b'A'..=b'F' => Some(u16::from(b - b'A' + 10)),
        _ => None,
    }
}

fn is_psrp_escape_at(bytes: &[u8]) -> Option<u16> {
    if bytes.len() < 7 || bytes[0] != b'_' || !matches!(bytes[1], b'x' | b'X') || bytes[6] != b'_' {
        return None;
    }
    let h0 = hex_nibble(bytes[2])?;
    let h1 = hex_nibble(bytes[3])?;
    let h2 = hex_nibble(bytes[4])?;
    let h3 = hex_nibble(bytes[5])?;
    Some((h0 << 12) + (h1 << 8) + (h2 << 4) + h3)
}

fn parse_psrp_escape_8(bytes: &[u8]) -> Option<u32> {
    if bytes.len() < 11 || bytes[0] != b'_' || !matches!(bytes[1], b'x' | b'X') || bytes[10] != b'_'
    {
        return None;
    }
    let h0 = u32::from(hex_nibble(bytes[2])?);
    let h1 = u32::from(hex_nibble(bytes[3])?);
    let h2 = u32::from(hex_nibble(bytes[4])?);
    let h3 = u32::from(hex_nibble(bytes[5])?);
    let h4 = u32::from(hex_nibble(bytes[6])?);
    let h5 = u32::from(hex_nibble(bytes[7])?);
    let h6 = u32::from(hex_nibble(bytes[8])?);
    let h7 = u32::from(hex_nibble(bytes[9])?);
    Some(
        (h0 << 28) + (h1 << 24) + (h2 << 20) + (h3 << 16) + (h4 << 12) + (h5 << 8) + (h6 << 4) + h7,
    )
}

fn push_psrp_code_unit(out: &mut String, unit: u16) -> Result<(), WinRmError> {
    const HEX: [&str; 16] = [
        "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "A", "B", "C", "D", "E", "F",
    ];
    if out.len().saturating_add(7) > crate::xml::MAX_XML_TEXT_BYTES {
        return Err(WinRmError::Psrp(
            "PSRP encoded string exceeds MAX_XML_TEXT_BYTES",
        ));
    }
    out.reserve(7);
    out.push_str("_x");
    out.push_str(HEX[usize::from((unit >> 12) & 0x0F)]);
    out.push_str(HEX[usize::from((unit >> 8) & 0x0F)]);
    out.push_str(HEX[usize::from((unit >> 4) & 0x0F)]);
    out.push_str(HEX[usize::from(unit & 0x0F)]);
    out.push('_');
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PsrpEncodedChar {
    PassThrough(char),
    SingleUnit(u16),
    SurrogatePair(u16, u16),
}

fn encode_psrp_char(ch: char) -> Result<PsrpEncodedChar, WinRmError> {
    let code = u32::from(ch);
    if code > 0xFFFF {
        let mut units = [0u16; 2];
        let _ = ch.encode_utf16(&mut units);
        Ok(PsrpEncodedChar::SurrogatePair(units[0], units[1]))
    } else if ch.is_control() || !crate::xml::is_valid_xml_char(ch) {
        let unit = u16::try_from(code)
            .map_err(|_| WinRmError::Psrp("PSRP BMP code unit conversion overflow"))?;
        Ok(PsrpEncodedChar::SingleUnit(unit))
    } else {
        Ok(PsrpEncodedChar::PassThrough(ch))
    }
}

fn decode_psrp_escape_at(bytes: &[u8]) -> Result<Option<(char, usize)>, WinRmError> {
    if let Some(unit) = is_psrp_escape_at(bytes) {
        if (0xD800..=0xDBFF).contains(&unit) {
            let Some(low) = is_psrp_escape_at(&bytes[7..]) else {
                return Err(WinRmError::Psrp(
                    "unpaired UTF-16 high surrogate in PSRP string escape",
                ));
            };
            if !(0xDC00..=0xDFFF).contains(&low) {
                return Err(WinRmError::Psrp(
                    "UTF-16 high surrogate not followed by low surrogate in PSRP string escape",
                ));
            }
            let scalar = 0x1_0000u32 + (u32::from(unit - 0xD800) << 10) + u32::from(low - 0xDC00);
            let ch = char::from_u32(scalar).ok_or(WinRmError::Psrp(
                "invalid combined UTF-16 surrogate scalar in PSRP string escape",
            ))?;
            return Ok(Some((ch, 14)));
        }
        if (0xDC00..=0xDFFF).contains(&unit) {
            return Err(WinRmError::Psrp(
                "unpaired UTF-16 low surrogate in PSRP string escape",
            ));
        }
        let ch = char::from_u32(u32::from(unit))
            .ok_or(WinRmError::Psrp("invalid BMP scalar in PSRP string escape"))?;
        return Ok(Some((ch, 7)));
    }
    if let Some(scalar) = parse_psrp_escape_8(bytes) {
        let ch = char::from_u32(scalar).ok_or(WinRmError::Psrp(
            "invalid 8-hex Unicode scalar in PSRP string escape",
        ))?;
        return Ok(Some((ch, 11)));
    }
    Ok(None)
}

fn decode_psrp_escape_at_lossy(bytes: &[u8]) -> Option<(char, usize)> {
    if let Some(unit) = is_psrp_escape_at(bytes) {
        if (0xD800..=0xDBFF).contains(&unit) {
            if let Some(low) = is_psrp_escape_at(&bytes[7..])
                && (0xDC00..=0xDFFF).contains(&low)
            {
                let scalar =
                    0x1_0000u32 + (u32::from(unit - 0xD800) << 10) + u32::from(low - 0xDC00);
                return Some((char::from_u32(scalar).unwrap_or('\u{FFFD}'), 14));
            }
            return Some(('\u{FFFD}', 7));
        }
        if (0xDC00..=0xDFFF).contains(&unit) {
            return Some(('\u{FFFD}', 7));
        }
        return Some((char::from_u32(u32::from(unit)).unwrap_or('\u{FFFD}'), 7));
    }
    if let Some(scalar) = parse_psrp_escape_8(bytes) {
        return Some((char::from_u32(scalar).unwrap_or('\u{FFFD}'), 11));
    }
    None
}

fn encode_psrp_step(rest: &str) -> Option<Result<(PsrpEncodedChar, usize), WinRmError>> {
    let ch = rest.chars().next()?;
    if ch == '_' && matches!(rest.as_bytes().get(1), Some(b'x' | b'X')) {
        // Advance by 1 byte so overlapping chains like `_x005F_x0041_` protect every `_`.
        return Some(Ok((PsrpEncodedChar::SingleUnit(0x005F), 1)));
    }
    Some(encode_psrp_char(ch).map(|enc| (enc, ch.len_utf8())))
}

/// Encode `raw` according to `[MS-PSRP]` §2.2.5.3.1 string encoding (`_xHHHH_`) prior to XML
/// character-entity escaping.
///
/// Escapes:
/// - Leading `_` of every `_x` or `_X` sequence (`_x005F_`) so peer decoders (`XmlConvert.DecodeName`
///   4-hex `_xHHHH_` and 8-hex `_xHHHHHHHH_` forms, upper- or lowercase) preserve literal
///   escape-shaped payloads verbatim without delimiter injection;
/// - Control characters (`U+0000..=U+001F`, `U+007F..=U+009F`) and non-XML-1.0 characters
///   (`U+FFFE`, `U+FFFF`);
/// - Supplementary Unicode scalars (`U+10000..=U+10FFFF`) as UTF-16 surrogate pairs
///   (`_xHHHH__xLLLL_`).
///
/// # Errors
///
/// Returns [`WinRmError::Psrp`] if the encoded string exceeds [`crate::xml::MAX_XML_TEXT_BYTES`].
pub fn encode_psrp_string(raw: &str) -> Result<String, WinRmError> {
    if raw.len() > crate::xml::MAX_XML_TEXT_BYTES {
        return Err(WinRmError::Psrp(
            "PSRP input string exceeds MAX_XML_TEXT_BYTES",
        ));
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(step) = encode_psrp_step(rest) {
        let (enc, consumed) = step?;
        match enc {
            PsrpEncodedChar::SingleUnit(unit) => push_psrp_code_unit(&mut out, unit)?,
            PsrpEncodedChar::SurrogatePair(hi, lo) => {
                push_psrp_code_unit(&mut out, hi)?;
                push_psrp_code_unit(&mut out, lo)?;
            }
            PsrpEncodedChar::PassThrough(c) => {
                if out.len().saturating_add(c.len_utf8()) > crate::xml::MAX_XML_TEXT_BYTES {
                    return Err(WinRmError::Psrp(
                        "PSRP encoded string exceeds MAX_XML_TEXT_BYTES",
                    ));
                }
                out.push(c);
            }
        }
        rest = &rest[consumed..];
    }
    Ok(out)
}

/// Decode a `[MS-PSRP]` §2.2.5.3.1 `_xHHHH_` / `_xHHHHHHHH_`-escaped CLIXML string (already
/// XML-unescaped).
///
/// Reconstructs UTF-16 surrogate pairs (`_xD800..=DBFF__xDC00..=DFFF_`), decodes 8-hex scalar
/// escapes (`_[xX]HHHHHHHH_`), and fails closed on unpaired surrogates, invalid scalars, or
/// oversized outputs.
///
/// # Errors
///
/// Returns [`WinRmError::Psrp`] on unpaired UTF-16 surrogates, invalid 8-hex scalars, or strings
/// exceeding [`crate::xml::MAX_XML_TEXT_BYTES`].
pub fn decode_psrp_string(encoded: &str) -> Result<String, WinRmError> {
    if encoded.len() > crate::xml::MAX_XML_TEXT_BYTES {
        return Err(WinRmError::Psrp(
            "PSRP encoded string exceeds MAX_XML_TEXT_BYTES",
        ));
    }
    let mut out = String::with_capacity(encoded.len());
    let mut rest = encoded;
    while let Some(ch) = rest.chars().next() {
        if let Some((decoded, consumed)) = decode_psrp_escape_at(rest.as_bytes())? {
            out.push(decoded);
            rest = &rest[consumed..];
        } else {
            out.push(ch);
            rest = &rest[ch.len_utf8()..];
        }
    }
    Ok(out)
}

/// Decode a `[MS-PSRP]` §2.2.5.3.1 CLIXML diagnostic/informational string, substituting
/// `U+FFFD` for unpaired UTF-16 surrogates or invalid 8-hex Unicode scalars while still enforcing
/// [`crate::xml::MAX_XML_TEXT_BYTES`].
///
/// Used for non-authoritative informational and non-terminating error records so Windows UTF-16
/// filenames or diagnostic strings containing lone surrogates do not abort pipeline completion.
///
/// # Errors
///
/// Returns [`WinRmError::Psrp`] if `encoded` exceeds [`crate::xml::MAX_XML_TEXT_BYTES`].
pub(crate) fn decode_psrp_string_lossy(encoded: &str) -> Result<String, WinRmError> {
    if encoded.len() > crate::xml::MAX_XML_TEXT_BYTES {
        return Err(WinRmError::Psrp(
            "PSRP encoded string exceeds MAX_XML_TEXT_BYTES",
        ));
    }
    let mut out = String::with_capacity(encoded.len());
    let mut rest = encoded;
    while let Some(ch) = rest.chars().next() {
        if let Some((decoded, consumed)) = decode_psrp_escape_at_lossy(rest.as_bytes()) {
            out.push(decoded);
            rest = &rest[consumed..];
        } else {
            out.push(ch);
            rest = &rest[ch.len_utf8()..];
        }
    }
    Ok(out)
}

/// Single decoded `[MS-PSRP]` binary fragment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsrpFragment {
    /// Strictly positive (`>= 1`) object identifier.
    pub object_id: u64,
    /// Zero-based sequential fragment index within `object_id`.
    pub fragment_id: u64,
    /// Bitmask of [`PSRP_FLAG_START`] (`0x01`) and [`PSRP_FLAG_END`] (`0x02`).
    pub flags: u8,
    /// Raw fragment payload bytes (non-empty, `<= MAX_PSRP_FRAGMENT_BYTES`).
    pub data: Vec<u8>,
}

impl PsrpFragment {
    /// Returns `true` iff the `START` (`0x01`) flag bit is set.
    #[must_use]
    pub const fn is_start(&self) -> bool {
        (self.flags & PSRP_FLAG_START) != 0
    }

    /// Returns `true` iff the `END` (`0x02`) flag bit is set.
    #[must_use]
    pub const fn is_end(&self) -> bool {
        (self.flags & PSRP_FLAG_END) != 0
    }

    /// Validate fragment header invariants and encode into wire bytes (big-endian header + blob).
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Psrp`] if `object_id == 0`, reserved flag bits are set, `data` is
    /// empty or exceeds [`MAX_INBOUND_PSRP_FRAGMENT_BYTES`], or `START` is set on
    /// `fragment_id > 0`.
    pub fn encode(&self) -> Result<Vec<u8>, WinRmError> {
        validate_fragment_header(
            self.object_id,
            self.fragment_id,
            self.flags,
            self.data.len(),
            MAX_INBOUND_PSRP_FRAGMENT_BYTES,
        )?;
        let blob_len = u32::try_from(self.data.len())
            .map_err(|_| WinRmError::Psrp("psrp fragment length exceeds u32"))?;
        let mut out = Vec::with_capacity(PSRP_FRAGMENT_HEADER_BYTES + self.data.len());
        out.extend_from_slice(&self.object_id.to_be_bytes());
        out.extend_from_slice(&self.fragment_id.to_be_bytes());
        out.push(self.flags);
        out.extend_from_slice(&blob_len.to_be_bytes());
        out.extend_from_slice(&self.data);
        Ok(out)
    }

    /// Decode a single fragment from `bytes`, rejecting truncation or trailing bytes.
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Psrp`] if the frame is truncated, has trailing bytes, or violates
    /// fragment header invariants.
    pub fn decode_single(bytes: &[u8]) -> Result<Self, WinRmError> {
        let (frag, consumed) = decode_fragment_prefix(bytes, MAX_INBOUND_PSRP_FRAGMENT_BYTES)?;
        if consumed != bytes.len() {
            return Err(WinRmError::Psrp(
                "trailing bytes after single psrp fragment",
            ));
        }
        Ok(frag)
    }
}

/// Validate `[MS-PSRP]` fragment header fields.
pub(crate) fn validate_fragment_header(
    object_id: u64,
    fragment_id: u64,
    flags: u8,
    blob_len: usize,
    max_fragment_bytes: usize,
) -> Result<(), WinRmError> {
    if object_id == 0 {
        return Err(WinRmError::Psrp("psrp fragment object_id must be >= 1"));
    }
    if (flags & !PSRP_VALID_FLAGS_MASK) != 0 {
        return Err(WinRmError::Psrp(
            "psrp fragment has non-zero reserved flag bits",
        ));
    }
    if fragment_id == 0 && (flags & PSRP_FLAG_START) == 0 {
        return Err(WinRmError::Psrp("psrp fragment 0 must set START flag"));
    }
    if fragment_id > 0 && (flags & PSRP_FLAG_START) != 0 {
        return Err(WinRmError::Psrp(
            "psrp fragment_id > 0 must not set START flag",
        ));
    }
    if blob_len == 0 || blob_len > max_fragment_bytes {
        return Err(WinRmError::Psrp("psrp fragment blob length out of bounds"));
    }
    Ok(())
}

/// Decode one fragment from the front of `bytes`, returning `(fragment, consumed_bytes)`.
pub(crate) fn decode_fragment_prefix(
    bytes: &[u8],
    max_fragment_bytes: usize,
) -> Result<(PsrpFragment, usize), WinRmError> {
    if bytes.len() < PSRP_FRAGMENT_HEADER_BYTES {
        return Err(WinRmError::Psrp("truncated psrp fragment header"));
    }
    let object_id = u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let fragment_id = u64::from_be_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    let flags = bytes[16];
    let blob_len_u32 = u32::from_be_bytes([bytes[17], bytes[18], bytes[19], bytes[20]]);
    let blob_len = usize::try_from(blob_len_u32)
        .map_err(|_| WinRmError::Psrp("psrp fragment blob length overflow"))?;
    validate_fragment_header(object_id, fragment_id, flags, blob_len, max_fragment_bytes)?;
    let end = PSRP_FRAGMENT_HEADER_BYTES
        .checked_add(blob_len)
        .ok_or(WinRmError::Psrp("psrp fragment total length overflow"))?;
    if bytes.len() < end {
        return Err(WinRmError::Psrp("truncated psrp fragment payload"));
    }
    Ok((
        PsrpFragment {
            object_id,
            fragment_id,
            flags,
            data: bytes[PSRP_FRAGMENT_HEADER_BYTES..end].to_vec(),
        },
        end,
    ))
}

/// Decode a concatenated stream of one or more PSRP fragments from a WS-Man stream chunk.
///
/// # Errors
///
/// Returns [`WinRmError::Psrp`] if the stream is empty, truncated, exceeds
/// [`MAX_FRAGMENTS_PER_STREAM_CHUNK`], or contains an invalid fragment.
pub fn decode_fragment_stream(bytes: &[u8]) -> Result<Vec<PsrpFragment>, WinRmError> {
    if bytes.is_empty() {
        return Err(WinRmError::Psrp("empty psrp fragment stream"));
    }
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        if out.len() >= MAX_FRAGMENTS_PER_STREAM_CHUNK {
            return Err(WinRmError::Psrp(
                "psrp fragment stream exceeds fragment cap",
            ));
        }
        let (frag, consumed) =
            decode_fragment_prefix(&bytes[offset..], MAX_INBOUND_PSRP_FRAGMENT_BYTES)?;
        out.push(frag);
        offset += consumed;
    }
    Ok(out)
}

/// Deterministic PSRP message fragmenter splitting an encoded PSRP message into bounded fragments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PsrpFragmenter {
    max_fragment_bytes: usize,
}

impl PsrpFragmenter {
    /// Construct a fragmenter with `max_fragment_bytes` in `1..=MAX_PSRP_FRAGMENT_BYTES`.
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Validation`] if `max_fragment_bytes == 0` or exceeds
    /// [`MAX_PSRP_FRAGMENT_BYTES`].
    pub fn new(max_fragment_bytes: usize) -> Result<Self, WinRmError> {
        if max_fragment_bytes == 0 || max_fragment_bytes > MAX_PSRP_FRAGMENT_BYTES {
            return Err(WinRmError::Validation(
                "psrp max_fragment_bytes must be within 1..=MAX_PSRP_FRAGMENT_BYTES",
            ));
        }
        Ok(Self { max_fragment_bytes })
    }

    /// Fragment `message_bytes` under `object_id` (`>= 1`).
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Psrp`] if `object_id == 0`, `message_bytes` is empty or exceeds
    /// [`MAX_PSRP_MESSAGE_BYTES`], or requires more than [`MAX_FRAGMENTS_PER_OBJECT`] fragments.
    pub fn fragment(
        &self,
        object_id: u64,
        message_bytes: &[u8],
    ) -> Result<Vec<PsrpFragment>, WinRmError> {
        if object_id == 0 {
            return Err(WinRmError::Psrp("psrp fragmenter object_id must be >= 1"));
        }
        if message_bytes.is_empty() || message_bytes.len() > MAX_PSRP_MESSAGE_BYTES {
            return Err(WinRmError::Psrp(
                "psrp message payload length must be within 1..=MAX_PSRP_MESSAGE_BYTES",
            ));
        }
        let chunks: Vec<&[u8]> = message_bytes.chunks(self.max_fragment_bytes).collect();
        let total_chunks = u64::try_from(chunks.len())
            .map_err(|_| WinRmError::Psrp("psrp fragment count overflow"))?;
        if total_chunks > MAX_FRAGMENTS_PER_OBJECT {
            return Err(WinRmError::Psrp(
                "psrp message requires more fragments than MAX_FRAGMENTS_PER_OBJECT",
            ));
        }
        let last_idx = chunks.len() - 1;
        let mut out = Vec::with_capacity(chunks.len());
        for (idx, chunk) in chunks.into_iter().enumerate() {
            let mut flags = 0u8;
            if idx == 0 {
                flags |= PSRP_FLAG_START;
            }
            if idx == last_idx {
                flags |= PSRP_FLAG_END;
            }
            let fragment_id =
                u64::try_from(idx).map_err(|_| WinRmError::Psrp("psrp fragment index overflow"))?;
            out.push(PsrpFragment {
                object_id,
                fragment_id,
                flags,
                data: chunk.to_vec(),
            });
        }
        Ok(out)
    }
}

#[derive(Debug, Clone)]
struct InflightObject {
    next_fragment_id: u64,
    buf: Vec<u8>,
}

/// Memory-bounded stateful `[MS-PSRP]` fragment reassembler.
///
/// Enforces:
/// - Strict sequential `fragment_id` starting at `0` with `START` set only on `0`.
/// - Hard ceilings on in-flight objects, fragments per object, reassembled message bytes, and
///   total buffered bytes across all objects.
/// - Replay/injection prevention: once an `object_id` completes, any further fragment with that
///   `object_id` is rejected.
/// - Bounded out-of-order completion and sliding-fence retirement: out-of-order completion within
///   [`MAX_COMPLETED_OBJECT_HISTORY`] (`4_096`) objects above the retired frontier is tracked
///   explicitly. When the above-frontier window reaches capacity without any stalled in-flight
///   object below the oldest completed entry, the monotonic retired fence slides forward to that
///   oldest completed object (permanently retiring any skipped gap IDs below it) so long-lived
///   sessions with sparse or skipped peer IDs stay bounded in memory while rejecting every replay.
///   If an active in-flight object sits below that fence, the reassembler fails closed rather than
///   corrupting or prematurely retiring the in-flight object.
#[derive(Debug, Clone)]
pub struct PsrpReassembler {
    max_inflight_objects: usize,
    max_fragments_per_object: u64,
    max_message_bytes: usize,
    max_total_buffer_bytes: usize,
    max_completed_history: usize,
    total_buffered_bytes: usize,
    inflight: Vec<(u64, InflightObject)>,
    retired_through: u64,
    completed_above_frontier: VecDeque<u64>,
}

impl Default for PsrpReassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl PsrpReassembler {
    /// Construct a reassembler with the normative production resource ceilings.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(
            MAX_INFLIGHT_OBJECTS,
            MAX_FRAGMENTS_PER_OBJECT,
            MAX_PSRP_MESSAGE_BYTES,
            MAX_REASSEMBLER_BUFFER_BYTES,
        )
    }

    /// Construct a reassembler with explicit tight ceilings (used in tests and Kani proofs).
    #[must_use]
    pub fn with_limits(
        max_inflight_objects: usize,
        max_fragments_per_object: u64,
        max_message_bytes: usize,
        max_total_buffer_bytes: usize,
    ) -> Self {
        Self::with_limits_and_history(
            max_inflight_objects,
            max_fragments_per_object,
            max_message_bytes,
            max_total_buffer_bytes,
            MAX_COMPLETED_OBJECT_HISTORY,
        )
    }

    #[must_use]
    pub(crate) fn with_limits_and_history(
        max_inflight_objects: usize,
        max_fragments_per_object: u64,
        max_message_bytes: usize,
        max_total_buffer_bytes: usize,
        max_completed_history: usize,
    ) -> Self {
        Self {
            max_inflight_objects,
            max_fragments_per_object,
            max_message_bytes,
            max_total_buffer_bytes,
            max_completed_history,
            total_buffered_bytes: 0,
            inflight: Vec::with_capacity(max_inflight_objects.min(4)),
            retired_through: 0,
            completed_above_frontier: VecDeque::with_capacity(max_completed_history.min(4)),
        }
    }

    /// Number of currently buffered bytes across all in-flight objects.
    #[must_use]
    pub const fn buffered_bytes(&self) -> usize {
        self.total_buffered_bytes
    }

    /// Number of currently in-flight incomplete objects.
    #[must_use]
    pub fn inflight_count(&self) -> usize {
        self.inflight.len()
    }

    fn is_completed_or_retired(&self, object_id: u64) -> bool {
        object_id <= self.retired_through
            || self
                .completed_above_frontier
                .binary_search(&object_id)
                .is_ok()
    }

    /// Push one decoded [`PsrpFragment`]. Returns `Ok(Some(reassembled_bytes))` once the final
    /// `END` fragment completes the object, or `Ok(None)` while additional fragments are awaited.
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Psrp`] on header violation, duplicate/replayed/out-of-order
    /// fragments, or any resource ceiling breach.
    pub fn push(&mut self, frag: PsrpFragment) -> Result<Option<Vec<u8>>, WinRmError> {
        validate_fragment_header(
            frag.object_id,
            frag.fragment_id,
            frag.flags,
            frag.data.len(),
            MAX_INBOUND_PSRP_FRAGMENT_BYTES,
        )?;
        if self.is_completed_or_retired(frag.object_id) {
            return Err(WinRmError::Psrp(
                "psrp fragment received for already completed object_id",
            ));
        }
        if frag.fragment_id >= self.max_fragments_per_object {
            return Err(WinRmError::Psrp(
                "psrp fragment_id exceeds max_fragments_per_object",
            ));
        }

        if frag.is_start() {
            if self
                .inflight
                .iter()
                .any(|(obj_id, _)| *obj_id == frag.object_id)
            {
                return Err(WinRmError::Psrp(
                    "duplicate psrp START fragment for object_id",
                ));
            }
            if frag.data.len() > self.max_message_bytes {
                return Err(WinRmError::Psrp(
                    "psrp single fragment exceeds max_message_bytes",
                ));
            }
            if frag.is_end() {
                self.record_completed(frag.object_id)?;
                return Ok(Some(frag.data));
            }
            if self.inflight.len() >= self.max_inflight_objects {
                return Err(WinRmError::Psrp(
                    "psrp reassembler exceeded max_inflight_objects",
                ));
            }
            let new_total = self
                .total_buffered_bytes
                .checked_add(frag.data.len())
                .ok_or(WinRmError::Psrp("psrp reassembler buffer size overflow"))?;
            if new_total > self.max_total_buffer_bytes {
                return Err(WinRmError::Psrp(
                    "psrp reassembler exceeded max_total_buffer_bytes",
                ));
            }
            self.total_buffered_bytes = new_total;
            self.inflight.push((
                frag.object_id,
                InflightObject {
                    next_fragment_id: 1,
                    buf: frag.data,
                },
            ));
            return Ok(None);
        }

        let Some(pos) = self
            .inflight
            .iter()
            .position(|(obj_id, _)| *obj_id == frag.object_id)
        else {
            return Err(WinRmError::Psrp(
                "psrp continuation fragment for unknown object_id",
            ));
        };
        let existing = &self.inflight[pos].1;
        if frag.fragment_id != existing.next_fragment_id {
            return Err(WinRmError::Psrp(
                "psrp out-of-order or duplicate fragment_id",
            ));
        }
        let next_obj_len = existing
            .buf
            .len()
            .checked_add(frag.data.len())
            .ok_or(WinRmError::Psrp("psrp object size overflow"))?;
        if next_obj_len > self.max_message_bytes {
            return Err(WinRmError::Psrp(
                "psrp reassembled object exceeds max_message_bytes",
            ));
        }

        if frag.is_end() {
            self.record_completed(frag.object_id)?;
            let (_, mut completed) = self.inflight.swap_remove(pos);
            self.total_buffered_bytes = self
                .total_buffered_bytes
                .saturating_sub(completed.buf.len());
            completed.buf.extend_from_slice(&frag.data);
            return Ok(Some(completed.buf));
        }

        let next_total = self
            .total_buffered_bytes
            .checked_add(frag.data.len())
            .ok_or(WinRmError::Psrp("psrp reassembler buffer size overflow"))?;
        if next_total > self.max_total_buffer_bytes {
            return Err(WinRmError::Psrp(
                "psrp reassembler exceeded max_total_buffer_bytes",
            ));
        }

        let entry = &mut self.inflight[pos].1;
        entry.buf.extend_from_slice(&frag.data);
        entry.next_fragment_id += 1;
        self.total_buffered_bytes = next_total;
        Ok(None)
    }

    fn insert_above_frontier(&mut self, object_id: u64) {
        if let Err(idx) = self.completed_above_frontier.binary_search(&object_id) {
            self.completed_above_frontier.insert(idx, object_id);
        }
    }

    fn advance_retired_frontier(&mut self) {
        while let Some(&front) = self.completed_above_frontier.front() {
            if front != self.retired_through.saturating_add(1) {
                break;
            }
            let _ = self.completed_above_frontier.pop_front();
            self.retired_through = front;
        }
    }

    fn record_completed(&mut self, object_id: u64) -> Result<(), WinRmError> {
        if object_id == self.retired_through.saturating_add(1) {
            self.retired_through = object_id;
            self.advance_retired_frontier();
            return Ok(());
        }
        if self.completed_above_frontier.len() >= self.max_completed_history {
            let oldest = self
                .completed_above_frontier
                .front()
                .copied()
                .map_or(object_id, |first| first.min(object_id));
            if self.inflight.iter().any(|(id, _)| *id < oldest) {
                return Err(WinRmError::Psrp(
                    "psrp reassembler completed object history ceiling reached with stalled in-flight object",
                ));
            }
            self.retired_through = oldest;
            if self.completed_above_frontier.front().copied() == Some(oldest) {
                let _ = self.completed_above_frontier.pop_front();
            }
            if object_id > oldest {
                self.insert_above_frontier(object_id);
            }
            self.advance_retired_frontier();
            return Ok(());
        }
        self.insert_above_frontier(object_id);
        self.advance_retired_frontier();
        Ok(())
    }
}

/// Decoded `[MS-PSRP]` message with its validated 40-byte little-endian header and pre-parsed
/// UTF-8 CLIXML payload.
///
/// Both [`PsrpMessage::new`] and [`PsrpMessage::decode`] validate header bounds and parse the
/// hardened DTD-free CLIXML document once, storing the resulting [`XmlDocument`] so state machines
/// inspect the parsed tree without reparsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsrpMessage {
    destination: u32,
    message_type: u32,
    rpid: [u8; 16],
    pid: [u8; 16],
    data_xml: String,
    xml: XmlDocument,
}

impl PsrpMessage {
    /// Construct a validated [`PsrpMessage`], enforcing destination, byte-size, and hardened XML
    /// invariants up front.
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Psrp`] if `destination` is invalid or total wire size exceeds
    /// [`MAX_PSRP_MESSAGE_BYTES`], or [`WinRmError::Xml`] if `data_xml` fails hardened parsing.
    pub fn new(
        destination: u32,
        message_type: u32,
        rpid: [u8; 16],
        pid: [u8; 16],
        data_xml: String,
    ) -> Result<Self, WinRmError> {
        if destination != PSRP_DESTINATION_CLIENT && destination != PSRP_DESTINATION_SERVER {
            return Err(WinRmError::Psrp("invalid psrp message destination"));
        }
        let total = PSRP_MESSAGE_HEADER_BYTES
            .checked_add(data_xml.len())
            .ok_or(WinRmError::Psrp("psrp message size overflow"))?;
        if total > MAX_PSRP_MESSAGE_BYTES {
            return Err(WinRmError::Psrp(
                "psrp message exceeds MAX_PSRP_MESSAGE_BYTES",
            ));
        }
        let xml = parse_document_without_bom(data_xml.as_bytes())?;
        Ok(Self {
            destination,
            message_type,
            rpid,
            pid,
            data_xml,
            xml,
        })
    }

    /// Destination (`1` = Client, `2` = Server).
    #[must_use]
    pub const fn destination(&self) -> u32 {
        self.destination
    }

    /// `[MS-PSRP]` message type identifier.
    #[must_use]
    pub const fn message_type(&self) -> u32 {
        self.message_type
    }

    /// RunspacePool GUID (16 bytes; all-zero for session-scoped `SESSION_CAPABILITY`).
    #[must_use]
    pub const fn rpid(&self) -> [u8; 16] {
        self.rpid
    }

    /// Pipeline GUID (16 bytes; all-zero for RunspacePool-level and session-scoped messages).
    #[must_use]
    pub const fn pid(&self) -> [u8; 16] {
        self.pid
    }

    /// UTF-8 CLIXML payload text (without BOM).
    #[must_use]
    pub fn data_xml(&self) -> &str {
        &self.data_xml
    }

    /// Borrow the pre-parsed hardened [`XmlDocument`] for this message's CLIXML payload.
    #[must_use]
    pub const fn xml_document(&self) -> &XmlDocument {
        &self.xml
    }

    /// Encode this validated PSRP message into raw binary wire bytes (40-byte LE header + UTF-8
    /// XML).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let total = PSRP_MESSAGE_HEADER_BYTES.saturating_add(self.data_xml.len());
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&self.destination.to_le_bytes());
        out.extend_from_slice(&self.message_type.to_le_bytes());
        out.extend_from_slice(&self.rpid);
        out.extend_from_slice(&self.pid);
        out.extend_from_slice(self.data_xml.as_bytes());
        out
    }

    /// Decode a reassembled PSRP message, stripping an optional UTF-8 BOM and parsing the payload
    /// once as hardened DTD-free XML.
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Psrp`] or [`WinRmError::Xml`] if the header is truncated/invalid or
    /// the XML payload fails hardened parsing.
    pub fn decode(bytes: &[u8]) -> Result<Self, WinRmError> {
        if bytes.len() < PSRP_MESSAGE_HEADER_BYTES {
            return Err(WinRmError::Psrp("truncated psrp message header"));
        }
        if bytes.len() > MAX_PSRP_MESSAGE_BYTES {
            return Err(WinRmError::Psrp(
                "psrp message exceeds MAX_PSRP_MESSAGE_BYTES",
            ));
        }
        let destination = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let message_type = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let mut rpid = [0u8; 16];
        rpid.copy_from_slice(&bytes[8..24]);
        let mut pid = [0u8; 16];
        pid.copy_from_slice(&bytes[24..40]);

        let raw_xml = &bytes[PSRP_MESSAGE_HEADER_BYTES..];
        let stripped = raw_xml.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw_xml);
        let data_xml = std::str::from_utf8(stripped)
            .map_err(|_| WinRmError::Psrp("psrp message XML payload is not valid UTF-8"))?
            .to_owned();
        Self::new(destination, message_type, rpid, pid, data_xml)
    }
}

/// `[MS-PSRP]` RunspacePool lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RunspacePoolState {
    /// RunspacePool created locally but `Create` has not been sent.
    BeforeOpen,
    /// `SESSION_CAPABILITY` + `INIT_RUNSPACEPOOL` sent; awaiting server capability & `Opened`.
    Opening,
    /// RunspacePool negotiated and open for typed pipelines.
    Opened,
    /// Closing in progress.
    Closing,
    /// Cleanly closed.
    Closed,
    /// Faulted / broken on peer or protocol error.
    Broken,
}

/// Strict `[MS-PSRP]` RunspacePool state machine bound to a single `rpid`.
///
/// Accepts the standard fresh-creation server sequence:
/// `SESSION_CAPABILITY` (`0x00010002`, with all-zero `rpid` per `[MS-PSRP]` §3.2.5.4.1.2) ->
/// optional `APPLICATION_PRIVATE_DATA` (`0x00021009`) -> `RUNSPACEPOOL_STATE(Opened)`.
///
/// Reconnect/reattach lifecycle messages (`RUNSPACEPOOL_INIT_DATA`, `0x0002100B`) and interactive
/// host callbacks (`RUNSPACEPOOL_HOST_CALL`, `0x00021100`) are explicitly rejected with distinct
/// errors because this connector creates fresh non-interactive runspace pools.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunspacePoolFsm {
    rpid: [u8; 16],
    state: RunspacePoolState,
    peer_capability_seen: bool,
    peer_protocol_version: Option<(u16, u16)>,
    application_private_data_seen: bool,
    application_private_data_xml: Option<String>,
}

impl RunspacePoolFsm {
    /// Create a new RunspacePool FSM in [`RunspacePoolState::BeforeOpen`].
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Validation`] if `rpid` is the all-zero GUID.
    pub fn new(rpid: [u8; 16]) -> Result<Self, WinRmError> {
        if rpid == [0u8; 16] {
            return Err(WinRmError::Validation("psrp rpid must not be all-zero"));
        }
        Ok(Self {
            rpid,
            state: RunspacePoolState::BeforeOpen,
            peer_capability_seen: false,
            peer_protocol_version: None,
            application_private_data_seen: false,
            application_private_data_xml: None,
        })
    }

    /// Bound RunspacePool GUID.
    #[must_use]
    pub const fn rpid(&self) -> [u8; 16] {
        self.rpid
    }

    /// Current lifecycle state.
    #[must_use]
    pub const fn state(&self) -> RunspacePoolState {
        self.state
    }

    /// Negotiated peer PSRP protocol version `(major, minor)` once `SESSION_CAPABILITY` is seen.
    #[must_use]
    pub const fn peer_protocol_version(&self) -> Option<(u16, u16)> {
        self.peer_protocol_version
    }

    /// Bounded CLIXML payload received in `APPLICATION_PRIVATE_DATA`, if the peer sent one during
    /// RunspacePool opening.
    #[must_use]
    pub fn application_private_data_xml(&self) -> Option<&str> {
        self.application_private_data_xml.as_deref()
    }

    /// Transition `BeforeOpen -> Opening` when `SESSION_CAPABILITY` + `INIT_RUNSPACEPOOL` are
    /// dispatched.
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Psrp`] if the pool is not in `BeforeOpen`.
    pub fn begin_open(&mut self) -> Result<(), WinRmError> {
        if self.state != RunspacePoolState::BeforeOpen {
            return Err(WinRmError::Psrp(
                "runspace pool can only open from BeforeOpen",
            ));
        }
        self.state = RunspacePoolState::Opening;
        Ok(())
    }

    /// Process a server-to-client RunspacePool message (`pid` must be all-zero; `SESSION_CAPABILITY`
    /// requires all-zero `rpid` per `[MS-PSRP]` §3.2.5.4.1.2, while all pool-scoped messages must
    /// match `self.rpid`).
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Psrp`] if destination, `rpid`, `pid`, protocol version (`< 2.3`),
    /// payload ceiling, or state transition is invalid.
    pub fn apply_server_message(&mut self, msg: &PsrpMessage) -> Result<(), WinRmError> {
        if msg.destination() != PSRP_DESTINATION_CLIENT {
            return Err(WinRmError::Psrp(
                "expected client-bound psrp runspace pool message",
            ));
        }
        if msg.pid() != [0u8; 16] {
            return Err(WinRmError::Psrp(
                "runspace pool message must carry all-zero pid",
            ));
        }
        let doc = msg.xml_document();
        match msg.message_type() {
            PSRP_MSG_SESSION_CAPABILITY => {
                if msg.rpid() != [0u8; 16] {
                    return Err(WinRmError::Psrp(
                        "SESSION_CAPABILITY must carry all-zero rpid",
                    ));
                }
                if self.state != RunspacePoolState::Opening || self.peer_capability_seen {
                    return Err(WinRmError::Psrp(
                        "unexpected SESSION_CAPABILITY outside initial Opening state",
                    ));
                }
                let ver_str = extract_top_level_clixml_member(doc, "Version", "protocolversion")
                    .map_err(|_| WinRmError::Psrp("SESSION_CAPABILITY invalid protocolversion"))?;
                let (major, minor) = parse_protocol_version(ver_str)?;
                if (major, minor) < (2, 3) {
                    self.state = RunspacePoolState::Broken;
                    return Err(WinRmError::Psrp(
                        "peer PSRP protocol version is below minimum 2.3",
                    ));
                }
                self.peer_capability_seen = true;
                self.peer_protocol_version = Some((major, minor));
                Ok(())
            }
            _ => {
                if msg.rpid() != self.rpid {
                    return Err(WinRmError::Psrp("psrp runspace pool rpid mismatch"));
                }
                match msg.message_type() {
                    PSRP_MSG_APPLICATION_PRIVATE_DATA => {
                        if self.state != RunspacePoolState::Opening || !self.peer_capability_seen {
                            return Err(WinRmError::Psrp(
                                "APPLICATION_PRIVATE_DATA received outside post-capability Opening state",
                            ));
                        }
                        if self.application_private_data_seen {
                            return Err(WinRmError::Psrp(
                                "duplicate APPLICATION_PRIVATE_DATA during runspace pool open",
                            ));
                        }
                        if msg.data_xml().len() > MAX_APPLICATION_PRIVATE_DATA_BYTES {
                            return Err(WinRmError::Psrp(
                                "APPLICATION_PRIVATE_DATA exceeds MAX_APPLICATION_PRIVATE_DATA_BYTES",
                            ));
                        }
                        self.application_private_data_seen = true;
                        self.application_private_data_xml = Some(msg.data_xml().to_owned());
                        Ok(())
                    }
                    PSRP_MSG_RUNSPACEPOOL_INIT_DATA => Err(WinRmError::Psrp(
                        "RUNSPACEPOOL_INIT_DATA is unsupported during fresh runspace pool creation",
                    )),
                    PSRP_MSG_RUNSPACEPOOL_HOST_CALL => Err(WinRmError::Psrp(
                        "unsupported RUNSPACEPOOL_HOST_CALL interactive host callback",
                    )),
                    PSRP_MSG_RUNSPACEPOOL_STATE => {
                        if matches!(
                            self.state,
                            RunspacePoolState::BeforeOpen
                                | RunspacePoolState::Broken
                                | RunspacePoolState::Closed
                        ) {
                            return Err(WinRmError::Psrp(
                                "RUNSPACEPOOL_STATE received in non-transitionable pool state",
                            ));
                        }
                        let raw_state =
                            extract_top_level_clixml_member(doc, "I32", "RunspaceState").map_err(
                                |_| WinRmError::Psrp("RUNSPACEPOOL_STATE invalid RunspaceState"),
                            )?;
                        let code: u32 = raw_state
                            .trim()
                            .parse()
                            .map_err(|_| WinRmError::Psrp("invalid RunspaceState integer"))?;
                        match code {
                            2 => {
                                // Opened
                                if self.state != RunspacePoolState::Opening
                                    || !self.peer_capability_seen
                                {
                                    return Err(WinRmError::Psrp(
                                        "RUNSPACEPOOL_STATE Opened received before SESSION_CAPABILITY",
                                    ));
                                }
                                self.state = RunspacePoolState::Opened;
                                Ok(())
                            }
                            3 => {
                                // Closed: allowed strictly from Opened or Closing
                                if !matches!(
                                    self.state,
                                    RunspacePoolState::Opened | RunspacePoolState::Closing
                                ) {
                                    return Err(WinRmError::Psrp(
                                        "invalid RUNSPACEPOOL_STATE transition to Closed",
                                    ));
                                }
                                self.state = RunspacePoolState::Closed;
                                Ok(())
                            }
                            4 => {
                                // Closing: allowed strictly from Opened
                                if self.state != RunspacePoolState::Opened {
                                    return Err(WinRmError::Psrp(
                                        "invalid RUNSPACEPOOL_STATE transition to Closing",
                                    ));
                                }
                                self.state = RunspacePoolState::Closing;
                                Ok(())
                            }
                            5 => {
                                self.state = RunspacePoolState::Broken;
                                Err(WinRmError::Psrp(
                                    "remote runspace pool transitioned to Broken",
                                ))
                            }
                            _ => Err(WinRmError::Psrp("unsupported RunspaceState code")),
                        }
                    }
                    _ => Err(WinRmError::Psrp(
                        "unexpected message_type for runspace pool",
                    )),
                }
            }
        }
    }

    /// Assert that the pool is currently [`RunspacePoolState::Opened`].
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Psrp`] if the pool is not open.
    pub fn require_opened(&self) -> Result<(), WinRmError> {
        if self.state != RunspacePoolState::Opened {
            return Err(WinRmError::Psrp("runspace pool is not Opened"));
        }
        Ok(())
    }

    /// Mark the pool closed locally on session release.
    pub fn mark_closed(&mut self) {
        self.state = RunspacePoolState::Closed;
    }
}

/// `[MS-PSRP]` Pipeline lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PipelineState {
    /// Pipeline created locally, not yet running.
    NotStarted,
    /// Pipeline dispatched to peer (`PipelineState == 1`).
    Running,
    /// Pipeline stopping before reaching a terminal state (`PipelineState == 2`).
    Stopping,
    /// Pipeline completed cleanly (`PipelineState == 4`).
    Completed,
    /// Pipeline failed (`PipelineState == 5`).
    Failed,
    /// Pipeline stopped (`PipelineState == 3`).
    Stopped,
}

impl PipelineState {
    /// Returns `true` iff this state is terminal (`Completed`, `Failed`, or `Stopped`).
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Completed | Self::Failed | Self::Stopped)
    }
}

/// Non-output informational stream kind emitted by a running `[MS-PSRP]` pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PipelineInfoStream {
    /// `PROGRESS_RECORD` (`0x00041010`).
    Progress,
    /// `VERBOSE_RECORD` (`0x00041008`).
    Verbose,
    /// `WARNING_RECORD` (`0x00041009`).
    Warning,
    /// `DEBUG_RECORD` (`0x00041007`).
    Debug,
    /// `INFORMATION_RECORD` (`0x00041011`).
    Information,
}

/// Bounded informational record collected from a running `[MS-PSRP]` pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipelineInfoRecord {
    /// Stream origin of this record.
    pub stream: PipelineInfoStream,
    /// PSRP-decoded message text.
    pub message: String,
}

/// Strict `[MS-PSRP]` Pipeline state machine bound to `(rpid, pid)`.
///
/// Accepts `PIPELINE_OUTPUT`, `ERROR_RECORD`, `PIPELINE_STATE`, and bounded informational streams
/// (`PROGRESS_RECORD`, `VERBOSE_RECORD`, `WARNING_RECORD`, `DEBUG_RECORD`, `INFORMATION_RECORD`),
/// applying `[MS-PSRP]` §2.2.5.3.1 string decoding to extracted text. Interactive
/// `PIPELINE_HOST_CALL` (`0x00041100`) messages are rejected with a distinct documented error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipelineFsm {
    rpid: [u8; 16],
    pid: [u8; 16],
    state: PipelineState,
    outputs: Vec<String>,
    error_records: Vec<String>,
    error_bytes: usize,
    dropped_error_records: u64,
    info_records: Vec<PipelineInfoRecord>,
    info_bytes: usize,
    dropped_info_records: u64,
}

impl PipelineFsm {
    /// Create a new pipeline FSM bound to `(rpid, pid)` (both non-zero).
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Validation`] if `rpid` or `pid` is all-zero.
    pub fn new(rpid: [u8; 16], pid: [u8; 16]) -> Result<Self, WinRmError> {
        if rpid == [0u8; 16] || pid == [0u8; 16] {
            return Err(WinRmError::Validation(
                "psrp pipeline rpid and pid must be non-zero",
            ));
        }
        Ok(Self {
            rpid,
            pid,
            state: PipelineState::NotStarted,
            outputs: Vec::new(),
            error_records: Vec::new(),
            error_bytes: 0,
            dropped_error_records: 0,
            info_records: Vec::new(),
            info_bytes: 0,
            dropped_info_records: 0,
        })
    }

    /// Transition `NotStarted -> Running`.
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Psrp`] if not in `NotStarted`.
    pub fn mark_running(&mut self) -> Result<(), WinRmError> {
        if self.state != PipelineState::NotStarted {
            return Err(WinRmError::Psrp("pipeline can only start from NotStarted"));
        }
        self.state = PipelineState::Running;
        Ok(())
    }

    /// Current pipeline state.
    #[must_use]
    pub const fn state(&self) -> PipelineState {
        self.state
    }

    /// Collected PSRP-decoded output strings emitted by `PIPELINE_OUTPUT` messages.
    #[must_use]
    pub fn outputs(&self) -> &[String] {
        &self.outputs
    }

    /// Collected PSRP-decoded error strings emitted by `ERROR_RECORD` messages.
    #[must_use]
    pub fn error_records(&self) -> &[String] {
        &self.error_records
    }

    /// Collected bounded informational stream records (`Progress`/`Verbose`/`Warning`/`Debug`/
    /// `Information`).
    #[must_use]
    pub fn info_records(&self) -> &[PipelineInfoRecord] {
        &self.info_records
    }

    /// Count of informational records dropped after hitting [`MAX_PIPELINE_INFO_RECORDS`] or
    /// [`MAX_PIPELINE_INFO_BYTES`].
    #[must_use]
    pub const fn dropped_info_records(&self) -> u64 {
        self.dropped_info_records
    }

    /// Count of non-terminating `ERROR_RECORD` entries dropped after hitting
    /// [`MAX_PIPELINE_ERROR_RECORDS`] or [`MAX_PIPELINE_ERROR_BYTES`].
    #[must_use]
    pub const fn dropped_error_records(&self) -> u64 {
        self.dropped_error_records
    }

    fn push_info_record(
        &mut self,
        stream: PipelineInfoStream,
        raw_text: &str,
    ) -> Result<(), WinRmError> {
        let message = decode_psrp_string_lossy(raw_text)?;
        let next_bytes = self.info_bytes.saturating_add(message.len());
        if self.info_records.len() >= MAX_PIPELINE_INFO_RECORDS
            || next_bytes > MAX_PIPELINE_INFO_BYTES
        {
            self.dropped_info_records = self.dropped_info_records.saturating_add(1);
            return Ok(());
        }
        self.info_bytes = next_bytes;
        self.info_records
            .push(PipelineInfoRecord { stream, message });
        Ok(())
    }

    fn push_error_record(&mut self, raw_text: &str) -> Result<(), WinRmError> {
        let message = decode_psrp_string_lossy(raw_text)?;
        let next_bytes = self.error_bytes.saturating_add(message.len());
        if self.error_records.len() >= MAX_PIPELINE_ERROR_RECORDS
            || next_bytes > MAX_PIPELINE_ERROR_BYTES
        {
            self.dropped_error_records = self.dropped_error_records.saturating_add(1);
            return Ok(());
        }
        self.error_bytes = next_bytes;
        self.error_records.push(message);
        Ok(())
    }

    /// Apply a server-to-client pipeline message, enforcing strict `(rpid, pid)` binding.
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Psrp`] on destination, `(rpid, pid)` mismatch, unexpected message
    /// after terminal state, duplicate `PIPELINE_OUTPUT`, unsupported interactive host call, or
    /// malformed CLIXML state/string payload.
    pub fn apply_server_message(&mut self, msg: &PsrpMessage) -> Result<(), WinRmError> {
        if msg.destination() != PSRP_DESTINATION_CLIENT {
            return Err(WinRmError::Psrp(
                "expected client-bound psrp pipeline message",
            ));
        }
        if msg.rpid() != self.rpid || msg.pid() != self.pid {
            return Err(WinRmError::Psrp("psrp pipeline (rpid, pid) mismatch"));
        }
        if !matches!(self.state, PipelineState::Running | PipelineState::Stopping) {
            return Err(WinRmError::Psrp(
                "received psrp pipeline message outside active Running/Stopping state",
            ));
        }
        let doc = msg.xml_document();
        match msg.message_type() {
            PSRP_MSG_PIPELINE_OUTPUT => {
                if !self.outputs.is_empty() {
                    return Err(WinRmError::Psrp(
                        "duplicate PIPELINE_OUTPUT message for single-output typed pipeline",
                    ));
                }
                if let Some(val) = extract_clixml_string(doc) {
                    self.outputs.push(decode_psrp_string(val)?);
                } else {
                    return Err(WinRmError::Psrp("PIPELINE_OUTPUT missing string payload"));
                }
                Ok(())
            }
            PSRP_MSG_ERROR_RECORD => {
                let err_raw =
                    extract_error_record_message(doc).unwrap_or("remote psrp error record");
                self.push_error_record(err_raw)
            }
            PSRP_MSG_PROGRESS_RECORD => {
                let raw = extract_progress_record_message(doc).unwrap_or("progress");
                self.push_info_record(PipelineInfoStream::Progress, raw)
            }
            PSRP_MSG_VERBOSE_RECORD => {
                let raw = extract_stream_record_message(doc).unwrap_or("verbose");
                self.push_info_record(PipelineInfoStream::Verbose, raw)
            }
            PSRP_MSG_WARNING_RECORD => {
                let raw = extract_stream_record_message(doc).unwrap_or("warning");
                self.push_info_record(PipelineInfoStream::Warning, raw)
            }
            PSRP_MSG_DEBUG_RECORD => {
                let raw = extract_stream_record_message(doc).unwrap_or("debug");
                self.push_info_record(PipelineInfoStream::Debug, raw)
            }
            PSRP_MSG_INFORMATION_RECORD => {
                let raw = extract_information_record_message(doc).unwrap_or("information");
                self.push_info_record(PipelineInfoStream::Information, raw)
            }
            PSRP_MSG_PIPELINE_HOST_CALL => Err(WinRmError::Psrp(
                "unsupported PIPELINE_HOST_CALL interactive host callback",
            )),
            PSRP_MSG_PIPELINE_STATE => {
                let raw_state = extract_top_level_clixml_member(doc, "I32", "PipelineState")
                    .map_err(|_| WinRmError::Psrp("PIPELINE_STATE invalid PipelineState"))?;
                let code: u32 = raw_state
                    .trim()
                    .parse()
                    .map_err(|_| WinRmError::Psrp("invalid PipelineState integer"))?;
                match code {
                    1 => {
                        if self.state != PipelineState::Running {
                            return Err(WinRmError::Psrp(
                                "invalid PIPELINE_STATE transition to Running",
                            ));
                        }
                        Ok(())
                    }
                    2 => {
                        if self.state != PipelineState::Running {
                            return Err(WinRmError::Psrp(
                                "invalid PIPELINE_STATE transition to Stopping",
                            ));
                        }
                        self.state = PipelineState::Stopping;
                        Ok(())
                    }
                    3 => {
                        self.state = PipelineState::Stopped;
                        Ok(())
                    }
                    4 => {
                        if self.state != PipelineState::Running {
                            return Err(WinRmError::Psrp(
                                "invalid PIPELINE_STATE transition to Completed",
                            ));
                        }
                        self.state = PipelineState::Completed;
                        Ok(())
                    }
                    5 => {
                        self.state = PipelineState::Failed;
                        Ok(())
                    }
                    _ => Err(WinRmError::Psrp("unsupported PipelineState code")),
                }
            }
            _ => Err(WinRmError::Psrp(
                "unexpected message_type for psrp pipeline",
            )),
        }
    }
}

fn parse_protocol_version(raw: &str) -> Result<(u16, u16), WinRmError> {
    let trimmed = raw.trim();
    let (maj, min) = trimmed
        .split_once('.')
        .ok_or(WinRmError::Psrp("malformed PSRP protocolversion"))?;
    if maj.is_empty() || !maj.bytes().all(|b| b.is_ascii_digit()) {
        return Err(WinRmError::Psrp("invalid PSRP protocol major version"));
    }
    if min.is_empty() || !min.bytes().all(|b| b.is_ascii_digit()) {
        return Err(WinRmError::Psrp("invalid PSRP protocol minor version"));
    }
    let major: u16 = maj
        .parse()
        .map_err(|_| WinRmError::Psrp("invalid PSRP protocol major version"))?;
    let minor: u16 = min
        .parse()
        .map_err(|_| WinRmError::Psrp("invalid PSRP protocol minor version"))?;
    Ok((major, minor))
}

/// Official `[MS-PSRP]` / PowerShell CLIXML XML namespace URI.
pub const CLIXML_NS: &str = "http://schemas.microsoft.com/powershell/2004/04";

fn is_admitted_clixml_element(elem: &crate::xml::XmlElement, local: &str) -> bool {
    elem.local_name == local && matches!(elem.namespace_uri.as_deref(), None | Some(CLIXML_NS))
}

fn extract_top_level_clixml_member<'a>(
    doc: &'a XmlDocument,
    expected_tag: &str,
    prop_name: &str,
) -> Result<&'a str, WinRmError> {
    if !is_admitted_clixml_element(&doc.root, "Obj") {
        return Err(WinRmError::Psrp("CLIXML control payload root is not Obj"));
    }
    let ms_children = doc.root.children_by_local("MS");
    if ms_children.len() != 1 || !is_admitted_clixml_element(ms_children[0], "MS") {
        return Err(WinRmError::Psrp(
            "CLIXML control payload must contain exactly one top-level MS element",
        ));
    }
    let ms = ms_children[0];
    let mut found: Option<&'a str> = None;
    for child in &ms.children {
        if child.attr("N") == Some(prop_name) {
            if !is_admitted_clixml_element(child, expected_tag) {
                return Err(WinRmError::Psrp(
                    "CLIXML control member has unexpected element type",
                ));
            }
            if found.is_some() {
                return Err(WinRmError::Psrp("duplicate CLIXML control member"));
            }
            let text = child
                .strict_simple_text()
                .map_err(|_| WinRmError::Psrp("CLIXML control member contains mixed content"))?;
            if text.trim().is_empty() {
                return Err(WinRmError::Psrp("CLIXML control member has empty value"));
            }
            found = Some(text);
        }
    }
    found.ok_or(WinRmError::Psrp("CLIXML control payload missing member"))
}

fn find_container_s_prop<'a>(obj: &'a crate::xml::XmlElement, prop_name: &str) -> Option<&'a str> {
    for container in &obj.children {
        if !is_admitted_clixml_element(container, "MS")
            && !is_admitted_clixml_element(container, "Props")
        {
            continue;
        }
        for child in &container.children {
            if is_admitted_clixml_element(child, "S")
                && child.attr("N") == Some(prop_name)
                && let Ok(text) = child.simple_text()
                && !text.is_empty()
            {
                return Some(text);
            }
        }
    }
    None
}

fn find_container_obj<'a>(
    obj: &'a crate::xml::XmlElement,
    prop_name: &str,
) -> Option<&'a crate::xml::XmlElement> {
    for container in &obj.children {
        if !is_admitted_clixml_element(container, "MS")
            && !is_admitted_clixml_element(container, "Props")
        {
            continue;
        }
        for child in &container.children {
            if is_admitted_clixml_element(child, "Obj") && child.attr("N") == Some(prop_name) {
                return Some(child);
            }
        }
    }
    None
}

fn extract_error_record_message(doc: &XmlDocument) -> Option<&str> {
    if is_admitted_clixml_element(&doc.root, "Obj") {
        if let Some(exc) = find_container_obj(&doc.root, "Exception")
            && let Some(msg) = find_container_s_prop(exc, "Message")
        {
            return Some(msg);
        }
        if let Some(msg) = find_container_s_prop(&doc.root, "ErrorDetails_Message") {
            return Some(msg);
        }
        if let Some(msg) = find_container_s_prop(&doc.root, "Message") {
            return Some(msg);
        }
    }
    extract_clixml_string(doc)
}

fn extract_progress_record_message(doc: &XmlDocument) -> Option<&str> {
    if is_admitted_clixml_element(&doc.root, "Obj") {
        if let Some(act) = find_container_s_prop(&doc.root, "Activity") {
            return Some(act);
        }
        if let Some(status) = find_container_s_prop(&doc.root, "StatusDescription") {
            return Some(status);
        }
    }
    extract_clixml_string(doc)
}

fn extract_stream_record_message(doc: &XmlDocument) -> Option<&str> {
    extract_clixml_string(doc).or_else(|| {
        if is_admitted_clixml_element(&doc.root, "Obj") {
            find_container_s_prop(&doc.root, "Message")
        } else {
            None
        }
    })
}

fn extract_information_record_message(doc: &XmlDocument) -> Option<&str> {
    if is_admitted_clixml_element(&doc.root, "Obj")
        && let Some(data) = find_container_s_prop(&doc.root, "MessageData")
    {
        return Some(data);
    }
    extract_clixml_string(doc)
}

fn extract_clixml_string(doc: &XmlDocument) -> Option<&str> {
    if is_admitted_clixml_element(&doc.root, "S") {
        return doc.root.simple_text().ok();
    }
    if !is_admitted_clixml_element(&doc.root, "Obj") {
        return None;
    }
    for child in &doc.root.children {
        if is_admitted_clixml_element(child, "S") {
            return child.simple_text().ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xml::parse_document;

    const RPID: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    const PID: [u8; 16] = [16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1];

    #[test]
    fn fragment_encode_decode_stream_and_reassembly_roundtrip() {
        let fragmenter = PsrpFragmenter::new(8).ok();
        assert!(fragmenter.is_some());
        let Some(fragmenter) = fragmenter else {
            return;
        };
        let payload = b"0123456789abcdefghij";
        let frags = fragmenter.fragment(7, payload).ok();
        assert!(frags.is_some());
        let Some(frags) = frags else {
            return;
        };
        assert_eq!(frags.len(), 3);
        assert!(frags[0].is_start() && !frags[0].is_end());
        assert!(!frags[1].is_start() && !frags[1].is_end());
        assert!(!frags[2].is_start() && frags[2].is_end());

        let mut stream = Vec::new();
        for f in &frags {
            let encoded = f.encode().ok();
            assert!(encoded.is_some());
            if let Some(enc) = encoded {
                assert_eq!(PsrpFragment::decode_single(&enc).ok().as_ref(), Some(f));
                stream.extend_from_slice(&enc);
            }
        }
        let decoded_stream = decode_fragment_stream(&stream).ok();
        assert_eq!(decoded_stream, Some(frags));

        let mut reassembler = PsrpReassembler::default();
        assert_eq!(reassembler.buffered_bytes(), 0);
        assert_eq!(reassembler.inflight_count(), 0);
        if let Some(decoded) = decoded_stream {
            assert_eq!(reassembler.push(decoded[0].clone()), Ok(None));
            assert_eq!(reassembler.buffered_bytes(), 8);
            assert_eq!(reassembler.inflight_count(), 1);
            assert_eq!(reassembler.push(decoded[1].clone()), Ok(None));
            assert_eq!(reassembler.buffered_bytes(), 16);
            let done = reassembler.push(decoded[2].clone());
            assert_eq!(done, Ok(Some(payload.to_vec())));
            assert_eq!(reassembler.buffered_bytes(), 0);
            assert_eq!(reassembler.inflight_count(), 0);
            // Replay of completed object_id must fail closed
            assert!(reassembler.push(decoded[0].clone()).is_err());
        }
    }

    #[test]
    fn fragment_validation_and_reassembler_reject_malformed_and_oversized() {
        assert!(PsrpFragmenter::new(0).is_err());
        assert!(PsrpFragmenter::new(MAX_PSRP_FRAGMENT_BYTES + 1).is_err());
        if let Ok(f) = PsrpFragmenter::new(4) {
            assert!(f.fragment(0, b"abc").is_err());
            assert!(f.fragment(1, b"").is_err());
            assert!(f.fragment(1, &vec![b'a'; 4 * 129]).is_err());
            assert!(
                f.fragment(1, &vec![b'a'; MAX_PSRP_MESSAGE_BYTES + 1])
                    .is_err()
            );
        }

        // Reserved flags, object_id 0, missing START on 0, START on >0, empty blob
        assert!(validate_fragment_header(0, 0, PSRP_FLAG_START, 1, 16).is_err());
        assert!(validate_fragment_header(1, 0, 0x04 | PSRP_FLAG_START, 1, 16).is_err());
        assert!(validate_fragment_header(1, 0, 0x00, 1, 16).is_err());
        assert!(validate_fragment_header(1, 1, PSRP_FLAG_START, 1, 16).is_err());
        assert!(validate_fragment_header(1, 0, PSRP_FLAG_START, 0, 16).is_err());
        assert!(validate_fragment_header(1, 0, PSRP_FLAG_START, 17, 16).is_err());

        assert!(PsrpFragment::decode_single(&[0u8; 10]).is_err());
        assert!(decode_fragment_stream(&[]).is_err());

        let valid = PsrpFragment {
            object_id: 1,
            fragment_id: 0,
            flags: PSRP_FLAG_START | PSRP_FLAG_END,
            data: b"hi".to_vec(),
        };
        if let Ok(mut enc) = valid.encode() {
            enc.push(0x99);
            assert!(PsrpFragment::decode_single(&enc).is_err());
            // Truncated payload
            enc.truncate(PSRP_FRAGMENT_HEADER_BYTES + 1);
            assert!(PsrpFragment::decode_single(&enc).is_err());
        }

        // Reassembler bounds and ordering checks
        let mut r = PsrpReassembler::with_limits(1, 2, 6, 6);
        // Unknown continuation
        assert!(
            r.push(PsrpFragment {
                object_id: 99,
                fragment_id: 1,
                flags: PSRP_FLAG_END,
                data: b"a".to_vec(),
            })
            .is_err()
        );
        // Single fragment exceeding max_message_bytes
        assert!(
            r.push(PsrpFragment {
                object_id: 50,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: b"1234567".to_vec(),
            })
            .is_err()
        );
        // Start object 1 (4 bytes)
        assert_eq!(
            r.push(PsrpFragment {
                object_id: 1,
                fragment_id: 0,
                flags: PSRP_FLAG_START,
                data: b"abcd".to_vec(),
            }),
            Ok(None)
        );
        // Duplicate START
        assert!(
            r.push(PsrpFragment {
                object_id: 1,
                fragment_id: 0,
                flags: PSRP_FLAG_START,
                data: b"ab".to_vec(),
            })
            .is_err()
        );
        // Max inflight objects exceeded (limit 1)
        assert!(
            r.push(PsrpFragment {
                object_id: 2,
                fragment_id: 0,
                flags: PSRP_FLAG_START,
                data: b"x".to_vec(),
            })
            .is_err()
        );
        // Out-of-order / exceeds max_fragments_per_object
        assert!(
            r.push(PsrpFragment {
                object_id: 1,
                fragment_id: 2,
                flags: PSRP_FLAG_END,
                data: b"e".to_vec(),
            })
            .is_err()
        );
        // Overflow max_message_bytes on continuation
        assert!(
            r.push(PsrpFragment {
                object_id: 1,
                fragment_id: 1,
                flags: PSRP_FLAG_END,
                data: b"efg".to_vec(),
            })
            .is_err()
        );
        // Valid completion
        assert_eq!(
            r.push(PsrpFragment {
                object_id: 1,
                fragment_id: 1,
                flags: PSRP_FLAG_END,
                data: b"ef".to_vec(),
            }),
            Ok(Some(b"abcdef".to_vec()))
        );

        // Total buffer limit across two objects
        let mut r2 = PsrpReassembler::with_limits(2, 4, 8, 5);
        assert_eq!(
            r2.push(PsrpFragment {
                object_id: 10,
                fragment_id: 0,
                flags: PSRP_FLAG_START,
                data: b"1234".to_vec(),
            }),
            Ok(None)
        );
        assert!(
            r2.push(PsrpFragment {
                object_id: 11,
                fragment_id: 0,
                flags: PSRP_FLAG_START,
                data: b"56".to_vec(),
            })
            .is_err()
        );
        assert!(
            r2.push(PsrpFragment {
                object_id: 10,
                fragment_id: 1,
                flags: 0,
                data: b"56".to_vec(),
            })
            .is_err()
        );
    }

    #[test]
    fn psrp_message_and_runspace_pipeline_fsms_enforce_strict_transitions()
    -> Result<(), Box<dyn std::error::Error>> {
        assert!(RunspacePoolFsm::new([0u8; 16]).is_err());
        let mut pool = RunspacePoolFsm::new(RPID)?;
        assert_eq!(pool.rpid(), RPID);
        assert_eq!(pool.state(), RunspacePoolState::BeforeOpen);
        assert_eq!(pool.application_private_data_xml(), None);
        assert!(pool.require_opened().is_err());
        pool.begin_open()?;
        assert!(pool.begin_open().is_err());

        // Opened or APPLICATION_PRIVATE_DATA before SESSION_CAPABILITY must fail
        let opened_msg = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_RUNSPACEPOOL_STATE,
            RPID,
            [0u8; 16],
            String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
        )?;
        assert!(pool.apply_server_message(&opened_msg).is_err());
        let app_data_msg = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_APPLICATION_PRIVATE_DATA,
            RPID,
            [0u8; 16],
            String::from(
                "<Obj RefId=\"0\"><MS><Obj N=\"PSVersionTable\" RefId=\"1\"><MS><Version N=\"PSVersion\">5.1</Version></MS></Obj></MS></Obj>",
            ),
        )?;
        assert!(pool.apply_server_message(&app_data_msg).is_err());

        // Server SESSION_CAPABILITY MUST carry all-zero RPID per [MS-PSRP] §3.2.5.4.1.2.
        let cap_msg = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_SESSION_CAPABILITY,
            [0u8; 16],
            [0u8; 16],
            String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
        )?;
        assert_eq!(cap_msg.destination(), PSRP_DESTINATION_CLIENT);
        assert_eq!(cap_msg.message_type(), PSRP_MSG_SESSION_CAPABILITY);
        assert_eq!(cap_msg.rpid(), [0u8; 16]);
        assert_eq!(cap_msg.pid(), [0u8; 16]);
        assert_eq!(cap_msg.xml_document().root.local_name, "Obj");

        let enc = cap_msg.encode();
        assert_eq!(PsrpMessage::decode(&enc), Ok(cap_msg.clone()));
        let mut with_bom = enc[..PSRP_MESSAGE_HEADER_BYTES].to_vec();
        with_bom.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
        with_bom.extend_from_slice(&enc[PSRP_MESSAGE_HEADER_BYTES..]);
        assert_eq!(PsrpMessage::decode(&with_bom), Ok(cap_msg.clone()));

        // Wrong destination / non-zero rpid on SESSION_CAPABILITY / non-zero pid rejected
        let wrong_dest = PsrpMessage::new(
            PSRP_DESTINATION_SERVER,
            PSRP_MSG_SESSION_CAPABILITY,
            [0u8; 16],
            [0u8; 16],
            cap_msg.data_xml().to_owned(),
        )?;
        assert!(pool.apply_server_message(&wrong_dest).is_err());
        let nonzero_rpid_cap = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_SESSION_CAPABILITY,
            RPID,
            [0u8; 16],
            cap_msg.data_xml().to_owned(),
        )?;
        assert_eq!(
            pool.apply_server_message(&nonzero_rpid_cap),
            Err(WinRmError::Psrp(
                "SESSION_CAPABILITY must carry all-zero rpid"
            ))
        );
        let wrong_pid_cap = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_SESSION_CAPABILITY,
            [0u8; 16],
            PID,
            cap_msg.data_xml().to_owned(),
        )?;
        assert!(pool.apply_server_message(&wrong_pid_cap).is_err());

        pool.apply_server_message(&cap_msg)?;
        assert_eq!(pool.peer_protocol_version(), Some((2, 3)));
        // Duplicate SESSION_CAPABILITY during Opening fails closed.
        assert_eq!(
            pool.apply_server_message(&cap_msg),
            Err(WinRmError::Psrp(
                "unexpected SESSION_CAPABILITY outside initial Opening state"
            ))
        );
        // Zero-RPID pool-scoped messages (APPLICATION_PRIVATE_DATA / RUNSPACEPOOL_STATE) fail closed.
        let zero_rpid_app_data = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_APPLICATION_PRIVATE_DATA,
            [0u8; 16],
            [0u8; 16],
            app_data_msg.data_xml().to_owned(),
        )?;
        assert_eq!(
            pool.apply_server_message(&zero_rpid_app_data),
            Err(WinRmError::Psrp("psrp runspace pool rpid mismatch"))
        );
        let zero_rpid_state = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_RUNSPACEPOOL_STATE,
            [0u8; 16],
            [0u8; 16],
            opened_msg.data_xml().to_owned(),
        )?;
        assert_eq!(
            pool.apply_server_message(&zero_rpid_state),
            Err(WinRmError::Psrp("psrp runspace pool rpid mismatch"))
        );
        let wrong_rpid_state = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_RUNSPACEPOOL_STATE,
            PID,
            [0u8; 16],
            opened_msg.data_xml().to_owned(),
        )?;
        assert_eq!(
            pool.apply_server_message(&wrong_rpid_state),
            Err(WinRmError::Psrp("psrp runspace pool rpid mismatch"))
        );

        // Standard server creation sequence emits APPLICATION_PRIVATE_DATA before Opened.
        pool.apply_server_message(&app_data_msg)?;
        assert_eq!(
            pool.application_private_data_xml(),
            Some(app_data_msg.data_xml())
        );
        // Duplicate APPLICATION_PRIVATE_DATA fails closed.
        assert!(pool.apply_server_message(&app_data_msg).is_err());
        // Reconnect-only RUNSPACEPOOL_INIT_DATA and interactive RUNSPACEPOOL_HOST_CALL fail distinctly.
        let init_data_msg = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_RUNSPACEPOOL_INIT_DATA,
            RPID,
            [0u8; 16],
            String::from("<Obj><MS><I32 N=\"MinRunspaces\">1</I32></MS></Obj>"),
        )?;
        assert_eq!(
            pool.apply_server_message(&init_data_msg),
            Err(WinRmError::Psrp(
                "RUNSPACEPOOL_INIT_DATA is unsupported during fresh runspace pool creation"
            ))
        );
        let pool_host_call = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_RUNSPACEPOOL_HOST_CALL,
            RPID,
            [0u8; 16],
            String::from("<Obj><MS><I64 N=\"ci\">1</I64></MS></Obj>"),
        )?;
        assert_eq!(
            pool.apply_server_message(&pool_host_call),
            Err(WinRmError::Psrp(
                "unsupported RUNSPACEPOOL_HOST_CALL interactive host callback"
            ))
        );

        pool.apply_server_message(&opened_msg)?;
        assert_eq!(pool.state(), RunspacePoolState::Opened);
        pool.require_opened()?;

        // Pipeline FSM checks
        assert!(PipelineFsm::new([0u8; 16], PID).is_err());
        assert!(PipelineFsm::new(RPID, [0u8; 16]).is_err());
        let mut pipe = PipelineFsm::new(RPID, PID)?;
        assert!(!pipe.state().is_terminal());
        pipe.mark_running()?;
        assert!(pipe.mark_running().is_err());

        let out_msg = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_PIPELINE_OUTPUT,
            RPID,
            PID,
            String::from("<S>{\"status\":\"applied\",\"tag\":\"name_x005F_x0041_\"}</S>"),
        )?;
        pipe.apply_server_message(&out_msg)?;
        assert_eq!(
            pipe.outputs(),
            &[String::from(
                "{\"status\":\"applied\",\"tag\":\"name_x0041_\"}"
            )]
        );

        let err_msg = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_ERROR_RECORD,
            RPID,
            PID,
            String::from("<Obj><MS><S N=\"Message\">access_x0020_denied</S></MS></Obj>"),
        )?;
        pipe.apply_server_message(&err_msg)?;
        assert_eq!(pipe.error_records(), &[String::from("access denied")]);

        // All 5 informational stream record types accepted with PSRP string decoding.
        for (msg_type, xml, expected_stream, expected_text) in [
            (
                PSRP_MSG_PROGRESS_RECORD,
                "<Obj><MS><S N=\"Activity\">Installing_x0020_KB</S></MS></Obj>",
                PipelineInfoStream::Progress,
                "Installing KB",
            ),
            (
                PSRP_MSG_VERBOSE_RECORD,
                "<S>verbose_x005F_x0041_</S>",
                PipelineInfoStream::Verbose,
                "verbose_x0041_",
            ),
            (
                PSRP_MSG_WARNING_RECORD,
                "<S>warn_x000A_line2</S>",
                PipelineInfoStream::Warning,
                "warn\nline2",
            ),
            (
                PSRP_MSG_DEBUG_RECORD,
                "<S>dbg</S>",
                PipelineInfoStream::Debug,
                "dbg",
            ),
            (
                PSRP_MSG_INFORMATION_RECORD,
                "<Obj><MS><S N=\"MessageData\">info_x0020_msg</S></MS></Obj>",
                PipelineInfoStream::Information,
                "info msg",
            ),
        ] {
            let info_msg = PsrpMessage::new(
                PSRP_DESTINATION_CLIENT,
                msg_type,
                RPID,
                PID,
                String::from(xml),
            )?;
            pipe.apply_server_message(&info_msg)?;
            assert_eq!(
                pipe.info_records().last(),
                Some(&PipelineInfoRecord {
                    stream: expected_stream,
                    message: String::from(expected_text),
                })
            );
        }
        assert_eq!(pipe.info_records().len(), 5);

        // Interactive PIPELINE_HOST_CALL rejected with distinct error.
        let pipe_host_call = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_PIPELINE_HOST_CALL,
            RPID,
            PID,
            String::from("<Obj><MS><I64 N=\"ci\">2</I64></MS></Obj>"),
        )?;
        assert_eq!(
            pipe.apply_server_message(&pipe_host_call),
            Err(WinRmError::Psrp(
                "unsupported PIPELINE_HOST_CALL interactive host callback"
            ))
        );

        let running_state = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_PIPELINE_STATE,
            RPID,
            PID,
            String::from("<Obj><MS><I32 N=\"PipelineState\">1</I32></MS></Obj>"),
        )?;
        pipe.apply_server_message(&running_state)?;

        let done_state = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_PIPELINE_STATE,
            RPID,
            PID,
            String::from("<Obj><MS><I32 N=\"PipelineState\">4</I32></MS></Obj>"),
        )?;
        pipe.apply_server_message(&done_state)?;
        assert_eq!(pipe.state(), PipelineState::Completed);
        assert!(pipe.state().is_terminal());
        // Post-terminal message rejected
        assert!(pipe.apply_server_message(&out_msg).is_err());

        // Broken / Closing / Closed / unknown pool transitions
        let mut p2 = RunspacePoolFsm::new(RPID)?;
        p2.begin_open()?;
        let low_ver = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_SESSION_CAPABILITY,
            [0u8; 16],
            [0u8; 16],
            String::from("<Obj><MS><Version N=\"protocolversion\">2.2</Version></MS></Obj>"),
        )?;
        assert!(p2.apply_server_message(&low_ver).is_err());
        assert_eq!(p2.state(), RunspacePoolState::Broken);
        // Unexpected SESSION_CAPABILITY outside Opening fails
        assert!(p2.apply_server_message(&cap_msg).is_err());

        // Oversized APPLICATION_PRIVATE_DATA fails closed.
        let mut p3 = RunspacePoolFsm::new(RPID)?;
        p3.begin_open()?;
        p3.apply_server_message(&cap_msg)?;
        let oversized_app = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_APPLICATION_PRIVATE_DATA,
            RPID,
            [0u8; 16],
            format!("<S>{}</S>", "a".repeat(MAX_APPLICATION_PRIVATE_DATA_BYTES)),
        )?;
        assert!(p3.apply_server_message(&oversized_app).is_err());

        let closing_msg = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_RUNSPACEPOOL_STATE,
            RPID,
            [0u8; 16],
            String::from("<Obj><MS><I32 N=\"RunspaceState\">4</I32></MS></Obj>"),
        )?;
        pool.apply_server_message(&closing_msg)?;
        assert_eq!(pool.state(), RunspacePoolState::Closing);
        let closed_msg = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_RUNSPACEPOOL_STATE,
            RPID,
            [0u8; 16],
            String::from("<Obj><MS><I32 N=\"RunspaceState\">3</I32></MS></Obj>"),
        )?;
        pool.apply_server_message(&closed_msg)?;
        assert_eq!(pool.state(), RunspacePoolState::Closed);
        // Closed is absorbing: Broken, Closing, and Opened are all rejected and keep state Closed.
        let broken_msg = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_RUNSPACEPOOL_STATE,
            RPID,
            [0u8; 16],
            String::from("<Obj><MS><I32 N=\"RunspaceState\">5</I32></MS></Obj>"),
        )?;
        assert!(pool.apply_server_message(&broken_msg).is_err());
        assert_eq!(pool.state(), RunspacePoolState::Closed);
        assert!(pool.apply_server_message(&closing_msg).is_err());
        assert_eq!(pool.state(), RunspacePoolState::Closed);
        assert!(pool.apply_server_message(&opened_msg).is_err());
        assert_eq!(pool.state(), RunspacePoolState::Closed);

        // Opened -> Broken transitions to Broken, and Broken is absorbing.
        let mut p_broken = RunspacePoolFsm::new(RPID)?;
        p_broken.begin_open()?;
        p_broken.apply_server_message(&cap_msg)?;
        p_broken.apply_server_message(&opened_msg)?;
        assert_eq!(p_broken.state(), RunspacePoolState::Opened);
        assert!(p_broken.apply_server_message(&broken_msg).is_err());
        assert_eq!(p_broken.state(), RunspacePoolState::Broken);
        assert!(p_broken.apply_server_message(&closing_msg).is_err());
        assert_eq!(p_broken.state(), RunspacePoolState::Broken);
        assert!(p_broken.apply_server_message(&closed_msg).is_err());
        assert_eq!(p_broken.state(), RunspacePoolState::Broken);
        assert!(p_broken.apply_server_message(&opened_msg).is_err());
        assert_eq!(p_broken.state(), RunspacePoolState::Broken);

        // BeforeOpen and Opening reject invalid RunspacePoolState transitions.
        let mut p_before = RunspacePoolFsm::new(RPID)?;
        assert!(p_before.apply_server_message(&opened_msg).is_err());
        assert_eq!(p_before.state(), RunspacePoolState::BeforeOpen);
        p_before.begin_open()?;
        p_before.apply_server_message(&cap_msg)?;
        assert!(p_before.apply_server_message(&closing_msg).is_err());
        assert!(p_before.apply_server_message(&closed_msg).is_err());

        // Top-level CLIXML member strictness: reject nested MS spoof, wrong tag, duplicate, mixed content.
        for bad_cap_xml in [
            "<Obj><MS><Obj N=\"Nested\"><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj></MS></Obj>",
            "<Obj><MS><S N=\"protocolversion\">2.3</S></MS></Obj>",
            "<Obj><MS><Version N=\"protocolversion\">2.3</Version><Version N=\"protocolversion\">2.3</Version></MS></Obj>",
            "<Obj><MS><Version N=\"protocolversion\">2.<x/>3</Version></MS></Obj>",
            "<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS><MS/></Obj>",
            "<S>not-an-obj</S>",
        ] {
            let mut p_bad = RunspacePoolFsm::new(RPID)?;
            p_bad.begin_open()?;
            let bad_cap = PsrpMessage::new(
                PSRP_DESTINATION_CLIENT,
                PSRP_MSG_SESSION_CAPABILITY,
                [0u8; 16],
                [0u8; 16],
                String::from(bad_cap_xml),
            )?;
            assert!(
                p_bad.apply_server_message(&bad_cap).is_err(),
                "expected rejection for malformed capability CLIXML: {bad_cap_xml}"
            );
        }
        for bad_state_xml in [
            "<Obj><MS><Obj N=\"Nested\"><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj></MS></Obj>",
            "<Obj><MS><S N=\"RunspaceState\">2</S></MS></Obj>",
            "<Obj><MS><I32 N=\"RunspaceState\">2</I32><I32 N=\"RunspaceState\">2</I32></MS></Obj>",
            "<Obj><MS><I32 N=\"RunspaceState\">2<x/></I32></MS></Obj>",
        ] {
            let mut p_bad = RunspacePoolFsm::new(RPID)?;
            p_bad.begin_open()?;
            p_bad.apply_server_message(&cap_msg)?;
            let bad_st = PsrpMessage::new(
                PSRP_DESTINATION_CLIENT,
                PSRP_MSG_RUNSPACEPOOL_STATE,
                RPID,
                [0u8; 16],
                String::from(bad_state_xml),
            )?;
            assert!(
                p_bad.apply_server_message(&bad_st).is_err(),
                "expected rejection for malformed RunspaceState CLIXML: {bad_state_xml}"
            );
        }

        // PipelineState::Stopping (2) is non-terminal; accepts in-flight messages and terminal states,
        // rejects regression back to Running or duplicate Stopping.
        let mut pipe_stopping = PipelineFsm::new(RPID, PID)?;
        pipe_stopping.mark_running()?;
        let stopping_state = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_PIPELINE_STATE,
            RPID,
            PID,
            String::from("<Obj><MS><I32 N=\"PipelineState\">2</I32></MS></Obj>"),
        )?;
        pipe_stopping.apply_server_message(&stopping_state)?;
        assert_eq!(pipe_stopping.state(), PipelineState::Stopping);
        assert!(!pipe_stopping.state().is_terminal());
        pipe_stopping.apply_server_message(&out_msg)?;
        assert_eq!(pipe_stopping.outputs().len(), 1);
        assert!(pipe_stopping.apply_server_message(&running_state).is_err());
        assert!(pipe_stopping.apply_server_message(&stopping_state).is_err());
        let completed_from_stopping = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_PIPELINE_STATE,
            RPID,
            PID,
            String::from("<Obj><MS><I32 N=\"PipelineState\">4</I32></MS></Obj>"),
        )?;
        assert!(
            pipe_stopping
                .apply_server_message(&completed_from_stopping)
                .is_err()
        );
        assert_eq!(pipe_stopping.state(), PipelineState::Stopping);
        let stopped_state = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_PIPELINE_STATE,
            RPID,
            PID,
            String::from("<Obj><MS><I32 N=\"PipelineState\">3</I32></MS></Obj>"),
        )?;
        pipe_stopping.apply_server_message(&stopped_state)?;
        assert_eq!(pipe_stopping.state(), PipelineState::Stopped);
        assert!(pipe_stopping.state().is_terminal());

        let mut pipe_bad_state = PipelineFsm::new(RPID, PID)?;
        pipe_bad_state.mark_running()?;
        for bad_pipe_xml in [
            "<Obj><MS><Obj N=\"Nested\"><MS><I32 N=\"PipelineState\">4</I32></MS></Obj></MS></Obj>",
            "<Obj><MS><S N=\"PipelineState\">4</S></MS></Obj>",
            "<Obj><MS><I32 N=\"PipelineState\">4</I32><I32 N=\"PipelineState\">4</I32></MS></Obj>",
            "<Obj><MS><I32 N=\"PipelineState\">4<x/></I32></MS></Obj>",
        ] {
            let msg = PsrpMessage::new(
                PSRP_DESTINATION_CLIENT,
                PSRP_MSG_PIPELINE_STATE,
                RPID,
                PID,
                String::from(bad_pipe_xml),
            )?;
            assert!(
                pipe_bad_state.apply_server_message(&msg).is_err(),
                "expected rejection for malformed PipelineState CLIXML: {bad_pipe_xml}"
            );
        }

        let bad_state_msg = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_RUNSPACEPOOL_STATE,
            RPID,
            [0u8; 16],
            String::from("<Obj><MS><I32 N=\"RunspaceState\">99</I32></MS></Obj>"),
        )?;
        assert!(pool.apply_server_message(&bad_state_msg).is_err());
        let bad_type_msg = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_PIPELINE_OUTPUT,
            RPID,
            [0u8; 16],
            String::from("<S>x</S>"),
        )?;
        assert!(pool.apply_server_message(&bad_type_msg).is_err());

        // Pipeline FSM additional states, info record caps, & mismatch rejections
        let mut pipe2 = PipelineFsm::new(RPID, PID)?;
        assert_eq!(pipe2.rpid, RPID);
        assert_eq!(pipe2.pid, PID);
        assert!(pipe2.apply_server_message(&out_msg).is_err()); // NotStarted
        pipe2.mark_running()?;
        assert!(
            pipe2
                .apply_server_message(&PsrpMessage::new(
                    PSRP_DESTINATION_SERVER,
                    PSRP_MSG_PIPELINE_OUTPUT,
                    RPID,
                    PID,
                    out_msg.data_xml().to_owned(),
                )?)
                .is_err()
        );
        assert!(
            pipe2
                .apply_server_message(&PsrpMessage::new(
                    PSRP_DESTINATION_CLIENT,
                    PSRP_MSG_PIPELINE_OUTPUT,
                    PID,
                    PID,
                    out_msg.data_xml().to_owned(),
                )?)
                .is_err()
        );
        assert!(
            pipe2
                .apply_server_message(&PsrpMessage::new(
                    PSRP_DESTINATION_CLIENT,
                    PSRP_MSG_PIPELINE_OUTPUT,
                    RPID,
                    RPID,
                    out_msg.data_xml().to_owned(),
                )?)
                .is_err()
        );
        assert!(
            pipe2
                .apply_server_message(&PsrpMessage::new(
                    PSRP_DESTINATION_CLIENT,
                    PSRP_MSG_SESSION_CAPABILITY,
                    RPID,
                    PID,
                    out_msg.data_xml().to_owned(),
                )?)
                .is_err()
        );
        let missing_str_out = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_PIPELINE_OUTPUT,
            RPID,
            PID,
            String::from("<Obj><MS><I32 N=\"X\">1</I32></MS></Obj>"),
        )?;
        assert!(pipe2.apply_server_message(&missing_str_out).is_err());

        // Wrapped <S> child skips preceding non-<S> children (kills `child.local_name == "S"` mutation).
        let wrapped_str_out = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_PIPELINE_OUTPUT,
            RPID,
            PID,
            String::from("<Obj><X>not-string</X><S>picked-string</S></Obj>"),
        )?;
        pipe2.apply_server_message(&wrapped_str_out)?;
        assert_eq!(pipe2.outputs(), &[String::from("picked-string")]);

        let stopped_msg = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_PIPELINE_STATE,
            RPID,
            PID,
            String::from("<Obj><MS><I32 N=\"PipelineState\">3</I32></MS></Obj>"),
        )?;
        pipe2.apply_server_message(&stopped_msg)?;
        assert_eq!(pipe2.state(), PipelineState::Stopped);
        assert!(pipe2.state().is_terminal());

        let mut pipe3 = PipelineFsm::new(RPID, PID)?;
        pipe3.mark_running()?;
        let failed = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_PIPELINE_STATE,
            RPID,
            PID,
            String::from("<Obj><MS><I32 N=\"PipelineState\">5</I32></MS></Obj>"),
        )?;
        pipe3.apply_server_message(&failed)?;
        assert_eq!(pipe3.state(), PipelineState::Failed);
        assert!(pipe3.state().is_terminal());

        let mut pipe4 = PipelineFsm::new(RPID, PID)?;
        pipe4.mark_running()?;
        let bad_code = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_PIPELINE_STATE,
            RPID,
            PID,
            String::from("<Obj><MS><I32 N=\"PipelineState\">99</I32></MS></Obj>"),
        )?;
        assert!(pipe4.apply_server_message(&bad_code).is_err());

        // Duplicate PIPELINE_OUTPUT fails closed immediately.
        let mut pipe_dup = PipelineFsm::new(RPID, PID)?;
        pipe_dup.mark_running()?;
        pipe_dup.apply_server_message(&out_msg)?;
        assert!(pipe_dup.apply_server_message(&out_msg).is_err());

        // Info record count cap drops-and-counts excess records without aborting the pipeline.
        let mut pipe5 = PipelineFsm::new(RPID, PID)?;
        pipe5.mark_running()?;
        let short_info = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_PROGRESS_RECORD,
            RPID,
            PID,
            String::from("<S>progress-tick</S>"),
        )?;
        for _ in 0..1_000 {
            pipe5.apply_server_message(&short_info)?;
        }
        assert_eq!(pipe5.info_records().len(), MAX_PIPELINE_INFO_RECORDS);
        assert_eq!(
            pipe5.dropped_info_records(),
            u64::try_from(1_000 - MAX_PIPELINE_INFO_RECORDS).unwrap_or(0)
        );
        pipe5.apply_server_message(&out_msg)?;
        assert_eq!(pipe5.outputs().len(), 1);

        // Info record byte cap drops-and-counts excess records without aborting the pipeline.
        let mut pipe6 = PipelineFsm::new(RPID, PID)?;
        pipe6.mark_running()?;
        let big_chunk = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_WARNING_RECORD,
            RPID,
            PID,
            format!("<S>{}</S>", "w".repeat(32 * 1024)),
        )?;
        pipe6.apply_server_message(&big_chunk)?;
        pipe6.apply_server_message(&big_chunk)?;
        pipe6.apply_server_message(&short_info)?;
        assert_eq!(pipe6.info_records().len(), 2);
        assert_eq!(pipe6.dropped_info_records(), 1);

        // Error record count & byte caps drop-and-count without aborting the pipeline.
        assert_eq!(MAX_PIPELINE_ERROR_RECORDS, 64);
        assert_eq!(MAX_PIPELINE_ERROR_BYTES, 32 * 1024);
        let mut pipe7 = PipelineFsm::new(RPID, PID)?;
        pipe7.mark_running()?;
        let short_err = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_ERROR_RECORD,
            RPID,
            PID,
            String::from("<S>e</S>"),
        )?;
        for _ in 0..(MAX_PIPELINE_ERROR_RECORDS + 10) {
            pipe7.apply_server_message(&short_err)?;
        }
        assert_eq!(pipe7.error_records().len(), MAX_PIPELINE_ERROR_RECORDS);
        assert_eq!(pipe7.dropped_error_records(), 10);

        let mut pipe8 = PipelineFsm::new(RPID, PID)?;
        pipe8.mark_running()?;
        let big_err = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_ERROR_RECORD,
            RPID,
            PID,
            format!("<S>{}</S>", "e".repeat(16 * 1024)),
        )?;
        pipe8.apply_server_message(&big_err)?;
        pipe8.apply_server_message(&big_err)?;
        pipe8.apply_server_message(&short_err)?;
        assert_eq!(pipe8.error_records().len(), 2);
        assert_eq!(pipe8.dropped_error_records(), 1);

        // Local mark_closed() transitions an Opened pool to Closed and rejects require_opened().
        let mut p_local_close = RunspacePoolFsm::new(RPID)?;
        p_local_close.begin_open()?;
        p_local_close.apply_server_message(&cap_msg)?;
        p_local_close.apply_server_message(&opened_msg)?;
        assert_eq!(p_local_close.state(), RunspacePoolState::Opened);
        p_local_close.require_opened()?;
        p_local_close.mark_closed();
        assert_eq!(p_local_close.state(), RunspacePoolState::Closed);
        assert!(p_local_close.require_opened().is_err());

        pool.mark_closed();
        assert_eq!(pool.state(), RunspacePoolState::Closed);
        Ok(())
    }

    #[test]
    fn ms_psrp_wire_constants_and_independently_encoded_raw_frames()
    -> Result<(), Box<dyn std::error::Error>> {
        // Normative [MS-PSRP] §2.2.1 message type numeric values.
        assert_eq!(PSRP_MSG_SESSION_CAPABILITY, 0x0001_0002);
        assert_eq!(PSRP_MSG_INIT_RUNSPACEPOOL, 0x0001_0004);
        assert_eq!(PSRP_MSG_RUNSPACEPOOL_STATE, 0x0002_1005);
        assert_eq!(PSRP_MSG_CREATE_PIPELINE, 0x0002_1006);
        assert_eq!(PSRP_MSG_APPLICATION_PRIVATE_DATA, 0x0002_1009);
        assert_eq!(PSRP_MSG_RUNSPACEPOOL_INIT_DATA, 0x0002_100B);
        assert_eq!(PSRP_MSG_RUNSPACEPOOL_HOST_CALL, 0x0002_1100);
        assert_eq!(PSRP_MSG_PIPELINE_INPUT, 0x0004_1002);
        assert_eq!(PSRP_MSG_END_OF_PIPELINE_INPUT, 0x0004_1003);
        assert_eq!(PSRP_MSG_PIPELINE_OUTPUT, 0x0004_1004);
        assert_eq!(PSRP_MSG_ERROR_RECORD, 0x0004_1005);
        assert_eq!(PSRP_MSG_PIPELINE_STATE, 0x0004_1006);
        assert_eq!(PSRP_MSG_DEBUG_RECORD, 0x0004_1007);
        assert_eq!(PSRP_MSG_VERBOSE_RECORD, 0x0004_1008);
        assert_eq!(PSRP_MSG_WARNING_RECORD, 0x0004_1009);
        assert_eq!(PSRP_MSG_PROGRESS_RECORD, 0x0004_1010);
        assert_eq!(PSRP_MSG_INFORMATION_RECORD, 0x0004_1011);
        assert_eq!(PSRP_MSG_PIPELINE_HOST_CALL, 0x0004_1100);

        let build_raw_frame = |msg_type_le: [u8; 4], rpid: [u8; 16], pid: [u8; 16], xml: &[u8]| {
            let mut raw = Vec::with_capacity(40 + xml.len());
            raw.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]); // Client destination = 1 LE
            raw.extend_from_slice(&msg_type_le);
            raw.extend_from_slice(&rpid);
            raw.extend_from_slice(&pid);
            raw.extend_from_slice(xml);
            raw
        };

        // Independently hand-encoded raw wire acquisition sequence:
        // 1. SESSION_CAPABILITY (0x00010002) with all-zero RPID
        // 2. RUNSPACEPOOL_HOST_CALL (0x00021100) rejected with distinct host-call error
        // 3. RUNSPACEPOOL_STATE (0x00021005) with bound RPID transitions pool to Opened
        let mut pool = RunspacePoolFsm::new(RPID)?;
        pool.begin_open()?;
        let raw_cap = build_raw_frame(
            [0x02, 0x00, 0x01, 0x00],
            [0u8; 16],
            [0u8; 16],
            b"<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>",
        );
        pool.apply_server_message(&PsrpMessage::decode(&raw_cap)?)?;
        assert_eq!(pool.peer_protocol_version(), Some((2, 3)));

        let raw_pool_host_call = build_raw_frame(
            [0x00, 0x11, 0x02, 0x00],
            RPID,
            [0u8; 16],
            b"<Obj><MS><I64 N=\"ci\">7</I64></MS></Obj>",
        );
        assert_eq!(
            pool.apply_server_message(&PsrpMessage::decode(&raw_pool_host_call)?),
            Err(WinRmError::Psrp(
                "unsupported RUNSPACEPOOL_HOST_CALL interactive host callback"
            ))
        );

        let raw_opened = build_raw_frame(
            [0x05, 0x10, 0x02, 0x00],
            RPID,
            [0u8; 16],
            b"<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>",
        );
        pool.apply_server_message(&PsrpMessage::decode(&raw_opened)?)?;
        assert_eq!(pool.state(), RunspacePoolState::Opened);

        // Independently hand-encoded pipeline stream & host-call wire frames.
        let mut pipe = PipelineFsm::new(RPID, PID)?;
        pipe.mark_running()?;
        for (raw_type_le, xml, expected_stream, expected_msg) in [
            (
                [0x07, 0x10, 0x04, 0x00],
                &b"<S>wire-debug</S>"[..],
                PipelineInfoStream::Debug,
                "wire-debug",
            ),
            (
                [0x08, 0x10, 0x04, 0x00],
                &b"<S>wire-verbose</S>"[..],
                PipelineInfoStream::Verbose,
                "wire-verbose",
            ),
            (
                [0x09, 0x10, 0x04, 0x00],
                &b"<S>wire-warning</S>"[..],
                PipelineInfoStream::Warning,
                "wire-warning",
            ),
            (
                [0x10, 0x10, 0x04, 0x00],
                &b"<Obj><MS><S N=\"Activity\">wire-progress</S></MS></Obj>"[..],
                PipelineInfoStream::Progress,
                "wire-progress",
            ),
            (
                [0x11, 0x10, 0x04, 0x00],
                &b"<Obj><MS><S N=\"MessageData\">wire-info</S></MS></Obj>"[..],
                PipelineInfoStream::Information,
                "wire-info",
            ),
        ] {
            let raw = build_raw_frame(raw_type_le, RPID, PID, xml);
            pipe.apply_server_message(&PsrpMessage::decode(&raw)?)?;
            assert_eq!(
                pipe.info_records().last(),
                Some(&PipelineInfoRecord {
                    stream: expected_stream,
                    message: String::from(expected_msg),
                })
            );
        }

        let raw_pipe_host_call = build_raw_frame(
            [0x00, 0x11, 0x04, 0x00],
            RPID,
            PID,
            b"<Obj><MS><I64 N=\"ci\">8</I64></MS></Obj>",
        );
        assert_eq!(
            pipe.apply_server_message(&PsrpMessage::decode(&raw_pipe_host_call)?),
            Err(WinRmError::Psrp(
                "unsupported PIPELINE_HOST_CALL interactive host callback"
            ))
        );
        Ok(())
    }

    #[test]
    fn psrp_string_escape_roundtrip_underscore_protection_and_surrogates()
    -> Result<(), Box<dyn std::error::Error>> {
        // Underscore protection for literal escape-shaped text and overlapping chains.
        assert_eq!(encode_psrp_string("name_x0041_")?, "name_x005F_x0041_");
        assert_eq!(decode_psrp_string("name_x005F_x0041_")?, "name_x0041_");
        assert_eq!(
            encode_psrp_string("_x005F_x0041_")?,
            "_x005F_x005F_x005F_x0041_"
        );
        assert_eq!(
            decode_psrp_string("_x005F_x005F_x005F_x0041_")?,
            "_x005F_x0041_"
        );
        // Every `_x` / `_X` sequence is defensively escaped so 4-hex and 8-hex peer decoders
        // preserve literals verbatim, while non-`_x`/`_X` underscores stay untouched.
        assert_eq!(
            encode_psrp_string("plain_x123_text_xGGGG_")?,
            "plain_x005F_x123_text_x005F_xGGGG_"
        );
        assert_eq!(
            decode_psrp_string("plain_x005F_x123_text_x005F_xGGGG_")?,
            "plain_x123_text_xGGGG_"
        );
        assert_eq!(encode_psrp_string("plain_y123_text")?, "plain_y123_text");
        // 8-hex `_xHHHHHHHH_` and uppercase `_X` sequences are protected on encode and decoded.
        assert_eq!(
            encode_psrp_string("node_x00000022_prod")?,
            "node_x005F_x00000022_prod"
        );
        assert_eq!(
            decode_psrp_string("node_x005F_x00000022_prod")?,
            "node_x00000022_prod"
        );
        assert_eq!(decode_psrp_string("node_x00000022_prod")?, "node\"prod");
        assert_eq!(decode_psrp_string("_X0001F600_")?, "😀");
        assert_eq!(encode_psrp_string("_X0041_")?, "_x005F_X0041_");
        assert_eq!(decode_psrp_string("_X0041_")?, "A");
        assert!(decode_psrp_string("_x0000D800_").is_err());
        assert!(decode_psrp_string("_x00110000_").is_err());
        // Lowercase hex decoded and protected on encode.
        assert_eq!(encode_psrp_string("_x004a_")?, "_x005F_x004a_");
        assert_eq!(decode_psrp_string("_x004a_")?, "J");
        // Control chars and supplementary Unicode scalar (UTF-16 surrogate pair).
        let sample = "line1\r\n\t\0_x0041_😀_x005F_end";
        let enc = encode_psrp_string(sample)?;
        assert_eq!(
            enc,
            "line1_x000D__x000A__x0009__x0000__x005F_x0041__xD83D__xDE00__x005F_x005F_end"
        );
        assert_eq!(decode_psrp_string(&enc)?, sample);
        // Unpaired surrogates rejected in strict decode, replaced with U+FFFD in lossy decode.
        assert!(decode_psrp_string("_xD83D_").is_err());
        assert!(decode_psrp_string("_xD83D_abc").is_err());
        assert!(decode_psrp_string("_xD83D__x0041_").is_err());
        assert!(decode_psrp_string("_xDE00_").is_err());
        assert_eq!(decode_psrp_string_lossy("_xD83D_abc")?, "\u{FFFD}abc");
        assert_eq!(decode_psrp_string_lossy("_xD83D__x0041_")?, "\u{FFFD}A");
        assert_eq!(decode_psrp_string_lossy("_xDE00_")?, "\u{FFFD}");
        assert_eq!(decode_psrp_string_lossy("_x00110000_")?, "\u{FFFD}");
        assert_eq!(decode_psrp_string_lossy("_xD83D__xDE00_")?, "😀");
        assert_eq!(decode_psrp_string_lossy("_X0001F600_")?, "😀");
        // Size ceiling enforced.
        let over = "a".repeat(crate::xml::MAX_XML_TEXT_BYTES + 1);
        assert!(encode_psrp_string(&over).is_err());
        assert!(decode_psrp_string(&over).is_err());
        assert!(decode_psrp_string_lossy(&over).is_err());
        Ok(())
    }

    #[test]
    fn exact_psrp_boundaries_concurrent_reassembly_and_clixml_lookup()
    -> Result<(), Box<dyn std::error::Error>> {
        // Exact normative constant values.
        assert_eq!(PSRP_VALID_FLAGS_MASK, PSRP_FLAG_START + PSRP_FLAG_END);
        assert_eq!(MAX_PSRP_FRAGMENT_BYTES, 65_536);
        assert_eq!(MAX_PSRP_MESSAGE_BYTES, 524_288);
        assert_eq!(MAX_REASSEMBLER_BUFFER_BYTES, 1_048_576);

        // validate_fragment_header exact max_fragment_bytes boundary.
        assert!(validate_fragment_header(1, 0, PSRP_FLAG_START, 16, 16).is_ok());
        assert!(validate_fragment_header(1, 0, PSRP_FLAG_START, 17, 16).is_err());

        // decode_fragment_prefix distinguishes < 21 (header) vs == 21 (payload).
        assert_eq!(
            decode_fragment_prefix(&[0u8; 20], 64),
            Err(WinRmError::Psrp("truncated psrp fragment header"))
        );
        let mut hdr_only = [0u8; PSRP_FRAGMENT_HEADER_BYTES];
        hdr_only[7] = 1; // object_id = 1
        hdr_only[16] = PSRP_FLAG_START;
        hdr_only[20] = 1; // blob_len = 1
        assert_eq!(
            decode_fragment_prefix(&hdr_only, 64),
            Err(WinRmError::Psrp("truncated psrp fragment payload"))
        );

        // PsrpFragmenter exact MAX_PSRP_MESSAGE_BYTES & MAX_FRAGMENTS_PER_OBJECT boundaries.
        let big_frag = PsrpFragmenter::new(MAX_PSRP_FRAGMENT_BYTES)?;
        let exact_msg = vec![b'x'; MAX_PSRP_MESSAGE_BYTES];
        assert_eq!(big_frag.fragment(1, &exact_msg)?.len(), 8);
        let over_msg = vec![b'x'; MAX_PSRP_MESSAGE_BYTES + 1];
        assert!(big_frag.fragment(1, &over_msg).is_err());

        let one_byte_frag = PsrpFragmenter::new(1)?;
        let exact_chunks = vec![b'a'; 128];
        assert_eq!(one_byte_frag.fragment(1, &exact_chunks)?.len(), 128);
        let over_chunks = vec![b'a'; 129];
        assert!(one_byte_frag.fragment(1, &over_chunks).is_err());

        // PsrpReassembler concurrent multi-object continuation + exact message & buffer ceilings.
        let mut exact_single = PsrpReassembler::with_limits(2, 4, 8, 8);
        assert_eq!(
            exact_single.push(PsrpFragment {
                object_id: 5,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: b"12345678".to_vec(),
            })?,
            Some(b"12345678".to_vec())
        );
        assert_eq!(
            exact_single.push(PsrpFragment {
                object_id: 6,
                fragment_id: 0,
                flags: PSRP_FLAG_START,
                data: b"12345678".to_vec(),
            })?,
            None
        );

        let mut reasm = PsrpReassembler::with_limits(2, 4, 8, 10);
        assert_eq!(
            reasm.push(PsrpFragment {
                object_id: 10,
                fragment_id: 0,
                flags: PSRP_FLAG_START,
                data: b"AA".to_vec(),
            })?,
            None
        );
        assert_eq!(
            reasm.push(PsrpFragment {
                object_id: 20,
                fragment_id: 0,
                flags: PSRP_FLAG_START,
                data: b"BB".to_vec(),
            })?,
            None
        );
        // Complete object 20 (second in-flight slot) while hitting exact 8-byte message & 10-byte total buffer ceilings.
        assert_eq!(
            reasm.push(PsrpFragment {
                object_id: 20,
                fragment_id: 1,
                flags: PSRP_FLAG_END,
                data: b"BBBBBB".to_vec(),
            })?,
            Some(b"BBBBBBBB".to_vec())
        );
        assert_eq!(
            reasm.push(PsrpFragment {
                object_id: 10,
                fragment_id: 1,
                flags: PSRP_FLAG_END,
                data: b"AAAAAA".to_vec(),
            })?,
            Some(b"AAAAAAAA".to_vec())
        );

        // PsrpMessage::encode and decode exact MAX_PSRP_MESSAGE_BYTES & exact 40-byte header boundary.
        let mut header_only_msg = [0u8; PSRP_MESSAGE_HEADER_BYTES];
        header_only_msg[0..4].copy_from_slice(&PSRP_DESTINATION_CLIENT.to_le_bytes());
        assert_eq!(
            PsrpMessage::decode(&header_only_msg[..PSRP_MESSAGE_HEADER_BYTES - 1]),
            Err(WinRmError::Psrp("truncated psrp message header"))
        );
        assert_eq!(
            PsrpMessage::decode(&[]),
            Err(WinRmError::Psrp("truncated psrp message header"))
        );
        assert!(matches!(
            PsrpMessage::decode(&header_only_msg),
            Err(WinRmError::Xml(_))
        ));

        let inner_cap = MAX_PSRP_MESSAGE_BYTES - PSRP_MESSAGE_HEADER_BYTES - "<r></r>".len();
        // Use valid nested XML children so no single text node exceeds MAX_XML_TEXT_BYTES.
        let chunk_text = "a".repeat(200_000);
        let tail_len = inner_cap - "<x>".len() * 2 - "</x>".len() * 2 - chunk_text.len() * 2;
        let tail_text = "b".repeat(tail_len - "<y>".len() - "</y>".len());
        let exact_xml = format!("<r><x>{chunk_text}</x><x>{chunk_text}</x><y>{tail_text}</y></r>");
        assert_eq!(
            PSRP_MESSAGE_HEADER_BYTES + exact_xml.len(),
            MAX_PSRP_MESSAGE_BYTES
        );
        let exact_psrp = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_PIPELINE_OUTPUT,
            RPID,
            PID,
            exact_xml.clone(),
        )?;
        let encoded_exact = exact_psrp.encode();
        assert_eq!(encoded_exact.len(), MAX_PSRP_MESSAGE_BYTES);
        assert_eq!(PsrpMessage::decode(&encoded_exact)?, exact_psrp);

        let mut over_xml = exact_xml;
        over_xml.push(' ');
        assert!(
            PsrpMessage::new(
                PSRP_DESTINATION_CLIENT,
                PSRP_MSG_PIPELINE_OUTPUT,
                RPID,
                PID,
                over_xml,
            )
            .is_err()
        );
        let mut over_raw = encoded_exact;
        over_raw.push(b' ');
        assert!(PsrpMessage::decode(&over_raw).is_err());

        // Non-recursive schema-specific CLIXML extractors ignore prefixed attributes, non-<S>
        // elements, empty values, and deeply nested spoofed nodes.
        let clixml_err = parse_document(
            b"<Obj xmlns:p=\"urn:p\"><MS><S p:N=\"Message\">spoof</S><Obj N=\"Nested\"><MS><S N=\"Message\">deep-spoof</S></MS></Obj><Obj N=\"Exception\"><Props><S N=\"Message\">real-exc</S></Props></Obj><S N=\"Message\">outer</S></MS></Obj>",
        )?;
        assert_eq!(extract_error_record_message(&clixml_err), Some("real-exc"));
        let clixml_err_details = parse_document(
            b"<Obj><Props><S N=\"ErrorDetails_Message\">details-msg</S><S N=\"Message\">fallback</S></Props></Obj>",
        )?;
        assert_eq!(
            extract_error_record_message(&clixml_err_details),
            Some("details-msg")
        );
        let clixml_info = parse_document(
            b"<Obj><MS><S N=\"Message\">not-info-data</S><Obj N=\"Nested\"><MS><S N=\"MessageData\">deep-spoof</S></MS></Obj></MS></Obj>",
        )?;
        assert_eq!(extract_information_record_message(&clixml_info), None);
        let clixml_info_ok =
            parse_document(b"<Obj><MS><I32 N=\"MessageData\">42</I32><S N=\"MessageData\">real-info</S></MS></Obj>")?;
        assert_eq!(
            extract_information_record_message(&clixml_info_ok),
            Some("real-info")
        );
        Ok(())
    }

    #[test]
    fn psrp_error_branches_and_clixml_fallbacks() -> Result<(), WinRmError> {
        // String encode/decode size-ceiling guards.
        let near_cap_plain = "a".repeat(crate::xml::MAX_XML_TEXT_BYTES);
        assert!(encode_psrp_string(&format!("{near_cap_plain}b")).is_err());
        assert!(encode_psrp_string(&format!("{near_cap_plain}\u{0007}")).is_err());
        let near_cap_escaped = "a".repeat(crate::xml::MAX_XML_TEXT_BYTES - 1);
        assert!(decode_psrp_string(&format!("{near_cap_escaped}_x0041__x0042_")).is_err());
        let near_cap_surrogate = "a".repeat(crate::xml::MAX_XML_TEXT_BYTES - 2);
        assert!(decode_psrp_string(&format!("{near_cap_surrogate}_xD83D__xDE00_")).is_err());
        assert!(decode_psrp_string(&format!("{near_cap_plain}x")).is_err());

        // Reassembler out-of-order fragment_id, frontier compaction over > MAX_COMPLETED_OBJECT_HISTORY
        // sequential objects, replay rejection, and out-of-order gap ceiling enforcement.
        let mut r = PsrpReassembler::with_limits(4, 4, 1024, 1024);
        r.push(PsrpFragment {
            object_id: 1,
            fragment_id: 0,
            flags: PSRP_FLAG_START,
            data: vec![b'a'],
        })?;
        assert!(
            r.push(PsrpFragment {
                object_id: 1,
                fragment_id: 2,
                flags: PSRP_FLAG_END,
                data: vec![b'b'],
            })
            .is_err()
        );
        r.push(PsrpFragment {
            object_id: 1,
            fragment_id: 1,
            flags: PSRP_FLAG_END,
            data: vec![b'b'],
        })?;
        // 5,000 sequential objects succeed with O(1) frontier state and full replay rejection.
        for idx in 2..=5_000u64 {
            r.push(PsrpFragment {
                object_id: idx,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: vec![b'c'],
            })?;
        }
        assert!(
            r.push(PsrpFragment {
                object_id: 1,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: vec![b'r'],
            })
            .is_err()
        );
        assert!(
            r.push(PsrpFragment {
                object_id: 5_000,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: vec![b'r'],
            })
            .is_err()
        );

        // Stalling object 5_001 in-flight while completing out-of-order higher objects enforces the
        // bounded above-frontier ceiling, and completing 5_001 retires the contiguous frontier.
        r.push(PsrpFragment {
            object_id: 5_001,
            fragment_id: 0,
            flags: PSRP_FLAG_START,
            data: vec![b's'],
        })?;
        let max_gap = u64::try_from(MAX_COMPLETED_OBJECT_HISTORY).unwrap_or(0);
        for offset in 1..=max_gap {
            r.push(PsrpFragment {
                object_id: 5_001 + offset,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: vec![b'g'],
            })?;
        }
        // Replaying an above-frontier completed object fails closed.
        assert!(
            r.push(PsrpFragment {
                object_id: 5_002,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: vec![b'x'],
            })
            .is_err()
        );
        // Exceeding the above-frontier gap ceiling fails closed.
        assert!(
            r.push(PsrpFragment {
                object_id: 5_001 + max_gap + 1,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: vec![b'd'],
            })
            .is_err()
        );
        // Completing stalled object 5_001 drains the entire contiguous frontier so 5_001 + max_gap + 1 succeeds.
        r.push(PsrpFragment {
            object_id: 5_001,
            fragment_id: 1,
            flags: PSRP_FLAG_END,
            data: vec![b'e'],
        })?;
        r.push(PsrpFragment {
            object_id: 5_001 + max_gap + 1,
            fragment_id: 0,
            flags: PSRP_FLAG_START | PSRP_FLAG_END,
            data: vec![b'd'],
        })?;

        // Persistent skipped object IDs without a stalled in-flight object below the fence slide
        // the monotonic retired frontier forward instead of wedging long-lived sessions.
        let mut sparse = PsrpReassembler::new();
        for id in 2..=(max_gap + 64) {
            let out = sparse.push(PsrpFragment {
                object_id: id,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: vec![b's'],
            })?;
            assert_eq!(out, Some(vec![b's']));
        }
        // Permanently skipped ID 1 and already-completed IDs are retired and fail closed on replay.
        for replayed in [1u64, 2, max_gap + 1, max_gap + 64] {
            assert!(
                sparse
                    .push(PsrpFragment {
                        object_id: replayed,
                        fragment_id: 0,
                        flags: PSRP_FLAG_START | PSRP_FLAG_END,
                        data: vec![b'r'],
                    })
                    .is_err()
            );
        }

        // Focused sliding-fence matrix with small history window:
        // 1) In-flight object strictly above oldest completed ID does NOT block fence advancement.
        // 2) Multi-fragment object completing below completed_above_frontier[0] at capacity slides
        //    the fence cleanly without rejecting itself.
        let mut small = PsrpReassembler::with_limits_and_history(4, 4, 64, 256, 2);
        // Leave ID 1 permanently skipped; start in-flight object 10 above the window.
        assert_eq!(
            small.push(PsrpFragment {
                object_id: 10,
                fragment_id: 0,
                flags: PSRP_FLAG_START,
                data: vec![b'a'],
            })?,
            None
        );
        // Complete IDs 4 and 6 (fills max_completed_history = 2 with gap at 1..=3 and 5).
        assert_eq!(
            small.push(PsrpFragment {
                object_id: 4,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: vec![b'4'],
            })?,
            Some(vec![b'4'])
        );
        assert_eq!(
            small.push(PsrpFragment {
                object_id: 6,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: vec![b'6'],
            })?,
            Some(vec![b'6'])
        );
        // Completing ID 8 advances retired_through to 4 (in-flight 10 > 4 is unaffected).
        assert_eq!(
            small.push(PsrpFragment {
                object_id: 8,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: vec![b'8'],
            })?,
            Some(vec![b'8'])
        );
        assert!(
            small
                .push(PsrpFragment {
                    object_id: 1,
                    fragment_id: 0,
                    flags: PSRP_FLAG_START | PSRP_FLAG_END,
                    data: vec![b'x'],
                })
                .is_err()
        );
        assert!(
            small
                .push(PsrpFragment {
                    object_id: 4,
                    fragment_id: 0,
                    flags: PSRP_FLAG_START | PSRP_FLAG_END,
                    data: vec![b'x'],
                })
                .is_err()
        );
        // Complete in-flight object 10; succeeds cleanly.
        assert_eq!(
            small.push(PsrpFragment {
                object_id: 10,
                fragment_id: 1,
                flags: PSRP_FLAG_END,
                data: vec![b'b'],
            })?,
            Some(vec![b'a', b'b'])
        );
        // Now test multi-fragment completion where completing object_id < completed_above_frontier[0]
        // at capacity (self is still in-flight while record_completed runs).
        let mut self_lowest = PsrpReassembler::with_limits_and_history(4, 4, 64, 256, 2);
        assert_eq!(
            self_lowest.push(PsrpFragment {
                object_id: 3,
                fragment_id: 0,
                flags: PSRP_FLAG_START,
                data: vec![b'3'],
            })?,
            None
        );
        assert_eq!(
            self_lowest.push(PsrpFragment {
                object_id: 4,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: vec![b'4'],
            })?,
            Some(vec![b'4'])
        );
        assert_eq!(
            self_lowest.push(PsrpFragment {
                object_id: 6,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: vec![b'6'],
            })?,
            Some(vec![b'6'])
        );
        // Completing multi-fragment object 3 sets oldest = min(4, 3) = 3, retires 1..=4, retains 6.
        assert_eq!(
            self_lowest.push(PsrpFragment {
                object_id: 3,
                fragment_id: 1,
                flags: PSRP_FLAG_END,
                data: vec![b'!'],
            })?,
            Some(vec![b'3', b'!'])
        );
        assert!(
            self_lowest
                .push(PsrpFragment {
                    object_id: 2,
                    fragment_id: 0,
                    flags: PSRP_FLAG_START | PSRP_FLAG_END,
                    data: vec![b'x'],
                })
                .is_err()
        );
        assert!(
            self_lowest
                .push(PsrpFragment {
                    object_id: 6,
                    fragment_id: 0,
                    flags: PSRP_FLAG_START | PSRP_FLAG_END,
                    data: vec![b'x'],
                })
                .is_err()
        );
        // Multi-fragment completion failing because of a lower stalled in-flight object leaves
        // the completing object intact in inflight without losing its buffered bytes.
        let mut atomic = PsrpReassembler::with_limits_and_history(4, 4, 64, 256, 1);
        assert_eq!(
            atomic.push(PsrpFragment {
                object_id: 1,
                fragment_id: 0,
                flags: PSRP_FLAG_START,
                data: vec![b'1'],
            })?,
            None
        );
        assert_eq!(
            atomic.push(PsrpFragment {
                object_id: 2,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: vec![b'2'],
            })?,
            Some(vec![b'2'])
        );
        assert_eq!(
            atomic.push(PsrpFragment {
                object_id: 3,
                fragment_id: 0,
                flags: PSRP_FLAG_START,
                data: vec![b'3'],
            })?,
            None
        );
        assert!(
            atomic
                .push(PsrpFragment {
                    object_id: 3,
                    fragment_id: 1,
                    flags: PSRP_FLAG_END,
                    data: vec![b'!'],
                })
                .is_err()
        );
        assert_eq!(atomic.inflight_count(), 2);
        assert_eq!(atomic.buffered_bytes(), 2);

        // Message destination and UTF-8 validation.
        assert!(
            PsrpMessage::new(
                99,
                PSRP_MSG_RUNSPACEPOOL_STATE,
                RPID,
                [0u8; 16],
                String::from("<Obj/>"),
            )
            .is_err()
        );
        let mut raw_msg = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_RUNSPACEPOOL_STATE,
            RPID,
            [0u8; 16],
            String::from("<Obj/>"),
        )?
        .encode();
        raw_msg[0..4].copy_from_slice(&99u32.to_le_bytes());
        assert!(PsrpMessage::decode(&raw_msg).is_err());
        raw_msg[0..4].copy_from_slice(&PSRP_DESTINATION_CLIENT.to_le_bytes());
        raw_msg.truncate(PSRP_MESSAGE_HEADER_BYTES);
        raw_msg.extend_from_slice(&[0xFF, 0xFE]);
        assert!(PsrpMessage::decode(&raw_msg).is_err());

        // Invalid RunspaceState, PipelineState, and protocolversion major/minor.
        let mut pool = RunspacePoolFsm::new(RPID)?;
        pool.begin_open()?;
        assert!(
            pool.apply_server_message(&PsrpMessage::new(
                PSRP_DESTINATION_CLIENT,
                PSRP_MSG_SESSION_CAPABILITY,
                [0u8; 16],
                [0u8; 16],
                String::from("<Obj><MS><Version N=\"protocolversion\">x.3</Version></MS></Obj>"),
            )?)
            .is_err()
        );
        assert!(
            pool.apply_server_message(&PsrpMessage::new(
                PSRP_DESTINATION_CLIENT,
                PSRP_MSG_SESSION_CAPABILITY,
                [0u8; 16],
                [0u8; 16],
                String::from("<Obj><MS><Version N=\"protocolversion\">2.y</Version></MS></Obj>"),
            )?)
            .is_err()
        );
        pool.apply_server_message(&PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_SESSION_CAPABILITY,
            [0u8; 16],
            [0u8; 16],
            String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
        )?)?;
        assert!(
            pool.apply_server_message(&PsrpMessage::new(
                PSRP_DESTINATION_CLIENT,
                PSRP_MSG_RUNSPACEPOOL_STATE,
                RPID,
                [0u8; 16],
                String::from("<Obj><MS><I32 N=\"RunspaceState\">NaN</I32></MS></Obj>"),
            )?)
            .is_err()
        );

        // Pipeline CLIXML fallback paths (Progress/Verbose/Warning/Debug + invalid PipelineState).
        let mut pipe = PipelineFsm::new(RPID, PID)?;
        pipe.mark_running()?;
        pipe.apply_server_message(&PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_PROGRESS_RECORD,
            RPID,
            PID,
            String::from("<Obj><MS><S N=\"StatusDescription\">halfway</S></MS></Obj>"),
        )?)?;
        pipe.apply_server_message(&PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_PROGRESS_RECORD,
            RPID,
            PID,
            String::from("<Obj><S>plain-progress</S></Obj>"),
        )?)?;
        for (msg_type, expected) in [
            (PSRP_MSG_VERBOSE_RECORD, "v-msg"),
            (PSRP_MSG_WARNING_RECORD, "w-msg"),
            (PSRP_MSG_DEBUG_RECORD, "d-msg"),
        ] {
            pipe.apply_server_message(&PsrpMessage::new(
                PSRP_DESTINATION_CLIENT,
                msg_type,
                RPID,
                PID,
                format!("<Obj><MS><S N=\"Message\">{expected}</S></MS></Obj>"),
            )?)?;
        }
        assert_eq!(pipe.info_records().len(), 5);
        assert!(
            pipe.apply_server_message(&PsrpMessage::new(
                PSRP_DESTINATION_CLIENT,
                PSRP_MSG_PIPELINE_STATE,
                RPID,
                PID,
                String::from("<Obj><MS><I32 N=\"PipelineState\">bad</I32></MS></Obj>"),
            )?)
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn psrp_escape_helpers_and_exact_size_boundaries() -> Result<(), WinRmError> {
        // Direct predicate checks for every delimiter byte in `_xHHHH_`.
        assert_eq!(is_psrp_escape_at(b"_x1234_"), Some(0x1234));
        assert_eq!(is_psrp_escape_at(b"_x1234"), None);
        assert_eq!(is_psrp_escape_at(b"Ax1234_"), None);
        assert_eq!(is_psrp_escape_at(b"_y1234_"), None);
        assert_eq!(is_psrp_escape_at(b"_x1234Z"), None);

        // Exact BMP ceiling U+FFFF must emit SingleUnit, not a surrogate pair.
        assert_eq!(
            encode_psrp_char('\u{FFFF}')?,
            PsrpEncodedChar::SingleUnit(0xFFFF)
        );

        // Exact MAX_XML_TEXT_BYTES boundaries for push_psrp_code_unit, encode, and decode.
        let max_len = crate::xml::MAX_XML_TEXT_BYTES;
        let mut exact_buf = "a".repeat(max_len - 7);
        push_psrp_code_unit(&mut exact_buf, 0x0001)?;
        assert_eq!(exact_buf.len(), max_len);

        let mut over_buf_1 = "a".repeat(max_len - 6);
        assert_eq!(
            push_psrp_code_unit(&mut over_buf_1, 0x0001),
            Err(WinRmError::Psrp(
                "PSRP encoded string exceeds MAX_XML_TEXT_BYTES"
            ))
        );
        let mut over_buf_2 = "a".repeat(max_len - 5);
        assert_eq!(
            push_psrp_code_unit(&mut over_buf_2, 0x0001),
            Err(WinRmError::Psrp(
                "PSRP encoded string exceeds MAX_XML_TEXT_BYTES"
            ))
        );

        let exact_ascii = "a".repeat(max_len);
        assert_eq!(encode_psrp_string(&exact_ascii)?.len(), max_len);
        assert_eq!(decode_psrp_string(&exact_ascii)?.len(), max_len);

        let over_ascii = "a".repeat(max_len + 1);
        assert_eq!(
            encode_psrp_string(&over_ascii),
            Err(WinRmError::Psrp(
                "PSRP input string exceeds MAX_XML_TEXT_BYTES"
            ))
        );
        assert_eq!(
            decode_psrp_string(&over_ascii),
            Err(WinRmError::Psrp(
                "PSRP encoded string exceeds MAX_XML_TEXT_BYTES"
            ))
        );

        let exact_expanded = format!("\x01{}", "a".repeat(max_len - 7));
        assert_eq!(encode_psrp_string(&exact_expanded)?.len(), max_len);
        let over_expanded_1 = format!("\x01{}", "a".repeat(max_len - 6));
        assert_eq!(
            encode_psrp_string(&over_expanded_1),
            Err(WinRmError::Psrp(
                "PSRP encoded string exceeds MAX_XML_TEXT_BYTES"
            ))
        );
        let over_expanded_2 = format!("\x01{}", "a".repeat(max_len - 5));
        assert_eq!(
            encode_psrp_string(&over_expanded_2),
            Err(WinRmError::Psrp(
                "PSRP encoded string exceeds MAX_XML_TEXT_BYTES"
            ))
        );

        // RunspacePoolFsm APPLICATION_PRIVATE_DATA exact MAX_APPLICATION_PRIVATE_DATA_BYTES boundary.
        assert_eq!(MAX_APPLICATION_PRIVATE_DATA_BYTES, 65_536);
        assert_eq!(MAX_PIPELINE_INFO_BYTES, 65_536);
        let mut pool_exact = RunspacePoolFsm::new(RPID)?;
        pool_exact.begin_open()?;
        pool_exact.apply_server_message(&PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_SESSION_CAPABILITY,
            [0u8; 16],
            [0u8; 16],
            String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
        )?)?;
        let apd_prefix = "<Obj><S>";
        let apd_suffix = "</S></Obj>";
        let exact_apd_xml = format!(
            "{apd_prefix}{}{apd_suffix}",
            "x".repeat(MAX_APPLICATION_PRIVATE_DATA_BYTES - apd_prefix.len() - apd_suffix.len())
        );
        assert_eq!(exact_apd_xml.len(), MAX_APPLICATION_PRIVATE_DATA_BYTES);
        pool_exact.apply_server_message(&PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_APPLICATION_PRIVATE_DATA,
            RPID,
            [0u8; 16],
            exact_apd_xml,
        )?)?;

        // PipelineFsm cumulative info byte limit accepts exact ceiling and drops > ceiling.
        let mut pipe = PipelineFsm::new(RPID, PID)?;
        pipe.mark_running()?;
        let info_chunk = "i".repeat(2048);
        for _ in 0..(MAX_PIPELINE_INFO_BYTES / 2048) {
            pipe.apply_server_message(&PsrpMessage::new(
                PSRP_DESTINATION_CLIENT,
                PSRP_MSG_INFORMATION_RECORD,
                RPID,
                PID,
                format!("<Obj><MS><S N=\"MessageData\">{info_chunk}</S></MS></Obj>"),
            )?)?;
        }
        assert_eq!(pipe.info_records().len(), MAX_PIPELINE_INFO_BYTES / 2048);
        assert_eq!(pipe.dropped_info_records(), 0);
        // One more 2-byte info record exceeds MAX_PIPELINE_INFO_BYTES strictly (kills > -> >= and > -> ==).
        pipe.apply_server_message(&PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_INFORMATION_RECORD,
            RPID,
            PID,
            String::from("<Obj><MS><S N=\"MessageData\">xx</S></MS></Obj>"),
        )?)?;
        assert_eq!(pipe.info_records().len(), MAX_PIPELINE_INFO_BYTES / 2048);
        assert_eq!(pipe.dropped_info_records(), 1);

        // PipelineFsm cumulative error byte limit accepts exact ceiling and drops > ceiling.
        let err_chunk = "e".repeat(2048);
        for _ in 0..(MAX_PIPELINE_ERROR_BYTES / 2048) {
            pipe.apply_server_message(&PsrpMessage::new(
                PSRP_DESTINATION_CLIENT,
                PSRP_MSG_ERROR_RECORD,
                RPID,
                PID,
                format!("<Obj><MS><S N=\"Message\">{err_chunk}</S></MS></Obj>"),
            )?)?;
        }
        assert_eq!(pipe.error_records().len(), MAX_PIPELINE_ERROR_BYTES / 2048);
        assert_eq!(pipe.dropped_error_records(), 0);
        pipe.apply_server_message(&PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_ERROR_RECORD,
            RPID,
            PID,
            String::from("<Obj><MS><S N=\"Message\">yy</S></MS></Obj>"),
        )?)?;
        assert_eq!(pipe.error_records().len(), MAX_PIPELINE_ERROR_BYTES / 2048);
        assert_eq!(pipe.dropped_error_records(), 1);

        // Out-of-order completion drains retired frontier entries once the gap closes.
        let mut r = PsrpReassembler::default();
        for obj_id in [2u64, 3u64, 1u64] {
            let assembled = r.push(PsrpFragment {
                object_id: obj_id,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: vec![0x42],
            })?;
            assert_eq!(assembled, Some(vec![0x42]));
        }
        assert_eq!(r.retired_through, 3);
        assert!(r.completed_above_frontier.is_empty());

        // Bounded completed history eviction at capacity:
        // 1) Completing an object older than `completed_above_frontier[0]` retires that object
        //    directly without evicting `completed_above_frontier[0]` or re-inserting `object_id`.
        let mut r_older = PsrpReassembler {
            max_completed_history: 2,
            ..Default::default()
        };
        for obj_id in [4u64, 6u64] {
            assert_eq!(
                r_older.push(PsrpFragment {
                    object_id: obj_id,
                    fragment_id: 0,
                    flags: PSRP_FLAG_START | PSRP_FLAG_END,
                    data: vec![0x11],
                })?,
                Some(vec![0x11])
            );
        }
        assert_eq!(r_older.retired_through, 0);
        assert_eq!(r_older.completed_above_frontier, VecDeque::from([4, 6]));
        assert_eq!(
            r_older.push(PsrpFragment {
                object_id: 2,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: vec![0x22],
            })?,
            Some(vec![0x22])
        );
        assert_eq!(r_older.retired_through, 2);
        assert_eq!(r_older.completed_above_frontier, VecDeque::from([4, 6]));
        assert!(
            r_older
                .push(PsrpFragment {
                    object_id: 4,
                    fragment_id: 0,
                    flags: PSRP_FLAG_START | PSRP_FLAG_END,
                    data: vec![0x11],
                })
                .is_err()
        );

        // 2) Completing an object newer than `completed_above_frontier[0]` retires `first`
        //    (`4`), evicts it from `completed_above_frontier`, and retains `[6, 8]`.
        let mut r_newer = PsrpReassembler {
            max_completed_history: 2,
            ..Default::default()
        };
        for obj_id in [4u64, 6u64, 8u64] {
            assert_eq!(
                r_newer.push(PsrpFragment {
                    object_id: obj_id,
                    fragment_id: 0,
                    flags: PSRP_FLAG_START | PSRP_FLAG_END,
                    data: vec![0x33],
                })?,
                Some(vec![0x33])
            );
        }
        assert_eq!(r_newer.retired_through, 4);
        assert_eq!(r_newer.completed_above_frontier, VecDeque::from([6, 8]));
        assert!(
            r_newer
                .push(PsrpFragment {
                    object_id: 8,
                    fragment_id: 0,
                    flags: PSRP_FLAG_START | PSRP_FLAG_END,
                    data: vec![0x33],
                })
                .is_err()
        );

        // Interleaved near-cap completion: filling max_total_buffer_bytes across two objects
        // (including via a continuation fragment reaching the exact cap) must succeed, a further
        // non-END continuation fragment must fail closed on max_total_buffer_bytes, and a valid
        // END fragment within max_message_bytes must still complete and free memory.
        let mut r_cap = PsrpReassembler::with_limits(4, 8, 12, 16);
        assert_eq!(
            r_cap.push(PsrpFragment {
                object_id: 1,
                fragment_id: 0,
                flags: PSRP_FLAG_START,
                data: vec![0xAA; 6],
            })?,
            None
        );
        assert_eq!(
            r_cap.push(PsrpFragment {
                object_id: 2,
                fragment_id: 0,
                flags: PSRP_FLAG_START,
                data: vec![0xBB; 6],
            })?,
            None
        );
        assert_eq!(
            r_cap.push(PsrpFragment {
                object_id: 1,
                fragment_id: 1,
                flags: 0,
                data: vec![0xCC; 4],
            })?,
            None
        );
        assert_eq!(r_cap.buffered_bytes(), 16);
        assert!(
            r_cap
                .push(PsrpFragment {
                    object_id: 2,
                    fragment_id: 1,
                    flags: 0,
                    data: vec![0xCC; 1],
                })
                .is_err()
        );
        let done_1 = r_cap.push(PsrpFragment {
            object_id: 1,
            fragment_id: 2,
            flags: PSRP_FLAG_END,
            data: vec![0xDD; 2],
        })?;
        assert_eq!(done_1.as_deref().map(<[u8]>::len), Some(12));
        assert_eq!(r_cap.buffered_bytes(), 6);

        // Descending-ID out-of-order single-fragment completion inserts at the front of the
        // sorted VecDeque up to MAX_COMPLETED_OBJECT_HISTORY, then drains contiguously to the
        // frontier via O(1) pop_front when object_id 1 arrives; exceeding
        // MAX_COMPLETED_OBJECT_HISTORY in ascending sparse order enforces the sliding fence via
        // O(1) pop_front + back insert, and middle insertions remain sorted via binary search.
        let mut r_desc = PsrpReassembler::new();
        // Verify middle insertion into sorted VecDeque (non-monotonic out-of-order IDs).
        for obj_id in [2u64, 6u64, 4u64] {
            assert_eq!(
                r_desc.push(PsrpFragment {
                    object_id: obj_id,
                    fragment_id: 0,
                    flags: PSRP_FLAG_START | PSRP_FLAG_END,
                    data: vec![0x54],
                })?,
                Some(vec![0x54])
            );
        }
        assert_eq!(r_desc.completed_above_frontier, VecDeque::from([2, 4, 6]));
        let mut r_desc = PsrpReassembler::new();
        let max_hist = u64::try_from(MAX_COMPLETED_OBJECT_HISTORY).unwrap_or(4096);
        for obj_id in (2..=max_hist + 1).rev() {
            assert_eq!(
                r_desc.push(PsrpFragment {
                    object_id: obj_id,
                    fragment_id: 0,
                    flags: PSRP_FLAG_START | PSRP_FLAG_END,
                    data: vec![0x55],
                })?,
                Some(vec![0x55])
            );
        }
        assert_eq!(
            r_desc.completed_above_frontier.len(),
            MAX_COMPLETED_OBJECT_HISTORY
        );
        assert_eq!(
            r_desc.push(PsrpFragment {
                object_id: 1,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: vec![0x55],
            })?,
            Some(vec![0x55])
        );
        assert!(r_desc.completed_above_frontier.is_empty());
        assert_eq!(r_desc.retired_through, max_hist + 1);
        assert!(
            r_desc
                .push(PsrpFragment {
                    object_id: max_hist + 1,
                    fragment_id: 0,
                    flags: PSRP_FLAG_START | PSRP_FLAG_END,
                    data: vec![0x55],
                })
                .is_err()
        );
        // Exceeding MAX_COMPLETED_OBJECT_HISTORY in ascending sparse order evicts the oldest
        // element and advances retired_through.
        let evict_base = max_hist + 10;
        for offset in 0..=(max_hist + 8) {
            let obj_id = evict_base + offset * 2;
            assert_eq!(
                r_desc.push(PsrpFragment {
                    object_id: obj_id,
                    fragment_id: 0,
                    flags: PSRP_FLAG_START | PSRP_FLAG_END,
                    data: vec![0x56],
                })?,
                Some(vec![0x56])
            );
        }
        assert!(r_desc.completed_above_frontier.len() <= MAX_COMPLETED_OBJECT_HISTORY);
        assert!(r_desc.retired_through >= evict_base);
        assert!(
            r_desc
                .push(PsrpFragment {
                    object_id: evict_base,
                    fragment_id: 0,
                    flags: PSRP_FLAG_START | PSRP_FLAG_END,
                    data: vec![0x56],
                })
                .is_err()
        );

        // Strict ASCII-digit protocolversion parsing rejects leading `+` or embedded comments/refs.
        for bad_ver in ["+2.3", "2.+3", "+2.+3", ".3", "2."] {
            assert!(parse_protocol_version(bad_ver).is_err());
        }
        let comment_ver_msg = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_SESSION_CAPABILITY,
            [0u8; 16],
            [0u8; 16],
            String::from(
                "<Obj><MS><Version N=\"protocolversion\">2<!--x-->.3</Version></MS></Obj>",
            ),
        )?;
        let mut pool_strict = RunspacePoolFsm::new([0x31; 16])?;
        pool_strict.begin_open()?;
        assert!(pool_strict.apply_server_message(&comment_ver_msg).is_err());

        // 8-hex PSRP escape boundary checks: non-underscore delimiters stay literal; out-of-range
        // high nibbles (h0, h1) reject in strict decode and substitute U+FFFD in lossy decode.
        assert_eq!(decode_psrp_string("Ax0001F600_")?, "Ax0001F600_");
        assert_eq!(decode_psrp_string("_x0001F600A")?, "_x0001F600A");
        assert!(decode_psrp_string("_x10000041_").is_err());
        assert!(decode_psrp_string("_x01000041_").is_err());
        assert_eq!(decode_psrp_string_lossy("Ax0001F600_")?, "Ax0001F600_");
        assert_eq!(decode_psrp_string_lossy("_x0001F600A")?, "_x0001F600A");
        assert_eq!(decode_psrp_string_lossy("_x10000041_")?, "\u{FFFD}");
        assert_eq!(decode_psrp_string_lossy("_x01000041_")?, "\u{FFFD}");

        // Exact MAX_XML_TEXT_BYTES boundary on decode_psrp_string_lossy.
        let exact_lossy = "a".repeat(crate::xml::MAX_XML_TEXT_BYTES);
        assert_eq!(
            decode_psrp_string_lossy(&exact_lossy)?.len(),
            crate::xml::MAX_XML_TEXT_BYTES
        );
        assert!(decode_psrp_string_lossy(&format!("{exact_lossy}a")).is_err());

        // CLIXML <Props> Exception object container and root <Obj> vs non-<Obj> stream extraction.
        let props_err_doc = crate::xml::parse_document(
            b"<Obj><Props><Obj N=\"Exception\"><MS><S N=\"Message\">props-boom</S></MS></Obj></Props></Obj>",
        )?;
        assert_eq!(
            extract_error_record_message(&props_err_doc),
            Some("props-boom")
        );
        let obj_stream_doc =
            crate::xml::parse_document(b"<Obj><MS><S N=\"Message\">warn-obj</S></MS></Obj>")?;
        assert_eq!(
            extract_stream_record_message(&obj_stream_doc),
            Some("warn-obj")
        );
        let non_obj_stream_doc = crate::xml::parse_document(
            b"<Other><MS><S N=\"Message\">warn-non-obj</S></MS></Other>",
        )?;
        assert_eq!(extract_stream_record_message(&non_obj_stream_doc), None);

        // CLIXML namespace policy: unqualified and official PowerShell CLIXML namespace pass,
        // while arbitrary foreign XML namespaces and non-Obj/S string roots fail closed.
        let ns_ok_ctrl = crate::xml::parse_document(
            format!("<Obj xmlns=\"{CLIXML_NS}\"><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>")
                .as_bytes(),
        )?;
        assert_eq!(
            extract_top_level_clixml_member(&ns_ok_ctrl, "I32", "RunspaceState")?,
            "2"
        );
        let ns_ok_str = crate::xml::parse_document(
            format!("<Obj xmlns=\"{CLIXML_NS}\"><S>ns-string</S></Obj>").as_bytes(),
        )?;
        assert_eq!(extract_clixml_string(&ns_ok_str), Some("ns-string"));
        let ns_ok_root_s =
            crate::xml::parse_document(format!("<S xmlns=\"{CLIXML_NS}\">root-s</S>").as_bytes())?;
        assert_eq!(extract_clixml_string(&ns_ok_root_s), Some("root-s"));
        let ns_ok_err = crate::xml::parse_document(format!(
            "<Obj xmlns=\"{CLIXML_NS}\"><Props><Obj N=\"Exception\"><MS><S N=\"Message\">ns-err</S></MS></Obj></Props></Obj>"
        ).as_bytes())?;
        assert_eq!(extract_error_record_message(&ns_ok_err), Some("ns-err"));

        for bad_ctrl in [
            "<Obj xmlns=\"urn:evil\"><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>",
            "<Obj><e:MS xmlns:e=\"urn:evil\"><I32 N=\"RunspaceState\">2</I32></e:MS></Obj>",
            "<Obj><MS><e:I32 xmlns:e=\"urn:evil\" N=\"RunspaceState\">2</e:I32></MS></Obj>",
        ] {
            let doc = crate::xml::parse_document(bad_ctrl.as_bytes())?;
            assert!(
                extract_top_level_clixml_member(&doc, "I32", "RunspaceState").is_err(),
                "expected foreign namespace rejection for {bad_ctrl}"
            );
        }
        for bad_str in [
            "<Other><S>spoof</S></Other>",
            "<S xmlns=\"urn:evil\">spoof</S>",
            "<Obj xmlns=\"urn:evil\"><S>spoof</S></Obj>",
            "<Obj><e:S xmlns:e=\"urn:evil\">spoof</e:S></Obj>",
        ] {
            let doc = crate::xml::parse_document(bad_str.as_bytes())?;
            assert_eq!(
                extract_clixml_string(&doc),
                None,
                "expected CLIXML string rejection for {bad_str}"
            );
        }
        for bad_err in [
            "<Obj xmlns=\"urn:evil\"><MS><S N=\"Message\">spoof</S></MS></Obj>",
            "<Obj><e:MS xmlns:e=\"urn:evil\"><S N=\"Message\">spoof</S></e:MS></Obj>",
            "<Obj><MS><e:S xmlns:e=\"urn:evil\" N=\"Message\">spoof</e:S></MS></Obj>",
            "<Obj><Props><e:Obj xmlns:e=\"urn:evil\" N=\"Exception\"><MS><S N=\"Message\">spoof</S></MS></e:Obj></Props></Obj>",
        ] {
            let doc = crate::xml::parse_document(bad_err.as_bytes())?;
            assert_eq!(
                extract_error_record_message(&doc),
                None,
                "expected CLIXML error rejection for {bad_err}"
            );
        }
        let bad_prog = crate::xml::parse_document(
            b"<Obj xmlns=\"urn:evil\"><MS><S N=\"Activity\">spoof</S></MS></Obj>",
        )?;
        assert_eq!(extract_progress_record_message(&bad_prog), None);
        let bad_info = crate::xml::parse_document(
            b"<Obj xmlns=\"urn:evil\"><MS><S N=\"MessageData\">spoof</S></MS></Obj>",
        )?;
        assert_eq!(extract_information_record_message(&bad_info), None);

        // Inbound PSRP fragments larger than outbound MAX_PSRP_FRAGMENT_BYTES (64 KiB) up to
        // MAX_INBOUND_PSRP_FRAGMENT_BYTES are admitted, while MAX_INBOUND_PSRP_FRAGMENT_BYTES + 1
        // is rejected.
        assert_eq!(
            MAX_INBOUND_PSRP_FRAGMENT_BYTES,
            (crate::wsman::MAX_WSMAN_ENVELOPE_BYTES / 4) * 3 - PSRP_FRAGMENT_HEADER_BYTES
        );
        let large_inbound = PsrpFragment {
            object_id: 1,
            fragment_id: 0,
            flags: PSRP_FLAG_START | PSRP_FLAG_END,
            data: vec![0x5Au8; MAX_INBOUND_PSRP_FRAGMENT_BYTES],
        };
        let encoded_large = large_inbound.encode()?;
        let decoded_large = PsrpFragment::decode_single(&encoded_large)?;
        assert_eq!(decoded_large.data.len(), MAX_INBOUND_PSRP_FRAGMENT_BYTES);
        let stream_large = decode_fragment_stream(&encoded_large)?;
        assert_eq!(stream_large.len(), 1);
        let mut r_large = PsrpReassembler::new();
        let assembled_large = r_large.push(decoded_large)?;
        assert_eq!(
            assembled_large.as_ref().map(Vec::len),
            Some(MAX_INBOUND_PSRP_FRAGMENT_BYTES)
        );
        let oversized_inbound = PsrpFragment {
            object_id: 2,
            fragment_id: 0,
            flags: PSRP_FLAG_START | PSRP_FLAG_END,
            data: vec![0x5Au8; MAX_INBOUND_PSRP_FRAGMENT_BYTES + 1],
        };
        assert!(oversized_inbound.encode().is_err());

        // Stream chunk cap admits >128 distinct single-fragment objects up to
        // MAX_FRAGMENTS_PER_STREAM_CHUNK and rejects MAX_FRAGMENTS_PER_STREAM_CHUNK + 1.
        let mut batch_stream = Vec::new();
        for obj_id in 1..=u64::try_from(MAX_FRAGMENTS_PER_STREAM_CHUNK)
            .map_err(|_| WinRmError::Psrp("u64 conversion"))?
        {
            let f = PsrpFragment {
                object_id: obj_id,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: vec![0x01],
            }
            .encode()?;
            batch_stream.extend_from_slice(&f);
        }
        let decoded_batch = decode_fragment_stream(&batch_stream)?;
        assert_eq!(decoded_batch.len(), MAX_FRAGMENTS_PER_STREAM_CHUNK);
        let extra_frag = PsrpFragment {
            object_id: u64::try_from(MAX_FRAGMENTS_PER_STREAM_CHUNK + 1)
                .map_err(|_| WinRmError::Psrp("u64 conversion"))?,
            fragment_id: 0,
            flags: PSRP_FLAG_START | PSRP_FLAG_END,
            data: vec![0x01],
        }
        .encode()?;
        batch_stream.extend_from_slice(&extra_frag);
        assert_eq!(
            decode_fragment_stream(&batch_stream),
            Err(WinRmError::Psrp(
                "psrp fragment stream exceeds fragment cap"
            ))
        );

        // PsrpMessage::new rejects any leading UTF-8 BOM in data_xml, and PsrpMessage::decode
        // strips at most one leading UTF-8 BOM and rejects a double BOM.
        assert!(
            PsrpMessage::new(
                PSRP_DESTINATION_CLIENT,
                PSRP_MSG_PIPELINE_OUTPUT,
                RPID,
                PID,
                String::from("\u{FEFF}<S>bom</S>"),
            )
            .is_err()
        );
        let mut double_bom_wire = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_PIPELINE_OUTPUT,
            RPID,
            PID,
            String::from("<S>ok</S>"),
        )?
        .encode();
        double_bom_wire.splice(
            PSRP_MESSAGE_HEADER_BYTES..PSRP_MESSAGE_HEADER_BYTES,
            [0xEF, 0xBB, 0xBF, 0xEF, 0xBB, 0xBF],
        );
        assert!(PsrpMessage::decode(&double_bom_wire).is_err());

        Ok(())
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn format_psrp_code_unit(unit: u16) -> [u8; 7] {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        [
            b'_',
            b'x',
            HEX[usize::from((unit >> 12) & 0x0F)],
            HEX[usize::from((unit >> 8) & 0x0F)],
            HEX[usize::from((unit >> 4) & 0x0F)],
            HEX[usize::from(unit & 0x0F)],
            b'_',
        ]
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_psrp_fragment_header_roundtrip_and_reserved_flag_rejection() {
        let object_id: u64 = kani::any();
        let fragment_id: u64 = kani::any();
        let flags: u8 = kani::any();
        let blob_len: usize = kani::any();

        // 1. Exhaustive header validation over full u64/u8/usize domains (0 allocations).
        let header_ok = object_id >= 1
            && (flags & !PSRP_VALID_FLAGS_MASK) == 0
            && ((fragment_id == 0 && (flags & PSRP_FLAG_START) != 0)
                || (fragment_id > 0 && (flags & PSRP_FLAG_START) == 0))
            && blob_len >= 1
            && blob_len <= MAX_PSRP_FRAGMENT_BYTES;
        let hdr_res = validate_fragment_header(
            object_id,
            fragment_id,
            flags,
            blob_len,
            MAX_PSRP_FRAGMENT_BYTES,
        );
        assert_eq!(hdr_res.is_ok(), header_ok);
        kani::cover!(hdr_res.is_ok());
        kani::cover!(hdr_res.is_err());

        // 2. Concrete-length encode/decode roundtrip over arbitrary header fields and payload bytes.
        let b0: u8 = kani::any();
        let b1: u8 = kani::any();
        let frag = PsrpFragment {
            object_id,
            fragment_id,
            flags,
            data: vec![b0, b1],
        };
        let encode_expected = object_id >= 1
            && (flags & !PSRP_VALID_FLAGS_MASK) == 0
            && ((fragment_id == 0 && (flags & PSRP_FLAG_START) != 0)
                || (fragment_id > 0 && (flags & PSRP_FLAG_START) == 0));
        let res = frag.encode();
        assert_eq!(res.is_ok(), encode_expected);
        if let Ok(encoded) = res {
            let decoded = PsrpFragment::decode_single(&encoded);
            assert_eq!(decoded, Ok(frag));
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_psrp_reassembler_enforces_sequential_order_and_replay_fence() {
        let mut r = PsrpReassembler::with_limits(2, 4, 8, 8);
        let obj: u64 = kani::any();
        kani::assume(obj >= 1);
        let b0: u8 = kani::any();
        let b1: u8 = kani::any();
        let second_frag_id: u64 = kani::any();
        kani::assume(second_frag_id >= 1 && second_frag_id <= 3);

        let mut d0 = Vec::with_capacity(2);
        d0.push(b0);
        let f0 = PsrpFragment {
            object_id: obj,
            fragment_id: 0,
            flags: PSRP_FLAG_START,
            data: d0,
        };
        let mut d1 = Vec::with_capacity(1);
        d1.push(b1);
        let f_next = PsrpFragment {
            object_id: obj,
            fragment_id: second_frag_id,
            flags: PSRP_FLAG_END,
            data: d1,
        };

        assert!(matches!(r.push(f0), Ok(None)));
        assert_eq!(r.buffered_bytes(), 1);
        let res = r.push(f_next);
        if second_frag_id == 1 {
            assert!(matches!(res, Ok(Some(ref assembled)) if assembled.as_slice() == [b0, b1]));
            assert_eq!(r.buffered_bytes(), 0);
            // Any replay on the completed object_id must fail closed.
            let mut d_replay = Vec::with_capacity(1);
            d_replay.push(b0);
            let f_replay = PsrpFragment {
                object_id: obj,
                fragment_id: 0,
                flags: PSRP_FLAG_START,
                data: d_replay,
            };
            let replay = r.push(f_replay);
            assert!(replay.is_err());
            kani::cover!(replay.is_err());
        } else {
            assert!(res.is_err());
            assert_eq!(r.buffered_bytes(), 1);
            kani::cover!(res.is_err());
        }
    }

    #[kani::proof]
    #[kani::unwind(3)]
    fn kani_psrp_reassembler_sliding_fence_in_order_bounds_history() {
        // Bounded 2-object in-order sliding-fence proof:
        // With skipped object 1 and history ceiling 1, completing strictly increasing
        // IDs [id1, id2] evicts oldest (id1), slides retired_through >= id1, bounds
        // completed_above_frontier, and marks every ID in 1..=id1 as completed/retired.
        let id1: u64 = kani::any();
        let id2: u64 = kani::any();
        kani::assume(id1 >= 2 && id1 <= 4);
        kani::assume(id2 > id1 && id2 <= 6);
        let mut sliding = PsrpReassembler::with_limits_and_history(2, 4, 8, 8, 1);
        assert!(sliding.record_completed(id1).is_ok());
        assert!(sliding.record_completed(id2).is_ok());
        assert!(sliding.retired_through >= id1);
        assert!(sliding.completed_above_frontier.len() <= 1);
        kani::cover!(id2 == id1 + 1);
        kani::cover!(id2 > id1 + 1);
        let replay_id: u64 = kani::any();
        kani::assume(replay_id >= 1 && replay_id <= id1);
        assert!(sliding.is_completed_or_retired(replay_id));
        assert!(sliding.is_completed_or_retired(id2));
        kani::cover!(replay_id == 1);
        kani::cover!(replay_id == id1);
    }

    #[kani::proof]
    #[kani::unwind(3)]
    fn kani_psrp_reassembler_sliding_fence_out_of_order_bounds_history() {
        // Bounded 2-object out-of-order sliding-fence proof:
        // With skipped object 1 and history ceiling 1, completing [id2, id1] takes the
        // object_id == oldest eviction path, slides retired_through >= id1, bounds
        // completed_above_frontier, and marks every ID in 1..=id1 and id2 as completed/retired.
        let id1: u64 = kani::any();
        let id2: u64 = kani::any();
        kani::assume(id1 >= 2 && id1 <= 4);
        kani::assume(id2 > id1 && id2 <= 6);
        let mut sliding = PsrpReassembler::with_limits_and_history(2, 4, 8, 8, 1);
        assert!(sliding.record_completed(id2).is_ok());
        assert!(sliding.record_completed(id1).is_ok());
        assert!(sliding.retired_through >= id1);
        assert!(sliding.completed_above_frontier.len() <= 1);
        kani::cover!(id2 == id1 + 1);
        kani::cover!(id2 > id1 + 1);
        let replay_id: u64 = kani::any();
        kani::assume(replay_id >= 1 && replay_id <= id1);
        assert!(sliding.is_completed_or_retired(replay_id));
        assert!(sliding.is_completed_or_retired(id2));
        kani::cover!(replay_id == 1);
        kani::cover!(replay_id == id1);
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_psrp_reassembler_stalled_inflight_prevents_fence_eviction() {
        // Stalled in-flight object 1 prevents sliding-fence eviction past 1.
        let b0: u8 = kani::any();
        let id1: u64 = kani::any();
        let id2: u64 = kani::any();
        kani::assume(id1 >= 2 && id1 <= 4);
        kani::assume(id2 > id1 && id2 <= 6);
        let mut stalled = PsrpReassembler::with_limits_and_history(2, 4, 8, 8, 1);
        let mut s1 = Vec::with_capacity(1);
        s1.push(b0);
        assert!(matches!(
            stalled.push(PsrpFragment {
                object_id: 1,
                fragment_id: 0,
                flags: PSRP_FLAG_START,
                data: s1,
            }),
            Ok(None)
        ));
        let mut s2 = Vec::with_capacity(1);
        s2.push(b0);
        assert!(matches!(
            stalled.push(PsrpFragment {
                object_id: id1,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: s2,
            }),
            Ok(Some(_))
        ));
        let mut s3 = Vec::with_capacity(1);
        s3.push(b0);
        assert!(
            stalled
                .push(PsrpFragment {
                    object_id: id2,
                    fragment_id: 0,
                    flags: PSRP_FLAG_START | PSRP_FLAG_END,
                    data: s3,
                })
                .is_err()
        );
        assert_eq!(stalled.inflight_count(), 1);
        kani::cover!(stalled.inflight_count() == 1);
        kani::cover!(id1 == 2 && id2 == 3);
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn kani_psrp_string_escape_roundtrip_and_surrogate_rejection() {
        let ch: char = kani::any();
        let encoded = encode_psrp_char(ch);
        assert!(encoded.is_ok());
        if let Ok(enc) = encoded {
            match enc {
                PsrpEncodedChar::SingleUnit(unit) => {
                    let buf = format_psrp_code_unit(unit);
                    assert_eq!(decode_psrp_escape_at(&buf), Ok(Some((ch, 7))));
                    kani::cover!(ch.is_control());
                    kani::cover!(!crate::xml::is_valid_xml_char(ch));
                }
                PsrpEncodedChar::SurrogatePair(hi, lo) => {
                    let hb = format_psrp_code_unit(hi);
                    let lb = format_psrp_code_unit(lo);
                    let buf = [
                        hb[0], hb[1], hb[2], hb[3], hb[4], hb[5], hb[6], lb[0], lb[1], lb[2],
                        lb[3], lb[4], lb[5], lb[6],
                    ];
                    assert_eq!(decode_psrp_escape_at(&buf), Ok(Some((ch, 14))));
                    kani::cover!(u32::from(ch) > 0xFFFF);
                }
                PsrpEncodedChar::PassThrough(c) => {
                    assert_eq!(c, ch);
                    assert!(!ch.is_control());
                    assert!(crate::xml::is_valid_xml_char(ch));
                    assert!(u32::from(ch) <= 0xFFFF);
                    kani::cover!(true);
                }
            }
        }

        // Unpaired high or low surrogate code units always fail closed.
        let unit: u16 = kani::any();
        kani::assume((0xD800..=0xDFFF).contains(&unit));
        let lone = format_psrp_code_unit(unit);
        assert!(decode_psrp_escape_at(&lone).is_err());
        kani::cover!(unit <= 0xDBFF);
        kani::cover!(unit >= 0xDC00);

        // High surrogate followed by any non-low surrogate code unit fails closed.
        let hi: u16 = kani::any();
        let bad_lo: u16 = kani::any();
        kani::assume((0xD800..=0xDBFF).contains(&hi));
        kani::assume(!(0xDC00..=0xDFFF).contains(&bad_lo));
        let hb = format_psrp_code_unit(hi);
        let lb = format_psrp_code_unit(bad_lo);
        let pair = [
            hb[0], hb[1], hb[2], hb[3], hb[4], hb[5], hb[6], lb[0], lb[1], lb[2], lb[3], lb[4],
            lb[5], lb[6],
        ];
        assert!(decode_psrp_escape_at(&pair).is_err());
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn kani_psrp_full_string_escape_roundtrip() {
        // Bounded multi-character encode_psrp_step -> decode_psrp_escape_at roundtrip over
        // every escape-triggering class: single literal, `_x`/`_X` lookahead, `__`, `_0`, `_\0`,
        // adjacent controls, non-XML BMP scalar (`U+FFFF`), and supplementary surrogate pair
        // (`U+1F600`). Uses fixed stack buffers and explicit 2-step progression so CBMC proves
        // the exact encoder/decoder semantics without heap growth or symbolic `memcmp` loops.
        const SAMPLES: [&str; 12] = [
            "_",
            "_x",
            "_X",
            "__",
            "_0",
            "_\0",
            "\0_",
            "\0\0",
            "\x1Fa",
            "\x7F_",
            "\u{FFFF}",
            "\u{1F600}",
        ];
        let idx: usize = kani::any();
        kani::assume(idx < SAMPLES.len());
        let raw = SAMPLES[idx];
        let raw_bytes = raw.as_bytes();

        let mut enc_buf = [0u8; 16];
        let mut enc_len = 0usize;
        let mut rest = raw;

        for _ in 0..2 {
            if let Some(step) = encode_psrp_step(rest) {
                assert!(step.is_ok());
                if let Ok((enc, consumed)) = step {
                    match enc {
                        PsrpEncodedChar::SingleUnit(unit) => {
                            let unit_bytes = format_psrp_code_unit(unit);
                            enc_buf[enc_len] = unit_bytes[0];
                            enc_buf[enc_len + 1] = unit_bytes[1];
                            enc_buf[enc_len + 2] = unit_bytes[2];
                            enc_buf[enc_len + 3] = unit_bytes[3];
                            enc_buf[enc_len + 4] = unit_bytes[4];
                            enc_buf[enc_len + 5] = unit_bytes[5];
                            enc_buf[enc_len + 6] = unit_bytes[6];
                            enc_len += 7;
                        }
                        PsrpEncodedChar::SurrogatePair(hi, lo) => {
                            let hb = format_psrp_code_unit(hi);
                            let lb = format_psrp_code_unit(lo);
                            enc_buf[enc_len] = hb[0];
                            enc_buf[enc_len + 1] = hb[1];
                            enc_buf[enc_len + 2] = hb[2];
                            enc_buf[enc_len + 3] = hb[3];
                            enc_buf[enc_len + 4] = hb[4];
                            enc_buf[enc_len + 5] = hb[5];
                            enc_buf[enc_len + 6] = hb[6];
                            enc_buf[enc_len + 7] = lb[0];
                            enc_buf[enc_len + 8] = lb[1];
                            enc_buf[enc_len + 9] = lb[2];
                            enc_buf[enc_len + 10] = lb[3];
                            enc_buf[enc_len + 11] = lb[4];
                            enc_buf[enc_len + 12] = lb[5];
                            enc_buf[enc_len + 13] = lb[6];
                            enc_len += 14;
                        }
                        PsrpEncodedChar::PassThrough(ch) => {
                            let mut tmp = [0u8; 4];
                            let s = ch.encode_utf8(&mut tmp).as_bytes();
                            let n = s.len();
                            let mut i = 0usize;
                            while i < n {
                                enc_buf[enc_len + i] = s[i];
                                i += 1;
                            }
                            enc_len += n;
                        }
                    }
                    rest = &rest[consumed..];
                }
            }
        }
        assert!(encode_psrp_step(rest).is_none());

        let mut dec_buf = [0u8; 8];
        let mut dec_len = 0usize;
        let mut pos = 0usize;
        for _ in 0..2 {
            if pos < enc_len {
                let dec = decode_psrp_escape_at(&enc_buf[pos..enc_len]);
                assert!(dec.is_ok());
                if let Ok(Some((ch, consumed))) = dec {
                    let mut tmp = [0u8; 4];
                    let s = ch.encode_utf8(&mut tmp).as_bytes();
                    let n = s.len();
                    let mut i = 0usize;
                    while i < n {
                        dec_buf[dec_len + i] = s[i];
                        i += 1;
                    }
                    dec_len += n;
                    pos += consumed;
                } else {
                    dec_buf[dec_len] = enc_buf[pos];
                    dec_len += 1;
                    pos += 1;
                }
            }
        }
        assert_eq!(pos, enc_len);
        assert_eq!(dec_len, raw_bytes.len());
        let mut i = 0usize;
        while i < raw_bytes.len() {
            assert_eq!(dec_buf[i], raw_bytes[i]);
            i += 1;
        }
        kani::cover!(enc_len != raw_bytes.len());
        kani::cover!(enc_len == raw_bytes.len());
        kani::cover!(enc_len == 14);
    }
}

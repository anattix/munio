//! WS-Man SOAP 1.2 envelope builders, hardened namespace-validated XML response parsers,
//! `RelatesTo` correlation, `.NET` mixed-endian GUID formatting, and strict canonical RFC 4648
//! Base64 encoding/decoding.

use munio_custody::secret::SecretVec;

use crate::error::WinRmError;
use crate::xml::{
    XmlDocument, XmlElement, escape_xml_attr, escape_xml_text, parse_document_with_text_limit,
};

/// Canonical WS-Man SOAP 1.2 content type required on every WinRM request and response.
pub const WSMAN_SOAP_CONTENT_TYPE: &str = "application/soap+xml;charset=UTF-8";

/// Prefix for all `[MS-PSRP]` PowerShell WS-Man ResourceURIs.
const PSRP_RESOURCE_URI_PREFIX: &str = "http://schemas.microsoft.com/powershell/";

/// Default WS-Man ResourceURI for `[MS-PSRP]` PowerShell remoting shells.
pub const DEFAULT_PSRP_RESOURCE_URI: &str =
    "http://schemas.microsoft.com/powershell/Microsoft.PowerShell";

/// Maximum admitted WS-Man SOAP envelope size in bytes (`512 KiB`).
pub const MAX_WSMAN_ENVELOPE_BYTES: usize = 512 * 1024;

/// Maximum admitted single XML text node size inside a WS-Man SOAP 1.2 envelope (`512 KiB`).
///
/// Base64-encoded `[MS-PSRP]` `<rsp:Stream>` and `<p:creationXml>` elements can exceed the
/// generic `256 KiB` CLIXML text node limit while remaining bounded by
/// [`MAX_WSMAN_ENVELOPE_BYTES`].
pub const MAX_WSMAN_SOAP_TEXT_BYTES: usize = MAX_WSMAN_ENVELOPE_BYTES;

/// Default WS-Man `<w:OperationTimeout>` duration in seconds (`PT60S`).
pub const DEFAULT_WSMAN_OPERATION_TIMEOUT_SECS: u32 = 60;

/// Hard ceiling for WS-Man `<w:OperationTimeout>` in seconds (`PT300S`).
pub const MAX_WSMAN_OPERATION_TIMEOUT_SECS: u32 = 300;

/// Numeric `f:WSManFault/@Code` (`0x80338029`) returned by WinRM when a `Receive` poll reaches
/// `OperationTimeout` with no new data.
pub const WSMAN_FAULT_CODE_OPERATION_TIMEDOUT: u32 = 2_150_858_793;

/// Maximum length of a sanitized SOAP fault code or reason stored in [`WinRmError::SoapFault`].
const MAX_FAULT_FIELD_LEN: usize = 256;

const SOAP_ENV_NS: &str = "http://www.w3.org/2003/05/soap-envelope";
const WSA_NS: &str = "http://schemas.xmlsoap.org/ws/2004/08/addressing";
const WSMAN_NS: &str = "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd";
const RSP_NS: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell";
const PSRP_NS: &str = "http://schemas.microsoft.com/powershell";
const WSMAN_ID_NS: &str = "http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd";
const WSMAN_FAULT_NS: &str = "http://schemas.microsoft.com/wbem/wsman/1/wsmanfault";
const WST_NS: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer";

const ACTION_CREATE: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create";
const ACTION_CREATE_RESPONSE: &str =
    "http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse";
const ACTION_DELETE: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete";
const ACTION_DELETE_RESPONSE: &str =
    "http://schemas.xmlsoap.org/ws/2004/09/transfer/DeleteResponse";
const ACTION_COMMAND: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command";
const ACTION_COMMAND_RESPONSE: &str =
    "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandResponse";
const ACTION_SEND: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Send";
const ACTION_SEND_RESPONSE: &str =
    "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/SendResponse";
const ACTION_RECEIVE: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive";
const ACTION_RECEIVE_RESPONSE: &str =
    "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/ReceiveResponse";
const ACTION_SIGNAL: &str = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Signal";
const ACTION_SIGNAL_RESPONSE: &str =
    "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/SignalResponse";
const ACTION_IDENTIFY_RESPONSE: &str =
    "http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity/IdentifyResponse";
const ADMITTED_FAULT_ACTIONS: &[&str] = &[
    "http://schemas.dmtf.org/wbem/wsman/1/wsman/fault",
    "http://schemas.xmlsoap.org/ws/2004/08/addressing/fault",
    "http://www.w3.org/2005/08/addressing/soap/fault",
];
const SIGNAL_TERMINATE: &str =
    "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/signal/terminate";
const COMMAND_STATE_DONE: &str =
    "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done";
const COMMAND_STATE_RUNNING: &str =
    "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Running";
const COMMAND_STATE_PENDING: &str =
    "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Pending";

const BASE64_ENCODE_TABLE: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Error returned by strict RFC 4648 standard Base64 decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Base64Error {
    /// Input byte length is not a multiple of 4.
    InvalidLength,
    /// Input contains a byte outside the RFC 4648 alphabet or misplaced `=`.
    InvalidByte,
    /// Non-zero trailing padding bits detected.
    NonCanonicalPadding,
}

/// Encode `input` into caller-provided `out` buffer as canonical RFC 4648 Base64.
pub(crate) fn encode_base64_into(input: &[u8], out: &mut [u8]) -> Option<usize> {
    let needed = input.len().div_ceil(3).checked_mul(4)?;
    if out.len() < needed {
        return None;
    }
    let mut pos = 0usize;
    let (chunks, rem) = input.as_chunks::<3>();
    for chunk in chunks {
        let n = u32::from_be_bytes([0, chunk[0], chunk[1], chunk[2]]);
        out[pos] = BASE64_ENCODE_TABLE[((n >> 18) & 0x3F) as usize];
        out[pos + 1] = BASE64_ENCODE_TABLE[((n >> 12) & 0x3F) as usize];
        out[pos + 2] = BASE64_ENCODE_TABLE[((n >> 6) & 0x3F) as usize];
        out[pos + 3] = BASE64_ENCODE_TABLE[(n & 0x3F) as usize];
        pos += 4;
    }
    match rem.len() {
        1 => {
            let n = u32::from_be_bytes([0, rem[0], 0, 0]);
            out[pos] = BASE64_ENCODE_TABLE[((n >> 18) & 0x3F) as usize];
            out[pos + 1] = BASE64_ENCODE_TABLE[((n >> 12) & 0x3F) as usize];
            out[pos + 2] = b'=';
            out[pos + 3] = b'=';
            pos += 4;
        }
        2 => {
            let n = u32::from_be_bytes([0, rem[0], rem[1], 0]);
            out[pos] = BASE64_ENCODE_TABLE[((n >> 18) & 0x3F) as usize];
            out[pos + 1] = BASE64_ENCODE_TABLE[((n >> 12) & 0x3F) as usize];
            out[pos + 2] = BASE64_ENCODE_TABLE[((n >> 6) & 0x3F) as usize];
            out[pos + 3] = b'=';
            pos += 4;
        }
        _ => {}
    }
    Some(pos)
}

/// Encode `input` bytes using canonical RFC 4648 standard Base64 with `=` padding.
#[must_use]
pub fn encode_base64_strict(input: &[u8]) -> String {
    let needed = input.len().div_ceil(3) * 4;
    let mut buf = vec![0u8; needed];
    let written = encode_base64_into(input, &mut buf).unwrap_or(0);
    let mut out = String::with_capacity(written);
    for &b in &buf[..written] {
        out.push(char::from(b));
    }
    out
}

const fn decode_b64_val(b: u8) -> Result<u8, Base64Error> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(Base64Error::InvalidByte),
    }
}

/// Decode canonical RFC 4648 standard Base64 into caller-provided `out` slice, scrubbing any
/// partially written prefix on error.
pub(crate) fn decode_base64_into(bytes: &[u8], out: &mut [u8]) -> Result<usize, Base64Error> {
    if !bytes.len().is_multiple_of(4) {
        return Err(Base64Error::InvalidLength);
    }
    if bytes.is_empty() {
        return Ok(0);
    }
    let max_out = (bytes.len() / 4) * 3;
    if out.len() < max_out {
        return Err(Base64Error::InvalidLength);
    }
    match decode_base64_into_unchecked(bytes, &mut out[..max_out]) {
        Ok(len) => Ok(len),
        Err(err) => {
            out[..max_out].fill(0);
            Err(err)
        }
    }
}

fn decode_base64_into_unchecked(bytes: &[u8], out: &mut [u8]) -> Result<usize, Base64Error> {
    let mut pos = 0usize;
    let (quads, _) = bytes.as_chunks::<4>();
    let total = quads.len();
    for (q_idx, quad) in quads.iter().enumerate() {
        let is_last = q_idx + 1 == total;
        let v0 = decode_b64_val(quad[0])?;
        let v1 = decode_b64_val(quad[1])?;
        if quad[2] == b'=' {
            if !is_last || quad[3] != b'=' {
                return Err(Base64Error::InvalidByte);
            }
            if (v1 & 0x0F) != 0 {
                return Err(Base64Error::NonCanonicalPadding);
            }
            out[pos] = (v0 << 2) + (v1 >> 4);
            pos += 1;
        } else {
            let v2 = decode_b64_val(quad[2])?;
            if quad[3] == b'=' {
                if !is_last {
                    return Err(Base64Error::InvalidByte);
                }
                if (v2 & 0x03) != 0 {
                    return Err(Base64Error::NonCanonicalPadding);
                }
                out[pos] = (v0 << 2) + (v1 >> 4);
                out[pos + 1] = (v1 << 4) + (v2 >> 2);
                pos += 2;
            } else {
                let v3 = decode_b64_val(quad[3])?;
                out[pos] = (v0 << 2) + (v1 >> 4);
                out[pos + 1] = (v1 << 4) + (v2 >> 2);
                out[pos + 2] = (v2 << 6) + v3;
                pos += 3;
            }
        }
    }
    Ok(pos)
}

/// Decode canonical RFC 4648 standard Base64 directly into a [`SecretVec`]-owned buffer so any
/// partially decoded prefix is scrubbed on error and on drop.
pub(crate) fn decode_base64_secret(input: &str) -> Result<SecretVec, Base64Error> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(Base64Error::InvalidLength);
    }
    let max_out = (bytes.len() / 4) * 3;
    let mut secret = SecretVec::with_exact_capacity(max_out);
    match secret.try_append_with(|dst| decode_base64_into(bytes, dst))? {
        Ok(_) => Ok(secret),
        Err(_) => Err(Base64Error::InvalidLength),
    }
}

/// Decode canonical RFC 4648 standard Base64 with strict padding validation.
///
/// # Errors
///
/// Returns [`Base64Error`] on invalid length, alphabet, misplaced `=`, or non-zero padding bits.
pub fn decode_base64_strict(input: &str) -> Result<Vec<u8>, Base64Error> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(Base64Error::InvalidLength);
    }
    let mut out = vec![0u8; (bytes.len() / 4) * 3];
    let len = decode_base64_into(bytes, &mut out)?;
    out.truncate(len);
    Ok(out)
}

/// Parsed WS-Man `IdentifyResponse` metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsManIdentifyResponse {
    /// Reported WS-Man protocol version URI.
    pub protocol_version: String,
    /// Reported product vendor string.
    pub product_vendor: String,
    /// Reported product version string.
    pub product_version: String,
}

/// Parsed WS-Man `Create` response carrying the remote `ShellId` and optional initial PSRP
/// creation payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsManCreateResponse {
    /// Remote shell identifier assigned by WinRM.
    pub shell_id: String,
    /// Optional raw PSRP fragment bytes returned inside `creationXml` (if present).
    pub creation_bytes: Option<Vec<u8>>,
}

/// Parsed WS-Man `Command` response carrying the remote `CommandId`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsManCommandResponse {
    /// Remote command identifier assigned by WinRM.
    pub command_id: String,
}

/// Parsed WS-Man `CommandState` from a `ReceiveResponse`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CommandState {
    /// Command is still executing (`CommandState/Running`).
    Running,
    /// Command is awaiting input (`CommandState/Pending`).
    Pending,
    /// Command has finished (`CommandState/Done`).
    Done,
}

/// Decoded stream chunk carried in a WS-Man `ReceiveResponse`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsManStreamChunk {
    /// Stream name (`"stdout"` or `"stderr"`).
    pub name: String,
    /// Optional command identifier associated with this stream chunk.
    pub command_id: Option<String>,
    /// Decoded raw binary bytes (PSRP fragment stream).
    pub bytes: Vec<u8>,
}

/// Parsed WS-Man `ReceiveResponse`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsManReceiveResponse {
    /// Decoded stream chunks in wire order.
    pub streams: Vec<WsManStreamChunk>,
    /// Optional reported command state.
    pub command_state: Option<CommandState>,
    /// Optional `CommandId` attribute carried on `<rsp:CommandState>`.
    pub command_state_command_id: Option<String>,
}

fn validate_wsman_id(id: &str, field_err: &'static str) -> Result<(), WinRmError> {
    if id.is_empty() || id.len() > 128 {
        return Err(WinRmError::Validation(field_err));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b':' | b'_' | b'.'))
    {
        return Err(WinRmError::Validation(field_err));
    }
    Ok(())
}

fn validate_https_url(url: &str) -> Result<(), WinRmError> {
    if !url.starts_with("https://") || url.len() > 320 {
        return Err(WinRmError::Validation(
            "wsman target URL must use https:// and stay within length bounds",
        ));
    }
    if url
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b'@')
    {
        return Err(WinRmError::Validation(
            "wsman target URL contains disallowed whitespace, control, or credential characters",
        ));
    }
    Ok(())
}

fn validate_operation_timeout_secs(secs: u32) -> Result<(), WinRmError> {
    if secs == 0 || secs > MAX_WSMAN_OPERATION_TIMEOUT_SECS {
        return Err(WinRmError::Validation(
            "wsman operation_timeout_secs must be within 1..=MAX_WSMAN_OPERATION_TIMEOUT_SECS",
        ));
    }
    Ok(())
}

fn validate_psrp_resource_uri(resource_uri: &str) -> Result<(), WinRmError> {
    let Some(config_name) = resource_uri.strip_prefix(PSRP_RESOURCE_URI_PREFIX) else {
        return Err(WinRmError::Validation(
            "wsman PSRP resource_uri must use the Microsoft PowerShell namespace",
        ));
    };
    if config_name.is_empty()
        || config_name.len() > crate::auth::MAX_JEA_CONFIG_NAME_LEN
        || config_name.starts_with('.')
        || config_name.ends_with('.')
        || config_name.contains("..")
        || !config_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(WinRmError::Validation(
            "wsman PSRP resource_uri configuration name is invalid",
        ));
    }
    Ok(())
}

/// Format a 16-byte `.NET` / `[MS-DTYP]` mixed-endian GUID as canonical lowercase hyphenated text.
///
/// The first three fields (`Data1`, `Data2`, `Data3`) are decoded in little-endian byte order
/// (`[3,2,1,0]`, `[5,4]`, `[7,6]`) while `Data4` (`[8..16]`) is big-endian, matching the binary
/// layout written into `[MS-PSRP]` 40-byte message headers (`rpid`/`pid`) and `.NET`
/// `Guid.ToByteArray()`.
#[must_use]
pub fn format_dotnet_guid_lower(bytes: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[3],
        bytes[2],
        bytes[1],
        bytes[0],
        bytes[5],
        bytes[4],
        bytes[7],
        bytes[6],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

/// Format a 16-byte `.NET` / `[MS-DTYP]` mixed-endian GUID as canonical uppercase hyphenated text.
#[must_use]
pub fn format_dotnet_guid_upper(bytes: &[u8; 16]) -> String {
    format!(
        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        bytes[3],
        bytes[2],
        bytes[1],
        bytes[0],
        bytes[5],
        bytes[4],
        bytes[7],
        bytes[6],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

/// Format a deterministic `uuid:<hex>` WS-Addressing `MessageID` from a 16-byte `.NET` mixed-endian
/// GUID.
#[must_use]
pub fn format_message_id(bytes: &[u8; 16]) -> String {
    format!("uuid:{}", format_dotnet_guid_lower(bytes))
}

fn build_soap_envelope(header_inner: &str, body_inner: &str) -> Result<Vec<u8>, WinRmError> {
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:w=\"{WSMAN_NS}\" xmlns:rsp=\"{RSP_NS}\" xmlns:p=\"{PSRP_NS}\">\
<s:Header>{header_inner}</s:Header>\
<s:Body>{body_inner}</s:Body>\
</s:Envelope>"
    );
    if xml.len() > MAX_WSMAN_ENVELOPE_BYTES {
        return Err(WinRmError::WsMan(
            "outbound wsman SOAP envelope exceeds MAX_WSMAN_ENVELOPE_BYTES",
        ));
    }
    Ok(xml.into_bytes())
}

/// Build a non-secret WS-Man `Identify` SOAP 1.2 probe envelope.
///
/// # Errors
///
/// Returns [`WinRmError::WsMan`] if the envelope exceeds [`MAX_WSMAN_ENVELOPE_BYTES`].
pub fn build_identify_envelope() -> Result<Vec<u8>, WinRmError> {
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:wsmid=\"{WSMAN_ID_NS}\">\
<s:Header/>\
<s:Body><wsmid:Identify/></s:Body>\
</s:Envelope>"
    );
    Ok(xml.into_bytes())
}

/// Build a WS-Man `Create` envelope opening a PSRP RunspacePool shell with `creation_fragments`
/// encoded in Base64 inside `p:creationXml` and an explicit `<w:OperationTimeout>`.
///
/// # Errors
///
/// Returns [`WinRmError::Validation`] or [`WinRmError::WsMan`] on invalid inputs or oversized
/// envelope.
pub fn build_create_envelope(
    to_url: &str,
    resource_uri: &str,
    message_id: &str,
    shell_id_hint: &str,
    creation_fragments: &[u8],
    operation_timeout_secs: u32,
) -> Result<Vec<u8>, WinRmError> {
    validate_https_url(to_url)?;
    validate_psrp_resource_uri(resource_uri)?;
    validate_wsman_id(message_id, "invalid wsman message_id")?;
    validate_wsman_id(shell_id_hint, "invalid wsman shell_id")?;
    validate_operation_timeout_secs(operation_timeout_secs)?;
    if creation_fragments.is_empty() {
        return Err(WinRmError::Validation(
            "wsman Create creation_fragments must be non-empty",
        ));
    }
    let to_esc = escape_xml_text(to_url)?;
    let uri_esc = escape_xml_text(resource_uri)?;
    let mid_esc = escape_xml_text(message_id)?;
    let sid_esc = escape_xml_attr(shell_id_hint)?;
    let b64 = encode_base64_strict(creation_fragments);

    let header = format!(
        "<a:To>{to_esc}</a:To>\
<w:ResourceURI s:mustUnderstand=\"true\">{uri_esc}</w:ResourceURI>\
<a:ReplyTo><a:Address s:mustUnderstand=\"true\">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>\
<a:Action s:mustUnderstand=\"true\">{ACTION_CREATE}</a:Action>\
<w:MaxEnvelopeSize s:mustUnderstand=\"true\">{MAX_WSMAN_ENVELOPE_BYTES}</w:MaxEnvelopeSize>\
<a:MessageID>{mid_esc}</a:MessageID>\
<w:OperationTimeout>PT{operation_timeout_secs}S</w:OperationTimeout>\
<w:OptionSet s:mustUnderstand=\"true\"><w:Option Name=\"protocolversion\">2.3</w:Option></w:OptionSet>"
    );
    let body = format!(
        "<rsp:Shell ShellId=\"{sid_esc}\">\
<rsp:InputStreams>stdin pr</rsp:InputStreams>\
<rsp:OutputStreams>stdout</rsp:OutputStreams>\
<p:creationXml>{b64}</p:creationXml>\
</rsp:Shell>"
    );
    build_soap_envelope(&header, &body)
}

/// Build a WS-Man `Command` envelope launching a PSRP pipeline (`CREATE_PIPELINE` fragments
/// Base64-encoded inside `rsp:Arguments`) with an explicit `<w:OperationTimeout>`.
///
/// # Errors
///
/// Returns [`WinRmError::Validation`] or [`WinRmError::WsMan`] on invalid parameters.
pub fn build_command_envelope(
    to_url: &str,
    resource_uri: &str,
    message_id: &str,
    shell_id: &str,
    command_id: &str,
    psrp_fragments: &[u8],
    operation_timeout_secs: u32,
) -> Result<Vec<u8>, WinRmError> {
    validate_https_url(to_url)?;
    validate_psrp_resource_uri(resource_uri)?;
    validate_wsman_id(message_id, "invalid wsman message_id")?;
    validate_wsman_id(shell_id, "invalid wsman shell_id")?;
    validate_wsman_id(command_id, "invalid wsman command_id")?;
    validate_operation_timeout_secs(operation_timeout_secs)?;
    if psrp_fragments.is_empty() {
        return Err(WinRmError::Validation(
            "wsman Command psrp_fragments must be non-empty",
        ));
    }
    let to_esc = escape_xml_text(to_url)?;
    let uri_esc = escape_xml_text(resource_uri)?;
    let mid_esc = escape_xml_text(message_id)?;
    let sid_esc = escape_xml_text(shell_id)?;
    let cid_esc = escape_xml_attr(command_id)?;
    let b64 = encode_base64_strict(psrp_fragments);

    let header = format!(
        "<a:To>{to_esc}</a:To>\
<w:ResourceURI s:mustUnderstand=\"true\">{uri_esc}</w:ResourceURI>\
<a:ReplyTo><a:Address s:mustUnderstand=\"true\">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>\
<a:Action s:mustUnderstand=\"true\">{ACTION_COMMAND}</a:Action>\
<w:MaxEnvelopeSize s:mustUnderstand=\"true\">{MAX_WSMAN_ENVELOPE_BYTES}</w:MaxEnvelopeSize>\
<a:MessageID>{mid_esc}</a:MessageID>\
<w:OperationTimeout>PT{operation_timeout_secs}S</w:OperationTimeout>\
<w:SelectorSet><w:Selector Name=\"ShellId\">{sid_esc}</w:Selector></w:SelectorSet>"
    );
    let body = format!(
        "<rsp:CommandLine CommandId=\"{cid_esc}\">\
<rsp:Command/>\
<rsp:Arguments>{b64}</rsp:Arguments>\
</rsp:CommandLine>"
    );
    build_soap_envelope(&header, &body)
}

/// Parameters for building a WS-Man `Send` envelope delivering `[MS-PSRP]` input fragments
/// (`stdin`) to an active remote command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WsManSendParams<'a> {
    /// Target WinRM HTTPS URL (`<a:To>`).
    pub to_url: &'a str,
    /// Target PowerShell or JEA WS-Man `<w:ResourceURI>`.
    pub resource_uri: &'a str,
    /// Unique `uuid:<GUID>` WS-Man `<a:MessageID>`.
    pub message_id: &'a str,
    /// Active remote WS-Man `ShellId`.
    pub shell_id: &'a str,
    /// Active remote WS-Man `CommandId`.
    pub command_id: &'a str,
    /// Raw PSRP fragment stream bytes to Base64-encode into `<rsp:Stream Name="stdin">`.
    pub stream_bytes: &'a [u8],
    /// Whether to emit `End="true"` on the `<rsp:Stream>` element.
    pub end_of_stream: bool,
    /// Explicit `<w:OperationTimeout>` in seconds (`1..=MAX_WSMAN_OPERATION_TIMEOUT_SECS`).
    pub operation_timeout_secs: u32,
}

/// Build a WS-Man `Send` envelope delivering PSRP input fragments (`stdin`) to an active command
/// with an explicit `<w:OperationTimeout>`.
///
/// # Errors
///
/// Returns [`WinRmError::Validation`] or [`WinRmError::WsMan`] on invalid parameters.
pub fn build_send_envelope(params: &WsManSendParams<'_>) -> Result<Vec<u8>, WinRmError> {
    validate_https_url(params.to_url)?;
    validate_psrp_resource_uri(params.resource_uri)?;
    validate_wsman_id(params.message_id, "invalid wsman message_id")?;
    validate_wsman_id(params.shell_id, "invalid wsman shell_id")?;
    validate_wsman_id(params.command_id, "invalid wsman command_id")?;
    validate_operation_timeout_secs(params.operation_timeout_secs)?;
    let to_esc = escape_xml_text(params.to_url)?;
    let uri_esc = escape_xml_text(params.resource_uri)?;
    let mid_esc = escape_xml_text(params.message_id)?;
    let sid_esc = escape_xml_text(params.shell_id)?;
    let cid_esc = escape_xml_attr(params.command_id)?;
    let b64 = encode_base64_strict(params.stream_bytes);
    let end_attr = if params.end_of_stream {
        " End=\"true\""
    } else {
        ""
    };

    let header = format!(
        "<a:To>{to_esc}</a:To>\
<w:ResourceURI s:mustUnderstand=\"true\">{uri_esc}</w:ResourceURI>\
<a:ReplyTo><a:Address s:mustUnderstand=\"true\">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>\
<a:Action s:mustUnderstand=\"true\">{ACTION_SEND}</a:Action>\
<w:MaxEnvelopeSize s:mustUnderstand=\"true\">{MAX_WSMAN_ENVELOPE_BYTES}</w:MaxEnvelopeSize>\
<a:MessageID>{mid_esc}</a:MessageID>\
<w:OperationTimeout>PT{}S</w:OperationTimeout>\
<w:SelectorSet><w:Selector Name=\"ShellId\">{sid_esc}</w:Selector></w:SelectorSet>",
        params.operation_timeout_secs
    );
    let body = format!(
        "<rsp:Send><rsp:Stream Name=\"stdin\" CommandId=\"{cid_esc}\"{end_attr}>{b64}</rsp:Stream></rsp:Send>"
    );
    build_soap_envelope(&header, &body)
}

/// Build a WS-Man `Receive` envelope polling `stdout` PSRP fragments for a shell or specific
/// command with an explicit `<w:OperationTimeout>`.
///
/// # Errors
///
/// Returns [`WinRmError::Validation`] or [`WinRmError::WsMan`] on invalid parameters.
pub fn build_receive_envelope(
    to_url: &str,
    resource_uri: &str,
    message_id: &str,
    shell_id: &str,
    command_id: Option<&str>,
    operation_timeout_secs: u32,
) -> Result<Vec<u8>, WinRmError> {
    validate_https_url(to_url)?;
    validate_psrp_resource_uri(resource_uri)?;
    validate_wsman_id(message_id, "invalid wsman message_id")?;
    validate_wsman_id(shell_id, "invalid wsman shell_id")?;
    validate_operation_timeout_secs(operation_timeout_secs)?;
    let cmd_attr = if let Some(cid) = command_id {
        validate_wsman_id(cid, "invalid wsman command_id")?;
        format!(" CommandId=\"{}\"", escape_xml_attr(cid)?)
    } else {
        String::new()
    };
    let to_esc = escape_xml_text(to_url)?;
    let uri_esc = escape_xml_text(resource_uri)?;
    let mid_esc = escape_xml_text(message_id)?;
    let sid_esc = escape_xml_text(shell_id)?;

    let header = format!(
        "<a:To>{to_esc}</a:To>\
<w:ResourceURI s:mustUnderstand=\"true\">{uri_esc}</w:ResourceURI>\
<a:ReplyTo><a:Address s:mustUnderstand=\"true\">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>\
<a:Action s:mustUnderstand=\"true\">{ACTION_RECEIVE}</a:Action>\
<w:MaxEnvelopeSize s:mustUnderstand=\"true\">{MAX_WSMAN_ENVELOPE_BYTES}</w:MaxEnvelopeSize>\
<a:MessageID>{mid_esc}</a:MessageID>\
<w:OperationTimeout>PT{operation_timeout_secs}S</w:OperationTimeout>\
<w:SelectorSet><w:Selector Name=\"ShellId\">{sid_esc}</w:Selector></w:SelectorSet>"
    );
    let body = format!(
        "<rsp:Receive><rsp:DesiredStream{cmd_attr}>stdout</rsp:DesiredStream></rsp:Receive>"
    );
    build_soap_envelope(&header, &body)
}

/// Build a WS-Man `Signal` (`terminate`) envelope closing a finished or aborted pipeline command
/// with an explicit `<w:OperationTimeout>`.
///
/// # Errors
///
/// Returns [`WinRmError::Validation`] or [`WinRmError::WsMan`] on invalid parameters.
pub fn build_signal_terminate_envelope(
    to_url: &str,
    resource_uri: &str,
    message_id: &str,
    shell_id: &str,
    command_id: &str,
    operation_timeout_secs: u32,
) -> Result<Vec<u8>, WinRmError> {
    validate_https_url(to_url)?;
    validate_psrp_resource_uri(resource_uri)?;
    validate_wsman_id(message_id, "invalid wsman message_id")?;
    validate_wsman_id(shell_id, "invalid wsman shell_id")?;
    validate_wsman_id(command_id, "invalid wsman command_id")?;
    validate_operation_timeout_secs(operation_timeout_secs)?;
    let to_esc = escape_xml_text(to_url)?;
    let uri_esc = escape_xml_text(resource_uri)?;
    let mid_esc = escape_xml_text(message_id)?;
    let sid_esc = escape_xml_text(shell_id)?;
    let cid_esc = escape_xml_attr(command_id)?;

    let header = format!(
        "<a:To>{to_esc}</a:To>\
<w:ResourceURI s:mustUnderstand=\"true\">{uri_esc}</w:ResourceURI>\
<a:ReplyTo><a:Address s:mustUnderstand=\"true\">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>\
<a:Action s:mustUnderstand=\"true\">{ACTION_SIGNAL}</a:Action>\
<w:MaxEnvelopeSize s:mustUnderstand=\"true\">{MAX_WSMAN_ENVELOPE_BYTES}</w:MaxEnvelopeSize>\
<a:MessageID>{mid_esc}</a:MessageID>\
<w:OperationTimeout>PT{operation_timeout_secs}S</w:OperationTimeout>\
<w:SelectorSet><w:Selector Name=\"ShellId\">{sid_esc}</w:Selector></w:SelectorSet>"
    );
    let body = format!(
        "<rsp:Signal CommandId=\"{cid_esc}\"><rsp:Code>{SIGNAL_TERMINATE}</rsp:Code></rsp:Signal>"
    );
    build_soap_envelope(&header, &body)
}

/// Build a WS-Man `Delete` envelope tearing down a RunspacePool shell with an explicit
/// `<w:OperationTimeout>`.
///
/// # Errors
///
/// Returns [`WinRmError::Validation`] or [`WinRmError::WsMan`] on invalid parameters.
pub fn build_delete_envelope(
    to_url: &str,
    resource_uri: &str,
    message_id: &str,
    shell_id: &str,
    operation_timeout_secs: u32,
) -> Result<Vec<u8>, WinRmError> {
    validate_https_url(to_url)?;
    validate_psrp_resource_uri(resource_uri)?;
    validate_wsman_id(message_id, "invalid wsman message_id")?;
    validate_wsman_id(shell_id, "invalid wsman shell_id")?;
    validate_operation_timeout_secs(operation_timeout_secs)?;
    let to_esc = escape_xml_text(to_url)?;
    let uri_esc = escape_xml_text(resource_uri)?;
    let mid_esc = escape_xml_text(message_id)?;
    let sid_esc = escape_xml_text(shell_id)?;

    let header = format!(
        "<a:To>{to_esc}</a:To>\
<w:ResourceURI s:mustUnderstand=\"true\">{uri_esc}</w:ResourceURI>\
<a:ReplyTo><a:Address s:mustUnderstand=\"true\">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>\
<a:Action s:mustUnderstand=\"true\">{ACTION_DELETE}</a:Action>\
<w:MaxEnvelopeSize s:mustUnderstand=\"true\">{MAX_WSMAN_ENVELOPE_BYTES}</w:MaxEnvelopeSize>\
<a:MessageID>{mid_esc}</a:MessageID>\
<w:OperationTimeout>PT{operation_timeout_secs}S</w:OperationTimeout>\
<w:SelectorSet><w:Selector Name=\"ShellId\">{sid_esc}</w:Selector></w:SelectorSet>"
    );
    build_soap_envelope(&header, "")
}

const fn is_disallowed_fault_char(ch: char) -> bool {
    if ch.is_control() {
        return true;
    }
    let cp = ch as u32;
    // Strip Unicode Line/Paragraph Separators (Zl/Zp) and Format characters (Cf), including
    // directional overrides/isolates, zero-width controls, BOM, soft hyphen, and tag characters.
    matches!(
        cp,
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x2028..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

fn trim_xml_ws(s: &str) -> &str {
    s.trim_matches([' ', '\t', '\r', '\n'])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExpectedSoapAction {
    FaultOnly,
    OptionalIdentify,
    Response(&'static str),
}

fn truncate_fault_text(raw: &str) -> String {
    let mut out = String::new();
    for ch in trim_xml_ws(raw).chars() {
        if is_disallowed_fault_char(ch) {
            continue;
        }
        if out.len() + ch.len_utf8() > MAX_FAULT_FIELD_LEN {
            break;
        }
        out.push(ch);
    }
    out
}

/// Probe a non-200 HTTP SOAP response body for a structured SOAP 1.2 `<s:Fault>` whose
/// `<a:RelatesTo>` matches `expected_relates_to` and whose `<a:Action>` matches an admitted
/// WS-Man / WS-Addressing fault URI.
///
/// Missing or mismatched `RelatesTo` or `Action` headers fail closed with [`WinRmError::WsMan`]
/// so an uncorrelated peer fault cannot spoof an idle `OperationTimeout` response.
pub(crate) fn parse_soap_fault(
    xml_bytes: &[u8],
    expected_relates_to: &str,
) -> Result<(), WinRmError> {
    let _ = parse_soap_body_and_check_fault(
        xml_bytes,
        Some(expected_relates_to),
        ExpectedSoapAction::FaultOnly,
    )?;
    Ok(())
}

fn parse_soap_body_and_check_fault(
    xml_bytes: &[u8],
    expected_relates_to: Option<&str>,
    expected_action: ExpectedSoapAction,
) -> Result<XmlDocument, WinRmError> {
    if xml_bytes.len() > MAX_WSMAN_ENVELOPE_BYTES {
        return Err(WinRmError::WsMan(
            "inbound wsman SOAP envelope exceeds MAX_WSMAN_ENVELOPE_BYTES",
        ));
    }
    let doc = parse_document_with_text_limit(
        xml_bytes,
        MAX_WSMAN_ENVELOPE_BYTES,
        MAX_WSMAN_SOAP_TEXT_BYTES,
    )?;
    if !doc.root.has_ns(SOAP_ENV_NS, "Envelope") {
        return Err(WinRmError::WsMan(
            "SOAP response root is not SOAP 1.2 Envelope",
        ));
    }
    if doc.root.children.len() != 2
        || !doc.root.children[0].has_ns(SOAP_ENV_NS, "Header")
        || !doc.root.children[1].has_ns(SOAP_ENV_NS, "Body")
    {
        return Err(WinRmError::WsMan(
            "SOAP Envelope must contain exactly one Header followed by one Body",
        ));
    }
    let header = &doc.root.children[0];
    let body = &doc.root.children[1];
    let relates_list = header.children_by_ns(WSA_NS, "RelatesTo");
    if let Some(expected) = expected_relates_to {
        if relates_list.len() != 1 {
            return Err(WinRmError::WsMan(
                "SOAP response must contain exactly one RelatesTo",
            ));
        }
        if trim_xml_ws(relates_list[0].strict_simple_text()?) != expected {
            return Err(WinRmError::WsMan(
                "SOAP response RelatesTo does not match request MessageID",
            ));
        }
    } else if relates_list.len() > 1 {
        return Err(WinRmError::WsMan(
            "SOAP response contains duplicate RelatesTo headers",
        ));
    }
    let action_list = header.children_by_ns(WSA_NS, "Action");
    if action_list.len() > 1 {
        return Err(WinRmError::WsMan(
            "SOAP response contains duplicate Action headers",
        ));
    }
    let action_uri = match action_list.first() {
        Some(elem) => Some(trim_xml_ws(elem.strict_simple_text()?)),
        None => None,
    };

    let faults = body.children_by_ns(SOAP_ENV_NS, "Fault");
    if !faults.is_empty() {
        if body.children.len() != 1 {
            return Err(WinRmError::WsMan(
                "SOAP Body with Fault must contain only a single Fault element",
            ));
        }
        if !action_uri.is_some_and(|uri| ADMITTED_FAULT_ACTIONS.contains(&uri)) {
            return Err(WinRmError::WsMan(
                "SOAP Fault response missing or invalid WS-Addressing Action header",
            ));
        }
        let fault = faults[0];
        let code = fault
            .child_by_ns(SOAP_ENV_NS, "Code")
            .and_then(|c| {
                c.child_by_ns(SOAP_ENV_NS, "Subcode")
                    .and_then(|s| s.child_by_ns(SOAP_ENV_NS, "Value"))
                    .or_else(|| c.child_by_ns(SOAP_ENV_NS, "Value"))
            })
            .map(|v| truncate_fault_text(&v.text))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| String::from("soap:Fault"));
        let reason = fault
            .child_by_ns(SOAP_ENV_NS, "Reason")
            .and_then(|r| r.child_by_ns(SOAP_ENV_NS, "Text"))
            .map(|t| truncate_fault_text(&t.text))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| String::from("unspecified SOAP fault"));
        let wsman_fault_code = fault
            .child_by_ns(SOAP_ENV_NS, "Detail")
            .and_then(|d| find_descendant_by_ns(d, WSMAN_FAULT_NS, "WSManFault"))
            .and_then(|wf| wf.attr("Code"))
            .and_then(|raw| trim_xml_ws(raw).parse::<u32>().ok());
        return Err(WinRmError::SoapFault {
            code,
            reason,
            wsman_fault_code,
        });
    }
    match expected_action {
        ExpectedSoapAction::FaultOnly => {}
        ExpectedSoapAction::OptionalIdentify => {
            if let Some(uri) = action_uri
                && uri != ACTION_IDENTIFY_RESPONSE
            {
                return Err(WinRmError::WsMan(
                    "SOAP IdentifyResponse Action header does not match expected URI",
                ));
            }
        }
        ExpectedSoapAction::Response(expected_uri) => {
            if action_uri != Some(expected_uri) {
                return Err(WinRmError::WsMan(
                    "SOAP response Action header missing or does not match expected operation",
                ));
            }
        }
    }
    Ok(doc)
}

fn find_descendant_by_ns<'a>(
    elem: &'a XmlElement,
    ns_uri: &str,
    local: &str,
) -> Option<&'a XmlElement> {
    for child in &elem.children {
        if child.has_ns(ns_uri, local) {
            return Some(child);
        }
        if let Some(found) = find_descendant_by_ns(child, ns_uri, local) {
            return Some(found);
        }
    }
    None
}

fn collect_shell_id_selectors<'a>(elem: &'a XmlElement, out: &mut Vec<&'a XmlElement>) {
    for child in &elem.children {
        if child.has_ns(WSMAN_NS, "Selector") && child.attr("Name") == Some("ShellId") {
            out.push(child);
        }
        collect_shell_id_selectors(child, out);
    }
}

fn sole_body_child<'a>(
    body: &'a XmlElement,
    ns_uri: &str,
    local: &str,
    err_msg: &'static str,
) -> Result<&'a XmlElement, WinRmError> {
    if body.children.len() != 1 || !body.children[0].has_ns(ns_uri, local) {
        return Err(WinRmError::WsMan(err_msg));
    }
    Ok(&body.children[0])
}

/// Parse a WS-Man `IdentifyResponse` SOAP 1.2 document.
///
/// # Errors
///
/// Returns [`WinRmError::Xml`], [`WinRmError::WsMan`], or [`WinRmError::SoapFault`].
pub fn parse_identify_response(xml_bytes: &[u8]) -> Result<WsManIdentifyResponse, WinRmError> {
    let doc =
        parse_soap_body_and_check_fault(xml_bytes, None, ExpectedSoapAction::OptionalIdentify)?;
    let body = doc
        .root
        .child_by_ns(SOAP_ENV_NS, "Body")
        .ok_or(WinRmError::WsMan("IdentifyResponse missing Body"))?;
    let resp = sole_body_child(
        body,
        WSMAN_ID_NS,
        "IdentifyResponse",
        "IdentifyResponse Body must contain only IdentifyResponse",
    )?;
    let protocol_version_elem =
        resp.child_by_ns(WSMAN_ID_NS, "ProtocolVersion")
            .ok_or(WinRmError::WsMan(
                "IdentifyResponse missing ProtocolVersion",
            ))?;
    let protocol_version = trim_xml_ws(protocol_version_elem.simple_text()?).to_owned();
    if protocol_version.is_empty() {
        return Err(WinRmError::WsMan(
            "IdentifyResponse missing ProtocolVersion",
        ));
    }
    let product_vendor = match resp.child_by_ns(WSMAN_ID_NS, "ProductVendor") {
        Some(e) => trim_xml_ws(e.simple_text()?).to_owned(),
        None => String::new(),
    };
    let product_version = match resp.child_by_ns(WSMAN_ID_NS, "ProductVersion") {
        Some(e) => trim_xml_ws(e.simple_text()?).to_owned(),
        None => String::new(),
    };
    Ok(WsManIdentifyResponse {
        protocol_version,
        product_vendor,
        product_version,
    })
}

/// Parse a WS-Man `Create` response, verifying `RelatesTo == expected_message_id` and extracting
/// the remote `ShellId` using namespace-validated WS-Man / Shell elements.
///
/// # Errors
///
/// Returns [`WinRmError::Xml`], [`WinRmError::WsMan`], or [`WinRmError::SoapFault`].
pub fn parse_create_response(
    xml_bytes: &[u8],
    expected_message_id: &str,
) -> Result<WsManCreateResponse, WinRmError> {
    let doc = parse_soap_body_and_check_fault(
        xml_bytes,
        Some(expected_message_id),
        ExpectedSoapAction::Response(ACTION_CREATE_RESPONSE),
    )?;
    let body = doc
        .root
        .child_by_ns(SOAP_ENV_NS, "Body")
        .ok_or(WinRmError::WsMan("Create response missing Body"))?;

    let mut resource_created: Option<&XmlElement> = None;
    let mut shell_elem: Option<&XmlElement> = None;
    let mut creation_xml_elem: Option<&XmlElement> = None;

    for child in &body.children {
        if child.has_ns(WST_NS, "ResourceCreated") {
            if resource_created.is_some() {
                return Err(WinRmError::WsMan(
                    "Create response contains duplicate ResourceCreated element",
                ));
            }
            resource_created = Some(child);
        } else if child.has_ns(RSP_NS, "Shell") {
            if shell_elem.is_some() {
                return Err(WinRmError::WsMan(
                    "Create response contains duplicate Shell element",
                ));
            }
            shell_elem = Some(child);
        } else if child.has_ns(PSRP_NS, "creationXml") {
            if creation_xml_elem.is_some() {
                return Err(WinRmError::WsMan(
                    "Create response contains duplicate creationXml element",
                ));
            }
            creation_xml_elem = Some(child);
        } else {
            return Err(WinRmError::WsMan(
                "Create response Body contains unexpected child element",
            ));
        }
    }

    let mut shell_ids: Vec<String> = Vec::new();
    if let Some(rc) = resource_created {
        let mut selectors = Vec::new();
        collect_shell_id_selectors(rc, &mut selectors);
        if selectors.len() > 1 {
            return Err(WinRmError::WsMan(
                "Create response ResourceCreated contains duplicate ShellId selector",
            ));
        }
        if let Some(sel) = selectors.first() {
            let sid = trim_xml_ws(sel.strict_simple_text()?).to_owned();
            validate_wsman_id(&sid, "invalid ShellId in Create response")?;
            shell_ids.push(sid);
        }
    }

    if let Some(shell) = shell_elem {
        if let Some(attr_sid) = shell.attr("ShellId") {
            let sid = trim_xml_ws(attr_sid).to_owned();
            validate_wsman_id(&sid, "invalid ShellId in Create response")?;
            shell_ids.push(sid);
        }
        let sid_children = shell.children_by_ns(RSP_NS, "ShellId");
        if sid_children.len() > 1 {
            return Err(WinRmError::WsMan(
                "Create response Shell contains duplicate ShellId element",
            ));
        }
        if let Some(sid_elem) = sid_children.first() {
            let sid = trim_xml_ws(sid_elem.strict_simple_text()?).to_owned();
            validate_wsman_id(&sid, "invalid ShellId in Create response")?;
            shell_ids.push(sid);
        }
        let creation_children = shell.children_by_ns(PSRP_NS, "creationXml");
        if creation_children.len() > 1 {
            return Err(WinRmError::WsMan(
                "Create response contains duplicate creationXml element",
            ));
        }
        if let Some(cx) = creation_children.first() {
            if creation_xml_elem.is_some() {
                return Err(WinRmError::WsMan(
                    "Create response contains duplicate creationXml element",
                ));
            }
            creation_xml_elem = Some(*cx);
        }
    }

    let Some(shell_id) = shell_ids.first().cloned() else {
        return Err(WinRmError::WsMan("Create response missing ShellId"));
    };
    if shell_ids.iter().skip(1).any(|other| other != &shell_id) {
        return Err(WinRmError::WsMan(
            "conflicting ShellId values in Create response",
        ));
    }

    let creation_bytes = if let Some(elem) = creation_xml_elem {
        let trimmed = trim_xml_ws(elem.strict_simple_text()?);
        if trimmed.is_empty() {
            None
        } else {
            Some(
                decode_base64_strict(trimmed)
                    .map_err(|_| WinRmError::WsMan("invalid base64 in creationXml"))?,
            )
        }
    } else {
        None
    };

    Ok(WsManCreateResponse {
        shell_id,
        creation_bytes,
    })
}

/// Parse a WS-Man `CommandResponse`, verifying `RelatesTo == expected_message_id` and extracting
/// `CommandId`.
///
/// # Errors
///
/// Returns [`WinRmError::Xml`], [`WinRmError::WsMan`], or [`WinRmError::SoapFault`].
pub fn parse_command_response(
    xml_bytes: &[u8],
    expected_message_id: &str,
) -> Result<WsManCommandResponse, WinRmError> {
    let doc = parse_soap_body_and_check_fault(
        xml_bytes,
        Some(expected_message_id),
        ExpectedSoapAction::Response(ACTION_COMMAND_RESPONSE),
    )?;
    let body = doc
        .root
        .child_by_ns(SOAP_ENV_NS, "Body")
        .ok_or(WinRmError::WsMan("Command response missing Body"))?;
    let resp = sole_body_child(
        body,
        RSP_NS,
        "CommandResponse",
        "Command response Body must contain only CommandResponse",
    )?;
    let command_id_elem = resp
        .child_by_ns(RSP_NS, "CommandId")
        .ok_or(WinRmError::WsMan("CommandResponse missing CommandId"))?;
    let command_id = trim_xml_ws(command_id_elem.strict_simple_text()?).to_owned();
    validate_wsman_id(&command_id, "invalid CommandId in CommandResponse")?;
    Ok(WsManCommandResponse { command_id })
}

/// Validate a WS-Man `SendResponse` envelope (`RelatesTo` match, absence of SOAP fault, and
/// sole `<rsp:SendResponse>` child in the SOAP body).
///
/// # Errors
///
/// Returns [`WinRmError::Xml`], [`WinRmError::WsMan`], or [`WinRmError::SoapFault`].
pub fn parse_send_response(xml_bytes: &[u8], expected_message_id: &str) -> Result<(), WinRmError> {
    let doc = parse_soap_body_and_check_fault(
        xml_bytes,
        Some(expected_message_id),
        ExpectedSoapAction::Response(ACTION_SEND_RESPONSE),
    )?;
    let body = doc
        .root
        .child_by_ns(SOAP_ENV_NS, "Body")
        .ok_or(WinRmError::WsMan("Send response missing Body"))?;
    let _ = sole_body_child(
        body,
        RSP_NS,
        "SendResponse",
        "Send response Body must contain only SendResponse",
    )?;
    Ok(())
}

/// Parse a WS-Man `ReceiveResponse`, verifying `RelatesTo == expected_message_id`, decoding all
/// non-empty Base64 stream chunks, and classifying `CommandState`.
///
/// # Errors
///
/// Returns [`WinRmError::Xml`], [`WinRmError::WsMan`], or [`WinRmError::SoapFault`].
pub fn parse_receive_response(
    xml_bytes: &[u8],
    expected_message_id: &str,
) -> Result<WsManReceiveResponse, WinRmError> {
    let doc = parse_soap_body_and_check_fault(
        xml_bytes,
        Some(expected_message_id),
        ExpectedSoapAction::Response(ACTION_RECEIVE_RESPONSE),
    )?;
    let body = doc
        .root
        .child_by_ns(SOAP_ENV_NS, "Body")
        .ok_or(WinRmError::WsMan("Receive response missing Body"))?;
    let resp = sole_body_child(
        body,
        RSP_NS,
        "ReceiveResponse",
        "Receive response Body must contain only ReceiveResponse",
    )?;

    let mut streams = Vec::new();
    let mut command_state: Option<CommandState> = None;
    let mut command_state_command_id: Option<String> = None;

    for child in &resp.children {
        if child.has_ns(RSP_NS, "Stream") {
            let name = child
                .attr("Name")
                .ok_or(WinRmError::WsMan(
                    "ReceiveResponse Stream missing Name attribute",
                ))?
                .to_owned();
            let command_id = match child.attr("CommandId") {
                Some(raw_cid) => {
                    validate_wsman_id(raw_cid, "invalid CommandId in ReceiveResponse Stream")?;
                    Some(raw_cid.to_owned())
                }
                None => None,
            };
            let trimmed = trim_xml_ws(child.strict_simple_text()?);
            if trimmed.is_empty() {
                continue;
            }
            let bytes = decode_base64_strict(trimmed)
                .map_err(|_| WinRmError::WsMan("invalid base64 in ReceiveResponse Stream"))?;
            streams.push(WsManStreamChunk {
                name,
                command_id,
                bytes,
            });
        } else if child.has_ns(RSP_NS, "CommandState") {
            if command_state.is_some() {
                return Err(WinRmError::WsMan(
                    "ReceiveResponse contains duplicate CommandState",
                ));
            }
            let state_uri = child
                .attr("State")
                .ok_or(WinRmError::WsMan("CommandState missing State attribute"))?;
            command_state = match state_uri {
                COMMAND_STATE_DONE => Some(CommandState::Done),
                COMMAND_STATE_RUNNING => Some(CommandState::Running),
                COMMAND_STATE_PENDING => Some(CommandState::Pending),
                _ => {
                    return Err(WinRmError::WsMan("unrecognized CommandState URI"));
                }
            };
            command_state_command_id = match child.attr("CommandId") {
                Some(raw_cid) => {
                    validate_wsman_id(
                        raw_cid,
                        "invalid CommandId in ReceiveResponse CommandState",
                    )?;
                    Some(raw_cid.to_owned())
                }
                None => None,
            };
        } else {
            return Err(WinRmError::WsMan(
                "ReceiveResponse contains unexpected child element",
            ));
        }
    }

    Ok(WsManReceiveResponse {
        streams,
        command_state,
        command_state_command_id,
    })
}

/// Validate a WS-Man `SignalResponse` envelope (`RelatesTo` match, absence of SOAP fault, and
/// sole `<rsp:SignalResponse>` child in the SOAP body).
///
/// # Errors
///
/// Returns [`WinRmError::Xml`], [`WinRmError::WsMan`], or [`WinRmError::SoapFault`].
pub fn parse_signal_response(
    xml_bytes: &[u8],
    expected_message_id: &str,
) -> Result<(), WinRmError> {
    let doc = parse_soap_body_and_check_fault(
        xml_bytes,
        Some(expected_message_id),
        ExpectedSoapAction::Response(ACTION_SIGNAL_RESPONSE),
    )?;
    let body = doc
        .root
        .child_by_ns(SOAP_ENV_NS, "Body")
        .ok_or(WinRmError::WsMan("Signal response missing Body"))?;
    let _ = sole_body_child(
        body,
        RSP_NS,
        "SignalResponse",
        "Signal response Body must contain only SignalResponse",
    )?;
    Ok(())
}

/// Validate a WS-Man `Delete` response envelope (`RelatesTo` match, absence of SOAP fault, and
/// either an empty SOAP body or a sole `<wst:DeleteResponse>` element).
///
/// # Errors
///
/// Returns [`WinRmError::Xml`], [`WinRmError::WsMan`], or [`WinRmError::SoapFault`].
pub fn parse_delete_response(
    xml_bytes: &[u8],
    expected_message_id: &str,
) -> Result<(), WinRmError> {
    let doc = parse_soap_body_and_check_fault(
        xml_bytes,
        Some(expected_message_id),
        ExpectedSoapAction::Response(ACTION_DELETE_RESPONSE),
    )?;
    let body = doc
        .root
        .child_by_ns(SOAP_ENV_NS, "Body")
        .ok_or(WinRmError::WsMan("Delete response missing Body"))?;
    let allowed = body.children.is_empty()
        || (body.children.len() == 1 && body.children[0].has_ns(WST_NS, "DeleteResponse"));
    if !allowed {
        return Err(WinRmError::WsMan(
            "Delete response Body must be empty or contain only DeleteResponse",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dotnet_mixed_endian_guid_known_answer_vector() {
        let bytes: [u8; 16] = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
            0x0F, 0x10,
        ];
        assert_eq!(
            format_dotnet_guid_lower(&bytes),
            "04030201-0605-0807-090a-0b0c0d0e0f10"
        );
        assert_eq!(
            format_dotnet_guid_upper(&bytes),
            "04030201-0605-0807-090A-0B0C0D0E0F10"
        );
        assert_eq!(
            format_message_id(&bytes),
            "uuid:04030201-0605-0807-090a-0b0c0d0e0f10"
        );
    }

    #[test]
    fn strict_base64_roundtrip_and_negative_vectors() {
        for sample in [
            b"".as_slice(),
            b"a",
            b"ab",
            b"abc",
            b"abcd",
            b"Munio-WinRM-PSRP-21.0",
        ] {
            let enc = encode_base64_strict(sample);
            assert_eq!(decode_base64_strict(&enc), Ok(sample.to_vec()));
        }
        assert_eq!(decode_base64_strict("abc"), Err(Base64Error::InvalidLength));
        assert_eq!(decode_base64_strict("ab=c"), Err(Base64Error::InvalidByte));
        assert_eq!(
            decode_base64_strict("ab==AAAA"),
            Err(Base64Error::InvalidByte)
        );
        assert_eq!(
            decode_base64_strict("abc=AAAA"),
            Err(Base64Error::InvalidByte)
        );
        assert_eq!(decode_base64_strict("ab$="), Err(Base64Error::InvalidByte));
        // Non-zero trailing padding bits
        assert_eq!(
            decode_base64_strict("AB=="),
            Err(Base64Error::NonCanonicalPadding)
        );
        assert_eq!(
            decode_base64_strict("AAB="),
            Err(Base64Error::NonCanonicalPadding)
        );
        // Tiny out buffer fails cleanly
        assert_eq!(encode_base64_into(b"abc", &mut [0u8; 2]), None);
        assert_eq!(
            decode_base64_into(b"AAAA", &mut [0u8; 2]),
            Err(Base64Error::InvalidLength)
        );
    }

    #[test]
    fn builds_and_parses_all_wsman_envelopes_with_namespaces_timeouts_and_faults()
    -> Result<(), Box<dyn std::error::Error>> {
        let mid = format_message_id(&[1; 16]);
        assert!(mid.starts_with("uuid:01010101-"));
        let to = "https://win01.example.com:5986/wsman";
        let timeout = DEFAULT_WSMAN_OPERATION_TIMEOUT_SECS;

        let id_env = build_identify_envelope()?;
        let id_env_xml = std::str::from_utf8(&id_env)?;
        assert_eq!(
            id_env_xml,
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:wsmid=\"{WSMAN_ID_NS}\">\
<s:Header/>\
<s:Body><wsmid:Identify/></s:Body>\
</s:Envelope>"
            )
        );
        let parsed_id_req = crate::xml::parse_document(&id_env)?;
        assert!(parsed_id_req.root.has_ns(SOAP_ENV_NS, "Envelope"));
        assert!(
            parsed_id_req
                .root
                .child_by_ns(SOAP_ENV_NS, "Body")
                .and_then(|b| b.child_by_ns(WSMAN_ID_NS, "Identify"))
                .is_some()
        );

        assert!(
            build_create_envelope(
                "http://plain:5985/wsman",
                DEFAULT_PSRP_RESOURCE_URI,
                &mid,
                "shell-1",
                b"frag",
                timeout,
            )
            .is_err()
        );
        assert!(
            build_create_envelope(
                "https://user@host:5986/wsman",
                DEFAULT_PSRP_RESOURCE_URI,
                &mid,
                "shell-1",
                b"frag",
                timeout,
            )
            .is_err()
        );
        assert!(
            build_create_envelope(to, "http://evil/uri", &mid, "shell-1", b"frag", timeout)
                .is_err()
        );
        assert!(
            build_create_envelope(to, DEFAULT_PSRP_RESOURCE_URI, &mid, "shell-1", b"", timeout)
                .is_err()
        );
        assert!(
            build_create_envelope(
                to,
                DEFAULT_PSRP_RESOURCE_URI,
                "bad id",
                "shell-1",
                b"f",
                timeout
            )
            .is_err()
        );
        // OperationTimeout bounds: 0 and > MAX rejected, 1 and MAX accepted.
        assert!(
            build_create_envelope(to, DEFAULT_PSRP_RESOURCE_URI, &mid, "shell-1", b"f", 0).is_err()
        );
        assert!(
            build_create_envelope(
                to,
                DEFAULT_PSRP_RESOURCE_URI,
                &mid,
                "shell-1",
                b"f",
                MAX_WSMAN_OPERATION_TIMEOUT_SECS + 1,
            )
            .is_err()
        );
        let max_to_env = build_create_envelope(
            to,
            DEFAULT_PSRP_RESOURCE_URI,
            &mid,
            "shell-1",
            b"frag",
            MAX_WSMAN_OPERATION_TIMEOUT_SECS,
        )?;
        assert!(
            std::str::from_utf8(&max_to_env)?
                .contains("<w:OperationTimeout>PT300S</w:OperationTimeout>")
        );

        let cmd_env = build_command_envelope(
            to,
            DEFAULT_PSRP_RESOURCE_URI,
            &mid,
            "shell-1",
            "cmd-1",
            b"frag",
            1,
        )?;
        assert!(
            std::str::from_utf8(&cmd_env)?
                .contains("<w:OperationTimeout>PT1S</w:OperationTimeout>")
        );
        assert!(
            build_command_envelope(
                to,
                DEFAULT_PSRP_RESOURCE_URI,
                &mid,
                "shell-1",
                "cmd-1",
                b"",
                timeout,
            )
            .is_err()
        );
        let send_env = build_send_envelope(&WsManSendParams {
            to_url: to,
            resource_uri: DEFAULT_PSRP_RESOURCE_URI,
            message_id: &mid,
            shell_id: "shell-1",
            command_id: "cmd-1",
            stream_bytes: b"in",
            end_of_stream: true,
            operation_timeout_secs: timeout,
        })?;
        let send_env_xml = std::str::from_utf8(&send_env)?;
        assert!(send_env_xml.contains("<w:OperationTimeout>PT60S</w:OperationTimeout>"));
        assert!(send_env_xml.contains("CommandId=\"cmd-1\" End=\"true\""));
        let send_open_env = build_send_envelope(&WsManSendParams {
            to_url: to,
            resource_uri: DEFAULT_PSRP_RESOURCE_URI,
            message_id: &mid,
            shell_id: "shell-1",
            command_id: "cmd-1",
            stream_bytes: b"in",
            end_of_stream: false,
            operation_timeout_secs: timeout,
        })?;
        let send_open_xml = std::str::from_utf8(&send_open_env)?;
        assert!(send_open_xml.contains("CommandId=\"cmd-1\">"));
        assert!(!send_open_xml.contains("End=\"true\""));
        let recv_env = build_receive_envelope(
            to,
            DEFAULT_PSRP_RESOURCE_URI,
            &mid,
            "shell-1",
            Some("cmd-1"),
            timeout,
        )?;
        let recv_env_xml = std::str::from_utf8(&recv_env)?;
        assert!(recv_env_xml.contains("<w:OperationTimeout>PT60S</w:OperationTimeout>"));
        assert!(
            recv_env_xml
                .contains("<rsp:DesiredStream CommandId=\"cmd-1\">stdout</rsp:DesiredStream>")
        );
        let recv_shell_env = build_receive_envelope(
            to,
            DEFAULT_PSRP_RESOURCE_URI,
            &mid,
            "shell-1",
            None,
            timeout,
        )?;
        let recv_shell_xml = std::str::from_utf8(&recv_shell_env)?;
        assert!(recv_shell_xml.contains("<rsp:DesiredStream>stdout</rsp:DesiredStream>"));
        let sig_env = build_signal_terminate_envelope(
            to,
            DEFAULT_PSRP_RESOURCE_URI,
            &mid,
            "shell-1",
            "cmd-1",
            timeout,
        )?;
        let sig_env_xml = std::str::from_utf8(&sig_env)?;
        assert!(sig_env_xml.contains("<w:OperationTimeout>PT60S</w:OperationTimeout>"));
        assert!(sig_env_xml.contains(&format!(
            "<rsp:Signal CommandId=\"cmd-1\"><rsp:Code>{SIGNAL_TERMINATE}</rsp:Code></rsp:Signal>"
        )));
        let del_env =
            build_delete_envelope(to, DEFAULT_PSRP_RESOURCE_URI, &mid, "shell-1", timeout)?;
        let del_env_xml = std::str::from_utf8(&del_env)?;
        assert!(del_env_xml.contains("<w:OperationTimeout>PT60S</w:OperationTimeout>"));
        assert!(del_env_xml.contains(&format!(
            "<a:Action s:mustUnderstand=\"true\">{ACTION_DELETE}</a:Action>"
        )));
        assert!(del_env_xml.contains("<s:Body></s:Body>"));

        // Identify response
        let id_resp = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\">
            <s:Header/>
            <s:Body><wsmid:IdentifyResponse xmlns:wsmid=\"{WSMAN_ID_NS}\">
              <wsmid:ProtocolVersion>{WSMAN_NS}</wsmid:ProtocolVersion>
              <wsmid:ProductVendor>Microsoft Corporation</wsmid:ProductVendor>
              <wsmid:ProductVersion>OS: 10.0.26100</wsmid:ProductVersion>
            </wsmid:IdentifyResponse></s:Body>
        </s:Envelope>"
        );
        let parsed_id = parse_identify_response(id_resp.as_bytes())?;
        assert_eq!(parsed_id.product_vendor, "Microsoft Corporation");

        // Create response with multi-selector SelectorSet + RelatesTo mismatch check
        let b64_creation = encode_base64_strict(b"init-frag");
        let create_resp = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:w=\"{WSMAN_NS}\" xmlns:x=\"{WST_NS}\" xmlns:p=\"{PSRP_NS}\">\
            <s:Header><a:RelatesTo>{mid}</a:RelatesTo><a:Action>{ACTION_CREATE_RESPONSE}</a:Action></s:Header><s:Body>\
            <x:ResourceCreated><w:ReferenceParameters><w:SelectorSet>\
            <w:Selector Name=\"Other\">ignored</w:Selector>\
            <w:Selector Name=\"ShellId\">shell-42</w:Selector></w:SelectorSet></w:ReferenceParameters></x:ResourceCreated>\
            <p:creationXml>{b64_creation}</p:creationXml></s:Body></s:Envelope>"
        );
        assert!(parse_create_response(create_resp.as_bytes(), "uuid:wrong").is_err());
        let parsed_create = parse_create_response(create_resp.as_bytes(), &mid)?;
        assert_eq!(
            parsed_create,
            WsManCreateResponse {
                shell_id: String::from("shell-42"),
                creation_bytes: Some(b"init-frag".to_vec()),
            }
        );

        // Alternate valid namespace prefixes (env:Envelope, addr:RelatesTo, addr:Action, sh:CommandResponse)
        let alt_cmd_resp = format!(
            "<env:Envelope xmlns:env=\"{SOAP_ENV_NS}\" xmlns:addr=\"{WSA_NS}\" xmlns:sh=\"{RSP_NS}\">\
            <env:Header><addr:RelatesTo>{mid}</addr:RelatesTo><addr:Action>{ACTION_COMMAND_RESPONSE}</addr:Action></env:Header><env:Body>\
            <sh:CommandResponse><sh:CommandId>cmd-99</sh:CommandId></sh:CommandResponse>\
            </env:Body></env:Envelope>"
        );
        assert_eq!(
            parse_command_response(alt_cmd_resp.as_bytes(), &mid),
            Ok(WsManCommandResponse {
                command_id: String::from("cmd-99"),
            })
        );

        // Spoofed namespace URIs with matching local names MUST be rejected.
        let spoofed_soap = format!(
            "<s:Envelope xmlns:s=\"http://spoof.example/soap\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\">\
            <s:Header><a:RelatesTo>{mid}</a:RelatesTo><a:Action>{ACTION_COMMAND_RESPONSE}</a:Action></s:Header><s:Body>\
            <rsp:CommandResponse><rsp:CommandId>cmd-99</rsp:CommandId></rsp:CommandResponse>\
            </s:Body></s:Envelope>"
        );
        assert!(parse_command_response(spoofed_soap.as_bytes(), &mid).is_err());

        let spoofed_wsa = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"http://spoof.example/wsa\" xmlns:rsp=\"{RSP_NS}\">\
            <s:Header><a:RelatesTo>{mid}</a:RelatesTo><a:Action>{ACTION_COMMAND_RESPONSE}</a:Action></s:Header><s:Body>\
            <rsp:CommandResponse><rsp:CommandId>cmd-99</rsp:CommandId></rsp:CommandResponse>\
            </s:Body></s:Envelope>"
        );
        assert!(parse_command_response(spoofed_wsa.as_bytes(), &mid).is_err());

        let spoofed_rsp = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"http://spoof.example/shell\">\
            <s:Header><a:RelatesTo>{mid}</a:RelatesTo><a:Action>{ACTION_COMMAND_RESPONSE}</a:Action></s:Header><s:Body>\
            <rsp:CommandResponse><rsp:CommandId>cmd-99</rsp:CommandId></rsp:CommandResponse>\
            </s:Body></s:Envelope>"
        );
        assert!(parse_command_response(spoofed_rsp.as_bytes(), &mid).is_err());

        // Receive response
        let chunk_b64 = encode_base64_strict(b"frag-bytes");
        let recv_resp = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\">\
            <s:Header><a:RelatesTo>{mid}</a:RelatesTo><a:Action>{ACTION_RECEIVE_RESPONSE}</a:Action></s:Header><s:Body>\
            <rsp:ReceiveResponse>\
            <rsp:Stream Name=\"stdout\" CommandId=\"cmd-99\">{chunk_b64}</rsp:Stream>\
            <rsp:Stream Name=\"stdout\" CommandId=\"cmd-99\"></rsp:Stream>\
            <rsp:CommandState State=\"{COMMAND_STATE_DONE}\"/>\
            </rsp:ReceiveResponse></s:Body></s:Envelope>"
        );
        let parsed_recv = parse_receive_response(recv_resp.as_bytes(), &mid)?;
        assert_eq!(
            parsed_recv,
            WsManReceiveResponse {
                streams: vec![WsManStreamChunk {
                    name: String::from("stdout"),
                    command_id: Some(String::from("cmd-99")),
                    bytes: b"frag-bytes".to_vec(),
                }],
                command_state: Some(CommandState::Done),
                command_state_command_id: None,
            }
        );

        // Signal & Delete responses
        let signal_ok = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\"><s:Header><a:RelatesTo>{mid}</a:RelatesTo><a:Action>{ACTION_SIGNAL_RESPONSE}</a:Action></s:Header><s:Body><rsp:SignalResponse/></s:Body></s:Envelope>"
        );
        let empty_ok = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\"><s:Header><a:RelatesTo>{mid}</a:RelatesTo><a:Action>{ACTION_DELETE_RESPONSE}</a:Action></s:Header><s:Body/></s:Envelope>"
        );
        let delete_resp_ok = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:x=\"{WST_NS}\"><s:Header><a:RelatesTo>{mid}</a:RelatesTo><a:Action>{ACTION_DELETE_RESPONSE}</a:Action></s:Header><s:Body><x:DeleteResponse/></s:Body></s:Envelope>"
        );
        let arbitrary_body = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:x=\"urn:other\"><s:Header><a:RelatesTo>{mid}</a:RelatesTo><a:Action>{ACTION_DELETE_RESPONSE}</a:Action></s:Header><s:Body><x:Unexpected/></s:Body></s:Envelope>"
        );
        parse_signal_response(signal_ok.as_bytes(), &mid)?;
        assert!(parse_signal_response(empty_ok.as_bytes(), &mid).is_err());
        assert!(parse_signal_response(arbitrary_body.as_bytes(), &mid).is_err());
        parse_delete_response(empty_ok.as_bytes(), &mid)?;
        parse_delete_response(delete_resp_ok.as_bytes(), &mid)?;
        assert!(parse_delete_response(arbitrary_body.as_bytes(), &mid).is_err());

        // Duplicate SOAP Body (hidden Fault), duplicate Header, unexpected Envelope child,
        // duplicate RelatesTo, and Fault mixed with sibling Body elements MUST fail closed.
        let dup_body_hidden_fault = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\">\
             <s:Header><a:RelatesTo>{mid}</a:RelatesTo><a:Action>{ACTION_DELETE_RESPONSE}</a:Action></s:Header>\
             <s:Body/><s:Body><s:Fault><s:Code><s:Value>s:Receiver</s:Value></s:Code><s:Reason><s:Text>hidden</s:Text></s:Reason></s:Fault></s:Body>\
             </s:Envelope>"
        );
        assert!(parse_delete_response(dup_body_hidden_fault.as_bytes(), &mid).is_err());
        assert!(parse_signal_response(dup_body_hidden_fault.as_bytes(), &mid).is_err());
        let dup_header = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\">\
             <s:Header><a:RelatesTo>{mid}</a:RelatesTo><a:Action>{ACTION_DELETE_RESPONSE}</a:Action></s:Header>\
             <s:Header><a:RelatesTo>uuid:other</a:RelatesTo></s:Header>\
             <s:Body/></s:Envelope>"
        );
        assert!(parse_delete_response(dup_header.as_bytes(), &mid).is_err());
        let extra_env_child = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:x=\"urn:extra\">\
             <s:Header><a:RelatesTo>{mid}</a:RelatesTo><a:Action>{ACTION_DELETE_RESPONSE}</a:Action></s:Header><x:Smuggled/><s:Body/></s:Envelope>"
        );
        assert!(parse_delete_response(extra_env_child.as_bytes(), &mid).is_err());
        let dup_relates = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\">\
             <s:Header><a:RelatesTo>{mid}</a:RelatesTo><a:RelatesTo>uuid:wrong</a:RelatesTo><a:Action>{ACTION_DELETE_RESPONSE}</a:Action></s:Header>\
             <s:Body/></s:Envelope>"
        );
        assert!(parse_delete_response(dup_relates.as_bytes(), &mid).is_err());
        let fault_with_sibling = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\">\
             <s:Header><a:RelatesTo>{mid}</a:RelatesTo><a:Action>{ACTION_SIGNAL_RESPONSE}</a:Action></s:Header>\
             <s:Body><rsp:SignalResponse/><s:Fault><s:Code><s:Value>s:Receiver</s:Value></s:Code><s:Reason><s:Text>x</s:Text></s:Reason></s:Fault></s:Body>\
             </s:Envelope>"
        );
        assert_eq!(
            parse_signal_response(fault_with_sibling.as_bytes(), &mid),
            Err(WinRmError::WsMan(
                "SOAP Body with Fault must contain only a single Fault element"
            ))
        );

        // Partial base64 decode failure scrubs already-decoded prefix bytes.
        let mut partial_buf = [0xAAu8; 6];
        assert_eq!(
            decode_base64_into(b"Zm9v!!!!", &mut partial_buf),
            Err(Base64Error::InvalidByte)
        );
        assert_eq!(partial_buf, [0u8; 6]);
        assert_eq!(
            decode_base64_secret("Zm9v!!!!").err(),
            Some(Base64Error::InvalidByte)
        );

        // SOAP Fault with numeric f:WSManFault/@Code for OperationTimeout (2150858793)
        let fault_action = ADMITTED_FAULT_ACTIONS[0];
        let timeout_fault_xml = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:f=\"{WSMAN_FAULT_NS}\">\
            <s:Header><a:RelatesTo>{mid}</a:RelatesTo><a:Action>{fault_action}</a:Action></s:Header><s:Body>\
            <s:Fault><s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>w:TimedOut</s:Value></s:Subcode></s:Code>\
            <s:Reason><s:Text>The WS-Management service cannot complete the operation within the time specified in OperationTimeout.</s:Text></s:Reason>\
            <s:Detail><f:WSManFault Code=\"{WSMAN_FAULT_CODE_OPERATION_TIMEDOUT}\" Machine=\"win01.example.com\"/></s:Detail>\
            </s:Fault></s:Body></s:Envelope>"
        );
        let timeout_err = parse_soap_fault(timeout_fault_xml.as_bytes(), &mid)
            .err()
            .ok_or("expected SOAP fault")?;
        assert!(timeout_err.is_wsman_operation_timeout());
        assert_eq!(
            timeout_err,
            WinRmError::SoapFault {
                code: String::from("w:TimedOut"),
                reason: String::from(
                    "The WS-Management service cannot complete the operation within the time specified in OperationTimeout."
                ),
                wsman_fault_code: Some(WSMAN_FAULT_CODE_OPERATION_TIMEDOUT),
            }
        );

        // Missing or mismatched RelatesTo on a SOAP Fault MUST fail closed with WsMan (never
        // misclassified as a correlated OperationTimeout fault).
        let timeout_fault_missing_rel = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:f=\"{WSMAN_FAULT_NS}\">\
            <s:Header><a:Action>{fault_action}</a:Action></s:Header><s:Body>\
            <s:Fault><s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>w:TimedOut</s:Value></s:Subcode></s:Code>\
            <s:Reason><s:Text>Timed out.</s:Text></s:Reason>\
            <s:Detail><f:WSManFault Code=\"{WSMAN_FAULT_CODE_OPERATION_TIMEDOUT}\"/></s:Detail>\
            </s:Fault></s:Body></s:Envelope>"
        );
        assert_eq!(
            parse_soap_fault(timeout_fault_missing_rel.as_bytes(), &mid),
            Err(WinRmError::WsMan(
                "SOAP response must contain exactly one RelatesTo"
            ))
        );
        assert_eq!(
            parse_soap_fault(
                timeout_fault_xml.as_bytes(),
                "uuid:00000000-0000-0000-0000-000000000000"
            ),
            Err(WinRmError::WsMan(
                "SOAP response RelatesTo does not match request MessageID"
            ))
        );

        // SOAP Fault without WSManFault Detail
        let fault_xml = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\">\
            <s:Header><a:RelatesTo>{mid}</a:RelatesTo><a:Action>{fault_action}</a:Action></s:Header><s:Body>\
            <s:Fault><s:Code><s:Value>s:Receiver</s:Value><s:Subcode><s:Value>w:AccessDenied</s:Value></s:Subcode></s:Code>\
            <s:Reason><s:Text>Access is denied.</s:Text></s:Reason></s:Fault>\
            </s:Body></s:Envelope>"
        );
        assert_eq!(
            parse_signal_response(fault_xml.as_bytes(), &mid),
            Err(WinRmError::SoapFault {
                code: String::from("w:AccessDenied"),
                reason: String::from("Access is denied."),
                wsman_fault_code: None,
            })
        );
        assert_eq!(
            parse_soap_fault(fault_xml.as_bytes(), &mid),
            Err(WinRmError::SoapFault {
                code: String::from("w:AccessDenied"),
                reason: String::from("Access is denied."),
                wsman_fault_code: None,
            })
        );

        // Exact boundary checks for WS-Man IDs, URLs, envelope sizes, and fault truncation.
        assert!(validate_wsman_id("", "empty").is_err());
        validate_wsman_id(&"a".repeat(128), "exact")?;
        assert!(validate_wsman_id(&"a".repeat(129), "over").is_err());

        let exact_url_320 = format!("https://{}", "a".repeat(312));
        let over_url_321 = format!("https://{}", "a".repeat(313));
        validate_https_url(&exact_url_320)?;
        assert!(validate_https_url(&over_url_321).is_err());
        assert!(validate_https_url("https://host\x01/wsman").is_err());
        assert!(validate_https_url("https://host /wsman").is_err());
        assert!(validate_https_url("https://user@host/wsman").is_err());

        let empty_env_len = build_soap_envelope("", "")?.len();
        let exact_body = "x".repeat(MAX_WSMAN_ENVELOPE_BYTES - empty_env_len);
        let over_body = "x".repeat(MAX_WSMAN_ENVELOPE_BYTES - empty_env_len + 1);
        let _ = build_soap_envelope("", &exact_body)?;
        assert!(build_soap_envelope("", &over_body).is_err());

        let exact_fault = "f".repeat(MAX_FAULT_FIELD_LEN);
        assert_eq!(truncate_fault_text(&exact_fault), exact_fault);
        let over_fault = "f".repeat(MAX_FAULT_FIELD_LEN + 1);
        assert_eq!(truncate_fault_text(&over_fault).len(), MAX_FAULT_FIELD_LEN);
        let utf8_boundary_fault = format!("{}\u{00E9}", "f".repeat(MAX_FAULT_FIELD_LEN - 1));
        assert_eq!(
            truncate_fault_text(&utf8_boundary_fault).len(),
            MAX_FAULT_FIELD_LEN - 1
        );

        // Exact MAX_WSMAN_ENVELOPE_BYTES inbound parse check.
        let base_in =
            format!("<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\"><s:Header/><s:Body/></s:Envelope>");
        let pad_len = MAX_WSMAN_ENVELOPE_BYTES - base_in.len();
        let exact_in = format!("{base_in}{}", " ".repeat(pad_len));
        assert_eq!(exact_in.len(), MAX_WSMAN_ENVELOPE_BYTES);
        let _ = parse_soap_body_and_check_fault(
            exact_in.as_bytes(),
            None,
            ExpectedSoapAction::OptionalIdentify,
        )?;
        let mut over_in = exact_in.into_bytes();
        over_in.push(b' ');
        assert!(
            parse_soap_body_and_check_fault(&over_in, None, ExpectedSoapAction::OptionalIdentify)
                .is_err()
        );

        let identify = build_identify_envelope()?;
        let identify_str = std::str::from_utf8(&identify)?;
        assert!(identify_str.contains(SOAP_ENV_NS));
        assert!(identify_str.contains(WSMAN_ID_NS));
        assert!(identify_str.contains("<wsmid:Identify/>"));
        let parsed = crate::xml::parse_document(&identify)?;
        assert_eq!(parsed.root.local_name, "Envelope");

        // Reject namespace-prefixed spoofed attributes on WSManFault, Selector, Stream, CommandState.
        let prefixed_fault = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:f=\"{WSMAN_FAULT_NS}\" xmlns:x=\"urn:spoof\">\
             <s:Header><a:RelatesTo>uuid:1</a:RelatesTo><a:Action>{fault_action}</a:Action></s:Header>\
             <s:Body><s:Fault><s:Code><s:Value>s:Receiver</s:Value></s:Code><s:Reason><s:Text>t</s:Text></s:Reason>\
             <s:Detail><f:WSManFault x:Code=\"2150858793\"/></s:Detail></s:Fault></s:Body></s:Envelope>"
        );
        match parse_receive_response(prefixed_fault.as_bytes(), "uuid:1") {
            Err(WinRmError::SoapFault {
                wsman_fault_code, ..
            }) => assert_eq!(wsman_fault_code, None),
            other => return Err(format!("expected SoapFault without code, got {other:?}").into()),
        }
        let prefixed_selector = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:w=\"{WSMAN_NS}\" xmlns:x=\"urn:spoof\">\
             <s:Header><a:RelatesTo>uuid:1</a:RelatesTo><a:Action>{ACTION_CREATE_RESPONSE}</a:Action></s:Header>\
             <s:Body><w:SelectorSet><w:Selector x:Name=\"ShellId\">SH-1</w:Selector></w:SelectorSet></s:Body></s:Envelope>"
        );
        assert!(parse_create_response(prefixed_selector.as_bytes(), "uuid:1").is_err());

        let prefixed_stream_name = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\" xmlns:x=\"urn:spoof\">\
             <s:Header><a:RelatesTo>uuid:1</a:RelatesTo><a:Action>{ACTION_RECEIVE_RESPONSE}</a:Action></s:Header>\
             <s:Body><rsp:ReceiveResponse><rsp:Stream x:Name=\"stdout\">AQID</rsp:Stream></rsp:ReceiveResponse></s:Body></s:Envelope>"
        );
        assert!(parse_receive_response(prefixed_stream_name.as_bytes(), "uuid:1").is_err());

        let prefixed_stream_cmd = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\" xmlns:x=\"urn:spoof\">\
             <s:Header><a:RelatesTo>uuid:1</a:RelatesTo><a:Action>{ACTION_RECEIVE_RESPONSE}</a:Action></s:Header>\
             <s:Body><rsp:ReceiveResponse><rsp:Stream Name=\"stdout\" x:CommandId=\"CMD-1\">AQID</rsp:Stream></rsp:ReceiveResponse></s:Body></s:Envelope>"
        );
        let parsed_stream_cmd = parse_receive_response(prefixed_stream_cmd.as_bytes(), "uuid:1")?;
        assert_eq!(parsed_stream_cmd.streams.len(), 1);
        assert_eq!(parsed_stream_cmd.streams[0].command_id, None);

        let prefixed_cmd_state = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\" xmlns:x=\"urn:spoof\">\
             <s:Header><a:RelatesTo>uuid:1</a:RelatesTo><a:Action>{ACTION_RECEIVE_RESPONSE}</a:Action></s:Header>\
             <s:Body><rsp:ReceiveResponse><rsp:CommandState x:State=\"{COMMAND_STATE_DONE}\"/></rsp:ReceiveResponse></s:Body></s:Envelope>"
        );
        assert!(parse_receive_response(prefixed_cmd_state.as_bytes(), "uuid:1").is_err());

        // parse_send_response validation: valid SendResponse, RelatesTo mismatch, missing element,
        // wrong namespace, and SOAP fault.
        let ok_send = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\">\
             <s:Header><a:RelatesTo>uuid:send-1</a:RelatesTo><a:Action>{ACTION_SEND_RESPONSE}</a:Action></s:Header>\
             <s:Body><rsp:SendResponse/></s:Body></s:Envelope>"
        );
        parse_send_response(ok_send.as_bytes(), "uuid:send-1")?;
        assert!(parse_send_response(ok_send.as_bytes(), "uuid:wrong").is_err());
        let empty_send = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\">\
             <s:Header><a:RelatesTo>uuid:send-1</a:RelatesTo><a:Action>{ACTION_SEND_RESPONSE}</a:Action></s:Header>\
             <s:Body/></s:Envelope>"
        );
        assert!(parse_send_response(empty_send.as_bytes(), "uuid:send-1").is_err());
        let wrong_ns_send = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"urn:spoof\">\
             <s:Header><a:RelatesTo>uuid:send-1</a:RelatesTo><a:Action>{ACTION_SEND_RESPONSE}</a:Action></s:Header>\
             <s:Body><rsp:SendResponse/></s:Body></s:Envelope>"
        );
        assert!(parse_send_response(wrong_ns_send.as_bytes(), "uuid:send-1").is_err());
        let fault_send = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\">\
             <s:Header><a:RelatesTo>uuid:send-1</a:RelatesTo><a:Action>{fault_action}</a:Action></s:Header>\
             <s:Body><s:Fault><s:Code><s:Value>s:Receiver</s:Value></s:Code><s:Reason><s:Text>send failed</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>"
        );
        assert!(matches!(
            parse_send_response(fault_send.as_bytes(), "uuid:send-1"),
            Err(WinRmError::SoapFault { .. })
        ));

        // Mixed-content elements MUST be rejected across all simple-text SOAP fields.
        let mixed_relates = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\">\
             <s:Header><a:RelatesTo>uuid:<x/>1</a:RelatesTo><a:Action>{ACTION_SEND_RESPONSE}</a:Action></s:Header>\
             <s:Body><rsp:SendResponse/></s:Body></s:Envelope>"
        );
        assert!(parse_send_response(mixed_relates.as_bytes(), "uuid:1").is_err());
        let mixed_shell_id = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\">\
             <s:Header><a:RelatesTo>uuid:1</a:RelatesTo><a:Action>{ACTION_CREATE_RESPONSE}</a:Action></s:Header>\
             <s:Body><rsp:Shell><rsp:ShellId>SH<x/>-1</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>"
        );
        assert!(parse_create_response(mixed_shell_id.as_bytes(), "uuid:1").is_err());
        let mixed_cmd_id = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\">\
             <s:Header><a:RelatesTo>uuid:1</a:RelatesTo><a:Action>{ACTION_COMMAND_RESPONSE}</a:Action></s:Header>\
             <s:Body><rsp:CommandResponse><rsp:CommandId>CMD<x/>-1</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>"
        );
        assert!(parse_command_response(mixed_cmd_id.as_bytes(), "uuid:1").is_err());
        let mixed_stream = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\">\
             <s:Header><a:RelatesTo>uuid:1</a:RelatesTo><a:Action>{ACTION_RECEIVE_RESPONSE}</a:Action></s:Header>\
             <s:Body><rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">AQ<x/>ID</rsp:Stream></rsp:ReceiveResponse></s:Body></s:Envelope>"
        );
        assert!(parse_receive_response(mixed_stream.as_bytes(), "uuid:1").is_err());
        let mixed_identify = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\"><s:Header/><s:Body>\
             <wsmid:IdentifyResponse xmlns:wsmid=\"{WSMAN_ID_NS}\">\
             <wsmid:ProtocolVersion>v<x/>1</wsmid:ProtocolVersion>\
             </wsmid:IdentifyResponse></s:Body></s:Envelope>"
        );
        assert!(parse_identify_response(mixed_identify.as_bytes()).is_err());

        // Fault text sanitization strips Unicode Cf / Zl / Zp format and bidi controls without
        // dropping printable text.
        let mut hostile_reason = String::from("ok");
        for cp in [
            0x00ADu32, 0x061C, 0x200B, 0x2028, 0x2029, 0x202E, 0x2066, 0xFEFF, 0xE0020,
        ] {
            if let Some(ch) = char::from_u32(cp) {
                hostile_reason.push(ch);
            }
        }
        hostile_reason.push_str("end");
        assert_eq!(truncate_fault_text(&hostile_reason), "okend");
        let fault_bidi = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\">\
             <s:Header><a:RelatesTo>uuid:bidi-1</a:RelatesTo><a:Action>{fault_action}</a:Action></s:Header>\
             <s:Body><s:Fault><s:Code><s:Value>s:Receiver</s:Value></s:Code>\
             <s:Reason><s:Text>{hostile_reason}</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>"
        );
        assert_eq!(
            parse_soap_fault(fault_bidi.as_bytes(), "uuid:bidi-1"),
            Err(WinRmError::SoapFault {
                code: String::from("s:Receiver"),
                reason: String::from("okend"),
                wsman_fault_code: None,
            })
        );

        // Strict PSRP ResourceURI validation across all six WS-Man envelope builders.
        let ok_uri = "http://schemas.microsoft.com/powershell/Munio.Jea_1-a";
        let to = "https://win01.corp.example:5986/wsman";
        let mid = "uuid:11111111-1111-4111-8111-111111111111";
        let sid = "SHELL-1";
        let cid = "CMD-1";
        assert!(build_create_envelope(to, ok_uri, mid, sid, b"abc", 30).is_ok());
        assert!(build_command_envelope(to, ok_uri, mid, sid, cid, b"abc", 30).is_ok());
        assert!(
            build_send_envelope(&WsManSendParams {
                to_url: to,
                resource_uri: ok_uri,
                message_id: mid,
                shell_id: sid,
                command_id: cid,
                stream_bytes: b"abc",
                end_of_stream: true,
                operation_timeout_secs: 30,
            })
            .is_ok()
        );
        assert!(build_receive_envelope(to, ok_uri, mid, sid, Some(cid), 30).is_ok());
        assert!(build_signal_terminate_envelope(to, ok_uri, mid, sid, cid, 30).is_ok());
        assert!(build_delete_envelope(to, ok_uri, mid, sid, 30).is_ok());

        let exact_jea_uri = format!(
            "{PSRP_RESOURCE_URI_PREFIX}{}",
            "a".repeat(crate::auth::MAX_JEA_CONFIG_NAME_LEN)
        );
        let over1_jea_uri = format!("{exact_jea_uri}a");
        let over2_jea_uri = format!("{exact_jea_uri}aa");
        assert!(build_create_envelope(to, &exact_jea_uri, mid, sid, b"abc", 30).is_ok());
        assert!(build_create_envelope(to, &over1_jea_uri, mid, sid, b"abc", 30).is_err());
        assert!(build_create_envelope(to, &over2_jea_uri, mid, sid, b"abc", 30).is_err());

        for bad_uri in [
            "",
            "https://schemas.microsoft.com/powershell/Microsoft.PowerShell",
            "http://evil.example/powershell/Microsoft.PowerShell",
            "http://schemas.microsoft.com/powershell/",
            "http://schemas.microsoft.com/powershell/a/b",
            "http://schemas.microsoft.com/powershell/bad name",
            "http://schemas.microsoft.com/powershell/foo?bar=1",
            "http://schemas.microsoft.com/powershell/foo#frag",
            "http://schemas.microsoft.com/powershell/..",
            "http://schemas.microsoft.com/powershell/.leadingdot",
            "http://schemas.microsoft.com/powershell/trailingdot.",
            "http://schemas.microsoft.com/powershell/a..b",
        ] {
            assert!(
                build_create_envelope(to, bad_uri, mid, sid, b"abc", 30).is_err(),
                "expected Create rejection for bad_uri={bad_uri:?}"
            );
            assert!(build_command_envelope(to, bad_uri, mid, sid, cid, b"abc", 30).is_err());
            assert!(
                build_send_envelope(&WsManSendParams {
                    to_url: to,
                    resource_uri: bad_uri,
                    message_id: mid,
                    shell_id: sid,
                    command_id: cid,
                    stream_bytes: b"abc",
                    end_of_stream: true,
                    operation_timeout_secs: 30,
                })
                .is_err()
            );
            assert!(build_receive_envelope(to, bad_uri, mid, sid, Some(cid), 30).is_err());
            assert!(build_signal_terminate_envelope(to, bad_uri, mid, sid, cid, 30).is_err());
            assert!(build_delete_envelope(to, bad_uri, mid, sid, 30).is_err());
        }
        Ok(())
    }

    #[test]
    fn decode_base64_secret_uses_exact_output_capacity_and_relates_to_count_guard_is_exact()
    -> Result<(), WinRmError> {
        let secret =
            decode_base64_secret("Zm9v").map_err(|_| WinRmError::WsMan("base64 decode failed"))?;
        assert_eq!(secret.as_slice(), b"foo");
        assert_eq!(secret.capacity(), 3);

        let one_relates_to = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\"><s:Header><a:RelatesTo>uuid:one</a:RelatesTo></s:Header><s:Body><Ok/></s:Body></s:Envelope>"
        );
        assert!(
            parse_soap_body_and_check_fault(
                one_relates_to.as_bytes(),
                None,
                ExpectedSoapAction::OptionalIdentify
            )
            .is_ok()
        );

        let two_relates_to = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\"><s:Header><a:RelatesTo>uuid:one</a:RelatesTo><a:RelatesTo>uuid:two</a:RelatesTo></s:Header><s:Body><Ok/></s:Body></s:Envelope>"
        );
        assert_eq!(
            parse_soap_body_and_check_fault(
                two_relates_to.as_bytes(),
                None,
                ExpectedSoapAction::OptionalIdentify
            ),
            Err(WinRmError::WsMan(
                "SOAP response contains duplicate RelatesTo headers"
            ))
        );

        // Large (> 256 KiB) Base64 Stream text node inside a valid <= 512 KiB SOAP envelope.
        let big_raw = vec![0xA5u8; 240 * 1024];
        let big_b64 = encode_base64_strict(&big_raw);
        assert!(big_b64.len() > 256 * 1024);
        let big_recv = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\">\
            <s:Header><a:RelatesTo>uuid:big</a:RelatesTo><a:Action>{ACTION_RECEIVE_RESPONSE}</a:Action></s:Header><s:Body>\
            <rsp:ReceiveResponse>\
            <rsp:Stream Name=\"stdout\" CommandId=\"cmd-big\">{big_b64}</rsp:Stream>\
            <rsp:CommandState CommandId=\"cmd-big\" State=\"{COMMAND_STATE_RUNNING}\"/>\
            </rsp:ReceiveResponse></s:Body></s:Envelope>"
        );
        assert!(big_recv.len() <= MAX_WSMAN_ENVELOPE_BYTES);
        let parsed_big = parse_receive_response(big_recv.as_bytes(), "uuid:big")?;
        assert_eq!(parsed_big.streams.len(), 1);
        assert_eq!(parsed_big.streams[0].bytes.len(), big_raw.len());
        assert_eq!(parsed_big.command_state, Some(CommandState::Running));
        assert_eq!(
            parsed_big.command_state_command_id.as_deref(),
            Some("cmd-big")
        );

        // Strict CreateResponse grammar: dual matching ShellId accepted; conflicting/duplicate/unexpected rejected.
        let dual_match = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:x=\"{WST_NS}\" xmlns:w=\"{WSMAN_NS}\" xmlns:rsp=\"{RSP_NS}\">\
            <s:Header><a:RelatesTo>uuid:c1</a:RelatesTo><a:Action>{ACTION_CREATE_RESPONSE}</a:Action></s:Header><s:Body>\
            <x:ResourceCreated><w:SelectorSet><w:Selector Name=\"ShellId\">sh-1</w:Selector></w:SelectorSet></x:ResourceCreated>\
            <rsp:Shell ShellId=\"sh-1\"><rsp:ShellId>sh-1</rsp:ShellId><rsp:Owner>CONTOSO\\svc</rsp:Owner></rsp:Shell>\
            </s:Body></s:Envelope>"
        );
        assert_eq!(
            parse_create_response(dual_match.as_bytes(), "uuid:c1")?.shell_id,
            "sh-1"
        );

        let conflicting_sid = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:x=\"{WST_NS}\" xmlns:w=\"{WSMAN_NS}\" xmlns:rsp=\"{RSP_NS}\">\
            <s:Header><a:RelatesTo>uuid:c2</a:RelatesTo><a:Action>{ACTION_CREATE_RESPONSE}</a:Action></s:Header><s:Body>\
            <x:ResourceCreated><w:SelectorSet><w:Selector Name=\"ShellId\">sh-a</w:Selector></w:SelectorSet></x:ResourceCreated>\
            <rsp:Shell><rsp:ShellId>sh-b</rsp:ShellId></rsp:Shell>\
            </s:Body></s:Envelope>"
        );
        assert_eq!(
            parse_create_response(conflicting_sid.as_bytes(), "uuid:c2"),
            Err(WinRmError::WsMan(
                "conflicting ShellId values in Create response"
            ))
        );

        let dup_rc = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:x=\"{WST_NS}\" xmlns:w=\"{WSMAN_NS}\">\
            <s:Header><a:RelatesTo>uuid:c3</a:RelatesTo><a:Action>{ACTION_CREATE_RESPONSE}</a:Action></s:Header><s:Body>\
            <x:ResourceCreated><w:SelectorSet><w:Selector Name=\"ShellId\">sh-1</w:Selector></w:SelectorSet></x:ResourceCreated>\
            <x:ResourceCreated><w:SelectorSet><w:Selector Name=\"ShellId\">sh-1</w:Selector></w:SelectorSet></x:ResourceCreated>\
            </s:Body></s:Envelope>"
        );
        assert_eq!(
            parse_create_response(dup_rc.as_bytes(), "uuid:c3"),
            Err(WinRmError::WsMan(
                "Create response contains duplicate ResourceCreated element"
            ))
        );

        let dup_shell = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\">\
            <s:Header><a:RelatesTo>uuid:c4</a:RelatesTo><a:Action>{ACTION_CREATE_RESPONSE}</a:Action></s:Header><s:Body>\
            <rsp:Shell><rsp:ShellId>sh-1</rsp:ShellId></rsp:Shell>\
            <rsp:Shell><rsp:ShellId>sh-1</rsp:ShellId></rsp:Shell>\
            </s:Body></s:Envelope>"
        );
        assert_eq!(
            parse_create_response(dup_shell.as_bytes(), "uuid:c4"),
            Err(WinRmError::WsMan(
                "Create response contains duplicate Shell element"
            ))
        );

        let dup_creation_xml = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\" xmlns:p=\"{PSRP_NS}\">\
            <s:Header><a:RelatesTo>uuid:c5</a:RelatesTo><a:Action>{ACTION_CREATE_RESPONSE}</a:Action></s:Header><s:Body>\
            <rsp:Shell><rsp:ShellId>sh-1</rsp:ShellId><p:creationXml>AA==</p:creationXml></rsp:Shell>\
            <p:creationXml>AA==</p:creationXml>\
            </s:Body></s:Envelope>"
        );
        assert_eq!(
            parse_create_response(dup_creation_xml.as_bytes(), "uuid:c5"),
            Err(WinRmError::WsMan(
                "Create response contains duplicate creationXml element"
            ))
        );

        let unexpected_create_child = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\">\
            <s:Header><a:RelatesTo>uuid:c6</a:RelatesTo><a:Action>{ACTION_CREATE_RESPONSE}</a:Action></s:Header><s:Body>\
            <rsp:Shell><rsp:ShellId>sh-1</rsp:ShellId></rsp:Shell>\
            <rsp:Smuggled/>\
            </s:Body></s:Envelope>"
        );
        assert_eq!(
            parse_create_response(unexpected_create_child.as_bytes(), "uuid:c6"),
            Err(WinRmError::WsMan(
                "Create response Body contains unexpected child element"
            ))
        );

        let dup_selector = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:x=\"{WST_NS}\" xmlns:w=\"{WSMAN_NS}\">\
            <s:Header><a:RelatesTo>uuid:c7</a:RelatesTo><a:Action>{ACTION_CREATE_RESPONSE}</a:Action></s:Header><s:Body>\
            <x:ResourceCreated><w:SelectorSet>\
            <w:Selector Name=\"ShellId\">sh-1</w:Selector>\
            <w:Selector Name=\"ShellId\">sh-1</w:Selector>\
            </w:SelectorSet></x:ResourceCreated>\
            </s:Body></s:Envelope>"
        );
        assert_eq!(
            parse_create_response(dup_selector.as_bytes(), "uuid:c7"),
            Err(WinRmError::WsMan(
                "Create response ResourceCreated contains duplicate ShellId selector"
            ))
        );

        let dup_shell_id_elem = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\">\
            <s:Header><a:RelatesTo>uuid:c8</a:RelatesTo><a:Action>{ACTION_CREATE_RESPONSE}</a:Action></s:Header><s:Body>\
            <rsp:Shell><rsp:ShellId>sh-1</rsp:ShellId><rsp:ShellId>sh-1</rsp:ShellId></rsp:Shell>\
            </s:Body></s:Envelope>"
        );
        assert_eq!(
            parse_create_response(dup_shell_id_elem.as_bytes(), "uuid:c8"),
            Err(WinRmError::WsMan(
                "Create response Shell contains duplicate ShellId element"
            ))
        );

        let dup_body_creation = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\" xmlns:p=\"{PSRP_NS}\">\
            <s:Header><a:RelatesTo>uuid:c9</a:RelatesTo><a:Action>{ACTION_CREATE_RESPONSE}</a:Action></s:Header><s:Body>\
            <rsp:Shell><rsp:ShellId>sh-1</rsp:ShellId></rsp:Shell>\
            <p:creationXml>AA==</p:creationXml><p:creationXml>AA==</p:creationXml>\
            </s:Body></s:Envelope>"
        );
        assert_eq!(
            parse_create_response(dup_body_creation.as_bytes(), "uuid:c9"),
            Err(WinRmError::WsMan(
                "Create response contains duplicate creationXml element"
            ))
        );

        let dup_shell_creation = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\" xmlns:p=\"{PSRP_NS}\">\
            <s:Header><a:RelatesTo>uuid:c10</a:RelatesTo><a:Action>{ACTION_CREATE_RESPONSE}</a:Action></s:Header><s:Body>\
            <rsp:Shell><rsp:ShellId>sh-1</rsp:ShellId><p:creationXml>AA==</p:creationXml><p:creationXml>AA==</p:creationXml></rsp:Shell>\
            </s:Body></s:Envelope>"
        );
        assert_eq!(
            parse_create_response(dup_shell_creation.as_bytes(), "uuid:c10"),
            Err(WinRmError::WsMan(
                "Create response contains duplicate creationXml element"
            ))
        );

        // Strict ReceiveResponse grammar: unexpected child, duplicate CommandState, invalid CommandId.
        let unexpected_recv_child = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\">\
            <s:Header><a:RelatesTo>uuid:r1</a:RelatesTo><a:Action>{ACTION_RECEIVE_RESPONSE}</a:Action></s:Header><s:Body>\
            <rsp:ReceiveResponse><rsp:Unexpected/></rsp:ReceiveResponse>\
            </s:Body></s:Envelope>"
        );
        assert_eq!(
            parse_receive_response(unexpected_recv_child.as_bytes(), "uuid:r1"),
            Err(WinRmError::WsMan(
                "ReceiveResponse contains unexpected child element"
            ))
        );

        let dup_cmd_state = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\">\
            <s:Header><a:RelatesTo>uuid:r2</a:RelatesTo><a:Action>{ACTION_RECEIVE_RESPONSE}</a:Action></s:Header><s:Body>\
            <rsp:ReceiveResponse>\
            <rsp:CommandState CommandId=\"cmd-1\" State=\"{COMMAND_STATE_RUNNING}\"/>\
            <rsp:CommandState CommandId=\"cmd-1\" State=\"{COMMAND_STATE_DONE}\"/>\
            </rsp:ReceiveResponse></s:Body></s:Envelope>"
        );
        assert_eq!(
            parse_receive_response(dup_cmd_state.as_bytes(), "uuid:r2"),
            Err(WinRmError::WsMan(
                "ReceiveResponse contains duplicate CommandState"
            ))
        );

        let bad_cs_cid = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\">\
            <s:Header><a:RelatesTo>uuid:r3</a:RelatesTo><a:Action>{ACTION_RECEIVE_RESPONSE}</a:Action></s:Header><s:Body>\
            <rsp:ReceiveResponse>\
            <rsp:CommandState CommandId=\"bad cmd!\" State=\"{COMMAND_STATE_DONE}\"/>\
            </rsp:ReceiveResponse></s:Body></s:Envelope>"
        );
        assert_eq!(
            parse_receive_response(bad_cs_cid.as_bytes(), "uuid:r3"),
            Err(WinRmError::Validation(
                "invalid CommandId in ReceiveResponse CommandState"
            ))
        );

        let bad_stream_cid = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\">\
            <s:Header><a:RelatesTo>uuid:r4</a:RelatesTo><a:Action>{ACTION_RECEIVE_RESPONSE}</a:Action></s:Header><s:Body>\
            <rsp:ReceiveResponse>\
            <rsp:Stream Name=\"stdout\" CommandId=\"bad cmd!\">AA==</rsp:Stream>\
            </rsp:ReceiveResponse></s:Body></s:Envelope>"
        );
        assert_eq!(
            parse_receive_response(bad_stream_cid.as_bytes(), "uuid:r4"),
            Err(WinRmError::Validation(
                "invalid CommandId in ReceiveResponse Stream"
            ))
        );

        // Comments or character references inside RelatesTo, ShellId, creationXml, CommandId, or
        // Base64 Stream payloads must be rejected so distinct wire forms cannot alias.
        let comment_relates = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\">\
            <s:Header><a:RelatesTo>uuid:<!--x-->r5</a:RelatesTo><a:Action>{ACTION_SEND_RESPONSE}</a:Action></s:Header><s:Body>\
            <rsp:SendResponse/></s:Body></s:Envelope>"
        );
        assert!(matches!(
            parse_send_response(comment_relates.as_bytes(), "uuid:r5"),
            Err(WinRmError::Xml(_))
        ));
        let ref_relates = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\">\
            <s:Header><a:RelatesTo>uuid:&#x72;5</a:RelatesTo><a:Action>{ACTION_SEND_RESPONSE}</a:Action></s:Header><s:Body>\
            <rsp:SendResponse/></s:Body></s:Envelope>"
        );
        assert!(matches!(
            parse_send_response(ref_relates.as_bytes(), "uuid:r5"),
            Err(WinRmError::Xml(_))
        ));
        let comment_shell_sel = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:x=\"{WST_NS}\" xmlns:w=\"{WSMAN_NS}\">\
            <s:Header><a:RelatesTo>uuid:c1</a:RelatesTo><a:Action>{ACTION_CREATE_RESPONSE}</a:Action></s:Header><s:Body>\
            <x:ResourceCreated><w:Selector Name=\"ShellId\">sh<!--c-->1</w:Selector></x:ResourceCreated>\
            </s:Body></s:Envelope>"
        );
        assert!(matches!(
            parse_create_response(comment_shell_sel.as_bytes(), "uuid:c1"),
            Err(WinRmError::Xml(_))
        ));
        let comment_shell_elem = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\">\
            <s:Header><a:RelatesTo>uuid:c2</a:RelatesTo><a:Action>{ACTION_CREATE_RESPONSE}</a:Action></s:Header><s:Body>\
            <rsp:Shell><rsp:ShellId>sh&#x32;</rsp:ShellId></rsp:Shell>\
            </s:Body></s:Envelope>"
        );
        assert!(matches!(
            parse_create_response(comment_shell_elem.as_bytes(), "uuid:c2"),
            Err(WinRmError::Xml(_))
        ));
        let comment_creation_xml = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\" xmlns:p=\"{PSRP_NS}\">\
            <s:Header><a:RelatesTo>uuid:c3</a:RelatesTo><a:Action>{ACTION_CREATE_RESPONSE}</a:Action></s:Header><s:Body>\
            <rsp:Shell><rsp:ShellId>sh3</rsp:ShellId><p:creationXml>A<!--x-->A==</p:creationXml></rsp:Shell>\
            </s:Body></s:Envelope>"
        );
        assert!(matches!(
            parse_create_response(comment_creation_xml.as_bytes(), "uuid:c3"),
            Err(WinRmError::Xml(_))
        ));
        let comment_cmd_id = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\">\
            <s:Header><a:RelatesTo>uuid:cmd1</a:RelatesTo><a:Action>{ACTION_COMMAND_RESPONSE}</a:Action></s:Header><s:Body>\
            <rsp:CommandResponse><rsp:CommandId>cmd<!--x-->1</rsp:CommandId></rsp:CommandResponse>\
            </s:Body></s:Envelope>"
        );
        assert!(matches!(
            parse_command_response(comment_cmd_id.as_bytes(), "uuid:cmd1"),
            Err(WinRmError::Xml(_))
        ));
        let comment_stream_b64 = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\">\
            <s:Header><a:RelatesTo>uuid:r6</a:RelatesTo><a:Action>{ACTION_RECEIVE_RESPONSE}</a:Action></s:Header><s:Body>\
            <rsp:ReceiveResponse><rsp:Stream Name=\"stdout\">A<!--x-->A==</rsp:Stream></rsp:ReceiveResponse>\
            </s:Body></s:Envelope>"
        );
        assert!(matches!(
            parse_receive_response(comment_stream_b64.as_bytes(), "uuid:r6"),
            Err(WinRmError::Xml(_))
        ));

        // SOAP 1.2 child ordering (Header MUST precede Body), WS-Addressing Action validation,
        // IdentifyResponse optional Action, admitted fault actions, and XML 1.0 S whitespace-only
        // trimming (rejecting non-XML Unicode whitespace like NBSP U+00A0).
        let body_before_header = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\">\
            <s:Body><rsp:SendResponse/></s:Body>\
            <s:Header><a:RelatesTo>uuid:ord1</a:RelatesTo><a:Action>{ACTION_SEND_RESPONSE}</a:Action></s:Header>\
            </s:Envelope>"
        );
        assert_eq!(
            parse_send_response(body_before_header.as_bytes(), "uuid:ord1"),
            Err(WinRmError::WsMan(
                "SOAP Envelope must contain exactly one Header followed by one Body"
            ))
        );

        let two_headers_no_body = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\">\
            <s:Header><a:RelatesTo>uuid:ord2</a:RelatesTo><a:Action>{ACTION_SEND_RESPONSE}</a:Action></s:Header>\
            <s:Header/></s:Envelope>"
        );
        assert_eq!(
            parse_send_response(two_headers_no_body.as_bytes(), "uuid:ord2"),
            Err(WinRmError::WsMan(
                "SOAP Envelope must contain exactly one Header followed by one Body"
            ))
        );

        let missing_action = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\">\
            <s:Header><a:RelatesTo>uuid:act1</a:RelatesTo></s:Header>\
            <s:Body><rsp:SendResponse/></s:Body></s:Envelope>"
        );
        assert_eq!(
            parse_send_response(missing_action.as_bytes(), "uuid:act1"),
            Err(WinRmError::WsMan(
                "SOAP response Action header missing or does not match expected operation"
            ))
        );

        let mismatched_action = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\">\
            <s:Header><a:RelatesTo>uuid:act2</a:RelatesTo><a:Action>{ACTION_DELETE_RESPONSE}</a:Action></s:Header>\
            <s:Body><rsp:SendResponse/></s:Body></s:Envelope>"
        );
        assert_eq!(
            parse_send_response(mismatched_action.as_bytes(), "uuid:act2"),
            Err(WinRmError::WsMan(
                "SOAP response Action header missing or does not match expected operation"
            ))
        );

        let dup_action = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\">\
            <s:Header><a:RelatesTo>uuid:act3</a:RelatesTo><a:Action>{ACTION_SEND_RESPONSE}</a:Action><a:Action>{ACTION_SEND_RESPONSE}</a:Action></s:Header>\
            <s:Body><rsp:SendResponse/></s:Body></s:Envelope>"
        );
        assert_eq!(
            parse_send_response(dup_action.as_bytes(), "uuid:act3"),
            Err(WinRmError::WsMan(
                "SOAP response contains duplicate Action headers"
            ))
        );

        let mixed_action = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\">\
            <s:Header><a:RelatesTo>uuid:act4</a:RelatesTo><a:Action>{ACTION_SEND_RESPONSE}<x/></a:Action></s:Header>\
            <s:Body><rsp:SendResponse/></s:Body></s:Envelope>"
        );
        assert!(matches!(
            parse_send_response(mixed_action.as_bytes(), "uuid:act4"),
            Err(WinRmError::Xml(_))
        ));

        // Fault with every admitted fault Action succeeds as SoapFault; missing or mismatched
        // Action on Fault fails closed as WsMan.
        for admitted_fault in ADMITTED_FAULT_ACTIONS {
            let fault_ok = format!(
                "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\">\
                <s:Header><a:RelatesTo>uuid:flt1</a:RelatesTo><a:Action>{admitted_fault}</a:Action></s:Header>\
                <s:Body><s:Fault><s:Code><s:Value>s:Receiver</s:Value></s:Code><s:Reason><s:Text>fail</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>"
            );
            assert!(matches!(
                parse_soap_fault(fault_ok.as_bytes(), "uuid:flt1"),
                Err(WinRmError::SoapFault { .. })
            ));
        }
        let fault_wrong_action = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\">\
            <s:Header><a:RelatesTo>uuid:flt2</a:RelatesTo><a:Action>{ACTION_SEND_RESPONSE}</a:Action></s:Header>\
            <s:Body><s:Fault><s:Code><s:Value>s:Receiver</s:Value></s:Code><s:Reason><s:Text>fail</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>"
        );
        assert_eq!(
            parse_soap_fault(fault_wrong_action.as_bytes(), "uuid:flt2"),
            Err(WinRmError::WsMan(
                "SOAP Fault response missing or invalid WS-Addressing Action header"
            ))
        );
        let fault_missing_action = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\">\
            <s:Header><a:RelatesTo>uuid:flt3</a:RelatesTo></s:Header>\
            <s:Body><s:Fault><s:Code><s:Value>s:Receiver</s:Value></s:Code><s:Reason><s:Text>fail</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>"
        );
        assert_eq!(
            parse_soap_fault(fault_missing_action.as_bytes(), "uuid:flt3"),
            Err(WinRmError::WsMan(
                "SOAP Fault response missing or invalid WS-Addressing Action header"
            ))
        );

        // IdentifyResponse accepts omitted Action or ACTION_IDENTIFY_RESPONSE, and rejects other Actions.
        let id_with_action = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\">\
            <s:Header><a:Action>{ACTION_IDENTIFY_RESPONSE}</a:Action></s:Header>\
            <s:Body><wsmid:IdentifyResponse xmlns:wsmid=\"{WSMAN_ID_NS}\">\
            <wsmid:ProtocolVersion>{WSMAN_NS}</wsmid:ProtocolVersion>\
            </wsmid:IdentifyResponse></s:Body></s:Envelope>"
        );
        assert_eq!(
            parse_identify_response(id_with_action.as_bytes())?.protocol_version,
            WSMAN_NS
        );
        let id_wrong_action = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\">\
            <s:Header><a:Action>{ACTION_DELETE_RESPONSE}</a:Action></s:Header>\
            <s:Body><wsmid:IdentifyResponse xmlns:wsmid=\"{WSMAN_ID_NS}\">\
            <wsmid:ProtocolVersion>{WSMAN_NS}</wsmid:ProtocolVersion>\
            </wsmid:IdentifyResponse></s:Body></s:Envelope>"
        );
        assert_eq!(
            parse_identify_response(id_wrong_action.as_bytes()),
            Err(WinRmError::WsMan(
                "SOAP IdentifyResponse Action header does not match expected URI"
            ))
        );

        // XML 1.0 S whitespace (space/tab/CR/LF) is trimmed; non-XML Unicode whitespace (NBSP U+00A0)
        // MUST NOT be silently stripped from RelatesTo, Action, or ShellId.
        assert_eq!(trim_xml_ws(" \t\r\nhello\n\r\t "), "hello");
        assert_eq!(
            trim_xml_ws("\u{00A0}hello\u{00A0}"),
            "\u{00A0}hello\u{00A0}"
        );
        let nbsp_relates = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\">\
            <s:Header><a:RelatesTo>\u{00A0}uuid:ws1</a:RelatesTo><a:Action>{ACTION_SEND_RESPONSE}</a:Action></s:Header>\
            <s:Body><rsp:SendResponse/></s:Body></s:Envelope>"
        );
        assert_eq!(
            parse_send_response(nbsp_relates.as_bytes(), "uuid:ws1"),
            Err(WinRmError::WsMan(
                "SOAP response RelatesTo does not match request MessageID"
            ))
        );
        let nbsp_action = format!(
            "<s:Envelope xmlns:s=\"{SOAP_ENV_NS}\" xmlns:a=\"{WSA_NS}\" xmlns:rsp=\"{RSP_NS}\">\
            <s:Header><a:RelatesTo>uuid:ws2</a:RelatesTo><a:Action>{ACTION_SEND_RESPONSE}\u{00A0}</a:Action></s:Header>\
            <s:Body><rsp:SendResponse/></s:Body></s:Envelope>"
        );
        assert_eq!(
            parse_send_response(nbsp_action.as_bytes(), "uuid:ws2"),
            Err(WinRmError::WsMan(
                "SOAP response Action header missing or does not match expected operation"
            ))
        );
        Ok(())
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(8)]
    fn kani_wsman_base64_roundtrip_and_canonical_decode() {
        let len: usize = kani::any();
        kani::assume(len <= 6);
        let input: [u8; 6] = kani::any();
        let mut enc_buf = [0u8; 8];
        let enc_len = encode_base64_into(&input[..len], &mut enc_buf);
        assert!(enc_len.is_some());
        kani::cover!(len == 0);
        kani::cover!(len == 6);
        if let Some(elen) = enc_len {
            let mut dec_buf = [0u8; 6];
            let dec_len = decode_base64_into(&enc_buf[..elen], &mut dec_buf);
            assert_eq!(dec_len, Ok(len));
            assert_eq!(&dec_buf[..len], &input[..len]);
        }
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn kani_wsman_base64_arbitrary_quad_no_panic_and_canonical() {
        let quad: [u8; 4] = kani::any();
        let mut dec_buf = [0u8; 3];
        let dec_res = decode_base64_into(&quad, &mut dec_buf);
        kani::cover!(dec_res.is_ok());
        kani::cover!(dec_res.is_err());
        if let Ok(dlen) = dec_res {
            let mut reenc = [0u8; 4];
            let rlen = encode_base64_into(&dec_buf[..dlen], &mut reenc);
            assert_eq!(rlen, Some(4));
            assert_eq!(reenc, quad);
        }
    }
}

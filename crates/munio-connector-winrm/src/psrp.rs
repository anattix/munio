//! Clean-room `[MS-PSRP]` (revision 21.0) binary fragment framing, bounded stateful reassembly,
//! 40-byte message headers, and RunspacePool / Pipeline state machines.

use crate::error::WinRmError;
use crate::xml::{XmlDocument, parse_document};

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

/// Maximum admitted payload bytes in a single PSRP fragment (`64 KiB`).
pub const MAX_PSRP_FRAGMENT_BYTES: usize = 64 * 1024;

/// Maximum admitted reassembled PSRP message size (`512 KiB`).
pub const MAX_PSRP_MESSAGE_BYTES: usize = 512 * 1024;

/// Maximum concurrent in-flight fragmented objects tracked by [`PsrpReassembler`].
pub const MAX_INFLIGHT_OBJECTS: usize = 16;

/// Maximum fragments admitted for a single PSRP object.
pub const MAX_FRAGMENTS_PER_OBJECT: u64 = 128;

/// Maximum cumulative buffered bytes across all in-flight objects in [`PsrpReassembler`].
pub const MAX_REASSEMBLER_BUFFER_BYTES: usize = 1024 * 1024;

/// Maximum completed object IDs remembered to prevent post-completion replay/injection.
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
    /// empty or exceeds [`MAX_PSRP_FRAGMENT_BYTES`], or `START` is set on `fragment_id > 0`.
    pub fn encode(&self) -> Result<Vec<u8>, WinRmError> {
        validate_fragment_header(
            self.object_id,
            self.fragment_id,
            self.flags,
            self.data.len(),
            MAX_PSRP_FRAGMENT_BYTES,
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
        let (frag, consumed) = decode_fragment_prefix(bytes, MAX_PSRP_FRAGMENT_BYTES)?;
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
/// [`MAX_FRAGMENTS_PER_OBJECT`], or contains an invalid fragment.
pub fn decode_fragment_stream(bytes: &[u8]) -> Result<Vec<PsrpFragment>, WinRmError> {
    if bytes.is_empty() {
        return Err(WinRmError::Psrp("empty psrp fragment stream"));
    }
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        if out.len() >= usize::try_from(MAX_FRAGMENTS_PER_OBJECT).unwrap_or(128) {
            return Err(WinRmError::Psrp(
                "psrp fragment stream exceeds fragment cap",
            ));
        }
        let (frag, consumed) = decode_fragment_prefix(&bytes[offset..], MAX_PSRP_FRAGMENT_BYTES)?;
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
#[derive(Debug, Clone)]
pub struct PsrpReassembler {
    max_inflight_objects: usize,
    max_fragments_per_object: u64,
    max_message_bytes: usize,
    max_total_buffer_bytes: usize,
    total_buffered_bytes: usize,
    inflight: Vec<(u64, InflightObject)>,
    completed_objects: Vec<u64>,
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
        Self {
            max_inflight_objects,
            max_fragments_per_object,
            max_message_bytes,
            max_total_buffer_bytes,
            total_buffered_bytes: 0,
            inflight: Vec::with_capacity(max_inflight_objects.min(4)),
            completed_objects: Vec::with_capacity(4),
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
            MAX_PSRP_FRAGMENT_BYTES,
        )?;
        if self.completed_objects.contains(&frag.object_id) {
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
        let next_total = self
            .total_buffered_bytes
            .checked_add(frag.data.len())
            .ok_or(WinRmError::Psrp("psrp reassembler buffer size overflow"))?;
        if next_total > self.max_total_buffer_bytes {
            return Err(WinRmError::Psrp(
                "psrp reassembler exceeded max_total_buffer_bytes",
            ));
        }

        if frag.is_end() {
            let (_, mut completed) = self.inflight.swap_remove(pos);
            self.total_buffered_bytes = self
                .total_buffered_bytes
                .saturating_sub(completed.buf.len());
            completed.buf.extend_from_slice(&frag.data);
            self.record_completed(frag.object_id)?;
            return Ok(Some(completed.buf));
        }

        let entry = &mut self.inflight[pos].1;
        entry.buf.extend_from_slice(&frag.data);
        entry.next_fragment_id += 1;
        self.total_buffered_bytes = next_total;
        Ok(None)
    }

    fn record_completed(&mut self, object_id: u64) -> Result<(), WinRmError> {
        if self.completed_objects.len() >= MAX_COMPLETED_OBJECT_HISTORY {
            return Err(WinRmError::Psrp(
                "psrp reassembler completed object history ceiling reached",
            ));
        }
        self.completed_objects.push(object_id);
        Ok(())
    }
}

/// Decoded `[MS-PSRP]` message with its 40-byte little-endian header and UTF-8 CLIXML payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsrpMessage {
    /// Destination (`1` = Client, `2` = Server).
    pub destination: u32,
    /// `[MS-PSRP]` message type identifier.
    pub message_type: u32,
    /// RunspacePool GUID (16 bytes).
    pub rpid: [u8; 16],
    /// Pipeline GUID (16 bytes; all-zero for RunspacePool-level messages).
    pub pid: [u8; 16],
    /// UTF-8 CLIXML payload text (without BOM).
    pub data_xml: String,
}

impl PsrpMessage {
    /// Encode this PSRP message into raw binary wire bytes (40-byte LE header + UTF-8 XML).
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Psrp`] if `destination` is invalid or total size exceeds
    /// [`MAX_PSRP_MESSAGE_BYTES`].
    pub fn encode(&self) -> Result<Vec<u8>, WinRmError> {
        if self.destination != PSRP_DESTINATION_CLIENT
            && self.destination != PSRP_DESTINATION_SERVER
        {
            return Err(WinRmError::Psrp("invalid psrp message destination"));
        }
        let total = PSRP_MESSAGE_HEADER_BYTES
            .checked_add(self.data_xml.len())
            .ok_or(WinRmError::Psrp("psrp message size overflow"))?;
        if total > MAX_PSRP_MESSAGE_BYTES {
            return Err(WinRmError::Psrp(
                "psrp message exceeds MAX_PSRP_MESSAGE_BYTES",
            ));
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&self.destination.to_le_bytes());
        out.extend_from_slice(&self.message_type.to_le_bytes());
        out.extend_from_slice(&self.rpid);
        out.extend_from_slice(&self.pid);
        out.extend_from_slice(self.data_xml.as_bytes());
        Ok(out)
    }

    /// Decode a reassembled PSRP message, stripping an optional UTF-8 BOM and validating that the
    /// payload parses as hardened DTD-free XML.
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
        if destination != PSRP_DESTINATION_CLIENT && destination != PSRP_DESTINATION_SERVER {
            return Err(WinRmError::Psrp("invalid psrp message destination"));
        }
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
        // Validate XML structure immediately so DTD/ENTITY/malformed CLIXML never enters FSMs.
        let _ = parse_document(data_xml.as_bytes())?;
        Ok(Self {
            destination,
            message_type,
            rpid,
            pid,
            data_xml,
        })
    }

    /// Parse this message's validated CLIXML payload into an [`XmlDocument`].
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Xml`] if parsing fails.
    pub fn parse_xml(&self) -> Result<XmlDocument, WinRmError> {
        parse_document(self.data_xml.as_bytes())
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunspacePoolFsm {
    rpid: [u8; 16],
    state: RunspacePoolState,
    peer_capability_seen: bool,
    peer_protocol_version: Option<(u16, u16)>,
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

    /// Process a server-to-client RunspacePool message (`pid` must be all-zero and `rpid` must
    /// match).
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Psrp`] if destination, `rpid`, `pid`, protocol version (`< 2.3`), or
    /// state transition is invalid.
    pub fn apply_server_message(&mut self, msg: &PsrpMessage) -> Result<(), WinRmError> {
        if msg.destination != PSRP_DESTINATION_CLIENT {
            return Err(WinRmError::Psrp(
                "expected client-bound psrp runspace pool message",
            ));
        }
        if msg.rpid != self.rpid {
            return Err(WinRmError::Psrp("psrp runspace pool rpid mismatch"));
        }
        if msg.pid != [0u8; 16] {
            return Err(WinRmError::Psrp(
                "runspace pool message must carry all-zero pid",
            ));
        }
        let doc = msg.parse_xml()?;
        match msg.message_type {
            PSRP_MSG_SESSION_CAPABILITY => {
                if self.state != RunspacePoolState::Opening {
                    return Err(WinRmError::Psrp(
                        "unexpected SESSION_CAPABILITY outside Opening state",
                    ));
                }
                let ver_str = extract_clixml_property(&doc, "protocolversion").ok_or(
                    WinRmError::Psrp("SESSION_CAPABILITY missing protocolversion"),
                )?;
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
            PSRP_MSG_RUNSPACEPOOL_STATE => {
                let raw_state = extract_clixml_property(&doc, "RunspaceState")
                    .ok_or(WinRmError::Psrp("RUNSPACEPOOL_STATE missing RunspaceState"))?;
                let code: u32 = raw_state
                    .trim()
                    .parse()
                    .map_err(|_| WinRmError::Psrp("invalid RunspaceState integer"))?;
                match code {
                    2 => {
                        // Opened
                        if self.state != RunspacePoolState::Opening || !self.peer_capability_seen {
                            return Err(WinRmError::Psrp(
                                "RUNSPACEPOOL_STATE Opened received before SESSION_CAPABILITY",
                            ));
                        }
                        self.state = RunspacePoolState::Opened;
                        Ok(())
                    }
                    3 => {
                        self.state = RunspacePoolState::Closed;
                        Ok(())
                    }
                    4 => {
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
    /// Pipeline dispatched to peer.
    Running,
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

/// Strict `[MS-PSRP]` Pipeline state machine bound to `(rpid, pid)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipelineFsm {
    rpid: [u8; 16],
    pid: [u8; 16],
    state: PipelineState,
    outputs: Vec<String>,
    error_records: Vec<String>,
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

    /// Collected output strings emitted by `PIPELINE_OUTPUT` messages.
    #[must_use]
    pub fn outputs(&self) -> &[String] {
        &self.outputs
    }

    /// Collected error strings emitted by `ERROR_RECORD` messages.
    #[must_use]
    pub fn error_records(&self) -> &[String] {
        &self.error_records
    }

    /// Apply a server-to-client pipeline message, enforcing strict `(rpid, pid)` binding.
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Psrp`] on destination, `(rpid, pid)` mismatch, unexpected message
    /// after terminal state, or malformed CLIXML state payload.
    pub fn apply_server_message(&mut self, msg: &PsrpMessage) -> Result<(), WinRmError> {
        if msg.destination != PSRP_DESTINATION_CLIENT {
            return Err(WinRmError::Psrp(
                "expected client-bound psrp pipeline message",
            ));
        }
        if msg.rpid != self.rpid || msg.pid != self.pid {
            return Err(WinRmError::Psrp("psrp pipeline (rpid, pid) mismatch"));
        }
        if self.state != PipelineState::Running {
            return Err(WinRmError::Psrp(
                "received psrp pipeline message outside Running state",
            ));
        }
        let doc = msg.parse_xml()?;
        match msg.message_type {
            PSRP_MSG_PIPELINE_OUTPUT => {
                if let Some(val) = extract_clixml_string(&doc) {
                    self.outputs.push(val.to_owned());
                } else {
                    return Err(WinRmError::Psrp("PIPELINE_OUTPUT missing string payload"));
                }
                Ok(())
            }
            PSRP_MSG_ERROR_RECORD => {
                let err_text = extract_clixml_property(&doc, "Message")
                    .or_else(|| extract_clixml_string(&doc))
                    .unwrap_or("remote psrp error record");
                self.error_records.push(err_text.to_owned());
                Ok(())
            }
            PSRP_MSG_PIPELINE_STATE => {
                let raw_state = extract_clixml_property(&doc, "PipelineState")
                    .ok_or(WinRmError::Psrp("PIPELINE_STATE missing PipelineState"))?;
                let code: u32 = raw_state
                    .trim()
                    .parse()
                    .map_err(|_| WinRmError::Psrp("invalid PipelineState integer"))?;
                match code {
                    1 => Ok(()), // Running
                    3 => {
                        self.state = PipelineState::Stopped;
                        Ok(())
                    }
                    4 => {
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
    let major: u16 = maj
        .parse()
        .map_err(|_| WinRmError::Psrp("invalid PSRP protocol major version"))?;
    let minor: u16 = min
        .parse()
        .map_err(|_| WinRmError::Psrp("invalid PSRP protocol minor version"))?;
    Ok((major, minor))
}

fn extract_clixml_property<'a>(doc: &'a XmlDocument, prop_name: &str) -> Option<&'a str> {
    find_clixml_property_in_element(&doc.root, prop_name)
}

fn find_clixml_property_in_element<'a>(
    elem: &'a crate::xml::XmlElement,
    prop_name: &str,
) -> Option<&'a str> {
    if elem.attr_by_local("N") == Some(prop_name) && !elem.text.is_empty() {
        return Some(elem.text.as_str());
    }
    for child in &elem.children {
        if let Some(found) = find_clixml_property_in_element(child, prop_name) {
            return Some(found);
        }
    }
    None
}

fn extract_clixml_string(doc: &XmlDocument) -> Option<&str> {
    if doc.root.local_name == "S" {
        return Some(doc.root.text.as_str());
    }
    for child in &doc.root.children {
        if child.local_name == "S" {
            return Some(child.text.as_str());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn psrp_message_and_runspace_pipeline_fsms_enforce_strict_transitions() {
        assert!(RunspacePoolFsm::new([0u8; 16]).is_err());
        let Some(mut pool) = RunspacePoolFsm::new(RPID).ok() else {
            return;
        };
        assert_eq!(pool.rpid(), RPID);
        assert_eq!(pool.state(), RunspacePoolState::BeforeOpen);
        assert!(pool.require_opened().is_err());
        assert!(pool.begin_open().is_ok());
        assert!(pool.begin_open().is_err());

        // Opened before SESSION_CAPABILITY must fail
        let opened_msg = PsrpMessage {
            destination: PSRP_DESTINATION_CLIENT,
            message_type: PSRP_MSG_RUNSPACEPOOL_STATE,
            rpid: RPID,
            pid: [0u8; 16],
            data_xml: String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
        };
        assert!(pool.apply_server_message(&opened_msg).is_err());

        // Encode/decode roundtrip with BOM stripping
        let cap_msg = PsrpMessage {
            destination: PSRP_DESTINATION_CLIENT,
            message_type: PSRP_MSG_SESSION_CAPABILITY,
            rpid: RPID,
            pid: [0u8; 16],
            data_xml: String::from(
                "<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>",
            ),
        };
        let encoded = cap_msg.encode().ok();
        assert!(encoded.is_some());
        if let Some(enc) = encoded {
            assert_eq!(PsrpMessage::decode(&enc), Ok(cap_msg.clone()));
            let mut with_bom = enc[..PSRP_MESSAGE_HEADER_BYTES].to_vec();
            with_bom.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
            with_bom.extend_from_slice(&enc[PSRP_MESSAGE_HEADER_BYTES..]);
            assert_eq!(PsrpMessage::decode(&with_bom), Ok(cap_msg.clone()));
        }

        // Wrong destination / rpid / non-zero pid rejected
        let mut wrong = cap_msg.clone();
        wrong.destination = PSRP_DESTINATION_SERVER;
        assert!(pool.apply_server_message(&wrong).is_err());
        wrong.destination = PSRP_DESTINATION_CLIENT;
        wrong.rpid = PID;
        assert!(pool.apply_server_message(&wrong).is_err());
        wrong.rpid = RPID;
        wrong.pid = PID;
        assert!(pool.apply_server_message(&wrong).is_err());

        assert!(pool.apply_server_message(&cap_msg).is_ok());
        assert_eq!(pool.peer_protocol_version(), Some((2, 3)));
        assert!(pool.apply_server_message(&opened_msg).is_ok());
        assert_eq!(pool.state(), RunspacePoolState::Opened);
        assert!(pool.require_opened().is_ok());

        // Pipeline FSM checks
        assert!(PipelineFsm::new([0u8; 16], PID).is_err());
        assert!(PipelineFsm::new(RPID, [0u8; 16]).is_err());
        let Some(mut pipe) = PipelineFsm::new(RPID, PID).ok() else {
            return;
        };
        assert!(!pipe.state().is_terminal());
        assert!(pipe.mark_running().is_ok());
        assert!(pipe.mark_running().is_err());

        let out_msg = PsrpMessage {
            destination: PSRP_DESTINATION_CLIENT,
            message_type: PSRP_MSG_PIPELINE_OUTPUT,
            rpid: RPID,
            pid: PID,
            data_xml: String::from("<S>{\"status\":\"applied\"}</S>"),
        };
        assert!(pipe.apply_server_message(&out_msg).is_ok());
        assert_eq!(pipe.outputs(), &[String::from("{\"status\":\"applied\"}")]);

        let err_msg = PsrpMessage {
            destination: PSRP_DESTINATION_CLIENT,
            message_type: PSRP_MSG_ERROR_RECORD,
            rpid: RPID,
            pid: PID,
            data_xml: String::from("<Obj><MS><S N=\"Message\">access denied</S></MS></Obj>"),
        };
        assert!(pipe.apply_server_message(&err_msg).is_ok());
        assert_eq!(pipe.error_records(), &[String::from("access denied")]);

        let running_state = PsrpMessage {
            destination: PSRP_DESTINATION_CLIENT,
            message_type: PSRP_MSG_PIPELINE_STATE,
            rpid: RPID,
            pid: PID,
            data_xml: String::from("<Obj><MS><I32 N=\"PipelineState\">1</I32></MS></Obj>"),
        };
        assert!(pipe.apply_server_message(&running_state).is_ok());

        let done_state = PsrpMessage {
            destination: PSRP_DESTINATION_CLIENT,
            message_type: PSRP_MSG_PIPELINE_STATE,
            rpid: RPID,
            pid: PID,
            data_xml: String::from("<Obj><MS><I32 N=\"PipelineState\">4</I32></MS></Obj>"),
        };
        assert!(pipe.apply_server_message(&done_state).is_ok());
        assert_eq!(pipe.state(), PipelineState::Completed);
        assert!(pipe.state().is_terminal());
        // Post-terminal message rejected
        assert!(pipe.apply_server_message(&out_msg).is_err());

        // Broken / Closing / Closed / unknown pool transitions
        let mut pool2 = RunspacePoolFsm::new(RPID).ok();
        if let Some(p2) = pool2.as_mut() {
            assert!(p2.begin_open().is_ok());
            let low_ver = PsrpMessage {
                destination: PSRP_DESTINATION_CLIENT,
                message_type: PSRP_MSG_SESSION_CAPABILITY,
                rpid: RPID,
                pid: [0u8; 16],
                data_xml: String::from(
                    "<Obj><MS><Version N=\"protocolversion\">2.2</Version></MS></Obj>",
                ),
            };
            assert!(p2.apply_server_message(&low_ver).is_err());
            assert_eq!(p2.state(), RunspacePoolState::Broken);
            // Unexpected SESSION_CAPABILITY outside Opening fails
            assert!(p2.apply_server_message(&cap_msg).is_err());
        }
        let closing_msg = PsrpMessage {
            destination: PSRP_DESTINATION_CLIENT,
            message_type: PSRP_MSG_RUNSPACEPOOL_STATE,
            rpid: RPID,
            pid: [0u8; 16],
            data_xml: String::from("<Obj><MS><I32 N=\"RunspaceState\">4</I32></MS></Obj>"),
        };
        assert!(pool.apply_server_message(&closing_msg).is_ok());
        assert_eq!(pool.state(), RunspacePoolState::Closing);
        let closed_msg = PsrpMessage {
            destination: PSRP_DESTINATION_CLIENT,
            message_type: PSRP_MSG_RUNSPACEPOOL_STATE,
            rpid: RPID,
            pid: [0u8; 16],
            data_xml: String::from("<Obj><MS><I32 N=\"RunspaceState\">3</I32></MS></Obj>"),
        };
        assert!(pool.apply_server_message(&closed_msg).is_ok());
        assert_eq!(pool.state(), RunspacePoolState::Closed);
        let broken_msg = PsrpMessage {
            destination: PSRP_DESTINATION_CLIENT,
            message_type: PSRP_MSG_RUNSPACEPOOL_STATE,
            rpid: RPID,
            pid: [0u8; 16],
            data_xml: String::from("<Obj><MS><I32 N=\"RunspaceState\">5</I32></MS></Obj>"),
        };
        assert!(pool.apply_server_message(&broken_msg).is_err());
        assert_eq!(pool.state(), RunspacePoolState::Broken);
        let bad_state_msg = PsrpMessage {
            destination: PSRP_DESTINATION_CLIENT,
            message_type: PSRP_MSG_RUNSPACEPOOL_STATE,
            rpid: RPID,
            pid: [0u8; 16],
            data_xml: String::from("<Obj><MS><I32 N=\"RunspaceState\">99</I32></MS></Obj>"),
        };
        assert!(pool.apply_server_message(&bad_state_msg).is_err());
        let bad_type_msg = PsrpMessage {
            destination: PSRP_DESTINATION_CLIENT,
            message_type: PSRP_MSG_PIPELINE_OUTPUT,
            rpid: RPID,
            pid: [0u8; 16],
            data_xml: String::from("<S>x</S>"),
        };
        assert!(pool.apply_server_message(&bad_type_msg).is_err());

        // Pipeline FSM additional states & mismatch rejections
        if let Ok(mut pipe2) = PipelineFsm::new(RPID, PID) {
            assert_eq!(pipe2.rpid, RPID);
            assert_eq!(pipe2.pid, PID);
            assert!(pipe2.apply_server_message(&out_msg).is_err()); // NotStarted
            assert!(pipe2.mark_running().is_ok());
            let mut wrong_pipe = out_msg.clone();
            wrong_pipe.destination = PSRP_DESTINATION_SERVER;
            assert!(pipe2.apply_server_message(&wrong_pipe).is_err());
            wrong_pipe.destination = PSRP_DESTINATION_CLIENT;
            wrong_pipe.rpid = PID;
            assert!(pipe2.apply_server_message(&wrong_pipe).is_err());
            wrong_pipe.rpid = RPID;
            wrong_pipe.pid = RPID;
            assert!(pipe2.apply_server_message(&wrong_pipe).is_err());
            wrong_pipe.pid = PID;
            wrong_pipe.message_type = PSRP_MSG_SESSION_CAPABILITY;
            assert!(pipe2.apply_server_message(&wrong_pipe).is_err());
            let missing_str_out = PsrpMessage {
                destination: PSRP_DESTINATION_CLIENT,
                message_type: PSRP_MSG_PIPELINE_OUTPUT,
                rpid: RPID,
                pid: PID,
                data_xml: String::from("<Obj><MS><I32 N=\"X\">1</I32></MS></Obj>"),
            };
            assert!(pipe2.apply_server_message(&missing_str_out).is_err());

            let stopped_msg = PsrpMessage {
                destination: PSRP_DESTINATION_CLIENT,
                message_type: PSRP_MSG_PIPELINE_STATE,
                rpid: RPID,
                pid: PID,
                data_xml: String::from("<Obj><MS><I32 N=\"PipelineState\">3</I32></MS></Obj>"),
            };
            assert!(pipe2.apply_server_message(&stopped_msg).is_ok());
            assert_eq!(pipe2.state(), PipelineState::Stopped);
            assert!(pipe2.state().is_terminal());
        }
        if let Ok(mut pipe3) = PipelineFsm::new(RPID, PID) {
            assert!(pipe3.mark_running().is_ok());
            let failed = PsrpMessage {
                destination: PSRP_DESTINATION_CLIENT,
                message_type: PSRP_MSG_PIPELINE_STATE,
                rpid: RPID,
                pid: PID,
                data_xml: String::from("<Obj><MS><I32 N=\"PipelineState\">5</I32></MS></Obj>"),
            };
            assert!(pipe3.apply_server_message(&failed).is_ok());
            assert_eq!(pipe3.state(), PipelineState::Failed);
            assert!(pipe3.state().is_terminal());
        }
        if let Ok(mut pipe4) = PipelineFsm::new(RPID, PID) {
            assert!(pipe4.mark_running().is_ok());
            let bad_code = PsrpMessage {
                destination: PSRP_DESTINATION_CLIENT,
                message_type: PSRP_MSG_PIPELINE_STATE,
                rpid: RPID,
                pid: PID,
                data_xml: String::from("<Obj><MS><I32 N=\"PipelineState\">99</I32></MS></Obj>"),
            };
            assert!(pipe4.apply_server_message(&bad_code).is_err());
        }
        pool.mark_closed();
        assert_eq!(pool.state(), RunspacePoolState::Closed);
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
        let exact_psrp = PsrpMessage {
            destination: PSRP_DESTINATION_CLIENT,
            message_type: PSRP_MSG_PIPELINE_OUTPUT,
            rpid: RPID,
            pid: PID,
            data_xml: exact_xml,
        };
        let encoded_exact = exact_psrp.encode()?;
        assert_eq!(encoded_exact.len(), MAX_PSRP_MESSAGE_BYTES);
        assert_eq!(PsrpMessage::decode(&encoded_exact)?, exact_psrp);

        let mut over_psrp = exact_psrp;
        over_psrp.data_xml.push(' ');
        assert!(over_psrp.encode().is_err());
        let mut over_raw = encoded_exact;
        over_raw.push(b' ');
        assert!(PsrpMessage::decode(&over_raw).is_err());

        // find_clixml_property_in_element ignores non-matching non-empty elements AND empty matching elements.
        let clixml = parse_document(
            b"<Obj><MS><S N=\"Other\">noise</S><S N=\"Target\"/><I32 N=\"Target\">42</I32></MS></Obj>",
        )?;
        assert_eq!(extract_clixml_property(&clixml, "Target"), Some("42"));
        Ok(())
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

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
}

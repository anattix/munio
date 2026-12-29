//! Bounded RFC 4251 / RFC 4253 SSH binary wire primitives, `SSH-2.0` identification banner
//! validation, and `SSH_MSG_KEXINIT` first-match algorithm negotiation enforcing the RFC 10042
//! hybrid post-quantum KEX floor.

use munio_execution::{SSH_PQ_KEX_LATTICE_ONLY, SSH_PQ_KEX_PREFERRED};

use crate::error::SshError;

/// RFC 4253 §7.1 `SSH_MSG_KEXINIT` message type byte.
pub const SSH_MSG_KEXINIT: u8 = 20;

/// RFC 4253 §4.2 maximum identification string length excluding trailing `CRLF` (`253` bytes,
/// yielding `<= 255` bytes with `CRLF`).
pub const MAX_SSH_BANNER_BYTES: usize = 253;

/// Maximum length-prefixed SSH binary string accepted by [`SshWireReader`] (`64 KiB`).
pub const MAX_SSH_STRING_BYTES: usize = 64 * 1024;

/// Maximum entries permitted inside any single RFC 4251 `name-list`.
pub const MAX_SSH_NAMELIST_ENTRIES: usize = 64;

/// Maximum single algorithm name length inside an RFC 4251 `name-list` (`64` ASCII bytes per
/// RFC 4251 §6).
pub const MAX_SSH_ALGORITHM_NAME_BYTES: usize = 64;

/// Default client KEX offer under `hybrid-defense-in-depth`: strictly RFC 10042
/// `mlkem768x25519-sha256`. `sntrup761x25519-sha512` is never offered by default.
pub const DEFAULT_OFFERED_SSH_KEX: [&str; 1] = [SSH_PQ_KEX_PREFERRED];

/// Modern admitted SSH host-key and host-certificate public key algorithms.
pub const ADMITTED_SSH_HOST_KEY_ALGORITHMS: [&str; 6] = [
    "ssh-ed25519-cert-v01@openssh.com",
    "sk-ssh-ed25519-cert-v01@openssh.com",
    "ecdsa-sha2-nistp384-cert-v01@openssh.com",
    "ssh-ed25519",
    "sk-ssh-ed25519@openssh.com",
    "ecdsa-sha2-nistp384",
];

/// Modern admitted SSH AEAD ciphers (implicit integrity; separate MAC algorithm is ignored per
/// RFC 5647 and OpenSSH `chacha20-poly1305@openssh.com` specification).
pub const ADMITTED_SSH_AEAD_CIPHERS: [&str; 2] =
    ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"];

/// Modern admitted SSH non-AEAD ciphers (require an admitted Encrypt-then-MAC algorithm).
pub const ADMITTED_SSH_NON_AEAD_CIPHERS: [&str; 1] = ["aes256-ctr"];

/// All modern admitted SSH ciphers (AEAD + non-AEAD).
const ADMITTED_SSH_ALL_CIPHERS: [&str; 3] = [
    "chacha20-poly1305@openssh.com",
    "aes256-gcm@openssh.com",
    "aes256-ctr",
];

/// Modern admitted SSH Encrypt-then-MAC algorithms.
pub const ADMITTED_SSH_MAC_ALGORITHMS: [&str; 2] = [
    "hmac-sha2-512-etm@openssh.com",
    "hmac-sha2-256-etm@openssh.com",
];

/// Unconditionally prohibited cipher and MAC names (even under a legacy peer exception).
const PROHIBITED_ALGORITHMS: [&str; 6] = [
    "none",
    "arcfour",
    "arcfour128",
    "arcfour256",
    "3des-cbc",
    "hmac-md5",
];

/// Bounded RFC 4251 binary wire reader.
#[derive(Debug, Clone)]
pub struct SshWireReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> SshWireReader<'a> {
    /// Construct a wire reader positioned at offset `0`.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    /// Current byte offset consumed so far.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// Number of unread bytes remaining.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    /// Read one raw byte.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Wire`] if input is exhausted.
    pub fn read_u8(&mut self) -> Result<u8, SshError> {
        let Some(&b) = self.bytes.get(self.pos) else {
            return Err(SshError::Wire("unexpected EOF reading ssh byte"));
        };
        self.pos += 1;
        Ok(b)
    }

    /// Read one RFC 4251 boolean (`0` = `false`, non-zero = `true`).
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Wire`] if input is exhausted.
    pub fn read_bool(&mut self) -> Result<bool, SshError> {
        Ok(self.read_u8()? != 0)
    }

    /// Read a fixed-size byte slice of exact length `len`.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Wire`] if fewer than `len` bytes remain.
    pub fn read_exact(&mut self, len: usize) -> Result<&'a [u8], SshError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(SshError::Wire("ssh wire length overflow"))?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(SshError::Wire("unexpected EOF reading ssh fixed bytes"))?;
        self.pos = end;
        Ok(slice)
    }

    /// Read an RFC 4251 big-endian `uint32`.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Wire`] if fewer than 4 bytes remain.
    pub fn read_u32(&mut self) -> Result<u32, SshError> {
        let raw = self.read_exact(4)?;
        Ok(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
    }

    /// Read an RFC 4251 big-endian `uint64`.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Wire`] if fewer than 8 bytes remain.
    pub fn read_u64(&mut self) -> Result<u64, SshError> {
        let raw = self.read_exact(8)?;
        Ok(u64::from_be_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]))
    }

    /// Read an RFC 4251 length-prefixed `string` / byte slice bounded by `max_len`.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Wire`] on truncation or when the declared length exceeds `max_len`.
    pub fn read_bytes_bounded(&mut self, max_len: usize) -> Result<&'a [u8], SshError> {
        let declared = self.read_u32()? as usize;
        if declared > max_len {
            return Err(SshError::Wire("ssh length-prefixed string exceeds bound"));
        }
        self.read_exact(declared)
    }

    /// Read an RFC 4251 length-prefixed UTF-8 string bounded by `max_len`.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Wire`] on truncation, oversize, or invalid UTF-8.
    pub fn read_utf8_bounded(&mut self, max_len: usize) -> Result<&'a str, SshError> {
        let raw = self.read_bytes_bounded(max_len)?;
        std::str::from_utf8(raw).map_err(|_| SshError::Wire("ssh string is not valid UTF-8"))
    }

    /// Read and validate an RFC 4251 `name-list` (`comma`-separated non-empty printable ASCII
    /// algorithm names bounded by [`MAX_SSH_NAMELIST_ENTRIES`]).
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Wire`] if any name is empty, non-ASCII, contains whitespace/control
    /// bytes, exceeds [`MAX_SSH_ALGORITHM_NAME_BYTES`], or if the list exceeds
    /// [`MAX_SSH_NAMELIST_ENTRIES`] entries.
    pub fn read_name_list(&mut self) -> Result<Vec<String>, SshError> {
        let max_bytes = MAX_SSH_NAMELIST_ENTRIES * (MAX_SSH_ALGORITHM_NAME_BYTES + 1);
        let raw = self.read_utf8_bounded(max_bytes)?;
        if raw.is_empty() {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        for item in raw.split(',') {
            validate_algorithm_name(item)?;
            if names.len() == MAX_SSH_NAMELIST_ENTRIES {
                return Err(SshError::Wire("ssh name-list exceeds entry ceiling"));
            }
            names.push(item.to_owned());
        }
        Ok(names)
    }

    /// Assert that zero trailing bytes remain in the buffer.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Wire`] if unread trailing bytes exist.
    pub fn finish(self) -> Result<(), SshError> {
        if self.pos != self.bytes.len() {
            return Err(SshError::Wire("unexpected trailing bytes in ssh payload"));
        }
        Ok(())
    }
}

/// Bounded RFC 4251 binary wire writer.
#[derive(Debug, Clone, Default)]
pub struct SshWireWriter {
    buf: Vec<u8>,
}

impl SshWireWriter {
    /// Construct an empty wire writer.
    #[must_use]
    pub const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Append one raw byte.
    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    /// Append one RFC 4251 boolean (`0` or `1`).
    pub fn write_bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    /// Append raw unframed bytes.
    pub fn write_raw(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Append an RFC 4251 big-endian `uint32`.
    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    /// Append an RFC 4251 big-endian `uint64`.
    pub fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    /// Append an RFC 4251 length-prefixed byte slice bounded by [`MAX_SSH_STRING_BYTES`].
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Wire`] if `bytes.len() > MAX_SSH_STRING_BYTES`.
    pub fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), SshError> {
        if bytes.len() > MAX_SSH_STRING_BYTES {
            return Err(SshError::Wire("ssh length-prefixed string exceeds ceiling"));
        }
        let len = u32::try_from(bytes.len())
            .map_err(|_| SshError::Wire("ssh length exceeds u32 range"))?;
        self.write_u32(len);
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// Append an RFC 4251 `name-list`.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Wire`] if the list exceeds [`MAX_SSH_NAMELIST_ENTRIES`] or contains
    /// an invalid algorithm name.
    pub fn write_name_list<S: AsRef<str>>(&mut self, names: &[S]) -> Result<(), SshError> {
        if names.len() > MAX_SSH_NAMELIST_ENTRIES {
            return Err(SshError::Wire("ssh name-list exceeds entry ceiling"));
        }
        let mut joined = String::new();
        for (idx, item) in names.iter().enumerate() {
            let s = item.as_ref();
            validate_algorithm_name(s)?;
            if idx > 0 {
                joined.push(',');
            }
            joined.push_str(s);
        }
        self.write_bytes(joined.as_bytes())
    }

    /// Consume the writer and return the encoded bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

/// Validate a single RFC 4251 §6 SSH algorithm name.
///
/// # Errors
///
/// Returns [`SshError::Wire`] if empty, longer than [`MAX_SSH_ALGORITHM_NAME_BYTES`], or
/// containing commas, whitespace, or non-printable ASCII bytes.
pub fn validate_algorithm_name(name: &str) -> Result<(), SshError> {
    if name.is_empty() || name.len() > MAX_SSH_ALGORITHM_NAME_BYTES {
        return Err(SshError::Wire(
            "ssh algorithm name must be 1..=64 printable ASCII bytes",
        ));
    }
    if !name
        .bytes()
        .all(|b| (0x21..=0x7E).contains(&b) && b != b',')
    {
        return Err(SshError::Wire(
            "ssh algorithm name contains invalid characters",
        ));
    }
    Ok(())
}

/// Validated RFC 4253 §4.2 `SSH-2.0` identification banner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshBanner {
    raw: String,
    software_version: String,
}

impl SshBanner {
    /// Parse and validate an `SSH-2.0-<software>[ <comments>]` identification line (with or
    /// without a single trailing `\r\n` or `\n`).
    ///
    /// Rejects `SSH-1.*`, empty software versions, control bytes, embedded CR/LF, and lines
    /// exceeding [`MAX_SSH_BANNER_BYTES`] bytes before CRLF.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Wire`] on malformed or non-SSH-2.0 banners.
    pub fn parse(line: &str) -> Result<Self, SshError> {
        let trimmed = line
            .strip_suffix("\r\n")
            .or_else(|| line.strip_suffix('\n'))
            .unwrap_or(line);
        if trimmed.len() > MAX_SSH_BANNER_BYTES {
            return Err(SshError::Wire(
                "ssh identification banner exceeds 253-byte RFC 4253 ceiling",
            ));
        }
        if !trimmed.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
            return Err(SshError::Wire(
                "ssh identification banner contains non-printable ASCII or control bytes",
            ));
        }
        let Some(rest) = trimmed.strip_prefix("SSH-2.0-") else {
            return Err(SshError::Wire(
                "ssh peer banner must negotiate protocol version SSH-2.0",
            ));
        };
        let software = rest.split(' ').next().unwrap_or("");
        if software.is_empty() {
            return Err(SshError::Wire(
                "ssh identification banner has empty software version",
            ));
        }
        Ok(Self {
            raw: trimmed.to_owned(),
            software_version: software.to_owned(),
        })
    }

    /// Canonical banner line without trailing `CRLF`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Software version token (portion between `SSH-2.0-` and first space).
    #[must_use]
    pub fn software_version(&self) -> &str {
        &self.software_version
    }

    /// Extract `(major, minor)` when the peer software version identifies OpenSSH (including
    /// `OpenSSH_for_Windows_<major>.<minor>` and `OpenSSH_<major>.<minor>`).
    #[must_use]
    pub fn parse_openssh_version(&self) -> Option<(u16, u16)> {
        let rest = self
            .software_version
            .strip_prefix("OpenSSH_for_Windows_")
            .or_else(|| self.software_version.strip_prefix("OpenSSH_"))?;
        let (maj_str, tail) = rest.split_once('.')?;
        let min_digits: String = tail.chars().take_while(|c| c.is_ascii_digit()).collect();
        let major: u16 = maj_str.parse().ok()?;
        let minor: u16 = min_digits.parse().ok()?;
        Some((major, minor))
    }
}

/// Parsed RFC 4253 §7.1 `SSH_MSG_KEXINIT` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshKexInit {
    /// 16-byte random cookie.
    pub cookie: [u8; 16],
    /// Offered key exchange algorithms.
    pub kex_algorithms: Vec<String>,
    /// Offered server host key algorithms.
    pub server_host_key_algorithms: Vec<String>,
    /// Offered client-to-server ciphers.
    pub encryption_c2s: Vec<String>,
    /// Offered server-to-client ciphers.
    pub encryption_s2c: Vec<String>,
    /// Offered client-to-server MAC algorithms.
    pub mac_c2s: Vec<String>,
    /// Offered server-to-client MAC algorithms.
    pub mac_s2c: Vec<String>,
    /// Offered client-to-server compression algorithms.
    pub compression_c2s: Vec<String>,
    /// Offered server-to-client compression algorithms.
    pub compression_s2c: Vec<String>,
    /// Offered client-to-server language tags.
    pub languages_c2s: Vec<String>,
    /// Offered server-to-client language tags.
    pub languages_s2c: Vec<String>,
    /// RFC 4253 `first_kex_packet_follows` flag.
    pub first_kex_packet_follows: bool,
}

impl SshKexInit {
    /// Encode this `SSH_MSG_KEXINIT` payload (starting with message byte `20`).
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Wire`] if any name-list is invalid or exceeds bounds.
    pub fn encode(&self) -> Result<Vec<u8>, SshError> {
        let mut w = SshWireWriter::new();
        w.write_u8(SSH_MSG_KEXINIT);
        w.write_raw(&self.cookie);
        w.write_name_list(&self.kex_algorithms)?;
        w.write_name_list(&self.server_host_key_algorithms)?;
        w.write_name_list(&self.encryption_c2s)?;
        w.write_name_list(&self.encryption_s2c)?;
        w.write_name_list(&self.mac_c2s)?;
        w.write_name_list(&self.mac_s2c)?;
        w.write_name_list(&self.compression_c2s)?;
        w.write_name_list(&self.compression_s2c)?;
        w.write_name_list(&self.languages_c2s)?;
        w.write_name_list(&self.languages_s2c)?;
        w.write_bool(self.first_kex_packet_follows);
        w.write_u32(0);
        Ok(w.into_bytes())
    }

    /// Decode and strictly validate an `SSH_MSG_KEXINIT` payload (requiring reserved `uint32 == 0`
    /// and zero trailing bytes).
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Wire`] on wrong message type, non-zero reserved field, invalid
    /// name-list, truncation, or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, SshError> {
        let mut r = SshWireReader::new(bytes);
        let msg_type = r.read_u8()?;
        if msg_type != SSH_MSG_KEXINIT {
            return Err(SshError::Wire("expected SSH_MSG_KEXINIT message byte 20"));
        }
        let cookie_slice = r.read_exact(16)?;
        let mut cookie = [0u8; 16];
        cookie.copy_from_slice(cookie_slice);
        let kex_algorithms = r.read_name_list()?;
        let server_host_key_algorithms = r.read_name_list()?;
        let encryption_c2s = r.read_name_list()?;
        let encryption_s2c = r.read_name_list()?;
        let mac_c2s = r.read_name_list()?;
        let mac_s2c = r.read_name_list()?;
        let compression_c2s = r.read_name_list()?;
        let compression_s2c = r.read_name_list()?;
        let languages_c2s = r.read_name_list()?;
        let languages_s2c = r.read_name_list()?;
        let first_kex_packet_follows = r.read_bool()?;
        let reserved = r.read_u32()?;
        if reserved != 0 {
            return Err(SshError::Wire(
                "SSH_MSG_KEXINIT reserved uint32 must be zero",
            ));
        }
        r.finish()?;
        Ok(Self {
            cookie,
            kex_algorithms,
            server_host_key_algorithms,
            encryption_c2s,
            encryption_s2c,
            mac_c2s,
            mac_s2c,
            compression_c2s,
            compression_s2c,
            languages_c2s,
            languages_s2c,
            first_kex_packet_follows,
        })
    }
}

/// Deterministic result of RFC 4253 §7.1 `SSH_MSG_KEXINIT` negotiation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiatedAlgorithms {
    /// Selected key-exchange algorithm (`observed_ssh_kex`).
    pub kex: String,
    /// `true` iff `kex == "sntrup761x25519-sha512"` (explicitly tagged lattice-only PQ).
    pub lattice_only_pq: bool,
    /// Selected server host key algorithm.
    pub server_host_key: String,
    /// Selected client-to-server cipher.
    pub encryption_c2s: String,
    /// Selected server-to-client cipher.
    pub encryption_s2c: String,
    /// Selected client-to-server MAC (`None` for AEAD ciphers).
    pub mac_c2s: Option<String>,
    /// Selected server-to-client MAC (`None` for AEAD ciphers).
    pub mac_s2c: Option<String>,
    /// Selected client-to-server compression (strictly `"none"`).
    pub compression_c2s: String,
    /// Selected server-to-client compression (strictly `"none"`).
    pub compression_s2c: String,
    /// Non-KEX legacy algorithms selected under an explicit legacy peer allowlist.
    pub legacy_algorithms_used: Vec<String>,
}

#[expect(
    clippy::needless_range_loop,
    reason = "Explicit integer range avoids slice::Iter pointer-pair loop unwinding during formal verification and avoids mutable index increment operators"
)]
fn slice_contains_str(list: &[&str], needle: &str) -> bool {
    for i in 0..list.len() {
        if list[i] == needle {
            return true;
        }
    }
    false
}

/// Returns `true` if `cipher` is an admitted AEAD cipher whose integrity tag replaces separate
/// MAC negotiation.
#[must_use]
pub fn is_aead_cipher(cipher: &str) -> bool {
    slice_contains_str(&ADMITTED_SSH_AEAD_CIPHERS, cipher)
}

#[expect(
    clippy::needless_range_loop,
    reason = "Explicit integer range avoids slice::Iter pointer-pair loop unwinding during formal verification and avoids mutable index increment operators"
)]
fn first_common_str<'a>(client: &'a [&'a str], server: &[&str]) -> Option<&'a str> {
    for i in 0..client.len() {
        if slice_contains_str(server, client[i]) {
            return Some(client[i]);
        }
    }
    None
}

fn check_non_kex_algorithm(
    alg: &str,
    modern_admitted: &[&str],
    legacy_allowlist: &[&str],
    refusal_msg: &'static str,
) -> Result<bool, SshError> {
    if slice_contains_str(&PROHIBITED_ALGORITHMS, alg) {
        return Err(SshError::LegacyMechanismRefused(refusal_msg));
    }
    if slice_contains_str(modern_admitted, alg) {
        return Ok(false);
    }
    if slice_contains_str(legacy_allowlist, alg) {
        return Ok(true);
    }
    Err(SshError::LegacyMechanismRefused(refusal_msg))
}

struct NegotiatedRefs<'a> {
    kex: &'a str,
    host_key: &'a str,
    enc_c2s: &'a str,
    enc_s2c: &'a str,
    mac_c2s: Option<&'a str>,
    mac_s2c: Option<&'a str>,
    comp_c2s: &'a str,
    comp_s2c: &'a str,
    legacy_flags: [Option<&'a str>; 5],
}

struct KexInitSlices<'a> {
    kex: &'a [&'a str],
    host_key: &'a [&'a str],
    enc_c2s: &'a [&'a str],
    enc_s2c: &'a [&'a str],
    mac_c2s: &'a [&'a str],
    mac_s2c: &'a [&'a str],
    comp_c2s: &'a [&'a str],
    comp_s2c: &'a [&'a str],
}

fn negotiate_kexinit_slices<'a>(
    client: &KexInitSlices<'a>,
    server: &KexInitSlices<'_>,
    admitted_kex: &[&str],
    legacy_non_kex_allowlist: &[&str],
) -> Result<NegotiatedRefs<'a>, SshError> {
    let Some(kex) = first_common_str(client.kex, server.kex) else {
        return Err(SshError::TransportFloorRefused(
            "peer does not offer any admitted SSH key-exchange algorithm",
        ));
    };
    if !slice_contains_str(admitted_kex, kex) {
        return Err(SshError::TransportFloorRefused(
            "negotiated SSH key-exchange algorithm does not meet transport floor",
        ));
    }

    let Some(host_key) = first_common_str(client.host_key, server.host_key) else {
        return Err(SshError::LegacyMechanismRefused(
            "no mutually admitted SSH server host-key algorithm",
        ));
    };
    let hk_legacy = check_non_kex_algorithm(
        host_key,
        &ADMITTED_SSH_HOST_KEY_ALGORITHMS,
        legacy_non_kex_allowlist,
        "negotiated SSH host-key algorithm is not admitted",
    )?;

    let Some(enc_c2s) = first_common_str(client.enc_c2s, server.enc_c2s) else {
        return Err(SshError::LegacyMechanismRefused(
            "no mutually admitted SSH client-to-server cipher",
        ));
    };
    let c2s_legacy = check_non_kex_algorithm(
        enc_c2s,
        &ADMITTED_SSH_ALL_CIPHERS,
        legacy_non_kex_allowlist,
        "negotiated SSH client-to-server cipher is not admitted",
    )?;

    let Some(enc_s2c) = first_common_str(client.enc_s2c, server.enc_s2c) else {
        return Err(SshError::LegacyMechanismRefused(
            "no mutually admitted SSH server-to-client cipher",
        ));
    };
    let s2c_legacy = check_non_kex_algorithm(
        enc_s2c,
        &ADMITTED_SSH_ALL_CIPHERS,
        legacy_non_kex_allowlist,
        "negotiated SSH server-to-client cipher is not admitted",
    )?;

    let (mac_c2s, mac_c2s_legacy) = if is_aead_cipher(enc_c2s) {
        (None, false)
    } else {
        let Some(mac) = first_common_str(client.mac_c2s, server.mac_c2s) else {
            return Err(SshError::LegacyMechanismRefused(
                "no mutually admitted SSH client-to-server MAC",
            ));
        };
        let is_leg = check_non_kex_algorithm(
            mac,
            &ADMITTED_SSH_MAC_ALGORITHMS,
            legacy_non_kex_allowlist,
            "negotiated SSH client-to-server MAC is not admitted",
        )?;
        (Some(mac), is_leg)
    };

    let (mac_s2c, mac_s2c_legacy) = if is_aead_cipher(enc_s2c) {
        (None, false)
    } else {
        let Some(mac) = first_common_str(client.mac_s2c, server.mac_s2c) else {
            return Err(SshError::LegacyMechanismRefused(
                "no mutually admitted SSH server-to-client MAC",
            ));
        };
        let is_leg = check_non_kex_algorithm(
            mac,
            &ADMITTED_SSH_MAC_ALGORITHMS,
            legacy_non_kex_allowlist,
            "negotiated SSH server-to-client MAC is not admitted",
        )?;
        (Some(mac), is_leg)
    };

    let Some(comp_c2s) = first_common_str(client.comp_c2s, server.comp_c2s) else {
        return Err(SshError::Wire(
            "no mutually supported SSH client-to-server compression",
        ));
    };
    let Some(comp_s2c) = first_common_str(client.comp_s2c, server.comp_s2c) else {
        return Err(SshError::Wire(
            "no mutually supported SSH server-to-client compression",
        ));
    };
    if comp_c2s != "none" || comp_s2c != "none" {
        return Err(SshError::Wire(
            "SSH compression must negotiate `none` in both directions",
        ));
    }

    Ok(NegotiatedRefs {
        kex,
        host_key,
        enc_c2s,
        enc_s2c,
        mac_c2s,
        mac_s2c,
        comp_c2s,
        comp_s2c,
        legacy_flags: [
            hk_legacy.then_some(host_key),
            c2s_legacy.then_some(enc_c2s),
            s2c_legacy.then_some(enc_s2c),
            if mac_c2s_legacy { mac_c2s } else { None },
            if mac_s2c_legacy { mac_s2c } else { None },
        ],
    })
}

/// Perform RFC 4253 §7.1 first-match algorithm negotiation between `client` and `server`,
/// enforcing:
/// - Selected KEX MUST belong to `admitted_kex` (never weakened by `legacy_non_kex_allowlist`).
/// - Selected host-key, cipher, and MAC algorithms MUST be modern admitted algorithms OR
///   explicitly listed in `legacy_non_kex_allowlist` (and never unconditionally prohibited such
///   as `"none"` cipher or `"hmac-md5"`).
/// - Compression MUST negotiate `"none"` in both directions to avoid compression side-channels.
///
/// # Errors
///
/// Returns [`SshError::TransportFloorRefused`] if no admitted KEX matches, or
/// [`SshError::LegacyMechanismRefused`] / [`SshError::Wire`] if host-key, cipher, MAC, or
/// compression negotiation fails policy.
pub fn negotiate_kexinit(
    client: &SshKexInit,
    server: &SshKexInit,
    admitted_kex: &[&str],
    legacy_non_kex_allowlist: &[String],
) -> Result<NegotiatedAlgorithms, SshError> {
    let ck: Vec<&str> = client.kex_algorithms.iter().map(String::as_str).collect();
    let sk: Vec<&str> = server.kex_algorithms.iter().map(String::as_str).collect();
    let chk: Vec<&str> = client
        .server_host_key_algorithms
        .iter()
        .map(String::as_str)
        .collect();
    let shk: Vec<&str> = server
        .server_host_key_algorithms
        .iter()
        .map(String::as_str)
        .collect();
    let cec: Vec<&str> = client.encryption_c2s.iter().map(String::as_str).collect();
    let sec: Vec<&str> = server.encryption_c2s.iter().map(String::as_str).collect();
    let ces: Vec<&str> = client.encryption_s2c.iter().map(String::as_str).collect();
    let ses: Vec<&str> = server.encryption_s2c.iter().map(String::as_str).collect();
    let cmc: Vec<&str> = client.mac_c2s.iter().map(String::as_str).collect();
    let smc: Vec<&str> = server.mac_c2s.iter().map(String::as_str).collect();
    let cms: Vec<&str> = client.mac_s2c.iter().map(String::as_str).collect();
    let sms: Vec<&str> = server.mac_s2c.iter().map(String::as_str).collect();
    let ccc: Vec<&str> = client.compression_c2s.iter().map(String::as_str).collect();
    let scc: Vec<&str> = server.compression_c2s.iter().map(String::as_str).collect();
    let ccs: Vec<&str> = client.compression_s2c.iter().map(String::as_str).collect();
    let scs: Vec<&str> = server.compression_s2c.iter().map(String::as_str).collect();
    let leg: Vec<&str> = legacy_non_kex_allowlist
        .iter()
        .map(String::as_str)
        .collect();

    let client_slices = KexInitSlices {
        kex: &ck,
        host_key: &chk,
        enc_c2s: &cec,
        enc_s2c: &ces,
        mac_c2s: &cmc,
        mac_s2c: &cms,
        comp_c2s: &ccc,
        comp_s2c: &ccs,
    };
    let server_slices = KexInitSlices {
        kex: &sk,
        host_key: &shk,
        enc_c2s: &sec,
        enc_s2c: &ses,
        mac_c2s: &smc,
        mac_s2c: &sms,
        comp_c2s: &scc,
        comp_s2c: &scs,
    };
    let refs = negotiate_kexinit_slices(&client_slices, &server_slices, admitted_kex, &leg)?;

    let mut legacy_algorithms_used = Vec::new();
    for alg in refs.legacy_flags.into_iter().flatten() {
        if !legacy_algorithms_used.iter().any(|seen| seen == alg) {
            legacy_algorithms_used.push(alg.to_owned());
        }
    }

    Ok(NegotiatedAlgorithms {
        kex: refs.kex.to_owned(),
        lattice_only_pq: refs.kex == SSH_PQ_KEX_LATTICE_ONLY,
        server_host_key: refs.host_key.to_owned(),
        encryption_c2s: refs.enc_c2s.to_owned(),
        encryption_s2c: refs.enc_s2c.to_owned(),
        mac_c2s: refs.mac_c2s.map(str::to_owned),
        mac_s2c: refs.mac_s2c.map(str::to_owned),
        compression_c2s: refs.comp_c2s.to_owned(),
        compression_s2c: refs.comp_s2c.to_owned(),
        legacy_algorithms_used,
    })
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(8)]
    fn kani_ssh_wire_u32_and_namelist_roundtrip_no_panic() {
        let val: u32 = kani::any();
        let flag: bool = kani::any();
        let mut w = SshWireWriter::new();
        w.write_u32(val);
        w.write_bool(flag);
        let bytes = w.into_bytes();
        let mut r = SshWireReader::new(&bytes);
        let dec_val = r.read_u32();
        let dec_flag = r.read_bool();
        assert!(dec_val == Ok(val));
        assert!(dec_flag == Ok(flag));
        assert!(r.finish().is_ok());

        let b0: u8 = kani::any();
        let b1: u8 = kani::any();
        let raw = [b0, b1];
        if let Ok(s) = std::str::from_utf8(&raw) {
            let valid = validate_algorithm_name(s).is_ok();
            let expected = (0x21..=0x7E).contains(&b0)
                && b0 != b','
                && (0x21..=0x7E).contains(&b1)
                && b1 != b',';
            assert!(valid == expected);
            kani::cover!(valid, "ssh algorithm name reaches acceptance");
            kani::cover!(!valid, "ssh algorithm name reaches rejection");
        }
    }

    #[kani::proof]
    #[kani::unwind(30)]
    fn kani_ssh_kexinit_negotiation_never_selects_unadmitted_kex_or_none_cipher() {
        let kex_idx: u8 = kani::any();
        kani::assume(kex_idx < 3);
        let cipher_idx: u8 = kani::any();
        kani::assume(cipher_idx < 3);

        let check = |server_kex: &'static str, cipher: &'static str, expect_ok: bool| {
            let client_kex = [SSH_PQ_KEX_PREFERRED, "curve25519-sha256"];
            let server_kex_list = [server_kex];
            let hk = ["ssh-ed25519"];
            let c2s = [cipher];
            let s2c = ["aes256-gcm@openssh.com"];
            let empty: [&str; 0] = [];
            let comp = ["none"];
            let client_slices = KexInitSlices {
                kex: &client_kex,
                host_key: &hk,
                enc_c2s: &c2s,
                enc_s2c: &s2c,
                mac_c2s: &empty,
                mac_s2c: &empty,
                comp_c2s: &comp,
                comp_s2c: &comp,
            };
            let server_slices = KexInitSlices {
                kex: &server_kex_list,
                host_key: &hk,
                enc_c2s: &c2s,
                enc_s2c: &s2c,
                mac_c2s: &empty,
                mac_s2c: &empty,
                comp_c2s: &comp,
                comp_s2c: &comp,
            };
            let res = negotiate_kexinit_slices(
                &client_slices,
                &server_slices,
                &[SSH_PQ_KEX_PREFERRED],
                &["curve25519-sha256", "none", "arcfour"],
            );
            assert!(res.is_ok() == expect_ok);
            res.is_ok()
        };

        let accepted = match (kex_idx, cipher_idx) {
            (0, 0) => check(SSH_PQ_KEX_PREFERRED, "aes256-gcm@openssh.com", true),
            (0, 1) => check(SSH_PQ_KEX_PREFERRED, "none", false),
            (0, _) => check(SSH_PQ_KEX_PREFERRED, "arcfour", false),
            (1, 0) => check("curve25519-sha256", "aes256-gcm@openssh.com", false),
            (1, 1) => check("curve25519-sha256", "none", false),
            (1, _) => check("curve25519-sha256", "arcfour", false),
            (_, 0) => check(SSH_PQ_KEX_LATTICE_ONLY, "aes256-gcm@openssh.com", false),
            (_, 1) => check(SSH_PQ_KEX_LATTICE_ONLY, "none", false),
            (_, _) => check(SSH_PQ_KEX_LATTICE_ONLY, "arcfour", false),
        };
        kani::cover!(accepted, "pq kex with aead cipher reaches acceptance");
        kani::cover!(
            !accepted,
            "unadmitted kex or forbidden cipher reaches rejection"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_kexinit() -> SshKexInit {
        SshKexInit {
            cookie: [0xAB; 16],
            kex_algorithms: vec![SSH_PQ_KEX_PREFERRED.to_owned()],
            server_host_key_algorithms: vec!["ssh-ed25519".to_owned()],
            encryption_c2s: vec!["chacha20-poly1305@openssh.com".to_owned()],
            encryption_s2c: vec!["aes256-gcm@openssh.com".to_owned()],
            mac_c2s: vec!["hmac-sha2-512-etm@openssh.com".to_owned()],
            mac_s2c: vec!["hmac-sha2-256-etm@openssh.com".to_owned()],
            compression_c2s: vec!["none".to_owned()],
            compression_s2c: vec!["none".to_owned()],
            languages_c2s: Vec::new(),
            languages_s2c: Vec::new(),
            first_kex_packet_follows: false,
        }
    }

    #[test]
    fn wire_reader_writer_roundtrip_and_bounds() {
        let mut w = SshWireWriter::new();
        w.write_u8(7);
        w.write_bool(true);
        w.write_bool(false);
        w.write_u32(0x0102_0304);
        w.write_u64(0x0102_0304_0506_0708);
        assert!(w.write_bytes(b"hello").is_ok());
        assert!(w.write_name_list(&["a", "b-c@d"]).is_ok());
        assert!(w.write_name_list::<&str>(&[]).is_ok());

        let bytes = w.into_bytes();
        let mut r = SshWireReader::new(&bytes);
        assert_eq!(r.position(), 0);
        assert_eq!(r.remaining(), bytes.len());
        assert_eq!(r.read_u8(), Ok(7));
        assert_eq!(r.read_bool(), Ok(true));
        assert_eq!(r.read_bool(), Ok(false));
        assert_eq!(r.read_u32(), Ok(0x0102_0304));
        assert_eq!(r.read_u64(), Ok(0x0102_0304_0506_0708));
        assert_eq!(r.read_bytes_bounded(5), Ok(&b"hello"[..]));
        assert_eq!(
            r.read_name_list(),
            Ok(vec!["a".to_owned(), "b-c@d".to_owned()])
        );
        assert_eq!(r.read_name_list(), Ok(Vec::new()));
        assert_eq!(r.remaining(), 0);
        assert_eq!(r.finish(), Ok(()));

        // Oversize and malformed checks.
        let mut w_over = SshWireWriter::new();
        assert!(
            w_over
                .write_bytes(&vec![0u8; MAX_SSH_STRING_BYTES + 1])
                .is_err()
        );
        assert!(w_over.write_bytes(&vec![0u8; MAX_SSH_STRING_BYTES]).is_ok());

        let mut w_many = SshWireWriter::new();
        let max_list: Vec<&str> = (0..MAX_SSH_NAMELIST_ENTRIES).map(|_| "a").collect();
        assert!(w_many.write_name_list(&max_list).is_ok());
        let too_many: Vec<&str> = (0..=MAX_SSH_NAMELIST_ENTRIES).map(|_| "a").collect();
        assert!(w_many.write_name_list(&too_many).is_err());

        // Trailing bytes rejected.
        let r_trail = SshWireReader::new(&[1u8]);
        assert!(r_trail.finish().is_err());

        // Truncated reads rejected.
        let mut r_empty = SshWireReader::new(&[]);
        assert!(r_empty.read_u8().is_err());
        assert!(r_empty.read_u32().is_err());
        assert!(r_empty.read_u64().is_err());

        // Non-UTF8 rejected.
        let mut w_bad = SshWireWriter::new();
        assert!(w_bad.write_bytes(&[0xFF, 0xFE]).is_ok());
        let bad_bytes = w_bad.into_bytes();
        let mut r_bad = SshWireReader::new(&bad_bytes);
        assert!(r_bad.read_utf8_bounded(16).is_err());

        // Exceeding reader bound rejected.
        let mut r_bound = SshWireReader::new(&bad_bytes);
        assert!(r_bound.read_bytes_bounded(1).is_err());

        // Name-list exceeding MAX_SSH_NAMELIST_ENTRIES on decode rejected.
        let raw_many = (0..=MAX_SSH_NAMELIST_ENTRIES)
            .map(|_| "a")
            .collect::<Vec<_>>()
            .join(",");
        let mut w_raw = SshWireWriter::new();
        assert!(w_raw.write_bytes(raw_many.as_bytes()).is_ok());
        let raw_bytes = w_raw.into_bytes();
        let mut r_raw = SshWireReader::new(&raw_bytes);
        assert!(r_raw.read_name_list().is_err());
    }

    #[test]
    fn algorithm_name_validation_boundaries() {
        assert!(validate_algorithm_name("").is_err());
        assert!(validate_algorithm_name("a,b").is_err());
        assert!(validate_algorithm_name("a b").is_err());
        assert!(validate_algorithm_name("\x1f").is_err());
        assert!(validate_algorithm_name("\x7f").is_err());
        assert!(validate_algorithm_name(&"a".repeat(MAX_SSH_ALGORITHM_NAME_BYTES)).is_ok());
        assert!(validate_algorithm_name(&"a".repeat(MAX_SSH_ALGORITHM_NAME_BYTES + 1)).is_err());
        assert!(validate_algorithm_name("!~").is_ok());
    }

    #[test]
    fn banner_validation_and_openssh_version_parsing() {
        let b = SshBanner::parse("SSH-2.0-OpenSSH_for_Windows_9.5\r\n");
        assert!(b.is_ok());
        if let Ok(banner) = b {
            assert_eq!(banner.as_str(), "SSH-2.0-OpenSSH_for_Windows_9.5");
            assert_eq!(banner.software_version(), "OpenSSH_for_Windows_9.5");
            assert_eq!(banner.parse_openssh_version(), Some((9, 5)));
        }

        let b_linux = SshBanner::parse("SSH-2.0-OpenSSH_10.0p1 Debian-1\n");
        assert!(b_linux.is_ok());
        if let Ok(banner) = b_linux {
            assert_eq!(banner.software_version(), "OpenSSH_10.0p1");
            assert_eq!(banner.parse_openssh_version(), Some((10, 0)));
        }

        let b_non_openssh = SshBanner::parse("SSH-2.0-dropbear_2025.87");
        assert!(b_non_openssh.is_ok());
        if let Ok(banner) = b_non_openssh {
            assert_eq!(banner.parse_openssh_version(), None);
        }

        assert!(SshBanner::parse("SSH-1.99-OpenSSH_8.0").is_err());
        assert!(SshBanner::parse("SSH-2.0-").is_err());
        assert!(SshBanner::parse("SSH-2.0- OpenSSH").is_err());
        assert!(SshBanner::parse("SSH-2.0-OpenSSH\x00").is_err());
        assert!(SshBanner::parse("SSH-2.0-OpenSSH\x7f").is_err());

        let exact = format!("SSH-2.0-{}", "x".repeat(MAX_SSH_BANNER_BYTES - 8));
        assert_eq!(exact.len(), MAX_SSH_BANNER_BYTES);
        assert!(SshBanner::parse(&exact).is_ok());
        let too_long = format!("{exact}y");
        assert!(SshBanner::parse(&too_long).is_err());

        let bad_ver = SshBanner::parse("SSH-2.0-OpenSSH_7.x");
        assert!(bad_ver.is_ok());
        if let Ok(banner) = bad_ver {
            assert_eq!(banner.parse_openssh_version(), None);
        }
        let bad_ver2 = SshBanner::parse("SSH-2.0-OpenSSH_.9");
        assert!(bad_ver2.is_ok());
        if let Ok(banner) = bad_ver2 {
            assert_eq!(banner.parse_openssh_version(), None);
        }
    }

    #[test]
    fn kexinit_encode_decode_and_negotiation_paths() {
        let client = sample_kexinit();
        let encoded = client.encode();
        assert!(encoded.is_ok());
        if let Ok(bytes) = encoded {
            let decoded = SshKexInit::decode(&bytes);
            assert_eq!(decoded, Ok(client.clone()));

            // Wrong message type.
            let mut wrong_msg = bytes.clone();
            wrong_msg[0] = 21;
            assert!(SshKexInit::decode(&wrong_msg).is_err());

            // Non-zero reserved uint32.
            let mut bad_res = bytes.clone();
            let last = bad_res.len() - 1;
            bad_res[last] = 1;
            assert!(SshKexInit::decode(&bad_res).is_err());

            // Trailing byte.
            let mut trail = bytes;
            trail.push(0);
            assert!(SshKexInit::decode(&trail).is_err());
        }

        // AEAD success path.
        let negotiated = negotiate_kexinit(&client, &client, &[SSH_PQ_KEX_PREFERRED], &[]);
        assert!(negotiated.is_ok());
        if let Ok(n) = negotiated {
            assert_eq!(n.kex, SSH_PQ_KEX_PREFERRED);
            assert!(!n.lattice_only_pq);
            assert!(n.mac_c2s.is_none());
            assert!(n.mac_s2c.is_none());
            assert!(n.legacy_algorithms_used.is_empty());
        }

        // Non-AEAD cipher requires admitted MAC.
        let mut non_aead = client.clone();
        non_aead.encryption_c2s = vec!["aes256-ctr".to_owned()];
        non_aead.encryption_s2c = vec!["aes256-ctr".to_owned()];
        let neg_non_aead = negotiate_kexinit(&non_aead, &non_aead, &[SSH_PQ_KEX_PREFERRED], &[]);
        assert!(neg_non_aead.is_ok());
        if let Ok(n) = neg_non_aead {
            assert_eq!(n.mac_c2s.as_deref(), Some("hmac-sha2-512-etm@openssh.com"));
            assert_eq!(n.mac_s2c.as_deref(), Some("hmac-sha2-256-etm@openssh.com"));
        }

        // sntrup is tagged lattice_only_pq when explicitly admitted.
        let mut sntrup = client.clone();
        sntrup.kex_algorithms = vec![SSH_PQ_KEX_LATTICE_ONLY.to_owned()];
        let neg_sntrup = negotiate_kexinit(&sntrup, &sntrup, &[SSH_PQ_KEX_LATTICE_ONLY], &[]);
        assert!(neg_sntrup.is_ok());
        if let Ok(n) = neg_sntrup {
            assert!(n.lattice_only_pq);
        }

        // Legacy non-KEX allowlist permits named legacy cipher/MAC/host-key (deduplicated)
        // while still rejecting classical KEX and prohibited algorithms.
        let mut legacy = client.clone();
        legacy.server_host_key_algorithms = vec!["rsa-sha2-512".to_owned()];
        legacy.encryption_c2s = vec!["aes128-ctr".to_owned()];
        legacy.encryption_s2c = vec!["aes128-ctr".to_owned()];
        legacy.mac_c2s = vec!["hmac-sha2-256".to_owned()];
        legacy.mac_s2c = vec!["hmac-sha2-256".to_owned()];
        assert!(negotiate_kexinit(&legacy, &legacy, &[SSH_PQ_KEX_PREFERRED], &[]).is_err());
        let allow = vec![
            "rsa-sha2-512".to_owned(),
            "aes128-ctr".to_owned(),
            "hmac-sha2-256".to_owned(),
        ];
        let neg_legacy = negotiate_kexinit(&legacy, &legacy, &[SSH_PQ_KEX_PREFERRED], &allow);
        assert!(neg_legacy.is_ok());
        if let Ok(n) = neg_legacy {
            assert_eq!(
                n.legacy_algorithms_used,
                vec![
                    "rsa-sha2-512".to_owned(),
                    "aes128-ctr".to_owned(),
                    "hmac-sha2-256".to_owned()
                ]
            );
        }

        // Prohibited `none` cipher rejected even if in legacy allowlist.
        let mut none_c = client.clone();
        none_c.encryption_c2s = vec!["none".to_owned()];
        assert!(
            negotiate_kexinit(
                &none_c,
                &none_c,
                &[SSH_PQ_KEX_PREFERRED],
                &["none".to_owned()]
            )
            .is_err()
        );

        // Compression != none rejected.
        let mut zlib = client.clone();
        zlib.compression_c2s = vec!["zlib@openssh.com".to_owned()];
        assert!(negotiate_kexinit(&zlib, &zlib, &[SSH_PQ_KEX_PREFERRED], &[]).is_err());

        // Missing common algorithms rejected across all lists.
        let mut no_kex = client.clone();
        no_kex.kex_algorithms = vec!["curve25519-sha256".to_owned()];
        assert!(matches!(
            negotiate_kexinit(&client, &no_kex, &[SSH_PQ_KEX_PREFERRED], &[]),
            Err(SshError::TransportFloorRefused(_))
        ));
        assert!(matches!(
            negotiate_kexinit(&no_kex, &no_kex, &[SSH_PQ_KEX_PREFERRED], &[]),
            Err(SshError::TransportFloorRefused(_))
        ));

        let mut no_hk = client.clone();
        no_hk.server_host_key_algorithms = vec!["other".to_owned()];
        assert!(negotiate_kexinit(&client, &no_hk, &[SSH_PQ_KEX_PREFERRED], &[]).is_err());

        let mut no_c2s = client.clone();
        no_c2s.encryption_c2s = vec!["other".to_owned()];
        assert!(negotiate_kexinit(&client, &no_c2s, &[SSH_PQ_KEX_PREFERRED], &[]).is_err());

        let mut no_s2c = client.clone();
        no_s2c.encryption_s2c = vec!["other".to_owned()];
        assert!(negotiate_kexinit(&client, &no_s2c, &[SSH_PQ_KEX_PREFERRED], &[]).is_err());

        let mut no_mac_c2s = non_aead.clone();
        no_mac_c2s.mac_c2s = vec!["other".to_owned()];
        assert!(negotiate_kexinit(&non_aead, &no_mac_c2s, &[SSH_PQ_KEX_PREFERRED], &[]).is_err());

        let mut no_mac_s2c = non_aead.clone();
        no_mac_s2c.mac_s2c = vec!["other".to_owned()];
        assert!(negotiate_kexinit(&non_aead, &no_mac_s2c, &[SSH_PQ_KEX_PREFERRED], &[]).is_err());

        let mut no_comp_c2s = client.clone();
        no_comp_c2s.compression_c2s = vec!["other".to_owned()];
        assert!(negotiate_kexinit(&client, &no_comp_c2s, &[SSH_PQ_KEX_PREFERRED], &[]).is_err());

        let mut no_comp_s2c = client.clone();
        no_comp_s2c.compression_s2c = vec!["other".to_owned()];
        assert!(negotiate_kexinit(&client, &no_comp_s2c, &[SSH_PQ_KEX_PREFERRED], &[]).is_err());

        // Exact constant and maximum valid name-list byte ceiling check.
        assert_eq!(MAX_SSH_STRING_BYTES, 65_536);
        let max_entries: Vec<String> = (0..MAX_SSH_NAMELIST_ENTRIES)
            .map(|_| "a".repeat(MAX_SSH_ALGORITHM_NAME_BYTES))
            .collect();
        let mut w = SshWireWriter::new();
        assert_eq!(w.write_name_list(&max_entries), Ok(()));
        let raw = w.into_bytes();
        let mut r = SshWireReader::new(&raw);
        assert_eq!(r.read_name_list(), Ok(max_entries));
    }
}

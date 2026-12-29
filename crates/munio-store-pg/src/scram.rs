//! Pure-Rust RFC 5802 / RFC 7677 `SCRAM-SHA-256` and `SCRAM-SHA-256-PLUS` authentication client
//! for PostgreSQL v3.0 SASL exchanges.
//!
//! Uses zero C FFI (`#![forbid(unsafe_code)]`), `munio_crypto::digest::try_sha256`, and OS CSPRNG
//! nonces via `getrandom::fill`. Sensitive key and password buffers are scrubbed on drop and
//! after key derivation, and `ServerSignature` verification runs in constant time.

use core::fmt;

use munio_crypto::digest::try_sha256;

use crate::error::PgStoreError;

/// Canonical PostgreSQL SASL mechanism name for `SCRAM-SHA-256`.
pub const SASL_SCRAM_SHA_256: &str = "SCRAM-SHA-256";

/// Canonical PostgreSQL SASL mechanism name for channel-bound `SCRAM-SHA-256-PLUS`.
pub const SASL_SCRAM_SHA_256_PLUS: &str = "SCRAM-SHA-256-PLUS";

/// Minimum accepted PBKDF2 iteration count (RFC 7677 / PostgreSQL default minimum).
pub const SCRAM_MIN_ITERATIONS: u32 = 4_096;

/// Maximum accepted PBKDF2 iteration count to prevent server-driven CPU exhaustion.
pub const SCRAM_MAX_ITERATIONS: u32 = 1_000_000;

/// Raw CSPRNG byte length for generated client nonces (`192` bits -> `32` base64 chars).
pub const SCRAM_CLIENT_NONCE_BYTES: usize = 24;

/// Minimum extra nonce characters the server must append to the client nonce.
pub const SCRAM_MIN_SERVER_NONCE_SUFFIX_LEN: usize = 8;

/// Minimum decoded salt length in bytes.
pub const SCRAM_MIN_SALT_BYTES: usize = 8;

#[cfg(test)]
thread_local! {
    static TEST_SCRUB_STATS: core::cell::Cell<(usize, usize)> = const { core::cell::Cell::new((0, 0)) };
}

/// Scrub a mutable byte slice in place with an optimization barrier.
fn scrub_bytes(buf: &mut [u8]) {
    #[cfg(test)]
    TEST_SCRUB_STATS.with(|stats| {
        let (calls, bytes) = stats.get();
        stats.set((calls + 1, bytes + buf.len()));
    });
    buf.fill(0);
    core::hint::black_box(buf);
}

/// Constant-time comparison of two 32-byte digests.
#[must_use]
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (lhs, rhs) in a.iter().zip(b.iter()) {
        diff |= lhs ^ rhs;
    }
    core::hint::black_box(diff) == 0
}

/// Opaque password buffer that scrubs itself on drop and never exposes secret bytes in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct ScramSecret {
    bytes: Vec<u8>,
}

impl ScramSecret {
    /// Construct a new password secret from UTF-8 text.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::AuthenticationFailed`] if `password` is empty or contains NUL.
    pub fn new(password: &str) -> Result<Self, PgStoreError> {
        if password.is_empty() || password.as_bytes().contains(&0) {
            return Err(PgStoreError::AuthenticationFailed(
                "SCRAM password must be non-empty and contain no NUL bytes".to_owned(),
            ));
        }
        Ok(Self {
            bytes: password.as_bytes().to_vec(),
        })
    }

    fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn scrub(&mut self) {
        scrub_bytes(&mut self.bytes);
        self.bytes.clear();
    }
}

impl fmt::Debug for ScramSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ScramSecret([REDACTED])")
    }
}

impl Drop for ScramSecret {
    fn drop(&mut self) {
        self.scrub();
    }
}

/// Channel-binding mode for PostgreSQL SCRAM authentication.
#[derive(Clone, PartialEq, Eq)]
pub enum ScramChannelBinding {
    /// No channel binding (`n,,`, uses `SCRAM-SHA-256`). Appropriate for peer-authenticated or
    /// local Unix domain sockets, or verified TLS sessions without `tls-server-end-point` data.
    None,
    /// RFC 5929 `tls-server-end-point` certificate hash (`p=tls-server-end-point,,`, requires
    /// `SCRAM-SHA-256-PLUS` and fails closed on downgrade).
    TlsServerEndPoint(Vec<u8>),
}

impl fmt::Debug for ScramChannelBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("ScramChannelBinding::None"),
            Self::TlsServerEndPoint(b) => f
                .debug_tuple("ScramChannelBinding::TlsServerEndPoint")
                .field(&b.len())
                .finish(),
        }
    }
}

impl ScramChannelBinding {
    /// GS2 header string prepended to the client-first message and `c=` channel-binding input.
    #[must_use]
    pub const fn gs2_header(&self) -> &'static str {
        match self {
            Self::None => "n,,",
            Self::TlsServerEndPoint(_) => "p=tls-server-end-point,,",
        }
    }

    /// Select the exact required SASL mechanism from the server's advertised list, refusing
    /// downgrade from `SCRAM-SHA-256-PLUS` when channel binding data is configured.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::AuthenticationFailed`] if the required mechanism is not offered.
    pub fn select_mechanism(
        &self,
        server_mechanisms: &[String],
    ) -> Result<&'static str, PgStoreError> {
        match self {
            Self::TlsServerEndPoint(cb) => {
                if cb.is_empty() {
                    return Err(PgStoreError::AuthenticationFailed(
                        "tls-server-end-point channel-binding data must be non-empty".to_owned(),
                    ));
                }
                if server_mechanisms
                    .iter()
                    .any(|m| m == SASL_SCRAM_SHA_256_PLUS)
                {
                    Ok(SASL_SCRAM_SHA_256_PLUS)
                } else {
                    Err(PgStoreError::AuthenticationFailed(
                        "server did not advertise SCRAM-SHA-256-PLUS for channel-bound TLS"
                            .to_owned(),
                    ))
                }
            }
            Self::None => {
                if server_mechanisms.iter().any(|m| m == SASL_SCRAM_SHA_256) {
                    Ok(SASL_SCRAM_SHA_256)
                } else {
                    Err(PgStoreError::AuthenticationFailed(
                        "server did not advertise SCRAM-SHA-256".to_owned(),
                    ))
                }
            }
        }
    }

    fn channel_binding_bytes(&self) -> &[u8] {
        match self {
            Self::None => &[],
            Self::TlsServerEndPoint(data) => data.as_slice(),
        }
    }
}

fn encode_base64_chunk(chunk: &[u8]) -> [u8; 4] {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let b0 = usize::from(chunk[0]);
    let b1 = chunk.get(1).copied().map_or(0, usize::from);
    let b2 = chunk.get(2).copied().map_or(0, usize::from);
    [
        TABLE[b0 >> 2],
        TABLE[((b0 & 0x03) << 4) + (b1 >> 4)],
        if chunk.len() > 1 {
            TABLE[((b1 & 0x0f) << 2) + (b2 >> 6)]
        } else {
            b'='
        },
        if chunk.len() > 2 {
            TABLE[b2 & 0x3f]
        } else {
            b'='
        },
    ]
}

/// Encode bytes with standard RFC 4648 base64 (`+`, `/`, `=` padding).
#[must_use]
pub fn encode_base64(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        for byte in encode_base64_chunk(chunk) {
            out.push(char::from(byte));
        }
    }
    out
}

const fn decode_base64_char(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

const fn decode_base64_quad(
    chunk: &[u8; 4],
    is_last: bool,
) -> Result<([u8; 3], usize), &'static str> {
    let Some(v0) = decode_base64_char(chunk[0]) else {
        return Err("invalid base64 character");
    };
    let Some(v1) = decode_base64_char(chunk[1]) else {
        return Err("invalid base64 character");
    };
    match (chunk[2], chunk[3]) {
        (b'=', b'=') => {
            if !is_last || (v1 & 0x0f) != 0 {
                return Err("non-canonical base64 padding");
            }
            Ok(([(v0 << 2) + (v1 >> 4), 0, 0], 1))
        }
        (b'=', _) => Err("malformed base64 padding"),
        (c2, b'=') => {
            let Some(v2) = decode_base64_char(c2) else {
                return Err("invalid base64 character");
            };
            if !is_last || (v2 & 0x03) != 0 {
                return Err("non-canonical base64 padding");
            }
            Ok(([(v0 << 2) + (v1 >> 4), (v1 << 4) + (v2 >> 2), 0], 2))
        }
        (c2, c3) => {
            let (Some(v2), Some(v3)) = (decode_base64_char(c2), decode_base64_char(c3)) else {
                return Err("invalid base64 character");
            };
            Ok((
                [(v0 << 2) + (v1 >> 4), (v1 << 4) + (v2 >> 2), (v2 << 6) + v3],
                3,
            ))
        }
    }
}

/// Strictly decode standard RFC 4648 base64, rejecting non-canonical padding bits, misplaced `=`,
/// whitespace, or lengths not divisible by 4.
///
/// # Errors
///
/// Returns [`PgStoreError::AuthenticationFailed`] on malformed or non-canonical base64 input.
pub fn decode_base64_strict(input: &str) -> Result<Vec<u8>, PgStoreError> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(PgStoreError::AuthenticationFailed(
            "invalid base64 length".to_owned(),
        ));
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let total_chunks = bytes.len() / 4;
    for (idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let is_last = idx + 1 == total_chunks;
        let (decoded, len) = decode_base64_quad(chunk, is_last)
            .map_err(|msg| PgStoreError::AuthenticationFailed(msg.to_owned()))?;
        out.extend_from_slice(&decoded[..len]);
    }
    Ok(out)
}

/// Pure-Rust HMAC-SHA-256 using `munio_crypto::digest::try_sha256`.
pub(crate) fn hmac_sha256(key: &[u8], message: &[u8]) -> Result<[u8; 32], PgStoreError> {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = try_sha256(key)?;
        key_block[..32].copy_from_slice(hashed.as_bytes());
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut inner_input = Vec::with_capacity(64 + message.len());
    for byte in key_block {
        inner_input.push(byte ^ 0x36);
    }
    inner_input.extend_from_slice(message);
    let inner_digest = try_sha256(&inner_input)?;
    scrub_bytes(&mut inner_input);

    let mut outer_input = [0u8; 96];
    for (idx, byte) in key_block.iter().enumerate() {
        outer_input[idx] = byte ^ 0x5c;
    }
    outer_input[64..96].copy_from_slice(inner_digest.as_bytes());
    scrub_bytes(&mut key_block);

    let outer_digest = try_sha256(&outer_input)?;
    scrub_bytes(&mut outer_input);
    Ok(*outer_digest.as_bytes())
}

/// Pure-Rust PBKDF2-HMAC-SHA-256 (`Hi(str, salt, i)` per RFC 5802 / RFC 7677).
pub(crate) fn pbkdf2_hmac_sha256(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
) -> Result<[u8; 32], PgStoreError> {
    if !is_scram_iteration_count_valid(iterations) {
        return Err(PgStoreError::AuthenticationFailed(format!(
            "SCRAM iteration count {iterations} outside allowed range {SCRAM_MIN_ITERATIONS}..={SCRAM_MAX_ITERATIONS}"
        )));
    }
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1_u32.to_be_bytes());
    let mut u_prev = hmac_sha256(password, &salt_block)?;
    scrub_bytes(&mut salt_block);

    let mut out = u_prev;
    for _ in 1..iterations {
        let u_next = hmac_sha256(password, &u_prev)?;
        for (acc, byte) in out.iter_mut().zip(u_next.iter()) {
            *acc ^= *byte;
        }
        u_prev = u_next;
    }
    scrub_bytes(&mut u_prev);
    Ok(out)
}

/// Return `true` iff `iterations` lies within [`SCRAM_MIN_ITERATIONS`]..=[`SCRAM_MAX_ITERATIONS`].
#[must_use]
pub const fn is_scram_iteration_count_valid(iterations: u32) -> bool {
    iterations >= SCRAM_MIN_ITERATIONS && iterations <= SCRAM_MAX_ITERATIONS
}

/// Return `true` iff `nonce` consists solely of printable ASCII characters excluding `,` (RFC 5802
/// `printable` grammar).
#[must_use]
pub fn is_valid_scram_nonce(nonce: &str) -> bool {
    !nonce.is_empty()
        && nonce
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b',')
}

/// Verify that `server_nonce` begins with `client_nonce`, adds at least
/// [`SCRAM_MIN_SERVER_NONCE_SUFFIX_LEN`] server-chosen characters, and satisfies RFC 5802 nonce
/// grammar.
#[must_use]
pub fn is_valid_server_nonce(client_nonce: &str, server_nonce: &str) -> bool {
    is_valid_scram_nonce(client_nonce)
        && is_valid_scram_nonce(server_nonce)
        && server_nonce.starts_with(client_nonce)
        && server_nonce.len().saturating_sub(client_nonce.len())
            >= SCRAM_MIN_SERVER_NONCE_SUFFIX_LEN
}

fn escape_scram_username(username: &str) -> String {
    let mut out = String::with_capacity(username.len());
    for ch in username.chars() {
        match ch {
            '=' => out.push_str("=3D"),
            ',' => out.push_str("=2C"),
            other => out.push(other),
        }
    }
    out
}

/// Stateful RFC 5802 / RFC 7677 `SCRAM-SHA-256(-PLUS)` client state machine.
pub struct ScramClient {
    username: String,
    password: ScramSecret,
    channel_binding: ScramChannelBinding,
    client_nonce: String,
    client_first_bare: String,
    expected_server_signature: Option<[u8; 32]>,
}

impl fmt::Debug for ScramClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScramClient")
            .field("username", &self.username)
            .field("channel_binding", &self.channel_binding)
            .field(
                "awaiting_server_final",
                &self.expected_server_signature.is_some(),
            )
            .finish_non_exhaustive()
    }
}

impl Drop for ScramClient {
    fn drop(&mut self) {
        self.password.scrub();
        if let Some(ref mut sig) = self.expected_server_signature {
            scrub_bytes(sig);
        }
    }
}

impl ScramClient {
    /// Create a new SCRAM client using a fresh CSPRNG client nonce from the OS entropy source.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::AuthenticationFailed`] if `username` or `password` is invalid or
    /// the OS CSPRNG fails.
    pub fn new(
        username: &str,
        password: ScramSecret,
        channel_binding: ScramChannelBinding,
    ) -> Result<Self, PgStoreError> {
        let mut nonce_raw = [0u8; SCRAM_CLIENT_NONCE_BYTES];
        getrandom::fill(&mut nonce_raw).map_err(|err| {
            PgStoreError::AuthenticationFailed(format!("OS CSPRNG getrandom failed: {err}"))
        })?;
        let client_nonce = encode_base64(&nonce_raw);
        scrub_bytes(&mut nonce_raw);
        Self::with_nonce(username, password, channel_binding, client_nonce)
    }

    /// Create a new SCRAM client with an explicit validated client nonce (used for RFC 7677
    /// deterministic known-answer vectors).
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::AuthenticationFailed`] if `username`, `client_nonce`, or
    /// `channel_binding` is invalid.
    pub fn with_nonce(
        username: &str,
        password: ScramSecret,
        channel_binding: ScramChannelBinding,
        client_nonce: String,
    ) -> Result<Self, PgStoreError> {
        if username.is_empty() || username.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f) {
            return Err(PgStoreError::AuthenticationFailed(
                "invalid SCRAM username".to_owned(),
            ));
        }
        if !is_valid_scram_nonce(&client_nonce) {
            return Err(PgStoreError::AuthenticationFailed(
                "invalid SCRAM client nonce".to_owned(),
            ));
        }
        if let ScramChannelBinding::TlsServerEndPoint(ref cb) = channel_binding
            && cb.is_empty()
        {
            return Err(PgStoreError::AuthenticationFailed(
                "tls-server-end-point channel-binding data must be non-empty".to_owned(),
            ));
        }
        let client_first_bare = format!("n={},r={client_nonce}", escape_scram_username(username));
        Ok(Self {
            username: username.to_owned(),
            password,
            channel_binding,
            client_nonce,
            client_first_bare,
            expected_server_signature: None,
        })
    }

    /// Produce the RFC 5802 `client-first-message` payload.
    #[must_use]
    pub fn client_first_message(&self) -> String {
        format!(
            "{}{}",
            self.channel_binding.gs2_header(),
            self.client_first_bare
        )
    }

    /// Process the server's `server-first-message`, derive `SaltedPassword`, compute and store
    /// `ServerSignature`, scrub the password bytes, and return `client-final-message`.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::AuthenticationFailed`] on malformed attributes, server nonce
    /// truncation/mismatch, invalid base64 salt, out-of-range iterations, or mandatory extension.
    pub fn process_server_first(&mut self, server_first: &str) -> Result<String, PgStoreError> {
        if self.expected_server_signature.is_some() {
            return Err(PgStoreError::AuthenticationFailed(
                "SCRAM server-first-message already processed".to_owned(),
            ));
        }
        let mut server_nonce: Option<&str> = None;
        let mut salt_b64: Option<&str> = None;
        let mut iter_raw: Option<&str> = None;

        for part in server_first.split(',') {
            let Some((attr, value)) = part.split_once('=') else {
                return Err(PgStoreError::AuthenticationFailed(
                    "malformed SCRAM server-first attribute".to_owned(),
                ));
            };
            if value.is_empty() {
                return Err(PgStoreError::AuthenticationFailed(
                    "empty SCRAM server-first attribute value".to_owned(),
                ));
            }
            match attr {
                "m" => {
                    return Err(PgStoreError::AuthenticationFailed(
                        "unsupported mandatory SCRAM extension".to_owned(),
                    ));
                }
                "r" => {
                    if server_nonce.replace(value).is_some() {
                        return Err(PgStoreError::AuthenticationFailed(
                            "duplicate SCRAM server nonce attribute".to_owned(),
                        ));
                    }
                }
                "s" => {
                    if salt_b64.replace(value).is_some() {
                        return Err(PgStoreError::AuthenticationFailed(
                            "duplicate SCRAM salt attribute".to_owned(),
                        ));
                    }
                }
                "i" => {
                    if iter_raw.replace(value).is_some() {
                        return Err(PgStoreError::AuthenticationFailed(
                            "duplicate SCRAM iteration count attribute".to_owned(),
                        ));
                    }
                }
                _ => {
                    return Err(PgStoreError::AuthenticationFailed(format!(
                        "unexpected SCRAM server-first attribute `{attr}`"
                    )));
                }
            }
        }

        let Some(server_nonce) = server_nonce else {
            return Err(PgStoreError::AuthenticationFailed(
                "missing SCRAM server nonce".to_owned(),
            ));
        };
        if !is_valid_server_nonce(&self.client_nonce, server_nonce) {
            return Err(PgStoreError::AuthenticationFailed(
                "invalid or mismatched SCRAM server nonce".to_owned(),
            ));
        }

        let Some(salt_b64) = salt_b64 else {
            return Err(PgStoreError::AuthenticationFailed(
                "missing SCRAM salt".to_owned(),
            ));
        };
        let mut salt = decode_base64_strict(salt_b64)?;
        if salt.len() < SCRAM_MIN_SALT_BYTES {
            scrub_bytes(&mut salt);
            return Err(PgStoreError::AuthenticationFailed(
                "SCRAM server salt shorter than minimum 8 bytes".to_owned(),
            ));
        }

        let Some(iter_raw) = iter_raw else {
            scrub_bytes(&mut salt);
            return Err(PgStoreError::AuthenticationFailed(
                "missing SCRAM iteration count".to_owned(),
            ));
        };
        let iterations = iter_raw.parse::<u32>().map_err(|_| {
            PgStoreError::AuthenticationFailed("invalid SCRAM iteration count".to_owned())
        })?;

        let mut salted_password = pbkdf2_hmac_sha256(self.password.as_bytes(), &salt, iterations)?;
        scrub_bytes(&mut salt);
        self.password.scrub();

        let mut client_key = hmac_sha256(&salted_password, b"Client Key")?;
        let mut stored_key = *try_sha256(&client_key)?.as_bytes();
        let mut server_key = hmac_sha256(&salted_password, b"Server Key")?;
        scrub_bytes(&mut salted_password);

        let mut cbind_input = Vec::with_capacity(
            self.channel_binding.gs2_header().len()
                + self.channel_binding.channel_binding_bytes().len(),
        );
        cbind_input.extend_from_slice(self.channel_binding.gs2_header().as_bytes());
        cbind_input.extend_from_slice(self.channel_binding.channel_binding_bytes());
        let c_attr = encode_base64(&cbind_input);
        let client_final_without_proof = format!("c={c_attr},r={server_nonce}");

        let auth_message = format!(
            "{},{server_first},{client_final_without_proof}",
            self.client_first_bare
        );
        let mut client_signature = hmac_sha256(&stored_key, auth_message.as_bytes())?;
        scrub_bytes(&mut stored_key);

        let mut client_proof = [0u8; 32];
        for ((dst, ck), cs) in client_proof
            .iter_mut()
            .zip(client_key.iter())
            .zip(client_signature.iter())
        {
            *dst = *ck ^ *cs;
        }
        scrub_bytes(&mut client_key);
        scrub_bytes(&mut client_signature);

        let expected_server_sig = hmac_sha256(&server_key, auth_message.as_bytes())?;
        scrub_bytes(&mut server_key);
        self.expected_server_signature = Some(expected_server_sig);

        let proof_b64 = encode_base64(&client_proof);
        scrub_bytes(&mut client_proof);
        Ok(format!("{client_final_without_proof},p={proof_b64}"))
    }

    /// Verify the server's `server-final-message` (`v=<base64>`) in constant time.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::AuthenticationFailed`] if called out of order, if the server
    /// reported an `e=` error, if `v=` is missing/malformed, or if the signature does not match.
    pub fn verify_server_final(&mut self, server_final: &str) -> Result<(), PgStoreError> {
        let Some(mut expected_sig) = self.expected_server_signature.take() else {
            return Err(PgStoreError::AuthenticationFailed(
                "SCRAM verify_server_final called before process_server_first".to_owned(),
            ));
        };

        let mut verifier_b64: Option<&str> = None;
        for part in server_final.split(',') {
            let Some((attr, value)) = part.split_once('=') else {
                scrub_bytes(&mut expected_sig);
                return Err(PgStoreError::AuthenticationFailed(
                    "malformed SCRAM server-final attribute".to_owned(),
                ));
            };
            match attr {
                "e" => {
                    scrub_bytes(&mut expected_sig);
                    return Err(PgStoreError::AuthenticationFailed(format!(
                        "SCRAM server rejected authentication: {value}"
                    )));
                }
                "v" => {
                    if verifier_b64.replace(value).is_some() {
                        scrub_bytes(&mut expected_sig);
                        return Err(PgStoreError::AuthenticationFailed(
                            "duplicate SCRAM server verifier attribute".to_owned(),
                        ));
                    }
                }
                _ => {
                    scrub_bytes(&mut expected_sig);
                    return Err(PgStoreError::AuthenticationFailed(format!(
                        "unexpected SCRAM server-final attribute `{attr}`"
                    )));
                }
            }
        }

        let Some(verifier_b64) = verifier_b64 else {
            scrub_bytes(&mut expected_sig);
            return Err(PgStoreError::AuthenticationFailed(
                "missing SCRAM server verifier".to_owned(),
            ));
        };
        let mut decoded = match decode_base64_strict(verifier_b64) {
            Ok(bytes) => bytes,
            Err(err) => {
                scrub_bytes(&mut expected_sig);
                return Err(err);
            }
        };
        let Ok(observed_sig): Result<[u8; 32], _> = decoded.as_slice().try_into() else {
            scrub_bytes(&mut decoded);
            scrub_bytes(&mut expected_sig);
            return Err(PgStoreError::AuthenticationFailed(
                "SCRAM server verifier is not 32 bytes".to_owned(),
            ));
        };
        scrub_bytes(&mut decoded);

        let matched = ct_eq_32(&expected_sig, &observed_sig);
        scrub_bytes(&mut expected_sig);
        if !matched {
            return Err(PgStoreError::AuthenticationFailed(
                "SCRAM server signature verification failed".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(cadical)]
    fn kani_base64_roundtrip_and_strict_decode() {
        let len: usize = kani::any();
        kani::assume((1..=3).contains(&len));
        let raw: [u8; 3] = kani::any();
        let quad = encode_base64_chunk(&raw[..len]);
        let decoded = decode_base64_quad(&quad, true);
        assert!(decoded.is_ok());
        if let Ok((buf, decoded_len)) = decoded {
            assert_eq!(decoded_len, len);
            assert_eq!(buf[0], raw[0]);
            if len >= 2 {
                assert_eq!(buf[1], raw[1]);
            }
            if len == 3 {
                assert_eq!(buf[2], raw[2]);
            }
        }
        let non_last = decode_base64_quad(&quad, false);
        assert_eq!(non_last.is_ok(), len == 3);

        // Exhaustive canonicality proof across all 2^32 4-byte quads.
        let arbitrary: [u8; 4] = kani::any();
        let is_last: bool = kani::any();
        if let Ok((buf, decoded_len)) = decode_base64_quad(&arbitrary, is_last) {
            assert!((1..=3).contains(&decoded_len));
            assert!(is_last || decoded_len == 3);
            let reencoded = encode_base64_chunk(&buf[..decoded_len]);
            assert_eq!(reencoded[0], arbitrary[0]);
            assert_eq!(reencoded[1], arbitrary[1]);
            assert_eq!(reencoded[2], arbitrary[2]);
            assert_eq!(reencoded[3], arbitrary[3]);
        }
        kani::cover!(len == 1);
        kani::cover!(len == 2);
        kani::cover!(len == 3);
    }

    #[kani::proof]
    #[kani::solver(cadical)]
    fn kani_scram_iteration_bound_enforces_min_and_max() {
        let iterations: u32 = kani::any();
        let valid = is_scram_iteration_count_valid(iterations);
        assert_eq!(
            valid,
            iterations >= SCRAM_MIN_ITERATIONS && iterations <= SCRAM_MAX_ITERATIONS
        );
        kani::cover!(valid);
        kani::cover!(!valid && iterations < SCRAM_MIN_ITERATIONS);
        kani::cover!(!valid && iterations > SCRAM_MAX_ITERATIONS);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runtime_test_bytes(len: usize) -> Vec<u8> {
        use std::collections::hash_map::RandomState;
        use std::hash::BuildHasher;

        let mut out = Vec::with_capacity(len);
        let mut counter = 0u64;
        while out.len() < len {
            let block = RandomState::new().hash_one(counter).to_le_bytes();
            let remaining = len.saturating_sub(out.len());
            out.extend(block.into_iter().take(remaining));
            counter = counter.wrapping_add(1);
        }
        out
    }

    fn runtime_test_ascii(len: usize) -> String {
        const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        runtime_test_bytes(len)
            .into_iter()
            .map(|b| ALPHABET[usize::from(b) % ALPHABET.len()] as char)
            .collect()
    }

    fn decode_rfc7677_hex_ascii(hex: &str) -> Result<String, PgStoreError> {
        let mut bytes = Vec::with_capacity(hex.len() / 2);
        let mut idx = 0usize;
        while idx + 2 <= hex.len() {
            let val = u8::from_str_radix(&hex[idx..idx + 2], 16)
                .map_err(|_| PgStoreError::InvalidInput("invalid rfc7677 hex".to_owned()))?;
            bytes.push(val);
            idx += 2;
        }
        String::from_utf8(bytes)
            .map_err(|_| PgStoreError::InvalidInput("invalid rfc7677 utf8".to_owned()))
    }

    #[test]
    fn rfc_7677_section_3_scram_sha_256_vector_matches_exact_bytes() -> Result<(), PgStoreError> {
        // RFC 7677 Section 3 standard interoperability test vector inputs.
        let rfc_pw = decode_rfc7677_hex_ascii("70656e63696c")?;
        let rfc_nonce = decode_rfc7677_hex_ascii("724f70724e476677456265525767624e456b714f")?;
        let secret = ScramSecret::new(&rfc_pw)?;
        assert_eq!(format!("{secret:?}"), "ScramSecret([REDACTED])");
        let mut client =
            ScramClient::with_nonce("user", secret, ScramChannelBinding::None, rfc_nonce)?;
        assert_eq!(
            client.client_first_message(),
            "n,,n=user,r=rOprNGfwEbeRWgbNEkqO"
        );
        let server_first = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
        let client_final = client.process_server_first(server_first)?;
        assert_eq!(
            client_final,
            "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
        );
        let debug_str = format!("{client:?}");
        assert!(debug_str.contains("awaiting_server_final: true"));
        assert!(!debug_str.contains(&rfc_pw));

        client.verify_server_final("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=")?;
        // Second verification fails closed (single-use verifier).
        assert!(matches!(
            client.verify_server_final("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="),
            Err(PgStoreError::AuthenticationFailed(_))
        ));
        Ok(())
    }

    #[test]
    fn scram_sha_256_plus_binds_tls_server_end_point_and_refuses_downgrade()
    -> Result<(), PgStoreError> {
        let cb = ScramChannelBinding::TlsServerEndPoint(vec![0xAB; 32]);
        assert!(format!("{cb:?}").contains("TlsServerEndPoint(32)"));
        assert_eq!(
            format!("{:?}", ScramChannelBinding::None),
            "ScramChannelBinding::None"
        );

        let only_plain = vec![SASL_SCRAM_SHA_256.to_owned()];
        assert!(matches!(
            cb.select_mechanism(&only_plain),
            Err(PgStoreError::AuthenticationFailed(_))
        ));
        let both = vec![
            SASL_SCRAM_SHA_256.to_owned(),
            SASL_SCRAM_SHA_256_PLUS.to_owned(),
        ];
        assert_eq!(cb.select_mechanism(&both)?, SASL_SCRAM_SHA_256_PLUS);
        assert_eq!(
            ScramChannelBinding::None.select_mechanism(&only_plain)?,
            SASL_SCRAM_SHA_256
        );
        assert!(matches!(
            ScramChannelBinding::None.select_mechanism(&[String::from("MD5")]),
            Err(PgStoreError::AuthenticationFailed(_))
        ));
        assert!(matches!(
            ScramChannelBinding::TlsServerEndPoint(vec![]).select_mechanism(&both),
            Err(PgStoreError::AuthenticationFailed(_))
        ));

        // Full SCRAM-SHA-256-PLUS handshake with OS CSPRNG nonce + username escaping.
        let test_pw = runtime_test_ascii(12);
        let mut client = ScramClient::new("a=b,c", ScramSecret::new(&test_pw)?, cb)?;
        let first = client.client_first_message();
        assert!(first.starts_with("p=tls-server-end-point,,n=a=3Db=2Cc,r="));
        let client_nonce = first
            .rsplit_once(",r=")
            .map(|(_, n)| n)
            .ok_or_else(|| PgStoreError::InvalidInput("missing nonce".to_owned()))?
            .to_owned();
        let server_nonce = format!("{client_nonce}{}", runtime_test_ascii(12));
        let salt = runtime_test_bytes(16);
        let server_first = format!("r={server_nonce},s={},i=4096", encode_base64(&salt));
        let client_final = client.process_server_first(&server_first)?;

        let mut expected_cb = Vec::from(b"p=tls-server-end-point,,".as_slice());
        expected_cb.extend_from_slice(&[0xAB; 32]);
        let expected_c = format!("c={},r={server_nonce},p=", encode_base64(&expected_cb));
        assert!(client_final.starts_with(&expected_c));

        // Independently derive expected ServerSignature to verify server-final.
        let salted = pbkdf2_hmac_sha256(test_pw.as_bytes(), &salt, 4096)?;
        let server_key = hmac_sha256(&salted, b"Server Key")?;
        let client_final_no_proof = client_final
            .rsplit_once(",p=")
            .map(|(head, _)| head)
            .ok_or_else(|| PgStoreError::InvalidInput("missing proof".to_owned()))?;
        let bare = first
            .strip_prefix("p=tls-server-end-point,,")
            .ok_or_else(|| PgStoreError::InvalidInput("missing gs2".to_owned()))?;
        let auth_msg = format!("{bare},{server_first},{client_final_no_proof}");
        let server_sig = hmac_sha256(&server_key, auth_msg.as_bytes())?;
        client.verify_server_final(&format!("v={}", encode_base64(&server_sig)))?;
        Ok(())
    }

    #[test]
    fn base64_hmac_and_scram_reject_every_malformed_or_adversarial_input()
    -> Result<(), PgStoreError> {
        // Base64 strict roundtrip across all remainder lengths + long HMAC key (> 64 bytes).
        for sample in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
            let enc = encode_base64(sample);
            assert_eq!(decode_base64_strict(&enc)?, sample);
        }
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");

        // Non-canonical trailing bits, invalid padding, bad chars, bad lengths.
        for bad in [
            "abc", "====", "Z===", "Zg=a", "Zh==",     // non-zero 4 trailing bits
            "Zm9=",     // non-zero 2 trailing bits
            "Zg==Zg==", // padding before end
            "Zm8=Zg==", // single padding before end
            "Zg!=", "Zm!=", "Zm8!", "Zm9 ", "Z!==", "!g==",
        ] {
            assert!(
                matches!(
                    decode_base64_strict(bad),
                    Err(PgStoreError::AuthenticationFailed(_))
                ),
                "expected base64 rejection for `{bad}`"
            );
        }

        // RFC 4231 Test Case 6 (131-byte key > 64-byte SHA-256 block size).
        let long_key = [0xAAu8; 131];
        let mac = hmac_sha256(
            &long_key,
            b"Test Using Larger Than Block-Size Key - Hash Key First",
        )?;
        assert_eq!(
            crate::tenant_tx::encode_hex_lower(&mac),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );

        // Secret/client validation failures.
        let empty_pw = runtime_test_ascii(0);
        let nul_pw = format!("{}\0{}", runtime_test_ascii(1), runtime_test_ascii(1));
        let pw = runtime_test_ascii(8);
        let nonce = runtime_test_ascii(12);
        let bad_nonce = format!("{},{}", runtime_test_ascii(4), runtime_test_ascii(5));
        assert!(ScramSecret::new(&empty_pw).is_err());
        assert!(ScramSecret::new(&nul_pw).is_err());
        assert!(
            ScramClient::with_nonce(
                "",
                ScramSecret::new(&pw)?,
                ScramChannelBinding::None,
                nonce.clone()
            )
            .is_err()
        );
        assert!(
            ScramClient::with_nonce(
                "user\n",
                ScramSecret::new(&pw)?,
                ScramChannelBinding::None,
                nonce.clone()
            )
            .is_err()
        );
        assert!(
            ScramClient::with_nonce(
                "user",
                ScramSecret::new(&pw)?,
                ScramChannelBinding::None,
                bad_nonce
            )
            .is_err()
        );
        assert!(
            ScramClient::with_nonce(
                "user",
                ScramSecret::new(&pw)?,
                ScramChannelBinding::TlsServerEndPoint(vec![]),
                nonce.clone()
            )
            .is_err()
        );

        // Server-first malformed/downgrade/duplicate/bounds checks.
        let valid_salt = encode_base64(&runtime_test_bytes(16));
        let short_salt = encode_base64(&runtime_test_bytes(7));
        let server_nonce = format!("{nonce}{}", runtime_test_ascii(10));
        let wrong_prefix_nonce = format!("!{nonce}{}", runtime_test_ascii(10));
        let short_server_nonce = format!("{nonce}{}", runtime_test_ascii(5));
        let bad_server_firsts = [
            "malformed".to_owned(),
            format!("r=,s={valid_salt},i=4096"),
            format!("m=ext,r={server_nonce},s={valid_salt},i=4096"),
            format!("r={server_nonce},r={server_nonce},s={valid_salt},i=4096"),
            format!("r={server_nonce},s={valid_salt},s={valid_salt},i=4096"),
            format!("r={server_nonce},s={valid_salt},i=4096,i=4096"),
            format!("r={server_nonce},s={valid_salt},i=4096,x=extra"),
            format!("s={valid_salt},i=4096"),
            format!("r={wrong_prefix_nonce},s={valid_salt},i=4096"),
            format!("r={short_server_nonce},s={valid_salt},i=4096"),
            format!("r={server_nonce},i=4096"),
            format!("r={server_nonce},s={short_salt},i=4096"),
            format!("r={server_nonce},s={valid_salt}"),
            format!("r={server_nonce},s={valid_salt},i=notanumber"),
            format!("r={server_nonce},s={valid_salt},i=4095"),
            format!("r={server_nonce},s={valid_salt},i=1000001"),
        ];
        for bad in &bad_server_firsts {
            let mut c = ScramClient::with_nonce(
                "user",
                ScramSecret::new(&pw)?,
                ScramChannelBinding::None,
                nonce.clone(),
            )?;
            assert!(
                matches!(
                    c.process_server_first(bad),
                    Err(PgStoreError::AuthenticationFailed(_))
                ),
                "expected server-first rejection for `{bad}`"
            );
        }

        // Duplicate process_server_first & bad server-final checks.
        let good_sf = format!("r={server_nonce},s={valid_salt},i=4096");
        for bad_final in [
            "malformed",
            "e=invalid-proof",
            "v=AAAA,v=BBBB",
            "x=extra",
            "v=badlen",
            "v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", // wrong 32-byte sig
            "v=Zg==",                                         // valid base64, wrong length
        ] {
            let mut c = ScramClient::with_nonce(
                "user",
                ScramSecret::new(&pw)?,
                ScramChannelBinding::None,
                nonce.clone(),
            )?;
            let _ = c.process_server_first(&good_sf)?;
            assert!(c.process_server_first(&good_sf).is_err());
            assert!(
                matches!(
                    c.verify_server_final(bad_final),
                    Err(PgStoreError::AuthenticationFailed(_))
                ),
                "expected server-final rejection for `{bad_final}`"
            );
        }
        // verify_server_final before process_server_first fails closed.
        let mut fresh = ScramClient::with_nonce(
            "user",
            ScramSecret::new(&pw)?,
            ScramChannelBinding::None,
            nonce.clone(),
        )?;
        assert!(fresh.verify_server_final("v=AAAA").is_err());

        // Exact boundary checks: 64-byte HMAC key, ASCII space 0x20 username, 8-byte minimum salt,
        // and distinct error messages for mandatory extension `m=` and server error `e=`.
        let key64 = [0x42u8; 64];
        let mac_direct = hmac_sha256(&key64, b"boundary-msg")?;
        let hashed_key = *try_sha256(&key64)?.as_bytes();
        let mac_hashed = hmac_sha256(&hashed_key, b"boundary-msg")?;
        assert_ne!(mac_direct, mac_hashed);

        let mut space_client = ScramClient::with_nonce(
            "user name",
            ScramSecret::new(&pw)?,
            ScramChannelBinding::None,
            nonce.clone(),
        )?;
        assert_eq!(
            space_client.client_first_message(),
            format!("n,,n=user name,r={nonce}")
        );
        let min_salt_b64 = encode_base64(&runtime_test_bytes(SCRAM_MIN_SALT_BYTES));
        let sf_min_salt = format!("r={server_nonce},s={min_salt_b64},i=4096");
        let _ = space_client.process_server_first(&sf_min_salt)?;
        let err_final = space_client.verify_server_final("e=invalid-proof");
        assert!(matches!(
            err_final,
            Err(PgStoreError::AuthenticationFailed(ref msg)) if msg.contains("invalid-proof")
        ));

        let mut ext_client = ScramClient::with_nonce(
            "user",
            ScramSecret::new(&pw)?,
            ScramChannelBinding::None,
            nonce.clone(),
        )?;
        let err_ext = ext_client
            .process_server_first(&format!("m=ext,r={server_nonce},s={min_salt_b64},i=4096"));
        assert!(matches!(
            err_ext,
            Err(PgStoreError::AuthenticationFailed(ref msg)) if msg.contains("mandatory")
        ));

        // Explicit scrub and Drop scrubbing on ScramSecret and ScramClient.
        let six_byte_pw = runtime_test_ascii(6);
        TEST_SCRUB_STATS.with(|s| s.set((0, 0)));
        let mut s1 = ScramSecret::new(&six_byte_pw)?;
        s1.scrub();
        assert!(s1.as_bytes().is_empty());
        assert_eq!(TEST_SCRUB_STATS.with(core::cell::Cell::get), (1, 6));

        TEST_SCRUB_STATS.with(|s| s.set((0, 0)));
        drop(ScramSecret::new(&six_byte_pw)?);
        assert_eq!(TEST_SCRUB_STATS.with(core::cell::Cell::get), (1, 6));

        let mut drop_client = ScramClient::with_nonce(
            "user",
            ScramSecret::new(&pw)?,
            ScramChannelBinding::None,
            nonce,
        )?;
        let _ = drop_client.process_server_first(&sf_min_salt)?;
        TEST_SCRUB_STATS.with(|s| s.set((0, 0)));
        drop(drop_client);
        let (drop_calls, drop_bytes) = TEST_SCRUB_STATS.with(core::cell::Cell::get);
        assert!(drop_calls >= 2);
        assert_eq!(drop_bytes, 32);
        Ok(())
    }
}

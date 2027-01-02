//! Pure-Rust RFC 5802 / RFC 7677 `SCRAM-SHA-256` and `SCRAM-SHA-256-PLUS` authentication client
//! for PostgreSQL v3.0 SASL exchanges.
//!
//! Uses zero C FFI (`#![forbid(unsafe_code)]`), delegates `HMAC-SHA-256`, `PBKDF2-HMAC-SHA-256`,
//! SHA-256, constant-time equality, and byte scrubbing to `munio-crypto`, and obtains OS CSPRNG
//! nonces via `getrandom::fill`. Passwords are restricted to printable US-ASCII (`0x20..=0x7E`),
//! which is an exact fixed point of RFC 4013 SASLprep and matches PostgreSQL's `pg_saslprep`
//! byte-for-byte without hand-rolled Unicode subset drift. All sensitive buffers are wrapped in
//! RAII scrubbing guards so every success and error exit path clears key material on drop.

use core::fmt;

use munio_crypto::digest::try_sha256_parts_into;
use munio_crypto::kdf::{HmacSha256Key, KdfError, hmac_sha256_into, pbkdf2_hmac_sha256_into};
use munio_crypto::scrub::{ct_eq_slices, scrub_bytes as crypto_scrub_bytes};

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

#[cfg(test)]
pub(crate) fn reset_scrub_observer() {
    TEST_SCRUB_STATS.with(|stats| stats.set((0, 0)));
}

#[cfg(test)]
pub(crate) fn scrub_observer_stats() -> (usize, usize) {
    TEST_SCRUB_STATS.with(core::cell::Cell::get)
}

/// Best-effort in-place scrubbing delegating to `munio_crypto::scrub::scrub_bytes`.
pub(crate) fn scrub_bytes(buf: &mut [u8]) {
    #[cfg(test)]
    TEST_SCRUB_STATS.with(|stats| {
        let (calls, bytes) = stats.get();
        stats.set((calls + 1, bytes + buf.len()));
    });
    crypto_scrub_bytes(buf);
}

/// Fixed-size secret byte array automatically scrubbed on drop across all return paths.
struct ScrubArray<const N: usize>([u8; N]);

impl<const N: usize> ScrubArray<N> {
    const fn zeroed() -> Self {
        Self([0u8; N])
    }
}

impl<const N: usize> Drop for ScrubArray<N> {
    fn drop(&mut self) {
        scrub_bytes(&mut self.0);
    }
}

/// Heap-allocated secret byte vector automatically scrubbed on drop across all return paths.
struct ScrubVec(Vec<u8>);

impl Drop for ScrubVec {
    fn drop(&mut self) {
        scrub_bytes(&mut self.0);
        self.0.clear();
    }
}

fn map_kdf_error(err: KdfError) -> PgStoreError {
    PgStoreError::AuthenticationFailed(format!("SCRAM key derivation failed: {err}"))
}

/// Opaque single-use password buffer that scrubs itself on drop and never exposes secret bytes in
/// `Debug`. Deliberately omits `Clone`, `PartialEq`, and `Eq` so secret bytes are never copied
/// unintentionally or compared in non-constant time.
pub struct ScramSecret {
    bytes: Vec<u8>,
}

impl ScramSecret {
    /// Construct a new password secret from printable US-ASCII text (`0x20..=0x7E`).
    ///
    /// Printable US-ASCII is an exact fixed point of RFC 4013 SASLprep, guaranteeing exact
    /// byte-for-byte interoperability with PostgreSQL's `pg_saslprep` without maintaining a
    /// partial Unicode normalization table.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::AuthenticationFailed`] if `password` is empty or contains any
    /// control character (`< 0x20`, `0x7F`) or non-ASCII byte (`>= 0x80`).
    pub fn new(password: &str) -> Result<Self, PgStoreError> {
        if password.is_empty() || !password.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
            return Err(PgStoreError::AuthenticationFailed(
                "SCRAM password must be non-empty printable US-ASCII (0x20..=0x7E)".to_owned(),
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
    /// Client does not support channel binding (`n,,`, uses `SCRAM-SHA-256`). Appropriate for
    /// local Unix domain sockets or TLS sessions where no `tls-server-end-point` binding data is
    /// available.
    None,
    /// Client supports channel binding over TLS (`y,,`, uses `SCRAM-SHA-256`) because the server
    /// did not advertise `SCRAM-SHA-256-PLUS` and the caller explicitly allowed fallback. Per
    /// RFC 5802 Section 6, `y,,` lets the server detect an active MITM that stripped `-PLUS` from
    /// the mechanism list.
    SupportedNotUsed,
    /// RFC 5929 `tls-server-end-point` certificate hash (`p=tls-server-end-point,,`, requires
    /// `SCRAM-SHA-256-PLUS` and fails closed on downgrade).
    TlsServerEndPoint(Vec<u8>),
}

impl fmt::Debug for ScramChannelBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("ScramChannelBinding::None"),
            Self::SupportedNotUsed => f.write_str("ScramChannelBinding::SupportedNotUsed"),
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
            Self::SupportedNotUsed => "y,,",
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
            Self::None | Self::SupportedNotUsed => {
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
            Self::None | Self::SupportedNotUsed => &[],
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
    expected_server_signature: Option<ScrubArray<32>>,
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
        let mut nonce_raw = ScrubArray::<SCRAM_CLIENT_NONCE_BYTES>::zeroed();
        getrandom::fill(&mut nonce_raw.0).map_err(|err| {
            PgStoreError::AuthenticationFailed(format!("OS CSPRNG getrandom failed: {err}"))
        })?;
        let client_nonce = encode_base64(&nonce_raw.0);
        drop(nonce_raw);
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
        let salt = ScrubVec(decode_base64_strict(salt_b64)?);
        if salt.0.len() < SCRAM_MIN_SALT_BYTES {
            return Err(PgStoreError::AuthenticationFailed(
                "SCRAM server salt shorter than minimum 8 bytes".to_owned(),
            ));
        }

        let Some(iter_raw) = iter_raw else {
            return Err(PgStoreError::AuthenticationFailed(
                "missing SCRAM iteration count".to_owned(),
            ));
        };
        let iterations = iter_raw.parse::<u32>().map_err(|_| {
            PgStoreError::AuthenticationFailed("invalid SCRAM iteration count".to_owned())
        })?;
        if !is_scram_iteration_count_valid(iterations) {
            return Err(PgStoreError::AuthenticationFailed(format!(
                "SCRAM iteration count {iterations} outside allowed range {SCRAM_MIN_ITERATIONS}..={SCRAM_MAX_ITERATIONS}"
            )));
        }

        let mut salted_password = ScrubArray::<32>::zeroed();
        let pbkdf2_res = pbkdf2_hmac_sha256_into(
            self.password.as_bytes(),
            &salt.0,
            iterations,
            &mut salted_password.0,
        );
        self.password.scrub();
        drop(salt);
        pbkdf2_res.map_err(map_kdf_error)?;

        let salted_key = HmacSha256Key::try_new(&salted_password.0).map_err(map_kdf_error)?;
        let mut client_key = ScrubArray::<32>::zeroed();
        salted_key
            .mac_into(b"Client Key", &mut client_key.0)
            .map_err(map_kdf_error)?;
        let mut stored_key = ScrubArray::<32>::zeroed();
        try_sha256_parts_into(&[&client_key.0], &mut stored_key.0)?;
        let mut server_key = ScrubArray::<32>::zeroed();
        salted_key
            .mac_into(b"Server Key", &mut server_key.0)
            .map_err(map_kdf_error)?;
        drop(salted_key);
        drop(salted_password);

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
        let mut client_signature = ScrubArray::<32>::zeroed();
        hmac_sha256_into(
            &stored_key.0,
            auth_message.as_bytes(),
            &mut client_signature.0,
        )
        .map_err(map_kdf_error)?;
        drop(stored_key);

        let mut client_proof = ScrubArray::<32>::zeroed();
        for ((dst, ck), cs) in client_proof
            .0
            .iter_mut()
            .zip(client_key.0.iter())
            .zip(client_signature.0.iter())
        {
            *dst = *ck ^ *cs;
        }
        drop(client_key);
        drop(client_signature);

        let mut expected_server_sig = ScrubArray::<32>::zeroed();
        hmac_sha256_into(
            &server_key.0,
            auth_message.as_bytes(),
            &mut expected_server_sig.0,
        )
        .map_err(map_kdf_error)?;
        drop(server_key);
        self.expected_server_signature = Some(expected_server_sig);

        let proof_b64 = encode_base64(&client_proof.0);
        drop(client_proof);
        Ok(format!("{client_final_without_proof},p={proof_b64}"))
    }

    /// Verify the server's `server-final-message` (`v=<base64>`) in constant time.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::AuthenticationFailed`] if called out of order, if the server
    /// reported an `e=` error, if `v=` is missing/malformed, or if the signature does not match.
    pub fn verify_server_final(&mut self, server_final: &str) -> Result<(), PgStoreError> {
        let Some(expected_sig) = self.expected_server_signature.take() else {
            return Err(PgStoreError::AuthenticationFailed(
                "SCRAM verify_server_final called before process_server_first".to_owned(),
            ));
        };

        let mut verifier_b64: Option<&str> = None;
        for part in server_final.split(',') {
            let Some((attr, value)) = part.split_once('=') else {
                return Err(PgStoreError::AuthenticationFailed(
                    "malformed SCRAM server-final attribute".to_owned(),
                ));
            };
            match attr {
                "e" => {
                    let sanitized = sanitize_scram_diagnostic_token(value, 64);
                    return Err(PgStoreError::AuthenticationFailed(format!(
                        "SCRAM server rejected authentication: {sanitized}"
                    )));
                }
                "v" => {
                    if verifier_b64.replace(value).is_some() {
                        return Err(PgStoreError::AuthenticationFailed(
                            "duplicate SCRAM server verifier attribute".to_owned(),
                        ));
                    }
                }
                _ => {
                    let sanitized_attr = sanitize_scram_diagnostic_token(attr, 16);
                    return Err(PgStoreError::AuthenticationFailed(format!(
                        "unexpected SCRAM server-final attribute `{sanitized_attr}`"
                    )));
                }
            }
        }

        let Some(verifier_b64) = verifier_b64 else {
            return Err(PgStoreError::AuthenticationFailed(
                "missing SCRAM server verifier".to_owned(),
            ));
        };
        let decoded = ScrubVec(decode_base64_strict(verifier_b64)?);
        if decoded.0.len() != 32 {
            return Err(PgStoreError::AuthenticationFailed(
                "SCRAM server verifier is not 32 bytes".to_owned(),
            ));
        }

        let matched = ct_eq_slices(&expected_sig.0, &decoded.0);
        drop(decoded);
        drop(expected_sig);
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

/// Sanitize a server-controlled SCRAM diagnostic token (`e=` error value or unexpected attribute
/// name) to a bounded printable US-ASCII token (`0x21..=0x7E` excluding `,`), replacing any
/// control, whitespace, comma, or non-ASCII byte with `?` and appending `...` when truncated.
fn sanitize_scram_diagnostic_token(raw: &str, max_bytes: usize) -> String {
    if raw.is_empty() {
        return "<empty>".to_owned();
    }
    let truncated = raw.len() > max_bytes;
    let take_len = raw.len().min(max_bytes);
    let mut out = String::with_capacity(take_len + if truncated { 3 } else { 0 });
    for &b in &raw.as_bytes()[..take_len] {
        if (0x21..=0x7E).contains(&b) && b != b',' {
            out.push(char::from(b));
        } else {
            out.push('?');
        }
    }
    if truncated {
        out.push_str("...");
    }
    out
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

    fn test_utf8_from_codepoints(codepoints: &[u32]) -> Result<String, PgStoreError> {
        let mut out = String::with_capacity(codepoints.len());
        for &cp in codepoints {
            let ch = char::from_u32(cp)
                .ok_or_else(|| PgStoreError::InvalidInput("invalid test codepoint".to_owned()))?;
            out.push(ch);
        }
        Ok(out)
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
        assert_eq!(
            format!("{:?}", ScramChannelBinding::SupportedNotUsed),
            "ScramChannelBinding::SupportedNotUsed"
        );
        let only_plain = vec![SASL_SCRAM_SHA_256.to_owned()];
        assert_eq!(ScramChannelBinding::SupportedNotUsed.gs2_header(), "y,,");
        assert_eq!(
            ScramChannelBinding::SupportedNotUsed.select_mechanism(&only_plain)?,
            SASL_SCRAM_SHA_256
        );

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

        // Independently derive expected ServerSignature via munio-crypto KDF primitives to verify
        // server-final.
        let mut salted = [0u8; 32];
        pbkdf2_hmac_sha256_into(test_pw.as_bytes(), &salt, 4096, &mut salted)
            .map_err(map_kdf_error)?;
        let mut server_key = [0u8; 32];
        hmac_sha256_into(&salted, b"Server Key", &mut server_key).map_err(map_kdf_error)?;
        let client_final_no_proof = client_final
            .rsplit_once(",p=")
            .map(|(head, _)| head)
            .ok_or_else(|| PgStoreError::InvalidInput("missing proof".to_owned()))?;
        let bare = first
            .strip_prefix("p=tls-server-end-point,,")
            .ok_or_else(|| PgStoreError::InvalidInput("missing gs2".to_owned()))?;
        let auth_msg = format!("{bare},{server_first},{client_final_no_proof}");
        let mut server_sig = [0u8; 32];
        hmac_sha256_into(&server_key, auth_msg.as_bytes(), &mut server_sig)
            .map_err(map_kdf_error)?;
        client.verify_server_final(&format!("v={}", encode_base64(&server_sig)))?;
        Ok(())
    }

    #[test]
    fn base64_and_scram_reject_every_malformed_or_adversarial_input() -> Result<(), PgStoreError> {
        // Base64 strict roundtrip across all remainder lengths.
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

        // KDF error mapping helper formats AuthenticationFailed cleanly.
        assert!(matches!(
            map_kdf_error(KdfError::ZeroIterations),
            PgStoreError::AuthenticationFailed(ref msg) if msg.contains("SCRAM key derivation failed")
        ));

        // Secret/client validation failures, including exact printable US-ASCII boundaries
        // (0x20..=0x7E accepted; empty, control < 0x20, DEL 0x7F, and non-ASCII UTF-8 rejected).
        let empty_pw = runtime_test_ascii(0);
        let nul_pw = format!("{}\0{}", runtime_test_ascii(1), runtime_test_ascii(1));
        let ctrl_1f = test_utf8_from_codepoints(&[0x1F])?;
        let ascii_20 = test_utf8_from_codepoints(&[0x20])?;
        let ascii_7e = test_utf8_from_codepoints(&[0x7E])?;
        let del_7f = test_utf8_from_codepoints(&[0x7F])?;
        let utf8_non_ascii = test_utf8_from_codepoints(&[0x63, 0x61, 0x66, 0x00E9])?;
        let pw = runtime_test_ascii(8);
        let nonce = runtime_test_ascii(12);
        let bad_nonce = format!("{},{}", runtime_test_ascii(4), runtime_test_ascii(5));
        assert!(ScramSecret::new(&empty_pw).is_err());
        assert!(ScramSecret::new(&nul_pw).is_err());
        assert!(ScramSecret::new(&ctrl_1f).is_err());
        assert!(ScramSecret::new(&del_7f).is_err());
        assert!(ScramSecret::new(&utf8_non_ascii).is_err());
        assert!(ScramSecret::new(&ascii_20).is_ok());
        assert!(ScramSecret::new(&ascii_7e).is_ok());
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

        // Exact boundary checks: ASCII space 0x20 username, 8-byte minimum salt, and distinct
        // error messages for mandatory extension `m=` and server error `e=`.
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

        // Explicit scrub and RAII Drop scrubbing on ScramSecret, ScrubArray, ScrubVec, and
        // ScramClient across both success and error paths.
        let six_byte_pw = runtime_test_ascii(6);
        TEST_SCRUB_STATS.with(|s| s.set((0, 0)));
        let mut s1 = ScramSecret::new(&six_byte_pw)?;
        s1.scrub();
        assert!(s1.as_bytes().is_empty());
        assert_eq!(TEST_SCRUB_STATS.with(core::cell::Cell::get), (1, 6));

        TEST_SCRUB_STATS.with(|s| s.set((0, 0)));
        drop(ScramSecret::new(&six_byte_pw)?);
        assert_eq!(TEST_SCRUB_STATS.with(core::cell::Cell::get), (1, 6));

        TEST_SCRUB_STATS.with(|s| s.set((0, 0)));
        drop(ScrubArray([0xA5u8; 32]));
        assert_eq!(TEST_SCRUB_STATS.with(core::cell::Cell::get), (1, 32));

        TEST_SCRUB_STATS.with(|s| s.set((0, 0)));
        drop(ScrubVec(vec![0x5Au8; 16]));
        assert_eq!(TEST_SCRUB_STATS.with(core::cell::Cell::get), (1, 16));

        // process_server_first scrubs password, salt, and all 32-byte intermediates on success.
        let mut drop_client = ScramClient::with_nonce(
            "user",
            ScramSecret::new(&pw)?,
            ScramChannelBinding::None,
            nonce.clone(),
        )?;
        TEST_SCRUB_STATS.with(|s| s.set((0, 0)));
        let _ = drop_client.process_server_first(&sf_min_salt)?;
        let (pf_calls, pf_bytes) = TEST_SCRUB_STATS.with(core::cell::Cell::get);
        assert!(pf_calls >= 8);
        assert!(pf_bytes >= 6 * 32 + SCRAM_MIN_SALT_BYTES + pw.len());

        // Dropping an unverified ScramClient scrubs its stored expected_server_signature (32 B).
        TEST_SCRUB_STATS.with(|s| s.set((0, 0)));
        drop(drop_client);
        let (drop_calls, drop_bytes) = TEST_SCRUB_STATS.with(core::cell::Cell::get);
        assert!(drop_calls >= 2);
        assert_eq!(drop_bytes, 32);

        // SupportedNotUsed (`y,,`) header and mismatched server signature scrub both expected
        // signature and decoded verifier on error.
        let fixed_nonce = runtime_test_ascii(16);
        let fixed_server_nonce = format!("{fixed_nonce}{}", runtime_test_ascii(12));
        let fixed_sf = format!("r={fixed_server_nonce},s={min_salt_b64},i=4096");
        let mut c_y = ScramClient::with_nonce(
            "user",
            ScramSecret::new(&pw)?,
            ScramChannelBinding::SupportedNotUsed,
            fixed_nonce,
        )?;
        assert!(c_y.client_first_message().starts_with("y,,"));
        let fin_y = c_y.process_server_first(&fixed_sf)?;
        assert!(fin_y.starts_with("c=eSws,"));
        let wrong_sig = format!("v={}", encode_base64(&[0u8; 32]));
        TEST_SCRUB_STATS.with(|s| s.set((0, 0)));
        assert!(matches!(
            c_y.verify_server_final(&wrong_sig),
            Err(PgStoreError::AuthenticationFailed(_))
        ));
        let (vf_calls, vf_bytes) = TEST_SCRUB_STATS.with(core::cell::Cell::get);
        assert_eq!((vf_calls, vf_bytes), (2, 64));

        // Short-salt error path scrubs decoded salt bytes via ScrubVec Drop.
        let mut short_salt_client = ScramClient::with_nonce(
            "user",
            ScramSecret::new(&pw)?,
            ScramChannelBinding::None,
            nonce,
        )?;
        TEST_SCRUB_STATS.with(|s| s.set((0, 0)));
        assert!(
            short_salt_client
                .process_server_first(&format!("r={server_nonce},s={short_salt},i=4096"))
                .is_err()
        );
        assert_eq!(TEST_SCRUB_STATS.with(core::cell::Cell::get), (1, 7));

        // Sanitized SCRAM server-final `e=` and unknown attributes block log/control injection
        // and bound diagnostic length even when called directly outside wire framing.
        assert_eq!(sanitize_scram_diagnostic_token("", 64), "<empty>");
        assert_eq!(
            sanitize_scram_diagnostic_token("invalid-proof", 64),
            "invalid-proof"
        );
        let exact_64 = "a".repeat(64);
        assert_eq!(sanitize_scram_diagnostic_token(&exact_64, 64), exact_64);
        let over_64 = "b".repeat(120);
        let over_sanitized = sanitize_scram_diagnostic_token(&over_64, 64);
        assert_eq!(over_sanitized.len(), 67);
        assert!(over_sanitized.ends_with("..."));
        let injected = format!("bad\r\nFAKE\x1b[31m\0\t{}", "x".repeat(200));
        let mut inj_client = ScramClient::with_nonce(
            "user",
            ScramSecret::new(&pw)?,
            ScramChannelBinding::None,
            runtime_test_ascii(16),
        )?;
        let inj_nonce = inj_client
            .client_first_message()
            .split("r=")
            .nth(1)
            .unwrap_or("")
            .to_owned();
        let _ = inj_client
            .process_server_first(&format!("r={inj_nonce}srvnonce,s={min_salt_b64},i=4096"))?;
        let inj_err = inj_client.verify_server_final(&format!("e={injected}"));
        assert!(matches!(
            inj_err,
            Err(PgStoreError::AuthenticationFailed(ref msg))
                if msg.contains("SCRAM server rejected authentication: bad??FAKE?[31m??")
                    && msg.ends_with("...")
                    && !msg.contains('\r')
                    && !msg.contains('\n')
                    && !msg.contains('\x1b')
                    && !msg.contains('\0')
                    && !msg.contains('\t')
                    && msg.len() < 128
        ));

        let mut bad_attr_client = ScramClient::with_nonce(
            "user",
            ScramSecret::new(&pw)?,
            ScramChannelBinding::None,
            runtime_test_ascii(16),
        )?;
        let ba_nonce = bad_attr_client
            .client_first_message()
            .split("r=")
            .nth(1)
            .unwrap_or("")
            .to_owned();
        let _ = bad_attr_client
            .process_server_first(&format!("r={ba_nonce}srvnonce,s={min_salt_b64},i=4096"))?;
        let attr_err = bad_attr_client.verify_server_final(&format!("x\r\n{}=val", "z".repeat(40)));
        assert!(matches!(
            attr_err,
            Err(PgStoreError::AuthenticationFailed(ref msg))
                if !msg.contains('\r') && !msg.contains('\n') && msg.contains("...") && msg.len() < 96
        ));
        Ok(())
    }
}

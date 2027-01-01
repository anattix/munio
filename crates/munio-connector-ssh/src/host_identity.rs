//! Zero-TOFU SSH host identity verification supporting pre-enrolled host public-key SHA-512 pins
//! and pinned OpenSSH Host CA roots with clean-room OpenSSH certificate v01 wire parsing.

use std::collections::BTreeSet;

use munio_contracts::digest::Sha512Digest;
use munio_crypto::digest::try_sha512;

use crate::error::SshError;
use crate::wire::{SshWireReader, SshWireWriter, validate_algorithm_name};

/// OpenSSH certificate type value for user certificates (`SSH_CERT_TYPE_USER = 1`).
pub const OPENSSH_CERT_TYPE_USER: u32 = 1;

/// OpenSSH certificate type value for host certificates (`SSH_CERT_TYPE_HOST = 2`).
pub const OPENSSH_CERT_TYPE_HOST: u32 = 2;

/// Maximum admitted OpenSSH host certificate wire size (`16 KiB`).
pub const MAX_HOST_CERT_BYTES: usize = 16 * 1024;

/// Maximum number of principals permitted in an OpenSSH host certificate (`32`).
pub const MAX_HOST_CERT_PRINCIPALS: usize = 32;

/// Hard ceiling on configured OpenSSH host certificate validity window (`90` days).
pub const MAX_HOST_CERT_VALIDITY_SECS: u64 = 90 * 24 * 60 * 60;

/// Maximum number of revoked OpenSSH host certificate serials in [`SshHostCaRevocations`] (`1024`).
pub const MAX_HOST_CA_REVOKED_SERIALS: usize = 1024;

/// Maximum number of revoked host subject public-key SHA-512 digests in [`SshHostCaRevocations`]
/// (`1024`).
pub const MAX_HOST_CA_REVOKED_KEY_DIGESTS: usize = 1024;

/// Hard ceiling on conservative clock-uncertainty margin (`15` minutes / `900` seconds).
///
/// Bounding uncertainty at `900` seconds keeps conservative validity checks strictly below half
/// of the `1`-hour [`crate::auth::MAX_USER_CERT_LIFETIME_SECS`] and
/// [`munio_execution::MAX_BOUND_CREDENTIAL_LIFETIME_SECS`] ceilings while preventing timestamp
/// underflow or impossible validity windows on realistic deployments.
pub const MAX_CLOCK_UNCERTAINTY_SECS: u64 = 900;

/// OpenSSH `PROTOCOL.u2f` authenticator assertion flag bit: User Presence (`UP`, `0x01`).
pub const SSH_SK_FLAG_USER_PRESENCE: u8 = 0x01;

/// OpenSSH `PROTOCOL.u2f` authenticator assertion flag bit: User Verification (`UV`, `0x04`).
pub const SSH_SK_FLAG_USER_VERIFICATION: u8 = 0x04;

/// Maximum key-id or principal string length inside an OpenSSH certificate (`256` bytes).
const MAX_CERT_TEXT_BYTES: usize = 256;

/// Supported OpenSSH certificate v01 wire key-type identifiers (`PROTOCOL.certkeys`).
///
/// This parser table intentionally covers a broader set of algorithms than the default host-key
/// offer ([`crate::wire::ADMITTED_SSH_HOST_KEY_ALGORITHMS`]): it also serves authorized legacy
/// host-key exceptions ([`crate::wire::PERMITTED_LEGACY_SSH_HOST_KEY_ALGORITHMS`]) and
/// short-lived OpenSSH user certificates governed by [`crate::wire::SSH_HOST_KEY_BINDINGS`].
///
/// Per OpenSSH `PROTOCOL.certkeys`, RSA certificates carry wire key type
/// `"ssh-rsa-cert-v01@openssh.com"` even when RSA SHA-2 (`rsa-sha2-512` / `rsa-sha2-256`)
/// signature algorithms are negotiated.
const ADMITTED_CERT_TYPES: [&str; 7] = [
    "ssh-ed25519-cert-v01@openssh.com",
    "sk-ssh-ed25519-cert-v01@openssh.com",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "ecdsa-sha2-nistp384-cert-v01@openssh.com",
    "ecdsa-sha2-nistp521-cert-v01@openssh.com",
    "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "ssh-rsa-cert-v01@openssh.com",
];

/// Minimum RSA modulus strength in bits accepted in OpenSSH keys and certificates (`2048` bits).
pub(crate) const MIN_RSA_MODULUS_BITS: usize = 2048;

/// Maximum RSA modulus strength in bits accepted in OpenSSH keys and certificates (`8192` bits).
pub(crate) const MAX_RSA_MODULUS_BITS: usize = 8192;

/// Validate a canonical positive RFC 4251 §5 `mpint` encoding and return its exact bit length.
///
/// Rejects empty slices (zero), negative encodings (`raw[0] & 0x80 != 0`), and redundant leading
/// `0x00` bytes (a leading `0x00` sign byte is permitted only when `raw.len() >= 2` and
/// `raw[1] & 0x80 != 0`).
pub(crate) fn validate_positive_mpint_bit_len(raw: &[u8]) -> Result<usize, &'static str> {
    let Some(&first) = raw.first() else {
        return Err("rsa mpint parameter must not be empty");
    };
    if first & 0x80 != 0 {
        return Err("rsa mpint parameter must be positive");
    }
    let magnitude = if first == 0x00 {
        let Some(&second) = raw.get(1) else {
            return Err("rsa mpint parameter has redundant leading zero byte");
        };
        if second & 0x80 == 0 {
            return Err("rsa mpint parameter has redundant leading zero byte");
        }
        &raw[1..]
    } else {
        raw
    };
    let top_bits = 8usize - (magnitude[0].leading_zeros() as usize);
    Ok((magnitude.len() - 1) * 8 + top_bits)
}

/// Encode a canonical RFC 8709 `ssh-ed25519` public-key wire blob
/// (`string "ssh-ed25519" || string <32-byte key>`).
///
/// # Errors
///
/// Returns [`SshError::Wire`] if encoding fails.
pub fn encode_ed25519_public_key_blob(pubkey: &[u8; 32]) -> Result<Vec<u8>, SshError> {
    let mut w = SshWireWriter::new();
    w.write_bytes(b"ssh-ed25519")?;
    w.write_bytes(pubkey)?;
    Ok(w.into_bytes())
}

/// OpenSSH `PROTOCOL.u2f` security-key (FIDO2/U2F) signature trailer metadata (`byte flags ||
/// uint32 counter`) appended after `string <signature_payload>` in `sk-ssh-ed25519@openssh.com`
/// and `sk-ecdsa-sha2-nistp256@openssh.com` signature wire blobs.
///
/// **Security-key user-presence policy contract:**
/// The shared policy layer parses and exposes `flags` and `counter` on every verified SK host
/// exchange-hash signature, and **deliberately does not mandate [`SSH_SK_FLAG_USER_PRESENCE`]
/// (`0x01`) for SSH server host signatures** so unattended servers provisioned with
/// `no-touch-required` hardware-backed SK host keys remain supported. Concrete
/// [`crate::transport::SshHostSignatureVerifier`] backends receive the complete OpenSSH SK
/// signature wire blob (including `flags` and `counter`) and remain responsible for:
/// 1. Binding `flags` and `counter` into the OpenSSH `PROTOCOL.u2f` signed assertion transcript
///    (`SHA-256(application) || flags || counter || SHA-256(exchange_hash)`);
/// 2. Cryptographically verifying the underlying Ed25519 or ECDSA signature over that transcript;
/// 3. Enforcing any deployment-specific `UP` (`0x01`), `UV` (`0x04`), or monotonic counter
///    requirements beyond the shared unattended-host baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SshSkSignatureMetadata {
    /// FIDO2/U2F authenticator assertion flags byte (`user presence`, `user verified`, etc.).
    pub flags: u8,
    /// Monotonic big-endian 32-bit authenticator signature counter.
    pub counter: u32,
}

impl SshSkSignatureMetadata {
    /// Returns `true` iff the FIDO2/U2F User Presence (`UP`, [`SSH_SK_FLAG_USER_PRESENCE`]) bit
    /// is set in `self.flags`.
    #[must_use]
    pub const fn user_presence(&self) -> bool {
        (self.flags & SSH_SK_FLAG_USER_PRESENCE) != 0
    }

    /// Returns `true` iff the FIDO2/U2F User Verification (`UV`,
    /// [`SSH_SK_FLAG_USER_VERIFICATION`]) bit is set in `self.flags`.
    #[must_use]
    pub const fn user_verification(&self) -> bool {
        (self.flags & SSH_SK_FLAG_USER_VERIFICATION) != 0
    }
}

/// Returns `true` iff `alg` uses OpenSSH `PROTOCOL.u2f` security-key signature framing
/// (`string <alg> || string <payload> || byte <flags> || uint32 <counter>`).
#[must_use]
pub(crate) fn is_sk_signature_algorithm(alg: &str) -> bool {
    matches!(
        alg,
        "sk-ssh-ed25519@openssh.com" | "sk-ecdsa-sha2-nistp256@openssh.com"
    )
}

/// Decoded SSH signature wire blob with optional OpenSSH `PROTOCOL.u2f` SK trailer metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ParsedSshSignature<'a> {
    pub algorithm: &'a str,
    pub payload: &'a [u8],
    pub sk_metadata: Option<SshSkSignatureMetadata>,
}

/// Encode a canonical non-SK RFC 4253 / RFC 8332 SSH signature wire blob
/// (`string <signature_algorithm> || string <signature_payload>`).
///
/// For OpenSSH `PROTOCOL.u2f` security-key signature algorithms (`sk-ssh-ed25519@openssh.com`,
/// `sk-ecdsa-sha2-nistp256@openssh.com`), use [`encode_ssh_sk_signature_blob`].
///
/// # Errors
///
/// Returns [`SshError::Wire`] if `signature_algorithm` is not a valid non-SK SSH algorithm name,
/// if `signature_payload` is empty, or if encoding fails.
pub fn encode_ssh_signature_blob(
    signature_algorithm: &str,
    signature_payload: &[u8],
) -> Result<Vec<u8>, SshError> {
    validate_algorithm_name(signature_algorithm)?;
    if is_sk_signature_algorithm(signature_algorithm) {
        return Err(SshError::Wire(
            "OpenSSH SK signature blobs require flags and counter via encode_ssh_sk_signature_blob",
        ));
    }
    if signature_payload.is_empty() {
        return Err(SshError::Wire("SSH signature payload must not be empty"));
    }
    let mut w = SshWireWriter::new();
    w.write_bytes(signature_algorithm.as_bytes())?;
    w.write_bytes(signature_payload)?;
    Ok(w.into_bytes())
}

/// Encode a canonical OpenSSH `PROTOCOL.u2f` security-key SSH signature wire blob
/// (`string <signature_algorithm> || string <signature_payload> || byte <flags> || uint32 <counter>`).
///
/// # Errors
///
/// Returns [`SshError::Wire`] if `signature_algorithm` is not a supported OpenSSH SK signature
/// algorithm (`sk-ssh-ed25519@openssh.com` or `sk-ecdsa-sha2-nistp256@openssh.com`), if
/// `signature_payload` is empty, or if encoding fails.
pub fn encode_ssh_sk_signature_blob(
    signature_algorithm: &str,
    signature_payload: &[u8],
    sk_metadata: SshSkSignatureMetadata,
) -> Result<Vec<u8>, SshError> {
    if !is_sk_signature_algorithm(signature_algorithm) {
        return Err(SshError::Wire(
            "encode_ssh_sk_signature_blob requires an OpenSSH SK signature algorithm",
        ));
    }
    if signature_payload.is_empty() {
        return Err(SshError::Wire("SSH signature payload must not be empty"));
    }
    let mut w = SshWireWriter::new();
    w.write_bytes(signature_algorithm.as_bytes())?;
    w.write_bytes(signature_payload)?;
    w.write_u8(sk_metadata.flags);
    w.write_u32(sk_metadata.counter);
    Ok(w.into_bytes())
}

/// Decode and structurally validate an RFC 4253 / RFC 8332 / OpenSSH `PROTOCOL.u2f` SSH signature
/// wire blob, enforcing the mandatory `byte flags || uint32 counter` trailer for OpenSSH SK
/// signature algorithms (`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`) and
/// strict 2-string framing for all non-SK algorithms.
pub(crate) fn parse_ssh_signature_blob(
    raw: &[u8],
    max_payload_bytes: usize,
) -> Result<ParsedSshSignature<'_>, SshError> {
    let mut r = SshWireReader::new(raw);
    let alg = r
        .read_utf8_bounded(64)
        .map_err(|_| SshError::Wire("malformed SSH signature algorithm"))?;
    validate_algorithm_name(alg)?;
    let payload = r
        .read_bytes_bounded(max_payload_bytes)
        .map_err(|_| SshError::Wire("malformed SSH signature payload"))?;
    if payload.is_empty() {
        return Err(SshError::Wire("SSH signature payload must not be empty"));
    }
    let sk_metadata = if is_sk_signature_algorithm(alg) {
        let flags = r
            .read_u8()
            .map_err(|_| SshError::Wire("malformed OpenSSH SK signature flags"))?;
        let counter = r
            .read_u32()
            .map_err(|_| SshError::Wire("malformed OpenSSH SK signature counter"))?;
        Some(SshSkSignatureMetadata { flags, counter })
    } else {
        None
    };
    r.finish()
        .map_err(|_| SshError::Wire("trailing bytes in SSH signature blob"))?;
    Ok(ParsedSshSignature {
        algorithm: alg,
        payload,
        sk_metadata,
    })
}

/// Validate a plain (non-certificate) SSH public-key wire blob against strict RFC 4253 / RFC 5656 /
/// RFC 8709 / OpenSSH `PROTOCOL.u2f` structural rules, returning its leading wire key type.
///
/// Rejects unsupported key types, wrong Ed25519 key lengths, empty FIDO/SK application strings,
/// mismatched or compressed SEC1 ECDSA points, non-canonical/even/weak (`< 2048`-bit) or oversized
/// (`> 8192`-bit) RSA `mpint` parameters, and trailing bytes.
pub(crate) fn validate_plain_public_key_blob(blob: &[u8]) -> Result<&str, SshError> {
    if blob.is_empty() || blob.len() > MAX_HOST_CERT_BYTES {
        return Err(SshError::Wire(
            "SSH public-key blob is empty or exceeds 16 KiB ceiling",
        ));
    }
    let mut r = SshWireReader::new(blob);
    let key_type = r
        .read_utf8_bounded(64)
        .map_err(|_| SshError::Wire("malformed leading SSH key-type string"))?;
    validate_algorithm_name(key_type)?;
    match key_type {
        "ssh-ed25519" => {
            let pk = r
                .read_bytes_bounded(64)
                .map_err(|_| SshError::Wire("malformed ed25519 public key"))?;
            if pk.len() != 32 {
                return Err(SshError::Wire("ed25519 public key must be 32 bytes"));
            }
        }
        "sk-ssh-ed25519@openssh.com" => {
            let pk = r
                .read_bytes_bounded(64)
                .map_err(|_| SshError::Wire("malformed sk-ed25519 public key"))?;
            if pk.len() != 32 {
                return Err(SshError::Wire("sk-ed25519 public key must be 32 bytes"));
            }
            let app = r
                .read_utf8_bounded(256)
                .map_err(|_| SshError::Wire("malformed sk-ed25519 application string"))?;
            if app.is_empty() {
                return Err(SshError::Wire(
                    "sk-ed25519 application string must not be empty",
                ));
            }
        }
        "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" => {
            let (expected_curve, expected_point_len) = match key_type {
                "ecdsa-sha2-nistp256" => ("nistp256", 65usize),
                "ecdsa-sha2-nistp384" => ("nistp384", 97usize),
                _ => ("nistp521", 133usize),
            };
            let curve = r
                .read_utf8_bounded(32)
                .map_err(|_| SshError::Wire("malformed ecdsa curve identifier"))?;
            if curve != expected_curve {
                return Err(SshError::Wire(
                    "ecdsa public-key curve does not match wire key type",
                ));
            }
            let point = r
                .read_bytes_bounded(256)
                .map_err(|_| SshError::Wire("malformed ecdsa public point"))?;
            if point.len() != expected_point_len || point[0] != 0x04 {
                return Err(SshError::Wire(
                    "ecdsa public point must be an uncompressed SEC1 point matching curve size",
                ));
            }
        }
        "sk-ecdsa-sha2-nistp256@openssh.com" => {
            let curve = r
                .read_utf8_bounded(32)
                .map_err(|_| SshError::Wire("malformed sk-ecdsa curve identifier"))?;
            if curve != "nistp256" {
                return Err(SshError::Wire("sk-ecdsa curve must be nistp256"));
            }
            let point = r
                .read_bytes_bounded(256)
                .map_err(|_| SshError::Wire("malformed sk-ecdsa public point"))?;
            if point.len() != 65 || point[0] != 0x04 {
                return Err(SshError::Wire(
                    "sk-ecdsa public point must be an uncompressed 65-byte SEC1 nistp256 point",
                ));
            }
            let app = r
                .read_utf8_bounded(256)
                .map_err(|_| SshError::Wire("malformed sk-ecdsa application string"))?;
            if app.is_empty() {
                return Err(SshError::Wire(
                    "sk-ecdsa application string must not be empty",
                ));
            }
        }
        "ssh-rsa" => {
            let e = r
                .read_bytes_bounded(64)
                .map_err(|_| SshError::Wire("malformed rsa exponent"))?;
            let n = r
                .read_bytes_bounded(1025)
                .map_err(|_| SshError::Wire("malformed rsa modulus"))?;
            let e_bits = validate_positive_mpint_bit_len(e).map_err(SshError::Wire)?;
            let n_bits = validate_positive_mpint_bit_len(n).map_err(SshError::Wire)?;
            if e_bits < 2 || e.last().is_none_or(|&last| last & 1 == 0) {
                return Err(SshError::Wire(
                    "rsa public exponent must be an odd integer >= 3",
                ));
            }
            if n_bits < MIN_RSA_MODULUS_BITS {
                return Err(SshError::Wire(
                    "rsa modulus is below 2048-bit minimum strength",
                ));
            }
            if n_bits > MAX_RSA_MODULUS_BITS {
                return Err(SshError::Wire(
                    "rsa modulus exceeds 8192-bit maximum strength",
                ));
            }
            if n.last().is_none_or(|&last| last & 1 == 0) {
                return Err(SshError::Wire("rsa modulus must be odd"));
            }
        }
        _ => {
            return Err(SshError::Wire(
                "unsupported plain SSH public-key wire algorithm",
            ));
        }
    }
    r.finish()
        .map_err(|_| SshError::Wire("trailing bytes in SSH public-key blob"))?;
    Ok(key_type)
}

/// Extract and validate the leading RFC 4251 length-prefixed SSH key-type identifier from a
/// public-key or certificate wire blob.
///
/// # Errors
///
/// Returns [`SshError::Wire`] if the blob is malformed, has an invalid algorithm name, or carries
/// no key payload bytes following the type string.
pub fn extract_ssh_key_type(blob: &[u8]) -> Result<&str, SshError> {
    let mut r = SshWireReader::new(blob);
    let key_type = r
        .read_utf8_bounded(64)
        .map_err(|_| SshError::Wire("malformed leading SSH key-type string"))?;
    validate_algorithm_name(key_type)?;
    if r.remaining() == 0 {
        return Err(SshError::Wire(
            "SSH public-key blob missing key payload after type identifier",
        ));
    }
    Ok(key_type)
}

/// Parsed OpenSSH certificate v01 (`PROTOCOL.certkeys`) wire structure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenSshCertificate {
    /// Certificate wire key-type identifier (for example `"ssh-ed25519-cert-v01@openssh.com"`).
    pub cert_algorithm: String,
    /// Certificate nonce bytes.
    pub nonce: Vec<u8>,
    /// Reconstructed subject public-key wire blob (`string <plain-key-type> || <key fields>`)
    /// matching the key that signs the SSH exchange hash (`H`).
    pub subject_public_key_blob: Vec<u8>,
    /// Certificate serial number.
    pub serial: u64,
    /// Certificate type (`1` = user, `2` = host).
    pub cert_type: u32,
    /// Human-readable certificate key identifier.
    pub key_id: String,
    /// Valid principals embedded in the certificate.
    pub valid_principals: Vec<String>,
    /// Inclusive validity start timestamp (Unix seconds).
    pub valid_after: u64,
    /// Exclusive validity end timestamp (Unix seconds).
    pub valid_before: u64,
    /// Parsed critical option names (`(name, data)`).
    pub critical_options: Vec<(String, Vec<u8>)>,
    /// Parsed extension names (`(name, data)`).
    pub extensions: Vec<(String, Vec<u8>)>,
    /// Issuing CA public key wire blob.
    pub signature_key: Vec<u8>,
    /// SHA-512 digest of `signature_key`.
    pub signature_key_sha512: Sha512Digest,
    /// Exact prefix of the wire certificate covered by `signature`.
    pub signed_bytes: Vec<u8>,
    /// Validated SSH signature algorithm embedded inside `signature` (for example `"ssh-ed25519"`,
    /// `"ecdsa-sha2-nistp384"`, `"rsa-sha2-512"`, or `"rsa-sha2-256"`).
    pub signature_algorithm: String,
    /// Raw signature wire blob (`string <signature_algorithm> || string <payload>`).
    pub signature: Vec<u8>,
}

impl OpenSshCertificate {
    /// Parse and strictly validate an OpenSSH certificate v01 wire blob.
    ///
    /// # Errors
    ///
    /// Returns role-neutral [`SshError::Wire`] if the blob exceeds [`MAX_HOST_CERT_BYTES`], uses
    /// an unsupported certificate type, has malformed fields, has non-empty reserved bytes, or
    /// contains trailing data. Callers enforcing host-certificate or user-certificate policy map
    /// wire parse errors into [`SshError::HostCertificateInvalid`] or [`SshError::Validation`]
    /// respectively.
    pub fn parse(raw: &[u8]) -> Result<Self, SshError> {
        Self::parse_inner(raw).map_err(SshError::Wire)
    }

    pub(crate) fn parse_inner(raw: &[u8]) -> Result<Self, &'static str> {
        if raw.is_empty() || raw.len() > MAX_HOST_CERT_BYTES {
            return Err("OpenSSH certificate blob is empty or exceeds 16 KiB ceiling");
        }
        let mut r = SshWireReader::new(raw);
        let cert_algorithm = r
            .read_utf8_bounded(64)
            .map_err(|_| "malformed cert algorithm")?
            .to_owned();
        if !ADMITTED_CERT_TYPES.contains(&cert_algorithm.as_str()) {
            return Err("unsupported OpenSSH certificate algorithm");
        }
        let nonce = r
            .read_bytes_bounded(256)
            .map_err(|_| "malformed cert nonce")?
            .to_vec();
        if nonce.len() < 16 {
            return Err("OpenSSH certificate nonce must be at least 16 bytes");
        }

        // Consume algorithm-specific public key fields per OpenSSH PROTOCOL.certkeys and
        // reconstruct the exact plain subject public-key wire blob that signs exchange hash H.
        let mut subj = SshWireWriter::new();
        match cert_algorithm.as_str() {
            "ssh-ed25519-cert-v01@openssh.com" => {
                let pk = r
                    .read_bytes_bounded(64)
                    .map_err(|_| "malformed ed25519 pubkey")?;
                if pk.len() != 32 {
                    return Err("ed25519 certificate public key must be 32 bytes");
                }
                subj.write_bytes(b"ssh-ed25519")
                    .and_then(|()| subj.write_bytes(pk))
                    .map_err(|_| "failed to encode ed25519 subject key")?;
            }
            "sk-ssh-ed25519-cert-v01@openssh.com" => {
                let pk = r
                    .read_bytes_bounded(64)
                    .map_err(|_| "malformed sk-ed25519 pubkey")?;
                if pk.len() != 32 {
                    return Err("sk-ed25519 certificate public key must be 32 bytes");
                }
                let app = r
                    .read_utf8_bounded(256)
                    .map_err(|_| "malformed sk application")?;
                if app.is_empty() {
                    return Err("sk-ed25519 certificate application string must not be empty");
                }
                subj.write_bytes(b"sk-ssh-ed25519@openssh.com")
                    .and_then(|()| subj.write_bytes(pk))
                    .and_then(|()| subj.write_bytes(app.as_bytes()))
                    .map_err(|_| "failed to encode sk-ed25519 subject key")?;
            }
            "ecdsa-sha2-nistp256-cert-v01@openssh.com"
            | "ecdsa-sha2-nistp384-cert-v01@openssh.com"
            | "ecdsa-sha2-nistp521-cert-v01@openssh.com" => {
                let (expected_curve, plain_type, expected_point_len): (&str, &[u8], usize) =
                    match cert_algorithm.as_str() {
                        "ecdsa-sha2-nistp256-cert-v01@openssh.com" => {
                            ("nistp256", b"ecdsa-sha2-nistp256", 65)
                        }
                        "ecdsa-sha2-nistp384-cert-v01@openssh.com" => {
                            ("nistp384", b"ecdsa-sha2-nistp384", 97)
                        }
                        _ => ("nistp521", b"ecdsa-sha2-nistp521", 133),
                    };
                let curve = r
                    .read_utf8_bounded(32)
                    .map_err(|_| "malformed ecdsa curve")?;
                if curve != expected_curve {
                    return Err("ecdsa certificate curve does not match key algorithm");
                }
                let point = r
                    .read_bytes_bounded(256)
                    .map_err(|_| "malformed ecdsa point")?;
                // Enforce uncompressed SEC1 point encoding (`0x04 || X || Y`) matching the exact
                // curve byte length; compressed SEC1 points (RFC 5656 §3.1) are rejected by
                // structural policy.
                if point.len() != expected_point_len || point[0] != 0x04 {
                    return Err(
                        "ecdsa certificate public point must be an uncompressed SEC1 point matching the curve size",
                    );
                }
                subj.write_bytes(plain_type)
                    .and_then(|()| subj.write_bytes(curve.as_bytes()))
                    .and_then(|()| subj.write_bytes(point))
                    .map_err(|_| "failed to encode ecdsa subject key")?;
            }
            "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com" => {
                let curve = r
                    .read_utf8_bounded(32)
                    .map_err(|_| "malformed sk-ecdsa curve")?;
                if curve != "nistp256" {
                    return Err("sk-ecdsa-sha2-nistp256 certificate curve must be nistp256");
                }
                let point = r
                    .read_bytes_bounded(256)
                    .map_err(|_| "malformed sk-ecdsa point")?;
                // Enforce uncompressed SEC1 nistp256 point encoding (`0x04 || X || Y`, 65 bytes).
                if point.len() != 65 || point[0] != 0x04 {
                    return Err(
                        "sk-ecdsa certificate public point must be an uncompressed 65-byte SEC1 nistp256 point",
                    );
                }
                let app = r
                    .read_utf8_bounded(256)
                    .map_err(|_| "malformed sk application")?;
                if app.is_empty() {
                    return Err("sk-ecdsa certificate application string must not be empty");
                }
                subj.write_bytes(b"sk-ecdsa-sha2-nistp256@openssh.com")
                    .and_then(|()| subj.write_bytes(curve.as_bytes()))
                    .and_then(|()| subj.write_bytes(point))
                    .and_then(|()| subj.write_bytes(app.as_bytes()))
                    .map_err(|_| "failed to encode sk-ecdsa subject key")?;
            }
            "ssh-rsa-cert-v01@openssh.com" => {
                let e = r
                    .read_bytes_bounded(64)
                    .map_err(|_| "malformed rsa exponent")?;
                let n = r
                    .read_bytes_bounded(1025)
                    .map_err(|_| "malformed rsa modulus")?;
                let e_bits = validate_positive_mpint_bit_len(e)?;
                let n_bits = validate_positive_mpint_bit_len(n)?;
                if e_bits < 2 || e.last().is_none_or(|&last| last & 1 == 0) {
                    return Err("rsa certificate public exponent must be an odd integer >= 3");
                }
                if n_bits < MIN_RSA_MODULUS_BITS {
                    return Err("rsa certificate modulus is below 2048-bit minimum strength");
                }
                if n_bits > MAX_RSA_MODULUS_BITS {
                    return Err("rsa certificate modulus exceeds 8192-bit maximum strength");
                }
                if n.last().is_none_or(|&last| last & 1 == 0) {
                    return Err("rsa certificate modulus must be odd");
                }
                subj.write_bytes(b"ssh-rsa")
                    .and_then(|()| subj.write_bytes(e))
                    .and_then(|()| subj.write_bytes(n))
                    .map_err(|_| "failed to encode rsa subject key")?;
            }
            _ => {
                return Err("unsupported OpenSSH certificate algorithm");
            }
        }
        let subject_public_key_blob = subj.into_bytes();

        let serial = r.read_u64().map_err(|_| "malformed cert serial")?;
        let cert_type = r.read_u32().map_err(|_| "malformed cert type")?;
        let key_id = r
            .read_utf8_bounded(MAX_CERT_TEXT_BYTES)
            .map_err(|_| "malformed cert key_id")?
            .to_owned();

        let principals_blob = r
            .read_bytes_bounded(4096)
            .map_err(|_| "malformed principals section")?;
        let valid_principals = parse_principals(principals_blob)?;

        let valid_after = r.read_u64().map_err(|_| "malformed valid_after")?;
        let valid_before = r.read_u64().map_err(|_| "malformed valid_before")?;

        let crit_blob = r
            .read_bytes_bounded(4096)
            .map_err(|_| "malformed critical options")?;
        let critical_options = parse_option_pairs(crit_blob)?;

        let ext_blob = r
            .read_bytes_bounded(4096)
            .map_err(|_| "malformed extensions")?;
        let extensions = parse_option_pairs(ext_blob)?;

        let reserved = r
            .read_bytes_bounded(64)
            .map_err(|_| "malformed reserved field")?;
        if !reserved.is_empty() {
            return Err("OpenSSH certificate reserved field must be empty");
        }

        let signature_key = r
            .read_bytes_bounded(2048)
            .map_err(|_| "malformed signature_key")?
            .to_vec();
        if signature_key.is_empty() {
            return Err("OpenSSH certificate signature_key must not be empty");
        }
        let ca_key_type = validate_plain_public_key_blob(&signature_key)
            .map_err(|_| "OpenSSH certificate signature_key must be a valid plain public key")?;
        let signed_end = r.position();
        let signed_bytes = raw[..signed_end].to_vec();

        let signature = r
            .read_bytes_bounded(2048)
            .map_err(|_| "malformed cert signature")?
            .to_vec();
        if signature.is_empty() {
            return Err("OpenSSH certificate signature must not be empty");
        }
        let parsed_ca_sig = parse_ssh_signature_blob(&signature, 2048)
            .map_err(|_| "malformed OpenSSH certificate signature blob")?;
        let ca_sig_alg = parsed_ca_sig.algorithm;
        let ca_sig_allowed = match ca_key_type {
            "ssh-ed25519" => ca_sig_alg == "ssh-ed25519",
            "ecdsa-sha2-nistp384" => ca_sig_alg == "ecdsa-sha2-nistp384",
            "ssh-rsa" => matches!(ca_sig_alg, "rsa-sha2-512" | "rsa-sha2-256"),
            _ => false,
        };
        if !ca_sig_allowed {
            return Err("unsupported OpenSSH CA key type or signature algorithm");
        }
        let signature_algorithm = ca_sig_alg.to_owned();
        r.finish()
            .map_err(|_| "trailing bytes in OpenSSH certificate")?;

        let signature_key_sha512 =
            try_sha512(&signature_key).map_err(|_| "failed to hash CA signature key")?;

        Ok(Self {
            cert_algorithm,
            nonce,
            subject_public_key_blob,
            serial,
            cert_type,
            key_id,
            valid_principals,
            valid_after,
            valid_before,
            critical_options,
            extensions,
            signature_key,
            signature_key_sha512,
            signed_bytes,
            signature_algorithm,
            signature,
        })
    }

    /// Encode an `ssh-ed25519-cert-v01@openssh.com` wire blob from structured fields (useful for
    /// deterministic provisioning and conformance fixtures).
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Wire`] if any encoded component exceeds wire ceilings.
    #[expect(
        clippy::too_many_arguments,
        reason = "OpenSSH certificate v01 wire encoding requires explicit nonce, key, serial, type, key_id, principals, validity, options, CA key, and signature"
    )]
    pub fn encode_ed25519_cert_v01(
        nonce: &[u8],
        subject_pubkey: &[u8; 32],
        serial: u64,
        cert_type: u32,
        key_id: &str,
        valid_principals: &[&str],
        valid_after: u64,
        valid_before: u64,
        critical_options: &[(&str, &[u8])],
        extensions: &[(&str, &[u8])],
        signature_key: &[u8],
        signature: &[u8],
    ) -> Result<Vec<u8>, SshError> {
        let mut w = SshWireWriter::new();
        w.write_bytes(b"ssh-ed25519-cert-v01@openssh.com")?;
        w.write_bytes(nonce)?;
        w.write_bytes(subject_pubkey)?;
        w.write_u64(serial);
        w.write_u32(cert_type);
        w.write_bytes(key_id.as_bytes())?;

        let mut p_w = SshWireWriter::new();
        for p in valid_principals {
            p_w.write_bytes(p.as_bytes())?;
        }
        w.write_bytes(&p_w.into_bytes())?;

        w.write_u64(valid_after);
        w.write_u64(valid_before);

        w.write_bytes(&encode_option_pairs(critical_options)?)?;
        w.write_bytes(&encode_option_pairs(extensions)?)?;
        w.write_bytes(&[])?; // reserved
        w.write_bytes(signature_key)?;
        w.write_bytes(signature)?;
        Ok(w.into_bytes())
    }
}

fn encode_option_pairs(pairs: &[(&str, &[u8])]) -> Result<Vec<u8>, SshError> {
    let mut w = SshWireWriter::new();
    for (k, v) in pairs {
        w.write_bytes(k.as_bytes())?;
        w.write_bytes(v)?;
    }
    Ok(w.into_bytes())
}

fn parse_principals(blob: &[u8]) -> Result<Vec<String>, &'static str> {
    let mut r = SshWireReader::new(blob);
    let mut out = Vec::new();
    while r.remaining() > 0 {
        if out.len() == MAX_HOST_CERT_PRINCIPALS {
            return Err("OpenSSH certificate exceeds maximum principal count");
        }
        let p = r
            .read_utf8_bounded(MAX_CERT_TEXT_BYTES)
            .map_err(|_| "malformed certificate principal")?;
        if p.is_empty() || p.contains('*') || !p.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
            return Err("certificate principal must be non-empty non-wildcard printable ASCII");
        }
        out.push(p.to_owned());
    }
    Ok(out)
}

fn parse_option_pairs(blob: &[u8]) -> Result<Vec<(String, Vec<u8>)>, &'static str> {
    let mut r = SshWireReader::new(blob);
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    while r.remaining() > 0 {
        if out.len() == 32 {
            return Err("certificate exceeds maximum option count");
        }
        let name = r
            .read_utf8_bounded(MAX_CERT_TEXT_BYTES)
            .map_err(|_| "malformed certificate option name")?;
        if name.is_empty() {
            return Err("certificate option name must not be empty");
        }
        if let Some((prev_name, _)) = out.last()
            && name.as_bytes() <= prev_name.as_bytes()
        {
            return Err(
                "certificate option names must be unique and in strictly increasing lexical order",
            );
        }
        let data = r
            .read_bytes_bounded(1024)
            .map_err(|_| "malformed certificate option data")?;
        out.push((name.to_owned(), data.to_vec()));
    }
    Ok(out)
}

/// Cryptographic verifier hook for OpenSSH Host CA certificate signatures.
pub trait SshHostCaVerifier {
    /// Verify `signature` over `signed_bytes` using the issuing Host CA `ca_key_blob` under the
    /// structurally validated `signature_algorithm`.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::HostCertificateInvalid`] if signature verification fails.
    fn verify_host_cert_signature(
        &self,
        ca_key_blob: &[u8],
        signature_algorithm: &str,
        signed_bytes: &[u8],
        signature: &[u8],
    ) -> Result<(), SshError>;
}

/// Authorization policy binding an OpenSSH Host CA [`SshHostCaPolicy::expected_principal`] to
/// the concrete [`crate::transport::SshEndpoint::host`] being dialed.
///
/// Certificate `valid_principals` matching itself remains exact byte-for-byte equality against
/// `expected_principal`; this binding prevents silently pairing an endpoint with an unrelated
/// host-certificate principal unless an explicit alias authorization binds the two.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum SshHostPrincipalBinding {
    /// Default fail-closed binding: `expected_principal` must match `endpoint.host()` under
    /// [`host_matches_principal`].
    #[default]
    MatchEndpoint,
    /// Explicit alias binding permitting a distinct `expected_principal` only when
    /// `authorized_endpoint_host` matches `endpoint.host()` under [`host_matches_principal`].
    ExplicitAlias {
        /// Authorized target endpoint host (hostname or IP literal without brackets) permitted to
        /// present a host certificate for `expected_principal`.
        authorized_endpoint_host: String,
    },
}

/// Compare an SSH endpoint host (`endpoint.host()`) against a configured host principal or
/// explicit alias host.
///
/// When both inputs parse as [`std::net::IpAddr`], compares canonical parsed addresses so
/// equivalent IPv6 representations (for example `2001:0db8::1` and `2001:db8::1`) match.
/// Otherwise compares non-empty strings using ASCII case-insensitive equality.
#[must_use]
pub fn host_matches_principal(endpoint_host: &str, principal: &str) -> bool {
    if endpoint_host.is_empty() {
        return false;
    }
    if let (Ok(a), Ok(b)) = (
        endpoint_host.parse::<std::net::IpAddr>(),
        principal.parse::<std::net::IpAddr>(),
    ) {
        return a == b;
    }
    endpoint_host.eq_ignore_ascii_case(principal)
}

const ZERO_SHA512_DIGEST: Sha512Digest = Sha512Digest::from_bytes([0u8; 64]);

/// Core revocation decision shared by [`SshHostCaRevocations::is_revoked`] and formal proofs.
///
/// Serial `0` is an unnumbered OpenSSH certificate sentinel (`PROTOCOL.certkeys`) and never
/// matches a serial-revocation entry; subject-key SHA-512 revocation applies unconditionally
/// (including serial `0`) for any non-all-zero digest.
pub(crate) fn check_revocation_entries<S, K>(
    serial: u64,
    subject_key_sha512: &Sha512Digest,
    mut revoked_serials: S,
    mut revoked_subject_keys: K,
) -> bool
where
    S: Iterator<Item = u64>,
    K: Iterator<Item = Sha512Digest>,
{
    let serial_revoked = serial != 0 && revoked_serials.any(|rev| rev == serial);
    let key_revoked = *subject_key_sha512 != ZERO_SHA512_DIGEST
        && revoked_subject_keys.any(|rev| rev == *subject_key_sha512);
    serial_revoked || key_revoked
}

/// Offline OpenSSH host-certificate revocation set enforced prior to invoking
/// [`SshHostCaVerifier`].
///
/// Mirrors OpenSSH KRL revocation semantics: certificate serial `0` cannot be revoked by serial
/// (use [`Self::revoked_subject_key_sha512`] to revoke certificates carrying serial `0` or to
/// revoke every certificate issued for a compromised subject key).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SshHostCaRevocations {
    /// Non-zero revoked OpenSSH certificate serial numbers issued by the pinned Host CA
    /// (`<= MAX_HOST_CA_REVOKED_SERIALS`).
    pub revoked_serials: BTreeSet<u64>,
    /// Non-all-zero revoked plain subject public-key SHA-512 digests
    /// (`<= MAX_HOST_CA_REVOKED_KEY_DIGESTS`).
    pub revoked_subject_key_sha512: BTreeSet<Sha512Digest>,
}

impl SshHostCaRevocations {
    /// Validate revocation-set bounds and invariants.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Validation`] if either set exceeds its configured ceiling, contains
    /// serial `0`, or contains an all-zero subject-key SHA-512 digest.
    pub fn validate(&self) -> Result<(), SshError> {
        if self.revoked_serials.len() > MAX_HOST_CA_REVOKED_SERIALS {
            return Err(SshError::Validation(
                "SSH Host CA revoked_serials exceeds MAX_HOST_CA_REVOKED_SERIALS",
            ));
        }
        if self.revoked_serials.contains(&0) {
            return Err(SshError::Validation(
                "SSH Host CA revoked certificate serial must be non-zero",
            ));
        }
        if self.revoked_subject_key_sha512.len() > MAX_HOST_CA_REVOKED_KEY_DIGESTS {
            return Err(SshError::Validation(
                "SSH Host CA revoked_subject_key_sha512 exceeds MAX_HOST_CA_REVOKED_KEY_DIGESTS",
            ));
        }
        if self
            .revoked_subject_key_sha512
            .iter()
            .any(|d| d.as_bytes().iter().all(|&b| b == 0))
        {
            return Err(SshError::Validation(
                "SSH Host CA revoked subject-key digest must not be all-zero",
            ));
        }
        Ok(())
    }

    /// Returns `true` if `serial` or `subject_key_sha512` is revoked by this set.
    #[must_use]
    pub fn is_revoked(&self, serial: u64, subject_key_sha512: &Sha512Digest) -> bool {
        check_revocation_entries(
            serial,
            subject_key_sha512,
            self.revoked_serials.iter().copied(),
            self.revoked_subject_key_sha512.iter().copied(),
        )
    }
}

/// Pinned OpenSSH Host CA policy for host-certificate verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshHostCaPolicy {
    /// SHA-512 digest of the pre-enrolled Host CA public-key wire blob.
    pub ca_key_sha512: Sha512Digest,
    /// Exact canonical target hostname principal required inside `valid_principals`.
    pub expected_principal: String,
    /// Binding policy enforcing consistency between `expected_principal` and the dialed
    /// [`crate::transport::SshEndpoint::host`].
    pub principal_binding: SshHostPrincipalBinding,
    /// Maximum permitted certificate validity duration (`<= MAX_HOST_CERT_VALIDITY_SECS`).
    pub max_cert_validity_secs: u64,
    /// Conservative clock uncertainty margin in seconds applied at both window boundaries
    /// (`<= MAX_CLOCK_UNCERTAINTY_SECS` and strictly satisfying
    /// `2 * clock_uncertainty_secs < max_cert_validity_secs`).
    pub clock_uncertainty_secs: u64,
    /// Explicit offline revocation entries checked before cryptographic CA signature verification.
    pub revocations: SshHostCaRevocations,
}

impl SshHostCaPolicy {
    /// Validate this Host CA policy.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Validation`] if the CA digest is all-zero, the principal or explicit
    /// alias host is invalid, validity duration exceeds [`MAX_HOST_CERT_VALIDITY_SECS`], or
    /// `clock_uncertainty_secs` exceeds [`MAX_CLOCK_UNCERTAINTY_SECS`] or makes every permitted
    /// certificate window unsatisfiable (`2 * clock_uncertainty_secs >= max_cert_validity_secs`).
    pub fn validate(&self) -> Result<(), SshError> {
        if self.ca_key_sha512.as_bytes().iter().all(|&b| b == 0) {
            return Err(SshError::Validation(
                "pinned SSH Host CA digest must not be all-zero",
            ));
        }
        if self.expected_principal.is_empty()
            || self.expected_principal.len() > MAX_CERT_TEXT_BYTES
            || self.expected_principal.contains('*')
            || !self
                .expected_principal
                .bytes()
                .all(|b| (0x21..=0x7E).contains(&b))
        {
            return Err(SshError::Validation(
                "SSH Host CA expected_principal must be non-empty non-wildcard printable ASCII",
            ));
        }
        if let SshHostPrincipalBinding::ExplicitAlias {
            authorized_endpoint_host,
        } = &self.principal_binding
            && (authorized_endpoint_host.is_empty()
                || authorized_endpoint_host.len() > MAX_CERT_TEXT_BYTES
                || authorized_endpoint_host.contains('*')
                || authorized_endpoint_host.contains('[')
                || authorized_endpoint_host.contains(']')
                || !authorized_endpoint_host
                    .bytes()
                    .all(|b| (0x21..=0x7E).contains(&b)))
        {
            return Err(SshError::Validation(
                "SSH Host CA explicit alias host must be non-empty non-wildcard printable ASCII without brackets",
            ));
        }
        if self.max_cert_validity_secs == 0
            || self.max_cert_validity_secs > MAX_HOST_CERT_VALIDITY_SECS
        {
            return Err(SshError::Validation(
                "SSH Host CA max_cert_validity_secs must be within 1..=MAX_HOST_CERT_VALIDITY_SECS",
            ));
        }
        if self.clock_uncertainty_secs > MAX_CLOCK_UNCERTAINTY_SECS {
            return Err(SshError::Validation(
                "SSH Host CA clock_uncertainty_secs must not exceed MAX_CLOCK_UNCERTAINTY_SECS",
            ));
        }
        if self.clock_uncertainty_secs.saturating_mul(2) >= self.max_cert_validity_secs {
            return Err(SshError::Validation(
                "SSH Host CA 2 * clock_uncertainty_secs must be strictly less than max_cert_validity_secs",
            ));
        }
        self.revocations.validate()?;
        Ok(())
    }

    /// Validate this Host CA policy and verify that `endpoint_host` is authorized by
    /// `self.principal_binding`.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Validation`] if policy validation fails or `endpoint_host` does not
    /// satisfy `self.principal_binding`.
    pub fn validate_for_endpoint_host(&self, endpoint_host: &str) -> Result<(), SshError> {
        self.validate()?;
        match &self.principal_binding {
            SshHostPrincipalBinding::MatchEndpoint => {
                if !host_matches_principal(endpoint_host, &self.expected_principal) {
                    return Err(SshError::Validation(
                        "SSH Host CA expected_principal does not match target endpoint host",
                    ));
                }
            }
            SshHostPrincipalBinding::ExplicitAlias {
                authorized_endpoint_host,
            } => {
                if !host_matches_principal(endpoint_host, authorized_endpoint_host) {
                    return Err(SshError::Validation(
                        "SSH Host CA explicit alias does not authorize target endpoint host",
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Zero-TOFU SSH host identity policy.
///
/// Trust-on-first-use (TOFU) and unconditional acceptance callbacks are structurally absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshHostIdentityPolicy {
    /// Pre-enrolled tenant/endpoint-bound SHA-512 digest of the SSH host public-key wire blob,
    /// bound to its declared plain wire key type (for example `"ssh-ed25519"`,
    /// `"ecdsa-sha2-nistp384"`, or `"ssh-rsa"`) so KEXINIT host-key offers are scoped to the
    /// pinned key family.
    PinnedHostKey {
        /// Declared plain SSH wire key type matching a non-certificate entry in
        /// [`crate::wire::SSH_HOST_KEY_BINDINGS`].
        wire_key_type: String,
        /// Expected SHA-512 digest of the host public key wire blob.
        expected_sha512: Sha512Digest,
    },
    /// Pre-enrolled OpenSSH Host CA root policy verifying an OpenSSH host certificate v01.
    PinnedHostCa(SshHostCaPolicy),
}

impl SshHostIdentityPolicy {
    /// Validate policy invariants.
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Validation`] on unsupported wire key types, all-zero digests, or
    /// invalid Host CA parameters.
    pub fn validate(&self) -> Result<(), SshError> {
        match self {
            Self::PinnedHostKey {
                wire_key_type,
                expected_sha512,
            } => {
                if !crate::wire::SSH_HOST_KEY_BINDINGS
                    .iter()
                    .any(|b| !b.is_certificate && b.wire_key_type == wire_key_type)
                {
                    return Err(SshError::Validation(
                        "pinned SSH host key wire_key_type is not a supported plain key type",
                    ));
                }
                if expected_sha512.as_bytes().iter().all(|&b| b == 0) {
                    return Err(SshError::Validation(
                        "pinned SSH host key digest must not be all-zero",
                    ));
                }
                Ok(())
            }
            Self::PinnedHostCa(ca) => ca.validate(),
        }
    }

    /// Validate policy invariants and verify endpoint-host binding for [`Self::PinnedHostCa`].
    ///
    /// # Errors
    ///
    /// Returns [`SshError::Validation`] on invalid policy parameters or endpoint/principal
    /// mismatch.
    pub fn validate_for_endpoint_host(&self, endpoint_host: &str) -> Result<(), SshError> {
        match self {
            Self::PinnedHostKey { .. } => self.validate(),
            Self::PinnedHostCa(ca) => ca.validate_for_endpoint_host(endpoint_host),
        }
    }

    /// Returns the expected pinned identity digest corresponding to `VerifiedTransportAppraisal`
    /// (`expected_sha512` for direct pins, or `ca_key_sha512` for Host CA pins).
    #[must_use]
    pub const fn appraisal_identity_digest(&self) -> Sha512Digest {
        match self {
            Self::PinnedHostKey {
                expected_sha512, ..
            } => *expected_sha512,
            Self::PinnedHostCa(ca) => ca.ca_key_sha512,
        }
    }

    /// Returns the configured conservative clock-uncertainty margin in seconds (`0` default for
    /// direct host-key pins because plain host keys have no certificate validity window, or
    /// `ca.clock_uncertainty_secs` for Host CA policies).
    ///
    /// When configuring [`crate::connector::SshConnectorConfig`] with a direct host-key pin,
    /// callers that require a non-zero conservative skew budget for step-bound credentials or
    /// short-lived user certificates should supply it explicitly via
    /// [`crate::connector::SshConnectorConfig::new_with_clock_uncertainty`] or
    /// [`crate::connector::SshConnectorConfig::with_clock_uncertainty_secs`].
    #[must_use]
    pub const fn clock_uncertainty_secs(&self) -> u64 {
        match self {
            Self::PinnedHostKey { .. } => 0,
            Self::PinnedHostCa(ca) => ca.clock_uncertainty_secs,
        }
    }
}

/// Check conservative certificate validity window `[valid_after, valid_before)` with clock
/// uncertainty `clock_uncertainty_secs` and maximum validity span `max_validity_secs`.
///
/// # Errors
///
/// Returns [`SshError::HostCertificateInvalid`] on inverted window, excessive lifetime, timestamp
/// arithmetic overflow/underflow, or when `[now - uncertainty, now + uncertainty]` falls outside
/// `[valid_after, valid_before)`.
pub fn check_cert_validity_window(
    valid_after: u64,
    valid_before: u64,
    max_validity_secs: u64,
    now_unix: u64,
    clock_uncertainty_secs: u64,
) -> Result<(), SshError> {
    if valid_before <= valid_after {
        return Err(SshError::HostCertificateInvalid(
            "host certificate validity window is inverted or empty",
        ));
    }
    let span = valid_before - valid_after;
    if span > max_validity_secs {
        return Err(SshError::HostCertificateInvalid(
            "host certificate validity span exceeds policy ceiling",
        ));
    }
    let earliest =
        now_unix
            .checked_sub(clock_uncertainty_secs)
            .ok_or(SshError::HostCertificateInvalid(
                "clock uncertainty underflow evaluating host certificate",
            ))?;
    let latest =
        now_unix
            .checked_add(clock_uncertainty_secs)
            .ok_or(SshError::HostCertificateInvalid(
                "clock uncertainty overflow evaluating host certificate",
            ))?;
    if earliest < valid_after || latest >= valid_before {
        return Err(SshError::HostCertificateInvalid(
            "host certificate is not yet valid or has expired",
        ));
    }
    Ok(())
}

/// Sealed verified SSH host identity produced exclusively by [`verify_host_identity`].
///
/// All fields are private so callers outside this crate cannot construct or mutate a verified
/// host identity without passing through [`verify_host_identity`]:
///
/// ```compile_fail
/// use munio_connector_ssh::VerifiedHostIdentity;
/// use munio_contracts::digest::Sha512Digest;
///
/// let _forged = VerifiedHostIdentity {
///     appraisal_digest: Sha512Digest::from_bytes([1u8; 64]),
///     wire_key_type: String::from("ssh-ed25519"),
///     exchange_hash_signer_blob: vec![1, 2, 3],
///     cert_validity_window: None,
/// };
/// ```
///
/// ```compile_fail
/// use munio_connector_ssh::VerifiedHostIdentity;
///
/// fn cannot_mutate(mut v: VerifiedHostIdentity) {
///     v.wire_key_type = String::from("ssh-ed25519");
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedHostIdentity {
    appraisal_digest: Sha512Digest,
    wire_key_type: String,
    exchange_hash_signer_blob: Vec<u8>,
    cert_validity_window: Option<(u64, u64, u64, u64)>,
}

impl VerifiedHostIdentity {
    /// Verified host identity SHA-512 digest matching
    /// [`SshHostIdentityPolicy::appraisal_identity_digest`].
    #[must_use]
    pub const fn appraisal_digest(&self) -> Sha512Digest {
        self.appraisal_digest
    }

    /// Leading SSH wire key or certificate type extracted from the presented blob.
    #[must_use]
    pub fn wire_key_type(&self) -> &str {
        &self.wire_key_type
    }

    /// Public-key wire blob that must sign the SSH exchange hash (`H`).
    ///
    /// For [`SshHostIdentityPolicy::PinnedHostKey`], this equals the presented host key blob;
    /// for [`SshHostIdentityPolicy::PinnedHostCa`], this equals the certificate's reconstructed
    /// subject public-key wire blob.
    #[must_use]
    pub fn exchange_hash_signer_blob(&self) -> &[u8] {
        &self.exchange_hash_signer_blob
    }

    /// Certificate validity bounds `(valid_after, valid_before, max_validity_secs,
    /// clock_uncertainty_secs)` when verified under [`SshHostIdentityPolicy::PinnedHostCa`], or
    /// `None` for direct host-key pins.
    #[must_use]
    pub const fn cert_validity_window(&self) -> Option<(u64, u64, u64, u64)> {
        self.cert_validity_window
    }
}

/// Verify a peer's presented SSH host key or host certificate blob against `policy` and return
/// a sealed [`VerifiedHostIdentity`] binding the appraisal digest, leading wire key type,
/// exchange-hash signer key blob, and (for Host CA certs) validity window.
///
/// Always validates `policy` first via [`SshHostIdentityPolicy::validate`] so misconfigured
/// policies fail closed even on direct public verification calls:
/// - Invalid `policy` returns [`SshError::Validation`].
/// - Missing or empty `presented_blob` returns [`SshError::UnknownHostIdentity`].
/// - Under [`SshHostIdentityPolicy::PinnedHostKey`], digest mismatch returns
///   [`SshError::HostKeyMismatch`], malformed leading wire type returns [`SshError::Wire`], and
///   presenting a certificate blob returns [`SshError::HostCertificateInvalid`].
/// - Under [`SshHostIdentityPolicy::PinnedHostCa`], untrusted CA returns
///   [`SshError::UnknownHostIdentity`], while wrong certificate type, missing principal, expired
///   window, unknown critical options, or failed CA signature return
///   [`SshError::HostCertificateInvalid`].
///
/// # Errors
///
/// Returns [`SshError::Validation`], [`SshError::UnknownHostIdentity`],
/// [`SshError::HostKeyMismatch`], [`SshError::HostCertificateInvalid`], or [`SshError::Wire`].
pub fn verify_host_identity<V: SshHostCaVerifier>(
    policy: &SshHostIdentityPolicy,
    presented_blob: Option<&[u8]>,
    now_unix: u64,
    ca_verifier: &V,
) -> Result<VerifiedHostIdentity, SshError> {
    policy.validate()?;
    let Some(blob) = presented_blob.filter(|b| !b.is_empty()) else {
        return Err(SshError::UnknownHostIdentity);
    };
    match policy {
        SshHostIdentityPolicy::PinnedHostKey {
            wire_key_type: expected_wire_key_type,
            expected_sha512,
        } => {
            let actual = try_sha512(blob).map_err(|_| SshError::HostKeyMismatch)?;
            if actual != *expected_sha512 {
                return Err(SshError::HostKeyMismatch);
            }
            let leading_type = extract_ssh_key_type(blob)?;
            if leading_type.ends_with("-cert-v01@openssh.com") {
                return Err(SshError::HostCertificateInvalid(
                    "OpenSSH certificate presented under PinnedHostKey policy",
                ));
            }
            let wire_key_type = validate_plain_public_key_blob(blob)?.to_owned();
            if wire_key_type != *expected_wire_key_type {
                return Err(SshError::HostKeyMismatch);
            }
            Ok(VerifiedHostIdentity {
                appraisal_digest: actual,
                wire_key_type,
                exchange_hash_signer_blob: blob.to_vec(),
                cert_validity_window: None,
            })
        }
        SshHostIdentityPolicy::PinnedHostCa(ca_policy) => {
            let cert =
                OpenSshCertificate::parse_inner(blob).map_err(SshError::HostCertificateInvalid)?;
            if cert.cert_type != OPENSSH_CERT_TYPE_HOST {
                return Err(SshError::HostCertificateInvalid(
                    "OpenSSH certificate must have SSH_CERT_TYPE_HOST (2)",
                ));
            }
            if cert.signature_key_sha512 != ca_policy.ca_key_sha512 {
                return Err(SshError::UnknownHostIdentity);
            }
            if !cert
                .valid_principals
                .iter()
                .any(|p| p == &ca_policy.expected_principal)
            {
                return Err(SshError::HostCertificateInvalid(
                    "host certificate does not authorize the target principal",
                ));
            }
            if !cert.critical_options.is_empty() {
                return Err(SshError::HostCertificateInvalid(
                    "unrecognized critical option present on host certificate",
                ));
            }
            check_cert_validity_window(
                cert.valid_after,
                cert.valid_before,
                ca_policy.max_cert_validity_secs,
                now_unix,
                ca_policy.clock_uncertainty_secs,
            )?;
            let subject_key_sha512 = try_sha512(&cert.subject_public_key_blob).map_err(|_| {
                SshError::HostCertificateInvalid(
                    "failed to hash host certificate subject public key",
                )
            })?;
            if ca_policy
                .revocations
                .is_revoked(cert.serial, &subject_key_sha512)
            {
                return Err(SshError::HostCertificateInvalid(
                    "host certificate is revoked by Host CA policy",
                ));
            }
            ca_verifier.verify_host_cert_signature(
                &cert.signature_key,
                &cert.signature_algorithm,
                &cert.signed_bytes,
                &cert.signature,
            )?;
            Ok(VerifiedHostIdentity {
                appraisal_digest: cert.signature_key_sha512,
                wire_key_type: cert.cert_algorithm,
                exchange_hash_signer_blob: cert.subject_public_key_blob,
                cert_validity_window: Some((
                    cert.valid_after,
                    cert.valid_before,
                    ca_policy.max_cert_validity_secs,
                    ca_policy.clock_uncertainty_secs,
                )),
            })
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_host_cert_time_window_with_uncertainty_fails_closed() {
        let valid_after: u64 = kani::any();
        let valid_before: u64 = kani::any();
        let max_validity: u64 = kani::any();
        let now: u64 = kani::any();
        let uncertainty: u64 = kani::any();

        let res =
            check_cert_validity_window(valid_after, valid_before, max_validity, now, uncertainty);
        kani::cover!(res.is_ok(), "host cert validity window reaches acceptance");
        kani::cover!(res.is_err(), "host cert validity window reaches rejection");
        if res.is_ok() {
            assert!(valid_before > valid_after);
            assert!(valid_before - valid_after <= max_validity);
            let earliest = now.checked_sub(uncertainty);
            let latest = now.checked_add(uncertainty);
            assert!(earliest.is_some());
            assert!(latest.is_some());
            if let (Some(e), Some(l)) = (earliest, latest) {
                assert!(e >= valid_after);
                assert!(l < valid_before);
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(65)]
    fn kani_host_ca_revocation_rejects_matching_serial_or_key() {
        let rev_serial_0: u64 = kani::any();
        let rev_serial_1: u64 = kani::any();
        let cert_serial: u64 = kani::any();
        let rev_key_byte_0: u8 = kani::any();
        let rev_key_byte_1: u8 = kani::any();
        let cert_key_byte: u8 = kani::any();

        let rev_digest_0 = Sha512Digest::from_bytes([rev_key_byte_0; 64]);
        let rev_digest_1 = Sha512Digest::from_bytes([rev_key_byte_1; 64]);
        let cert_digest = Sha512Digest::from_bytes([cert_key_byte; 64]);

        let revoked = check_revocation_entries(
            cert_serial,
            &cert_digest,
            [rev_serial_0, rev_serial_1].into_iter(),
            [rev_digest_0, rev_digest_1].into_iter(),
        );
        let serial_hit =
            cert_serial != 0 && (cert_serial == rev_serial_0 || cert_serial == rev_serial_1);
        let key_hit = cert_key_byte != 0
            && (cert_key_byte == rev_key_byte_0 || cert_key_byte == rev_key_byte_1);
        assert_eq!(revoked, serial_hit || key_hit);
        kani::cover!(serial_hit && !key_hit, "non-zero matching serial revokes");
        kani::cover!(
            key_hit && cert_serial == 0,
            "subject key revokes serial-0 certificate"
        );
        kani::cover!(
            !revoked && cert_serial == 0 && rev_serial_0 == 0,
            "serial-0 never matches serial revocation"
        );
        kani::cover!(
            !revoked && cert_serial != 0 && cert_key_byte != 0,
            "unrevoked certificate is permitted"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestCaVerifier {
        accept: bool,
    }

    impl SshHostCaVerifier for TestCaVerifier {
        fn verify_host_cert_signature(
            &self,
            ca_key_blob: &[u8],
            signature_algorithm: &str,
            signed_bytes: &[u8],
            signature: &[u8],
        ) -> Result<(), SshError> {
            if self.accept
                && !ca_key_blob.is_empty()
                && !signature_algorithm.is_empty()
                && !signed_bytes.is_empty()
                && !signature.is_empty()
            {
                Ok(())
            } else {
                Err(SshError::HostCertificateInvalid("bad CA signature"))
            }
        }
    }

    fn test_ed25519_ca_key(seed: u8) -> Vec<u8> {
        let encoded = encode_ed25519_public_key_blob(&[seed; 32]);
        assert!(encoded.is_ok());
        encoded.unwrap_or_default()
    }

    fn test_ssh_sig(alg: &str, payload: &[u8]) -> Vec<u8> {
        let encoded = encode_ssh_signature_blob(alg, payload);
        assert!(encoded.is_ok());
        encoded.unwrap_or_default()
    }

    fn runtime_test_nonce(len: usize) -> Vec<u8> {
        let mut state: u64 = 0x5353_485F_4E4F_4E43;
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            let block = (z ^ (z >> 31)).to_le_bytes();
            let remaining = len.saturating_sub(out.len());
            out.extend(block.into_iter().take(remaining));
        }
        out
    }

    fn build_host_cert(
        cert_type: u32,
        principals: &[&str],
        valid_after: u64,
        valid_before: u64,
        crit: &[(&str, &[u8])],
        ca_key: &[u8],
    ) -> Vec<u8> {
        let nonce = runtime_test_nonce(32);
        let sig = test_ssh_sig("ssh-ed25519", b"sig-bytes");
        let encoded = OpenSshCertificate::encode_ed25519_cert_v01(
            &nonce,
            &[0x22u8; 32],
            42,
            cert_type,
            "host-cert-1",
            principals,
            valid_after,
            valid_before,
            crit,
            &[("permit-pty", &[])],
            ca_key,
            &sig,
        );
        assert!(encoded.is_ok());
        encoded.unwrap_or_default()
    }

    #[test]
    fn pinned_host_key_accepts_exact_match_and_rejects_missing_or_changed() {
        let encoded_blob = encode_ed25519_public_key_blob(&[0x33u8; 32]);
        assert!(encoded_blob.is_ok());
        let Ok(blob) = encoded_blob else {
            return;
        };
        let digest = try_sha512(&blob);
        assert!(digest.is_ok());
        let Ok(expected) = digest else {
            return;
        };
        let policy = SshHostIdentityPolicy::PinnedHostKey {
            wire_key_type: "ssh-ed25519".to_owned(),
            expected_sha512: expected,
        };
        assert_eq!(policy.validate(), Ok(()));
        assert_eq!(policy.appraisal_identity_digest(), expected);

        let v = TestCaVerifier { accept: true };
        let verified = verify_host_identity(&policy, Some(&blob), 1_000, &v);
        assert_eq!(
            verified,
            Ok(VerifiedHostIdentity {
                appraisal_digest: expected,
                wire_key_type: "ssh-ed25519".to_owned(),
                exchange_hash_signer_blob: blob.clone(),
                cert_validity_window: None,
            })
        );
        if let Ok(vh) = verified {
            assert_eq!(vh.appraisal_digest(), expected);
            assert_eq!(vh.wire_key_type(), "ssh-ed25519");
            assert_eq!(vh.exchange_hash_signer_blob(), blob.as_slice());
            assert_eq!(vh.cert_validity_window(), None);
        }
        assert_eq!(
            verify_host_identity(&policy, None, 1_000, &v),
            Err(SshError::UnknownHostIdentity)
        );
        assert_eq!(
            verify_host_identity(&policy, Some(&[]), 1_000, &v),
            Err(SshError::UnknownHostIdentity)
        );
        assert_eq!(
            verify_host_identity(&policy, Some(b"different-key"), 1_000, &v),
            Err(SshError::HostKeyMismatch)
        );

        // Wire key type mismatch between policy and presented blob fails closed.
        let wrong_type_policy = SshHostIdentityPolicy::PinnedHostKey {
            wire_key_type: "ecdsa-sha2-nistp384".to_owned(),
            expected_sha512: expected,
        };
        assert_eq!(wrong_type_policy.validate(), Ok(()));
        assert_eq!(
            verify_host_identity(&wrong_type_policy, Some(&blob), 1_000, &v),
            Err(SshError::HostKeyMismatch)
        );

        // Unsupported or certificate wire_key_type in PinnedHostKey fails validation.
        for bad_type in ["", "ssh-dss", "ssh-ed25519-cert-v01@openssh.com"] {
            let bad_type_policy = SshHostIdentityPolicy::PinnedHostKey {
                wire_key_type: bad_type.to_owned(),
                expected_sha512: expected,
            };
            assert!(matches!(
                bad_type_policy.validate(),
                Err(SshError::Validation(_))
            ));
        }

        // Malformed wire key blob (no valid leading key-type, missing payload, or trailing bytes) fails closed.
        let mut bare_type_w = SshWireWriter::new();
        assert!(bare_type_w.write_bytes(b"ssh-ed25519").is_ok());
        let bare_type = bare_type_w.into_bytes();
        assert!(matches!(
            extract_ssh_key_type(&bare_type),
            Err(SshError::Wire(_))
        ));
        assert!(matches!(
            extract_ssh_key_type(b"not-a-wire-key"),
            Err(SshError::Wire(_))
        ));
        if let Ok(bare_pin) = try_sha512(&bare_type) {
            let bare_policy = SshHostIdentityPolicy::PinnedHostKey {
                wire_key_type: "ssh-ed25519".to_owned(),
                expected_sha512: bare_pin,
            };
            assert!(matches!(
                verify_host_identity(&bare_policy, Some(&bare_type), 1_000, &v),
                Err(SshError::Wire(_))
            ));
        }

        let mut trailing_blob = blob;
        trailing_blob.push(0xFF);
        if let Ok(trailing_pin) = try_sha512(&trailing_blob) {
            let trailing_policy = SshHostIdentityPolicy::PinnedHostKey {
                wire_key_type: "ssh-ed25519".to_owned(),
                expected_sha512: trailing_pin,
            };
            assert!(matches!(
                verify_host_identity(&trailing_policy, Some(&trailing_blob), 1_000, &v),
                Err(SshError::Wire(_))
            ));
        }

        // Presenting a certificate blob under PinnedHostKey fails closed.
        let ca_key = test_ed25519_ca_key(0xCA);
        let cert_blob = build_host_cert(
            OPENSSH_CERT_TYPE_HOST,
            &["node01.example"],
            1_000,
            4_600,
            &[],
            &ca_key,
        );
        if let Ok(cert_pin) = try_sha512(&cert_blob) {
            let cert_as_key_policy = SshHostIdentityPolicy::PinnedHostKey {
                wire_key_type: "ssh-ed25519".to_owned(),
                expected_sha512: cert_pin,
            };
            assert!(matches!(
                verify_host_identity(&cert_as_key_policy, Some(&cert_blob), 2_000, &v),
                Err(SshError::HostCertificateInvalid(_))
            ));
        }

        let zero_policy = SshHostIdentityPolicy::PinnedHostKey {
            wire_key_type: "ssh-ed25519".to_owned(),
            expected_sha512: Sha512Digest::from_bytes([0u8; 64]),
        };
        assert!(zero_policy.validate().is_err());
        // Direct calls to verify_host_identity also enforce policy.validate() before matching.
        assert!(matches!(
            verify_host_identity(&zero_policy, Some(&[0x01; 32]), 1_000, &v),
            Err(SshError::Validation(_))
        ));
    }

    #[test]
    fn pinned_host_ca_enforces_ca_pin_type_principal_window_critical_options_and_signature() {
        let ca_key_vec = test_ed25519_ca_key(0xCA);
        let ca_key = ca_key_vec.as_slice();
        let other_ca_vec = test_ed25519_ca_key(0xCB);
        let ca_digest = try_sha512(ca_key);
        assert!(ca_digest.is_ok());
        let Ok(ca_sha512) = ca_digest else {
            return;
        };
        let ca_policy = SshHostCaPolicy {
            ca_key_sha512: ca_sha512,
            expected_principal: "node01.example".to_owned(),
            principal_binding: SshHostPrincipalBinding::MatchEndpoint,
            max_cert_validity_secs: 3_600,
            clock_uncertainty_secs: 30,
            revocations: SshHostCaRevocations::default(),
        };
        assert_eq!(ca_policy.validate(), Ok(()));
        assert_eq!(
            ca_policy.validate_for_endpoint_host("node01.example"),
            Ok(())
        );
        assert_eq!(
            ca_policy.validate_for_endpoint_host("NODE01.EXAMPLE"),
            Ok(())
        );
        assert!(
            ca_policy
                .validate_for_endpoint_host("node02.example")
                .is_err()
        );
        let policy = SshHostIdentityPolicy::PinnedHostCa(ca_policy.clone());
        assert_eq!(policy.validate(), Ok(()));
        assert_eq!(policy.validate_for_endpoint_host("node01.example"), Ok(()));
        assert!(policy.validate_for_endpoint_host("node02.example").is_err());
        assert_eq!(policy.appraisal_identity_digest(), ca_sha512);

        // Endpoint-principal binding helper and ExplicitAlias validation.
        assert!(host_matches_principal("node01.example", "node01.example"));
        assert!(host_matches_principal("NODE01.example", "node01.EXAMPLE"));
        assert!(!host_matches_principal("node01.example", "node02.example"));
        assert!(host_matches_principal("2001:0db8::1", "2001:db8::1"));
        assert!(!host_matches_principal("2001:0db8::1", "2001:db8::2"));
        assert!(host_matches_principal("192.0.2.10", "192.0.2.10"));
        assert!(!host_matches_principal("192.0.2.10", "node01.example"));
        assert!(!host_matches_principal("", ""));
        assert!(!host_matches_principal("", "node01.example"));
        assert!(!host_matches_principal("node01.example", ""));

        let alias_policy = SshHostCaPolicy {
            ca_key_sha512: ca_sha512,
            expected_principal: "node01.internal.example".to_owned(),
            principal_binding: SshHostPrincipalBinding::ExplicitAlias {
                authorized_endpoint_host: "2001:db8::1".to_owned(),
            },
            max_cert_validity_secs: 3_600,
            clock_uncertainty_secs: 30,
            revocations: SshHostCaRevocations::default(),
        };
        assert_eq!(
            alias_policy.validate_for_endpoint_host("2001:0db8::1"),
            Ok(())
        );
        assert!(
            alias_policy
                .validate_for_endpoint_host("2001:db8::2")
                .is_err()
        );
        assert!(
            alias_policy
                .validate_for_endpoint_host("node01.internal.example")
                .is_err()
        );
        for bad_alias in [
            String::new(),
            "a".repeat(MAX_CERT_TEXT_BYTES + 1),
            "*.example".to_owned(),
            "[2001:db8::1]".to_owned(),
            "[2001:db8::1".to_owned(),
            "2001:db8::1]".to_owned(),
            "bad host".to_owned(),
            "bad\nhost".to_owned(),
        ] {
            let mut invalid_alias = alias_policy.clone();
            invalid_alias.principal_binding = SshHostPrincipalBinding::ExplicitAlias {
                authorized_endpoint_host: bad_alias,
            };
            assert!(invalid_alias.validate().is_err());
        }
        let mut exact_alias = alias_policy;
        exact_alias.principal_binding = SshHostPrincipalBinding::ExplicitAlias {
            authorized_endpoint_host: "a".repeat(MAX_CERT_TEXT_BYTES),
        };
        assert_eq!(exact_alias.validate(), Ok(()));

        let ok_verifier = TestCaVerifier { accept: true };
        let bad_verifier = TestCaVerifier { accept: false };

        let valid_cert = build_host_cert(
            OPENSSH_CERT_TYPE_HOST,
            &["node01.example"],
            1_000,
            4_600,
            &[],
            ca_key,
        );
        let expected_subject_blob = encode_ed25519_public_key_blob(&[0x22u8; 32]);
        assert!(expected_subject_blob.is_ok());
        let Ok(subject_blob) = expected_subject_blob else {
            return;
        };
        let expected_verified = VerifiedHostIdentity {
            appraisal_digest: ca_sha512,
            wire_key_type: "ssh-ed25519-cert-v01@openssh.com".to_owned(),
            exchange_hash_signer_blob: subject_blob,
            cert_validity_window: Some((1_000, 4_600, 3_600, 30)),
        };
        let verified_ca = verify_host_identity(&policy, Some(&valid_cert), 1_030, &ok_verifier);
        assert_eq!(verified_ca, Ok(expected_verified.clone()));
        if let Ok(vh) = verified_ca {
            assert_eq!(vh.appraisal_digest(), ca_sha512);
            assert_eq!(vh.wire_key_type(), "ssh-ed25519-cert-v01@openssh.com");
            assert_eq!(
                vh.exchange_hash_signer_blob(),
                expected_verified.exchange_hash_signer_blob()
            );
            assert_eq!(vh.cert_validity_window(), Some((1_000, 4_600, 3_600, 30)));
        }
        // Exact boundary: latest == valid_before - 1 passes, latest == valid_before fails.
        assert_eq!(
            verify_host_identity(&policy, Some(&valid_cert), 4_569, &ok_verifier),
            Ok(expected_verified.clone())
        );
        assert!(matches!(
            verify_host_identity(&policy, Some(&valid_cert), 4_570, &ok_verifier),
            Err(SshError::HostCertificateInvalid(_))
        ));
        // Before valid_after with uncertainty fails.
        assert!(matches!(
            verify_host_identity(&policy, Some(&valid_cert), 1_029, &ok_verifier),
            Err(SshError::HostCertificateInvalid(_))
        ));

        // Bad CA signature fails.
        assert!(matches!(
            verify_host_identity(&policy, Some(&valid_cert), 2_000, &bad_verifier),
            Err(SshError::HostCertificateInvalid(_))
        ));

        // Untrusted CA returns UnknownHostIdentity.
        let wrong_ca_cert = build_host_cert(
            OPENSSH_CERT_TYPE_HOST,
            &["node01.example"],
            1_000,
            4_600,
            &[],
            &other_ca_vec,
        );
        assert_eq!(
            verify_host_identity(&policy, Some(&wrong_ca_cert), 2_000, &ok_verifier),
            Err(SshError::UnknownHostIdentity)
        );

        // User cert presented as host cert fails.
        let user_cert = build_host_cert(
            OPENSSH_CERT_TYPE_USER,
            &["node01.example"],
            1_000,
            4_600,
            &[],
            ca_key,
        );
        assert!(matches!(
            verify_host_identity(&policy, Some(&user_cert), 2_000, &ok_verifier),
            Err(SshError::HostCertificateInvalid(_))
        ));

        // Wrong principal fails.
        let wrong_principal = build_host_cert(
            OPENSSH_CERT_TYPE_HOST,
            &["node02.example"],
            1_000,
            4_600,
            &[],
            ca_key,
        );
        assert!(matches!(
            verify_host_identity(&policy, Some(&wrong_principal), 2_000, &ok_verifier),
            Err(SshError::HostCertificateInvalid(_))
        ));

        // Any unknown critical option fails closed.
        let crit_cert = build_host_cert(
            OPENSSH_CERT_TYPE_HOST,
            &["node01.example"],
            1_000,
            4_600,
            &[("unknown-critical@example", b"val")],
            ca_key,
        );
        assert!(matches!(
            verify_host_identity(&policy, Some(&crit_cert), 2_000, &ok_verifier),
            Err(SshError::HostCertificateInvalid(_))
        ));

        // Span exceeding policy max fails.
        let long_cert = build_host_cert(
            OPENSSH_CERT_TYPE_HOST,
            &["node01.example"],
            1_000,
            4_601,
            &[],
            ca_key,
        );
        assert!(matches!(
            verify_host_identity(&policy, Some(&long_cert), 2_000, &ok_verifier),
            Err(SshError::HostCertificateInvalid(_))
        ));

        // Malformed host certificate blob presented to `verify_host_identity` maps role-neutral
        // wire parse errors into `HostCertificateInvalid`.
        assert!(matches!(
            verify_host_identity(&policy, Some(b"not-a-valid-cert"), 2_000, &ok_verifier),
            Err(SshError::HostCertificateInvalid(_))
        ));

        // Revocation policy checks run strictly before invoking `SshHostCaVerifier`.
        struct CountingCaVerifier(std::cell::Cell<usize>);
        impl SshHostCaVerifier for CountingCaVerifier {
            fn verify_host_cert_signature(
                &self,
                _: &[u8],
                _: &str,
                _: &[u8],
                _: &[u8],
            ) -> Result<(), SshError> {
                self.0.set(self.0.get() + 1);
                Ok(())
            }
        }
        let subject_digest = try_sha512(&expected_verified.exchange_hash_signer_blob);
        assert!(subject_digest.is_ok());
        let Ok(subject_sha512) = subject_digest else {
            return;
        };

        // 1. Revoked by certificate serial (build_host_cert encodes serial = 42).
        let mut revoked_serial_policy = ca_policy.clone();
        revoked_serial_policy.revocations.revoked_serials.insert(42);
        let counting_serial = CountingCaVerifier(std::cell::Cell::new(0));
        assert_eq!(
            verify_host_identity(
                &SshHostIdentityPolicy::PinnedHostCa(revoked_serial_policy),
                Some(&valid_cert),
                2_000,
                &counting_serial,
            ),
            Err(SshError::HostCertificateInvalid(
                "host certificate is revoked by Host CA policy",
            ))
        );
        assert_eq!(counting_serial.0.get(), 0);

        // 2. Revoked by subject public-key SHA-512 (even when serial differs or is 0).
        let mut revoked_key_policy = ca_policy.clone();
        revoked_key_policy
            .revocations
            .revoked_subject_key_sha512
            .insert(subject_sha512);
        let counting_key = CountingCaVerifier(std::cell::Cell::new(0));
        assert_eq!(
            verify_host_identity(
                &SshHostIdentityPolicy::PinnedHostCa(revoked_key_policy.clone()),
                Some(&valid_cert),
                2_000,
                &counting_key,
            ),
            Err(SshError::HostCertificateInvalid(
                "host certificate is revoked by Host CA policy",
            ))
        );
        assert_eq!(counting_key.0.get(), 0);

        // Serial-0 cert revoked via subject-key digest is also rejected before CA verification.
        let nonce_zero_serial = runtime_test_nonce(16);
        let sig_zero_serial = test_ssh_sig("ssh-ed25519", b"sig");
        let zero_serial_cert = OpenSshCertificate::encode_ed25519_cert_v01(
            &nonce_zero_serial,
            &[0x22u8; 32],
            0,
            OPENSSH_CERT_TYPE_HOST,
            "zero-serial",
            &["node01.example"],
            1_000,
            4_600,
            &[],
            &[],
            ca_key,
            &sig_zero_serial,
        );
        assert!(zero_serial_cert.is_ok());
        if let Ok(z_cert) = zero_serial_cert {
            let counting_zero = CountingCaVerifier(std::cell::Cell::new(0));
            assert!(matches!(
                verify_host_identity(
                    &SshHostIdentityPolicy::PinnedHostCa(revoked_key_policy),
                    Some(&z_cert),
                    2_000,
                    &counting_zero,
                ),
                Err(SshError::HostCertificateInvalid(_))
            ));
            assert_eq!(counting_zero.0.get(), 0);
        }

        // 3. Unrelated revocation entries allow valid certificates and invoke CA verifier once.
        let mut non_matching_rev_policy = ca_policy.clone();
        non_matching_rev_policy
            .revocations
            .revoked_serials
            .insert(99);
        non_matching_rev_policy
            .revocations
            .revoked_subject_key_sha512
            .insert(Sha512Digest::from_bytes([0xEE; 64]));
        let counting_ok = CountingCaVerifier(std::cell::Cell::new(0));
        assert!(
            verify_host_identity(
                &SshHostIdentityPolicy::PinnedHostCa(non_matching_rev_policy),
                Some(&valid_cert),
                2_000,
                &counting_ok,
            )
            .is_ok()
        );
        assert_eq!(counting_ok.0.get(), 1);

        // 4. Deterministic property sweep: revoked serials and subject keys are never accepted,
        //    while unvalidated sentinel 0 serials and all-zero digests never match.
        let mut unvalidated_sentinels = SshHostCaRevocations::default();
        unvalidated_sentinels.revoked_serials.insert(0);
        unvalidated_sentinels
            .revoked_subject_key_sha512
            .insert(ZERO_SHA512_DIGEST);
        assert!(!unvalidated_sentinels.is_revoked(0, &subject_sha512));
        assert!(!unvalidated_sentinels.is_revoked(42, &ZERO_SHA512_DIGEST));

        for serial in 1u64..=16 {
            let mut p = ca_policy.clone();
            p.revocations.revoked_serials.insert(serial);
            assert!(p.revocations.is_revoked(serial, &subject_sha512));
            assert!(!p.revocations.is_revoked(serial + 100, &subject_sha512));
            let nonce = runtime_test_nonce(16);
            let cert = OpenSshCertificate::encode_ed25519_cert_v01(
                &nonce,
                &[0x22u8; 32],
                serial,
                OPENSSH_CERT_TYPE_HOST,
                "sweep",
                &["node01.example"],
                1_000,
                4_600,
                &[],
                &[],
                ca_key,
                &sig_zero_serial,
            );
            assert!(cert.is_ok());
            if let Ok(raw) = cert {
                let cv = CountingCaVerifier(std::cell::Cell::new(0));
                assert!(matches!(
                    verify_host_identity(
                        &SshHostIdentityPolicy::PinnedHostCa(p),
                        Some(&raw),
                        2_000,
                        &cv,
                    ),
                    Err(SshError::HostCertificateInvalid(_))
                ));
                assert_eq!(cv.0.get(), 0);
            }
        }

        // 5. Revocation-set validation boundaries (serial 0, all-zero digest, exact ceilings).
        assert_eq!(MAX_HOST_CA_REVOKED_SERIALS, 1024);
        assert_eq!(MAX_HOST_CA_REVOKED_KEY_DIGESTS, 1024);
        let mut zero_serial_rev = ca_policy.clone();
        zero_serial_rev.revocations.revoked_serials.insert(0);
        assert!(matches!(
            zero_serial_rev.validate(),
            Err(SshError::Validation(_))
        ));
        let mut zero_digest_rev = ca_policy.clone();
        zero_digest_rev
            .revocations
            .revoked_subject_key_sha512
            .insert(Sha512Digest::from_bytes([0u8; 64]));
        assert!(matches!(
            zero_digest_rev.validate(),
            Err(SshError::Validation(_))
        ));
        let mut max_serial_rev = ca_policy.clone();
        for s in 1u64..=(MAX_HOST_CA_REVOKED_SERIALS as u64) {
            max_serial_rev.revocations.revoked_serials.insert(s);
        }
        assert_eq!(max_serial_rev.validate(), Ok(()));
        max_serial_rev
            .revocations
            .revoked_serials
            .insert((MAX_HOST_CA_REVOKED_SERIALS as u64) + 1);
        assert!(matches!(
            max_serial_rev.validate(),
            Err(SshError::Validation(_))
        ));
        let mut max_digest_rev = ca_policy.clone();
        for i in 1u16..=(MAX_HOST_CA_REVOKED_KEY_DIGESTS as u16) {
            let mut bytes = [0u8; 64];
            bytes[0..2].copy_from_slice(&i.to_be_bytes());
            max_digest_rev
                .revocations
                .revoked_subject_key_sha512
                .insert(Sha512Digest::from_bytes(bytes));
        }
        assert_eq!(max_digest_rev.validate(), Ok(()));
        let mut extra_digest = [0u8; 64];
        extra_digest[0] = 0xFF;
        max_digest_rev
            .revocations
            .revoked_subject_key_sha512
            .insert(Sha512Digest::from_bytes(extra_digest));
        assert!(matches!(
            max_digest_rev.validate(),
            Err(SshError::Validation(_))
        ));

        // Policy validation edge cases.
        let mut bad_p = ca_policy.clone();
        bad_p.ca_key_sha512 = Sha512Digest::from_bytes([0u8; 64]);
        assert!(bad_p.validate().is_err());

        let mut bad_p2 = ca_policy.clone();
        bad_p2.expected_principal = "*.example".to_owned();
        assert!(bad_p2.validate().is_err());

        let mut bad_p3 = ca_policy.clone();
        bad_p3.max_cert_validity_secs = 0;
        assert!(bad_p3.validate().is_err());

        let mut ok_max_p = ca_policy.clone();
        ok_max_p.expected_principal = "a".repeat(MAX_CERT_TEXT_BYTES);
        ok_max_p.max_cert_validity_secs = MAX_HOST_CERT_VALIDITY_SECS;
        assert_eq!(ok_max_p.validate(), Ok(()));

        let mut bad_empty_p = ca_policy.clone();
        bad_empty_p.expected_principal = String::new();
        assert!(bad_empty_p.validate().is_err());

        let mut bad_long_p1 = ca_policy.clone();
        bad_long_p1.expected_principal = "a".repeat(MAX_CERT_TEXT_BYTES + 1);
        assert!(bad_long_p1.validate().is_err());

        let mut bad_long_p2 = ca_policy.clone();
        bad_long_p2.expected_principal = "a".repeat(MAX_CERT_TEXT_BYTES + 2);
        assert!(bad_long_p2.validate().is_err());

        let mut bad_p4 = ca_policy.clone();
        bad_p4.max_cert_validity_secs = MAX_HOST_CERT_VALIDITY_SECS + 1;
        assert!(bad_p4.validate().is_err());

        // Clock uncertainty ceiling (`MAX_CLOCK_UNCERTAINTY_SECS`) and validity window margin
        // (`2 * clock_uncertainty_secs < max_cert_validity_secs`) boundaries.
        assert_eq!(MAX_CLOCK_UNCERTAINTY_SECS, 900);
        let mut max_skew_ok = ca_policy.clone();
        max_skew_ok.clock_uncertainty_secs = MAX_CLOCK_UNCERTAINTY_SECS;
        max_skew_ok.max_cert_validity_secs = MAX_CLOCK_UNCERTAINTY_SECS * 2 + 1;
        assert_eq!(max_skew_ok.validate(), Ok(()));

        let mut max_skew_too_high = ca_policy.clone();
        max_skew_too_high.clock_uncertainty_secs = MAX_CLOCK_UNCERTAINTY_SECS + 1;
        max_skew_too_high.max_cert_validity_secs = MAX_HOST_CERT_VALIDITY_SECS;
        assert!(matches!(
            max_skew_too_high.validate(),
            Err(SshError::Validation(_))
        ));

        let mut empty_window_eq = ca_policy.clone();
        empty_window_eq.clock_uncertainty_secs = 30;
        empty_window_eq.max_cert_validity_secs = 60;
        assert!(matches!(
            empty_window_eq.validate(),
            Err(SshError::Validation(_))
        ));

        let mut empty_window_ok = ca_policy.clone();
        empty_window_ok.clock_uncertainty_secs = 30;
        empty_window_ok.max_cert_validity_secs = 61;
        assert_eq!(empty_window_ok.validate(), Ok(()));

        // Direct call to verify_host_identity rejects an invalid PinnedHostCa policy up front.
        let invalid_ca_policy = SshHostIdentityPolicy::PinnedHostCa(max_skew_too_high);
        assert!(matches!(
            verify_host_identity(&invalid_ca_policy, Some(&valid_cert), 2_000, &ok_verifier),
            Err(SshError::Validation(_))
        ));

        // SK metadata flag accessors (`user_presence`, `user_verification`).
        assert_eq!(SSH_SK_FLAG_USER_PRESENCE, 0x01);
        assert_eq!(SSH_SK_FLAG_USER_VERIFICATION, 0x04);
        let sk_none = SshSkSignatureMetadata {
            flags: 0x00,
            counter: 0,
        };
        assert!(!sk_none.user_presence());
        assert!(!sk_none.user_verification());
        let sk_up = SshSkSignatureMetadata {
            flags: SSH_SK_FLAG_USER_PRESENCE,
            counter: 1,
        };
        assert!(sk_up.user_presence());
        assert!(!sk_up.user_verification());
        let sk_uv = SshSkSignatureMetadata {
            flags: SSH_SK_FLAG_USER_VERIFICATION,
            counter: 2,
        };
        assert!(!sk_uv.user_presence());
        assert!(sk_uv.user_verification());
        let sk_both = SshSkSignatureMetadata {
            flags: SSH_SK_FLAG_USER_PRESENCE | SSH_SK_FLAG_USER_VERIFICATION,
            counter: 3,
        };
        assert!(sk_both.user_presence());
        assert!(sk_both.user_verification());
        let sk_other_bits = SshSkSignatureMetadata {
            flags: 0xFA,
            counter: 4,
        };
        assert!(!sk_other_bits.user_presence());
        assert!(!sk_other_bits.user_verification());
    }

    #[test]
    fn cert_parser_covers_all_key_types_and_rejects_malformed_blobs() {
        let ca_key = test_ed25519_ca_key(0xCA);
        let ed_sig = test_ssh_sig("ssh-ed25519", b"sig");
        assert_eq!(MAX_HOST_CERT_BYTES, 16_384);
        assert_eq!(MAX_HOST_CERT_VALIDITY_SECS, 7_776_000);
        assert_eq!(
            OpenSshCertificate::parse(&[]),
            Err(SshError::Wire(
                "OpenSSH certificate blob is empty or exceeds 16 KiB ceiling",
            ))
        );
        assert_eq!(
            OpenSshCertificate::parse(&vec![0u8; MAX_HOST_CERT_BYTES + 1]),
            Err(SshError::Wire(
                "OpenSSH certificate blob is empty or exceeds 16 KiB ceiling",
            ))
        );
        assert_eq!(
            OpenSshCertificate::parse(&vec![0u8; MAX_HOST_CERT_BYTES + 2]),
            Err(SshError::Wire(
                "OpenSSH certificate blob is empty or exceeds 16 KiB ceiling",
            ))
        );
        // Exact ceiling passes the size gate and reaches inner wire parsing.
        assert_eq!(
            OpenSshCertificate::parse(&vec![0u8; MAX_HOST_CERT_BYTES]),
            Err(SshError::Wire("unsupported OpenSSH certificate algorithm",))
        );

        // Exact 16-byte nonce passes; 15-byte nonce rejected.
        let nonce_16 = runtime_test_nonce(16);
        let exact_nonce = OpenSshCertificate::encode_ed25519_cert_v01(
            &nonce_16,
            &[2u8; 32],
            1,
            OPENSSH_CERT_TYPE_HOST,
            "id",
            &["h"],
            10,
            20,
            &[],
            &[],
            &ca_key,
            &ed_sig,
        );
        assert!(
            exact_nonce
                .as_ref()
                .is_ok_and(|raw| OpenSshCertificate::parse(raw).is_ok())
        );

        // Short nonce rejected.
        let nonce_15 = runtime_test_nonce(15);
        let short_nonce = OpenSshCertificate::encode_ed25519_cert_v01(
            &nonce_15,
            &[2u8; 32],
            1,
            OPENSSH_CERT_TYPE_HOST,
            "id",
            &["h"],
            10,
            20,
            &[],
            &[],
            &ca_key,
            &ed_sig,
        );
        assert!(short_nonce.is_ok());
        if let Ok(raw) = short_nonce {
            assert!(OpenSshCertificate::parse(&raw).is_err());
        }

        // Wildcard principal rejected.
        let wild_nonce = runtime_test_nonce(16);
        let wild = OpenSshCertificate::encode_ed25519_cert_v01(
            &wild_nonce,
            &[2u8; 32],
            1,
            OPENSSH_CERT_TYPE_HOST,
            "id",
            &["*.example"],
            10,
            20,
            &[],
            &[],
            &ca_key,
            &ed_sig,
        );
        assert!(wild.is_ok());
        if let Ok(raw) = wild {
            assert!(OpenSshCertificate::parse(&raw).is_err());
        }

        // Validity window overflow/underflow & inverted bounds.
        assert!(check_cert_validity_window(10, 10, 100, 10, 0).is_err());
        assert!(check_cert_validity_window(10, 100, 100, 5, 10).is_err());
        assert!(check_cert_validity_window(10, u64::MAX, u64::MAX, u64::MAX, 1).is_err());

        // Helper to assemble arbitrary OpenSSH cert blobs for all admitted & rejected key types.
        let build_raw_cert = |alg: &str,
                              key_fields: &dyn Fn(&mut SshWireWriter) -> Result<(), SshError>,
                              principals: &[&str],
                              crit_opts: &[(&str, &[u8])],
                              ext_opts: &[(&str, &[u8])],
                              reserved: &[u8],
                              sig_key: &[u8],
                              sig: &[u8],
                              trailing: &[u8]|
         -> Result<Vec<u8>, SshError> {
            let mut w = SshWireWriter::new();
            w.write_bytes(alg.as_bytes())?;
            w.write_bytes(&[0xAB; 32])?;
            key_fields(&mut w)?;
            w.write_u64(42);
            w.write_u32(OPENSSH_CERT_TYPE_HOST);
            w.write_bytes(b"host-cert-key-id")?;
            let mut pw = SshWireWriter::new();
            for p in principals {
                pw.write_bytes(p.as_bytes())?;
            }
            w.write_bytes(&pw.into_bytes())?;
            w.write_u64(1_000);
            w.write_u64(4_000);
            w.write_bytes(&encode_option_pairs(crit_opts)?)?;
            w.write_bytes(&encode_option_pairs(ext_opts)?)?;
            w.write_bytes(reserved)?;
            w.write_bytes(sig_key)?;
            w.write_bytes(sig)?;
            let mut bytes = w.into_bytes();
            bytes.extend_from_slice(trailing);
            Ok(bytes)
        };

        // Valid sk-ssh-ed25519, ecdsa-sha2-nistp256/384/521, sk-ecdsa-sha2-nistp256, and
        // ssh-rsa-cert-v01@openssh.com certs parse cleanly and reconstruct subject_public_key_blob.
        let sk_ok = build_raw_cert(
            "sk-ssh-ed25519-cert-v01@openssh.com",
            &|w| {
                w.write_bytes(&[0x11; 32])?;
                w.write_bytes(b"ssh:munio")
            },
            &["sk.example"],
            &[],
            &[("permit-pty", b"")],
            &[],
            &ca_key,
            &ed_sig,
            &[],
        );
        assert!(sk_ok.as_ref().is_ok_and(|b| {
            OpenSshCertificate::parse(b).is_ok_and(|c| {
                c.cert_algorithm == "sk-ssh-ed25519-cert-v01@openssh.com"
                    && c.signature_algorithm == "ssh-ed25519"
                    && c.extensions.len() == 1
                    && extract_ssh_key_type(&c.subject_public_key_blob)
                        == Ok("sk-ssh-ed25519@openssh.com")
            })
        }));

        let ecdsa256_ok = build_raw_cert(
            "ecdsa-sha2-nistp256-cert-v01@openssh.com",
            &|w| {
                w.write_bytes(b"nistp256")?;
                w.write_bytes(&[0x04; 65])
            },
            &["ecdsa256.example"],
            &[],
            &[],
            &[],
            &ca_key,
            &ed_sig,
            &[],
        );
        assert!(ecdsa256_ok.as_ref().is_ok_and(|b| {
            OpenSshCertificate::parse(b).is_ok_and(|c| {
                extract_ssh_key_type(&c.subject_public_key_blob) == Ok("ecdsa-sha2-nistp256")
            })
        }));

        let ecdsa_ok = build_raw_cert(
            "ecdsa-sha2-nistp384-cert-v01@openssh.com",
            &|w| {
                w.write_bytes(b"nistp384")?;
                w.write_bytes(&[0x04; 97])
            },
            &["ecdsa.example"],
            &[],
            &[],
            &[],
            &ca_key,
            &ed_sig,
            &[],
        );
        assert!(ecdsa_ok.as_ref().is_ok_and(|b| {
            OpenSshCertificate::parse(b).is_ok_and(|c| {
                extract_ssh_key_type(&c.subject_public_key_blob) == Ok("ecdsa-sha2-nistp384")
            })
        }));

        let ecdsa521_ok = build_raw_cert(
            "ecdsa-sha2-nistp521-cert-v01@openssh.com",
            &|w| {
                w.write_bytes(b"nistp521")?;
                w.write_bytes(&[0x04; 133])
            },
            &["ecdsa521.example"],
            &[],
            &[],
            &[],
            &ca_key,
            &ed_sig,
            &[],
        );
        assert!(ecdsa521_ok.as_ref().is_ok_and(|b| {
            OpenSshCertificate::parse(b).is_ok_and(|c| {
                extract_ssh_key_type(&c.subject_public_key_blob) == Ok("ecdsa-sha2-nistp521")
            })
        }));

        let sk_ecdsa_ok = build_raw_cert(
            "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
            &|w| {
                w.write_bytes(b"nistp256")?;
                w.write_bytes(&[0x04; 65])?;
                w.write_bytes(b"ssh:munio")
            },
            &["sk-ecdsa.example"],
            &[],
            &[],
            &[],
            &ca_key,
            &ed_sig,
            &[],
        );
        assert!(sk_ecdsa_ok.as_ref().is_ok_and(|b| {
            OpenSshCertificate::parse(b).is_ok_and(|c| {
                extract_ssh_key_type(&c.subject_public_key_blob)
                    == Ok("sk-ecdsa-sha2-nistp256@openssh.com")
            })
        }));

        // Canonical 2048-bit RSA modulus (256 magnitude bytes with MSB set -> 0x00 sign prefix).
        let mut rsa_2048_n = vec![0x00u8; 257];
        rsa_2048_n[1] = 0x80;
        rsa_2048_n[256] = 0x01;
        let rsa_ok = build_raw_cert(
            "ssh-rsa-cert-v01@openssh.com",
            &|w| {
                w.write_bytes(&[0x01, 0x00, 0x01])?;
                w.write_bytes(&rsa_2048_n)
            },
            &["rsa.example"],
            &[],
            &[],
            &[],
            &ca_key,
            &ed_sig,
            &[],
        );
        assert!(rsa_ok.as_ref().is_ok_and(|b| {
            OpenSshCertificate::parse(b)
                .is_ok_and(|c| extract_ssh_key_type(&c.subject_public_key_blob) == Ok("ssh-rsa"))
        }));

        // Canonical 8192-bit RSA modulus (1024 magnitude bytes + leading 0x00 sign byte = 1025
        // bytes) passes, while 8193-bit (1025 bytes with top bit 0x01) fails closed.
        let mut rsa_8192_n = vec![0x00u8; 1025];
        rsa_8192_n[1] = 0x80;
        rsa_8192_n[1024] = 0x01;
        let rsa_8192_ok = build_raw_cert(
            "ssh-rsa-cert-v01@openssh.com",
            &|w| {
                w.write_bytes(&[0x01, 0x00, 0x01])?;
                w.write_bytes(&rsa_8192_n)
            },
            &["rsa8192.example"],
            &[],
            &[],
            &[],
            &ca_key,
            &ed_sig,
            &[],
        );
        assert!(
            rsa_8192_ok
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_ok())
        );

        let mut rsa_8193_n = vec![0x00u8; 1025];
        rsa_8193_n[0] = 0x01;
        rsa_8193_n[1024] = 0x01;
        let rsa_8193_bad = build_raw_cert(
            "ssh-rsa-cert-v01@openssh.com",
            &|w| {
                w.write_bytes(&[0x01, 0x00, 0x01])?;
                w.write_bytes(&rsa_8193_n)
            },
            &["rsa8193.example"],
            &[],
            &[],
            &[],
            &ca_key,
            &ed_sig,
            &[],
        );
        assert!(
            rsa_8193_bad
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
        );

        // 2049-bit RSA modulus (257 bytes without leading zero) and minimal odd e = 3 accepted.
        let mut rsa_2049_n = vec![0x00u8; 257];
        rsa_2049_n[0] = 0x01;
        rsa_2049_n[256] = 0x01;
        let rsa_2049_ok = build_raw_cert(
            "ssh-rsa-cert-v01@openssh.com",
            &|w| {
                w.write_bytes(&[0x03])?;
                w.write_bytes(&rsa_2049_n)
            },
            &["rsa.example"],
            &[],
            &[],
            &[],
            &ca_key,
            &ed_sig,
            &[],
        );
        assert!(
            rsa_2049_ok
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_ok())
        );

        // Exact 2047-bit RSA modulus (256 bytes, MSB clear: 0x7F...) rejected.
        let mut rsa_2047_n = vec![0xFFu8; 256];
        rsa_2047_n[0] = 0x7F;
        let bad_rsa_2047 = build_raw_cert(
            "ssh-rsa-cert-v01@openssh.com",
            &|w| {
                w.write_bytes(&[0x01, 0x00, 0x01])?;
                w.write_bytes(&rsa_2047_n)
            },
            &["h"],
            &[],
            &[],
            &[],
            &ca_key,
            &ed_sig,
            &[],
        );
        assert!(
            bad_rsa_2047
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
        );

        // Negative mpint modulus (MSB set without leading 0x00) rejected.
        let bad_rsa_neg_n = build_raw_cert(
            "ssh-rsa-cert-v01@openssh.com",
            &|w| {
                w.write_bytes(&[0x01, 0x00, 0x01])?;
                w.write_bytes(&[0xCC; 256])
            },
            &["h"],
            &[],
            &[],
            &[],
            &ca_key,
            &ed_sig,
            &[],
        );
        assert!(
            bad_rsa_neg_n
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
        );

        // Redundant leading 0x00 padding in modulus or single-zero slice rejected.
        let mut rsa_padded_n = vec![0x00u8; 257];
        rsa_padded_n[1] = 0x7F;
        let mut rsa_double_zero_n = vec![0x00u8; 258];
        rsa_double_zero_n[2] = 0x80;
        for bad_n in [rsa_padded_n, rsa_double_zero_n, vec![0x00]] {
            let bad = build_raw_cert(
                "ssh-rsa-cert-v01@openssh.com",
                &|w| {
                    w.write_bytes(&[0x01, 0x00, 0x01])?;
                    w.write_bytes(&bad_n)
                },
                &["h"],
                &[],
                &[],
                &[],
                &ca_key,
                &ed_sig,
                &[],
            );
            assert!(
                bad.as_ref()
                    .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
            );
        }

        // Degenerate, even, negative, or non-canonical RSA public exponents rejected.
        for bad_e in [
            &[][..],
            &[0x00][..],
            &[0x01][..],
            &[0x02][..],
            &[0x04][..],
            &[0x80, 0x01][..],
            &[0x00, 0x03][..],
        ] {
            let bad = build_raw_cert(
                "ssh-rsa-cert-v01@openssh.com",
                &|w| {
                    w.write_bytes(bad_e)?;
                    w.write_bytes(&rsa_2048_n)
                },
                &["h"],
                &[],
                &[],
                &[],
                &ca_key,
                &ed_sig,
                &[],
            );
            assert!(
                bad.as_ref()
                    .is_ok_and(|b| OpenSshCertificate::parse(b).is_err()),
                "exponent {bad_e:02x?} must be rejected"
            );
        }

        // Even 2048-bit RSA modulus rejected.
        let mut rsa_2048_even_n = rsa_2048_n.clone();
        rsa_2048_even_n[256] = 0x00;
        let bad_rsa_even = build_raw_cert(
            "ssh-rsa-cert-v01@openssh.com",
            &|w| {
                w.write_bytes(&[0x01, 0x00, 0x01])?;
                w.write_bytes(&rsa_2048_even_n)
            },
            &["h"],
            &[],
            &[],
            &[],
            &ca_key,
            &ed_sig,
            &[],
        );
        assert!(
            bad_rsa_even
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
        );

        // Compressed or wrong-length SEC1 ECDSA public points rejected across all curves.
        for (alg, curve, good_len) in [
            (
                "ecdsa-sha2-nistp256-cert-v01@openssh.com",
                b"nistp256".as_slice(),
                65usize,
            ),
            (
                "ecdsa-sha2-nistp384-cert-v01@openssh.com",
                b"nistp384".as_slice(),
                97usize,
            ),
            (
                "ecdsa-sha2-nistp521-cert-v01@openssh.com",
                b"nistp521".as_slice(),
                133usize,
            ),
        ] {
            let mut compressed_02 = vec![0x00u8; good_len];
            compressed_02[0] = 0x02;
            let mut compressed_03 = vec![0x00u8; good_len];
            compressed_03[0] = 0x03;
            for bad_pt in [
                vec![0x04u8; good_len - 1],
                vec![0x04u8; good_len + 1],
                compressed_02,
                compressed_03,
            ] {
                let bad = build_raw_cert(
                    alg,
                    &|w| {
                        w.write_bytes(curve)?;
                        w.write_bytes(&bad_pt)
                    },
                    &["h"],
                    &[],
                    &[],
                    &[],
                    &ca_key,
                    &ed_sig,
                    &[],
                );
                assert!(
                    bad.as_ref()
                        .is_ok_and(|b| OpenSshCertificate::parse(b).is_err()),
                    "must reject invalid SEC1 point for {alg} (len={})",
                    bad_pt.len()
                );
            }
        }
        for bad_sk_pt in [vec![0x04u8; 64], vec![0x04u8; 66], {
            let mut v = vec![0x00u8; 65];
            v[0] = 0x02;
            v
        }] {
            let bad = build_raw_cert(
                "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
                &|w| {
                    w.write_bytes(b"nistp256")?;
                    w.write_bytes(&bad_sk_pt)?;
                    w.write_bytes(b"ssh:munio")
                },
                &["h"],
                &[],
                &[],
                &[],
                &ca_key,
                &ed_sig,
                &[],
            );
            assert!(
                bad.as_ref()
                    .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
            );
        }

        // Reject non-PROTOCOL.certkeys RSA wire cert alg `rsa-sha2-512-cert-v01@openssh.com`,
        // bad ed25519 key len, bad sk key len / empty app, bad ecdsa/sk-ecdsa curves/points,
        // bad rsa e / short n.
        let unsupported = build_raw_cert(
            "rsa-sha2-512-cert-v01@openssh.com",
            &|w| {
                w.write_bytes(&[0x01, 0x00, 0x01])?;
                w.write_bytes(&[0xCC; 256])
            },
            &["h"],
            &[],
            &[],
            &[],
            &ca_key,
            &ed_sig,
            &[],
        );
        assert!(
            unsupported
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
        );

        let bad_sk_ecdsa_curve = build_raw_cert(
            "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
            &|w| {
                w.write_bytes(b"nistp384")?;
                w.write_bytes(&[0x04; 97])?;
                w.write_bytes(b"ssh:munio")
            },
            &["h"],
            &[],
            &[],
            &[],
            &ca_key,
            &ed_sig,
            &[],
        );
        assert!(
            bad_sk_ecdsa_curve
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
        );

        let bad_sk_ecdsa_pt = build_raw_cert(
            "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
            &|w| {
                w.write_bytes(b"nistp256")?;
                w.write_bytes(b"")?;
                w.write_bytes(b"ssh:munio")
            },
            &["h"],
            &[],
            &[],
            &[],
            &ca_key,
            &ed_sig,
            &[],
        );
        assert!(
            bad_sk_ecdsa_pt
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
        );

        let bad_sk_ecdsa_app = build_raw_cert(
            "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
            &|w| {
                w.write_bytes(b"nistp256")?;
                w.write_bytes(&[0x04; 65])?;
                w.write_bytes(b"")
            },
            &["h"],
            &[],
            &[],
            &[],
            &ca_key,
            &ed_sig,
            &[],
        );
        assert!(
            bad_sk_ecdsa_app
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
        );

        let bad_ed_pk = build_raw_cert(
            "ssh-ed25519-cert-v01@openssh.com",
            &|w| w.write_bytes(&[0x11; 31]),
            &["h"],
            &[],
            &[],
            &[],
            &ca_key,
            &ed_sig,
            &[],
        );
        assert!(
            bad_ed_pk
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
        );

        let bad_sk_pk = build_raw_cert(
            "sk-ssh-ed25519-cert-v01@openssh.com",
            &|w| {
                w.write_bytes(&[0x11; 16])?;
                w.write_bytes(b"ssh:munio")
            },
            &["h"],
            &[],
            &[],
            &[],
            &ca_key,
            &ed_sig,
            &[],
        );
        assert!(
            bad_sk_pk
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
        );

        let bad_sk_app = build_raw_cert(
            "sk-ssh-ed25519-cert-v01@openssh.com",
            &|w| {
                w.write_bytes(&[0x11; 32])?;
                w.write_bytes(b"")
            },
            &["h"],
            &[],
            &[],
            &[],
            &ca_key,
            &ed_sig,
            &[],
        );
        assert!(
            bad_sk_app
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
        );

        let bad_ecdsa_curve = build_raw_cert(
            "ecdsa-sha2-nistp384-cert-v01@openssh.com",
            &|w| {
                w.write_bytes(b"nistp256")?;
                w.write_bytes(&[0x04; 65])
            },
            &["h"],
            &[],
            &[],
            &[],
            &ca_key,
            &ed_sig,
            &[],
        );
        assert!(
            bad_ecdsa_curve
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
        );

        let bad_ecdsa_pt = build_raw_cert(
            "ecdsa-sha2-nistp384-cert-v01@openssh.com",
            &|w| {
                w.write_bytes(b"nistp384")?;
                w.write_bytes(b"")
            },
            &["h"],
            &[],
            &[],
            &[],
            &ca_key,
            &ed_sig,
            &[],
        );
        assert!(
            bad_ecdsa_pt
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
        );

        let bad_rsa_e = build_raw_cert(
            "ssh-rsa-cert-v01@openssh.com",
            &|w| {
                w.write_bytes(b"")?;
                w.write_bytes(&[0xCC; 256])
            },
            &["h"],
            &[],
            &[],
            &[],
            &ca_key,
            &ed_sig,
            &[],
        );
        assert!(
            bad_rsa_e
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
        );

        let bad_rsa_n = build_raw_cert(
            "ssh-rsa-cert-v01@openssh.com",
            &|w| {
                w.write_bytes(&[0x01, 0x00, 0x01])?;
                w.write_bytes(&[0xCC; 255])
            },
            &["h"],
            &[],
            &[],
            &[],
            &ca_key,
            &ed_sig,
            &[],
        );
        assert!(
            bad_rsa_n
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
        );

        // Non-empty reserved, empty/invalid signature_key, empty/mismatched signature, trailing bytes.
        let bad_reserved = build_raw_cert(
            "ssh-ed25519-cert-v01@openssh.com",
            &|w| w.write_bytes(&[0x11; 32]),
            &["h"],
            &[],
            &[],
            b"x",
            &ca_key,
            &ed_sig,
            &[],
        );
        assert!(
            bad_reserved
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
        );

        let empty_ca = build_raw_cert(
            "ssh-ed25519-cert-v01@openssh.com",
            &|w| w.write_bytes(&[0x11; 32]),
            &["h"],
            &[],
            &[],
            &[],
            b"",
            &ed_sig,
            &[],
        );
        assert!(
            empty_ca
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
        );

        let empty_sig = build_raw_cert(
            "ssh-ed25519-cert-v01@openssh.com",
            &|w| w.write_bytes(&[0x11; 32]),
            &["h"],
            &[],
            &[],
            &[],
            &ca_key,
            b"",
            &[],
        );
        assert!(
            empty_sig
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
        );

        let trailing = build_raw_cert(
            "ssh-ed25519-cert-v01@openssh.com",
            &|w| w.write_bytes(&[0x11; 32]),
            &["h"],
            &[],
            &[],
            &[],
            &ca_key,
            &ed_sig,
            b"extra",
        );
        assert!(
            trailing
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
        );

        // Issuing CA key and signature algorithm validation.
        let non_wire_ca = build_raw_cert(
            "ssh-ed25519-cert-v01@openssh.com",
            &|w| w.write_bytes(&[0x11; 32]),
            &["h"],
            &[],
            &[],
            &[],
            b"not-a-plain-key",
            &ed_sig,
            &[],
        );
        assert!(
            non_wire_ca
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
        );

        let non_wire_sig = build_raw_cert(
            "ssh-ed25519-cert-v01@openssh.com",
            &|w| w.write_bytes(&[0x11; 32]),
            &["h"],
            &[],
            &[],
            &[],
            &ca_key,
            b"raw-sig-without-alg",
            &[],
        );
        assert!(
            non_wire_sig
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
        );

        // Nested certificate presented as CA signature_key fails closed.
        let nested_cert =
            build_host_cert(OPENSSH_CERT_TYPE_HOST, &["ca"], 1_000, 4_000, &[], &ca_key);
        let cert_as_ca = build_raw_cert(
            "ssh-ed25519-cert-v01@openssh.com",
            &|w| w.write_bytes(&[0x11; 32]),
            &["h"],
            &[],
            &[],
            &[],
            &nested_cert,
            &ed_sig,
            &[],
        );
        assert!(
            cert_as_ca
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
        );

        // Ed25519 CA with mismatched rsa-sha2-512 signature algorithm rejected.
        let ed_ca_rsa_sig = build_raw_cert(
            "ssh-ed25519-cert-v01@openssh.com",
            &|w| w.write_bytes(&[0x11; 32]),
            &["h"],
            &[],
            &[],
            &[],
            &ca_key,
            &test_ssh_sig("rsa-sha2-512", b"sig"),
            &[],
        );
        assert!(
            ed_ca_rsa_sig
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
        );

        // ECDSA P-384 CA with matching signature passes; P-256 CA (unsupported) fails closed.
        let mut p384_ca_w = SshWireWriter::new();
        assert!(p384_ca_w.write_bytes(b"ecdsa-sha2-nistp384").is_ok());
        assert!(p384_ca_w.write_bytes(b"nistp384").is_ok());
        assert!(p384_ca_w.write_bytes(&[0x04; 97]).is_ok());
        let p384_ca_key = p384_ca_w.into_bytes();
        let p384_ca_ok = build_raw_cert(
            "ssh-ed25519-cert-v01@openssh.com",
            &|w| w.write_bytes(&[0x11; 32]),
            &["h"],
            &[],
            &[],
            &[],
            &p384_ca_key,
            &test_ssh_sig("ecdsa-sha2-nistp384", b"sig"),
            &[],
        );
        assert!(p384_ca_ok.as_ref().is_ok_and(|b| {
            OpenSshCertificate::parse(b)
                .is_ok_and(|c| c.signature_algorithm == "ecdsa-sha2-nistp384")
        }));
        let p384_ca_wrong_sig = build_raw_cert(
            "ssh-ed25519-cert-v01@openssh.com",
            &|w| w.write_bytes(&[0x11; 32]),
            &["h"],
            &[],
            &[],
            &[],
            &p384_ca_key,
            &ed_sig,
            &[],
        );
        assert!(
            p384_ca_wrong_sig
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
        );

        let mut p256_ca_w = SshWireWriter::new();
        assert!(p256_ca_w.write_bytes(b"ecdsa-sha2-nistp256").is_ok());
        assert!(p256_ca_w.write_bytes(b"nistp256").is_ok());
        assert!(p256_ca_w.write_bytes(&[0x04; 65]).is_ok());
        let p256_ca_key = p256_ca_w.into_bytes();
        let p256_ca_bad = build_raw_cert(
            "ssh-ed25519-cert-v01@openssh.com",
            &|w| w.write_bytes(&[0x11; 32]),
            &["h"],
            &[],
            &[],
            &[],
            &p256_ca_key,
            &test_ssh_sig("ecdsa-sha2-nistp256", b"sig"),
            &[],
        );
        assert!(
            p256_ca_bad
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
        );

        // RSA 2048-bit CA admits rsa-sha2-512 and rsa-sha2-256, and refuses SHA-1 "ssh-rsa".
        let mut rsa_ca_w = SshWireWriter::new();
        assert!(rsa_ca_w.write_bytes(b"ssh-rsa").is_ok());
        assert!(rsa_ca_w.write_bytes(&[0x01, 0x00, 0x01]).is_ok());
        assert!(rsa_ca_w.write_bytes(&rsa_2048_n).is_ok());
        let rsa_ca_key = rsa_ca_w.into_bytes();
        for rsa_sig_alg in ["rsa-sha2-512", "rsa-sha2-256"] {
            let rsa_ca_ok = build_raw_cert(
                "ssh-ed25519-cert-v01@openssh.com",
                &|w| w.write_bytes(&[0x11; 32]),
                &["h"],
                &[],
                &[],
                &[],
                &rsa_ca_key,
                &test_ssh_sig(rsa_sig_alg, b"sig"),
                &[],
            );
            assert!(rsa_ca_ok.as_ref().is_ok_and(|b| {
                OpenSshCertificate::parse(b).is_ok_and(|c| c.signature_algorithm == rsa_sig_alg)
            }));
        }
        let rsa_ca_sha1 = build_raw_cert(
            "ssh-ed25519-cert-v01@openssh.com",
            &|w| w.write_bytes(&[0x11; 32]),
            &["h"],
            &[],
            &[],
            &[],
            &rsa_ca_key,
            &test_ssh_sig("ssh-rsa", b"sig"),
            &[],
        );
        assert!(
            rsa_ca_sha1
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
        );

        // Too many principals (> MAX_HOST_CERT_PRINCIPALS), empty option name, too many options (> 32).
        let many_principals: Vec<&str> = vec!["h.example"; MAX_HOST_CERT_PRINCIPALS + 1];
        let over_principals = build_raw_cert(
            "ssh-ed25519-cert-v01@openssh.com",
            &|w| w.write_bytes(&[0x11; 32]),
            &many_principals,
            &[],
            &[],
            &[],
            &ca_key,
            &ed_sig,
            &[],
        );
        assert!(
            over_principals
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
        );

        let empty_opt_name = build_raw_cert(
            "ssh-ed25519-cert-v01@openssh.com",
            &|w| w.write_bytes(&[0x11; 32]),
            &["h"],
            &[],
            &[("", b"v")],
            &[],
            &ca_key,
            &ed_sig,
            &[],
        );
        assert!(
            empty_opt_name
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
        );

        // Duplicate or lexically out-of-order critical options and extensions fail closed per
        // OpenSSH PROTOCOL.certkeys.
        for bad_pairs in [
            &[("dup", b"1".as_slice()), ("dup", b"2".as_slice())][..],
            &[("z-opt", b"".as_slice()), ("a-opt", b"".as_slice())][..],
            &[("permit-pty", b"".as_slice()), ("no-pty", b"".as_slice())][..],
        ] {
            let bad_crit = build_raw_cert(
                "ssh-ed25519-cert-v01@openssh.com",
                &|w| w.write_bytes(&[0x11; 32]),
                &["h"],
                bad_pairs,
                &[],
                &[],
                &ca_key,
                &ed_sig,
                &[],
            );
            assert!(
                bad_crit
                    .as_ref()
                    .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
            );
            let bad_ext = build_raw_cert(
                "ssh-ed25519-cert-v01@openssh.com",
                &|w| w.write_bytes(&[0x11; 32]),
                &["h"],
                &[],
                bad_pairs,
                &[],
                &ca_key,
                &ed_sig,
                &[],
            );
            assert!(
                bad_ext
                    .as_ref()
                    .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
            );
        }

        // Exact ceiling of 32 distinct lexically sorted extensions passes; 33 fails closed.
        let opt_names: Vec<String> = (0..33).map(|i| format!("ext-{i:02}")).collect();
        let exact_32_opts: Vec<(&str, &[u8])> = opt_names[..32]
            .iter()
            .map(|n| (n.as_str(), b"".as_slice()))
            .collect();
        let exact_32_cert = build_raw_cert(
            "ssh-ed25519-cert-v01@openssh.com",
            &|w| w.write_bytes(&[0x11; 32]),
            &["h"],
            &[],
            &exact_32_opts,
            &[],
            &ca_key,
            &ed_sig,
            &[],
        );
        assert!(
            exact_32_cert
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_ok_and(|c| c.extensions.len() == 32))
        );

        let many_opts: Vec<(&str, &[u8])> = opt_names
            .iter()
            .map(|n| (n.as_str(), b"".as_slice()))
            .collect();
        let over_opts = build_raw_cert(
            "ssh-ed25519-cert-v01@openssh.com",
            &|w| w.write_bytes(&[0x11; 32]),
            &["h"],
            &[],
            &many_opts,
            &[],
            &ca_key,
            &ed_sig,
            &[],
        );
        assert!(
            over_opts
                .as_ref()
                .is_ok_and(|b| OpenSshCertificate::parse(b).is_err())
        );

        // Verify ADMITTED_CERT_TYPES matches the exact unique wire_key_type set of certificate
        // bindings in SSH_HOST_KEY_BINDINGS.
        let mut expected_wire_certs: Vec<&str> = crate::wire::SSH_HOST_KEY_BINDINGS
            .iter()
            .filter(|b| b.is_certificate)
            .map(|b| b.wire_key_type)
            .collect();
        expected_wire_certs.sort_unstable();
        expected_wire_certs.dedup();
        let mut parser_certs: Vec<&str> = ADMITTED_CERT_TYPES.to_vec();
        parser_certs.sort_unstable();
        assert_eq!(parser_certs, expected_wire_certs);

        // Every strict prefix of each valid certificate format must fail closed without panicking.
        let ed_ok = build_raw_cert(
            "ssh-ed25519-cert-v01@openssh.com",
            &|w| w.write_bytes(&[0x11; 32]),
            &["ed.example"],
            &[],
            &[("permit-pty", b"x")],
            &[],
            &ca_key,
            &ed_sig,
            &[],
        );
        for maybe_cert in [&ed_ok, &sk_ok, &ecdsa_ok, &rsa_ok] {
            assert!(maybe_cert.is_ok());
            if let Ok(blob) = maybe_cert {
                for cut in 0..blob.len() {
                    assert!(
                        OpenSshCertificate::parse(&blob[..cut]).is_err(),
                        "truncated prefix len={cut} must fail"
                    );
                }
            }
        }
        // Truncated inner principals/options blobs fail closed.
        assert!(parse_principals(&[0, 0, 0, 10, b'a']).is_err());
        assert!(parse_option_pairs(&[0, 0, 0, 10, b'a']).is_err());
        assert!(parse_option_pairs(&[0, 0, 0, 1, b'k', 0, 0, 0, 10, b'v']).is_err());
    }

    #[test]
    fn plain_public_key_and_signature_blob_helpers_enforce_strict_wire_rules()
    -> Result<(), Box<dyn std::error::Error>> {
        // Signature blob encode/decode roundtrip and rejections (non-SK and OpenSSH PROTOCOL.u2f SK).
        let sig_blob = encode_ssh_signature_blob("ssh-ed25519", &[0x55; 64])?;
        assert_eq!(
            parse_ssh_signature_blob(&sig_blob, 64),
            Ok(ParsedSshSignature {
                algorithm: "ssh-ed25519",
                payload: [0x55; 64].as_slice(),
                sk_metadata: None,
            })
        );
        assert!(parse_ssh_signature_blob(&sig_blob, 63).is_err());
        let mut trailing_sig = sig_blob.clone();
        trailing_sig.push(0x00);
        assert!(parse_ssh_signature_blob(&trailing_sig, 64).is_err());
        // Non-SK signature must reject an appended 5-byte SK trailer (flags || counter).
        let mut non_sk_with_sk_suffix = sig_blob;
        non_sk_with_sk_suffix.push(0x01);
        non_sk_with_sk_suffix.extend_from_slice(&42u32.to_be_bytes());
        assert!(parse_ssh_signature_blob(&non_sk_with_sk_suffix, 64).is_err());
        assert!(encode_ssh_signature_blob("", b"x").is_err());
        assert!(encode_ssh_signature_blob("ssh-ed25519", b"").is_err());
        assert!(encode_ssh_signature_blob("sk-ssh-ed25519@openssh.com", b"sig").is_err());
        assert!(encode_ssh_signature_blob("sk-ecdsa-sha2-nistp256@openssh.com", b"sig").is_err());
        let mut empty_payload_sig = SshWireWriter::new();
        empty_payload_sig.write_bytes(b"ssh-ed25519")?;
        empty_payload_sig.write_bytes(b"")?;
        assert!(parse_ssh_signature_blob(&empty_payload_sig.into_bytes(), 64).is_err());

        // OpenSSH PROTOCOL.u2f SK signature framing for both admitted SK algorithms.
        for (sk_alg, payload, meta) in [
            (
                "sk-ssh-ed25519@openssh.com",
                [0x66u8; 64].as_slice(),
                SshSkSignatureMetadata {
                    flags: 0x01,
                    counter: 0x0102_0304,
                },
            ),
            (
                "sk-ecdsa-sha2-nistp256@openssh.com",
                [0x77u8; 72].as_slice(),
                SshSkSignatureMetadata {
                    flags: 0x05,
                    counter: 0x0A0B_0C0D,
                },
            ),
        ] {
            let sk_blob = encode_ssh_sk_signature_blob(sk_alg, payload, meta)?;
            assert_eq!(
                parse_ssh_signature_blob(&sk_blob, 128),
                Ok(ParsedSshSignature {
                    algorithm: sk_alg,
                    payload,
                    sk_metadata: Some(meta),
                })
            );
            // Missing 5-byte SK trailer (2-string only) rejected.
            let mut two_string_only = SshWireWriter::new();
            two_string_only.write_bytes(sk_alg.as_bytes())?;
            two_string_only.write_bytes(payload)?;
            let two_string_bytes = two_string_only.into_bytes();
            assert!(parse_ssh_signature_blob(&two_string_bytes, 128).is_err());
            // Only flags byte without uint32 counter rejected.
            let mut flags_only = two_string_bytes.clone();
            flags_only.push(meta.flags);
            assert!(parse_ssh_signature_blob(&flags_only, 128).is_err());
            // Truncated counter (flags + 3 bytes) rejected.
            let mut trunc_counter = flags_only;
            trunc_counter.extend_from_slice(&[0x01, 0x02, 0x03]);
            assert!(parse_ssh_signature_blob(&trunc_counter, 128).is_err());
            // Trailing extra byte after counter rejected.
            let mut sk_trailing = sk_blob;
            sk_trailing.push(0x00);
            assert!(parse_ssh_signature_blob(&sk_trailing, 128).is_err());
        }
        assert!(
            encode_ssh_sk_signature_blob(
                "ssh-ed25519",
                b"sig",
                SshSkSignatureMetadata {
                    flags: 0x01,
                    counter: 1,
                }
            )
            .is_err()
        );
        assert!(
            encode_ssh_sk_signature_blob(
                "sk-ssh-ed25519@openssh.com",
                b"",
                SshSkSignatureMetadata {
                    flags: 0x01,
                    counter: 1,
                }
            )
            .is_err()
        );

        // Plain public key validation: empty & oversized rejected.
        assert!(validate_plain_public_key_blob(&[]).is_err());
        assert!(validate_plain_public_key_blob(&vec![0u8; MAX_HOST_CERT_BYTES + 1]).is_err());

        // Valid plain keys across all 7 supported plain key types.
        let ed = encode_ed25519_public_key_blob(&[0x11; 32])?;
        assert_eq!(validate_plain_public_key_blob(&ed), Ok("ssh-ed25519"));
        let mut bad_ed = SshWireWriter::new();
        bad_ed.write_bytes(b"ssh-ed25519")?;
        bad_ed.write_bytes(&[0x11; 31])?;
        assert!(validate_plain_public_key_blob(&bad_ed.into_bytes()).is_err());

        let mut sk_ed = SshWireWriter::new();
        sk_ed.write_bytes(b"sk-ssh-ed25519@openssh.com")?;
        sk_ed.write_bytes(&[0x22; 32])?;
        sk_ed.write_bytes(b"ssh:munio")?;
        assert_eq!(
            validate_plain_public_key_blob(&sk_ed.into_bytes()),
            Ok("sk-ssh-ed25519@openssh.com")
        );
        let mut bad_sk_ed = SshWireWriter::new();
        bad_sk_ed.write_bytes(b"sk-ssh-ed25519@openssh.com")?;
        bad_sk_ed.write_bytes(&[0x22; 32])?;
        bad_sk_ed.write_bytes(b"")?;
        assert!(validate_plain_public_key_blob(&bad_sk_ed.into_bytes()).is_err());
        let mut bad_sk_ed_len = SshWireWriter::new();
        bad_sk_ed_len.write_bytes(b"sk-ssh-ed25519@openssh.com")?;
        bad_sk_ed_len.write_bytes(&[0x22; 31])?;
        bad_sk_ed_len.write_bytes(b"ssh:munio")?;
        assert!(validate_plain_public_key_blob(&bad_sk_ed_len.into_bytes()).is_err());

        for (kt, curve, pt_len) in [
            ("ecdsa-sha2-nistp256", b"nistp256".as_slice(), 65usize),
            ("ecdsa-sha2-nistp384", b"nistp384".as_slice(), 97usize),
            ("ecdsa-sha2-nistp521", b"nistp521".as_slice(), 133usize),
        ] {
            let mut w = SshWireWriter::new();
            w.write_bytes(kt.as_bytes())?;
            w.write_bytes(curve)?;
            w.write_bytes(&vec![0x04; pt_len])?;
            assert_eq!(validate_plain_public_key_blob(&w.into_bytes()), Ok(kt));

            let mut bad_curve = SshWireWriter::new();
            bad_curve.write_bytes(kt.as_bytes())?;
            bad_curve.write_bytes(b"wrong")?;
            bad_curve.write_bytes(&vec![0x04; pt_len])?;
            assert!(validate_plain_public_key_blob(&bad_curve.into_bytes()).is_err());

            let mut compressed = vec![0x00; pt_len];
            compressed[0] = 0x02;
            let mut bad_pt = SshWireWriter::new();
            bad_pt.write_bytes(kt.as_bytes())?;
            bad_pt.write_bytes(curve)?;
            bad_pt.write_bytes(&compressed)?;
            assert!(validate_plain_public_key_blob(&bad_pt.into_bytes()).is_err());
        }

        let mut sk_ec = SshWireWriter::new();
        sk_ec.write_bytes(b"sk-ecdsa-sha2-nistp256@openssh.com")?;
        sk_ec.write_bytes(b"nistp256")?;
        sk_ec.write_bytes(&[0x04; 65])?;
        sk_ec.write_bytes(b"ssh:munio")?;
        assert_eq!(
            validate_plain_public_key_blob(&sk_ec.into_bytes()),
            Ok("sk-ecdsa-sha2-nistp256@openssh.com")
        );
        let mut bad_sk_ec_curve = SshWireWriter::new();
        bad_sk_ec_curve.write_bytes(b"sk-ecdsa-sha2-nistp256@openssh.com")?;
        bad_sk_ec_curve.write_bytes(b"nistp384")?;
        bad_sk_ec_curve.write_bytes(&[0x04; 97])?;
        bad_sk_ec_curve.write_bytes(b"ssh:munio")?;
        assert!(validate_plain_public_key_blob(&bad_sk_ec_curve.into_bytes()).is_err());
        let mut bad_sk_ec_pt = SshWireWriter::new();
        bad_sk_ec_pt.write_bytes(b"sk-ecdsa-sha2-nistp256@openssh.com")?;
        bad_sk_ec_pt.write_bytes(b"nistp256")?;
        bad_sk_ec_pt.write_bytes(&[0x02; 65])?;
        bad_sk_ec_pt.write_bytes(b"ssh:munio")?;
        assert!(validate_plain_public_key_blob(&bad_sk_ec_pt.into_bytes()).is_err());
        let mut bad_sk_ec_app = SshWireWriter::new();
        bad_sk_ec_app.write_bytes(b"sk-ecdsa-sha2-nistp256@openssh.com")?;
        bad_sk_ec_app.write_bytes(b"nistp256")?;
        bad_sk_ec_app.write_bytes(&[0x04; 65])?;
        bad_sk_ec_app.write_bytes(b"")?;
        assert!(validate_plain_public_key_blob(&bad_sk_ec_app.into_bytes()).is_err());

        // Empty and > MAX_HOST_CERT_BYTES blobs fail the ceiling guard; exact MAX_HOST_CERT_BYTES
        // passes the ceiling guard and fails inner wire parsing.
        assert_eq!(
            validate_plain_public_key_blob(&[]),
            Err(SshError::Wire(
                "SSH public-key blob is empty or exceeds 16 KiB ceiling"
            ))
        );
        assert_eq!(
            validate_plain_public_key_blob(&vec![0u8; MAX_HOST_CERT_BYTES + 1]),
            Err(SshError::Wire(
                "SSH public-key blob is empty or exceeds 16 KiB ceiling"
            ))
        );
        let exact_ceiling_blob = vec![0u8; MAX_HOST_CERT_BYTES];
        let exact_ceiling_err = validate_plain_public_key_blob(&exact_ceiling_blob);
        assert!(exact_ceiling_err.is_err());
        assert_ne!(
            exact_ceiling_err,
            Err(SshError::Wire(
                "SSH public-key blob is empty or exceeds 16 KiB ceiling"
            ))
        );

        // Plain RSA 2048-bit & 8192-bit (including minimal odd 2-bit exponent e=3) accepted;
        // weak, oversized, even, bad exponent rejected.
        let mut rsa_2048 = vec![0x00u8; 257];
        rsa_2048[1] = 0x80;
        rsa_2048[256] = 0x01;
        let mut rsa_8192 = vec![0x00u8; 1025];
        rsa_8192[1] = 0x80;
        rsa_8192[1024] = 0x01;
        let mut rsa_8193 = vec![0x00u8; 1025];
        rsa_8193[0] = 0x01;
        rsa_8193[1024] = 0x01;
        let mut rsa_even = rsa_2048.clone();
        rsa_even[256] = 0x00;

        for (good_e, good_n) in [
            (&[0x03][..], &rsa_2048),
            (&[0x01, 0x00, 0x01][..], &rsa_2048),
            (&[0x01, 0x00, 0x01][..], &rsa_8192),
        ] {
            let mut w = SshWireWriter::new();
            w.write_bytes(b"ssh-rsa")?;
            w.write_bytes(good_e)?;
            w.write_bytes(good_n)?;
            assert_eq!(
                validate_plain_public_key_blob(&w.into_bytes()),
                Ok("ssh-rsa")
            );
        }
        for (e, n) in [
            (&[0x02][..], rsa_2048.as_slice()),
            (&[0x01][..], rsa_2048.as_slice()),
            (&[0x01, 0x00, 0x01][..], &[0x7F; 256][..]),
            (&[0x01, 0x00, 0x01][..], rsa_8193.as_slice()),
            (&[0x01, 0x00, 0x01][..], rsa_even.as_slice()),
        ] {
            let mut w = SshWireWriter::new();
            w.write_bytes(b"ssh-rsa")?;
            w.write_bytes(e)?;
            w.write_bytes(n)?;
            assert!(validate_plain_public_key_blob(&w.into_bytes()).is_err());
        }

        // Unsupported plain key type rejected.
        let mut dss = SshWireWriter::new();
        dss.write_bytes(b"ssh-dss")?;
        dss.write_bytes(&[0x01; 32])?;
        assert!(validate_plain_public_key_blob(&dss.into_bytes()).is_err());
        Ok(())
    }
}
